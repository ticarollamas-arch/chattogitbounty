"""Camada unificada de provedores de IA (somente modelos remotos por API).

Suporta seis provedores, com uma interface única de streaming e tool calling:

  - openai-compatível:  Groq, OpenAI, DeepSeek, OpenRouter   (POST /chat/completions)
  - gemini:             Google Gemini                        (streamGenerateContent)
  - anthropic:          Anthropic Claude                     (POST /v1/messages)

As mensagens trafegam sempre no formato neutro estilo OpenAI
(``[{role, content, tool_calls?, tool_call_id?, name?}]``); cada adaptador
converte para o formato nativo do provedor e devolve os eventos de volta
NORMALIZADOS, para que o laço do agente não precise saber qual provedor está
ativo. Nada roda localmente: 4 GB de RAM bastam porque o modelo fica na nuvem.

Projetado sem dependências pesadas — só ``requests`` e a biblioteca padrão.
"""
from __future__ import annotations

import json
import random
import time
from dataclasses import dataclass, field
from typing import Iterator

import requests

# ---------------------------------------------------------------------------
# Catálogo de provedores. base_url e modelo padrão podem ser sobrescritos no
# config.json de cada usuária; a chave vem do config ou de variável de ambiente.
# ---------------------------------------------------------------------------
PROVIDER_META: dict[str, dict] = {
    "groq": {
        "kind": "openai", "label": "Groq",
        "base_url": "https://api.groq.com/openai/v1",
        "default_model": "llama-3.3-70b-versatile",
        "env": "GROQ_API_KEY", "keys_url": "https://console.groq.com/keys",
    },
    "gemini": {
        "kind": "gemini", "label": "Google Gemini",
        "base_url": "https://generativelanguage.googleapis.com/v1beta",
        "default_model": "gemini-2.0-flash",
        "env": "GEMINI_API_KEY", "keys_url": "https://aistudio.google.com/apikey",
    },
    "openai": {
        "kind": "openai", "label": "OpenAI",
        "base_url": "https://api.openai.com/v1",
        "default_model": "gpt-4o-mini",
        "env": "OPENAI_API_KEY", "keys_url": "https://platform.openai.com/api-keys",
    },
    "anthropic": {
        "kind": "anthropic", "label": "Anthropic Claude",
        "base_url": "https://api.anthropic.com",
        "default_model": "claude-3-5-haiku-latest",
        "env": "ANTHROPIC_API_KEY", "keys_url": "https://console.anthropic.com/settings/keys",
    },
    "deepseek": {
        "kind": "openai", "label": "DeepSeek",
        "base_url": "https://api.deepseek.com",
        "default_model": "deepseek-chat",
        "env": "DEEPSEEK_API_KEY", "keys_url": "https://platform.deepseek.com/api_keys",
    },
    "openrouter": {
        "kind": "openai", "label": "OpenRouter",
        "base_url": "https://openrouter.ai/api/v1",
        "default_model": "meta-llama/llama-3.3-70b-instruct",
        "env": "OPENROUTER_API_KEY", "keys_url": "https://openrouter.ai/keys",
    },
}
PROVIDER_META["nvidia"] = {"kind": "openai", "label": "NVIDIA NIM",
    "base_url": "https://integrate.api.nvidia.com/v1", "default_model": "",
    "env": "NVIDIA_API_KEY", "keys_url": "https://build.nvidia.com/"}
PROVIDER_ORDER_DEFAULT = ["groq", "nvidia", "gemini", "openai", "anthropic", "deepseek", "openrouter"]


# ---------------------------------------------------------------------------
class LLMError(RuntimeError):
    pass


class RequestRejected(LLMError):
    pass


class AuthError(LLMError):
    pass


class ToolUseFailed(LLMError):
    def __init__(self, message: str, failed_generation: str = ""):
        super().__init__(message)
        self.failed_generation = failed_generation


class ContextTooLarge(LLMError):
    pass


class AllProvidersFailed(LLMError):
    pass


@dataclass
class StreamEvent:
    kind: str                       # text | reasoning | tool_calls | usage | done
    text: str = ""
    tool_calls: list = field(default_factory=list)
    usage: dict = field(default_factory=dict)
    finish_reason: str = ""


# ---------------------------------------------------------------------------
# Conversões de mensagens / ferramentas entre o formato neutro e cada provedor
# (funções puras — testáveis sem rede).
# ---------------------------------------------------------------------------
def to_anthropic(messages: list[dict], tools: list[dict] | None):
    system_txt, conv = [], []
    for m in messages:
        role = m.get("role")
        if role == "system":
            if m.get("content"):
                system_txt.append(str(m["content"]))
            continue
        if role == "tool":
            conv.append({"role": "user", "content": [{
                "type": "tool_result", "tool_use_id": m.get("tool_call_id", ""),
                "content": str(m.get("content", ""))}]})
            continue
        if role == "assistant" and m.get("tool_calls"):
            blocks = []
            if m.get("content"):
                blocks.append({"type": "text", "text": str(m["content"])})
            for c in m["tool_calls"]:
                fn = c["function"]
                try:
                    args = json.loads(fn.get("arguments") or "{}")
                except json.JSONDecodeError:
                    args = {}
                blocks.append({"type": "tool_use", "id": c["id"], "name": fn["name"], "input": args})
            conv.append({"role": "assistant", "content": blocks})
            continue
        conv.append({"role": "assistant" if role == "assistant" else "user",
                     "content": [{"type": "text", "text": str(m.get("content") or "")}]})
    atools = None
    if tools:
        atools = [{"name": t["function"]["name"], "description": t["function"].get("description", ""),
                   "input_schema": t["function"].get("parameters", {"type": "object", "properties": {}})}
                  for t in tools]
    return "\n\n".join(system_txt), conv, atools


def to_gemini(messages: list[dict], tools: list[dict] | None):
    system_txt, contents = [], []
    for m in messages:
        role = m.get("role")
        if role == "system":
            if m.get("content"):
                system_txt.append(str(m["content"]))
            continue
        if role == "tool":
            contents.append({"role": "user", "parts": [{"functionResponse": {
                "name": m.get("name", "tool"),
                "response": {"result": str(m.get("content", ""))}}}]})
            continue
        if role == "assistant" and m.get("tool_calls"):
            parts = []
            if m.get("content"):
                parts.append({"text": str(m["content"])})
            for c in m["tool_calls"]:
                fn = c["function"]
                try:
                    args = json.loads(fn.get("arguments") or "{}")
                except json.JSONDecodeError:
                    args = {}
                part = {"functionCall": {"name": fn["name"], "args": args}}
                if c.get("gemini_part"):
                    part = c["gemini_part"]
                parts.append(part)
            contents.append({"role": "model", "parts": parts})
            continue
        contents.append({"role": "model" if role == "assistant" else "user",
                         "parts": [{"text": str(m.get("content") or "")}]})
    gtools = None
    if tools:
        gtools = [{"function_declarations": [{
            "name": t["function"]["name"], "description": t["function"].get("description", ""),
            "parameters": t["function"].get("parameters", {"type": "object", "properties": {}})}
            for t in tools]}]
    sysinstr = {"parts": [{"text": "\n\n".join(system_txt)}]} if system_txt else None
    return sysinstr, contents, gtools


# ---------------------------------------------------------------------------
class Provider:
    """Um provedor configurado e pronto para uso."""

    def __init__(self, name: str, api_key: str, model: str = "", base_url: str = "",
                 timeout: float = 120.0, max_retries: int = 4):
        if name not in PROVIDER_META:
            raise LLMError(f"provedor desconhecido: {name}")
        meta = PROVIDER_META[name]
        self.name = name
        self.account_id = name
        self.kind = meta["kind"]
        self.label = meta["label"]
        self.api_key = api_key
        self.base_url = (base_url or meta["base_url"]).rstrip("/")
        self.model = model or meta["default_model"]
        self.timeout = timeout
        self.max_retries = max_retries
        self.session = requests.Session()

    # ---------------------------------------------------- HTTP com retentativa
    def _retry(self, method: str, url: str, *, headers: dict, json_body: dict | None = None,
               stream: bool = False, on_wait=None) -> requests.Response:
        delay = 2.0
        last = ""
        for attempt in range(self.max_retries + 1):
            try:
                r = self.session.request(method, url, headers=headers, json=json_body,
                                         stream=stream, timeout=(15, self.timeout), allow_redirects=False)
            except requests.RequestException as e:
                last = f"rede: {type(e).__name__}"
                if attempt == self.max_retries:
                    break
                wait = delay + random.random()
                on_wait and on_wait(wait, last)
                time.sleep(wait)
                delay = min(delay * 2, 20)
                continue
            if r.status_code == 200:
                return r
            body = r.text[:4000]
            r.close()
            if r.status_code in (401, 403):
                raise AuthError(f"{self.label}: chave inválida ou sem permissão ({r.status_code}).")
            if r.status_code == 400:
                err = _parse_error(body)
                low = body.lower()
                if err.get("code") == "tool_use_failed":
                    raise ToolUseFailed("chamada de ferramenta rejeitada")
                if "context" in low and ("length" in low or "large" in low or "token" in low):
                    raise ContextTooLarge("contexto excedido")
                raise RequestRejected(f"{self.label}: HTTP 400, solicitação rejeitada.")
            if r.status_code in (413,):
                raise ContextTooLarge("HTTP 413: contexto excedido")
            if r.status_code in (408, 429, 500, 501, 502, 503, 504):
                last = f"HTTP {r.status_code}"
                r.close()
                if attempt == self.max_retries:
                    break
                ra = r.headers.get("retry-after")
                try:
                    wait = float(ra) if ra else delay
                except ValueError:
                    wait = delay
                if wait > 25:
                    raise RequestRejected(f"{self.label}: {last}; aguarde Retry-After ({wait:.0f}s).")
                wait = max(0, wait) + random.random()
                on_wait and on_wait(wait, last)
                time.sleep(wait)
                delay = min(delay * 2, 20)
                continue
            raise RequestRejected(f"{self.label}: HTTP {r.status_code}.")
        raise LLMError(f"{self.label}: falhou após {self.max_retries} tentativas ({last}).")

    # ---------------------------------------------------- listar modelos
    def list_models(self) -> list[str]:
        if self.kind == "openai":
            r = self._retry("GET", f"{self.base_url}/models", headers=self._h_openai())
            return sorted(m.get("id", "") for m in r.json().get("data", []) if m.get("id"))
        if self.kind == "gemini":
            r = self._retry("GET", f"{self.base_url}/models", headers={"x-goog-api-key": self.api_key})
            return sorted(m.get("name", "").split("/")[-1] for m in r.json().get("models", []))
        if self.kind == "anthropic":
            r = self._retry("GET", f"{self.base_url}/v1/models", headers=self._h_anthropic())
            return sorted(m.get("id", "") for m in r.json().get("data", []) if m.get("id"))
        return []

    # ---------------------------------------------------- streaming unificado
    def stream_chat(self, messages, tools=None, temperature=0.3, max_tokens=4096,
                    on_wait=None) -> Iterator[StreamEvent]:
        if not self.model:
            raise RequestRejected("Selecione um modelo listado pela API antes de conversar.")
        if self.kind == "openai":
            yield from self._stream_openai(messages, tools, temperature, max_tokens, on_wait)
        elif self.kind == "gemini":
            yield from self._stream_gemini(messages, tools, temperature, max_tokens, on_wait)
        elif self.kind == "anthropic":
            yield from self._stream_anthropic(messages, tools, temperature, max_tokens, on_wait)
        else:
            raise LLMError(f"tipo de provedor sem suporte: {self.kind}")

    def complete(self, messages, temperature=0.2, max_tokens=4096) -> str:
        return "".join(ev.text for ev in self.stream_chat(messages, None, temperature, max_tokens)
                       if ev.kind == "text")

    # --------- OpenAI-compatível (Groq, OpenAI, DeepSeek, OpenRouter) ---------
    def _h_openai(self):
        h = {"Authorization": f"Bearer {self.api_key}", "Content-Type": "application/json",
             "User-Agent": "ChatToGitBounty/2.0"}
        if self.name == "openrouter":
            h["HTTP-Referer"] = "https://cyberhuntlab.com.br"
            h["X-Title"] = "ChatToGitBounty"
        return h

    def _stream_openai(self, messages, tools, temperature, max_tokens, on_wait):
        payload = {"model": self.model, "messages": messages, "temperature": temperature,
                   "max_tokens": max_tokens, "stream": True}
        if tools:
            payload.update(tools=tools, tool_choice="auto")
        r = self._retry("POST", f"{self.base_url}/chat/completions", headers=self._h_openai(),
                        json_body=payload, stream=True, on_wait=on_wait)
        calls, finish, usage = {}, "", {}
        terminal = False
        r.encoding = "utf-8"
        for raw in r.iter_lines(decode_unicode=True):
            if not raw or not raw.startswith("data:"):
                continue
            data = raw[5:].strip()
            if data == "[DONE]":
                terminal = True
                break
            try:
                chunk = json.loads(data)
            except json.JSONDecodeError:
                raise RequestRejected("Resposta SSE contém JSON inválido.")
            if "error" in chunk:
                err = chunk["error"] if isinstance(chunk["error"], dict) else {"message": str(chunk["error"])}
                if err.get("code") == "tool_use_failed":
                    raise ToolUseFailed("chamada rejeitada no stream")
                raise RequestRejected("erro retornado no stream")
            usage = (chunk.get("x_groq") or {}).get("usage") or chunk.get("usage") or usage
            for choice in chunk.get("choices", []):
                delta = choice.get("delta") or {}
                if delta.get("reasoning"):
                    yield StreamEvent("reasoning", text=delta["reasoning"])
                if delta.get("content"):
                    yield StreamEvent("text", text=delta["content"])
                for tc in delta.get("tool_calls") or []:
                    idx = tc.get("index", len(calls))
                    slot = calls.setdefault(idx, {"id": "", "type": "function",
                                                  "function": {"name": "", "arguments": ""}})
                    if tc.get("id"):
                        slot["id"] = tc["id"]
                    fn = tc.get("function") or {}
                    slot["function"]["name"] += fn.get("name") or ""
                    slot["function"]["arguments"] += fn.get("arguments") or ""
                if choice.get("finish_reason"):
                    finish = choice["finish_reason"]
        r.close()
        if not terminal and not finish:
            raise LLMError("Stream incompleto; resposta não concluída.")
        yield from _emit_tail(calls, usage, finish)

    # --------------------------- Gemini ---------------------------
    def _stream_gemini(self, messages, tools, temperature, max_tokens, on_wait):
        sysinstr, contents, gtools = to_gemini(messages, tools)
        payload = {"contents": contents,
                   "generationConfig": {"temperature": temperature, "maxOutputTokens": max_tokens}}
        if sysinstr:
            payload["systemInstruction"] = sysinstr
        if gtools:
            payload["tools"] = gtools
        url = f"{self.base_url}/models/{self.model}:streamGenerateContent?alt=sse"
        r = self._retry("POST", url, headers={"Content-Type": "application/json", "x-goog-api-key": self.api_key},
                        json_body=payload, stream=True, on_wait=on_wait)
        calls, finish, usage, n = {}, "", {}, 0
        r.encoding = "utf-8"
        for raw in r.iter_lines(decode_unicode=True):
            if not raw or not raw.startswith("data:"):
                continue
            try:
                chunk = json.loads(raw[5:].strip())
            except json.JSONDecodeError:
                raise RequestRejected("Resposta SSE contém JSON inválido.")
            um = chunk.get("usageMetadata") or {}
            if um:
                usage = {"prompt_tokens": um.get("promptTokenCount", 0),
                         "completion_tokens": um.get("candidatesTokenCount", 0)}
            for cand in chunk.get("candidates", []):
                for part in (cand.get("content") or {}).get("parts", []):
                    if "text" in part and not part.get("thought"):
                        yield StreamEvent("text", text=part["text"])
                    if "functionCall" in part:
                        fc = part["functionCall"]
                        calls[n] = {"id": f"call_{int(time.time()*1000)}_{n}", "type": "function",
                                    "function": {"name": fc.get("name", ""),
                                                 "arguments": json.dumps(fc.get("args", {}), ensure_ascii=False)}}
                        calls[n]["gemini_part"] = part
                        n += 1
                if cand.get("finishReason"):
                    finish = cand["finishReason"]
        r.close()
        if not finish:
            raise LLMError("Stream Gemini incompleto.")
        yield from _emit_tail(calls, usage, finish, already_ids=True)

    # --------------------------- Anthropic ---------------------------
    def _h_anthropic(self):
        return {"x-api-key": self.api_key, "anthropic-version": "2023-06-01",
                "Content-Type": "application/json", "User-Agent": "ChatToGitBounty/2.0"}

    def _stream_anthropic(self, messages, tools, temperature, max_tokens, on_wait):
        system_txt, conv, atools = to_anthropic(messages, tools)
        payload = {"model": self.model, "messages": conv, "max_tokens": max_tokens,
                   "temperature": temperature, "stream": True}
        if system_txt:
            payload["system"] = system_txt
        if atools:
            payload["tools"] = atools
        r = self._retry("POST", f"{self.base_url}/v1/messages", headers=self._h_anthropic(),
                        json_body=payload, stream=True, on_wait=on_wait)
        calls, order, finish, usage = {}, [], "", {}
        cur = None
        r.encoding = "utf-8"
        for raw in r.iter_lines(decode_unicode=True):
            if not raw or not raw.startswith("data:"):
                continue
            try:
                ev = json.loads(raw[5:].strip())
            except json.JSONDecodeError:
                raise RequestRejected("Resposta SSE contém JSON inválido.")
            t = ev.get("type")
            if t == "content_block_start":
                blk = ev.get("content_block") or {}
                if blk.get("type") == "tool_use":
                    cur = ev.get("index")
                    calls[cur] = {"id": blk.get("id", ""), "type": "function",
                                  "function": {"name": blk.get("name", ""), "arguments": ""}}
                    order.append(cur)
            elif t == "content_block_delta":
                d = ev.get("delta") or {}
                if d.get("type") == "text_delta":
                    yield StreamEvent("text", text=d.get("text", ""))
                elif d.get("type") == "input_json_delta" and cur is not None:
                    calls[cur]["function"]["arguments"] += d.get("partial_json", "")
            elif t == "content_block_stop":
                cur = None
            elif t == "message_delta":
                finish = (ev.get("delta") or {}).get("stop_reason") or finish
                u = ev.get("usage") or {}
                if u:
                    usage = {"completion_tokens": u.get("output_tokens", 0),
                             "prompt_tokens": u.get("input_tokens", 0)}
            elif t == "error":
                raise RequestRejected("erro retornado no stream Anthropic")
        r.close()
        if not finish:
            raise LLMError("Stream Anthropic incompleto.")
        ordered = {i: calls[i] for i in order}
        yield from _emit_tail(ordered, usage, finish, already_ids=True)


def _emit_tail(calls: dict, usage: dict, finish: str, already_ids: bool = False):
    if calls:
        ordered = [calls[i] for i in sorted(calls)]
        for n, c in enumerate(ordered):
            if not c.get("id"):
                c["id"] = f"call_{int(time.time()*1000)}_{n}"
        yield StreamEvent("tool_calls", tool_calls=ordered)
    if usage:
        yield StreamEvent("usage", usage=usage)
    yield StreamEvent("done", finish_reason=finish)


def _parse_error(body: str) -> dict:
    try:
        j = json.loads(body)
        e = j.get("error", j)
        if isinstance(e, dict):
            return e
        return {"message": str(e)}
    except (json.JSONDecodeError, AttributeError):
        return {"message": body}


# ---------------------------------------------------------------------------
class Router:
    """Escolhe o provedor ativo e cai para o próximo da lista quando um falha."""

    def __init__(self, providers: list[Provider]):
        if not providers:
            raise LLMError("nenhum provedor configurado. Use /providers para adicionar uma chave.")
        self.providers = providers
        self.active = providers[0]

    def set_active(self, name: str) -> bool:
        for p in self.providers:
            if p.account_id == name:
                self.active = p
                return True
        return False

    def stream_chat(self, messages, tools=None, temperature=0.3, max_tokens=4096, on_wait=None):
        """Tenta o provedor ativo; em erro de servidor/rede, cai para os próximos.
        Erros do próprio modelo (tool_use_failed, contexto) sobem para o agente."""
        # Explicit provider selection: never reroute a rejected prompt or incur
        # unexpected charges on another account. Partial streams are not replayed.
        yield from self.active.stream_chat(messages, tools, temperature, max_tokens, on_wait)
