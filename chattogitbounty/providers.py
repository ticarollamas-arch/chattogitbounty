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
PROVIDER_ORDER_DEFAULT = ["groq", "gemini", "openai", "anthropic", "deepseek", "openrouter"]

# modelos alternativos reais por provedor, para fallback DENTRO do provedor quando um
# modelo some/é descontinuado (tentados na ordem, antes de trocar de provedor)
PROVIDER_FALLBACK_MODELS = {
    "groq": ["llama-3.3-70b-versatile", "llama-3.1-8b-instant", "openai/gpt-oss-20b"],
    "gemini": ["gemini-2.0-flash", "gemini-1.5-flash", "gemini-1.5-pro"],
    "openai": ["gpt-4o-mini", "gpt-4o"],
    "anthropic": ["claude-3-5-haiku-latest", "claude-3-5-sonnet-latest"],
    "deepseek": ["deepseek-chat"],
    "openrouter": ["meta-llama/llama-3.3-70b-instruct", "google/gemini-2.0-flash-001"],
}


# ---------------------------------------------------------------------------
class LLMError(RuntimeError):
    pass


class AuthError(LLMError):
    pass


class ToolUseFailed(LLMError):
    def __init__(self, message: str, failed_generation: str = ""):
        super().__init__(message)
        self.failed_generation = failed_generation


class ContextTooLarge(LLMError):
    pass


class QuotaExceeded(LLMError):
    """Cota/créditos esgotados (não adianta repetir nesta sessão)."""
    pass


class ModelUnavailable(LLMError):
    """O modelo pedido não existe/foi descontinuado — tente outro modelo do mesmo provedor."""
    pass


class AllProvidersFailed(LLMError):
    pass


# sinais, no corpo de um 429, de que é cota/créditos (permanente) e não limite por minuto
_QUOTA_SIGNS = ("insufficient_quota", "insufficient credits", "quota", "daily limit",
                "billing", "exceeded your current", "out of credits", "no credits")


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
                parts.append({"functionCall": {"name": fn["name"], "args": args}})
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
                 timeout: float = 120.0, max_retries: int = 4, account_id: str = ""):
        if name not in PROVIDER_META:
            raise LLMError(f"provedor desconhecido: {name}")
        meta = PROVIDER_META[name]
        self.name = name
        self.account_id = account_id or name
        self.kind = meta["kind"]
        self.label = meta["label"]
        self.api_key = api_key
        self.base_url = (base_url or meta["base_url"]).rstrip("/")
        self.model = model or meta["default_model"]
        # modelos alternativos do MESMO provedor (fallback de modelo antes de trocar de provedor)
        self.alt_models = [m for m in PROVIDER_FALLBACK_MODELS.get(name, []) if m != self.model]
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
                                         stream=stream, timeout=(15, self.timeout))
            except requests.RequestException as e:
                last = f"rede: {e}"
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
            if r.status_code in (401, 403):
                raise AuthError(f"{self.label}: chave inválida ou sem permissão ({r.status_code}).")
            if r.status_code == 400:
                err = _parse_error(body)
                low = body.lower()
                if err.get("code") == "tool_use_failed":
                    raise ToolUseFailed(err.get("message", "tool_use_failed"), err.get("failed_generation", ""))
                if "context" in low and ("length" in low or "large" in low or "token" in low):
                    raise ContextTooLarge(err.get("message", body))
                if (err.get("code") in ("model_not_found", "model_decommissioned")
                        or any(k in low for k in ("model_not_found", "does not exist", "decommission",
                                                  "no longer supported", "not a valid model",
                                                  "model not found", "unknown model"))):
                    raise ModelUnavailable(f"{self.label}: modelo '{self.model}' indisponível — "
                                           + err.get("message", "")[:120])
                raise LLMError(f"{self.label} 400: {err.get('message', body)}")
            if r.status_code == 404 and "model" in body.lower():
                raise ModelUnavailable(f"{self.label}: modelo '{self.model}' não encontrado (404).")
            if r.status_code in (413,):
                raise ContextTooLarge(_parse_error(body).get("message", body))
            if r.status_code == 402:
                raise QuotaExceeded(f"{self.label}: cota/créditos esgotados (402).")
            if r.status_code == 429 and any(s in body.lower() for s in _QUOTA_SIGNS):
                raise QuotaExceeded(f"{self.label}: cota/créditos esgotados — "
                                    f"{_parse_error(body).get('message', '')[:160]}")
            if r.status_code in (429, 500, 502, 503, 504):
                last = f"{r.status_code}: {_parse_error(body).get('message', body)[:160]}"
                if attempt == self.max_retries:
                    break
                ra = r.headers.get("retry-after")
                try:
                    wait = float(ra) if ra else delay
                except ValueError:
                    wait = delay
                wait = min(wait, 25) + random.random()
                on_wait and on_wait(wait, last)
                time.sleep(wait)
                delay = min(delay * 2, 20)
                continue
            raise LLMError(f"{self.label} {r.status_code}: {_parse_error(body).get('message', body)}")
        raise LLMError(f"{self.label}: falhou após {self.max_retries} tentativas ({last}).")

    # ---------------------------------------------------- listar modelos
    def list_models(self) -> list[str]:
        if self.kind == "openai":
            r = self._retry("GET", f"{self.base_url}/models", headers=self._h_openai())
            return sorted(m.get("id", "") for m in r.json().get("data", []) if m.get("id"))
        if self.kind == "gemini":
            r = self._retry("GET", f"{self.base_url}/models?key={self.api_key}", headers={})
            return sorted(m.get("name", "").split("/")[-1] for m in r.json().get("models", []))
        if self.kind == "anthropic":
            r = self._retry("GET", f"{self.base_url}/v1/models", headers=self._h_anthropic())
            return sorted(m.get("id", "") for m in r.json().get("data", []) if m.get("id"))
        return []

    def _dispatch(self, messages, tools, temperature, max_tokens, on_wait):
        if self.kind == "openai":
            yield from self._stream_openai(messages, tools, temperature, max_tokens, on_wait)
        elif self.kind == "gemini":
            yield from self._stream_gemini(messages, tools, temperature, max_tokens, on_wait)
        elif self.kind == "anthropic":
            yield from self._stream_anthropic(messages, tools, temperature, max_tokens, on_wait)
        else:
            raise LLMError(f"tipo de provedor sem suporte: {self.kind}")

    # ---------------------------------------------------- streaming unificado
    def stream_chat(self, messages, tools=None, temperature=0.3, max_tokens=4096,
                    on_wait=None) -> Iterator[StreamEvent]:
        """Tenta o modelo atual; se ele estiver indisponível, cai para outro modelo do
        MESMO provedor antes de deixar o Router trocar de provedor. ModelUnavailable é
        levantado antes de qualquer evento, então a troca é segura (nada foi emitido)."""
        modelos = [self.model] + self.alt_models
        last = None
        for mdl in modelos:
            self.model = mdl
            try:
                yield from self._dispatch(messages, tools, temperature, max_tokens, on_wait)
                return
            except ModelUnavailable as e:
                last = e
                if on_wait and mdl != modelos[-1]:
                    on_wait(0, f"{self.label}: modelo indisponível, tentando outro modelo")
                continue
        raise last or ModelUnavailable(f"{self.label}: nenhum modelo disponível")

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
            payload.update(tools=tools, tool_choice="auto", parallel_tool_calls=True)
        r = self._retry("POST", f"{self.base_url}/chat/completions", headers=self._h_openai(),
                        json_body=payload, stream=True, on_wait=on_wait)
        calls, finish, usage = {}, "", {}
        r.encoding = "utf-8"
        for raw in r.iter_lines(decode_unicode=True):
            if not raw or not raw.startswith("data:"):
                continue
            data = raw[5:].strip()
            if data == "[DONE]":
                break
            try:
                chunk = json.loads(data)
            except json.JSONDecodeError:
                continue
            if "error" in chunk:
                err = chunk["error"] if isinstance(chunk["error"], dict) else {"message": str(chunk["error"])}
                if err.get("code") == "tool_use_failed":
                    raise ToolUseFailed(err.get("message", ""), err.get("failed_generation", ""))
                raise LLMError(err.get("message", "erro no stream"))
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
        url = f"{self.base_url}/models/{self.model}:streamGenerateContent?alt=sse&key={self.api_key}"
        r = self._retry("POST", url, headers={"Content-Type": "application/json"},
                        json_body=payload, stream=True, on_wait=on_wait)
        calls, finish, usage, n = {}, "", {}, 0
        r.encoding = "utf-8"
        for raw in r.iter_lines(decode_unicode=True):
            if not raw or not raw.startswith("data:"):
                continue
            try:
                chunk = json.loads(raw[5:].strip())
            except json.JSONDecodeError:
                continue
            um = chunk.get("usageMetadata") or {}
            if um:
                usage = {"prompt_tokens": um.get("promptTokenCount", 0),
                         "completion_tokens": um.get("candidatesTokenCount", 0)}
            for cand in chunk.get("candidates", []):
                for part in (cand.get("content") or {}).get("parts", []):
                    if "text" in part:
                        yield StreamEvent("text", text=part["text"])
                    if "functionCall" in part:
                        fc = part["functionCall"]
                        calls[n] = {"id": f"call_{int(time.time()*1000)}_{n}", "type": "function",
                                    "function": {"name": fc.get("name", ""),
                                                 "arguments": json.dumps(fc.get("args", {}), ensure_ascii=False)}}
                        n += 1
                if cand.get("finishReason"):
                    finish = cand["finishReason"]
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
                continue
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
                raise LLMError((ev.get("error") or {}).get("message", "erro no stream"))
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

    def __init__(self, providers: list[Provider], autofailover: bool = True):
        if not providers:
            raise LLMError("nenhum provedor configurado. Use /addkey para cadastrar uma chave.")
        self.providers = providers            # uma entrada por CONTA (chave), na ordem de prioridade
        self.primary = providers[0]           # provedor principal (1º da prioridade)
        self.active = providers[0]
        self.autofailover = autofailover
        self.down: dict[str, str] = {}        # circuit ABERTO (sessão): chave/cota inválida — por conta
        self.cooldown: dict[str, float] = {}  # pausa curta após falha transitória — por conta

    def set_active(self, account_id: str) -> bool:
        for p in self.providers:
            if p.account_id == account_id or p.name == account_id:
                self.active = p
                return True
        return False

    def status(self) -> list[dict]:
        now = time.time()
        return [{"conta": p.account_id, "provider": p.name, "model": p.model,
                 "principal": p is self.primary, "ativo": p is self.active,
                 "estado": ("desativado: " + self.down[p.account_id]) if p.account_id in self.down
                 else ("em pausa" if self.cooldown.get(p.account_id, 0) > now else "ok")}
                for p in self.providers]

    def health(self) -> list[dict]:
        """Revalida cada conta (lista modelos). Reativa quem voltou; marca quem caiu."""
        out = []
        for p in self.providers:
            try:
                n = len(p.list_models())
                self.down.pop(p.account_id, None)
                self.cooldown.pop(p.account_id, None)
                out.append({"conta": p.account_id, "ok": True, "modelos": n})
            except AuthError as e:
                self.down[p.account_id] = str(e)
                out.append({"conta": p.account_id, "ok": False, "motivo": "chave inválida"})
            except LLMError as e:
                out.append({"conta": p.account_id, "ok": False, "motivo": str(e)[:60]})
        return out

    def _chain(self):
        # autofailover desligado: usa só a conta ativa
        if not self.autofailover:
            return [self.active] if self.active.account_id not in self.down else []
        now = time.time()
        usable = [p for p in self.providers if p.account_id not in self.down]
        if not usable:
            return []
        ready = [p for p in usable if self.cooldown.get(p.account_id, 0) <= now]
        pool = ready or usable  # se todas em pausa, tenta assim mesmo
        # ordem: conta ativa, depois a principal (retorno ao principal quando sã), depois o resto
        pool.sort(key=lambda p: (p is not self.active, p is not self.primary))
        return pool

    def stream_chat(self, messages, tools=None, temperature=0.3, max_tokens=4096, on_wait=None):
        """Tenta a conta ativa; em erro de servidor/rede/modelo, cai para as próximas contas
        (mesmo provedor com outra chave, ou outro provedor). Chave inválida/cota esgotada abre
        o circuito daquela conta na sessão. tool_use_failed e contexto sobem para o agente.
        O contexto (mensagens/resultados) é o mesmo objeto, então a tarefa continua de onde parou."""
        chain = self._chain()
        if not chain:
            raise AllProvidersFailed("todas as contas estão indisponíveis nesta sessão — "
                                     + " | ".join(f"{k}: {v}" for k, v in self.down.items()))
        errs = []
        for i, prov in enumerate(chain):
            try:
                yield from prov.stream_chat(messages, tools, temperature, max_tokens, on_wait)
                self.cooldown.pop(prov.account_id, None)
                return
            except (ToolUseFailed, ContextTooLarge):
                raise
            except (AuthError, QuotaExceeded) as e:
                self.down[prov.account_id] = str(e)   # circuit breaker por conta
                errs.append(f"{prov.account_id}: {e}")
                if on_wait and i + 1 < len(chain):
                    on_wait(0, f"{prov.label} indisponível; trocando de conta (contexto preservado)")
                continue
            except LLMError as e:
                self.cooldown[prov.account_id] = time.time() + 120
                errs.append(f"{prov.account_id}: {e}")
                if on_wait and i + 1 < len(chain):
                    on_wait(0, f"{prov.label} falhou; tentando {chain[i+1].label}")
                continue
        raise AllProvidersFailed("todas as contas falharam — " + " | ".join(errs[-4:]))
