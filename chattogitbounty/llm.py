"""Cliente da API do Groq (compatível com OpenAI) com streaming e tool calling.

- Streaming SSE com acúmulo de tool_calls por índice.
- Retentativas com backoff em 429/5xx, respeitando Retry-After.
- Erro `tool_use_failed` (modelo gerou chamada malformada) vira exceção
  própria para o agente corrigir e tentar de novo.
"""
from __future__ import annotations

import json
import random
import time
from dataclasses import dataclass, field
from typing import Iterator

import requests

GROQ_BASE_URL = "https://api.groq.com/openai/v1"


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


@dataclass
class StreamEvent:
    kind: str                     # text | reasoning | tool_calls | usage | done
    text: str = ""
    tool_calls: list = field(default_factory=list)
    usage: dict = field(default_factory=dict)
    finish_reason: str = ""


class GroqClient:
    def __init__(self, api_key: str, model: str, base_url: str = GROQ_BASE_URL,
                 timeout: float = 120.0, max_retries: int = 4):
        self.api_key = api_key
        self.model = model
        self.base_url = base_url.rstrip("/")
        self.timeout = timeout
        self.max_retries = max_retries
        self.session = requests.Session()

    # ------------------------------------------------------------------
    def _headers(self) -> dict:
        return {
            "Authorization": f"Bearer {self.api_key}",
            "Content-Type": "application/json",
            "User-Agent": "ChatToGitBounty/1.0",
        }

    def list_models(self) -> list[str]:
        r = self.session.get(f"{self.base_url}/models", headers=self._headers(), timeout=30)
        if r.status_code == 401:
            raise AuthError("Chave do Groq inválida (401).")
        r.raise_for_status()
        ids = [m.get("id", "") for m in r.json().get("data", [])]
        return sorted(i for i in ids if i)

    def _post_with_retry(self, payload: dict, on_wait=None) -> requests.Response:
        delay = 2.0
        last = ""
        for attempt in range(self.max_retries + 1):
            try:
                r = self.session.post(
                    f"{self.base_url}/chat/completions",
                    headers=self._headers(), json=payload,
                    stream=True, timeout=(15, self.timeout),
                )
            except requests.RequestException as e:
                last = f"rede: {e}"
                if attempt == self.max_retries:
                    break
                wait = delay + random.random()
                if on_wait:
                    on_wait(wait, last)
                time.sleep(wait)
                delay = min(delay * 2, 20)
                continue

            if r.status_code == 200:
                return r
            body = r.text[:4000]
            if r.status_code == 401:
                raise AuthError("Chave do Groq inválida ou expirada (401). Use /key para trocar.")
            if r.status_code == 400:
                err = _parse_error(body)
                if err.get("code") == "tool_use_failed":
                    raise ToolUseFailed(err.get("message", "tool_use_failed"),
                                        err.get("failed_generation", ""))
                if "context" in body.lower() and ("length" in body.lower() or "too large" in body.lower()):
                    raise ContextTooLarge(err.get("message", body))
                raise LLMError(f"400: {err.get('message', body)}")
            if r.status_code == 413:
                raise ContextTooLarge(_parse_error(body).get("message", body))
            if r.status_code in (429, 500, 502, 503, 504):
                last = f"{r.status_code}: {_parse_error(body).get('message', body)[:200]}"
                if attempt == self.max_retries:
                    break
                ra = r.headers.get("retry-after")
                try:
                    wait = float(ra) if ra else delay
                except ValueError:
                    wait = delay
                wait = min(wait, 25) + random.random()
                if on_wait:
                    on_wait(wait, last)
                time.sleep(wait)
                delay = min(delay * 2, 20)
                continue
            raise LLMError(f"{r.status_code}: {_parse_error(body).get('message', body)}")
        raise LLMError(f"Falhou após {self.max_retries} tentativas ({last}).")

    def stream_chat(self, messages: list[dict], tools: list[dict] | None = None,
                    temperature: float = 0.3, max_tokens: int = 8192,
                    on_wait=None) -> Iterator[StreamEvent]:
        payload: dict = {
            "model": self.model,
            "messages": messages,
            "temperature": temperature,
            "max_completion_tokens": max_tokens,
            "stream": True,
        }
        if tools:
            payload["tools"] = tools
            payload["tool_choice"] = "auto"
            payload["parallel_tool_calls"] = True
        r = self._post_with_retry(payload, on_wait=on_wait)

        calls: dict[int, dict] = {}
        finish = ""
        usage: dict = {}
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
            xg = chunk.get("x_groq") or {}
            if xg.get("usage"):
                usage = xg["usage"]
            if chunk.get("usage"):
                usage = chunk["usage"]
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
                    if fn.get("name"):
                        slot["function"]["name"] += fn["name"]
                    if fn.get("arguments"):
                        slot["function"]["arguments"] += fn["arguments"]
                if choice.get("finish_reason"):
                    finish = choice["finish_reason"]
        if calls:
            ordered = [calls[i] for i in sorted(calls)]
            for n, c in enumerate(ordered):
                if not c["id"]:
                    c["id"] = f"call_{int(time.time()*1000)}_{n}"
            yield StreamEvent("tool_calls", tool_calls=ordered)
        if usage:
            yield StreamEvent("usage", usage=usage)
        yield StreamEvent("done", finish_reason=finish)

    def complete(self, messages: list[dict], temperature: float = 0.2, max_tokens: int = 4096) -> str:
        """Chamada simples sem ferramentas (usada para compactar contexto e gerar prompts)."""
        out = []
        for ev in self.stream_chat(messages, None, temperature, max_tokens):
            if ev.kind == "text":
                out.append(ev.text)
        return "".join(out)


def _parse_error(body: str) -> dict:
    try:
        j = json.loads(body)
        e = j.get("error", j)
        return e if isinstance(e, dict) else {"message": str(e)}
    except (json.JSONDecodeError, AttributeError):
        return {"message": body}
