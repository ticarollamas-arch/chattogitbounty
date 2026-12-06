"""Ferramentas de rede: busca, leitura de páginas e requisições a alvos em escopo."""
from __future__ import annotations

import html
import json
import re
from urllib.parse import parse_qs, unquote, urlparse

import requests

from . import ToolContext, tool

UA = "Mozilla/5.0 (X11; Linux x86_64) ChatToGitBounty/1.0"


def html_to_text(s: str) -> str:
    s = re.sub(r"(?is)<(script|style|noscript|svg)[^>]*>.*?</\1>", " ", s)
    s = re.sub(r"(?i)<br\s*/?>|</(p|div|h[1-6]|li|tr|section|article)>", "\n", s)
    s = re.sub(r"(?i)<li[^>]*>", "\n• ", s)
    s = re.sub(r"(?s)<[^>]+>", " ", s)
    s = html.unescape(s)
    s = re.sub(r"[ \t\r\f\v]+", " ", s)
    s = re.sub(r"\n\s*\n+", "\n\n", s)
    return s.strip()


@tool("web_search", "Pesquisa na web (DuckDuckGo) e retorna títulos, links e trechos.",
      {"properties": {"query": {"type": "string"}, "max_results": {"type": "integer"}},
       "required": ["query"]},
      risk="read", summary=lambda a: a.get("query", ""))
def web_search(ctx: ToolContext, query: str, max_results: int = 8) -> str:
    try:
        r = requests.post("https://html.duckduckgo.com/html/", data={"q": query},
                          headers={"User-Agent": UA}, timeout=25)
    except requests.RequestException as e:
        return f"ERRO na busca: {e}"
    blocks = re.findall(r'(?s)<a[^>]+class="result__a"[^>]+href="([^"]+)"[^>]*>(.*?)</a>.*?'
                        r'(?:class="result__snippet"[^>]*>(.*?)</a>)?', r.text)
    out = []
    for href, title, snip in blocks[: max(1, min(max_results, 15))]:
        if "uddg=" in href:
            q = parse_qs(urlparse(href).query).get("uddg", [href])[0]
            href = unquote(q)
        out.append(f"- {html_to_text(title)}\n  {href}\n  {html_to_text(snip or '')[:300]}")
    return "\n".join(out) or "(sem resultados — tente outra consulta)"


@tool("web_fetch", "Baixa uma página/documentação pública e devolve o texto (ou JSON/raw). "
      "Para LEITURA de docs, READMEs, CVEs, writeups. Não use contra alvos de teste: use http_request.",
      {"properties": {"url": {"type": "string"}, "raw": {"type": "boolean"}},
       "required": ["url"]},
      risk="read", summary=lambda a: a.get("url", ""))
def web_fetch(ctx: ToolContext, url: str, raw: bool = False) -> str:
    try:
        r = requests.get(url, headers={"User-Agent": UA}, timeout=30, allow_redirects=True)
    except requests.RequestException as e:
        return f"ERRO: {e}"
    ctype = r.headers.get("content-type", "")
    body = r.text
    if not raw and "html" in ctype:
        body = html_to_text(body)
    return f"[{r.status_code} · {ctype} · {r.url}]\n{body[:40000]}"


@tool("check_scope", "Verifica se um host/URL está no escopo autorizado do programa de bug bounty.",
      {"properties": {"target": {"type": "string"}}, "required": ["target"]},
      risk="read", summary=lambda a: a.get("target", ""))
def check_scope(ctx: ToolContext, target: str) -> str:
    ok, why = ctx.scope.check(target)
    return ("EM ESCOPO: " if ok else "BLOQUEADO: ") + why + "\n\n" + ctx.scope.summary()


@tool("http_request",
      "Faz uma requisição HTTP a um ALVO de teste (bug bounty). Só sai para hosts em escopo "
      "(.ctgb/scope.json); respeita o limite de taxa. Retorna status, headers e corpo.",
      {"properties": {
          "url": {"type": "string"},
          "method": {"type": "string", "description": "GET, POST, PUT, PATCH, DELETE, HEAD, OPTIONS"},
          "headers": {"type": "object"},
          "body": {"type": "string"},
          "follow_redirects": {"type": "boolean"}},
       "required": ["url"]},
      risk="network", summary=lambda a: f"{a.get('method','GET')} {a.get('url','')}")
def http_request(ctx: ToolContext, url: str, method: str = "GET", headers: dict | None = None,
                 body: str | None = None, follow_redirects: bool = False) -> str:
    ok, why = ctx.scope.check(url)
    if not ok:
        return (f"BLOQUEADO pelo escopo: {why}. Peça ao usuário para adicionar o alvo com "
                f"/scope add <host> se ele tiver autorização do programa.")
    if ctx.bounty is not None:
        permitido, por_que = ctx.bounty.record_request(method, url)
        if not permitido:
            return f"REPETIDA (dedupe da sessão): {por_que}"
        ctx.bounty.record_target(url)
    ctx.scope.throttle()
    try:
        r = requests.request(method.upper(), url, headers={"User-Agent": UA, **(headers or {})},
                             data=body.encode() if isinstance(body, str) else None,
                             timeout=30, allow_redirects=bool(follow_redirects))
    except requests.RequestException as e:
        return f"ERRO: {e}"
    hdrs = "\n".join(f"{k}: {v}" for k, v in r.headers.items())
    text = r.text[:20000]
    try:
        text = json.dumps(r.json(), indent=2, ensure_ascii=False)[:20000]
    except ValueError:
        pass
    return (f"{method.upper()} {url}\nHTTP {r.status_code} · {len(r.content)} bytes · "
            f"{r.elapsed.total_seconds():.2f}s\n{hdrs}\n\n{text}")
