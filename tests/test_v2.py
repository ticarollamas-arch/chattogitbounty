"""Testes da 2.0 que rodam sem rich/prompt_toolkit (só stdlib + requests).

Cobrem: config multi-provedor e migração, conversões e streaming dos provedores
(servidor SSE falso), catálogo, discovery, runner (modos/escopo/root), escopo
privado, SOC e relatório.
"""
from __future__ import annotations

import json
import os
import tempfile
import threading
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path

import pytest

os.environ.setdefault("CTGB_HOME", tempfile.mkdtemp())

from chattogitbounty import catalog, discovery, providers, runner  # noqa: E402
from chattogitbounty import scope as scopemod  # noqa: E402
from chattogitbounty.config import Config  # noqa: E402


# --------------------------------------------------------------- config
def _reload_config(home):
    import importlib
    os.environ["CTGB_HOME"] = str(home)
    from chattogitbounty import config as C
    return importlib.reload(C)


def test_config_migracao_v1(tmp_path):
    (tmp_path / "config.json").write_text(json.dumps(
        {"groq_api_key": "gk", "model": "openai/gpt-oss-120b", "mode": "auto"}))
    cfg = _reload_config(tmp_path).Config.load()
    assert cfg.provider_key("groq") == "gk"
    assert cfg.provider_model("groq") == "llama-3.3-70b-versatile"   # modelo pesado migrado
    assert cfg.mode == "auto"
    assert cfg.configured_providers() == ["groq"]


def test_config_env_e_ordem(tmp_path, monkeypatch):
    monkeypatch.setenv("GEMINI_API_KEY", "gm")
    monkeypatch.setenv("ANTHROPIC_API_KEY", "an")
    cfg = _reload_config(tmp_path).Config.load()
    cfg.active_provider = "anthropic"
    conf = cfg.configured_providers()
    assert conf[0] == "anthropic" and set(conf) == {"anthropic", "gemini"}


# --------------------------------------------------------------- provedores
def test_conversao_anthropic_e_gemini():
    msgs = [{"role": "system", "content": "sys"},
            {"role": "user", "content": "oi"},
            {"role": "assistant", "content": "", "tool_calls": [
                {"id": "c1", "type": "function",
                 "function": {"name": "run_security_tool", "arguments": '{"name":"nmap"}'}}]},
            {"role": "tool", "tool_call_id": "c1", "name": "run_security_tool", "content": "saida"}]
    tools = [{"type": "function", "function": {"name": "run_security_tool", "description": "d",
              "parameters": {"type": "object", "properties": {}}}}]
    sysx, conv, at = providers.to_anthropic(msgs, tools)
    assert sysx == "sys" and at[0]["name"] == "run_security_tool"
    assert conv[1]["content"][0]["type"] == "tool_use"
    assert conv[2]["content"][0]["type"] == "tool_result"
    si, contents, gt = providers.to_gemini(msgs, tools)
    assert si and gt[0]["function_declarations"][0]["name"] == "run_security_tool"
    assert "functionCall" in contents[1]["parts"][-1]
    assert "functionResponse" in contents[2]["parts"][0]


class _SSE(BaseHTTPRequestHandler):
    def log_message(self, *a):
        pass

    def do_GET(self):
        self._json({"data": [{"id": "llama-3.3-70b-versatile"}]})

    def _json(self, obj):
        b = json.dumps(obj).encode()
        self.send_response(200)
        self.send_header("content-type", "application/json")
        self.end_headers()
        self.wfile.write(b)

    def do_POST(self):
        self.rfile.read(int(self.headers.get("content-length", 0)))
        chunks = [
            {"choices": [{"delta": {"content": "oi"}, "finish_reason": None}]},
            {"choices": [{"delta": {"tool_calls": [
                {"index": 0, "id": "c1", "type": "function",
                 "function": {"name": "run_security_tool", "arguments": '{"name":'}}]},
                "finish_reason": None}]},
            {"choices": [{"delta": {"tool_calls": [
                {"index": 0, "function": {"arguments": '"nmap"}'}}]}, "finish_reason": "tool_calls"}]},
        ]
        self.send_response(200)
        self.send_header("content-type", "text/event-stream")
        self.end_headers()
        for c in chunks:
            self.wfile.write(f"data: {json.dumps(c)}\n\n".encode())
        self.wfile.write(b"data: [DONE]\n\n")


@pytest.fixture()
def sse_server():
    srv = HTTPServer(("127.0.0.1", 0), _SSE)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    yield f"http://127.0.0.1:{srv.server_port}"
    srv.shutdown()


def test_streaming_openai_normalizado(sse_server):
    prov = providers.Provider("groq", "k", base_url=sse_server)
    assert "llama-3.3-70b-versatile" in prov.list_models()
    evs = list(prov.stream_chat([{"role": "user", "content": "x"}],
                                tools=[{"type": "function", "function": {"name": "run_security_tool",
                                        "parameters": {}}}]))
    texto = "".join(e.text for e in evs if e.kind == "text")
    calls = [e for e in evs if e.kind == "tool_calls"]
    assert texto == "oi"
    assert calls and calls[0].tool_calls[0]["function"]["name"] == "run_security_tool"
    assert json.loads(calls[0].tool_calls[0]["function"]["arguments"]) == {"name": "nmap"}


def test_router_fallback():
    class Boom(providers.Provider):
        def stream_chat(self, *a, **k):
            raise providers.LLMError("500 caiu")
            yield  # noqa

    class Ok(providers.Provider):
        def stream_chat(self, *a, **k):
            yield providers.StreamEvent("text", text="ok")

    r = providers.Router([Boom("groq", "k"), Ok("openai", "k")])
    with pytest.raises(providers.LLMError):
        list(r.stream_chat([], None))
    assert r.set_active("openai")
    assert "".join(e.text for e in r.stream_chat([], None)) == "ok"


# --------------------------------------------------------------- catálogo/discovery
def test_catalogo_extensivel():
    assert len(catalog.names()) > 60
    assert catalog.get("vol").name == "volatility3"      # alias
    catalog.register(catalog.ToolSpec("minha_tool", "web", "active", "x", "pkg", needs_scope=True))
    assert catalog.get("minha_tool").needs_scope


def test_discovery_reais():
    inst = discovery.installed_names()
    assert "git" in inst or "file" in inst
    assert discovery.probe_version("git")
    assert discovery.missing("ferramenta_inexistente_xyz")


# --------------------------------------------------------------- escopo
def test_escopo_privado():
    assert scopemod.is_private("10.0.0.5") and scopemod.is_private("localhost")
    assert not scopemod.is_private("8.8.8.8")


# --------------------------------------------------------------- runner
def _scope(in_scope):
    s = scopemod.Scope.__new__(scopemod.Scope)
    s.data = {"in_scope": in_scope, "out_of_scope": [], "rate_limit_per_sec": 2}
    s.path = Path("/tmp/x"); s._last = 0.0
    return s


def test_runner_modo_e_escopo():
    # ferramenta de leitura instalada executa (o binário precisa existir no host)
    if not discovery.which("file"):
        pytest.skip("binário 'file' ausente neste ambiente")
    r = runner.run_tool("file", ["/bin/ls"], mode="ask")
    assert r.ok and "ELF" in r.output
    # plan não executa nível local
    assert runner.run_tool("gdb", ["--version"], mode="plan").blocked
    # não instalada → sugere pacote
    assert "apt-get install" in runner.run_tool("nuclei", ["-u", "x"], mode="auto",
                                                scope=_scope(["x"]), target="x").blocked
    # lab recusa alvo público
    assert runner.run_tool("nmap", ["x"], mode="lab", target="8.8.8.8").blocked


def test_runner_confirmacao(monkeypatch):
    # força não-root para testar o fluxo de confirmação com uma ferramenta local instalada
    monkeypatch.setattr(os, "geteuid", lambda: 1000, raising=False)
    import subprocess
    monkeypatch.setattr(discovery, "which", lambda name: "/mock/gdb")
    monkeypatch.setattr(subprocess, "run", lambda *a, **k: subprocess.CompletedProcess(a, 0, "GNU gdb (mock)", ""))
    chamadas = {"n": 0}
    r = runner.run_tool("gdb", ["--version"], mode="ask",
                        confirm=lambda t, d: (chamadas.__setitem__("n", chamadas["n"] + 1), True)[1])
    assert chamadas["n"] == 1 and r.ok and "GNU gdb" in r.output


# --------------------------------------------------------------- soc/report
def test_soc_integrity_e_report(tmp_path):
    os.environ["CTGB_HOME"] = str(tmp_path)
    import importlib
    from chattogitbounty import soc, report, config as C
    importlib.reload(C); importlib.reload(soc); importlib.reload(report)
    assert "base" in soc.integrity().lower()      # cria baseline
    assert "OK" in soc.integrity() or "Mudanças" in soc.integrity()
    case = report.new_case("ssrf teste")
    report.add_evidence(case, "nmap", "80/tcp open")
    rp = report.write_report(case, titulo="SSRF", severidade="alta", cwe="CWE-918",
                             ativos=["api.x.com"], passos=["a", "b"], poc="curl")
    assert Path(rp).exists() and "CWE-918" in Path(rp).read_text()
