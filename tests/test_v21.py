"""Testes da 2.1 (sem rich/rede real): erros de API, tokens, permissão, diagnóstico, checkpoints."""
from __future__ import annotations

import json
import os
import tempfile
import threading
from http.server import BaseHTTPRequestHandler, HTTPServer

import pytest

os.environ.setdefault("CTGB_HOME", tempfile.mkdtemp())

from chattogitbounty import (  # noqa: E402
    catalog, checkpoints, confirm, providers, runner, sysdiag, tokens,
)


# --------------------------------------------------------------- permissão sim/não
@pytest.mark.parametrize("ans,exp", [
    ("sim", "yes"), ("s", "yes"), ("SIM", "yes"), ("  Sim ", "yes"), ("y", "yes"), ("yes", "yes"),
    ("não", "no"), ("nao", "no"), ("NÃO", "no"), ("n", "no"), ("no", "no"),
    ("", "other"), ("use -X", "other"), ("talvez", "other"),
])
def test_verdict(ans, exp):
    assert confirm.verdict(ans) == exp


# --------------------------------------------------------------- servidor de erros
class _ErrHandler(BaseHTTPRequestHandler):
    mode = "429_quota"

    def log_message(self, *a):
        pass

    def do_POST(self):
        self.rfile.read(int(self.headers.get("content-length", 0)))
        m = _ErrHandler.mode
        if m == "429_quota":
            self._send(429, {"error": {"message": "You exceeded your current quota", "code": "insufficient_quota"}})
        elif m == "429_rate":
            self.send_response(429); self.send_header("retry-after", "0"); self.end_headers()
            self.wfile.write(b'{"error":{"message":"rate limit, try again"}}')
        elif m == "413":
            self._send(413, {"error": {"message": "request too large"}})
        elif m == "400_tool":
            self._send(400, {"error": {"code": "tool_use_failed", "message": "failed to parse tool call",
                                       "failed_generation": "<bad>"}})
        elif m == "400_ctx":
            self._send(400, {"error": {"message": "context length exceeded maximum tokens"}})

    def _send(self, code, obj):
        b = json.dumps(obj).encode()
        self.send_response(code); self.send_header("content-type", "application/json"); self.end_headers()
        self.wfile.write(b)


@pytest.fixture()
def errserver():
    srv = HTTPServer(("127.0.0.1", 0), _ErrHandler)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    yield srv, f"http://127.0.0.1:{srv.server_port}"
    srv.shutdown()


def _prov(base):
    return providers.Provider("groq", "k", base_url=base, max_retries=1)


def test_429_quota_vira_quotaexceeded(errserver):
    srv, base = errserver
    _ErrHandler.mode = "429_quota"
    with pytest.raises(providers.QuotaExceeded):
        list(_prov(base).stream_chat([{"role": "user", "content": "x"}]))


def test_429_rate_limit_retenta_e_falha_sem_loop(errserver):
    srv, base = errserver
    _ErrHandler.mode = "429_rate"
    # rate limit comum: tenta de novo e, esgotando, erra (não vira Quota, não roda infinito)
    with pytest.raises(providers.LLMError) as e:
        list(_prov(base).stream_chat([{"role": "user", "content": "x"}]))
    assert not isinstance(e.value, providers.QuotaExceeded)


def test_413_context_too_large(errserver):
    srv, base = errserver
    _ErrHandler.mode = "413"
    with pytest.raises(providers.ContextTooLarge):
        list(_prov(base).stream_chat([{"role": "user", "content": "x"}]))


def test_400_tool_use_failed(errserver):
    srv, base = errserver
    _ErrHandler.mode = "400_tool"
    with pytest.raises(providers.ToolUseFailed):
        list(_prov(base).stream_chat([{"role": "user", "content": "x"}]))


def test_400_context(errserver):
    srv, base = errserver
    _ErrHandler.mode = "400_ctx"
    with pytest.raises(providers.ContextTooLarge):
        list(_prov(base).stream_chat([{"role": "user", "content": "x"}]))


def test_internet_indisponivel_nao_trava():
    # porta fechada → erro de conexão; retenta e desiste (sem loop infinito)
    p = providers.Provider("groq", "k", base_url="http://127.0.0.1:1", max_retries=1)
    with pytest.raises(providers.LLMError):
        list(p.stream_chat([{"role": "user", "content": "x"}]))


def test_circuit_breaker_quota_abre_e_cai_para_proximo():
    class Q(providers.Provider):
        def stream_chat(self, *a, **k):
            raise providers.QuotaExceeded("groq: cota"); yield  # noqa

    class Ok(providers.Provider):
        def stream_chat(self, *a, **k):
            yield providers.StreamEvent("text", text="ok")

    r = providers.Router([Q("groq", "k"), Ok("openai", "k")])
    assert "".join(e.text for e in r.stream_chat([], None)) == "ok"
    assert "groq" in r.down
    with pytest.raises(providers.AllProvidersFailed):
        list(providers.Router([Q("groq", "k")]).stream_chat([], None))


# --------------------------------------------------------------- tokens
def test_token_budget_e_trim():
    assert tokens.cap_for("openai/gpt-oss-20b") == 8192
    assert tokens.cap_for("llama-3.3-70b-versatile") == 128000
    assert tokens.budget("openai/gpt-oss-20b", 30000) < 30000
    msgs = [{"role": "tool", "content": "A" * 6000}, {"role": "tool", "content": "A" * 6000},
            {"role": "user", "content": "oi"}]
    assert tokens.dedupe_tool_outputs(msgs) == 1
    big = [{"role": "tool", "content": "Z" * 9000}, {"role": "assistant", "content": "fim"}]
    tokens.trim_tool_outputs(big, 300, keep_last=1)
    assert tokens.estimate(big) < 800


# --------------------------------------------------------------- runner timeout + ferramenta ausente
def test_runner_timeout():
    # o runner tem piso de 5s; sleep 9 com timeout 5 deve estourar e não virar processo órfão
    catalog.register(catalog.ToolSpec("sleep", "system", "read", "pausa", "coreutils"))
    r = runner.run_tool("sleep", ["9"], mode="ask", timeout=5)
    assert "TIMEOUT" in r.output and not r.ok and r.exit == 124


def test_runner_ferramenta_ausente_nao_pede_sudo():
    r = runner.run_tool("ufw", ["status"], mode="ask")
    # ufw não instalado neste ambiente → sugere pacote, não tenta sudo às cegas
    assert "não está instalada" in r.blocked and "apt-get install" in r.blocked


# --------------------------------------------------------------- diagnóstico determinístico
def test_diagnose_coerente():
    f = sysdiag.facts()
    if "ram_total_mb" in f:   # ambiente Linux com /proc
        assert f["ram_usada_mb"] + f["ram_disponivel_mb"] == f["ram_total_mb"]
    assert "Diagnóstico" in sysdiag.report()


# --------------------------------------------------------------- checkpoints
def test_checkpoints(tmp_path, monkeypatch):
    import importlib
    monkeypatch.setenv("CTGB_HOME", str(tmp_path))
    from chattogitbounty import config as C
    importlib.reload(C)
    cp_mod = importlib.reload(checkpoints)
    cp = cp_mod.new("recon do alvo", "sess")
    cp_mod.record_tool(cp, "nmap")
    cp_mod.finish(cp, "concluída")
    rows = cp_mod.listing()
    assert rows and rows[0]["estado"] == "concluída" and len(rows[0]["ferramentas"]) == 1
