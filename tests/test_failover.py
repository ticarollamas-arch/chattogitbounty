"""Multi-API Failover: 1ª conta (cota) e 2ª (erro de servidor) falham; a 3ª continua
a tarefa usando o MESMO contexto (mensagens/resultados preservados)."""
from __future__ import annotations

import json
import os
import tempfile
import threading
from http.server import BaseHTTPRequestHandler, HTTPServer

import pytest

os.environ.setdefault("CTGB_HOME", tempfile.mkdtemp())

from chattogitbounty import providers as P  # noqa: E402
from chattogitbounty.config import Config  # noqa: E402


def _server(behavior):
    class H(BaseHTTPRequestHandler):
        def log_message(self, *a):
            pass

        def do_GET(self):  # list_models
            self.send_response(200); self.send_header("content-type", "application/json"); self.end_headers()
            self.wfile.write(json.dumps({"data": [{"id": "llama-3.3-70b-versatile"}]}).encode())

        def do_POST(self):
            self.rfile.read(int(self.headers.get("content-length", 0)))
            behavior(self)
    srv = HTTPServer(("127.0.0.1", 0), H)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    return srv, f"http://127.0.0.1:{srv.server_port}"


def _quota(h):
    b = json.dumps({"error": {"message": "quota", "code": "insufficient_quota"}}).encode()
    h.send_response(429); h.send_header("content-type", "application/json"); h.end_headers(); h.wfile.write(b)


def _boom(h):
    h.send_response(503); h.end_headers(); h.wfile.write(b'{"error":{"message":"indisponivel"}}')


def _ok(h):
    h.send_response(200); h.send_header("content-type", "text/event-stream"); h.end_headers()
    for c in [{"choices": [{"delta": {"content": "tarefa concluida pela 3a conta"}, "finish_reason": "stop"}]}]:
        h.wfile.write(f"data: {json.dumps(c)}\n\n".encode())
    h.wfile.write(b"data: [DONE]\n\n")


def test_failover_3_contas_preserva_contexto():
    s1, u1 = _server(_quota)
    s2, u2 = _server(_boom)
    s3, u3 = _server(_ok)
    try:
        a1 = P.Provider("groq", "k1", base_url=u1, max_retries=1, account_id="groq#1")
        a2 = P.Provider("gemini", "k2", base_url=u2, max_retries=1, account_id="openai#1")
        a3 = P.Provider("openai", "k3", base_url=u3, max_retries=1, account_id="openai#2")
        # força openai-compat em todas (servidor fala o protocolo OpenAI)
        a2.kind = a2.kind if a2.kind == "openai" else "openai"
        r = P.Router([a1, a2, a3])
        # contexto já com um resultado de ferramenta anterior (checkpoint)
        messages = [{"role": "user", "content": "faça recon"},
                    {"role": "assistant", "content": "", "tool_calls": [
                        {"id": "c1", "type": "function", "function": {"name": "discover_tools", "arguments": "{}"}}]},
                    {"role": "tool", "tool_call_id": "c1", "name": "discover_tools", "content": "nmap, nuclei"}]
        snapshot = json.dumps(messages)
        out = "".join(e.text for e in r.stream_chat(messages, None) if e.kind == "text")
        assert out == "tarefa concluida pela 3a conta"
        assert "groq#1" in r.down                    # cota → circuit aberto
        assert "openai#1" in r.cooldown              # erro de servidor → pausa
        assert json.dumps(messages) == snapshot      # contexto/resultados preservados
    finally:
        s1.shutdown(); s2.shutdown(); s3.shutdown()


def test_autofailover_off_nao_troca():
    s1, u1 = _server(_quota)
    s3, u3 = _server(_ok)
    try:
        a1 = P.Provider("groq", "k1", base_url=u1, max_retries=1, account_id="groq#1")
        a3 = P.Provider("openai", "k3", base_url=u3, max_retries=1, account_id="openai#1")
        r = P.Router([a1, a3], autofailover=False)
        with pytest.raises(P.AllProvidersFailed):
            list(r.stream_chat([{"role": "user", "content": "x"}], None))
    finally:
        s1.shutdown(); s3.shutdown()


def test_config_tres_contas_e_router():
    cfg = Config()
    cfg.add_key("groq", "gk_aaaaaaaa")
    cfg.add_key("groq", "gk_bbbbbbbb")
    cfg.add_key("gemini", "gm_cccccccc")
    assert len(cfg.accounts()) == 3
    r = cfg.build_router()
    assert len(r.providers) == 3
    assert sum(1 for p in r.providers if p.name == "groq") == 2   # 2 chaves do mesmo provedor
