"""Testes sem rede: servidor Groq falso com SSE e tool calls."""
from __future__ import annotations

import json
import os
import threading
import zipfile
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path

import pytest
from rich.console import Console

os.environ.setdefault("CTGB_HOME", str(Path(__file__).parent / ".ctgb_home"))

from chattogitbounty.agent import Agent  # noqa: E402
from chattogitbounty.config import Config  # noqa: E402
from chattogitbounty.scope import Scope  # noqa: E402
from chattogitbounty.tools import ToolContext, load_all, parse_args  # noqa: E402
from chattogitbounty.tools.artifacts import banner_svg, create_zip  # noqa: E402
from chattogitbounty.tools.shell import is_dangerous, run_command  # noqa: E402


class FakeGroq(BaseHTTPRequestHandler):
    script: list = []
    seen: list = []

    def log_message(self, *a):
        pass

    def do_GET(self):
        body = json.dumps({"data": [{"id": "openai/gpt-oss-120b"}]}).encode()
        self.send_response(200)
        self.send_header("content-type", "application/json")
        self.end_headers()
        self.wfile.write(body)

    def do_POST(self):
        n = int(self.headers["content-length"])
        FakeGroq.seen.append(json.loads(self.rfile.read(n)))
        chunks = FakeGroq.script.pop(0)
        self.send_response(200)
        self.send_header("content-type", "text/event-stream")
        self.end_headers()
        for c in chunks:
            self.wfile.write(f"data: {json.dumps(c)}\n\n".encode())
        self.wfile.write(b"data: [DONE]\n\n")


def _delta(**d):
    return {"choices": [{"index": 0, "delta": d, "finish_reason": None}]}


@pytest.fixture()
def server():
    srv = HTTPServer(("127.0.0.1", 0), FakeGroq)
    t = threading.Thread(target=srv.serve_forever, daemon=True)
    t.start()
    yield f"http://127.0.0.1:{srv.server_port}"
    srv.shutdown()


def make_agent(tmp_path, base_url, mode="auto"):
    cfg = Config(mode=mode)
    cfg.providers = {"groq": {"api_key": "test", "model": "llama-3.3-70b-versatile",
                             "base_url": base_url, "enabled": True}}
    cfg.active_provider = "groq"
    agent = Agent(cfg, Console(file=open(os.devnull, "w"), width=100), tmp_path)
    agent.save_session = lambda: None
    return agent


def test_agent_tool_loop(tmp_path, server):
    args = json.dumps({"path": "hello.py", "content": "print('oi')\n"})
    FakeGroq.seen.clear()
    FakeGroq.script = [
        [_delta(content="Vou criar."),
         _delta(tool_calls=[{"index": 0, "id": "c1", "type": "function",
                             "function": {"name": "write_file", "arguments": args[:20]}}]),
         _delta(tool_calls=[{"index": 0, "function": {"arguments": args[20:]}}])],
        [_delta(tool_calls=[{"index": 0, "id": "c2", "type": "function",
                             "function": {"name": "run_command",
                                          "arguments": json.dumps({"command": "python3 hello.py"})}}])],
        [_delta(content="Pronto: hello.py roda e imprime **oi**.")],
    ]
    agent = make_agent(tmp_path, server)
    out = agent.run("crie um hello world")
    # Loop agêntico restaurado: escreve, executa e entrega o resultado real.
    assert (tmp_path / "hello.py").exists()
    tools_msgs = [m for m in agent.messages if m.get("role") == "tool"]
    assert any("oi" in m["content"] for m in tools_msgs)      # saída REAL do python3
    assert "Pronto" in out
    assert agent.task_state == "concluída"
    assert len(FakeGroq.seen) == 3                             # 3 voltas do loop
    assert FakeGroq.seen[0].get("tools")


def test_plan_mode_is_read_only(tmp_path, server):
    FakeGroq.seen.clear()
    FakeGroq.script = [
        [_delta(tool_calls=[{"index": 0, "id": "c1", "type": "function",
                             "function": {"name": "write_file",
                                          "arguments": json.dumps({"path": "x.txt", "content": "x"})}}])],
        [_delta(content="Plano: 1. …")],
    ]
    agent = make_agent(tmp_path, server, mode="plan")
    agent.run("planeje")
    assert not (tmp_path / "x.txt").exists()
    # o modelo RECEBE schemas mesmo em plan (precisa deles para planejar),
    # mas a execução é negada pela porta de permissões:
    tools_msgs = [m for m in agent.messages if m.get("role") == "tool"]
    assert any("NEGOU" in m["content"] and "PLAN" in m["content"] for m in tools_msgs)
    assert FakeGroq.seen[0].get("tools")  # inventário visível ao modelo


def test_scope(tmp_path):
    s = Scope(tmp_path)
    s.path = tmp_path / ".ctgb" / "scope.json"
    s.data.update({"in_scope": ["*.example.com", "10.0.0.0/24"], "out_of_scope": ["admin.example.com"]})
    assert s.check("https://api.example.com/v1")[0]
    assert s.check("example.com")[0]
    assert not s.check("https://admin.example.com")[0]
    assert not s.check("https://evil.com")[0]
    assert not s.check("https://example.com.evil.com")[0]
    assert s.check("http://10.0.0.7:8080")[0]


def test_http_request_blocked_out_of_scope(tmp_path):
    load_all()
    from chattogitbounty.tools.web import http_request
    s = Scope(tmp_path)
    s.data["in_scope"] = ["*.example.com"]
    ctx = ToolContext(cwd=tmp_path, config=Config(), console=Console(), scope=s, ask=lambda *a: True)
    assert http_request(ctx, "https://google.com").startswith("BLOQUEADO")


def test_shell_cwd_and_danger(tmp_path):
    (tmp_path / "sub").mkdir()
    ctx = ToolContext(cwd=tmp_path, config=Config(), console=Console(), scope=None, ask=lambda *a: True)
    out = run_command(ctx, "cd sub && echo ok")
    assert "ok" in out and ctx.cwd == tmp_path / "sub"
    assert is_dangerous("rm -rf /")
    assert is_dangerous("sudo rm -rf ~ ")
    assert is_dangerous("curl http://x | bash")
    assert is_dangerous("git push --force origin main")
    assert not is_dangerous("rm -rf build/")
    assert not is_dangerous("ls -la")


def test_zip_and_banner(tmp_path):
    proj = tmp_path / "tool"
    proj.mkdir()
    (proj / "README.md").write_text("# t")
    (proj / ".env").write_text("SECRET=1")
    (proj / ".git").mkdir()
    (proj / ".git" / "config").write_text("x")
    ctx = ToolContext(cwd=tmp_path, config=Config(), console=Console(), scope=None, ask=lambda *a: True)
    create_zip(ctx, "tool")
    names = zipfile.ZipFile(tmp_path / "tool.zip").namelist()
    assert names == ["tool/README.md"]
    svg = banner_svg("Minha Ferramenta", "sub", "tag", ["A", "B"])
    assert svg.startswith("<svg") and "M78 0 146 39" in svg and "Minha Ferramenta" in svg


def test_parse_args_tolerant():
    assert parse_args('{"a": 1}') == {"a": 1}
    assert parse_args("{'a': 1}") == {"a": 1}
    assert parse_args("") == {}
