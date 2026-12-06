"""Sessão de bounty persistente (R1), dedupe (R3), pipeline de achados (R4),
receitas seguras (R5) e varredura longa em background (R6)."""
from __future__ import annotations

import json
import re
from types import SimpleNamespace
from unittest.mock import patch

from rich.console import Console

from chattogitbounty.bounty import Bounty
from chattogitbounty.config import Config
from chattogitbounty.tools import ToolContext
from chattogitbounty.tools.security import (
    bounty_save_finding, bounty_status, make_report, run_security_tool, safe_recipe)
from test_agentic import new_agent, run_with, tc, tool_msgs


def _ctx(tmp_path, bounty=True):
    cfg = Config()
    ctx = ToolContext(cwd=tmp_path, config=cfg, console=Console(),
                      scope=SimpleNamespace(check=lambda t: (True, "ok")), ask=lambda *a: True)
    if bounty:
        ctx.bounty = Bounty(tmp_path)
    return ctx


# ------------------------------------------------------------------ R1/R3 API
def test_estado_persiste_em_bounty_json(tmp_path):
    b = Bounty(tmp_path)
    b.set_program("H1 X")
    b.record_target("alvo.com")
    b.add_finding("IDOR em /api/user", ativo="alvo.com", classe="CWE-639", severidade="alta")
    b2 = Bounty(tmp_path)   # nova instância relê do disco
    assert b2.data["program"] == "H1 X"
    assert "alvo.com" in b2.data["alvos"]
    assert b2.data["achados"][0]["id"] == "A1"


def test_endpoint_repetido_e_recusado_na_terceira_repeticao(tmp_path):
    b = Bounty(tmp_path)
    for _ in range(3):
        ok, _ = b.record_request("GET", "https://alvo.com/api")
    assert ok
    ok, why = b.record_request("GET", "https://alvo.com/api")
    assert not ok and "Varie a superfície" in why


def test_varredura_repetida_e_recusada(tmp_path):
    b = Bounty(tmp_path)
    for _ in range(3):
        ok, _ = b.record_tool("nuclei", "alvo.com", ["-l", "vivos.txt"])
    assert ok
    ok, why = b.record_tool("nuclei", "alvo.com", ["-l", "vivos.txt"])
    assert not ok and "bounty_status" in why


# ------------------------------------------------------------------ R3 no loop
def test_http_request_registra_no_bounty_json(tmp_path):
    agent = new_agent(tmp_path, in_scope=("127.0.0.1",))
    run_with(agent, [("calls", tc("http_request", url="http://127.0.0.1:1/x")),
                     ("text", "feito")])
    raw = (tmp_path / ".ctgb" / "bounty.json").read_text("utf-8")
    data = json.loads(raw)
    assert data["requisicoes"]["total"] == 1
    assert "127.0.0.1" in data["requisicoes"]["por_host"]


def test_fora_do_escopo_bloqueado_mesmo_insistindo(tmp_path):
    agent = new_agent(tmp_path, in_scope=("alvo.em-escopo.com",))
    run_with(agent, [("calls", tc("http_request", url="https://fora.terceiros.com/")),
                     ("calls", tc("http_request", url="https://fora.terceiros.com/")),
                     ("text", "ok")])
    msgs = [m["content"] for m in tool_msgs(agent)]
    assert msgs and all("BLOQUEADO pelo escopo" in m for m in msgs)
    assert Bounty(tmp_path).data["requisicoes"]["total"] == 0


def test_dedupe_de_ferramenta_no_loop(tmp_path):
    agent = new_agent(tmp_path, in_scope=("127.0.0.1",))
    chamada = tc("run_security_tool", name="httpx", args=["-silent"], target="127.0.0.1")
    roteiro = [("calls", chamada), ("calls", chamada), ("calls", chamada), ("calls", chamada),
               ("text", "fim")]
    run_with(agent, roteiro)
    msgs = [m["content"] for m in tool_msgs(agent)]
    # 3 primeiras executam (mesmo que falhem por ferramenta ausente) e a 4ª é recusada
    assert any("REPETIDA (dedupe da sessão)" in m for m in msgs)
    assert sum("REPETIDA" in m for m in msgs) == 1


# ------------------------------------------------------------------ R2 frescor
def test_escopo_adicionado_no_meio_da_sessao_entra_no_prompt(tmp_path):
    agent = new_agent(tmp_path, in_scope=("alvo1.com",))
    run_with(agent, [("calls", tc("check_scope", target="alvo1.com")), ("text", "ok")])
    # "/scope add" no meio da sessão:
    agent.scope.data["in_scope"].append("alvo2.com")
    agent.scope.save()
    sysmsg = agent.system_message()["content"]
    assert "alvo2.com" in sysmsg            # próximo turno já vê o novo alvo
    assert "alvo1.com" in sysmsg


# ------------------------------------------------------------------ R4 pipeline
def test_achado_para_relatorio_com_tabela(tmp_path):
    ctx = _ctx(tmp_path)
    out = bounty_save_finding(ctx, titulo="IDOR em /api/v2/user", ativo="alvo.com",
                              classe="CWE-639", severidade="alta",
                              evidencia_request="GET /api/v2/user/451 HTTP/1.1",
                              evidencia_response="HTTP/1.1 200 OK", hipotese="sem checagem de dono")
    assert "A1 registrado" in out
    out = make_report(ctx, titulo="Relatório final do programa X", incluir_achados=True)
    path = re.search(r"Relatório criado em: (\S+)", out).group(1)
    conteudo = open(path, encoding="utf-8").read()
    assert "Tabela de achados da sessão" in conteudo
    assert "IDOR em /api/v2/user" in conteudo and "CWE-639" in conteudo
    assert "REQUEST" in conteudo


def test_bounty_status_resumo(tmp_path):
    ctx = _ctx(tmp_path)
    bounty_save_finding(ctx, titulo="XSS stored", ativo="alvo.com", severidade="alta")
    out = bounty_status(ctx)
    assert "achados: 1" in out and "alvo.com" in out


# ------------------------------------------------------------------ R5 receitas
def test_safe_recipe_com_flags_de_contencao(tmp_path):
    ctx = _ctx(tmp_path)
    rec = json.loads(safe_recipe(ctx, fase="varredura"))
    flags = [a for r in rec for a in r["args"]]
    assert "-c" in flags and "10" in flags and "-rl" in flags    # nuclei contido
    assert "--max-parallelism" in flags                          # nmap contido
    assert "fase inválida" in safe_recipe(ctx, fase="inexistente")


# ------------------------------------------------------------------ R6 background
def _fake_spec():
    return SimpleNamespace(name="ferramenta-x", category="recon", risk="read",
                           desc="x", install="x", needs_scope=False,
                           to_dict=lambda: {})


def test_varredura_longa_vai_para_background(tmp_path, monkeypatch):
    from chattogitbounty import catalog, discovery, resources
    from chattogitbounty.tools import shell
    monkeypatch.setattr(catalog, "get", lambda n: _fake_spec())
    monkeypatch.setattr(discovery, "which", lambda n: "/bin/true")
    monkeypatch.setattr(resources, "ram_guard", lambda m=None: (True, ""))
    ctx = _ctx(tmp_path, bounty=False)

    out = run_security_tool(ctx, name="ferramenta-x", args=["-lento"], target="", timeout=400)
    assert "SEGUNDO PLANO" in out
    pids = [pid for pid, info in shell.BACKGROUND.items() if info.get("reserva")]
    assert len(pids) == 1
    assert resources.bg_active() == 1

    # execução sequencial vale para a 2ª varredura longa
    out2 = run_security_tool(ctx, name="ferramenta-x", args=["-outro"], target="", timeout=400)
    assert "BLOQUEADO" in out2

    # encerrar libera a reserva
    shell.check_background(ctx, pid=pids[0], kill=True)
    assert resources.bg_active() == 0
