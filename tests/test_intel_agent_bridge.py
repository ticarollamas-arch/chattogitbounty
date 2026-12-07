"""Integração entre o modo agente (LLM ⇄ ferramentas) e a investigação isolada."""
from __future__ import annotations

import builtins

from rich.console import Console

from chattogitbounty import bounty_mode
from chattogitbounty.intel.control import Budget, ExecutionController
from chattogitbounty.intel.engine import Investigation
from chattogitbounty.intel.sessions import SessionStore

from intel_helpers import make_alpha, make_beta, new_session
from test_agentic import new_agent, run_with, tc, tool_msgs


def test_prompt_do_modelo_usa_escopo_da_sessao_e_nao_do_cwd(tmp_path):
    store = SessionStore(tmp_path / "inv")
    alpha = new_session(store, make_alpha(tmp_path), "alpha")
    beta = new_session(store, make_beta(tmp_path), "beta")
    agent = new_agent(tmp_path)
    agent.investigation = Investigation(alpha)
    sysmsg = agent.system_message()["content"]
    assert alpha.data["target"]["canonical"] in sysmsg
    assert "Regra de isolamento" in sysmsg
    assert beta.data["target"]["canonical"] not in sysmsg
    assert "alpha.local" in sysmsg          # escopo da sessão
    agent.investigation = Investigation(beta)
    sysmsg_beta = agent.system_message()["content"]
    assert beta.data["target"]["canonical"] in sysmsg_beta
    assert alpha.data["target"]["canonical"] not in sysmsg_beta


def test_orcamento_da_investigacao_bloqueia_ferramenta_do_modelo(tmp_path):
    store = SessionStore(tmp_path / "inv")
    session = new_session(store, make_alpha(tmp_path), "alpha")
    agent = new_agent(tmp_path, in_scope=("alvo.em-escopo.com",))
    agent.investigation = Investigation(
        session, controller=ExecutionController(session, Budget(total_tool_calls=0)))
    run_with(agent, [("calls", tc("check_scope", target="alvo.em-escopo.com")),
                     ("text", "ok")])
    mensagens = [m["content"] for m in tool_msgs(agent)]
    assert mensagens and "BLOQUEADO pelo controle de execução" in mensagens[0]
    # a ferramenta não executou de fato: nenhum registro de ferramenta na sessão
    assert session.tools == []


def test_iniciar_bounty_limpa_contexto_anterior(tmp_path, monkeypatch):
    repo = make_alpha(tmp_path)
    respostas = iter([
        str(repo),
        "Sim, possuo autorização por escrito do programa",
        "programa: teste | em escopo: alpha.local | repositorio github.com/acme/alpha | "
        "ambiente de teste | proibido DoS e engenharia social | limite 2 req/s",
        "S",
    ])
    monkeypatch.setattr(builtins, "input", lambda *a, **k: next(respostas))
    agent = new_agent(tmp_path)
    agent.messages.append({"role": "user", "content": "conversa antiga sobre outro alvo"})
    inv = bounty_mode.start(agent, Console(), run_immediately=False)
    assert inv is not None
    assert agent.messages == [], "contexto conversacional deve ser limpo ao abrir sessão"
    assert inv.session.state == "pronta"
    assert inv.session.data["authorization"]["declared"] is True


def test_pergunta_durante_investigacao_e_interrogacao(tmp_path):
    assert bounty_mode.is_question("o que você fez até agora?")
    assert bounty_mode.is_question("Quais arquivos examinou?")
    assert not bounty_mode.is_question("/bounty status")
    assert not bounty_mode.is_question("analise o repositório /tmp/x")
