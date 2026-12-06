"""Loop agêntico ponta a ponta com LLM simulado: schemas, execução, escopo e modos."""
from __future__ import annotations

import json
from types import SimpleNamespace
from unittest.mock import patch

from rich.console import Console

from chattogitbounty.config import Config
from chattogitbounty.agent import Agent


class FakeRouter:
    """Provedor de IA falso: responde com roteiros de tool_calls pré-definidos."""
    active = SimpleNamespace(model="fake", account_id="fake")

    def __init__(self, roteiro):
        self.roteiro = list(roteiro)   # cada item: ("text", str) | ("calls", [...])
        self.seen_tools = None
        self.compacted = False

    def set_active(self, *a, **k):
        pass

    def stream_chat(self, messages, tools=None, temperature=0.3, max_tokens=4096, on_wait=None):
        sys_txt = messages[0].get("content", "") if messages else ""
        if messages and messages[0].get("role") == "system" and "Resuma a conversa" in sys_txt:
            self.compacted = True            # pedido de compactação: resposta dedicada
            yield SimpleNamespace(kind="text", text="Resumo fake da sessão anterior.")
            yield SimpleNamespace(kind="usage", usage={})
            return
        self.seen_tools = tools
        passo = self.roteiro.pop(0) if self.roteiro else ("text", "fim")
        if passo[0] == "text":
            yield SimpleNamespace(kind="text", text=passo[1])
        else:
            yield SimpleNamespace(kind="text", text="")
            yield SimpleNamespace(kind="tool_calls", tool_calls=passo[1])
        yield SimpleNamespace(kind="usage", usage={})


def tc(fname, **args):
    return [{"id": f"c{fname}", "type": "function",
             "function": {"name": fname, "arguments": json.dumps(args)}}]


def new_agent(tmp_path, mode="auto", in_scope=("alvo.em-escopo.com",)):
    cfg = Config()
    cfg.mode = mode
    agent = Agent(cfg, Console(), cwd=tmp_path)
    # escopo persistido em disco (Scope.check recarrega do arquivo a cada verificação)
    agent.scope.path = tmp_path / ".ctgb" / "scope.json"
    agent.scope.data.update(program="Teste", in_scope=list(in_scope), out_of_scope=[],
                            rate_limit_per_sec=50, notes="")
    agent.scope.save()
    return agent


def run_with(agent, roteiro):
    router = FakeRouter(roteiro)
    with patch.object(agent, "router", router), \
         patch.object(agent, "refresh_clients", lambda: None):
        agent.run("pedido de teste")
    return router


def tool_msgs(agent):
    return [m for m in agent.messages if m.get("role") == "tool"]


def test_modelo_recebe_schemas_e_loop_executa(tmp_path):
    agent = new_agent(tmp_path)
    router = run_with(agent, [("calls", tc("check_scope", target="https://alvo.em-escopo.com")),
                              ("text", "alvo validado em escopo")])
    assert router.seen_tools and len(router.seen_tools) >= 15   # schemas foram ao modelo
    assert any("EM ESCOPO" in m["content"] for m in tool_msgs(agent))  # resultado REAL
    assert agent.task_state == "concluída"


def test_http_request_fora_do_escopo_e_bloqueado(tmp_path):
    agent = new_agent(tmp_path, in_scope=("alvo.em-escopo.com",))
    run_with(agent, [("calls", tc("http_request", url="https://fora.terceiros.com/")),
                     ("text", "ok")])
    assert any("BLOQUEADO pelo escopo" in m["content"] for m in tool_msgs(agent))


def test_http_request_em_escopo_executa_loopback(tmp_path):
    # alvo em escopo mapeado para loopback local (nenhum tráfego externo no teste)
    agent = new_agent(tmp_path, in_scope=("127.0.0.1",))
    run_with(agent, [("calls", tc("http_request", url="http://127.0.0.1:1/x")),
                     ("text", "feito")])
    assert not any("BLOQUEADO" in m["content"] for m in tool_msgs(agent))


def test_modo_plan_recusa_ferramenta_ativa(tmp_path):
    agent = new_agent(tmp_path, mode="plan")
    run_with(agent, [("calls", tc("run_security_tool", fname_name=None) if False else
                      tc("run_security_tool", name="nmap", args=["-sV", "alvo.em-escopo.com"],
                         target="alvo.em-escopo.com")),
                     ("text", "entendido")])
    msgs = tool_msgs(agent)
    assert any("NEGOU" in m["content"] and "PLAN" in m["content"] for m in msgs)


def test_prompt_de_sistema_traz_escopo_e_metodologia(tmp_path):
    agent = new_agent(tmp_path)
    sysmsg = agent.system_message()["content"]
    assert "bug bounty" in sysmsg.lower()
    assert "Escopo de teste autorizado" in sysmsg
    assert "alvo.em-escopo.com" in sysmsg


def test_compacta_quando_contexto_estoura(tmp_path):
    agent = new_agent(tmp_path)
    agent.cfg.compact_at_tokens = 5000   # sistema ≈2,5k; o filler força o estouro
    agent.messages.append({"role": "user", "content": "filler " * 12000})
    router = run_with(agent, [("text", "resposta direta")])
    assert router.compacted                    # compactação foi invocada
    assert any("CONTEXTO COMPACTADO" in m.get("content", "")
               for m in agent.messages if m.get("role") == "user")
    assert "resposta direta" in agent.messages[-1]["content"]
