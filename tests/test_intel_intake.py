"""Fluxo obrigatório: alvo → autorização → escopo → revisão, sem pular etapas."""
from __future__ import annotations

from chattogitbounty.intel.intake import IntakeFlow
from chattogitbounty.intel.sessions import SessionStore


class Roteiro:
    """Responde respostas na ordem e registra as perguntas feitas."""

    def __init__(self, respostas):
        self.respostas = list(respostas)
        self.perguntas: list[str] = []

    def ask(self, pergunta: str) -> str:
        self.perguntas.append(pergunta)
        return self.respostas.pop(0) if self.respostas else ""

    def render(self, _texto: str) -> None:
        pass


ESCOPO_OK = ("programa: teste local\nem escopo: alpha.local\n"
             "repositorio github.com/acme/alpha\nambiente de teste\n"
             "proibido DoS e engenharia social\nlimite 2 req/s")


def _store(tmp_path):
    return SessionStore(tmp_path / "inv")


def test_fluxo_completo_cria_sessao_isolada(tmp_path, monkeypatch):
    repo = tmp_path / "app"
    repo.mkdir()
    (repo / "app.py").write_text("print('oi')\n", "utf-8")
    roteiro = Roteiro([str(repo), "Sim, possuo autorização por escrito do programa",
                       ESCOPO_OK, "sim, pode iniciar"])
    out = IntakeFlow(_store(tmp_path), ask=roteiro.ask, render=roteiro.render).run()
    assert out.ok and out.session is not None
    s = out.session
    assert s.state == "pronta"
    assert s.data["authorization"]["declared"] is True
    assert s.data["authorization"]["verified"] is False
    assert s.data["target"]["canonical"].startswith("local:")
    # as três perguntas obrigatórias foram feitas, nesta ordem
    assert "alvo que você deseja investigar" in roteiro.perguntas[0]
    assert "possui autorização" in roteiro.perguntas[1]
    assert "escopo autorizado" in roteiro.perguntas[2]
    # nada executado antes da confirmação
    assert s.findings == [] and s.state == "pronta"


def test_sem_alvo_nao_inicia(tmp_path):
    roteiro = Roteiro(["", "", ""])
    out = IntakeFlow(_store(tmp_path), ask=roteiro.ask, render=roteiro.render).run()
    assert out.aborted and out.session is None
    assert "nenhum alvo válido" in out.reason
    assert _store(tmp_path).list() == []


def test_alvo_invalido_pede_de_novo(tmp_path):
    repo = tmp_path / "app"
    repo.mkdir()
    roteiro = Roteiro(["???", str(repo), "sim, tenho autorização", ESCOPO_OK, "S"])
    out = IntakeFlow(_store(tmp_path), ask=roteiro.ask, render=roteiro.render).run()
    assert out.ok
    assert roteiro.perguntas.count("Qual é o alvo que você deseja investigar?") == 2


def test_sem_autorizacao_nao_inicia(tmp_path):
    repo = tmp_path / "app"
    repo.mkdir()
    roteiro = Roteiro([str(repo), "não tenho autorização"])
    out = IntakeFlow(_store(tmp_path), ask=roteiro.ask, render=roteiro.render).run()
    assert out.aborted
    assert "sem autorização" in out.reason
    assert _store(tmp_path).list() == []


def test_escopo_insuficiente_pede_esclarecimento(tmp_path):
    repo = tmp_path / "app"
    repo.mkdir()
    roteiro = Roteiro([str(repo), "sim, autorização do programa",
                       "vou ver depois",                       # escopo vazio → bloqueio
                       ESCOPO_OK,                              # esclarecimento resolve
                       "sim"])
    out = IntakeFlow(_store(tmp_path), ask=roteiro.ask, render=roteiro.render).run()
    assert out.ok
    assert any("escopo está insuficiente" in p for p in roteiro.perguntas)
    assert out.session.data["scope"]["repositories"] == ["github.com/acme/alpha"]


def test_escopo_que_nao_resolve_aborta_sem_sessao(tmp_path):
    repo = tmp_path / "app"
    repo.mkdir()
    roteiro = Roteiro([str(repo), "sim, autorização", "", "", ""])
    out = IntakeFlow(_store(tmp_path), ask=roteiro.ask, render=roteiro.render).run()
    assert out.aborted
    assert "escopo insuficiente" in out.reason
    assert _store(tmp_path).list() == []


def test_resposta_contraditoria_pede_esclarecimento(tmp_path):
    repo = tmp_path / "app"
    repo.mkdir()
    roteiro = Roteiro([str(repo), "sim, autorização", ESCOPO_OK,
                       "Não, faça isso.",        # contradição
                       "sim, pode continuar"])   # confirmação clara
    out = IntakeFlow(_store(tmp_path), ask=roteiro.ask, render=roteiro.render).run()
    assert out.ok
    decisoes = out.session.data["decisions"]
    assert decisoes[-1]["intent"] == "approve"
    assert decisoes[-1]["raw"].lower().startswith("sim")


def test_recusa_com_correcao_de_escopo(tmp_path):
    repo = tmp_path / "app"
    repo.mkdir()
    roteiro = Roteiro([str(repo), "sim, autorização", ESCOPO_OK,
                       "não, corrija o escopo", "somente análise estática, sem nenhum teste ativo",
                       "sim, agora pode iniciar"])
    out = IntakeFlow(_store(tmp_path), ask=roteiro.ask, render=roteiro.render).run()
    assert out.ok
    assert out.session.data["corrections"]
    assert any("análise estática" in c["text"] for c in out.session.data["corrections"])


def test_autorizacao_ambigua_insiste_uma_vez(tmp_path):
    repo = tmp_path / "app"
    repo.mkdir()
    roteiro = Roteiro([str(repo), "preciso pensar", "sim, tenho autorização", ESCOPO_OK, "S"])
    out = IntakeFlow(_store(tmp_path), ask=roteiro.ask, render=roteiro.render).run()
    assert out.ok
    assert sum("autorização" in p for p in roteiro.perguntas) >= 2
