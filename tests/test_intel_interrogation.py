"""Interrogação: respostas ancoradas em registros reais, inclusive negativas."""
from __future__ import annotations

from chattogitbounty.intel.engine import Investigation
from chattogitbounty.intel.sessions import SessionStore

from intel_helpers import make_alpha, new_session


def _run(tmp_path):
    store = SessionStore(tmp_path / "inv")
    session = new_session(store, make_alpha(tmp_path), "alpha")
    inv = Investigation(session)
    inv.run()
    return inv


# ---------------------------------------------------------------- 16/17
def test_responde_o_que_realmente_foi_feito(tmp_path):
    inv = _run(tmp_path)
    r = inv.interrogate("o que você fez até agora?")
    assert r["intent"] == "done"
    assert "Etapas concluídas" in r["answer"]
    assert "Reconhecimento" in r["answer"]


def test_diz_quais_arquivos_leu(tmp_path):
    inv = _run(tmp_path)
    r = inv.interrogate("quais arquivos você examinou?")
    assert r["intent"] == "files"
    assert "app/server.py" in r["answer"]
    assert "requirements.txt" in r["answer"]


def test_diz_quais_ferramentas_e_metodos(tmp_path):
    inv = _run(tmp_path)
    ferramentas = inv.interrogate("quais ferramentas foram executadas?")
    assert "static_rule_engine" in ferramentas["answer"]
    metodos = inv.interrogate("quais métodos você usou?")
    assert metodos["intent"] == "methods"
    assert "análise" in metodos["answer"].lower()


def test_explica_por_que_escolheu_o_metodo(tmp_path):
    inv = _run(tmp_path)
    r = inv.interrogate("por que você escolheu esse método?")
    assert r["intent"] == "why"
    assert "método aplicado" in r["answer"]
    assert "Limitação declarada" in r["answer"]


def test_relata_achados_com_evidencia(tmp_path):
    inv = _run(tmp_path)
    achados = inv.interrogate("o que você encontrou?")
    assert achados["intent"] == "found"
    assert "F-" in achados["answer"]
    primeiro = inv.session.findings[0]
    ev = inv.interrogate(f"quais evidências sustentam {primeiro['id']}?")
    assert ev["intent"] == "evidence"
    assert primeiro["component"] in ev["answer"]
    assert primeiro["snippet"][:20].strip() in ev["answer"]


def test_relata_o_que_nao_encontrou_e_pendencias(tmp_path):
    inv = _run(tmp_path)
    r = inv.interrogate("o que ainda está pendente?")
    assert r["intent"] == "pending"
    assert "Hipóteses" in r["answer"] or "hipótese" in r["answer"].lower()
    neg = inv.interrogate("o que você não encontrou?")
    assert neg["intent"] == "notfound"


def test_explica_para_leigo(tmp_path):
    inv = _run(tmp_path)
    r = inv.interrogate("explique isso para uma pessoa sem conhecimento técnico")
    assert r["intent"] == "simple"
    assert "linguagem simples" in r["answer"]
    assert "Não consigo afirmar" in r["answer"]


# ---------------------------------------------------------------- 18
def test_admite_poc_inexistente(tmp_path):
    inv = _run(tmp_path)
    r = inv.interrogate("qual PoC foi usada? o resultado foi reproduzido?")
    assert r["intent"] == "poc"
    assert "Nenhuma PoC foi executada" in r["answer"]
    assert "não" in r["answer"].lower()


def test_admite_atividade_nao_realizada(tmp_path):
    inv = _run(tmp_path)
    r = inv.interrogate("você executou nmap contra o alvo?")
    assert r["intent"] == "not_performed"
    assert "nenhuma atividade" in r["answer"].lower()


def test_sessao_nova_nao_inventa_resultado(tmp_path):
    store = SessionStore(tmp_path / "inv")
    session = new_session(store, make_alpha(tmp_path), "alpha")
    inv = Investigation(session)
    assert "Nenhuma etapa" in inv.interrogate("o que você fez até agora?")["answer"]
    assert "Nenhuma ferramenta" in inv.interrogate("quais ferramentas usou?")["answer"]
    assert "Nenhum arquivo" in inv.interrogate("quais arquivos examinou?")["answer"]


def test_pergunta_fora_do_escopo_lista_o_que_sabe(tmp_path):
    inv = _run(tmp_path)
    r = inv.interrogate("qual a cor do céu?")
    assert r["intent"] in ("unknown", "not_performed")
    assert "Perguntas suportadas" in r["answer"] or "nenhuma atividade" in r["answer"].lower()
