"""Testes do parser de decisão (S/N) e da vinculação de autorização à operação.

Requisitos cobertos: 6 a 12 do bloco de testes — S isolado, N isolado, S com
explicação, N com explicação, contradição, autorização limitada e não
reutilização de autorização.
"""
from __future__ import annotations

from chattogitbounty.intel.decisions import (  # noqa: I001
    APPROVE, CLARIFY, DENY, STATIC_ONLY, AuthorizationGate, Operation,
    parse_authorization, parse_decision)


def op(kind="run_tool", **args):
    return Operation(kind=kind, target="app.local", args=args)


# ---------------------------------------------------------------- S e N puros
def test_s_isolado_aprova():
    d = parse_decision("S", op())
    assert d.intent == APPROVE and d.approved and d.confidence > 0.9


def test_n_isolado_recusa():
    d = parse_decision("N", op())
    assert d.intent == DENY and d.denied


def test_sim_e_nao_por_extenso():
    assert parse_decision("SIM").intent == APPROVE
    assert parse_decision("NÃO").intent == DENY
    assert parse_decision("sim, pode continuar").intent == APPROVE
    assert parse_decision("não, prefiro outra abordagem").intent == DENY


def test_texto_iniciado_por_s_nao_e_aprovacao():
    # "Sou responsável..." não é "S"
    d = parse_decision("Sou responsável pelo programa e quero entender o escopo")
    assert d.intent == CLARIFY and not d.approved


def test_texto_generico_nao_aprova_por_padrao():
    d = parse_decision("talvez depois")
    assert d.intent == CLARIFY and not d.approved


# ---------------------------------------------------------------- limitações
def test_s_com_explicacao_limita_a_analise_estatica():
    d = parse_decision("S, mas faça somente análise estática.", op())
    assert d.intent == APPROVE
    assert d.limitation == STATIC_ONLY
    assert d.allows_dynamic is False
    assert "estát" in d.explain().lower()


def test_s_com_explicacao_generica_aprova_sem_limite():
    d = parse_decision("Sim, pode continuar com a coleta de evidências.", op())
    assert d.intent == APPROVE and d.allows_dynamic is True


def test_n_com_explicacao_registra_orientacao():
    d = parse_decision("N, prefiro analisar os arquivos primeiro.", op())
    assert d.intent == DENY
    assert "analisar os arquivos primeiro" in d.note.lower()


def test_n_com_instrucao_de_execucao_e_contraditorio():
    d = parse_decision("Não, faça isso.", op())
    assert d.intent == CLARIFY and d.conflicts


def test_sim_com_negacao_de_execucao_e_contraditorio():
    d = parse_decision("sim, não execute", op())
    assert d.intent == CLARIFY


def test_n_nao_execute_e_recusa_sem_conflito():
    d = parse_decision("N, não execute essa operação", op())
    assert d.intent == DENY and not d.conflicts


# ---------------------------------------------------------------- gate
def test_autorizacao_vale_so_para_a_operacao_aprovada():
    gate = AuthorizationGate()
    a, b = op("http_request", url="https://app.local/a"), op("http_request", url="https://app.local/b")
    gate.record(a, parse_decision("S", a))
    ok, why = gate.check(a)
    assert ok, why
    ok_b, why_b = gate.check(b)
    assert not ok_b and "não é reutilizável" in why_b


def test_autorizacao_limitada_nao_permite_dinamico():
    gate = AuthorizationGate()
    o = op("run_tool", cmd="nmap")
    gate.record(o, parse_decision("S, mas somente análise estática", o))
    ok, _ = gate.check(o)
    assert ok
    ok_dyn, why = gate.check(o, require_unlimited=True)
    assert not ok_dyn and "limitada" in why
    assert gate.limitation(o) == STATIC_ONLY


def test_autorizacao_e_de_uso_unico():
    gate = AuthorizationGate()
    o = op("write_file", path="x")
    gate.record(o, parse_decision("sim", o))
    assert gate.check(o)[0]
    gate.consume(o)
    ok, why = gate.check(o)
    assert not ok and "consumida" in why


def test_recusa_nao_gera_grant():
    gate = AuthorizationGate()
    o = op("run_tool", cmd="sqlmap")
    gate.record(o, parse_decision("N", o))
    assert not gate.check(o)[0]
    assert gate.to_list() == []


# ---------------------------------------------------------------- autorização da investigação
def test_declaracao_de_autorizacao_em_linguagem_natural():
    assert parse_authorization("Sim, possuo autorização por escrito do programa")[0] is True
    assert parse_authorization("não tenho autorização")[0] is False
    assert parse_authorization("nao possuo autorizacao")[0] is False
    assert parse_authorization("preciso pensar")[0] is None
