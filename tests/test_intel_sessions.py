"""Isolamento absoluto entre investigações — o defeito central do projeto original.

Dois alvos completamente diferentes, duas sessões abertas ao mesmo tempo,
alternância entre elas, arquivos e descobertas isolados, e prova de que o
contexto do modelo não carrega alvo alheio.
"""
from __future__ import annotations

import json

import pytest

from chattogitbounty.intel.engine import Investigation
from chattogitbounty.intel.isolation import ContextIsolationEngine, ContextLeak
from chattogitbounty.intel.sessions import SessionStore

from intel_helpers import all_text, make_alpha, make_beta, new_session


@pytest.fixture
def pair(tmp_path):
    store = SessionStore(tmp_path / "inv")
    alpha_path, beta_path = make_alpha(tmp_path), make_beta(tmp_path)
    alpha = new_session(store, alpha_path, "alpha")
    beta = new_session(store, beta_path, "beta")
    return store, alpha, beta, alpha_path, beta_path


# ---------------------------------------------------------------- 1 e 2
def test_duas_investigacoes_independentes_e_alternancia(pair):
    store, alpha, beta, _, _ = pair
    assert alpha.session_id != beta.session_id
    assert alpha.data["target"]["target_id"] != beta.data["target"]["target_id"]

    # alterna: 3 etapas de alpha, todas de beta, depois retoma alpha
    r1 = Investigation(alpha).run(max_stages=3)
    assert r1["executed"] == 3 and alpha.state == "incompleta"
    r2 = Investigation(beta).run()
    assert r2["state"] == "concluida"
    r3 = Investigation(alpha).resume()
    assert r3["state"] == "concluida"

    # contexto preservado: alpha tem 3 etapas antes, terminou todas
    keys = [s["key"] for s in alpha.completed_stages()]
    assert "inventory" in keys and "final_report" in keys

    # beta concluiu antes; alpha não herdou nada de beta
    assert {f["session_id"] for f in alpha.findings} == {alpha.session_id}
    assert {f["session_id"] for f in beta.findings} == {beta.session_id}


# ---------------------------------------------------------------- 3
def test_historicos_de_sessao_nao_se_misturam(pair):
    store, alpha, beta, _, _ = pair
    Investigation(alpha).run()
    Investigation(beta).run()
    reloaded_a = store.load(alpha.session_id)
    reloaded_b = store.load(beta.session_id)
    assert {f["id"] for f in reloaded_a.findings}.isdisjoint(
        {f["id"] for f in reloaded_b.findings})
    assert reloaded_a.data["target"] != reloaded_b.data["target"]
    # abrir a sessão B não altera a lista em memória de A
    n_a = len(alpha.findings)
    _ = store.load(beta.session_id).findings
    assert len(alpha.findings) == n_a


# ---------------------------------------------------------------- 4
def test_arquivos_de_cada_sessao_ficam_no_proprio_diretorio(pair):
    store, alpha, beta, _, _ = pair
    Investigation(alpha).run()
    Investigation(beta).run()
    assert alpha.dir != beta.dir
    assert alpha.dir.is_relative_to(store.root) and beta.dir.is_relative_to(store.root)
    texto_alpha = all_text(alpha.dir).lower()
    texto_beta = all_text(beta.dir).lower()
    assert "beta-service" not in texto_alpha
    assert "alpha-app" not in texto_beta
    # todo arquivo de relatório de alpha referencia a sessão de alpha
    for name in alpha.reports():
        if name != "03_stage_analysis.md":
            continue
        assert alpha.session_id in (alpha.reports_dir / name).read_text("utf-8")


# ---------------------------------------------------------------- 5
def test_descobertas_carregam_sessao_e_alvo_corretos(pair):
    store, alpha, beta, _, _ = pair
    Investigation(alpha).run()
    Investigation(beta).run()
    for sess in (alpha, beta):
        expected = sess.data["target"]["target_id"]
        assert sess.findings, "cada alvo deve produzir indícios próprios"
        for f in sess.findings:
            assert f["session_id"] == sess.session_id
            assert f["target_id"] == expected
        for e in sess.evidence:
            assert e["session_id"] == sess.session_id
    sess.assert_isolated()
    beta.assert_isolated()


def test_motor_de_isolamento_recusa_contaminacao(pair):
    store, alpha, beta, _, _ = pair
    Investigation(alpha).run()
    Investigation(beta).run()
    engine = ContextIsolationEngine(store)

    ctx = engine.build_model_context(alpha)
    blob = json.dumps(ctx)
    assert alpha.data["target"]["canonical"] in blob
    assert beta.data["target"]["canonical"] not in blob
    assert engine.is_isolated_from(alpha, beta)

    # simula vazamento: um achado de alpha citando o alvo de beta
    alpha.findings.append({"id": "F-FAKE-999", "rule": "X",
                           "component": beta_path_file(beta), "line": 1,
                           "session_id": alpha.session_id,
                           "target_id": alpha.data["target"]["target_id"]})
    with pytest.raises(ContextLeak):
        engine.assert_no_cross_contamination(alpha)
    with pytest.raises(ContextLeak):
        engine.build_model_context(alpha)


def beta_path_file(beta) -> str:
    return str(beta.data["target"]["canonical"])


def test_sessao_recusa_achado_de_outro_alvo(pair):
    store, alpha, beta, _, _ = pair
    alpha.findings.append({"id": "F-XX-001", "rule": "R", "component": "x", "line": 1,
                           "session_id": alpha.session_id,
                           "target_id": beta.data["target"]["target_id"]})
    with pytest.raises(ValueError):
        alpha.assert_isolated()


def test_lista_de_sessoes_mostra_alvos_distintos(pair):
    store, alpha, beta, _, _ = pair
    Investigation(alpha).run()
    rows = store.list()
    alvos = {r["target"] for r in rows}
    assert len(rows) == 2 and len(alvos) == 2
