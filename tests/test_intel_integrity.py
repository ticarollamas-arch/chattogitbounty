"""Integridade das investigações — Fase B.

Cobre retomada sem duplicação, sessão fechada que não reexecuta, deriva do alvo
entre execuções e ausência de herança de descobertas entre sessões.
"""
from __future__ import annotations

from pathlib import Path

import pytest

from chattogitbounty.intel.engine import Investigation
from chattogitbounty.intel.sessions import SessionStore

from intel_helpers import make_alpha, new_session


@pytest.fixture
def alpha(tmp_path):
    store = SessionStore(tmp_path / "inv")
    return store, new_session(store, make_alpha(tmp_path), "alpha")


def _chaves(sess):
    return [(f.get("rule"), f.get("component"), f.get("line")) for f in sess.findings]


def test_sessao_concluida_nao_reexecuta(alpha):
    _, sess = alpha
    primeiro = Investigation(sess).run()
    assert primeiro["state"] == "concluida"
    achados = len(sess.findings)
    etapas = {k: v.get("finished") for k, v in sess.data["stages"].items()}

    segundo = Investigation(sess).run()
    assert segundo["executed"] == 0
    assert "já concluída" in segundo["stopped"]
    assert len(sess.findings) == achados
    assert {k: v.get("finished") for k, v in sess.data["stages"].items()} == etapas


def test_retomada_nao_duplica_achados(alpha):
    _, sess = alpha
    Investigation(sess).run(max_stages=4)
    assert sess.state == "incompleta"
    ids_antes = {f["id"] for f in sess.findings}
    Investigation(sess).resume()
    assert sess.state == "concluida"
    assert ids_antes <= {f["id"] for f in sess.findings}
    chaves = _chaves(sess)
    assert len(chaves) == len(set(chaves)), "retomada duplicou achados idênticos"
    eids = [e["evidence_id"] for e in sess.evidence]
    assert len(eids) == len(set(eids))


def test_deriva_do_alvo_bloqueia_retomada(alpha):
    _, sess = alpha
    Investigation(sess).run(max_stages=3)
    alvo = sess.target
    (Path(sess.target.path) / "novo_modulo.py").write_text(
        "import os\n\ndef run(cmd):\n    return eval(cmd)\n", encoding="utf-8")

    r = Investigation(sess).resume()
    assert r["executed"] == 0
    assert "mudou desde a criação" in r["stopped"]
    assert r["target_drift"]["recorded"] != r["target_drift"]["current"]
    assert any(n.get("kind") == "target" for n in sess.data["notes"])
    assert alvo.target_id == sess.target.target_id  # o alvo canônico não muda


def test_refresh_target_explicito_marca_material_antigo(alpha):
    _, sess = alpha
    Investigation(sess).run(max_stages=3)
    (Path(sess.target.path) / "extra.py").write_text("x = 1\n", encoding="utf-8")
    inv = Investigation(sess)
    evidencias_antigas = {e["evidence_id"] for e in sess.evidence}

    assert inv.refresh_target("operador confirmou o novo estado") is not None
    resultado = inv.refresh_target("repetição")
    assert resultado["changed"] is False or resultado.get("changed") is True

    # o primeiro refresh já consumiu a deriva: o segundo não deve encontrar nada
    assert resultado["changed"] is False
    assert sess.findings and all("stale" in f for f in sess.findings)
    antigas = [e for e in sess.evidence if e["evidence_id"] in evidencias_antigas]
    assert antigas and all(e["validation_state"] == "desatualizada" for e in antigas)
    assert any(e["label"] == "deriva-do-alvo" for e in sess.evidence)
    assert sess.data["target"]["drift_history"]

    # depois de revalidar, a retomada progride em vez de ficar bloqueada
    r = inv.run()
    assert r["executed"] > 0
    assert "mudou desde a criação" not in r["stopped"]


def test_nova_sessao_no_mesmo_alvo_nao_herda_descobertas(alpha, tmp_path):
    store, primeira = alpha
    Investigation(primeira).run()
    assert primeira.findings

    segunda = new_session(store, Path(primeira.target.path), "alpha")
    assert segunda.session_id != primeira.session_id
    assert segunda.findings == [] and segunda.evidence == []
    assert segunda.data["target"]["target_id"] == primeira.data["target"]["target_id"]
    assert segunda.state == "rascunho"


def test_sessao_cancelada_nao_e_retomavel(alpha):
    _, sess = alpha
    Investigation(sess).run(max_stages=2)
    inv = Investigation(sess)
    inv.control.cancel("teste de cancelamento")
    r = inv.resume()
    assert r["state"] == "cancelada"
    assert r["executed"] == 0
