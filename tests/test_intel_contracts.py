"""Contratos de fronteira e corpus único — Fase A da missão de qualidade.

Os testes abaixo não verificam "a classe existe": eles provocam dados inválidos
e exigem que a fronteira recuse a gravação, e verificam que o motor produz
registros com vínculo consistente (sessão, alvo, achado, evidência).
"""
from __future__ import annotations

import pytest

from chattogitbounty.intel import codeanalysis, contracts
from chattogitbounty.intel.corpus import Corpus
from chattogitbounty.intel.engine import Investigation
from chattogitbounty.intel.sessions import SessionStore

from intel_helpers import make_alpha, new_session, write_tree


@pytest.fixture
def session(tmp_path):
    store = SessionStore(tmp_path / "inv")
    alpha = new_session(store, make_alpha(tmp_path), "alpha")
    return store, alpha


def _finding(**over):
    base = {"rule": "SEC001", "title": "credencial em código",
            "component": "app/server.py:7", "method": "regra estática",
            "file": "app/server.py", "line": 7, "state": "indicio",
            "severity": "alta", "confidence": 0.8}
    base.update(over)
    return base


# ------------------------------------------------------------------ achados
def test_achado_sem_alvo_e_recusado(session):
    _, sess = session
    with pytest.raises(contracts.ContractViolation):
        contracts.validate_finding(_finding(), session_id=sess.session_id, target_id="")
    with pytest.raises(contracts.ContractViolation):
        contracts.validate_finding({"rule": "X", "title": "t", "component": "c"},
                                   session_id=sess.session_id, target_id="T1")


def test_achado_de_outra_sessao_e_recusado(session):
    _, sess = session
    tid = sess.data["target"]["target_id"]
    with pytest.raises(contracts.ContractViolation):
        contracts.validate_finding(_finding(session_id="CHL-OUTRA"),
                                   session_id=sess.session_id, target_id=tid)
    with pytest.raises(contracts.ContractViolation):
        contracts.validate_finding(_finding(target_id="outro-alvo"),
                                   session_id=sess.session_id, target_id=tid)


@pytest.mark.parametrize("campo,valor", [
    ("state", "quase-confirmado"),
    ("severity", "extrema"),
    ("confidence", 1.7),
    ("confidence", "alta"),
    ("line", -3),
])
def test_achado_com_campo_invalido_e_recusado(session, campo, valor):
    _, sess = session
    with pytest.raises(contracts.ContractViolation):
        contracts.validate_finding(
            _finding(**{campo: valor}), session_id=sess.session_id,
            target_id=sess.data["target"]["target_id"])


def test_add_finding_carimba_sessao_e_alvo(session):
    _, sess = session
    entry = sess.add_finding(_finding())
    assert entry["session_id"] == sess.session_id
    assert entry["target_id"] == sess.data["target"]["target_id"]
    assert entry["id"].startswith("F-")
    repetido = sess.add_finding(_finding())          # mesmo conteúdo → deduplicado
    assert repetido["id"] == entry["id"]
    assert len(sess.findings) == 1
    with pytest.raises(contracts.ContractViolation):
        sess.add_finding(_finding(id=entry["id"], rule="SEC005", component="outro.py:1"))


# ---------------------------------------------------------------- evidências
def test_evidencia_para_achado_inexistente_e_recusada(session, tmp_path):
    _, sess = session
    antes = len(sess.evidence)
    with pytest.raises(contracts.ContractViolation):
        sess.add_evidence("tentativa", {"line": 1}, finding_id="F-inexistente")
    assert len(sess.evidence) == antes
    arquivos = list((sess.evidence_dir).glob("*.json"))
    assert not any("tentativa" in a.name for a in arquivos)


def test_evidencia_vinculada_a_achado_real_grava_vinculo(session):
    _, sess = session
    achado = sess.add_finding(_finding())
    eid = sess.add_evidence("achado", {"line": 7}, content="linha",
                            finding_id=achado["id"], method="regra SEC001")
    registro = next(e for e in sess.evidence if e["evidence_id"] == eid)
    assert registro["finding_id"] == achado["id"]
    assert registro["method"] == "regra SEC001"
    import json
    disco = json.loads((sess.evidence_dir / registro["file"]).read_text())
    assert disco["finding_id"] == achado["id"]


# ------------------------------------------------------------ alvo e estados
def test_alvo_adulterado_e_detectado(session):
    _, sess = session
    sess.assert_target_consistent()
    sess.data["target"]["target_id"] = "alvo-inventado"
    with pytest.raises(ValueError):
        sess.assert_target_consistent()


def test_interpretacao_nao_vira_achado(session):
    _, sess = session
    achados = len(sess.findings)
    sess.add_interpretation("o handler parece inseguro", origin="model",
                            based_on=["SEC005"])
    assert len(sess.findings) == achados
    assert len(sess.data["interpretations"]) == 1
    with pytest.raises(contracts.ContractViolation):
        sess.add_interpretation("x", origin="alucinacao")


def test_etapa_com_status_inventado_e_recusada(session):
    _, sess = session
    with pytest.raises(contracts.ContractViolation):
        sess.set_stage("k", {"key": "k", "title": "t", "status": "linda"})
    with pytest.raises(contracts.ContractViolation):
        sess.set_stage("k", {"key": "k", "title": "t", "status": "concluida",
                             "did": "não é lista"})


def test_execucao_com_contador_negativo_e_normalizada(session):
    store, sess = session
    sess.data["execution"]["tool_calls"] = -5
    sess.data["execution"]["no_progress_streak"] = -1
    sess.save()
    recarregada = store.load(sess.session_id)
    assert recarregada.data["execution"]["tool_calls"] == 0
    assert recarregada.data["execution"]["no_progress_streak"] == 0


# -------------------------------------------------------------------- corpus
def test_corpus_uma_leitura_e_reaproveitamento(tmp_path, monkeypatch):
    repo = tmp_path / "app"
    write_tree(repo, {"a.py": "SEGREDO = 'x'\n", "sub/b.py": "print(1)\n"})
    corpus = Corpus.load(repo)
    assert sorted(corpus.rel_paths()) == ["a.py", "sub/b.py"]

    def nao_reler(path):
        raise AssertionError(f"arquivo relido: {path}")

    monkeypatch.setattr(codeanalysis, "_read", nao_reler)
    analise = codeanalysis.analyze(repo, corpus=corpus)
    assert analise["inventory"]["text_files"] == 2
    assert analise["inventory"]["skipped_total"] == 0


def test_corpus_registra_limite_de_arquivos(tmp_path, monkeypatch):
    repo = tmp_path / "app"
    write_tree(repo, {"a.py": "a=1\n", "b.py": "b=2\n", "c.py": "c=3\n"})
    assert Corpus.load(repo).summary()["files"] == 3
    monkeypatch.setattr("chattogitbounty.intel.corpus.MAX_FILES", 2)
    limitado = Corpus.load(repo)
    assert limitado.summary()["files"] == 2
    assert limitado.truncated is True
    assert any("limite de 2 arquivos" in s for s in limitado.skipped)


def test_corpus_marca_binario_como_pulado(tmp_path):
    repo = tmp_path / "app"
    repo.mkdir()
    (repo / "bin.dat").write_bytes(b"\x00\x01\x02\x03" * 100)
    (repo / "ok.py").write_text("x = 1\n")
    corpus = Corpus.load(repo)
    assert corpus.rel_paths() == ["ok.py"]
    assert any("bin.dat" in s for s in corpus.skipped)
    assert corpus.summary()["languages"] == {"py": 1}


# ------------------------------------------------------- invariantes do motor
def test_motor_produz_registros_com_vinculo_consistente(session):
    _, sess = session
    Investigation(sess).run()
    alvo = sess.data["target"]["target_id"]
    ids = {f["id"] for f in sess.findings}
    assert ids, "o alvo de teste precisa produzir achados"
    for f in sess.findings:
        assert f["session_id"] == sess.session_id and f["target_id"] == alvo
        assert f["state"] in contracts.STATES
        assert 0.0 <= f["confidence"] <= 1.0
    para_achado = [e for e in sess.evidence if e["finding_id"]]
    assert para_achado, "cada achado relevante deve ter evidência vinculada"
    for e in sess.evidence:
        assert e["session_id"] == sess.session_id and e["target_id"] == alvo
        if e["finding_id"]:
            assert e["finding_id"] in ids
    assert sess.data.get("corpus", {}).get("files", 0) >= 1
