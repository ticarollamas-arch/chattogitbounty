"""Execution Controller, relatórios por etapa, análise real e correlação."""
from __future__ import annotations

import pytest

from chattogitbounty.intel.control import (  # noqa: I001
    Budget, ExecutionController, RepeatedAction)
from chattogitbounty.intel.engine import Investigation
from chattogitbounty.intel.sessions import SessionStore

from intel_helpers import make_alpha, make_beta, new_session


def _session(tmp_path, files="alpha"):
    store = SessionStore(tmp_path / "inv")
    path = make_alpha(tmp_path) if files == "alpha" else make_beta(tmp_path)
    return new_session(store, path, files), path


# ---------------------------------------------------------------- 15 relatórios
def test_cada_etapa_gera_relatorio_no_terminal_e_markdown(tmp_path):
    session, _ = _session(tmp_path)
    publicados: list[tuple[dict, dict, str]] = []
    inv = Investigation(session, on_stage=lambda st, res, text: publicados.append((st, res, text)))
    result = inv.run()

    assert result["state"] == "concluida"
    assert len(publicados) >= 6
    textos = "\n".join(t for _, _, t in publicados)
    assert "[ETAPA 03 CONCLUÍDA]" in textos
    assert "O que foi realizado:" in textos
    assert "Ferramentas e métodos utilizados:" in textos
    assert "Conclusão:" in textos
    assert "Justificativa para a próxima etapa" in textos

    reports = session.reports()
    for esperado in ("00_session.md", "01_target_scope.md", "02_research_plan.md",
                     "03_stage_analysis.md", "04_stage_findings.md", "05_final_report.md"):
        assert esperado in reports, esperado
    assert any(name.startswith("stage_03") for name in reports)
    conteudo = (session.reports_dir / "05_final_report.md").read_text("utf-8")
    assert "Declaração de honestidade" in conteudo
    assert "Nenhum indício foi promovido a vulnerabilidade confirmada" in conteudo


# ---------------------------------------------------------------- análise real
def test_analise_estatica_encontra_problemas_com_arquivo_e_linha(tmp_path):
    session, path = _session(tmp_path)
    Investigation(session).run()
    regras = {f["rule"] for f in session.findings}
    assert "SEC001" in regras          # credencial embutida
    assert "SEC006" in regras          # SQL interpolarizado
    assert "SEC008" in regras          # TLS desligado
    credencial = next(f for f in session.findings if f["rule"] == "SEC001")
    assert credencial["component"] in ("app/server.py", ".env", "config.py")
    assert credencial["line"] >= 1
    assert credencial["snippet"]
    assert credencial["state"] in ("hipotese", "indicio")
    assert "confirmado" not in {f["state"] for f in session.findings}


def test_refutacao_rebaixa_indicio_com_guarda_global(tmp_path):
    store = SessionStore(tmp_path / "inv")
    repo = tmp_path / "global-guard"
    repo.mkdir()
    (repo / "app.py").write_text(
        "from flask import Flask, request\n"
        "from functools import wraps\n"
        "app = Flask(__name__)\n"
        "def require_auth(f):\n"
        "    @wraps(f)\n"
        "    def w(*a, **k):\n"
        "        return f(*a, **k)\n"
        "    return w\n"
        "@app.before_request\n"
        "def guard():\n"
        "    return None\n"
        "@app.route('/x')\n"
        "def x():\n"
        "    return request.args.get('v')\n", "utf-8")
    session = new_session(store, repo, "alpha")
    Investigation(session).run()
    rotas = [f for f in session.findings if f["rule"] == "SEC010"]
    assert rotas, "a regra estrutural deve registrar a rota"
    assert all(f["refuted_by"] for f in rotas)
    assert all(f["state"] == "hipotese" for f in rotas)


def test_correlacao_entre_componentes(tmp_path):
    session, _ = _session(tmp_path)
    Investigation(session).run()
    chains = session.data.get("correlations") or []
    assert chains
    for c in chains:
        assert c["basis"], "correlação sem base é invenção"
        assert c["alternative_explanation"], "toda hipótese precisa de explicação alternativa"


# ---------------------------------------------------------------- 14 limites
def test_limite_de_tempo_por_etapa_interrompe_com_registro(tmp_path):
    session, _ = _session(tmp_path)
    relogio = iter(range(0, 10_000, 10))
    ctl = ExecutionController(session, Budget(stage_seconds=5, total_seconds=99_999),
                              clock=lambda: float(next(relogio)))
    inv = Investigation(session, controller=ctl)
    result = inv.run()
    assert result["state"] == "incompleta"
    assert "excedeu" in result["stopped"]
    etapa = session.stage("inventory")
    assert etapa["status"] == "interrompida"
    assert etapa["stop_reason"]
    # a prestação de contas não é omitida
    assert (session.reports_dir / "05_final_report.md").exists()


def test_limite_de_chamadas_de_ferramenta(tmp_path):
    session, _ = _session(tmp_path)
    ctl = ExecutionController(session, Budget(total_tool_calls=1))
    result = Investigation(session, controller=ctl).run()
    assert result["state"] == "incompleta"
    assert "chamadas de ferramenta" in result["stopped"]
    assert "limite" in (session.data["execution"].get("stop_reason") or "")


def test_deteccao_de_repeticao(tmp_path):
    session, _ = _session(tmp_path)
    ctl = ExecutionController(session, Budget(max_repeats=2))
    ctl.register_action("run_tool", {"cmd": "nmap -sV"})
    ctl.register_action("run_tool", {"cmd": "nmap -sV"})
    try:
        ctl.register_action("run_tool", {"cmd": "nmap -sV"})
    except RepeatedAction as exc:
        assert "repetida" in str(exc)
    else:  # pragma: no cover
        raise AssertionError("repetição não foi detectada")


def test_deteccao_de_ausencia_de_progresso(tmp_path):
    session, _ = _session(tmp_path)
    ctl = ExecutionController(session, Budget(max_stages_without_progress=2))
    session.execution["no_progress_streak"] = 2
    motivo = ctl.should_stop()
    assert "sem progresso" in motivo
    assert session.execution["stop_reason"] == motivo


# ---------------------------------------------------------------- 12/13
def test_cancelamento_controlado(tmp_path):
    session, _ = _session(tmp_path)
    inv = Investigation(session)
    inv.control.cancel()
    result = inv.run()
    assert result["state"] == "cancelada"
    assert "cancelada" in result["stopped"]
    assert session.state == "cancelada"
    assert (session.reports_dir / "05_final_report.md").exists()
    # retomada de sessão cancelada é recusada explicitamente
    again = inv.resume()
    assert again["state"] == "cancelada" and "não é retomável" in again["stopped"]


def test_interrupcao_e_retomada_preservam_contexto(tmp_path):
    session, _ = _session(tmp_path)
    inv = Investigation(session)
    primeira = inv.run(max_stages=3)
    assert primeira["executed"] == 3 and session.state == "incompleta"
    concluidas = [s["key"] for s in session.completed_stages()]
    assert concluidas[:3] == ["inventory", "architecture", "static_rules"]
    achar_antes = len(session.findings)
    proxima = session.next_stage()
    assert proxima["key"] not in concluidas

    retomada = inv.resume()
    assert retomada["state"] == "concluida"
    achar_depois = len(session.findings)
    assert achar_depois >= achar_antes
    chaves = [s["key"] for s in session.completed_stages()]
    assert chaves[:3] == concluidas[:3]
    # o relatório final foi refeito ao concluir, não reaproveitado da parada
    final = session.stage("final_report")
    assert not final.get("stop_reason")
    assert "parada controlada" not in final.get("conclusion", "").lower()
    assert (session.reports_dir / "05_final_report.md").exists()


def test_pausa_e_retomada(tmp_path):
    session, _ = _session(tmp_path)
    inv = Investigation(session)
    inv.pause()
    assert session.state == "pausada"
    inv.resume()
    assert session.state == "concluida"
    assert session.findings


def test_etapa_nao_aplicavel_e_registrada_sem_invencao(tmp_path):
    store = SessionStore(tmp_path / "inv")
    repo = tmp_path / "sem-git"
    repo.mkdir()
    (repo / "server.py").write_text("print('ok')\n", "utf-8")
    session = new_session(store, repo, "alpha")
    Investigation(session).run()
    patch_stage = session.stage("patch_review")
    assert patch_stage, "etapa não aplicável precisa de registro"
    assert patch_stage["status"] == "nao_aplicavel"
    assert "git" in patch_stage["conclusion"].lower()
    assert "não executada" in patch_stage["conclusion"].lower()


def test_retomada_nao_devolve_orcamento_de_tempo(tmp_path):
    """Pausar e retomar não pode zerar o tempo total já consumido."""
    from chattogitbounty.intel.control import Budget, ExecutionController
    from chattogitbounty.intel.sessions import SessionStore

    from intel_helpers import make_alpha, new_session

    store = SessionStore(tmp_path / "inv")
    sess = new_session(store, make_alpha(tmp_path), "alpha")
    agora = [0.0]
    ctl = ExecutionController(sess, Budget(total_seconds=10, stage_seconds=100),
                              clock=lambda: agora[0])
    ctl.register_action("a", {})
    assert ctl.elapsed_total() == 0.0
    agora[0] = 6.0
    ctl.begin_stage("s1")
    ctl.end_stage(progress=True)          # 6s de trabalho medido
    sess.execution["paused"] = True
    ctl.pause("teste")
    ctl.resume()                           # retomada em t=6
    assert ctl.elapsed_total() == 6.0
    agora[0] = 11.0
    with pytest.raises(Exception) as exc:
        ctl.begin_stage("s2")
    assert "orçamento total" in str(exc.value)
