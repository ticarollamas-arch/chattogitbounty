"""Testes da calculadora CVSS 3.1 e do mapa CWE → OWASP.

Os três vetores conhecidos (9.8, 7.5, 5.3) são os casos de aceite do prompt de
evolução 4.0. Validamos também scope-changed, roundup, rótulos, vetor inválido e
a ligação no relatório (make_report nunca inventa score).
"""
import pytest

from chattogitbounty import cvss


# ---------------------------------------------------------------- score base
@pytest.mark.parametrize("vetor,esperado,sev_pt,rotulo", [
    # critérios de aceite do prompt 4.0
    ("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H", 9.8, "critica", "Critical"),
    ("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N", 7.5, "alta", "High"),
    ("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:N/A:N", 5.3, "media", "Medium"),
    # scope changed (fórmula diferente) e local
    ("CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:C/C:L/I:L/A:N", 6.4, "media", "Medium"),
    ("CVSS:3.1/AV:L/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:H", 7.8, "alta", "High"),
    # sem impacto -> 0.0 / None
    ("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:N", 0.0, "informativa", "None"),
])
def test_score_vetores_conhecidos(vetor, esperado, sev_pt, rotulo):
    r = cvss.score(vetor)
    assert r.base == esperado
    assert r.severidade == sev_pt
    assert r.rotulo == rotulo


def test_vetor_normalizado_na_ordem_canonica():
    r = cvss.score("CVSS:3.1/C:H/I:H/A:H/AV:N/AC:L/PR:N/UI:N/S:U")  # fora de ordem
    assert r.vetor == "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"
    assert r.base == 9.8


def test_roundup_oficial():
    # 1.0 exato não deve virar 1.1; valores com fração sobem para a próxima décima.
    assert cvss._roundup(4.0) == 4.0
    assert cvss._roundup(4.01) == 4.1
    assert cvss._roundup(4.00001) == 4.1


@pytest.mark.parametrize("base,rotulo", [
    (0.0, "None"), (0.1, "Low"), (3.9, "Low"), (4.0, "Medium"),
    (6.9, "Medium"), (7.0, "High"), (8.9, "High"), (9.0, "Critical"), (10.0, "Critical"),
])
def test_rotulo_severidade(base, rotulo):
    assert cvss.rotulo_severidade(base) == rotulo


# ---------------------------------------------------------------- vetores inválidos
@pytest.mark.parametrize("ruim", [
    "", "lixo", None,
    "CVSS:3.1/AV:N/AC:L",                                   # faltam métricas
    "AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",                  # sem prefixo
    "CVSS:3.1/AV:X/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",         # valor inválido
    "CVSS:2.0/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",         # versão não suportada
])
def test_vetor_invalido_levanta(ruim):
    with pytest.raises(cvss.CVSSError):
        cvss.score(ruim)


# ---------------------------------------------------------------- CWE -> OWASP
@pytest.mark.parametrize("cwe,contem", [
    ("CWE-639", "BOLA"),
    ("cwe-89", "SQLi"),
    ("CWE-79", "XSS"),
    ("CWE-918", "SSRF"),
    ("89", "SQLi"),
])
def test_cwe_para_owasp(cwe, contem):
    assert contem in cvss.owasp_de_cwe(cwe)


def test_cwe_nao_mapeado_devolve_vazio():
    assert cvss.owasp_de_cwe("CWE-99999") == ""
    assert cvss.owasp_de_cwe("") == ""


# ---------------------------------------------------------------- relatório
def test_relatorio_calcula_cvss_do_vetor(tmp_path):
    from chattogitbounty import report
    case = report.new_case("idor teste")
    out = report.write_report(
        case, titulo="[CWE-639] IDOR em /api/user", severidade="media", cwe="CWE-639",
        cvss_vetor="CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:N/A:N")
    texto = open(out, encoding="utf-8").read()
    assert "CVSS 3.1 **6.5**" in texto          # score calculado, não inventado
    assert "CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:N/A:N" in texto
    assert "BOLA" in texto                        # CWE->OWASP anexado
    assert "(ex.:" not in texto                   # sumiu o texto de exemplo antigo


def test_relatorio_sem_vetor_nao_inventa_score(tmp_path):
    from chattogitbounty import report
    case = report.new_case("sem vetor")
    out = report.write_report(case, titulo="Achado sem vetor", severidade="alta")
    texto = open(out, encoding="utf-8").read()
    assert "CVSS não calculado" in texto
    assert "ex.: 7" not in texto and "ex.: 9" not in texto  # nenhum score de exemplo


def test_relatorio_vetor_invalido_nao_quebra(tmp_path):
    from chattogitbounty import report
    case = report.new_case("vetor ruim")
    out = report.write_report(case, titulo="Vetor ruim", severidade="alta",
                              cvss_vetor="CVSS:3.1/AV:Z/AC:L")
    texto = open(out, encoding="utf-8").read()
    assert "inválido" in texto
