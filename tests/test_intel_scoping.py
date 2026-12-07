"""Testes do Scope Validator: estruturação, inconsistências e cobertura."""
from __future__ import annotations

from chattogitbounty.intel.scoping import (  # noqa: I001
    blocking_issues, parse_scope, scope_covers, validate_scope)
from chattogitbounty.intel.targets import build_target

from intel_helpers import scope_for


def test_parse_de_escopo_extrai_regras_reais():
    spec = parse_scope(
        "programa: Acme VDP\n"
        "em escopo: app.acme.com, *.api.acme.com\n"
        "fora do escopo: admin.acme.com\n"
        "repositorio github.com/acme/backend\n"
        "somente ambiente de teste\n"
        "proibido DoS e engenharia social\n"
        "limite 3 req/s")
    assert "app.acme.com" in spec.domains
    assert "*.api.acme.com" in spec.subdomains
    assert "github.com/acme/backend" in spec.repositories
    assert spec.rate_limit_per_sec == 3
    assert any("DoS" in p for p in spec.prohibited)
    assert any("admin.acme.com" in r for r in spec.restrictions)
    assert spec.program.lower().startswith("acme")


def test_escopo_vazio_e_bloqueante():
    spec = parse_scope("")
    issues = validate_scope(spec)
    assert blocking_issues(issues)
    assert {i["code"] for i in issues} >= {"EMPTY_SCOPE", "NO_ASSETS"}


def test_escopo_sem_recurso_autorizado_e_bloqueante():
    issues = validate_scope(parse_scope("programa X, vou investigar depois"))
    assert "NO_ASSETS" in {i["code"] for i in blocking_issues(issues)}


def test_wildcard_de_tld_e_bloqueante():
    issues = validate_scope(parse_scope("em escopo: *.com"))
    assert "BROAD_WILDCARD" in {i["code"] for i in blocking_issues(issues)}


def test_repositorio_fora_da_lista_bloqueia(tmp_path):
    target = build_target("https://github.com/acme/outro")
    spec = parse_scope("em escopo: app.acme.com\nproibido DoS\nlimite 2 req/s")
    issues = validate_scope(spec, target)
    assert "REPO_NOT_LISTED" in {i["code"] for i in blocking_issues(issues)}


def test_dominio_alvo_precisa_estar_coberto():
    target = build_target("app.acme.com")
    spec = parse_scope("em escopo: outro.acme.com\nproibido DoS\nlimite 2 req/s")
    issues = validate_scope(spec, target)
    assert "DOMAIN_NOT_LISTED" in {i["code"] for i in blocking_issues(issues)}
    assert not scope_covers(spec, target)[0]


def test_subdominio_wildcard_cobre_alvo():
    target = build_target("api.acme.com")
    spec = parse_scope("em escopo: *.acme.com\nproibido DoS\nlimite 2 req/s")
    ok, why = scope_covers(spec, target)
    assert ok and "*.acme.com" in why


def test_avisos_nao_bloqueiam_mas_ficam_registrados(tmp_path):
    spec = parse_scope("em escopo: app.acme.com\nrepositorio github.com/acme/app")
    issues = validate_scope(spec, build_target("https://github.com/acme/app"))
    assert not blocking_issues(issues)
    codes = {i["code"] for i in issues}
    assert "NO_RATE_LIMIT" in codes and "NO_PROHIBITED_OPS" in codes


def test_escopo_valido_passa(tmp_path):
    target = build_target(str(tmp_path))
    spec = parse_scope(scope_for("alpha"))
    assert not blocking_issues(validate_scope(spec, target))


# --------------------------------------------------- escopo com material local
def test_escopo_reconhece_caminho_local_e_dispensa_ativos_de_rede(tmp_path):
    from chattogitbounty.intel.scoping import parse_scope, scope_covers, validate_scope
    from chattogitbounty.intel.targets import build_target

    alvo_dir = tmp_path / "app-local"
    alvo_dir.mkdir()
    texto = (f"programa: correção local\nem escopo: {alvo_dir}\n"
             "aplicação local do próprio dono\nambiente: local\n"
             "proibido DoS e engenharia social\nlimite 2 req/s")
    spec = parse_scope(texto)
    assert str(alvo_dir) in spec.paths
    codigos = [i["code"] for i in validate_scope(spec, build_target(str(alvo_dir)))]
    assert "NO_ASSETS" not in codigos and "PATH_NOT_LISTED" not in codigos
    coberto, motivo = scope_covers(spec, build_target(str(alvo_dir)))
    assert coberto and "caminho declarado" in motivo


def test_alvo_local_fora_dos_caminhos_declarados_e_bloqueado(tmp_path):
    from chattogitbounty.intel.scoping import parse_scope, scope_covers, validate_scope
    from chattogitbounty.intel.targets import build_target

    autorizado = tmp_path / "autorizado"
    outro = tmp_path / "outro"
    autorizado.mkdir()
    outro.mkdir()
    spec = parse_scope(f"programa: local\nem escopo: {autorizado}\n"
                       "proibido DoS\nlimite 1 req/s")
    issues = validate_scope(spec, build_target(str(outro)))
    assert any(i["code"] == "PATH_NOT_LISTED" and i["level"] == "bloqueante" for i in issues)
    assert scope_covers(spec, build_target(str(outro)))[0] is False


def test_alvo_local_aceito_quando_caminho_autorizado_e_ancestral(tmp_path):
    from chattogitbounty.intel.scoping import parse_scope, scope_covers
    from chattogitbounty.intel.targets import build_target

    raiz = tmp_path / "monorepo"
    filho = raiz / "servico"
    filho.mkdir(parents=True)
    spec = parse_scope(f"em escopo: {raiz}\nproibido DoS\nlimite 1 req/s")
    assert scope_covers(spec, build_target(str(filho)))[0] is True
