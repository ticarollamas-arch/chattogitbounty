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
