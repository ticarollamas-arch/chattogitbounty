"""Guarda de recursos (RAM/sequencial), config e env_health."""
from __future__ import annotations

import re
from types import SimpleNamespace
from unittest.mock import patch

import pytest
from rich.console import Console

from chattogitbounty import resources
from chattogitbounty.config import Config
from chattogitbounty.runner import RunResult, run_tool
from chattogitbounty.tools import ToolContext


def test_mem_available_mb_retorna_int_linux():
    val = resources.mem_available_mb()
    if val is None:  # plataforma sem /proc/meminfo
        pytest.skip("sem /proc/meminfo")
    assert isinstance(val, int) and val > 0


def test_ram_guard_bloqueia_com_piso_alto_e_libera_com_zero():
    ok, why = resources.ram_guard(999_999)
    assert not ok and "RAM disponível" in why
    ok, why = resources.ram_guard(0)
    assert ok and why == ""


def test_min_ram_mb_env(monkeypatch):
    monkeypatch.setenv("CTGB_MIN_RAM_MB", "777")
    assert resources.min_ram_mb() == 777
    monkeypatch.setenv("CTGB_MIN_RAM_MB", "lixo")
    assert resources.min_ram_mb() == 450
    monkeypatch.delenv("CTGB_MIN_RAM_MB")
    assert resources.min_ram_mb() == 450


def test_config_carrega_min_ram_mb(monkeypatch):
    monkeypatch.setenv("CTGB_MIN_RAM_MB", "600")
    cfg = Config.load()
    assert cfg.min_ram_mb == 600


def test_slot_sequencial():
    assert resources.try_acquire_slot() is True
    assert resources.try_acquire_slot() is False   # ocupado
    resources.release_slot()
    assert resources.try_acquire_slot() is True    # livre de novo
    resources.release_slot()


def _fake_spec():
    return SimpleNamespace(name="ferramenta-x", category="recon", risk="read",
                           desc="x", install="x", needs_scope=False,
                           to_dict=lambda: {})


def test_run_tool_bloqueia_antes_de_confirmar_com_ram_baixa(monkeypatch):
    chamadas = []
    from chattogitbounty import catalog, discovery
    monkeypatch.setattr(catalog, "get", lambda n: _fake_spec())
    monkeypatch.setattr(discovery, "which", lambda n: "/bin/true")
    res = run_tool("ferramenta-x", [], mode="ask", min_ram_mb=999_999, confirm=lambda *a: chamadas.append(a))
    assert res.ok is False
    assert "RAM disponível" in res.blocked
    assert not chamadas          # NÃO pediu confirmação para algo que não roda


def test_run_tool_recusa_segunda_ferramenta_simultanea(monkeypatch):
    from chattogitbounty import catalog, discovery
    monkeypatch.setattr(catalog, "get", lambda n: _fake_spec())
    monkeypatch.setattr(discovery, "which", lambda n: "/bin/true")
    monkeypatch.setattr(resources, "ram_guard", lambda m=None: (True, ""))
    assert resources.try_acquire_slot()          # simula outra ferramenta em execução
    try:
        res = run_tool("ferramenta-x", [], mode="ask", confirm=lambda *a: True)
        assert "sequencial" in res.blocked and res.ok is False
    finally:
        resources.release_slot()


def test_run_tool_liberou_slot_apos_execucao(monkeypatch):
    from chattogitbounty import catalog, discovery
    monkeypatch.setattr(catalog, "get", lambda n: _fake_spec())
    monkeypatch.setattr(discovery, "which", lambda n: "/bin/true")
    res = run_tool("ferramenta-x", [], mode="ask", confirm=lambda *a: True)
    assert res.ok is True                        # /bin/true executa com exit 0
    assert resources.try_acquire_slot() is True  # slot foi liberado no finally
    resources.release_slot()


def test_env_health_listando_ambiente(tmp_path):
    from chattogitbounty.tools.security import env_health
    cfg = Config()
    ctx = ToolContext(cwd=tmp_path, config=cfg, console=Console(),
                      scope=SimpleNamespace(check=lambda t: (False, "x")), ask=lambda *a: True)
    out = env_health(ctx, check_updates=False)
    assert "[STATUS DE ATUALIZAÇÃO & AMBIENTE]" in out
    assert "RAM disponível" in out
    assert "Ferramentas críticas instaladas" in out
