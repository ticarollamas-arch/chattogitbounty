"""Casos e relatórios técnicos.

Cada operação pode abrir um "caso" em ~/.chattogitbounty/casos/<slug>/, onde o
agente guarda evidências (saídas reais das ferramentas) e gera um relatório
técnico em Markdown no padrão aceito por programas de bug bounty/pentest.
"""
from __future__ import annotations

import json
import re
import time
import unicodedata
from pathlib import Path

from .config import CASES_DIR


def _slug(t: str) -> str:
    t = unicodedata.normalize("NFKD", t or "").encode("ascii", "ignore").decode().lower()
    return re.sub(r"[^a-z0-9]+", "-", t).strip("-")[:40] or "caso"


def new_case(nome: str) -> Path:
    case = CASES_DIR / f"{time.strftime('%Y%m%d-%H%M%S')}-{_slug(nome)}"
    (case / "evidencias").mkdir(parents=True, exist_ok=True)
    (case / "meta.json").write_text(json.dumps(
        {"nome": nome, "criado": time.strftime("%Y-%m-%dT%H:%M:%S")}, ensure_ascii=False, indent=2), "utf-8")
    return case


def add_evidence(case: str | Path, label: str, conteudo: str) -> str:
    case = Path(case)
    ev = case / "evidencias"
    ev.mkdir(parents=True, exist_ok=True)
    fp = ev / f"{_slug(label)}.txt"
    fp.write_text(conteudo, "utf-8")
    return str(fp)


_CVSS = {"baixa": "CVSS 3.1 (ex.: 3.1 AV:N/AC:H/...)", "media": "CVSS 3.1 (ex.: 5.x)",
         "alta": "CVSS 3.1 (ex.: 7.x–8.x)", "critica": "CVSS 3.1 (ex.: 9.x–10)"}


def write_report(case: str | Path, *, titulo: str, programa: str = "", severidade: str = "media",
                 cwe: str = "", resumo: str = "", ativos: list[str] | None = None,
                 passos: list[str] | None = None, poc: str = "", impacto: str = "",
                 remediacao: str = "", referencias: list[str] | None = None,
                 autor: str = "Ana Caroline Lamas — CyberHuntLab") -> str:
    case = Path(case)
    case.mkdir(parents=True, exist_ok=True)
    ativos = ativos or []
    passos = passos or []
    referencias = referencias or []
    evid = sorted((case / "evidencias").glob("*")) if (case / "evidencias").exists() else []
    md = [
        f"# {titulo}", "",
        f"- **Programa/Escopo:** {programa or '-'}",
        f"- **Severidade:** {severidade} ({_CVSS.get(severidade.lower(), 'CVSS 3.1')})",
        f"- **CWE:** {cwe or '-'}",
        f"- **Autora:** {autor}",
        f"- **Data:** {time.strftime('%Y-%m-%d %H:%M')}", "",
        "## Resumo", resumo or "_(preencher)_", "",
        "## Ativos afetados",
        *([f"- {a}" for a in ativos] or ["- _(preencher)_"]), "",
        "## Passos para reproduzir",
        *([f"{i}. {p}" for i, p in enumerate(passos, 1)] or ["1. _(preencher)_"]), "",
        "## Prova de conceito (PoC)", "```", poc or "(anexar evidência mínima)", "```", "",
        "## Impacto", impacto or "_(preencher)_", "",
        "## Remediação", remediacao or "_(preencher)_", "",
        "## Evidências anexadas",
        *([f"- `{e.name}`" for e in evid] or ["- _(nenhuma)_"]), "",
        "## Referências",
        *([f"- {r}" for r in referencias] or ["- _(preencher)_"]), "",
        "---", "_Pesquisa de segurança autorizada. Teste apenas alvos em escopo._",
    ]
    out = case / "relatorio.md"
    out.write_text("\n".join(md), "utf-8")
    return str(out)
