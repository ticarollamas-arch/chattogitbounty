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

from . import cvss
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


def _cvss_linha(cvss_vetor: str, severidade: str) -> tuple[str, str]:
    """Devolve (linha_severidade, linha_cvss). CVSS é CALCULADO do vetor, nunca inventado.

    Sem vetor: não há score. A severidade declarada é mantida, mas marcada como não
    calculada — um relatório para HackerOne/Bugcrowd não deve carregar score estimado.
    """
    if cvss_vetor:
        try:
            r = cvss.score(cvss_vetor)
            sev = r.severidade
            linha_sev = f"- **Severidade:** {sev} (CVSS 3.1 **{r.base:.1f}** · {r.rotulo})"
            linha_cvss = f"- **Vetor CVSS 3.1:** `{r.vetor}`"
            return linha_sev, linha_cvss
        except cvss.CVSSError as exc:
            linha_sev = f"- **Severidade:** {severidade} (vetor CVSS inválido: {exc})"
            return linha_sev, "- **Vetor CVSS 3.1:** _(vetor inválido — corrija e refaça)_"
    linha_sev = f"- **Severidade:** {severidade} (CVSS não calculado)"
    linha_cvss = "- **Vetor CVSS 3.1:** _(informe o vetor AV:/AC:/PR:/UI:/S:/C:/I:/A: para calcular)_"
    return linha_sev, linha_cvss


def write_report(case: str | Path, *, titulo: str, programa: str = "", severidade: str = "media",
                 cwe: str = "", resumo: str = "", ativos: list[str] | None = None,
                 passos: list[str] | None = None, poc: str = "", impacto: str = "",
                 remediacao: str = "", referencias: list[str] | None = None,
                 cvss_vetor: str = "",
                 autor: str = "Ana Caroline Lamas — CyberHuntLab") -> str:
    case = Path(case)
    case.mkdir(parents=True, exist_ok=True)
    ativos = ativos or []
    passos = passos or []
    referencias = referencias or []
    evid = sorted((case / "evidencias").glob("*")) if (case / "evidencias").exists() else []
    linha_sev, linha_cvss = _cvss_linha(cvss_vetor, severidade)
    owasp = cvss.owasp_de_cwe(cwe)
    cwe_linha = f"- **CWE:** {cwe or '-'}" + (f" → {owasp}" if owasp else "")
    md = [
        f"# {titulo}", "",
        f"- **Programa/Escopo:** {programa or '-'}",
        linha_sev,
        linha_cvss,
        cwe_linha,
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
