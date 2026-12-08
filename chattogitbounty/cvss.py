"""Calculadora CVSS 3.1 real (score base) + mapa CWE → OWASP.

Implementa a fórmula oficial do CVSS v3.1 (FIRST.org) a partir do vetor
(`CVSS:3.1/AV:.../AC:.../PR:.../UI:.../S:.../C:.../I:.../A:...`). O score é
**calculado**, nunca estimado: sem um vetor válido não há número. Isso impede
que um relatório de bug bounty leve um CVSS inventado — um score falso queima a
conta da pesquisadora no programa.

Uso típico::

    from chattogitbounty import cvss
    r = cvss.score("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H")
    r.base          # 9.8
    r.severidade    # "critica"
    r.rotulo        # "Critical"
    r.vetor         # vetor normalizado

Referência: https://www.first.org/cvss/v3.1/specification-document (seção 7.1).
"""
from __future__ import annotations

import math
from dataclasses import dataclass

# ---------------------------------------------------------------- pesos oficiais
_AV = {"N": 0.85, "A": 0.62, "L": 0.55, "P": 0.2}
_AC = {"L": 0.77, "H": 0.44}
# PR depende do Escopo (Scope): mudado (C) muda o peso de L e H.
_PR_U = {"N": 0.85, "L": 0.62, "H": 0.27}
_PR_C = {"N": 0.85, "L": 0.68, "H": 0.5}
_UI = {"N": 0.85, "R": 0.62}
_CIA = {"H": 0.56, "L": 0.22, "N": 0.0}
_SCOPE = {"U", "C"}

# métrica -> (conjunto de valores válidos, obrigatória?)
_ORDER = ["AV", "AC", "PR", "UI", "S", "C", "I", "A"]
_VALID = {
    "AV": set(_AV), "AC": set(_AC), "PR": {"N", "L", "H"}, "UI": set(_UI),
    "S": _SCOPE, "C": set(_CIA), "I": set(_CIA), "A": set(_CIA),
}

# nomes legíveis (para o relatório)
_NOMES = {
    "AV": "Vetor de ataque", "AC": "Complexidade", "PR": "Privilégios",
    "UI": "Interação do usuário", "S": "Escopo", "C": "Confidencialidade",
    "I": "Integridade", "A": "Disponibilidade",
}


class CVSSError(ValueError):
    """Vetor CVSS ausente, malformado ou com valor inválido."""


@dataclass(frozen=True)
class Resultado:
    base: float            # score base 0.0–10.0
    rotulo: str            # None/Low/Medium/High/Critical (padrão CVSS)
    severidade: str        # baixa/media/alta/critica (pt-BR, usado no relatório)
    vetor: str             # vetor normalizado (CVSS:3.1/...)
    metricas: dict         # {AV: N, AC: L, ...}

    def __str__(self) -> str:
        return f"CVSS 3.1 {self.base:.1f} ({self.rotulo}) — {self.vetor}"


def _roundup(x: float) -> float:
    """Roundup oficial do CVSS 3.1 (seção 7.1): menor valor com 1 casa decimal >= x."""
    i = round(x * 100000)
    if i % 10000 == 0:
        return i / 100000.0
    return (math.floor(i / 10000) + 1) / 10.0


def rotulo_severidade(base: float) -> str:
    """Rating qualitativo oficial do CVSS 3.1 a partir do score base."""
    if base <= 0:
        return "None"
    if base < 4.0:
        return "Low"
    if base < 7.0:
        return "Medium"
    if base < 9.0:
        return "High"
    return "Critical"


def severidade_pt(base: float) -> str:
    """Mapeia o rating para o rótulo pt-BR usado em make_report (baixa/media/alta/critica)."""
    return {"None": "informativa", "Low": "baixa", "Medium": "media",
            "High": "alta", "Critical": "critica"}[rotulo_severidade(base)]


def parse_vetor(vetor: str) -> dict:
    """Valida e normaliza o vetor. Levanta CVSSError se faltar métrica ou valor inválido."""
    if not vetor or not isinstance(vetor, str):
        raise CVSSError("vetor CVSS vazio — informe CVSS:3.1/AV:.../.../A:...")
    texto = vetor.strip()
    partes = texto.split("/")
    metricas: dict[str, str] = {}
    prefixo_ok = False
    for p in partes:
        p = p.strip()
        if not p:
            continue
        if p.upper().startswith("CVSS:"):
            versao = p.split(":", 1)[1].strip()
            if versao not in ("3.1", "3.0"):
                raise CVSSError(f"versão CVSS '{versao}' não suportada; use 3.1")
            prefixo_ok = True
            continue
        if ":" not in p:
            raise CVSSError(f"trecho inválido no vetor: '{p}'")
        chave, valor = p.split(":", 1)
        chave, valor = chave.strip().upper(), valor.strip().upper()
        if chave in _VALID:
            metricas[chave] = valor
    if not prefixo_ok:
        raise CVSSError("falta o prefixo 'CVSS:3.1/' no vetor")
    faltando = [m for m in _ORDER if m not in metricas]
    if faltando:
        raise CVSSError("métricas base ausentes: " + ", ".join(faltando))
    for m, v in metricas.items():
        if v not in _VALID[m]:
            raise CVSSError(f"valor inválido {m}:{v} (esperado um de {sorted(_VALID[m])})")
    return metricas


def score(vetor: str) -> Resultado:
    """Calcula o score base CVSS 3.1 a partir do vetor. Nunca estima: exige vetor válido."""
    m = parse_vetor(vetor)
    scope_changed = m["S"] == "C"
    pr_tab = _PR_C if scope_changed else _PR_U

    exploitability = 8.22 * _AV[m["AV"]] * _AC[m["AC"]] * pr_tab[m["PR"]] * _UI[m["UI"]]
    iss = 1 - (1 - _CIA[m["C"]]) * (1 - _CIA[m["I"]]) * (1 - _CIA[m["A"]])
    if scope_changed:
        impact = 7.52 * (iss - 0.029) - 3.25 * (iss - 0.02) ** 15
    else:
        impact = 6.42 * iss

    if impact <= 0:
        base = 0.0
    elif scope_changed:
        base = _roundup(min(1.08 * (impact + exploitability), 10))
    else:
        base = _roundup(min(impact + exploitability, 10))

    vetor_norm = "CVSS:3.1/" + "/".join(f"{k}:{m[k]}" for k in _ORDER)
    return Resultado(base=base, rotulo=rotulo_severidade(base),
                     severidade=severidade_pt(base), vetor=vetor_norm, metricas=m)


# ---------------------------------------------------------------- CWE → OWASP
# Mapa CWE -> categoria OWASP Top 10 2021 (web) e API Security Top 10 2023.
# Usado para a matriz de cobertura: dado um CWE do achado, dizer que classe cobre.
CWE_OWASP: dict[str, str] = {
    # A01 Broken Access Control / API1-API5
    "CWE-22": "A01:2021 Broken Access Control (Path Traversal)",
    "CWE-23": "A01:2021 Broken Access Control",
    "CWE-284": "A01:2021 Broken Access Control",
    "CWE-285": "A01:2021 Broken Access Control",
    "CWE-639": "API1:2023 Broken Object Level Authorization (IDOR/BOLA)",
    "CWE-862": "API5:2023 Broken Function Level Authorization",
    "CWE-863": "API3:2023 Broken Object Property Level Authorization",
    "CWE-566": "A01:2021 Broken Access Control",
    # A02 Cryptographic Failures
    "CWE-327": "A02:2021 Cryptographic Failures",
    "CWE-328": "A02:2021 Cryptographic Failures",
    "CWE-326": "A02:2021 Cryptographic Failures",
    "CWE-319": "A02:2021 Cryptographic Failures (Cleartext Transmission)",
    # A03 Injection
    "CWE-89": "A03:2021 Injection (SQLi)",
    "CWE-79": "A03:2021 Injection (XSS)",
    "CWE-78": "A03:2021 Injection (OS Command)",
    "CWE-77": "A03:2021 Injection (Command)",
    "CWE-90": "A03:2021 Injection (LDAP)",
    "CWE-91": "A03:2021 Injection (XML/XPath)",
    "CWE-94": "A03:2021 Injection (Code)",
    "CWE-943": "A03:2021 Injection (NoSQL)",
    # A04 Insecure Design
    "CWE-840": "A04:2021 Insecure Design",
    "CWE-269": "A04:2021 Insecure Design (Privilege Management)",
    # A05 Security Misconfiguration / API8
    "CWE-16": "A05:2021 Security Misconfiguration",
    "CWE-732": "A05:2021 Security Misconfiguration (Permissions)",
    "CWE-611": "A05:2021 Security Misconfiguration (XXE)",
    "CWE-614": "A05:2021 Security Misconfiguration (Cookie)",
    # A06 Vulnerable Components
    "CWE-1035": "A06:2021 Vulnerable and Outdated Components",
    "CWE-1104": "A06:2021 Vulnerable and Outdated Components",
    # A07 Identification and Authentication Failures / API2
    "CWE-287": "A07:2021 Identification and Authentication Failures",
    "CWE-384": "A07:2021 Auth Failures (Session Fixation)",
    "CWE-307": "API2:2023 Broken Authentication (Brute Force)",
    "CWE-521": "A07:2021 Auth Failures (Weak Password)",
    "CWE-798": "A07:2021 Auth Failures (Hardcoded Credentials)",
    # A08 Software and Data Integrity
    "CWE-502": "A08:2021 Software and Data Integrity (Deserialization)",
    "CWE-345": "A08:2021 Software and Data Integrity",
    # A09 Logging and Monitoring
    "CWE-778": "A09:2021 Security Logging and Monitoring Failures",
    "CWE-532": "A09:2021 Logging Failures (Sensitive Info in Log)",
    # A10 SSRF / API7
    "CWE-918": "A10:2021 Server-Side Request Forgery (SSRF)",
    # Exposição de dados sensíveis / API3
    "CWE-200": "A01:2021 Sensitive Information Exposure",
    "CWE-213": "API3:2023 Excessive Data Exposure",
    # Falta de rate limit / API4
    "CWE-770": "API4:2023 Unrestricted Resource Consumption (sem rate limit)",
}


def _norm_cwe(cwe: str) -> str:
    """Normaliza 'cwe-89', '89', 'CWE 89' -> 'CWE-89'."""
    if not cwe:
        return ""
    import re
    m = re.search(r"(\d{1,5})", str(cwe))
    return f"CWE-{m.group(1)}" if m else ""


def owasp_de_cwe(cwe: str) -> str:
    """Retorna a categoria OWASP/API para um CWE, ou '' se não mapeado."""
    return CWE_OWASP.get(_norm_cwe(cwe), "")
