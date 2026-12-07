"""Scope Validator — transforma a descrição livre de escopo em regras verificáveis.

O parser NÃO presume autorização: ele apenas estrutura o que foi declarado e
aponta inconsistências. Toda declaração de autorização continua sendo
declaração humana, não prova técnica — isso fica registrado na sessão.
"""
from __future__ import annotations

import re
from dataclasses import asdict, dataclass, field

from .targets import KIND_DOMAIN, KIND_LOCAL, KIND_REPO, Target

_DOMAIN = re.compile(r"(?:\*\.)?(?:[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?\.)+[a-zA-Z]{2,}")
_TLD_WILDCARD = re.compile(r"\*\.[a-z]{2,8}(?![\w.\-])")
_REPO = re.compile(r"\bgithub\.com/([A-Za-z0-9_.-]+)/([A-Za-z0-9_.-]+)")
_RATE = re.compile(r"(\d+(?:[.,]\d+)?)\s*(?:req|request|requisi[cç][õo]es|chamadas?)\s*(?:por|/)\s*(?:seg(?:undo)?|s)\b", re.I)
_RATE2 = re.compile(r"\b(?:rate|limite|m[aá]x(?:imo)?)\D{0,20}(\d+(?:[.,]\d+)?)\s*(?:/s|req)", re.I)
_PATH = re.compile(r"(?<![\w:./])((?:/[\w.\-]+){2,}/?)")
_LOCAL_URI = re.compile(r"local:(/[^\s,;|]+)")

_PROHIBIT_CUES = ("proibid", "não permitid", "nao permitid", "vedado", "não pode", "nao pode",
                  "sem dos", "sem ddos", "sem engenharia social", "sem brute", "sem exfiltra",
                  "sem explora", "sem persist", "proibido")
_RESTRICT_CUES = ("somente", "apenas", "só ", "restrito", "limite", "sem ", "exceto",
                  "não inclui", "nao inclui", "fora do escopo", "exclu")
_ENV_CUES = ("staging", "stage", "homolog", "teste", "test", "dev", "produção", "producao",
             "prod", "sandbox", "lab", "local")


@dataclass
class ScopeSpec:
    raw: str = ""
    program: str = ""
    domains: list = field(default_factory=list)
    subdomains: list = field(default_factory=list)
    repositories: list = field(default_factory=list)
    applications: list = field(default_factory=list)
    paths: list = field(default_factory=list)
    environments: list = field(default_factory=list)
    restrictions: list = field(default_factory=list)
    prohibited: list = field(default_factory=list)
    impact_limits: list = field(default_factory=list)
    rate_limit_per_sec: float | None = None
    notes: str = ""

    # ---------------------------------------------------------------- util
    def all_domains(self) -> list[str]:
        return list(dict.fromkeys(self.domains + self.subdomains))

    def to_dict(self) -> dict:
        return asdict(self)

    @classmethod
    def from_dict(cls, data: dict) -> "ScopeSpec":
        known = {k: data[k] for k in cls.__dataclass_fields__ if k in data}
        return cls(**known)

    def summary_lines(self) -> list[str]:
        def j(x):
            return ", ".join(x) if x else "-"
        return [
            f"programa: {self.program or '-'}",
            f"domínios: {j(self.domains)}",
            f"subdomínios: {j(self.subdomains)}",
            f"repositórios: {j(self.repositories)}",
            f"aplicações: {j(self.applications)}",
            f"caminhos locais: {j(self.paths)}",
            f"ambientes: {j(self.environments)}",
            f"restrições: {j(self.restrictions)}",
            f"operações proibidas: {j(self.prohibited)}",
            f"limites de impacto: {j(self.impact_limits)}",
            f"frequência máxima: {self.rate_limit_per_sec if self.rate_limit_per_sec else 'não declarada'}",
        ]


def _split_items(text: str) -> list[str]:
    parts = re.split(r"[,;\n]|(?:\s+e\s+)", text)
    return [p.strip(" .-•") for p in parts if p.strip(" .-•")]


def parse_scope(text: str) -> ScopeSpec:
    """Estrutura a descrição de escopo. Idempotente e tolerante a texto livre.

    O texto é quebrado em segmentos (linha, ``;`` ou ``|``) para que uma
    descrição de uma linha só não vire uma "restrição" única e inútil.
    """
    raw = (text or "").strip()
    spec = ScopeSpec(raw=raw, notes=raw[:500])
    if not raw:
        return spec

    lower = raw.lower()

    # programa (ex.: "programa HackerOne: Acme" / "HackerOne")
    m = re.search(r"(?:programa|program)\s*[:\-]?\s*([^\n,;|]{2,60})", raw, re.I)
    if m:
        spec.program = m.group(1).strip()
    else:
        for known in ("hackerone", "bugcrowd", "intigriti", "yeswehack", "google vrp",
                      "open bug bounty", "vdp"):
            if known in lower:
                spec.program = known.title()
                break

    segmentos = [seg.strip(" .-•\t") for seg in re.split(r"[\n;|]+", raw) if seg.strip(" .-•\t")]

    for seg in segmentos:
        low = seg.lower()
        domains = [d.lower().rstrip(".") for d in _DOMAIN.findall(seg)
                   if not d.lower().endswith("github.com")]
        exclusao = any(k in low for k in ("fora do escopo", "fora de escopo", "exclu",
                                          "out of scope"))
        if domains:
            if exclusao:
                spec.restrictions.extend(d for d in domains if d not in spec.restrictions)
            else:
                diz_subdominio = any(k in low for k in ("subdom", "sub-dom", "wildcard"))
                for d in domains:
                    bucket = spec.subdomains if (d.startswith("*.") or diz_subdominio) \
                        else spec.domains
                    if d not in bucket:
                        bucket.append(d)

        if "://" not in seg:
            for caminho in _LOCAL_URI.findall(seg) + _PATH.findall(seg):
                caminho = caminho.rstrip("/") or "/"
                if caminho not in spec.paths:
                    spec.paths.append(caminho)

        for owner, name in _REPO.findall(seg):
            repo = f"github.com/{owner}/{name}".lower()
            if repo not in spec.repositories:
                spec.repositories.append(repo)
        if "reposit" in low or "github" in low:
            for item in _split_items(seg):
                if re.match(r"^[\w.-]+/[\w.-]+$", item) and "github.com" not in item:
                    repo = f"github.com/{item}".lower()
                    if repo not in spec.repositories:
                        spec.repositories.append(repo)

        if any(cue in low for cue in _ENV_CUES) and not any(
                k in low for k in ("proibid", "proibido")):
            for word in _ENV_CUES:
                if word in low and word not in spec.environments:
                    spec.environments.append(word)

        if any(cue in low for cue in _PROHIBIT_CUES):
            if seg not in spec.prohibited:
                spec.prohibited.append(seg[:200])
        elif any(cue in low for cue in _RESTRICT_CUES):
            redundante = bool(domains) and exclusao and len(seg.split()) <= 4
            if seg not in spec.restrictions and not redundante:
                spec.restrictions.append(seg[:200])
        if any(k in low for k in ("impacto", "sem dos", "sem ddos", "sem exfiltra", "sem altera")):
            if seg not in spec.impact_limits:
                spec.impact_limits.append(seg[:200])

        if any(k in low for k in ("aplica", "app ", "api", "endpoint", "servi")):
            for item in _split_items(seg):
                item_limpo = item.strip()
                if (len(item_limpo) <= 80 and "/" in item_limpo and " " not in item_limpo
                        and not item_limpo.startswith("http") and ":" not in item_limpo
                        and not _DOMAIN.fullmatch(item_limpo)
                        and "github.com" not in item_limpo
                        and item_limpo not in spec.applications):
                    spec.applications.append(item_limpo)
    spec.applications = list(dict.fromkeys(spec.applications))[:40]

    m = _RATE.search(raw) or _RATE2.search(raw)
    if m:
        try:
            spec.rate_limit_per_sec = float(m.group(1).replace(",", "."))
        except (ValueError, IndexError):
            spec.rate_limit_per_sec = None
    return spec


# ---------------------------------------------------------------- validação
BLOCKING = "bloqueante"
WARNING = "aviso"
INFO = "info"


def validate_scope(spec: ScopeSpec, target: Target | None = None) -> list[dict]:
    """Inconsistências e lacunas do escopo declarado.

    `bloqueante` impede validação; `aviso` reduz a confiança e restringe a
    metodologia (ex.: sem frequência declarada, nada de tráfego ativo).
    """
    issues: list[dict] = []
    text = (spec.raw or "").strip()

    if len(text) < 4:
        issues.append({"code": "EMPTY_SCOPE", "level": BLOCKING,
                       "message": "escopo não informado."})
    if len(text) < 40:
        issues.append({"code": "THIN_DESCRIPTION", "level": WARNING,
                       "message": "descrição de escopo muito curta para sustentar decisões de escopo."})
    if not spec.all_domains() and not spec.repositories and not spec.applications \
            and not spec.paths:
        issues.append({"code": "NO_ASSETS", "level": BLOCKING,
                       "message": "nenhum domínio, repositório, aplicação ou caminho local "
                                  "identificado no escopo."})

    for d in spec.all_domains():
        if d.startswith("*.") and d[2:].count(".") < 1:
            issues.append({"code": "BROAD_WILDCARD", "level": BLOCKING,
                           "message": f"wildcard de TLD inteiro não é escopo válido: {d}"})
    for d in _TLD_WILDCARD.findall(text.lower()):
        issues.append({"code": "BROAD_WILDCARD", "level": BLOCKING,
                       "message": f"wildcard de TLD inteiro não é escopo válido: {d}"})

    joined = " ".join(spec.restrictions + spec.prohibited).lower()
    for d in spec.all_domains():
        base = d[2:] if d.startswith("*.") else d
        if base and base in joined and any(k in joined for k in ("fora do escopo", "exclu", "fora de escopo")):
            issues.append({"code": "IN_OUT_CONFLICT", "level": WARNING,
                           "message": f"{d} aparece como autorizado e como excluído; prevalece a exclusão."})

    if target is not None:
        if target.kind == KIND_REPO and not spec.repositories:
            issues.append({"code": "REPO_NOT_LISTED", "level": BLOCKING,
                           "message": "o alvo é um repositório, mas nenhum repositório foi autorizado."})
        if target.kind == KIND_DOMAIN:
            if not spec.all_domains():
                issues.append({"code": "DOMAIN_NOT_LISTED", "level": BLOCKING,
                               "message": "o alvo é um domínio, mas nenhum domínio foi autorizado."})
            elif not scope_covers(spec, target)[0]:
                issues.append({"code": "DOMAIN_NOT_LISTED", "level": BLOCKING,
                               "message": f"{target.canonical} não corresponde a nenhuma regra declarada."})
        if target.kind == KIND_LOCAL:
            if spec.paths:
                coberto, motivo = scope_covers(spec, target)
                if not coberto:
                    issues.append({"code": "PATH_NOT_LISTED", "level": BLOCKING,
                                   "message": f"o caminho do alvo não corresponde ao escopo "
                                              f"declarado: {motivo}."})
            elif not spec.repositories and not spec.applications and not spec.all_domains():
                issues.append({"code": "LOCAL_NO_CONTEXT", "level": WARNING,
                               "message": "alvo local sem aplicação/domínio declarado; a análise fica "
                                          "restrita ao material fornecido."})

    if not spec.prohibited:
        issues.append({"code": "NO_PROHIBITED_OPS", "level": WARNING,
                       "message": "nenhuma operação proibida declarada (DoS, engenharia social, "
                                  "exfiltração, alteração de dados)."})
    if spec.rate_limit_per_sec is None:
        issues.append({"code": "NO_RATE_LIMIT", "level": WARNING,
                       "message": "frequência máxima não declarada; nenhum teste ativo será proposto."})
    elif spec.rate_limit_per_sec > 20:
        issues.append({"code": "HIGH_RATE", "level": WARNING,
                       "message": f"frequência declarada alta ({spec.rate_limit_per_sec}/s); "
                                  "pode caracterizar impacto."})
    return issues


def blocking_issues(issues: list[dict]) -> list[dict]:
    return [i for i in issues if i.get("level") == BLOCKING]


def _resolver(caminho: str):
    from pathlib import Path

    try:
        return Path(caminho).expanduser().resolve()
    except (OSError, ValueError):
        return None


def scope_covers(spec: ScopeSpec, target: Target) -> tuple[bool, str]:
    """O alvo está dentro do escopo declarado? (só regras explícitas)."""
    if target.kind == KIND_REPO:
        if target.canonical in spec.repositories:
            return True, f"repositório declarado: {target.canonical}"
        return False, "repositório não consta no escopo declarado"
    if target.kind == KIND_DOMAIN:
        host = target.canonical
        for pattern in spec.all_domains():
            p = pattern.lower().rstrip(".")
            if p.startswith("*.") and (host == p[2:] or host.endswith("." + p[2:])):
                return True, f"coberto pela regra {pattern}"
            if host == p:
                return True, f"coberto pela regra {pattern}"
        return False, "domínio fora das regras declaradas"
    if target.kind == KIND_LOCAL:
        if not spec.paths:
            return True, "material local fornecido pelo próprio usuário (nenhum caminho no escopo)"
        alvo = _resolver(target.path or "")
        if alvo is None:
            return False, "caminho local inválido"
        for declarado in spec.paths:
            base = _resolver(declarado)
            if base is not None and (alvo == base or base in alvo.parents):
                return True, f"coberto pelo caminho declarado {declarado}"
        return False, "caminho do alvo não consta no escopo declarado"
    return False, "tipo de alvo sem regra de cobertura"
