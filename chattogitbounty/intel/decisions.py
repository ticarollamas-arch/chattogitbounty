"""Intelligent Decision Parser — interpretação de aprovação/recusa em linguagem natural.

Problema corrigido: a versão anterior comparava a resposta bruta com
``("s", "sim", "y", "yes")``. Isso recusava "Sim, pode continuar", aceitava
qualquer coisa gravada como aprovação por ferramenta (``allowed_tools``) e não
detectava respostas contraditórias.

Aqui a decisão é interpretada por cláusula, com escopo de operação explícito:
uma permissão vale para o fingerprint exato da operação aprovada. Outra
operação exige nova decisão.
"""
from __future__ import annotations

import hashlib
import json
import re
import time
import unicodedata
from dataclasses import dataclass, field

APPROVE = "approve"
DENY = "deny"
CLARIFY = "clarify"

STATIC_ONLY = "static_only"

# Palavras que só valem como decisão quando aparecem isoladas/claras.
_APPROVE_TOKENS = {"s", "sim", "y", "yes", "ok", "okay", "claro", "pode", "podem",
                   "autorizo", "aprovado", "aprovo", "confirmo", "confirmado",
                   "continue", "prossiga", "prosseguir", "execute", "faca", "manda",
                   "aceito", "vai", "positivo"}
_DENY_TOKENS = {"n", "nao", "no", "nope", "recuso", "recusado", "negado", "nego",
                "cancelar", "cancela", "pare", "stop", "aborta", "abortar",
                "dispenso", "discordo", "negativo"}
_NEGATORS = {"nao", "nunca", "jamais", "nem"}
_LIMIT_CUES = ("somente", "apenas", "só", "so ", "sem ", "exceto", "restrit", "limitad",
               "nada de", "exclusivamente")
_STATIC_CUES = ("estatic", "statica", "estática", "análise estática", "analise estatica",
                "sem execu", "sem rodar", "sem testes ativos", "sem tráfego", "sem trafego")
_CONTRAST = ("mas", "porem", "porém", "entretanto", "contudo", "todavia")

_CLAUSE_SPLIT = re.compile(r"[,.;!?\n]+")


def _norm(text: str) -> str:
    t = unicodedata.normalize("NFKD", (text or "").lower())
    t = "".join(c for c in t if not unicodedata.combining(c))
    return re.sub(r"\s+", " ", t).strip()


@dataclass
class Operation:
    """Ação concreta que se pede autorização para executar."""
    kind: str
    description: str = ""
    target: str = ""
    args: dict = field(default_factory=dict)

    @property
    def fingerprint(self) -> str:
        payload = json.dumps({"kind": self.kind, "target": self.target,
                              "args": self.args}, sort_keys=True, ensure_ascii=False)
        return hashlib.sha1(payload.encode("utf-8")).hexdigest()[:16]

    def to_dict(self) -> dict:
        return {"kind": self.kind, "description": self.description,
                "target": self.target, "args": self.args,
                "fingerprint": self.fingerprint}


@dataclass
class Decision:
    raw: str
    intent: str                       # approve | deny | clarify
    limitation: str = ""              # ex.: static_only
    limitation_text: str = ""
    note: str = ""
    confidence: float = 0.0
    conflicts: list = field(default_factory=list)
    operation_fingerprint: str = ""
    operation_description: str = ""
    at: str = ""

    @property
    def approved(self) -> bool:
        return self.intent == APPROVE

    @property
    def denied(self) -> bool:
        return self.intent == DENY

    @property
    def needs_clarification(self) -> bool:
        return self.intent == CLARIFY

    @property
    def allows_dynamic(self) -> bool:
        return self.approved and self.limitation != STATIC_ONLY

    def to_dict(self) -> dict:
        return {"raw": self.raw, "intent": self.intent, "limitation": self.limitation,
                "limitation_text": self.limitation_text, "note": self.note,
                "confidence": self.confidence, "conflicts": list(self.conflicts),
                "operation_fingerprint": self.operation_fingerprint,
                "operation_description": self.operation_description,
                "at": self.at}

    def explain(self) -> str:
        if self.intent == APPROVE:
            base = "aprovado"
            if self.limitation:
                base += f" com limitação: {self.limitation_text or self.limitation}"
            if self.note:
                base += f" · observação registrada: {self.note}"
            return base
        if self.intent == DENY:
            return "recusado" + (f" · observação registrada: {self.note}" if self.note else "")
        return "ambíguo — preciso de confirmação explícita" + (
            f" (sinais conflitantes: {', '.join(self.conflicts)})" if self.conflicts else "")


def _cues_in_clause(clause: str) -> tuple[list[str], list[str]]:
    """Detecta sinais de aprovação/recusa numa cláusula, respeitando negação."""
    tokens = re.findall(r"[a-z0-9]+", clause)
    approve, deny = [], []
    for i, tok in enumerate(tokens):
        negated = any(tokens[j] in _NEGATORS for j in range(max(0, i - 2), i))
        if tok in _DENY_TOKENS:
            deny.append(tok)
        elif tok in _APPROVE_TOKENS:
            if negated:
                deny.append(f"nao {tok}")
            else:
                approve.append(tok)
    return approve, deny


def _extract_limitation(raw: str) -> tuple[str, str]:
    norm = _norm(raw)
    if any(cue in norm for cue in _LIMIT_CUES) or any(c in norm for c in _STATIC_CUES):
        if any(cue in norm for cue in _STATIC_CUES):
            return STATIC_ONLY, "somente análise estática"
        # limitação explícita diferente de 'estático'
        idx = min((norm.find(cue) for cue in _LIMIT_CUES if cue in norm), default=-1)
        if idx >= 0:
            return "custom", raw[idx:].strip(" .")
        return "custom", raw.strip()
    return "", ""


def _extract_note(raw: str, first_deny_token: str) -> str:
    norm_frag = re.escape(first_deny_token)
    rest = re.sub(r"^[\W_]*" + norm_frag + r"\b[,\s]*", "", raw, count=1, flags=re.I)
    rest = rest.strip(" .;:-")
    if rest and _norm(rest) in {"mas", "porem", "entretanto", "contudo"}:
        return ""
    return rest[:400]


def parse_decision(raw: str, operation: Operation | None = None,
                   default: str = CLARIFY) -> Decision:
    """Interpreta a resposta completa do usuário para a operação apresentada.

    Regras:
      * nunca aprova por prefixo de letra ("Sou responsável" não é "S");
      * "S, mas somente análise estática" aprova apenas o modo estático;
      * "Não, faça isso" é contraditório e pede esclarecimento;
      * texto sem sinal de decisão não aprova (default=clarify).
    """
    text = (raw or "").strip()
    op_fp = operation.fingerprint if operation else ""
    op_desc = operation.description if operation else ""
    now = time.strftime("%Y-%m-%dT%H:%M:%S")
    if not text:
        return Decision(raw="", intent=CLARIFY, confidence=0.0,
                        operation_fingerprint=op_fp, operation_description=op_desc, at=now,
                        note="resposta vazia")

    clauses = [c for c in _CLAUSE_SPLIT.split(text) if c.strip()]
    approve_total: list[str] = []
    deny_total: list[str] = []
    first_deny_token = ""
    for clause in clauses:
        approve, deny = _cues_in_clause(_norm(clause))
        approve_total += approve
        deny_total += deny
        if deny and not first_deny_token:
            first_deny_token = deny[0]

    # "nao sim"? já é tratado pela negação acima. Conflito real = ambos os sinais.
    if approve_total and deny_total:
        return Decision(raw=text, intent=CLARIFY, confidence=0.0,
                        conflicts=[f"aprovação: {', '.join(sorted(set(approve_total)))}",
                                   f"recusa: {', '.join(sorted(set(deny_total)))}"],
                        note="resposta contraditória; solicitar esclarecimento.",
                        operation_fingerprint=op_fp, operation_description=op_desc, at=now)

    limitation, limitation_text = _extract_limitation(text)

    if approve_total:
        # texto longo sem contraste explícito reduz a confiança
        single = _norm(text) in _APPROVE_TOKENS
        confidence = 0.97 if single else 0.8
        note = ""
        if limitation:
            note = text[text.lower().find(limitation_text.split()[0][:4]):].strip() \
                if limitation_text else ""
        return Decision(raw=text, intent=APPROVE, limitation=limitation,
                        limitation_text=limitation_text, note=note[:400],
                        confidence=confidence, operation_fingerprint=op_fp,
                        operation_description=op_desc, at=now)

    if deny_total:
        note = _extract_note(text, first_deny_token)
        return Decision(raw=text, intent=DENY, note=note, confidence=0.9,
                        operation_fingerprint=op_fp, operation_description=op_desc, at=now)

    return Decision(raw=text, intent=default, confidence=0.0,
                    note="não identifiquei aprovação nem recusa explícita.",
                    operation_fingerprint=op_fp, operation_description=op_desc, at=now)


# ---------------------------------------------------------------- autorização
_AUTH_NEG = ("nao tenho", "nao possuo", "nao fui autorizad", "nao estou autorizad",
             "sem autorizacao", "nao autorizad", "nao ha autorizacao", "nao existe autorizacao",
             "nunca autoriz", "nao")
_AUTH_POS = ("sim", "tenho", "possuo", "autorizad", "autorizacao", "contrato",
             "programa", "scope", "escopo", "escrita", "assinad", "convite")


def parse_authorization(raw: str) -> tuple[bool | None, str, float]:
    """Interpreta se o usuário declara possuir autorização.

    Retorna (declarou_autorizacao | None, observação, confiança). None = ambíguo.
    A declaração é registrada como declaração humana, **nunca** como prova.
    """
    text = (raw or "").strip()
    if not text:
        return None, "sem resposta", 0.0
    norm = _norm(text)
    neg = [p for p in _AUTH_NEG if p in norm]
    pos = [p for p in _AUTH_POS if p in norm]
    if neg and pos:
        # "não tenho autorização" também contém 'autorizacao'
        strong_neg = [p for p in neg if p != "nao"]
        if strong_neg:
            return False, f"declarou não possuir autorização ({strong_neg[0]})", 0.9
        return None, "resposta com sinais contraditórios sobre autorização", 0.0
    if neg:
        return False, "declarou não possuir autorização", 0.85
    if pos:
        conf = 0.9 if any(p in norm for p in ("escrita", "contrato", "programa", "assinad")) else 0.7
        return True, "declarou possuir autorização (declaração humana, não verificada tecnicamente)", conf
    return None, "não identifiquei declaração de autorização", 0.0


# ---------------------------------------------------------------- gate
@dataclass
class Grant:
    fingerprint: str
    limitation: str = ""
    limitation_text: str = ""
    note: str = ""
    decision_raw: str = ""
    granted_at: str = ""
    consumed: bool = False

    def to_dict(self) -> dict:
        return {"fingerprint": self.fingerprint, "limitation": self.limitation,
                "limitation_text": self.limitation_text, "note": self.note,
                "decision_raw": self.decision_raw, "granted_at": self.granted_at,
                "consumed": self.consumed}


class AuthorizationGate:
    """Autorizações vinculadas a operações, não a ferramentas.

    Uma aprovação nunca é reaproveitada para outra operação — nem para a mesma
    ferramenta com argumentos diferentes — e é de uso único por padrão.
    """

    def __init__(self, grants: list[dict] | None = None):
        self.grants: dict[str, Grant] = {}
        for g in grants or []:
            if isinstance(g, dict) and g.get("fingerprint"):
                self.grants[g["fingerprint"]] = Grant(**g)

    # ------------------------------------------------------------ registro
    def record(self, operation: Operation, decision: Decision) -> None:
        if not decision.approved:
            return
        self.grants[operation.fingerprint] = Grant(
            fingerprint=operation.fingerprint, limitation=decision.limitation,
            limitation_text=decision.limitation_text, note=decision.note,
            decision_raw=decision.raw, granted_at=decision.at or time.strftime("%Y-%m-%dT%H:%M:%S"))

    def revoke(self, operation: Operation) -> None:
        self.grants.pop(operation.fingerprint, None)

    # ------------------------------------------------------------ consulta
    def check(self, operation: Operation, require_unlimited: bool = False) -> tuple[bool, str]:
        grant = self.grants.get(operation.fingerprint)
        if grant is None:
            return False, ("esta operação específica não foi autorizada; autorização de outra "
                           "operação não é reutilizável")
        if grant.consumed:
            return False, "autorização desta operação já foi consumida"
        if require_unlimited and grant.limitation:
            return False, f"autorização limitada ({grant.limitation_text or grant.limitation})"
        return True, f"autorizado ({grant.limitation_text or 'sem limitação'})"

    def limitation(self, operation: Operation) -> str:
        grant = self.grants.get(operation.fingerprint)
        return grant.limitation if grant else ""

    def consume(self, operation: Operation) -> None:
        grant = self.grants.get(operation.fingerprint)
        if grant is not None:
            grant.consumed = True

    def to_list(self) -> list[dict]:
        return [g.to_dict() for g in self.grants.values()]
