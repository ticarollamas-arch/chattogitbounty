"""Contratos de dados — validação nas fronteiras dos módulos.

Cada estrutura que atravessa a fronteira de um módulo é validada aqui antes de
ser persistida. Isso impede o cenário clássico de "funcionalidade aparente":
registro gravado com campos ausentes, achado sem vínculo de sessão, evidência
apontando para achado inexistente, etapa com estado inventado.

Regras de contrato (invariantes do sistema):

* achado  → `session_id` + `target_id` + `rule` + `component` + `line` + `state`
* evidência → `session_id` + `target_id`; se vincular achado, o achado existe
* etapa → `key` + `status` conhecido + `cycle` inteiro
* decisão → `intent` conhecido + operação identificada
* estágio de execução → nunca tempo negativo, nunca contagem negativa
"""
from __future__ import annotations

import math
from typing import Any

STATES = ("hipotese", "indicio", "reproduzido", "confirmado")
SEVERITIES = ("baixa", "media", "alta", "critica")
STAGE_STATUS = ("concluida", "nao_aplicavel", "interrompida", "erro", "pausada")
DECISION_INTENTS = ("approve", "deny", "clarify")


class ContractViolation(ValueError):
    """Dado inconsistente tentou atravessar a fronteira de um módulo."""


def _require(entry: dict, fields: tuple[str, ...], kind: str) -> None:
    if not isinstance(entry, dict):
        raise ContractViolation(f"{kind}: esperado dicionário, recebido {type(entry).__name__}")
    faltando = [f for f in fields if not str(entry.get(f, "")).strip()]
    if faltando:
        raise ContractViolation(f"{kind}: campo(s) obrigatório(s) ausente(s): {', '.join(faltando)}")


def _opt_str(entry: dict, key: str, default: str = "") -> str:
    value = entry.get(key, default)
    if value is None:
        return default
    if not isinstance(value, str):
        raise ContractViolation(f"campo {key} deve ser texto, recebido {type(value).__name__}")
    return value


def validate_target_binding(entry: dict, session_id: str, target_id: str) -> None:
    """Nenhum registro pode pertencer a outra sessão/alvo."""
    sid = entry.get("session_id")
    tid = entry.get("target_id")
    if sid not in (None, "", session_id):
        raise ContractViolation(f"registro pertence à sessão {sid}, não a {session_id}")
    if tid not in (None, "", target_id):
        raise ContractViolation(f"registro pertence ao alvo {tid}, não a {target_id}")
    if not target_id:
        raise ContractViolation("sessão sem target_id: registro ficaria sem vínculo de alvo")


def validate_finding(entry: dict, *, session_id: str, target_id: str) -> dict:
    """Normaliza e valida um achado. Retorna cópia segura para persistir."""
    _require(entry, ("rule", "title", "component", "method"), "achado")
    data = dict(entry)
    validate_target_binding(data, session_id, target_id)
    data["session_id"] = session_id
    data["target_id"] = target_id
    try:
        data["line"] = int(data.get("line") or 0)
    except (TypeError, ValueError) as exc:
        raise ContractViolation("achado: linha deve ser inteiro") from exc
    if data["line"] < 0:
        raise ContractViolation("achado: linha não pode ser negativa")
    state = _opt_str(data, "state", "hipotese")
    if state not in STATES:
        raise ContractViolation(f"achado: estado inválido '{state}'")
    severity = _opt_str(data, "severity", "media")
    if severity not in SEVERITIES:
        raise ContractViolation(f"achado: severidade inválida '{severity}'")
    try:
        conf = float(data.get("confidence", 0.0))
    except (TypeError, ValueError) as exc:
        raise ContractViolation("achado: confiança deve ser numérica") from exc
    if not math.isfinite(conf) or not 0.0 <= conf <= 1.0:
        raise ContractViolation("achado: confiança deve estar entre 0 e 1")
    data["confidence"] = round(conf, 3)
    data["state"] = state
    data["severity"] = severity
    return data


def validate_evidence(entry: dict, *, session_id: str, target_id: str,
                      known_findings: set[str] | None = None) -> dict:
    """Valida uma evidência e o vínculo com o achado, quando declarado."""
    _require(entry, ("evidence_id", "label", "file"), "evidência")
    data = dict(entry)
    validate_target_binding(data, session_id, target_id)
    data["session_id"] = session_id
    data["target_id"] = target_id
    finding_id = data.get("finding_id") or ""
    if finding_id:
        if known_findings is None:
            raise ContractViolation("evidência: vínculo de achado exige lista de achados conhecidos")
        if finding_id not in known_findings:
            raise ContractViolation(
                f"evidência aponta para achado inexistente nesta sessão: {finding_id}")
    return data


def validate_stage(entry: dict) -> dict:
    """Valida o resultado de uma etapa antes de gravar."""
    _require(entry, ("key", "title", "status"), "etapa")
    data = dict(entry)
    if data["status"] not in STAGE_STATUS:
        raise ContractViolation(f"etapa: status inválido '{data['status']}'")
    for campo in ("index", "cycle"):
        try:
            data[campo] = int(data.get(campo) or 0)
        except (TypeError, ValueError) as exc:
            raise ContractViolation(f"etapa: {campo} deve ser inteiro") from exc
    for campo in ("did", "tools", "confirmed", "pending", "negative", "coverage_gaps",
                  "limits", "evidence", "findings"):
        valor = data.get(campo, [])
        if not isinstance(valor, list):
            raise ContractViolation(f"etapa: {campo} deve ser lista")
        data[campo] = list(valor)
    try:
        data["seconds"] = max(0.0, float(data.get("seconds") or 0.0))
    except (TypeError, ValueError) as exc:
        raise ContractViolation("etapa: seconds deve ser numérico") from exc
    return data


def validate_decision(entry: dict) -> dict:
    _require(entry, ("raw", "intent"), "decisão")
    data = dict(entry)
    if data["intent"] not in DECISION_INTENTS:
        raise ContractViolation(f"decisão: intenção inválida '{data['intent']}'")
    return data


def validate_interpretation(entry: dict) -> dict:
    """Interpretação do modelo: nunca é evidência; precisa de base declarada."""
    _require(entry, ("text", "origin"), "interpretação")
    data = dict(entry)
    if data["origin"] not in ("model", "human", "engine"):
        raise ContractViolation(f"interpretação: origem inválida '{data['origin']}'")
    base = data.get("based_on")
    if base is not None and not isinstance(base, list):
        raise ContractViolation("interpretação: based_on deve ser lista")
    data["based_on"] = list(base or [])
    data["text"] = str(data["text"])[:4000]
    return data


def validate_execution(execution: dict) -> dict:
    """Contadores de execução nunca podem ser negativos ou não numéricos."""
    data = dict(execution or {})
    for campo in ("tool_calls", "no_progress_streak"):
        valor: Any = data.get(campo, 0)
        try:
            numero = int(valor)
        except (TypeError, ValueError) as exc:
            raise ContractViolation(f"execução: {campo} deve ser inteiro") from exc
        data[campo] = max(0, numero)
    return data
