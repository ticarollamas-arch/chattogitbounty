"""Registro de auditoria (append-only) e proteção de credenciais.

Toda execução de ferramenta, instalação e decisão de escopo é registrada em
~/.chattogitbounty/audit.log como uma linha JSON. Segredos nunca entram no log.
"""
from __future__ import annotations

import json
import re
import time
from pathlib import Path

from .config import AUDIT_LOG

# padrões de segredos a redigir antes de gravar/mostrar
_SECRET = re.compile(
    r"(?i)(api[_-]?key|token|authorization|bearer|password|passwd|secret|psk)\s*[=:]\s*\S+")
_LONGKEY = re.compile(r"\b(?:sk|gsk|xai|ghp|gho|AIza)[A-Za-z0-9_\-]{12,}\b")


def redact(text: str) -> str:
    if not text:
        return text
    text = _SECRET.sub(lambda m: m.group(1) + "=***", text)
    text = _LONGKEY.sub("***", text)
    return text


def log(action: str, detail: dict) -> None:
    rec = {"ts": time.strftime("%Y-%m-%dT%H:%M:%S"), "action": action}
    for k, v in detail.items():
        rec[k] = redact(v) if isinstance(v, str) else v
    try:
        AUDIT_LOG.parent.mkdir(parents=True, exist_ok=True)
        with AUDIT_LOG.open("a", encoding="utf-8") as fh:
            fh.write(json.dumps(rec, ensure_ascii=False) + "\n")
    except OSError:
        pass


def tail(n: int = 40) -> list[dict]:
    if not AUDIT_LOG.exists():
        return []
    out = []
    try:
        for line in AUDIT_LOG.read_text("utf-8").splitlines()[-n:]:
            try:
                out.append(json.loads(line))
            except json.JSONDecodeError:
                continue
    except OSError:
        pass
    return out
