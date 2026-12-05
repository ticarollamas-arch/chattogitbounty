"""Checkpoints de tarefa (JSON leve, sem banco pesado).

Cada tarefa vira um arquivo em ~/.chattogitbounty/checkpoints/<id>.json com
objetivo, ferramentas usadas, estado e etapas. Gravado a cada passo: se a Groq
cair no meio, o progresso não se perde e a conversa pode ser retomada com /resume.
"""
from __future__ import annotations

import json
import time
from pathlib import Path

from .config import APP_DIR

CHECKPOINTS = APP_DIR / "checkpoints"


def _path(cid: str) -> Path:
    return CHECKPOINTS / f"{cid}.json"


def new(objetivo: str, session_id: str = "") -> dict:
    cid = time.strftime("%Y%m%d-%H%M%S")
    cp = {"id": cid, "session": session_id, "objetivo": objetivo[:500],
          "criado": time.strftime("%Y-%m-%dT%H:%M:%S"), "atualizado": "",
          "estado": "em andamento", "ferramentas": [], "autorizacoes": [],
          "etapas_concluidas": [], "pendentes": [], "erro": ""}
    save(cp)
    return cp


def save(cp: dict) -> None:
    cp["atualizado"] = time.strftime("%Y-%m-%dT%H:%M:%S")
    try:
        CHECKPOINTS.mkdir(parents=True, exist_ok=True)
        _path(cp["id"]).write_text(json.dumps(cp, ensure_ascii=False, indent=2), "utf-8")
    except OSError:
        pass


def record_tool(cp: dict, name: str) -> None:
    if cp is None:
        return
    cp["ferramentas"].append({"t": time.strftime("%H:%M:%S"), "nome": name})
    cp["ferramentas"] = cp["ferramentas"][-200:]
    save(cp)


def finish(cp: dict, estado: str = "concluída", erro: str = "") -> None:
    if cp is None:
        return
    cp["estado"] = estado
    if erro:
        cp["erro"] = erro[:500]
    save(cp)


def get(cid: str) -> dict | None:
    p = _path(cid)
    if p.exists():
        try:
            return json.loads(p.read_text("utf-8"))
        except (OSError, json.JSONDecodeError):
            return None
    return None


def listing(limit: int = 20) -> list[dict]:
    if not CHECKPOINTS.exists():
        return []
    out = []
    for p in sorted(CHECKPOINTS.glob("*.json"), reverse=True)[:limit]:
        try:
            out.append(json.loads(p.read_text("utf-8")))
        except (OSError, json.JSONDecodeError):
            continue
    return out


def latest() -> dict | None:
    rows = listing(1)
    return rows[0] if rows else None
