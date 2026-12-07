"""Audit Logger — trilha por sessão, complementando o audit.log global.

O `audit.log` original era único para toda a instalação: impossível provar a
qual investigação um evento pertencia. Aqui cada evento do motor carrega
`session_id` e também é gravado em `logs/session.jsonl` dentro da sessão.
"""
from __future__ import annotations

import json

from .. import audit


def log_event(session, action: str, detail: dict | None = None) -> None:
    payload = {"session_id": session.session_id, **(detail or {})}
    session.log(action, payload)


def events(session, limit: int = 100) -> list[dict]:
    path = session.logs_dir / "session.jsonl"
    if not path.exists():
        return []
    out = []
    try:
        for line in path.read_text("utf-8").splitlines()[-limit:]:
            try:
                out.append(json.loads(line))
            except ValueError:
                continue
    except OSError:
        return []
    return out


def summary(session) -> str:
    evs = events(session, limit=500)
    counts: dict[str, int] = {}
    for e in evs:
        counts[e.get("event", "?")] = counts.get(e.get("event", "?"), 0) + 1
    linhas = [f"eventos registrados na sessão {session.session_id}: {len(evs)}"]
    linhas += [f"  {k}: {v}" for k, v in sorted(counts.items())]
    return "\n".join(linhas)


def global_tail(n: int = 20, session_id: str | None = None) -> list[dict]:
    rows = audit.tail(max(n * 5, 100))
    if session_id:
        rows = [r for r in rows if r.get("session_id") == session_id]
    return rows[-n:]
