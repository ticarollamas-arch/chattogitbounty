"""Session Manager — uma investigação = um diretório isolado.

Estrutura em disco (uma raiz por instalação, nunca compartilhada entre sessões):

    <root>/<SESSION_ID>/
        session.json      estado completo da investigação
        reports/          00_session.md, 01_target_scope.md, ...
        evidence/         uma evidência por arquivo JSON
        logs/             eventos da sessão (JSONL)

Não existe alvo "ativo" global: o alvo vive dentro da sessão. Duas sessões
abertas ao mesmo tempo não compartilham listas mutáveis — cada `Session` carrega
do seu próprio arquivo — e cada descoberta/evidência carrega `session_id` e
`target_id`.
"""
from __future__ import annotations

import json
import re
import secrets
from datetime import datetime
from pathlib import Path

from ..config import APP_DIR, atomic_json
from . import contracts

SID_RE = re.compile(r"^CHL-\d{8}-[0-9a-f]{6}$")

STATES = ("rascunho", "validando", "pronta", "executando", "pausada",
          "cancelada", "interrompida", "concluida", "incompleta")


def _now() -> str:
    return datetime.now().isoformat(timespec="seconds")


class SessionStore:
    """Cria, carrega e lista sessões. Nenhuma operação cruza diretórios."""

    def __init__(self, root: Path | None = None):
        self.root = Path(root) if root else (APP_DIR / "investigations")

    # ------------------------------------------------------------ ids
    @staticmethod
    def new_id() -> str:
        return f"CHL-{datetime.now().strftime('%Y%m%d')}-{secrets.token_hex(3)}"

    def dir_of(self, sid: str) -> Path:
        if not SID_RE.match(sid or ""):
            raise ValueError("identificador de sessão inválido")
        return self.root / sid

    # ------------------------------------------------------------ ciclo de vida
    def create(self, target, authorization: dict, scope, objective: str,
               methodology: list | None = None, session_id: str | None = None) -> "Session":
        sid = session_id or self.new_id()
        while self.dir_of(sid).exists():          # colisão improvável, mas tratada
            sid = self.new_id()
        session = Session(sid=sid, store=self, target=target,
                          authorization=authorization, scope=scope, objective=objective,
                          methodology=methodology or [])
        session.ensure_dirs()
        session.save()
        session.log("session.created", {"target": target.canonical, "target_id": target.target_id})
        return session

    def load(self, sid: str) -> "Session":
        path = self.dir_of(sid) / "session.json"
        if not path.is_file():
            raise FileNotFoundError(f"sessão {sid} não existe")
        data = json.loads(path.read_text("utf-8"))
        if data.get("session_id") != sid:
            raise ValueError("arquivo de sessão não corresponde ao identificador")
        return Session.from_dict(data, store=self)

    def exists(self, sid: str) -> bool:
        try:
            return (self.dir_of(sid) / "session.json").is_file()
        except ValueError:
            return False

    def list(self) -> list[dict]:
        out = []
        if not self.root.exists():
            return out
        for d in sorted(self.root.iterdir(), key=lambda p: p.stat().st_mtime, reverse=True):
            if not d.is_dir() or not SID_RE.match(d.name):
                continue
            try:
                data = json.loads((d / "session.json").read_text("utf-8"))
            except (OSError, ValueError):
                continue
            out.append({"session_id": data.get("session_id", d.name),
                        "target": (data.get("target") or {}).get("canonical", "?"),
                        "target_id": (data.get("target") or {}).get("target_id", ""),
                        "state": data.get("state", "?"),
                        "updated": data.get("updated", ""),
                        "findings": len(data.get("findings") or []),
                        "stages_done": sum(1 for s in (data.get("stages") or {}).values()
                                           if s.get("status") == "concluida")})
        return out

    def latest(self) -> "Session | None":
        rows = self.list()
        return self.load(rows[0]["session_id"]) if rows else None

    def targets_index(self) -> dict[str, str]:
        """session_id → alvo canônico. Usado pelo isolamento de contexto."""
        return {r["session_id"]: r["target"] for r in self.list()}


class Session:
    """Estado de uma investigação. Sem atributos de classe compartilhados."""

    def __init__(self, sid: str, store: SessionStore | None = None, target=None,
                 authorization: dict | None = None, scope=None, objective: str = "",
                 methodology: list | None = None, data: dict | None = None):
        self.session_id = sid
        self.store = store or SessionStore()
        if data is not None:
            self.data = data
            return
        target_doc = target.to_dict() if target is not None else {}
        if target is not None and target_doc:
            from .targets import inventory_fingerprint
            target_doc["fingerprint"] = inventory_fingerprint(target)
        base = {
            "session_id": sid,
            "created": _now(),
            "updated": _now(),
            "state": "rascunho",
            "target": target_doc,
            "authorization": authorization or {},
            "scope": scope.to_dict() if scope is not None else {},
            "objective": objective,
            "methodology": methodology or [],
            "plan": [],
            "stages": {},
            "findings": [],
            "evidence": [],
            "tools": [],
            "decisions": [],
            "corrections": [],
            "notes": [],
            "interpretations": [],
            "execution": {"tool_calls": 0, "stage_seconds": {}, "attempts": {},
                          "no_progress_streak": 0, "stop_reason": "", "paused": False,
                          "cancelled": False, "started": "", "finished": ""},
        }
        self.data = base

    # ------------------------------------------------------------ fábrica
    @classmethod
    def from_dict(cls, data: dict, store: SessionStore | None = None) -> "Session":
        return cls(sid=data.get("session_id", ""), store=store, data=data)

    # ------------------------------------------------------------ acesso
    @property
    def target(self):
        from .targets import Target
        return Target.from_dict(self.data.get("target") or {})

    @property
    def scope(self):
        from .scoping import ScopeSpec
        return ScopeSpec.from_dict(self.data.get("scope") or {})

    @property
    def state(self) -> str:
        return self.data.get("state", "rascunho")

    @property
    def dir(self) -> Path:
        return self.store.dir_of(self.session_id)

    @property
    def reports_dir(self) -> Path:
        return self.dir / "reports"

    @property
    def evidence_dir(self) -> Path:
        return self.dir / "evidence"

    @property
    def logs_dir(self) -> Path:
        return self.dir / "logs"

    @property
    def short(self) -> str:
        return self.session_id.rsplit("-", 1)[-1].upper()

    @property
    def findings(self) -> list[dict]:
        return self.data.setdefault("findings", [])

    @property
    def evidence(self) -> list[dict]:
        return self.data.setdefault("evidence", [])

    @property
    def tools(self) -> list[dict]:
        return self.data.setdefault("tools", [])

    @property
    def execution(self) -> dict:
        return self.data.setdefault("execution", {})

    # ------------------------------------------------------------ diretórios
    def ensure_dirs(self) -> None:
        for d in (self.reports_dir, self.evidence_dir, self.logs_dir):
            d.mkdir(parents=True, exist_ok=True)

    # ------------------------------------------------------------ persistência
    def save(self) -> None:
        self.ensure_dirs()
        self.data["updated"] = _now()
        self.data["execution"] = contracts.validate_execution(self.data.get("execution") or {})
        atomic_json(self.dir / "session.json", self.data)

    def set_state(self, state: str) -> None:
        if state not in STATES:
            raise ValueError(f"estado inválido: {state}")
        self.data["state"] = state
        self.save()

    # ------------------------------------------------------------ registros
    def log(self, event: str, detail: dict | None = None) -> None:
        self.ensure_dirs()
        rec = {"ts": _now(), "session_id": self.session_id, "event": event}
        for k, v in (detail or {}).items():
            rec[k] = v
        try:
            with (self.logs_dir / "session.jsonl").open("a", encoding="utf-8") as fh:
                fh.write(json.dumps(rec, ensure_ascii=False) + "\n")
        except OSError:
            pass
        try:
            from .. import audit
            audit.log(event, {"session_id": self.session_id, **(detail or {})})
        except Exception:  # noqa: BLE001 — auditoria global nunca derruba a investigação
            pass

    def record_decision(self, decision, operation=None) -> None:
        entry = decision.to_dict() if hasattr(decision, "to_dict") else dict(decision)
        if operation is not None:
            entry["operation"] = operation.to_dict() if hasattr(operation, "to_dict") else operation
        entry = contracts.validate_decision(entry)
        self.data.setdefault("decisions", []).append(entry)
        self.save()

    def record_tool(self, name: str, purpose: str, args: dict | None = None,
                    result: str = "", ok: bool = True, kind: str = "internal") -> None:
        self.tools.append({"id": f"T{len(self.tools) + 1:03d}", "name": name,
                           "purpose": purpose, "args": args or {},
                           "kind": kind,
                           "output_chars": len(str(result)),
                           "ok": bool(ok), "at": _now()})
        self.execution["tool_calls"] = int(self.execution.get("tool_calls", 0)) + 1
        self.save()

    def add_finding(self, finding) -> dict:
        entry = finding.to_dict() if hasattr(finding, "to_dict") else dict(finding)
        if not entry.get("id"):
            entry["id"] = f"F-{self.short}-{len(self.findings) + 1:03d}"
        chave = tuple(entry.get(k) for k in ("rule", "component", "line", "file"))
        if all(v not in (None, "") for v in chave[:3]):
            for existente in self.findings:
                if tuple(existente.get(k) for k in ("rule", "component", "line", "file")) == chave:
                    self.log("finding.deduplicated",
                             {"id": existente.get("id"), "rule": chave[0]})
                    return existente
        if any(f.get("id") == entry["id"] for f in self.findings):
            raise contracts.ContractViolation(f"achado com id duplicado na sessão: {entry['id']}")
        entry = contracts.validate_finding(
            entry, session_id=self.session_id,
            target_id=self.data["target"].get("target_id", ""))
        self.findings.append(entry)
        self.save()
        self.log("finding.added", {"id": entry["id"], "rule": entry.get("rule", ""),
                                   "state": entry.get("state", "")})
        return entry

    def add_evidence(self, label: str, payload: dict, content: str = "",
                     finding_id: str = "", method: str = "") -> str:
        """Evidência sempre em arquivo próprio dentro do diretório da sessão.

        Quando vinculada a um achado, o vínculo é validado antes de gravar: uma
        evidência não pode apontar para achado inexistente nesta sessão.
        """
        self.ensure_dirs()
        eid = f"E-{self.short}-{len(self.evidence) + 1:03d}"
        safe = re.sub(r"[^a-z0-9]+", "-", label.lower()).strip("-")[:40] or "evidencia"
        path = self.evidence_dir / f"{eid}-{safe}.json"
        entry = {"evidence_id": eid, "label": label, "file": path.name,
                 "session_id": self.session_id,
                 "target_id": self.data["target"].get("target_id", ""),
                 "captured_at": _now(), "finding_id": finding_id or "",
                 "method": method or "registro da investigação",
                 "line": int((payload or {}).get("line") or 0)}
        entry = contracts.validate_evidence(
            entry, session_id=self.session_id, target_id=entry["target_id"],
            known_findings={f.get("id") for f in self.findings})
        record = {**entry, "payload": payload, "content": content[:20000]}
        atomic_json(path, record)
        self.evidence.append(entry)
        self.save()
        self.log("evidence.added", {"evidence_id": eid, "label": label,
                                    "finding_id": entry["finding_id"]})
        return eid

    def add_note(self, text: str, kind: str = "note") -> None:
        self.data.setdefault("notes", []).append({"kind": kind, "text": text[:2000], "at": _now()})
        self.save()

    def add_interpretation(self, text: str, origin: str = "model",
                           based_on: list | None = None) -> dict:
        """Interpretação (ex.: narração do modelo) NUNCA é achado nem evidência.

        Fica em coleção própria, com origem e base declarada, para que o relatório
        e a interrogação não a confundam com dado verificado.
        """
        entry = contracts.validate_interpretation(
            {"text": text, "origin": origin, "based_on": based_on or [],
             "at": _now(), "session_id": self.session_id})
        self.data.setdefault("interpretations", []).append(entry)
        self.save()
        return entry

    def assert_target_consistent(self) -> None:
        """O target_id precisa derivar do alvo canônico gravado."""
        from .targets import _hash_id

        canonical = (self.data.get("target") or {}).get("canonical", "")
        recorded = (self.data.get("target") or {}).get("target_id", "")
        if not canonical or not recorded:
            raise ValueError("sessão sem alvo canônico/target_id")
        if _hash_id(canonical) != recorded:
            raise ValueError("target_id não corresponde ao alvo canônico da sessão")

    def add_correction(self, text: str, field: str = "scope") -> None:
        self.data.setdefault("corrections", []).append(
            {"field": field, "text": text[:2000], "at": _now()})
        self.save()

    # ------------------------------------------------------------ relatórios
    def write_report(self, filename: str, content: str) -> Path:
        self.ensure_dirs()
        path = self.reports_dir / filename
        path.write_text(content, "utf-8")
        self.log("report.written", {"file": filename, "chars": len(content)})
        return path

    def reports(self) -> list[str]:
        if not self.reports_dir.exists():
            return []
        return sorted(p.name for p in self.reports_dir.glob("*.md"))

    # ------------------------------------------------------------ planos/etapas
    def set_plan(self, plan: list) -> None:
        self.data["plan"] = [s.to_dict() if hasattr(s, "to_dict") else dict(s) for s in plan]
        self.save()

    def stage(self, key: str) -> dict:
        return self.data.setdefault("stages", {}).get(key, {})

    def set_stage(self, key: str, result) -> None:
        entry = result.to_dict() if hasattr(result, "to_dict") else dict(result)
        entry = contracts.validate_stage({**entry, "key": entry.get("key", key)})
        self.data.setdefault("stages", {})[key] = entry
        self.save()

    def next_stage(self) -> dict | None:
        """Primeira etapa sem desfecho registrado.

        `concluida` e `nao_aplicavel` são desfechos terminais: uma etapa não
        aplicável não pode ser reinsistida (era exatamente o laço infinito da
        primeira versão deste motor).
        """
        terminais = {"concluida", "nao_aplicavel"}
        for st in self.data.get("plan", []):
            if self.data.get("stages", {}).get(st["key"], {}).get("status") not in terminais:
                return st
        return None

    def completed_stages(self) -> list[dict]:
        done = []
        for st in self.data.get("plan", []):
            res = self.data.get("stages", {}).get(st["key"])
            if res and res.get("status") == "concluida":
                done.append({**st, **res})
        return done

    # ------------------------------------------------------------ integridade
    def assert_isolated(self) -> None:
        """Nenhum registro pode pertencer a outra sessão/alvo."""
        tid = self.data["target"].get("target_id", "")
        for f in self.findings:
            if f.get("session_id") not in (None, self.session_id):
                raise ValueError(f"achado {f.get('id')} pertence a outra sessão")
            if f.get("target_id") not in (None, tid):
                raise ValueError(f"achado {f.get('id')} pertence a outro alvo")
        for e in self.evidence:
            if e.get("session_id") not in (None, self.session_id):
                raise ValueError(f"evidência {e.get('evidence_id')} pertence a outra sessão")

    def summary(self) -> str:
        t = self.data.get("target") or {}
        done = self.completed_stages()
        exec_ = self.execution
        linhas = [
            f"sessão: {self.session_id}",
            f"alvo: {t.get('canonical', '?')} ({t.get('target_id', '?')})",
            f"estado: {self.state}",
            f"etapas concluídas: {len(done)}/{len(self.data.get('plan', []))}",
            f"descobertas: {len(self.findings)} · evidências: {len(self.evidence)} · "
            f"ferramentas registradas: {len(self.tools)}",
            f"chamadas de ferramenta: {exec_.get('tool_calls', 0)}",
            f"diretório: {self.dir}",
        ]
        if exec_.get("stop_reason"):
            linhas.append(f"motivo de parada: {exec_['stop_reason']}")
        return "\n".join(linhas)
