"""Execution Controller — plano finito, orçamento e parada controlada.

Sem isso o agente podia ficar em laço por horas: a única barreira era
`max_steps` por chamada de `run()`, e nada registrava tempo, repetição,
ausência de progresso, pausa ou cancelamento.

Aqui cada etapa tem prazo e cota de chamadas; repetição e ausência de progresso
interrompem a etapa com motivo explícito. O estado é persistido na sessão, então
retomar continua do ponto real.
"""
from __future__ import annotations

import hashlib
import json
import time
from dataclasses import asdict, dataclass


class ExecutionStopped(RuntimeError):
    """Parada controlada; o motivo fica registrado na sessão."""

    code = "STOPPED"

    def __init__(self, message: str, stage: str = ""):
        super().__init__(message)
        self.stage = stage


class Cancelled(ExecutionStopped):
    code = "CANCELLED"


class Paused(ExecutionStopped):
    code = "PAUSED"


class StageTimeout(ExecutionStopped):
    code = "STAGE_TIMEOUT"


class TotalTimeout(ExecutionStopped):
    code = "TOTAL_TIMEOUT"


class ToolCallLimit(ExecutionStopped):
    code = "TOOL_CALL_LIMIT"


class RepeatedAction(ExecutionStopped):
    code = "REPEATED_ACTION"


class NoProgress(ExecutionStopped):
    code = "NO_PROGRESS"


class AttemptsExceeded(ExecutionStopped):
    code = "ATTEMPTS_EXCEEDED"


@dataclass
class Budget:
    stage_seconds: float = 120.0
    total_seconds: float = 1800.0
    total_tool_calls: int = 80
    max_attempts: int = 3
    max_repeats: int = 2
    max_stages_without_progress: int = 2

    def to_dict(self) -> dict:
        return asdict(self)


class ExecutionController:
    def __init__(self, session, budget: Budget | None = None, clock=time.monotonic,
                 persist: bool = True):
        self.session = session
        self.budget = budget or Budget()
        self.clock = clock
        self.persist = persist
        st = session.execution
        st.setdefault("budget", self.budget.to_dict())
        st.setdefault("stage_seconds", {})
        st.setdefault("attempts", {})
        st.setdefault("no_progress_streak", 0)
        st.setdefault("action_counts", {})
        st.setdefault("tool_calls", 0)
        st.setdefault("paused", False)
        st.setdefault("cancelled", False)
        st.setdefault("stop_reason", "")
        self._stage_key = ""
        self._stage_start = self.clock()
        # tempo já consumido em execuções anteriores (persistido por etapa)
        self._spent_before = float(sum(
            float(v) for v in (st.get("stage_seconds") or {}).values())) \
            if st.get("stage_seconds") else 0.0
        self._start = self.clock()

    # ------------------------------------------------------------ persistência
    def _save(self) -> None:
        if self.persist:
            try:
                self.session.save()
            except OSError:
                pass

    def stop(self, reason: str) -> None:
        self.session.execution["stop_reason"] = reason
        self._save()

    # ------------------------------------------------------------ estado
    def pause(self, reason: str = "pausa solicitada pelo usuário") -> None:
        self.session.execution["paused"] = True
        self.stop(reason)
        self.session.log("execution.paused", {"reason": reason})

    def resume(self) -> None:
        self.session.execution["paused"] = False
        self.session.execution["stop_reason"] = ""
        self.session.execution["no_progress_streak"] = 0
        # retomar não devolve orçamento: o tempo já gasto continua contando
        self._spent_before += max(0.0, self.clock() - self._start)
        self._start = self.clock()
        self._stage_start = self.clock()
        self._save()
        self.session.log("execution.resumed", {})

    def cancel(self, reason: str = "cancelamento solicitado pelo usuário") -> None:
        self.session.execution["cancelled"] = True
        self.stop(reason)
        self.session.log("execution.cancelled", {"reason": reason})

    @property
    def cancelled(self) -> bool:
        return bool(self.session.execution.get("cancelled"))

    @property
    def paused(self) -> bool:
        return bool(self.session.execution.get("paused"))

    @property
    def tool_calls(self) -> int:
        return int(self.session.execution.get("tool_calls", 0))

    def elapsed_total(self) -> float:
        return self._spent_before + (self.clock() - self._start)

    # ------------------------------------------------------------ etapa
    def begin_stage(self, key: str) -> None:
        if self.cancelled:
            raise Cancelled("investigação cancelada", key)
        if self.paused:
            raise Paused("investigação pausada", key)
        if self.elapsed_total() > self.budget.total_seconds:
            self.stop("orçamento total de tempo esgotado")
            raise TotalTimeout(f"orçamento total de {self.budget.total_seconds:.0f}s esgotado", key)
        self._stage_key = key
        self._stage_start = self.clock()
        self.session.execution.setdefault("stage_started", {})[key] = \
            self.session.execution.get("stage_started", {}).get(key, time.strftime("%Y-%m-%dT%H:%M:%S"))
        self._save()

    def check_deadline(self) -> None:
        used = self.clock() - self._stage_start
        if used > self.budget.stage_seconds:
            raise StageTimeout(
                f"etapa {self._stage_key} excedeu {self.budget.stage_seconds:.0f}s "
                f"({used:.0f}s usados); estado preservado", self._stage_key)
        if self.elapsed_total() > self.budget.total_seconds:
            raise TotalTimeout("orçamento total de tempo esgotado", self._stage_key)

    def end_stage(self, progress: bool) -> None:
        key = self._stage_key
        used = round(self.clock() - self._stage_start, 3)
        self.session.execution.setdefault("stage_seconds", {})[key] = used
        streak = int(self.session.execution.get("no_progress_streak", 0))
        self.session.execution["no_progress_streak"] = 0 if progress else streak + 1
        self._save()

    def stage_seconds(self, key: str) -> float:
        return float(self.session.execution.get("stage_seconds", {}).get(key, 0.0))

    # ------------------------------------------------------------ ações
    def register_action(self, kind: str, args: dict | None = None) -> str:
        """Detecta repetição idêntica e cota total de chamadas."""
        if self.tool_calls >= self.budget.total_tool_calls:
            self.stop(f"limite de {self.budget.total_tool_calls} chamadas de ferramenta atingido")
            raise ToolCallLimit(
                f"limite de {self.budget.total_tool_calls} chamadas de ferramenta atingido",
                self._stage_key)
        payload = json.dumps({"kind": kind, "args": args or {}}, sort_keys=True,
                             ensure_ascii=False)
        fp = hashlib.sha1(payload.encode("utf-8")).hexdigest()[:16]
        counts = self.session.execution.setdefault("action_counts", {})
        counts[fp] = int(counts.get(fp, 0)) + 1
        self.session.execution["tool_calls"] = self.tool_calls + 1
        self._save()
        if counts[fp] > self.budget.max_repeats:
            self.stop(f"ação repetida {counts[fp]}x: {kind}")
            raise RepeatedAction(
                f"ação idêntica repetida {counts[fp]}x ({kind}); varie a abordagem", self._stage_key)
        return fp

    def record_attempt(self, key: str) -> int:
        attempts = self.session.execution.setdefault("attempts", {})
        attempts[key] = int(attempts.get(key, 0)) + 1
        self._save()
        if attempts[key] > self.budget.max_attempts:
            self.stop(f"tentativas excedidas em {key}")
            raise AttemptsExceeded(
                f"limite de {self.budget.max_attempts} tentativas atingido em {key}", self._stage_key)
        return attempts[key]

    # ------------------------------------------------------------ parada
    def should_stop(self) -> str:
        streak = int(self.session.execution.get("no_progress_streak", 0))
        if streak >= self.budget.max_stages_without_progress:
            reason = (f"{streak} etapas consecutivas sem progresso; "
                      "não há justificativa técnica para continuar")
            self.stop(reason)
            return reason
        return ""

    def status(self) -> dict:
        return {"stage": self._stage_key, "tool_calls": self.tool_calls,
                "budget": self.budget.to_dict(),
                "stage_seconds": dict(self.session.execution.get("stage_seconds", {})),
                "elapsed_total": round(self.elapsed_total(), 2),
                "paused": self.paused, "cancelled": self.cancelled,
                "stop_reason": self.session.execution.get("stop_reason", ""),
                "no_progress_streak": int(self.session.execution.get("no_progress_streak", 0))}
