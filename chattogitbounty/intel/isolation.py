"""Context Isolation Engine — impede contaminação entre investigações.

O defeito original: `Agent.messages`, `Bounty` (`.ctgb/bounty.json`) e `Scope`
eram compartilhados pelo diretório de trabalho, então alvos de uma investigação
apareciam como "descobertas" da seguinte. Aqui o contexto enviado ao modelo é
montado exclusivamente a partir do arquivo da sessão, e qualquer referência a
alvo de outra sessão nos registros da sessão atual é tratada como erro.
"""
from __future__ import annotations

import json
from dataclasses import dataclass


class ContextLeak(RuntimeError):
    """Registro da sessão atual referencia alvo/identificador de outra sessão."""


@dataclass
class IsolationReport:
    session_id: str
    target_id: str
    foreign_targets_seen: list
    findings: int
    evidence: int
    tools: int
    ok: bool

    def to_dict(self) -> dict:
        return {"session_id": self.session_id, "target_id": self.target_id,
                "foreign_targets_seen": list(self.foreign_targets_seen),
                "findings": self.findings, "evidence": self.evidence,
                "tools": self.tools, "ok": self.ok}


class ContextIsolationEngine:
    def __init__(self, store):
        self.store = store

    # ------------------------------------------------------------ inventário
    def foreign_targets(self, session) -> dict[str, str]:
        """Outros alvos conhecidos no disco, excluindo o próprio."""
        idx = self.store.targets_index()
        own = session.data.get("target", {})
        own_canon = own.get("canonical", "")
        own_id = own.get("target_id", "")
        return {sid: canon for sid, canon in idx.items()
                if sid != session.session_id and canon and canon not in (own_canon,)
                and own_id not in canon}

    def _hits(self, text: str, foreign: dict[str, str]) -> list[str]:
        low = (text or "").lower()
        return sorted({canon for canon in foreign.values() if canon and canon in low})

    # ------------------------------------------------------------ verificação
    def assert_no_cross_contamination(self, session) -> IsolationReport:
        foreign = self.foreign_targets(session)
        own_id = session.data.get("target", {}).get("target_id", "")
        seen: set[str] = set()

        for f in session.findings:
            if f.get("target_id") and f.get("target_id") != own_id:
                raise ContextLeak(f"achado {f.get('id')} carrega target_id de outro alvo")
            blob = json.dumps(f, ensure_ascii=False)
            for hit in self._hits(blob, foreign):
                seen.add(hit)
                raise ContextLeak(f"achado {f.get('id')} referencia o alvo de outra sessão: {hit}")

        for e in session.evidence:
            if e.get("target_id") and e.get("target_id") != own_id:
                raise ContextLeak(f"evidência {e.get('evidence_id')} pertence a outro alvo")

        for t in session.tools:
            blob = json.dumps(t, ensure_ascii=False)
            for hit in self._hits(blob, foreign):
                # argumento citando alheio é contaminação operacional: bloqueia
                raise ContextLeak(f"registro de ferramenta {t.get('id')} cita alvo de outra sessão: {hit}")

        return IsolationReport(session_id=session.session_id, target_id=own_id,
                               foreign_targets_seen=sorted(seen),
                               findings=len(session.findings),
                               evidence=len(session.evidence),
                               tools=len(session.tools), ok=True)

    def is_isolated_from(self, session, other) -> bool:
        """True quando as duas sessões não compartilham alvo nem registros."""
        if session.session_id == other.session_id:
            return False
        if session.data.get("target", {}).get("target_id") == \
                other.data.get("target", {}).get("target_id"):
            return False
        ids_a = {f.get("id") for f in session.findings}
        ids_b = {f.get("id") for f in other.findings}
        return not (ids_a & ids_b)

    # ------------------------------------------------------------ contexto
    def build_model_context(self, session) -> dict:
        """Contexto mínimo e estritamente local para o modelo."""
        report = self.assert_no_cross_contamination(session)
        t = session.data.get("target", {})
        ctx = {
            "session_id": session.session_id,
            "target": {"canonical": t.get("canonical", ""), "target_id": t.get("target_id", ""),
                       "kind": t.get("kind", ""), "path": t.get("path")},
            "authorization": session.data.get("authorization", {}),
            "scope": session.data.get("scope", {}),
            "objective": session.data.get("objective", ""),
            "state": session.state,
            "plan": [s.get("title", "") for s in session.data.get("plan", [])],
            "completed_stages": [s.get("key", "") for s in session.completed_stages()],
            "findings": [{"id": f.get("id"), "title": f.get("title"),
                          "state": f.get("state"), "confidence": f.get("confidence"),
                          "component": f.get("component")} for f in session.findings],
            "evidence": [{"evidence_id": e.get("evidence_id"), "label": e.get("label")}
                         for e in session.evidence],
            "tools": [{"id": t.get("id"), "name": t.get("name"), "purpose": t.get("purpose")}
                      for t in session.tools],
            "isolation": report.to_dict(),
        }
        # dupla checagem do bloco final: nada de alvo alheio no que vai ao modelo
        foreign = self.foreign_targets(session)
        blob = json.dumps(ctx, ensure_ascii=False)
        hits = self._hits(blob, foreign)
        if hits:
            raise ContextLeak("contexto do modelo contém alvo de outra sessão: " + ", ".join(hits))
        return ctx

    def build_prompt_block(self, session) -> str:
        """Bloco textual do sistema: apenas dados desta sessão."""
        ctx = self.build_model_context(session)
        scope = ctx["scope"]
        linhas = [
            "# Sessão de investigação isolada",
            f"- session_id: {ctx['session_id']}",
            f"- alvo: {ctx['target']['canonical']} ({ctx['target']['target_id']})",
            f"- estado: {ctx['state']}",
            f"- objetivo: {ctx['objective'] or '-'}",
            "- autorização: " + ("declarada pelo usuário (não verificada tecnicamente)"
                                 if ctx["authorization"].get("declared") else "NÃO declarada"),
            "- escopo autorizado: " + ", ".join(scope.get("domains", []) + scope.get("repositories", [])
                                               or []) or "-",
            "- operações proibidas: " + ("; ".join(scope.get("prohibited", [])) or "-"),
            "",
            "## Regra de isolamento (inviolável)",
            "Use exclusivamente os registros desta sessão. Não aproveite alvos, achados, "
            "evidências ou histórico de qualquer outra investigação. Se o alvo não for o "
            f"desta sessão ({ctx['target']['canonical']}), recuse e peça uma nova sessão.",
        ]
        return "\n".join(linhas)
