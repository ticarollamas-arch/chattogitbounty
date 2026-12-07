"""Fluxo obrigatório de entrada: alvo → autorização → escopo → revisão.

Nenhuma investigação começa antes das três respostas. A autorização é registrada
como declaração humana (`verified: False`) e o escopo é validado; se faltar
informação essencial, o fluxo pede esclarecimento em vez de adivinhar.
"""
from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime

from .decisions import Decision, Operation, parse_authorization, parse_decision
from .planner import build_plan
from .scoping import blocking_issues, parse_scope, scope_covers, validate_scope
from .targets import TargetError, build_target

Q_TARGET = "Qual é o alvo que você deseja investigar?"
Q_AUTH = "Você possui autorização para realizar essa investigação nesse alvo?"
Q_SCOPE = "Qual é o escopo autorizado para esta investigação?"
Q_CONFIRM = "Confirma essas informações para iniciar a investigação?"
Q_CORRECTION = "O que precisa ser corrigido no alvo/escopo?"

OBJECTIVE = ("Avaliar a postura de segurança do alvo dentro do escopo declarado, "
             "produzindo evidências rastreáveis e declarando explicitamente o que não "
             "foi verificado.")


@dataclass
class IntakeOutcome:
    session: object = None
    aborted: bool = False
    reason: str = ""
    transcript: list = field(default_factory=list)

    @property
    def ok(self) -> bool:
        return self.session is not None and not self.aborted


class IntakeFlow:
    def __init__(self, store, ask, render=None, max_target_attempts: int = 3,
                 max_scope_rounds: int = 2, max_corrections: int = 2):
        self.store = store
        self.ask = ask
        self.render = render or (lambda text: None)
        self.max_target_attempts = max_target_attempts
        self.max_scope_rounds = max_scope_rounds
        self.max_corrections = max_corrections

    # ------------------------------------------------------------ util
    def _ask_text(self, question: str) -> str:
        self.render(question)
        try:
            return (self.ask(question) or "").strip()
        except (EOFError, KeyboardInterrupt):
            return ""

    def _abort(self, reason: str, transcript: list) -> IntakeOutcome:
        self.render(f"\n[ENTRADA ENCERRADA] {reason}")
        transcript.append({"step": "abort", "reason": reason})
        try:
            from .. import audit
            audit.log("intake.aborted", {"reason": reason})
        except Exception:  # noqa: BLE001
            pass
        return IntakeOutcome(aborted=True, reason=reason, transcript=transcript)

    # ------------------------------------------------------------ fluxo
    def run(self) -> IntakeOutcome:
        transcript: list[dict] = []
        agora = datetime.now().isoformat(timespec="seconds")

        # 1) TARGET ------------------------------------------------------
        target = None
        for _ in range(self.max_target_attempts):
            raw = self._ask_text(Q_TARGET)
            transcript.append({"step": "target", "question": Q_TARGET, "answer": raw, "at": agora})
            if not raw:
                self.render("Sem alvo não há investigação. Nada foi iniciado.")
                continue
            try:
                target = build_target(raw)
                break
            except TargetError as exc:
                self.render(f"Alvo não reconhecido: {exc}")
        if target is None:
            return self._abort("nenhum alvo válido informado após "
                               f"{self.max_target_attempts} tentativa(s); nada foi investigado.",
                               transcript)
        self.render("Alvo registrado:\n" + target.describe())

        # 2) AUTORIZAÇÃO -------------------------------------------------
        declares = None
        auth_text = ""
        auth_note = ""
        auth_conf = 0.0
        for tentativa in range(2):
            auth_text = self._ask_text(Q_AUTH if tentativa == 0 else
                                       "Preciso de uma resposta clara: você declara possuir "
                                       "autorização para investigar este alvo?")
            transcript.append({"step": "authorization", "question": Q_AUTH,
                               "answer": auth_text, "at": agora})
            declares, auth_note, auth_conf = parse_authorization(auth_text)
            if declares is not None:
                break
        if not declares:
            return self._abort(
                "sem autorização declarada não há investigação. " +
                (f"Motivo interpretado: {auth_note}." if auth_note else ""), transcript)
        authorization = {"declared": True, "text": auth_text, "note": auth_note,
                         "confidence": auth_conf, "verified": False,
                         "recorded_at": agora,
                         "disclaimer": ("declaração do usuário; este registro não é prova técnica "
                                        "de autorização nem substitui a política do programa")}
        self.render("Autorização registrada como **declaração** (não verificada tecnicamente).")

        # 3) ESCOPO ------------------------------------------------------
        scope_text = self._ask_text(Q_SCOPE)
        transcript.append({"step": "scope", "question": Q_SCOPE, "answer": scope_text, "at": agora})
        spec = parse_scope(scope_text)
        issues = validate_scope(spec, target)
        rounds = 0
        while blocking_issues(issues) and rounds < self.max_scope_rounds:
            rounds += 1
            pend = "; ".join(f"{i['code']}: {i['message']}" for i in blocking_issues(issues))
            extra = self._ask_text(
                "O escopo está insuficiente para validar a investigação (" + pend + "). "
                "Informe os recursos autorizados (domínios, repositórios, aplicações) e as "
                "restrições do programa.")
            transcript.append({"step": "scope_clarification", "question": pend,
                               "answer": extra, "at": agora})
            if not extra:
                break
            scope_text = scope_text + "\n" + extra
            spec = parse_scope(scope_text)
            issues = validate_scope(spec, target)
        if blocking_issues(issues):
            return self._abort(
                "escopo insuficiente para validar a investigação: " +
                "; ".join(f"{i['code']} ({i['message']})" for i in blocking_issues(issues)),
                transcript)
        coberto, motivo = scope_covers(spec, target)
        if not coberto:
            return self._abort(f"o alvo não está no escopo declarado: {motivo}", transcript)

        # 4) REVISÃO -----------------------------------------------------
        plan = build_plan(target, spec)
        methodology = [f"{st.title}: {st.objective}" for st in plan if st.applicable] or \
                      ["análise estática limitada ao material fornecido"]
        decision: Decision | None = None
        corrections = 0
        aplicadas: list[str] = []
        while True:
            self.render(self._review_block(target, spec, issues, authorization, methodology, plan))
            answer = self._ask_text(Q_CONFIRM + " (sim / não; você pode corrigir o escopo)")
            op = Operation(kind="start_investigation", target=target.canonical,
                           description="iniciar investigação no alvo e escopo revisados",
                           args={"target_id": target.target_id})
            decision = parse_decision(answer, op)
            transcript.append({"step": "review", "question": Q_CONFIRM, "answer": answer,
                            "intent": decision.intent, "limitation": decision.limitation,
                            "at": agora})
            if decision.approved:
                break
            if decision.needs_clarification:
                if corrections >= self.max_corrections:
                    return self._abort("revisão não confirmada: resposta contraditória ou ambígua "
                                       f"({decision.explain()}). Nada foi executado.", transcript)
                self.render("Resposta ambígua: " + decision.explain())
                corrections += 1
                continue
            # recusa: oferece correção do escopo
            if corrections >= self.max_corrections:
                return self._abort("revisão recusada pelo usuário. Nada foi executado.", transcript)
            corrections += 1
            fix = self._ask_text(Q_CORRECTION)
            transcript.append({"step": "correction", "question": Q_CORRECTION,
                               "answer": fix, "at": agora})
            if not fix:
                return self._abort("revisão recusada sem correção informada. Nada foi executado.",
                                   transcript)
            aplicadas.append(fix)
            scope_text = scope_text + "\n" + fix
            spec = parse_scope(scope_text)
            issues = validate_scope(spec, target)
            if blocking_issues(issues):
                self.render("Correção gerou pendência bloqueante; continuo pedindo revisão, "
                            "sem executar nada.")
            plan = build_plan(target, spec)
            methodology = [f"{st.title}: {st.objective}" for st in plan if st.applicable]

        # 5) SESSÃO ------------------------------------------------------
        session = self.store.create(target=target, authorization=authorization, scope=spec,
                                    objective=OBJECTIVE, methodology=methodology)
        session.data["scope_issues"] = issues
        session.data["scope_coverage"] = {"covered": coberto, "reason": motivo}
        session.data["intake_transcript"] = transcript
        session.data["limitations"] = [
            "autorização declarada pelo usuário, não verificada tecnicamente",
            "motor de análise estática local: nenhuma atividade de rede executada",
        ]
        for fix in aplicadas:
            session.add_correction(fix, field="scope")
        session.set_state("pronta")
        session.record_decision(decision, op)
        session.log("intake.completed", {"target": target.canonical,
                                         "issues": [i["code"] for i in issues],
                                         "limitation": decision.limitation})
        session.save()
        self.render(f"\n[SESSÃO CRIADA] {session.session_id} — {target.canonical}\n"
                    f"diretório: {session.dir}\nNenhuma análise foi executada ainda: a etapa 01 "
                    f"começa somente quando você pedir.")
        return IntakeOutcome(session=session, transcript=transcript)

    # ------------------------------------------------------------ revisão
    @staticmethod
    def _review_block(target, spec, issues, authorization, methodology, plan) -> str:
        autorizados = spec.repositories + spec.all_domains() + spec.applications + spec.paths
        excluidos = spec.restrictions + spec.prohibited
        linhas = ["", "=" * 68,
                  "REVISÃO DE ESCOPO — NADA FOI EXECUTADO AINDA",
                  "=" * 68,
                  f"Target principal: {target.canonical}",
                  f"Target ID: {target.target_id}",
                  f"Tipo: {target.kind}" + (f" · material local: {target.path}" if target.path else ""),
                  "", "Escopo recebido:", f"  {spec.raw.strip()[:800] or '(vazio)'}",
                  "", "Recursos autorizados: " + (", ".join(autorizados) or "nenhum declarado"),
                  "Recursos excluídos / restrições: " + (", ".join(excluidos) or "nenhum declarado"),
                  "", "Restrições identificadas:"]
        linhas += [f"  - [{i['level']}] {i['code']}: {i['message']}" for i in issues] or \
                  ["  - nenhuma"]
        linhas += ["", f"Objetivo da investigação: {OBJECTIVE}",
                   "", "Metodologia proposta:"]
        linhas += [f"  {st.index}. [ciclo {st.cycle}] {st.title}" +
                   ("" if st.applicable else f" (não aplicável: {st.reason})")
                   for st in plan]
        linhas += ["",
                   f"Autorização: declarada em {authorization.get('recorded_at')} — "
                   f"não verificada tecnicamente.",
                   "=" * 68]
        return "\n".join(linhas)
