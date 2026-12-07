"""Modo Agente de Bounty — integração do motor com o terminal.

Concentra o fluxo obrigatório (alvo → autorização → escopo → revisão), a
execução das etapas com relatório visível, os comandos de controle humano e a
interrogação em linguagem natural. A CLI só delega para cá.
"""
from __future__ import annotations

import re

from rich.panel import Panel
from rich.text import Text

from .intel.decisions import Operation, parse_decision
from .intel.engine import Investigation
from .intel.intake import IntakeFlow
from .intel.isolation import ContextIsolationEngine, ContextLeak
from .intel.sessions import SessionStore

DIM = "#64748B"
PURPLE = "#8B5CF6"
PURPLE_L = "#C4B5FD"
GREEN = "#22C55E"
RED = "#EF4444"
CYAN = "#22D3EE"

_QUESTION_RE = re.compile(
    r"^\s*(o que|quais|qual|como|por que|porque|explique|me explique|voc[eê]|quando|onde|"
    r"houve|foi|existe|tem como)\b", re.I)


def is_question(line: str) -> bool:
    """Pergunta para o agente = interrogação da sessão, não novo pedido ao LLM."""
    text = (line or "").strip()
    if not text or text.startswith("/"):
        return False
    return text.endswith("?") or bool(_QUESTION_RE.match(text))


def _print_stage(console, stage: dict, result: dict, text: str) -> None:
    cor = {"concluida": GREEN, "nao_aplicavel": DIM, "interrompida": RED,
           "erro": RED}.get(result.get("status", ""), PURPLE_L)
    console.print(Panel(Text(text), title=f"etapa {int(stage.get('index', 0)):02d} · "
                                         f"{stage.get('title', '')}",
                        title_align="left", border_style=cor, padding=(0, 1)))


def _ask(prompt: str) -> str:
    try:
        return input("  › ")
    except (EOFError, KeyboardInterrupt):
        return ""


def start(agent, console, run_immediately: bool = True) -> Investigation | None:
    """Executa a entrada obrigatória e, se confirmada, inicia a investigação."""
    store = SessionStore()
    flow = IntakeFlow(store, ask=_ask, render=lambda t: console.print(Text(t, style=DIM)))
    outcome = flow.run()
    if not outcome.ok:
        console.print(Text(f"investigação não iniciada: {outcome.reason}", style=RED))
        return None
    session = outcome.session
    # isolamento conversacional: contexto anterior não pode entrar nesta sessão
    agent.messages.clear()
    agent.investigation = Investigation(session)
    inv = agent.investigation
    inv.on_stage = lambda st, res, text: _print_stage(console, st, res, text)
    inv.prepare()          # plano + documentos 00/01/02 antes de qualquer execução
    console.print(Panel(
        Text(f"sessão: {session.session_id}\nalvo: {session.data['target'].get('canonical')}\n"
             f"target_id: {session.data['target'].get('target_id')}\n"
             f"diretório: {session.dir}\n"
             f"autorização: declaração registrada (não verificada tecnicamente)\n"
             f"etapas no plano: {len(session.data.get('plan') or [])}"),
        title="Agente de Bounty — sessão isolada", border_style=PURPLE, padding=(0, 1)))
    if run_immediately:
        inv.run()
        console.print(Text(f"\nrelatórios: {session.reports_dir}", style=DIM))
        console.print(Text("pergunte a qualquer momento: 'o que você fez até agora?' · "
                           "/bounty status · /bounty report", style=DIM))
    return inv


def _require(agent, console) -> Investigation | None:
    inv = getattr(agent, "investigation", None)
    if inv is None:
        console.print(Text("nenhuma investigação ativa. Use /bounty para iniciar ou "
                           "/bounty use <sessão>.", style="yellow"))
    return inv


def command(arg: str, agent, console) -> None:
    parts = (arg or "").strip().split(maxsplit=1)
    sub = parts[0].lower() if parts and parts[0] else ""
    rest = parts[1].strip() if len(parts) > 1 else ""

    if sub in ("", "start", "novo", "nova"):
        start(agent, console)
        return

    if sub in ("sessions", "sessoes", "listar"):
        rows = SessionStore().list()
        if not rows:
            console.print(Text("nenhuma sessão de investigação salva.", style=DIM))
            return
        for r in rows:
            console.print(Text(f"  {r['session_id']}  {r['state']:<12} "
                               f"{r['findings']} achado(s)  {r['target']}"))
        return

    if sub in ("use", "abrir", "load"):
        if not rest:
            console.print(Text("uso: /bounty use <session_id>", style=DIM))
            return
        try:
            session = SessionStore().load(rest)
        except (FileNotFoundError, ValueError) as exc:
            console.print(Text(f"✕ {exc}", style=RED))
            return
        agent.messages.clear()
        agent.investigation = Investigation(session)
        agent.investigation.on_stage = lambda st, res, text: _print_stage(console, st, res, text)
        console.print(Text(session.summary(), style=PURPLE_L))
        return

    inv = _require(agent, console)
    if inv is None:
        return
    session = inv.session

    if sub in ("status", "estado"):
        console.print(Panel(Text(session.summary()), title="estado da investigação",
                            border_style=PURPLE, padding=(0, 1)))
        ctl = inv.control.status()
        console.print(Text(f"controle: {ctl['tool_calls']} chamada(s) · "
                           f"parada: {ctl['stop_reason'] or 'nenhuma'} · "
                           f"pausada: {ctl['paused']} · cancelada: {ctl['cancelled']}", style=DIM))
        nxt = session.next_stage()
        if nxt:
            console.print(Text(f"próxima etapa: {nxt['index']:02d} {nxt['title']}", style=PURPLE_L))
        else:
            console.print(Text("plano concluído.", style=GREEN))
    elif sub in ("ask", "perguntar", "q"):
        if not rest:
            console.print(Text("uso: /bounty ask <pergunta>", style=DIM))
            return
        console.print(Text(inv.interrogate(rest)["answer"]))
    elif sub in ("pause", "pausar"):
        inv.pause()
        console.print(Text("investigação pausada; estado preservado.", style="yellow"))
    elif sub in ("resume", "retomar", "continue"):
        result = inv.resume()
        console.print(Text(f"retomada: {result['state']} · {result['findings']} achado(s) · "
                           f"parada: {result['stopped'] or 'nenhuma'}", style=GREEN))
    elif sub in ("cancel", "cancelar"):
        inv.control.cancel()
        session.set_state("cancelada")
        console.print(Text("investigação cancelada. Relatórios parciais permanecem no diretório.",
                           style="yellow"))
    elif sub in ("run", "executar"):
        result = inv.run()
        console.print(Text(f"execução: {result['state']} · etapas nesta rodada: "
                           f"{result['executed']} · achados: {result['findings']}", style=GREEN))
    elif sub in ("report", "relatorio", "relatório"):
        final = session.reports_dir / "05_final_report.md"
        if not final.exists() and session.next_stage():
            inv.run()
        if final.exists():
            console.print(Text(f"relatório final: {final}", style=GREEN))
            console.print(Text("\n".join(session.reports()), style=DIM))
        else:
            console.print(Text("relatório final ainda não gerado.", style="yellow"))
    elif sub in ("findings", "achados"):
        if not session.findings:
            console.print(Text("nenhum indício registrado nesta sessão.", style=DIM))
            return
        for f in session.findings:
            console.print(Text(f"[{f['id']}] {f['state']}/{f['severity']} {f['title']} — "
                               f"{f['component']}:{f['line']} (confiança {f['confidence']})"))
    elif sub in ("evidence", "evidencias", "evidências"):
        if not session.evidence:
            console.print(Text("nenhuma evidência registrada.", style=DIM))
            return
        for e in session.evidence:
            console.print(Text(f"{e['evidence_id']}  {e['label']}  "
                               f"{session.evidence_dir / e['file']}", style=DIM))
    elif sub in ("log", "auditoria"):
        from .intel import auditlog
        console.print(Text(auditlog.summary(session)))
    elif sub in ("fix", "scope", "escopo"):
        _fix_scope(agent, inv, console, rest)
    elif sub in ("isolation", "isolamento"):
        try:
            report = ContextIsolationEngine(session.store).assert_no_cross_contamination(session)
            console.print(Text(f"isolamento OK · sessão {report.session_id} · "
                               f"alvo {report.target_id} · nenhum registro de outra sessão "
                               f"({report.findings} achados, {report.evidence} evidências, "
                               f"{report.tools} ferramentas).", style=GREEN))
        except ContextLeak as exc:
            console.print(Text(f"✕ FALHA DE ISOLAMENTO: {exc}", style=RED))
    else:
        console.print(Text(
            "uso: /bounty [start] · /bounty status · /bounty ask <pergunta> · "
            "/bounty pause · /bounty resume · /bounty cancel · /bounty run · "
            "/bounty report · /bounty findings · /bounty evidence · /bounty log · "
            "/bounty isolation · /bounty fix <correção de escopo> · /bounty sessions · "
            "/bounty use <sessão>", style=DIM))


def _fix_scope(agent, inv, console, rest: str) -> None:
    """Correção de escopo com autorização vinculada à operação."""
    session = inv.session
    texto = rest or _ask("O que deve ser corrigido no escopo?")
    if not texto.strip():
        console.print(Text("nada informado; escopo inalterado.", style=DIM))
        return
    console.print(Panel(Text(f"correção proposta:\n{texto}"), title="corrigir escopo",
                        border_style=CYAN, padding=(0, 1)))
    op = Operation(kind="update_scope", target=session.data["target"].get("canonical", ""),
                   description="aplicar correção de escopo", args={"text": texto[:200]})
    raw = _ask("Aplicar esta correção? (sim/não)")
    decision = parse_decision(raw, op)
    session.record_decision(decision, op)
    if not decision.approved:
        console.print(Text(f"correção não aplicada: {decision.explain()}", style="yellow"))
        return
    from .intel.scoping import blocking_issues, parse_scope, validate_scope
    session.add_correction(texto, field="scope")
    spec = parse_scope(session.scope.raw + "\n" + texto)
    session.data["scope"] = spec.to_dict()
    issues = validate_scope(spec, session.target)
    session.data["scope_issues"] = issues
    session.save()
    console.print(Text("escopo atualizado:\n" + "\n".join(spec.summary_lines()), style=PURPLE_L))
    bloqueios = blocking_issues(issues)
    if bloqueios:
        console.print(Text("pendências bloqueantes: " +
                           "; ".join(i["message"] for i in bloqueios), style=RED))
    else:
        console.print(Text("nenhuma pendência bloqueante.", style=GREEN))
