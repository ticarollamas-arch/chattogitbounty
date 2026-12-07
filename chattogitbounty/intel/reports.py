"""Report Generator — prestação de contas por etapa, no terminal e em Markdown.

Regra da plataforma: nenhuma etapa termina em silêncio. O texto do terminal e o
arquivo Markdown saem da **mesma** estrutura de dados, então o documento não
pode contar uma história diferente do que apareceu na tela.
"""
from __future__ import annotations

from datetime import datetime

CYCLE_TITLES = {
    1: "Ciclo 1 — Reconhecimento e descoberta",
    2: "Ciclo 2 — Inteligência e análise estrutural",
    3: "Ciclo 3 — Investigação de vulnerabilidades",
    4: "Ciclo 4 — Validação e reprodução controlada",
    5: "Ciclo 5 — Correlação e inteligência",
    6: "Ciclo 6 — Correção e relatório final",
}

STATE_LABEL = {"hipotese": "hipótese", "indicio": "indício", "reproduzido": "reproduzido",
               "confirmado": "confirmado"}
STATUS_LABEL = {"concluida": "CONCLUÍDA", "nao_aplicavel": "NÃO APLICÁVEL",
                "interrompida": "INTERROMPIDA", "pausada": "PAUSADA", "erro": "COM ERRO"}


def _bullets(items, empty="_(nada registrado)_") -> list[str]:
    items = [str(i).strip() for i in (items or []) if str(i).strip()]
    return [f"- {i}" for i in items] or [f"- {empty}"]


def _num(stage: dict) -> str:
    try:
        return f"{int(stage.get('index', 0)):02d}"
    except (TypeError, ValueError):
        return "00"


# ---------------------------------------------------------------- terminal
def stage_terminal(stage: dict, result: dict, session=None) -> str:
    status = STATUS_LABEL.get(result.get("status", ""), str(result.get("status", "")).upper())
    linhas = [f"[ETAPA {_num(stage)} {status}]".rstrip(),
              f"Objetivo: {stage.get('objective', result.get('objective', '-'))}", ""]

    if result.get("status") == "nao_aplicavel":
        linhas += ["O que foi realizado:", "- nada: etapa não aplicável ao material disponível.", "",
                   f"Motivo: {stage.get('reason') or result.get('reason') or '-'}", "",
                   "Conclusão:", "Etapa não executada. Nenhuma conclusão é atribuída a ela."]
        return "\n".join(linhas)

    linhas.append("O que foi realizado:")
    linhas += _bullets(result.get("did"))
    linhas += ["", "Ferramentas e métodos utilizados:"]
    tools = result.get("tools") or []
    if tools:
        for t in tools:
            if isinstance(t, dict):
                linhas.append(f"- {t.get('name', '?')}: {t.get('purpose', '-')}")
            else:
                linhas.append(f"- {t}")
    else:
        linhas.append("- _(nenhuma ferramenta externa executada nesta etapa)_")
    for m in result.get("methods") or []:
        linhas.append(f"- método: {m}")
    linhas += ["", "Resultados:"]
    linhas.append("- problemas confirmados: " + (", ".join(result.get("confirmed") or []) or "nenhum"))
    linhas.append("- hipóteses pendentes: " + (", ".join(result.get("pending") or []) or "nenhuma"))
    linhas.append("- resultados negativos: " + (", ".join(result.get("negative") or []) or "nenhum"))
    linhas.append("- componentes não analisados: " +
                  (", ".join(result.get("coverage_gaps") or []) or "nenhum registrado"))
    if result.get("limits"):
        linhas += ["", "Limitações desta etapa:"]
        linhas += _bullets(result.get("limits"))
    linhas += ["", "Conclusão:", result.get("conclusion", "-"), ""]
    if result.get("status") == "interrompida":
        linhas.append(f"Parada controlada: {result.get('stop_reason') or 'motivo não registrado'}")
    elif result.get("advance"):
        linhas.append(f"Justificativa para a próxima etapa: {result.get('advance_reason', '-')}")
    else:
        linhas.append("Sem justificativa técnica para avançar: a investigação encerra ou aguarda "
                      "o usuário.")
    if session is not None:
        linhas += ["", f"sessão: {session.session_id} · alvo: "
                       f"{session.data.get('target', {}).get('canonical', '?')}"]
    return "\n".join(linhas)


# ---------------------------------------------------------------- markdown
def stage_document(stage: dict, result: dict, session=None) -> str:
    status = STATUS_LABEL.get(result.get("status", ""), result.get("status", ""))
    md = ["# Etapa {} — {}".format(_num(stage), stage.get("title", result.get("title", ""))),
          "",
          f"- **Status:** {status}",
          f"- **Ciclo:** {CYCLE_TITLES.get(stage.get('cycle', 0), '-')}",
          f"- **Objetivo:** {stage.get('objective', result.get('objective', '-'))}",
          f"- **Método:** {stage.get('method', result.get('method', '-'))}"]
    if session is not None:
        t = session.data.get("target", {})
        md += [f"- **Sessão:** {session.session_id}",
               f"- **Alvo:** {t.get('canonical', '?')} (`{t.get('target_id', '?')}`)",
               f"- **Data:** {datetime.now().isoformat(timespec='seconds')}"]
    md += ["", "## O que foi realizado", ""]
    if result.get("status") == "nao_aplicavel":
        md += [f"Etapa não executada: {stage.get('reason') or result.get('reason') or '-'}", "",
               "Nenhuma conclusão é atribuída a uma etapa não executada.", ""]
        return "\n".join(md)
    md += _bullets(result.get("did"))
    md += ["", "## Ferramentas e métodos", ""]
    tools = result.get("tools") or []
    md += ([f"- **{t.get('name', '?')}** — {t.get('purpose', '-')}" if isinstance(t, dict)
            else f"- {t}" for t in tools] or ["- nenhuma ferramenta externa executada"])
    md += [f"- método: {m}" for m in (result.get("methods") or [])]
    md += ["", "## Resultados", "",
           "### Problemas confirmados", ""] + _bullets(result.get("confirmed"), "nenhum")
    md += ["", "### Hipóteses pendentes", ""] + _bullets(result.get("pending"), "nenhuma")
    md += ["", "### Resultados negativos", ""] + _bullets(result.get("negative"), "nenhum")
    md += ["", "### Componentes não analisados", ""] + _bullets(result.get("coverage_gaps"),
                                                               "nenhum registrado")
    if result.get("metrics"):
        md += ["", "## Métricas", ""]
        md += [f"- {k}: {v}" for k, v in result["metrics"].items()]
    if result.get("limits"):
        md += ["", "## Limitações", ""] + _bullets(result.get("limits"))
    md += ["", "## Conclusão", "", result.get("conclusion", "-"), ""]
    if result.get("status") == "interrompida":
        md += [f"**Parada controlada:** {result.get('stop_reason') or 'motivo não registrado'}", ""]
    md += ["## Justificativa de avanço", "",
           (result.get("advance_reason") if result.get("advance")
            else "Sem justificativa técnica para avançar nesta etapa."), ""]
    if session is not None:
        md += ["---", f"_Relatório gerado para a sessão {session.session_id}; "
                      "conteúdo restrito a esta investigação._", ""]
    return "\n".join(md)


def session_document(session) -> str:
    t = session.data.get("target", {})
    auth = session.data.get("authorization", {})
    md = ["# 00 — Sessão de investigação", "",
          f"- **session_id:** {session.session_id}",
          f"- **criada em:** {session.data.get('created', '-')}",
          f"- **estado:** {session.state}",
          f"- **alvo:** {t.get('canonical', '?')}",
          f"- **target_id:** `{t.get('target_id', '?')}`",
          f"- **tipo de alvo:** {t.get('kind', '?')}",
          f"- **objetivo:** {session.data.get('objective') or '-'}",
          "", "## Autorização", "",
          f"- declarada pelo usuário: **{'sim' if auth.get('declared') else 'não'}**",
          f"- texto registrado: {auth.get('text') or '-'}",
          "- verificação técnica: **não realizada** (declaração não é prova de autorização)",
          f"- confiança da declaração: {auth.get('confidence', 0)}",
          "", "## Integridade", ""]
    try:
        session.assert_isolated()
        md.append("- registros pertencem exclusivamente a esta sessão/alvo: **sim**")
    except ValueError as exc:
        md.append(f"- **FALHA DE ISOLAMENTO:** {exc}")
    md += ["", "## Comandos úteis", "",
           "- interrogar: pergunte em linguagem natural durante a sessão",
           f"- diretório da sessão: `{session.dir}`", ""]
    return "\n".join(md)


def target_scope_document(session) -> str:
    t = session.data.get("target", {})
    spec = session.scope
    auth = session.data.get("authorization", {})
    issues = session.data.get("scope_issues") or []
    md = ["# 01 — Alvo, autorização e escopo", "",
          "## Alvo", "", f"- {t.get('canonical', '?')} (`{t.get('target_id', '?')}`)",
          f"- tipo: {t.get('kind', '?')}"]
    if t.get("path"):
        md.append(f"- material local: `{t['path']}`")
    md += ["", "## Escopo declarado", ""]
    md += [f"- **{k}:** {v}" for k, v in spec.to_dict().items()
           if k not in ("raw",) and v not in (None, "", [])]
    md += ["", "## Recursos autorizados", ""]
    aut = spec.repositories + spec.all_domains() + spec.applications
    md += _bullets(aut, "nenhum recurso explicitamente autorizado")
    md += ["", "## Recursos excluídos / restrições", ""]
    md += _bullets(spec.restrictions + spec.prohibited, "nenhuma restrição declarada")
    md += ["", "## Inconsistências identificadas na validação", ""]
    md += _bullets([f"[{i.get('level')}] {i.get('code')}: {i.get('message')}" for i in issues],
                   "nenhuma")
    md += ["", "## Autorização", "",
           f"- declaração: {auth.get('text') or '-'}",
           "- natureza: declaração humana registrada; **não** é prova técnica de escopo.",
           "", "## Metodologia aprovada", ""]
    md += _bullets(session.data.get("methodology"), "não definida")
    md += ["", "## Correções do usuário", ""]
    md += _bullets([f"{c.get('at')} — {c.get('field')}: {c.get('text')}"
                    for c in session.data.get("corrections") or []], "nenhuma")
    md.append("")
    return "\n".join(md)


def research_plan_document(session) -> str:
    md = ["# 02 — Plano de investigação", "",
          "Plano finito derivado do alvo e do material disponível. Etapas não aplicáveis "
          "ficam registradas como não executadas.", ""]
    for st in session.data.get("plan", []):
        marca = "●" if st.get("applicable", True) else "○"
        md.append(f"{marca} **Etapa {int(st.get('index', 0)):02d} — {st.get('title', '')}** "
                  f"({CYCLE_TITLES.get(st.get('cycle', 0), '-')})")
        md.append(f"   - objetivo: {st.get('objective', '-')}")
        md.append(f"   - método: {st.get('method', '-')}")
        if not st.get("applicable", True):
            md.append(f"   - **não aplicável:** {st.get('reason', '-')}")
        md.append("")
    md += ["## Orçamento de execução", ""]
    budget = session.execution.get("budget") or {}
    md += [f"- {k}: {v}" for k, v in budget.items()]
    md.append("")
    return "\n".join(md)


# ---------------------------------------------------------------- final
def finding_table(findings: list[dict]) -> list[str]:
    if not findings:
        return ["_nenhum indício registrado nesta sessão._"]
    rows = ["| ID | Regra | Título | Componente | Estado | Confiança | Severidade |",
            "|---|---|---|---|---|---|---|"]
    for f in findings:
        comp = f"{f.get('component', '?')}:{f.get('line', 0)}"
        rows.append(f"| {f.get('id', '?')} | {f.get('rule', '')} | {f.get('title', '')} | "
                    f"`{comp}` | {STATE_LABEL.get(f.get('state', ''), f.get('state', ''))} | "
                    f"{f.get('confidence', 0)} | {f.get('severity', '')} |")
    return rows


def final_report(session) -> str:
    t = session.data.get("target", {})
    spec = session.scope
    findings = session.findings
    chains = session.data.get("correlations") or []
    done = session.completed_stages()
    exec_ = session.execution
    by_state: dict[str, int] = {}
    by_sev: dict[str, int] = {}
    for f in findings:
        by_state[f.get("state", "?")] = by_state.get(f.get("state", "?"), 0) + 1
        by_sev[f.get("severity", "?")] = by_sev.get(f.get("severity", "?"), 0) + 1

    md = [f"# Relatório final — {t.get('canonical', '?')}", "",
          f"- **Sessão:** {session.session_id}",
          f"- **Alvo:** {t.get('canonical', '?')} (`{t.get('target_id', '?')}`)",
          f"- **Estado da investigação:** {session.state}",
          f"- **Iniciada em:** {session.data.get('created', '-')}",
          f"- **Concluída em:** {datetime.now().isoformat(timespec='seconds')}",
          f"- **Objetivo:** {session.data.get('objective') or '-'}",
          "", "## 1. Escopo efetivamente considerado", ""]
    md += [f"- **{k}:** {v}" for k, v in spec.to_dict().items()
           if k != "raw" and v not in (None, "", [])]
    md += ["", "> A autorização é declaração do usuário. Este relatório não atesta autorização "
               "nem substitui a revisão do programa.", ""]

    md += ["## 2. Resumo executivo", ""]
    if not findings:
        md += ["Nenhum indício de segurança foi produzido pelas verificações desta sessão.", "",
               "**Isso não significa que o alvo seja seguro.** Significa que as verificações "
               "listadas na seção 3, dentro da cobertura da seção 4, não encontraram sinal. "
               "Ausência de evidência não é comprovação de segurança.", ""]
    else:
        md += [f"Foram produzidos **{len(findings)} indício(s)** por análise estática, "
               f"distribuídos em {len(by_state)} estado(s) e {len(by_sev)} severidade(s).", ""]
        md += [f"- {STATE_LABEL.get(k, k)}: {v}" for k, v in by_state.items()]
        md += [f"- severidade {k}: {v}" for k, v in by_sev.items()]
        md += ["", "Nenhum indício foi promovido a vulnerabilidade confirmada: esta versão "
                   "executa apenas análise estática local, sem prova de alcance ou exploração.", ""]

    md += ["## 3. Etapas executadas", ""]
    for st in session.data.get("plan", []):
        res = session.data.get("stages", {}).get(st.get("key", ""), {})
        status = STATUS_LABEL.get(res.get("status", "não executada"), "não executada")
        md.append(f"- Etapa {int(st.get('index', 0)):02d} · {st.get('title', '')}: **{status}**"
                  + (f" — {res.get('conclusion', '')}" if res.get("conclusion") else ""))
    md += ["", "## 4. Cobertura e limitações", ""]
    inv = session.data.get("inventory") or {}
    cov = session.data.get("coverage") or {}
    if inv:
        md += [f"- arquivos no material: {inv.get('files', '?')} "
               f"(texto: {inv.get('text_files', '?')})",
               f"- arquivos efetivamente lidos: {cov.get('analyzed', inv.get('text_files', '?'))}",
               f"- fora da análise: {cov.get('not_analyzed', 0)}"]
    md += _bullets(cov.get("limits"), "nenhuma limitação registrada")
    md += _bullets(session.data.get("limitations"))

    md += ["", "## 5. Indícios e evidências", ""]
    md += finding_table(findings)
    md += [""]
    for f in findings:
        md += [f"### {f.get('id')} — {f.get('title')}", "",
               f"- **Regra:** {f.get('rule')} ({f.get('category')})",
               f"- **Componente:** `{f.get('component')}:{f.get('line')}`",
               f"- **Método:** {f.get('method')}",
               f"- **Estado:** {STATE_LABEL.get(f.get('state'), f.get('state'))} "
               f"(confiança {f.get('confidence')})",
               "- **Evidência:**", "```", str(f.get("snippet", ""))[:800], "```",
               f"- **Impacto potencial:** {f.get('impact') or '-'}",
               f"- **Recomendação:** {f.get('recommendation') or '-'}",
               f"- **Limitações:** {f.get('limitations') or '-'}"]
        if f.get("refuted_by"):
            md.append(f"- **Refutação parcial:** {f['refuted_by']}")
        md.append("")

    md += ["## 6. Correlação entre componentes", ""]
    if chains:
        for c in chains:
            md += [f"### {c.get('title')}", "",
                   f"- base: {', '.join(c.get('basis') or []) or '-'}",
                   f"- componente: `{c.get('component')}`",
                   f"- por que, em conjunto, importa: {c.get('reason')}",
                   f"- impacto potencial: {c.get('impact')}",
                   f"- explicação alternativa: {c.get('alternative_explanation')}",
                   f"- confiança: {c.get('confidence')}", ""]
    else:
        md += ["Nenhuma correlação entre componentes foi identificada nesta sessão.", ""]

    md += ["## 7. Resultados negativos e o que não foi verificado", ""]
    md += _bullets(session.data.get("negative_results"),
                   "nenhum resultado negativo registrado explicitamente")
    md += _bullets(session.data.get("not_verified"), "nada pendente registrado")
    md += ["", "## 8. Plano de validação (para ambiente autorizado)", ""]
    if findings or chains:
        md += ["Cada hipótese só pode ser promovida com reprodução controlada:", ""]
        for f in findings[:12]:
            md += [f"- **{f.get('id')}** — `{f.get('component')}:{f.get('line')}`: "
                   f"reproduzir em ambiente de teste autorizado e registrar requisição/resposta "
                   f"ou comportamento observado; critério de refutação: controle eficaz "
                   f"demonstrado no caminho analisado."]
    else:
        md.append("- Não há hipótese pendente que justifique teste ativo.")
    md += ["", "## 9. Prioridades de correção", ""]
    order = {"critica": 0, "alta": 1, "media": 2, "baixa": 3}
    for f in sorted(findings, key=lambda x: order.get(x.get("severity", "media"), 9))[:15]:
        md += [f"1. **{f.get('severity', '').upper()}** — {f.get('title')} "
               f"(`{f.get('component')}:{f.get('line')}`): {f.get('recommendation')}"]
    if not findings:
        md.append("- Nenhuma correção derivada de indício nesta sessão.")
    md += ["", "## 10. Registro de auditoria resumido", "",
           f"- decisões registradas: {len(session.data.get('decisions') or [])}",
           f"- chamadas de ferramenta registradas: {len(session.tools)}",
           f"- etapas concluídas: {len(done)}",
           f"- motivo de parada: {exec_.get('stop_reason') or 'não houve parada forçada'}",
           "- tempo por etapa: " + (", ".join(f"{k}={v}s" for k, v in
                                             (exec_.get("stage_seconds") or {}).items()) or "-"),
           "", "## 11. Declaração de honestidade", "",
           "- Nenhuma ferramenta, saída ou evidência foi simulada.",
           "- Toda afirmação acima referencia arquivo/linha, registro de ferramenta ou decisão "
           "gravada nesta sessão.",
           "- O que não foi executado está listado como não executado.",
           "- Vulnerabilidades confirmadas exigiriam reprodução em ambiente autorizado; "
           "nenhuma foi declarada confirmada.",
           "", "---",
           f"_Gerado pelo CyberHunt Intelligence Engine · sessão {session.session_id} · "
           f"alvo {t.get('target_id', '?')}_", ""]
    return "\n".join(md)


def consolidated_summary(session) -> str:
    linhas = [f"sessão {session.session_id} — alvo {session.data.get('target', {}).get('canonical')}",
              f"estado: {session.state}",
              f"descobertas: {len(session.findings)} · evidências: {len(session.evidence)} · "
              f"correlações: {len(session.data.get('correlations') or [])}"]
    for f in session.findings[:10]:
        linhas.append(f"  [{f.get('id')}] ({f.get('state')}/{f.get('severity')}) "
                      f"{f.get('title')} — {f.get('component')}:{f.get('line')}")
    return "\n".join(linhas)
