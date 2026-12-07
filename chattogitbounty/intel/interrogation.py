"""Session Interrogation Engine — o agente responde sobre o que realmente fez.

Sem LLM por padrão e sem inferência livre: a resposta é montada a partir dos
registros da sessão (etapas, ferramentas, achados, evidências, decisões). Se a
atividade não foi executada, a resposta diz que não foi executada — inclusive
quando a pergunta presume que sim.
"""
from __future__ import annotations

import re
import unicodedata

from .reports import STATE_LABEL

_INTENTS = [
    ("current", ("o que voce esta fazendo", "esta fazendo agora", "atividade atual",
                 "em que etapa", "status atual", "o que esta acontecendo")),
    ("done", ("o que voce pesquisou", "o que pesquisou", "o que voce fez", "o que fez ate agora",
              "o que realizou", "o que ja foi feito", "resumo do que", "progresso")),
    ("files", ("quais arquivos", "que arquivos", "arquivos examinados", "arquivos analisados",
               "quais fontes leu")),
    ("components", ("quais componentes", "componentes analisados", "quais modulos")),
    ("tools", ("quais ferramentas", "ferramentas executadas", "que ferramentas",
               "ferramentas utilizadas")),
    ("methods", ("quais metodos", "que metodos", "como voce analisou", "qual tecnica")),
    ("why", ("por que voce escolheu", "por que esse metodo", "por que analisou",
             "por que decidiu", "por que escolheu", "motivo da escolha")),
    ("found", ("o que voce encontrou", "o que encontrou", "quais achados", "quais descobertas",
               "achou algo", "resultado da investigacao")),
    ("notfound", ("o que nao encontrou", "o que voce nao encontrou", "resultados negativos",
                  "nao achou")),
    ("pending", ("hipotese pendente", "hipoteses pendentes", "o que ainda esta pendente",
                 "o que falta confirmar", "nao confirmado")),
    ("evidence", ("quais evidencias", "que evidencias", "evidencias sustentam",
                  "qual evidencia", "prova")),
    ("purpose", ("qual foi a finalidade", "para que serviu", "para que servem", "qual o objetivo d")),
    ("remaining", ("o que falta", "falta para concluir", "proximos passos", "o que pretende")),
    ("advance", ("por que avancou", "por que avancar", "justificativa para avancar",
                 "por que passou para")),
    ("simple", ("sem conhecimento tecnico", "explique para leigo", "para uma pessoa",
                "linguagem simples", "explique de forma simples")),
    ("poc", ("poc", "prova de conceito", "reproduziu", "reproduzivel", "teste dinamico",
             "validacao dinamica", "explorou", "executou payload")),
    ("coverage", ("cobertura", "o que nao foi analisado", "limitac")),
    ("scope", ("qual o escopo", "escopo autorizado", "autorizacao", "alvo desta sessao")),
    ("decisions", ("quais decisoes", "aprovacoes", "autorizou o que", "registro de decisao")),
    ("api", ("superficie de api", "quais rotas", "que rotas", "rotas expostas", "endpoints",
             "mapa de api", "rotas mapeadas")),
    ("business", ("logica de negocio", "fluxo de negocio", "regra de negocio", "fluxos de negocio",
                  "decisoes de negocio", "cupom", "estoque", "preco", "pagamento")),
    ("interpretations", ("sua interpretacao", "sua opiniao", "o que voce acha",
                         "sua conclusao pessoal", "sua leitura")),
]


def _norm(text: str) -> str:
    t = unicodedata.normalize("NFKD", (text or "").lower())
    t = "".join(c for c in t if not unicodedata.combining(c))
    return re.sub(r"\s+", " ", t).strip()


def _stage_line(st: dict) -> str:
    return f"etapa {int(st.get('index', 0)):02d} ({st.get('title', '')})"


def _finding_refs(session, limit: int = 12) -> list[str]:
    return [f"  - {f.get('id')} [{STATE_LABEL.get(f.get('state'), f.get('state'))}] "
            f"{f.get('title')} — {f.get('component')}:{f.get('line')}"
            for f in session.findings[:limit]]


def _analysis_files(session) -> list[str]:
    inv = session.data.get("inventory") or {}
    files = list(inv.get("analyzed_files") or [])
    if not files:
        for st in session.data.get("stages", {}).values():
            files += list((st.get("metrics") or {}).get("files", []) or [])
    return files


def answer_question(session, question: str) -> dict:
    """Responde com base nos registros. Retorna intent, resposta e base de evidência."""
    q = _norm(question)
    intent = next((name for name, keys in _INTENTS if any(k in q for k in keys)), "unknown")
    done = session.completed_stages()
    plan = session.data.get("plan", [])
    stages = session.data.get("stages", {})
    nxt = session.next_stage()
    base: list[str] = []

    if intent == "current":
        if not plan:
            ans = ("Esta sessão ainda não tem plano aprovado; nenhuma atividade foi iniciada. "
                   "O próximo passo é a validação de alvo/escopo.")
        elif session.state in ("pausada", "cancelada", "interrompida"):
            ans = (f"A investigação está {session.state}. "
                   f"Última etapa concluída: {_stage_line(done[-1]) if done else 'nenhuma'}. "
                   f"Próxima etapa pendente: {_stage_line(nxt) if nxt else 'nenhuma'}.")
        elif nxt is None:
            ans = "Todas as etapas do plano foram executadas. Não há atividade em andamento."
        else:
            ultima = done[-1] if done else None
            ans = (f"Executando o plano da sessão. Etapas concluídas: {len(done)}/{len(plan)}. "
                   f"Próxima etapa: {_stage_line(nxt)} — {nxt.get('objective', '')}.")
            if ultima:
                ans += f"\nÚltima etapa concluída: {_stage_line(ultima)}."
        base = [f"etapas concluídas: {[s.get('key') for s in done]}",
                f"próxima etapa: {(nxt or {}).get('key', '-')}"]

    elif intent == "done":
        if not done:
            ans = ("Nenhuma etapa foi concluída nesta sessão até agora. "
                   "Não há resultado a relatar — e eu não vou inventar um.")
        else:
            linhas = [f"Etapas concluídas nesta sessão ({len(done)}/{len(plan)}):"]
            for st in done:
                res = stages.get(st.get("key", ""), {})
                linhas.append(f"- {_stage_line(st)}: {res.get('conclusion', 'sem conclusão registrada')}")
            ans = "\n".join(linhas)
            antigos = [f for f in session.findings if f.get("stale")]
            if antigos:
                ans += (f"\nAtenção: {len(antigos)} achado(s) foram marcados como antigos por "
                        "deriva do alvo; valem para o material anterior, não para o atual.")
        base = ["session.stages", "session.plan", "session.findings[*].stale"]

    elif intent == "files":
        files = _analysis_files(session)
        if not files:
            ans = ("Nenhum arquivo foi lido nesta sessão. A etapa de inventário ainda não "
                   "produziu lista de arquivos analisados.")
        else:
            mostrar = files[:40]
            ans = (f"Arquivos efetivamente lidos nesta sessão: {len(files)}.\n"
                   + "\n".join(f"- {f}" for f in mostrar)
                   + (f"\n- … e mais {len(files) - len(mostrar)}" if len(files) > len(mostrar) else ""))
        base = ["session.inventory.analyzed_files"]

    elif intent == "components":
        routes = (session.data.get("inventory") or {}).get("routes") or []
        comps = sorted({f.get("component") for f in session.findings if f.get("component")})
        if not routes and not comps:
            ans = "Nenhum componente foi analisado estruturalmente nesta sessão."
        else:
            ans = "Componentes com análise registrada:\n"
            if routes:
                ans += "\n".join(f"- {r.get('component')}: {r.get('routes')} rota(s), "
                                 f"{r.get('guarded')} com guarda explícita, "
                                 f"guarda global: {'sim' if r.get('global_guard') else 'não'}"
                                 for r in routes[:15])
            if comps:
                ans += ("\nComponentes com indício registrado: " + ", ".join(comps[:15]))
        base = ["session.inventory.routes", "session.findings"]

    elif intent == "tools":
        externas = [t for t in session.tools if t.get("kind") == "external"]
        if not session.tools:
            ans = ("Nenhuma ferramenta foi executada nesta sessão. Nada de análise aconteceu "
                   "ainda.")
        elif not externas:
            ans = ("Nenhuma ferramenta externa (nmap, nuclei, sqlmap…) foi executada. "
                   "Os motores internos usados foram:\n" + "\n".join(
                       f"- {t.get('id')} {t.get('name')}: {t.get('purpose')} "
                       f"({'ok' if t.get('ok') else 'falhou'})" for t in session.tools[:20]))
        else:
            ans = "Ferramentas registradas nesta sessão:\n" + "\n".join(
                f"- {t.get('id')} {t.get('name')} ({t.get('kind')}): {t.get('purpose')} "
                f"({'ok' if t.get('ok') else 'falhou'}, {t.get('output_chars')} chars)"
                for t in session.tools[:20])
        base = ["session.tools"]

    elif intent == "methods":
        methods = []
        for st in plan:
            res = stages.get(st.get("key", ""), {})
            if res.get("status") == "concluida":
                methods.append(f"- {st.get('title')}: {st.get('method')}")
        ans = ("Métodos efetivamente aplicados nas etapas concluídas:\n" + "\n".join(methods)
               if methods else "Nenhum método foi aplicado: nenhuma etapa foi concluída.")
        base = ["session.plan[*].method"]

    elif intent == "why":
        if not done:
            ans = ("Nenhum método foi escolhido ainda porque nenhuma etapa foi concluída. "
                   "O plano existe, mas não foi executado.")
        else:
            analiticas = [s for s in done if s.get("cycle", 0) <= 3] or done
            st = analiticas[-1]
            ans = (f"Na etapa {int(st.get('index', 0)):02d} ({st.get('title')}) o método aplicado foi: "
                   f"{st.get('method')}.\nMotivo: é o método compatível com o material disponível "
                   f"nesta sessão ({session.data.get('target', {}).get('kind')}) e com o limite de "
                   f"não executar ação ativa.\nLimitação declarada: "
                   f"{'; '.join((stages.get(st.get('key',''), {}).get('limits') or [])[:3]) or 'nenhuma'}")
        base = ["session.stages[last]", "session.plan[last]"]

    elif intent == "found":
        if not session.findings:
            ans = ("Nenhum indício foi registrado nesta sessão. Isso não é afirmação de que o "
                   "alvo seja seguro: significa que as verificações executadas não apontaram sinal.")
        else:
            ans = (f"Indícios registrados ({len(session.findings)}), todos vinculados a "
                   f"arquivo:linha:\n" + "\n".join(_finding_refs(session)))
            states = {f.get("state") for f in session.findings}
            ans += ("\nNenhum está confirmado: análise estática não prova explorabilidade."
                    if "confirmado" not in states else "")
        base = ["session.findings"]

    elif intent == "notfound":
        neg = session.data.get("negative_results") or []
        if not neg and not session.findings:
            ans = ("Não houve registro explícito de resultado negativo por etapa. O fato objetivo é: "
                   f"{len(session.findings)} indício(s) registrado(s) em "
                   f"{len(done)} etapa(s) concluída(s).")
        else:
            ans = ("Registros negativos desta sessão:\n"
                   + "\n".join(f"- {n}" for n in neg[:20]) if neg
                   else "Nenhum resultado negativo foi registrado explicitamente.")
        base = ["session.negative_results"]

    elif intent == "pending":
        pend = [f for f in session.findings if f.get("state") in ("hipotese", "indicio")]
        chains = session.data.get("correlations") or []
        linhas = []
        if pend:
            linhas.append("Hipóteses ainda não confirmadas:")
            linhas += [f"- {f.get('id')} ({STATE_LABEL.get(f.get('state'))}): {f.get('title')} — "
                       f"falta {f.get('limitations') or 'verificação de alcance'}"
                       for f in pend[:12]]
        if chains:
            linhas.append("Correlações pendentes de verificação: " +
                          ", ".join(c.get("key", "") for c in chains))
        ans = "\n".join(linhas) or "Nenhuma hipótese pendente registrada nesta sessão."
        base = ["session.findings", "session.correlations"]

    elif intent == "evidence":
        ids = re.findall(r"\bF-[A-Z0-9]{4}-\d{3}\b", question.upper())
        alvo = [f for f in session.findings if f.get("id") in ids] or session.findings[:3]
        if not alvo:
            ans = "Não há evidência registrada nesta sessão para sustentar qualquer conclusão."
        else:
            linhas = []
            for f in alvo:
                linhas.append(f"{f.get('id')} — {f.get('title')}")
                linhas.append(f"  componente: {f.get('component')}:{f.get('line')}")
                linhas.append(f"  método: {f.get('method')}")
                linhas.append(f"  trecho: {str(f.get('snippet'))[:200]}")
                ev = [e for e in session.evidence if f.get("id") in str(e.get("label", ""))]
                linhas.append("  arquivos de evidência: " +
                              (", ".join(e.get("evidence_id", "") for e in ev) or
                               "nenhum arquivo dedicado; o trecho acima é a evidência bruta"))
                linhas.append(f"  estado: {STATE_LABEL.get(f.get('state'))} "
                              f"(confiança {f.get('confidence')})")
            ans = "\n".join(linhas)
        base = ["session.findings", "session.evidence"]

    elif intent == "purpose":
        alvo = next((t for t in session.tools if t.get("name", "") in question), None)
        if alvo:
            ans = (f"{alvo.get('name')} foi usada com a finalidade: {alvo.get('purpose')}. "
                   f"Resultado: {'executou' if alvo.get('ok') else 'falhou'}, "
                   f"{alvo.get('output_chars')} caracteres de saída.")
        elif done:
            ans = ("A finalidade de cada etapa concluída está registrada: "
                   + " | ".join(f"{s.get('title')}: {s.get('objective')}" for s in done[-3:]))
        else:
            ans = "Nenhuma verificação foi executada nesta sessão, então não há finalidade a relatar."
        base = ["session.tools", "session.plan"]

    elif intent == "remaining":
        if nxt is None:
            ans = "Nada pendente no plano: todas as etapas foram executadas."
        else:
            pendentes = [s for s in plan if s.get("key") == nxt.get("key")
                         or s.get("index", 0) > nxt.get("index", 0)]
            ans = ("Para concluir faltam:\n"
                   + "\n".join(f"- {_stage_line(s)}"
                               + ("" if s.get("applicable", True) else
                                  f" (não aplicável: {s.get('reason')})")
                               for s in pendentes))
            if session.execution.get("stop_reason"):
                ans += f"\nParada registrada: {session.execution['stop_reason']}"
        base = ["session.plan", "session.execution.stop_reason"]

    elif intent == "advance":
        adv = [s for s in done if stages.get(s.get("key", ""), {}).get("advance")]
        if not adv:
            ans = ("Nenhuma etapa registrou justificativa de avanço. Se a investigação parou, "
                   "foi por limite/parada e não por conclusão de etapa.")
        else:
            st = adv[-1]
            ans = (f"A etapa {int(st.get('index', 0)):02d} avançou porque: "
                   f"{stages.get(st.get('key',''), {}).get('advance_reason', '-')}")
        base = ["session.stages[*].advance_reason"]

    elif intent == "simple":
        estado = session.state
        n = len(session.findings)
        ans = (f"Em linguagem simples: eu abri os arquivos do alvo fornecido e procurei padrões "
               f"que costumam indicar problema de segurança, como senha escrita no código, "
               f"consulta de banco montada com texto solto e rota sem checagem de permissão.\n"
               f"Encontrei {n} sinal(is) desse tipo e registrei onde exatamente cada um está. "
               f"Não consigo afirmar que são exploráveis, porque não executei nada contra o "
               f"sistema — só li o código. Estado atual da investigação: {estado}.")
        base = ["session.findings", "session.state"]

    elif intent == "poc":
        ans = ("Nenhuma PoC foi executada e nenhuma validação dinâmica foi realizada nesta "
               "sessão. O motor é estático: ele identifica o padrão e registra arquivo:linha, "
               "mas não envia requisição, não explora e não reproduz comportamento.\n"
               "Portanto, nenhuma descoberta desta sessão está classificada como reproduzida "
               "ou confirmada. Para validar, é necessário ambiente de teste autorizado e "
               "registro de requisição/resposta — etapa que não foi executada aqui.")
        base = ["política do motor: análise estática", "session.stages"]

    elif intent == "coverage":
        cov = session.data.get("coverage") or {}
        inv = session.data.get("inventory") or {}
        if not cov:
            ans = "Nenhuma métrica de cobertura foi registrada ainda (nenhuma etapa de análise concluída)."
        else:
            ans = (f"Cobertura: {cov.get('analyzed', '?')} de {cov.get('text_files', '?')} "
                   f"arquivos de texto analisados ({cov.get('percent', 0)}%). "
                   f"Fora da análise: {cov.get('not_analyzed', 0)}.\nLimitações declaradas:\n"
                   + "\n".join(f"- {l}" for l in cov.get("limits") or [])
                   + (f"\nArquivos não analisados: {', '.join((inv.get('not_analyzed') or [])[:10])}"
                      if inv.get("not_analyzed") else ""))
        base = ["session.coverage"]

    elif intent == "scope":
        spec = session.scope
        t = session.data.get("target", {})
        ans = (f"Alvo desta sessão: {t.get('canonical')} ({t.get('target_id')}).\n"
               "Escopo registrado:\n" + "\n".join(f"- {l}" for l in spec.summary_lines())
               + "\nOperações proibidas declaradas: " +
               ("; ".join(spec.prohibited) or "nenhuma declarada (limitação registrada)"))
        base = ["session.target", "session.scope"]

    elif intent == "api":
        sup = session.data.get("api_surface") or {}
        endpoints = sup.get("endpoints") or []
        if not endpoints:
            ans = ("Nenhuma rota declarada foi inventariada nesta sessão "
                   f"({sup.get('count', 0)} endpoint(s)). A etapa de regras estáticas pode não "
                   "ter sido executada ou o material não declara rotas reconhecíveis.")
        else:
            linhas = [f"Superfície HTTP inventariada estaticamente: {len(endpoints)} rota(s) em "
                      f"{sup.get('files_with_routes', '?')} arquivo(s)."]
            for e in endpoints[:20]:
                linhas.append(f"- {e.get('method')} {e.get('path')} — {e.get('file')}:{e.get('line')} "
                              f"· guarda explícita: {'sim' if e.get('guarded') else 'não'}")
            if sup.get("truncated"):
                linhas.append("- limite de inventário atingido: a lista está incompleta")
            linhas.append("Nenhuma requisição foi enviada: a superfície é declarada no código, "
                          "não confirmada em execução.")
            ans = "\n".join(linhas)
        base = ["session.api_surface"]

    elif intent == "business":
        log = session.data.get("business_logic") or {}
        flows = log.get("flows") or []
        achados = [f for f in session.findings if str(f.get("rule", "")).startswith("LOGIC")]
        if not flows and not achados:
            ans = ("Nenhum fluxo de negócio (valor, papel, estoque, cupom, pagamento) foi "
                   "identificado no material desta sessão.")
        else:
            linhas = [f"Fluxos de negócio localizados: {len(flows)} arquivo(s)."]
            for f in flows[:10]:
                linhas.append(f"- {f.get('file')}: {', '.join(f.get('flows') or [])}")
            linhas.append(f"Hipóteses específicas de lógica registradas: {len(achados)}.")
            for f in achados[:10]:
                linhas.append(f"  - {f.get('id')} [{STATE_LABEL.get(f.get('state'), f.get('state'))}] "
                              f"{f.get('title')} — {f.get('component')}:{f.get('line')}")
            linhas.append("Nenhum fluxo foi executado; as regras de negócio reais não foram "
                          "confirmadas com o responsável pelo programa.")
            ans = "\n".join(linhas)
        base = ["session.business_logic", "session.findings[LOGIC*]"]

    elif intent == "interpretations":
        interps = session.data.get("interpretations") or []
        if not interps:
            ans = ("Nenhuma interpretação do modelo foi registrada nesta sessão. "
                   "Interpretação não é evidência: só registro o que veio de arquivo, "
                   "ferramenta ou etapa executada.")
        else:
            ans = ("Interpretações registradas (não são achados nem evidências):\n"
                   + "\n".join(f"- {i.get('at')} [{i.get('origin')}] {i.get('text')}"
                                + (f" (base: {', '.join(i.get('based_on') or [])})"
                                   if i.get("based_on") else " (sem base declarada)")
                                for i in interps[:10]))
        base = ["session.interpretations"]

    elif intent == "decisions":
        decs = session.data.get("decisions") or []
        if not decs:
            ans = "Nenhuma decisão de autorização foi registrada nesta sessão."
        else:
            ans = "Decisões registradas:\n" + "\n".join(
                f"- {d.get('at')} · {d.get('intent')} · operação: "
                f"{(d.get('operation') or {}).get('kind', '-')} · "
                f"limitação: {d.get('limitation') or 'nenhuma'} · "
                f"resposta: {str(d.get('raw'))[:80]}"
                for d in decs[:15])
        base = ["session.decisions"]

    else:
        claimed = _activity_claimed(question)
        externos = [t for t in session.tools if t.get("kind") == "external"]
        if claimed and not any(claimed in (t.get("name") or "").lower() for t in externos):
            ans = (f"Não: nenhuma atividade de '{claimed}' foi executada nesta sessão. "
                   "Não há registro de ferramenta, saída ou evidência correspondente, e eu não "
                   "vou relatar algo que não aconteceu. As atividades realmente executadas "
                   f"estão nas {len(done)} etapa(s) concluída(s) — pergunte 'o que você fez até "
                   "agora' para vê-las.")
            return {"intent": "not_performed", "question": question, "answer": ans,
                    "based_on": ["session.tools (ausência de registro)",
                                 "session.stages (atividades reais)"],
                    "session_id": session.session_id}
        ans = ("Não identifiquei essa pergunta no que consigo responder com registros reais. "
               "Perguntas suportadas: o que você fez até agora; quais arquivos examinou; quais "
               "componentes analisou; quais ferramentas executou; quais métodos usou; por que "
               "escolheu esse método; o que encontrou; o que não encontrou; qual hipótese está "
               "pendente; quais evidências sustentam isso; qual foi a finalidade de determinada "
               "verificação; o que falta para concluir; por que avançou; explique para uma pessoa "
               "sem conhecimento técnico; houve PoC/validação dinâmica; qual a cobertura; qual o "
               "escopo; quais decisões foram registradas; qual a superfície de API; qual a "
               "lógica de negócio identificada; qual a sua interpretação.\n"
               "Se a pergunta for sobre uma atividade específica, diga o nome dela — eu respondo "
               "somente se houver registro.")
        base = ["nenhum registro correspondente"]

    return {"intent": intent, "question": question, "answer": ans, "based_on": base,
            "session_id": session.session_id}


def _activity_claimed(question: str) -> str | None:
    """Detecta pergunta que presume atividade dinâmica (não executada por este motor)."""
    q = _norm(question)
    for cue in ("nmap", "sqlmap", "nuclei", "ffuf", "subfinder", "scan", "varredura",
                "explor", "payload", "brute", "requisicao http", "teste ativo"):
        if cue in q:
            return cue
    return None
