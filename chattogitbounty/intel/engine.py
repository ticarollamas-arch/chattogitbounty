"""Investigation — orquestra os motores em etapas finitas, com prestação de contas.

Cada etapa: verifica orçamento → executa motor real → registra ferramentas,
evidências e resultados → escreve relatório Markdown → publica no terminal.
Se o orçamento estoura, a etapa é registrada como interrompida (nunca some) e a
investigação para com motivo explícito.
"""
from __future__ import annotations

import time
from dataclasses import asdict, dataclass, field
from datetime import datetime

from . import api as api_mod, codeanalysis, corpus as corpus_mod
from . import deps as deps_mod, logic as logic_mod, patch as patch_mod
from .control import (Budget, Cancelled, ExecutionController, ExecutionStopped,
                      NoProgress, StageTimeout)
from .evidence import Finding, correlate, coverage, refute
from .interrogation import answer_question
from .isolation import ContextIsolationEngine, ContextLeak
from .planner import build_plan, plan_summary
from .reports import (final_report, research_plan_document, session_document,
                      stage_document, stage_terminal, target_scope_document)
from .targets import KIND_LOCAL


@dataclass
class StageResult:
    key: str
    title: str
    index: int
    cycle: int
    status: str = "concluida"
    objective: str = ""
    method: str = ""
    did: list = field(default_factory=list)
    tools: list = field(default_factory=list)
    methods: list = field(default_factory=list)
    confirmed: list = field(default_factory=list)
    pending: list = field(default_factory=list)
    negative: list = field(default_factory=list)
    coverage_gaps: list = field(default_factory=list)
    limits: list = field(default_factory=list)
    conclusion: str = ""
    advance: bool = False
    advance_reason: str = ""
    metrics: dict = field(default_factory=dict)
    evidence: list = field(default_factory=list)
    findings: list = field(default_factory=list)
    started: str = ""
    finished: str = ""
    seconds: float = 0.0
    stop_reason: str = ""

    def to_dict(self) -> dict:
        return asdict(self)


def _alvo_do_achado(finding) -> str:
    return getattr(finding, "file", "") or getattr(finding, "component", "") or "desconhecido"


class Investigation:
    """Uma investigação vinculada a uma sessão. Nada aqui é global."""

    def __init__(self, session, controller: ExecutionController | None = None,
                 on_stage=None, analyzer=None):
        self.session = session
        self.control = controller or ExecutionController(session, Budget())
        self.isolation = ContextIsolationEngine(session.store)
        self.on_stage = on_stage
        self.target = session.target
        self._analysis: dict | None = None
        self._deps: dict | None = None
        self._patch: dict | None = None
        self._corpus = None

    # ------------------------------------------------------------ preparação
    def prepare(self) -> list[dict]:
        """Cria o plano (se ausente) e grava os documentos 00/01/02."""
        if not self.session.data.get("plan"):
            plan = build_plan(self.target, self.session.scope)
            self.session.set_plan(plan)
        else:
            plan = self.session.data["plan"]
        self.session.write_report("00_session.md", session_document(self.session))
        self.session.write_report("01_target_scope.md", target_scope_document(self.session))
        self.session.write_report("02_research_plan.md", research_plan_document(self.session))
        return plan

    # ------------------------------------------------------------ execução
    def _target_drift(self) -> dict | None:
        """Deriva do alvo local desde a criação da sessão (fingerprint)."""
        from .targets import inventory_fingerprint

        alvo = self.session.data.get("target") or {}
        registrado = alvo.get("fingerprint") or ""
        if not registrado or self.target.kind != KIND_LOCAL or not self.target.path:
            return None
        atual = inventory_fingerprint(self.target)
        if atual and atual != registrado:
            return {"recorded": registrado, "current": atual,
                    "at": datetime.now().isoformat(timespec="seconds")}
        return None

    def refresh_target(self, reason: str = "revalidação solicitada pelo operador") -> dict:
        """Assume o alvo atual como nova base e marca o material anterior como antigo.

        Chamado apenas sob decisão explícita: nada é atualizado automaticamente,
        porque descobertas antigas não podem ser reapresentadas como atuais.
        """
        drift = self._target_drift()
        if drift is None:
            return {"changed": False}
        alvo = self.session.data.setdefault("target", {})
        alvo.setdefault("drift_history", []).append({**drift, "reason": reason})
        alvo["fingerprint"] = drift["current"]
        for achado in self.session.findings:
            achado["stale"] = {"at": drift["at"], "reason": reason,
                               "previous_fingerprint": drift["recorded"]}
        for ev in self.session.evidence:
            ev["validation_state"] = "desatualizada"
        self.session.add_evidence(
            "deriva-do-alvo",
            {"previous_fingerprint": drift["recorded"],
             "current_fingerprint": drift["current"], "reason": reason},
            content="alvo local mudou entre a criação da sessão e a retomada",
            method="impressão de inventário (nome, tamanho, mtime)")
        self.session.add_note(f"alvo revalidado: {reason}", kind="target")
        self.session.log("target.refreshed", drift)
        self.session.save()
        return {"changed": True, **drift}

    def run(self, max_stages: int | None = None, stop_after: str | None = None) -> dict:
        if self.session.state in ("concluida", "cancelada"):
            motivo = ("sessão já concluída: reexecutar produziria atividade sobre um "
                      "resultado fechado" if self.session.state == "concluida"
                      else "sessão cancelada não é reexecutável")
            return {"session_id": self.session.session_id, "state": self.session.state,
                    "stopped": motivo, "executed": 0,
                    "findings": len(self.session.findings),
                    "next_stage": (self.session.next_stage() or {}).get("key", "")}
        drift = self._target_drift()
        if drift is not None:
            motivo = ("o material do alvo mudou desde a criação da sessão "
                      f"({drift['recorded']} → {drift['current']}): descobertas antigas não "
                      "valem para o novo estado. Chame refresh_target() para revalidar "
                      "explicitamente ou abra nova investigação.")
            self.session.add_note(f"deriva do alvo detectada: {motivo}", kind="target")
            self.session.save()
            return {"session_id": self.session.session_id, "state": self.session.state,
                    "stopped": motivo, "executed": 0,
                    "findings": len(self.session.findings),
                    "next_stage": (self.session.next_stage() or {}).get("key", ""),
                    "target_drift": drift}
        # relatório final gerado durante uma parada é provisório: ao retomar, refaz
        provisorio = self.session.stage("final_report")
        if provisorio.get("stop_reason"):
            self.session.data.get("stages", {}).pop("final_report", None)
            self.session.save()
        self.prepare()
        self.isolation.assert_no_cross_contamination(self.session)
        executed = 0
        stopped = ""
        laco = 0
        limite_laco = max(4, 3 * len(self.session.data.get("plan", [])))
        if self.session.state in ("rascunho", "pronta", "pausada"):
            self.session.set_state("executando")
        self.session.execution["started"] = self.session.execution.get("started") or \
            datetime.now().isoformat(timespec="seconds")
        self.session.save()

        while True:
            laco += 1
            if laco > limite_laco:
                stopped = ("proteção contra laço: o plano não avançou em "
                           f"{limite_laco} iterações")
                break
            if max_stages is not None and executed >= max_stages:
                stopped = f"limite de {max_stages} etapa(s) nesta execução"
                break
            stage = self.session.next_stage()
            if stage is None:
                break
            if not stage.get("applicable", True):
                result = StageResult(
                    key=stage["key"], title=stage["title"], index=stage["index"],
                    cycle=stage["cycle"], status="nao_aplicavel",
                    objective=stage.get("objective", ""), method=stage.get("method", ""),
                    did=[], conclusion=f"Etapa não executada. Motivo: {stage.get('reason', '-')}",
                    limits=[stage.get("reason", "")], advance=True,
                    advance_reason="etapa não aplicável não bloqueia as seguintes")
                self._finish_stage(stage, result)
                continue
            try:
                self.control.begin_stage(stage["key"])
                result = self._run_handler(stage)
                self.control.check_deadline()
                self.control.end_stage(progress=bool(result.did) or bool(result.findings))
            except ExecutionStopped as exc:
                result = self._interrupted(stage, exc)
                self._finish_stage(stage, result)
                stopped = str(exc)
                break
            except KeyboardInterrupt:
                self.control.cancel("interrupção pelo teclado (Ctrl+C)")
                result = self._interrupted(stage, Cancelled("interrompida pelo usuário (Ctrl+C)",
                                                           stage["key"]))
                self._finish_stage(stage, result)
                stopped = "interrompida pelo usuário (Ctrl+C)"
                break
            except (OSError, ValueError, ContextLeak) as exc:
                result = StageResult(
                    key=stage["key"], title=stage["title"], index=stage["index"],
                    cycle=stage["cycle"], status="erro", objective=stage.get("objective", ""),
                    method=stage.get("method", ""),
                    did=[f"tentativa de execução falhou: {type(exc).__name__}: {exc}"],
                    conclusion="Etapa encerrada com erro registrado; nada foi inferido do erro.",
                    limits=[str(exc)], advance=False,
                    advance_reason="erro não resolvido; avançar sem resultado seria inventar evidência")
                self._finish_stage(stage, result)
                stopped = f"erro em {stage['key']}: {exc}"
                break
            self._finish_stage(stage, result)
            executed += 1
            reason = self.control.should_stop()
            if reason:
                stopped = reason
                break
            if stop_after and stage["key"] == stop_after:
                stopped = f"parada solicitada após {stage['key']}"
                break

        if stopped:
            self.session.data["execution"]["stop_reason"] = stopped
            self.session.add_note(f"parada: {stopped}", kind="stop")
        # a etapa final SEMPRE roda: prestação de contas não pode ser omitida
        final_stage = next((s for s in self.session.data["plan"] if s["key"] == "final_report"), None)
        if final_stage and not self.session.stage("final_report").get("status"):
            if stopped:
                result = StageResult(
                    key="final_report", title=final_stage["title"], index=final_stage["index"],
                    cycle=final_stage["cycle"], status="concluida",
                    objective=final_stage["objective"], method="consolidação após parada controlada",
                    did=["relatório final consolidado com o estado real da sessão",
                         f"motivo da parada registrado: {stopped}"],
                    conclusion="Investigação encerrada por parada controlada. O relatório reflete "
                               "apenas o que foi executado até aqui.",
                    advance=False, advance_reason="", limits=[stopped], stop_reason=stopped)
                result = self._final(final_stage, encerramento=result)
            else:
                try:
                    self.control.begin_stage("final_report")
                    result = self._final(final_stage)
                    self.control.end_stage(progress=True)
                except ExecutionStopped as exc:
                    result = self._interrupted(final_stage, exc)
            self._finish_stage(final_stage, result)

        pend = [s for s in self.session.data["plan"]
                if self.session.stage(s["key"]).get("status") is None]
        state = "incompleta" if (stopped and pend) else "concluida"
        if self.session.execution.get("cancelled"):
            state = "cancelada"
        elif self.session.execution.get("paused"):
            state = "pausada"
        self.session.execution["finished"] = datetime.now().isoformat(timespec="seconds")
        self.session.set_state(state)
        self.session.save()
        return {"session_id": self.session.session_id, "state": state,
                "stopped": stopped, "executed": executed,
                "findings": len(self.session.findings),
                "next_stage": (self.session.next_stage() or {}).get("key", "")}

    # ------------------------------------------------------------ despacho
    def _run_handler(self, stage: dict) -> StageResult:
        handler = stage.get("handler", "")
        fn = {
            "inventory": self._inventory,
            "architecture": self._architecture,
            "rules": self._rules,
            "dependencies": self._dependencies,
            "patch": self._patch_review,
            "refutation": self._refutation,
            "correlation": self._correlation,
            "final": self._final,
        }.get(handler)
        if fn is None:
            raise ValueError(f"motor desconhecido para a etapa {stage['key']}: {handler}")
        return fn(stage)

    # ------------------------------------------------------------ motores
    def _inventory(self, stage: dict) -> StageResult:
        r = StageResult(key=stage["key"], title=stage["title"], index=stage["index"],
                        cycle=stage["cycle"], objective=stage["objective"],
                        method=stage["method"])
        r.started = datetime.now().isoformat(timespec="seconds")
        t0 = time.time()
        self.control.check_deadline()
        if self.target.kind == KIND_LOCAL and self.target.path:
            self.control.register_action("load_corpus", {"root": self.target.path})
            corpus = self._corpus_data()
            files = corpus.files
            skipped = corpus.skipped
            r.did = [f"levantamento de arquivos em {self.target.path}",
                     f"{len(files)} arquivo(s) analisável(is) identificado(s)",
                     f"{len(skipped)} item(ns) fora do escopo de leitura (binário, tamanho ou tipo)"]
            if self.target.meta.get("languages"):
                r.did.append("linguagens predominantes: " + ", ".join(
                    f"{k} ({v})" for k, v in list(self.target.meta["languages"].items())[:5]))
            if self.target.meta.get("git_head"):
                r.did.append(f"histórico git disponível: {self.target.meta.get('git_branch', '-')} "
                             f"@ {self.target.meta['git_head'][:12]}")
            r.metrics = {"files": len(files), "skipped": len(skipped),
                         "languages": corpus.summary().get("languages")}
            r.coverage_gaps = skipped[:10]
            r.evidence = [self.session.add_evidence(
                "inventario-do-alvo",
                {"files": len(files), "skipped": len(skipped),
                 "languages": self.target.meta.get("languages"),
                 "manifests": self.target.meta.get("manifests"),
                 "git": self.target.meta.get("git_head")},
                content="\n".join(f.rel for f in files[:300]),
                method="leitura única do alvo (corpus da investigação)")]
            r.conclusion = (f"Material local inventariado: {len(files)} arquivo(s) analisável(is). "
                            "Estrutura e regras estáticas podem ser aplicadas.")
            r.advance = True
            r.advance_reason = "há material de código para análise estrutural e estática."
        else:
            r.did = ["alvo registrado e identificado",
                     "verificação de material local disponível: nenhum",
                     "nenhuma requisição de rede foi feita nesta etapa"]
            r.conclusion = ("Não há material de código local para este alvo. O motor estático não "
                            "tem o que analisar; reconhecimento ativo não é executado por este "
                            "motor e depende das ferramentas do modo agente, sob escopo e aprovação.")
            r.limits = ["alvo sem código local: análise estática não aplicável",
                        "nenhuma atividade de rede foi executada nesta sessão"]
            r.advance = False
            r.advance_reason = "sem material, as etapas de código seriam encenação."
        r.tools = [{"name": "inventário local (interno)", "purpose": "contar e classificar arquivos sem ler conteúdo"}]
        self.session.record_tool("inventory_scanner", "inventariar arquivos do alvo", kind="internal")
        r.seconds = round(time.time() - t0, 3)
        r.finished = datetime.now().isoformat(timespec="seconds")
        return r

    def _corpus_data(self):
        """Uma única varredura de arquivos por investigação."""
        if self._corpus is None:
            self._corpus = corpus_mod.Corpus.load(self.target.path)
            self.session.data["corpus"] = self._corpus.summary()
        return self._corpus

    def _analysis_data(self) -> dict:
        if self._analysis is None:
            self.control.register_action("static_analyze", {"root": self.target.path})
            self._analysis = codeanalysis.analyze(self.target.path,
                                                  corpus=self._corpus_data())
            self.session.data["inventory"] = self._analysis["inventory"]
            self.session.data["coverage"] = coverage(self._analysis["inventory"],
                                                     self._analysis["files_read"])
            self.session.save()
        return self._analysis

    def _architecture(self, stage: dict) -> StageResult:
        r = StageResult(key=stage["key"], title=stage["title"], index=stage["index"],
                        cycle=stage["cycle"], objective=stage["objective"], method=stage["method"])
        r.started = datetime.now().isoformat(timespec="seconds")
        t0 = time.time()
        self.control.check_deadline()
        data = self._analysis_data()
        inv = data["inventory"]
        routes = inv.get("routes") or []
        guards = inv.get("global_guards") or []
        r.did = [f"leitura estrutural de {inv.get('text_files', 0)} arquivo(s) de texto",
                 f"{len(routes)} arquivo(s) com pontos de entrada HTTP mapeados",
                 f"{len(guards)} controle(s) global(is) detectado(s)"]
        if inv.get("manifests"):
            r.did.append("manifestos e configuração identificados: " + ", ".join(inv["manifests"]))
        r.methods = ["análise estrutural de decoradores de rota, guards e middlewares"]
        r.metrics = {"routes": routes, "guards": guards,
                     "languages": inv.get("languages")}
        r.coverage_gaps = (inv.get("not_analyzed") or [])[:10]
        if not routes:
            r.negative = ["nenhum ponto de entrada HTTP identificado por decorador/registro conhecido"]
        if routes:
            inconsistentes = [x for x in routes if x.get("unguarded") and x.get("guarded")]
            r.pending = [f"{x['component']}: {x['unguarded']} rota(s) sem guarda explícita em "
                         f"arquivo que protege outras" for x in inconsistentes[:5]]
        r.evidence = [self.session.add_evidence(
            "mapa-estrutural",
            {"routes": routes, "global_guards": guards,
             "manifests": inv.get("manifests")},
            content="\n".join(f"{x['component']}: {x['routes']} rotas, {x['guarded']} com guarda"
                              for x in routes))]
        r.limits = ["a ausência de guarda explícita não prova ausência de autorização: "
                    "middleware global pode cobrir a rota",
                    "rotas criadas dinamicamente ou por framework não detectado não aparecem"]
        r.conclusion = (f"Estrutura mapeada: {len(routes)} arquivo(s) com rotas, "
                        f"{len(guards)} guarda(s) global(is). "
                        + ("Há assimetria de proteção entre rotas do mesmo arquivo — investigada "
                           "na etapa de regras estáticas." if r.pending else
                           "Nenhuma assimetria estrutural de autorização foi detectada."))
        r.advance = True
        r.advance_reason = "existe superfície mapeada para aplicar as regras estáticas."
        r.tools = [{"name": "mapeador estrutural (interno)",
                    "purpose": "localizar rotas, guards e configuração"}]
        self.session.record_tool("route_mapper", "mapear rotas/guards", kind="internal")
        r.seconds = round(time.time() - t0, 3)
        r.finished = datetime.now().isoformat(timespec="seconds")
        return r

    def _rules(self, stage: dict) -> StageResult:
        r = StageResult(key=stage["key"], title=stage["title"], index=stage["index"],
                        cycle=stage["cycle"], objective=stage["objective"], method=stage["method"])
        r.started = timestamp()
        t0 = time.time()
        self.control.check_deadline()
        data = self._analysis_data()
        api_data = api_mod.analyze(self._corpus_data())
        logic_data = logic_mod.analyze(self._corpus_data())
        self.session.data["api_surface"] = {
            "count": len(api_data["endpoints"]), "endpoints": api_data["endpoints"],
            "files_with_routes": api_data["files_with_routes"],
            "truncated": api_data["truncated"]}
        self.session.data["business_logic"] = {
            "count": len(logic_data["flows"]), "flows": logic_data["flows"]}
        novos = []
        for finding in list(data["findings"]) + api_data["findings"] + logic_data["findings"]:
            entry = self.session.add_finding(finding)
            novos.append(entry["id"])
            if len(r.evidence) < 40:
                r.evidence.append(self.session.add_evidence(
                    f"achado-{entry['id']}-{finding.rule}",
                    {"finding_id": entry["id"], "rule": finding.rule,
                     "component": finding.component, "line": finding.line,
                     "state": finding.state, "confidence": finding.confidence},
                    content=finding.snippet, finding_id=entry["id"],
                    method=f"{finding.method} ({_alvo_do_achado(finding)})"))
        if api_data["endpoints"]:
            r.evidence.append(self.session.add_evidence(
                "superficie-api",
                {"endpoints": api_data["endpoints"][:200],
                 "files_with_routes": api_data["files_with_routes"]},
                content="\n".join(f"{e['method']} {e['path']} {e['file']}:{e['line']}"
                                  for e in api_data["endpoints"][:200]),
                method="inventário estático de rotas declaradas"))
        if logic_data["flows"]:
            r.evidence.append(self.session.add_evidence(
                "fluxos-de-negocio",
                {"flows": logic_data["flows"]},
                content="\n".join(f"{f['file']}: {', '.join(f['flows'])}"
                                  for f in logic_data["flows"]),
                method="inventário estático de fluxos de negócio"))
        r.findings = novos
        r.did = [f"regras estáticas aplicadas sobre {data['files_read']} arquivo(s)",
                 f"{len(data['rule_hits'])} regra(s) com ocorrência; "
                 f"{len(novos)} indício(s) registrado(s)",
                 f"{len(api_data['endpoints'])} rota(s) inventariada(s) em "
                 f"{api_data['files_with_routes']} arquivo(s) com superfície HTTP",
                 f"{len(logic_data['flows'])} arquivo(s) com fluxo de negócio identificado"]
        if data["rule_hits"]:
            r.did.append("regras acionadas: " + ", ".join(
                f"{k} ({v})" for k, v in sorted(data["rule_hits"].items())))
        r.methods = ["análise estática por padrão sintático com exclusão de placeholders",
                     "análise estrutural comparativa entre rotas do mesmo arquivo",
                     "verificação de política de versionamento (.env × .gitignore)",
                     "verificação de presença de validação de entrada",
                     "inventário de superfície HTTP (Flask/FastAPI, Django, Express) com "
                     "verificação de guarda, CSRF, IDOR, atribuição em massa e caminho de arquivo",
                     "inferência de fluxos de negócio (valor, papel, estoque, cupom, pagamento) "
                     "e verificação de check-then-act e idempotência"]
        r.pending = [f"{f['id']}: verificar alcance real de {f['rule']} em {f['component']}:{f['line']}"
                     for f in self.session.findings if f["id"] in novos][:15]
        nao_disparadas = [rid for rid in ("SEC001", "SEC002", "SEC003", "SEC004", "SEC005", "SEC006",
                                          "SEC008", "SEC012", "SEC015", "SEC018")
                          if rid not in data["rule_hits"]]
        r.negative = ([f"nenhuma ocorrência para: {', '.join(nao_disparadas)}"]
                      if nao_disparadas else [])
        r.coverage_gaps = (data["inventory"].get("not_analyzed") or [])[:10]
        r.limits = ["análise estática não prova explorabilidade nem ausência de vulnerabilidade",
                    "regras sintáticas não seguem fluxo de dados completo entre arquivos",
                    "arquivos binários/gerados não foram lidos",
                    *api_data["limits"], *logic_data["limits"]]
        r.conclusion = (f"{len(novos)} indício(s) registrado(s) com arquivo:linha e trecho. "
                        "Nenhum é vulnerabilidade confirmada: falta prova de alcance."
                        if novos else
                        "Nenhuma regra estática disparou no material analisado. Isso não é "
                        "atestado de segurança: é ausência de sinal nas regras aplicadas.")
        r.advance = True
        r.advance_reason = ("há indícios que exigem tentativa de refutação." if novos else
                            "segue para correlação/dependências para cobrir outras classes de risco.")
        r.tools = [{"name": "motor de regras estáticas (interno)",
                    "purpose": "aplicar regras com arquivo:linha e exclusão de falsos positivos simples"},
                   {"name": "analisador de superfície API (interno)",
                    "purpose": "inventariar rotas e levantar hipóteses específicas de API"},
                   {"name": "analisador de lógica de negócio (interno)",
                    "purpose": "localizar decisões de negócio e hipóteses de abuso"}]
        self.session.record_tool("static_rule_engine", "aplicar regras estáticas", kind="internal")
        r.seconds = round(time.time() - t0, 3)
        r.finished = datetime.now().isoformat(timespec="seconds")
        return r

    def _dependencies(self, stage: dict) -> StageResult:
        r = StageResult(key=stage["key"], title=stage["title"], index=stage["index"],
                        cycle=stage["cycle"], objective=stage["objective"], method=stage["method"])
        r.started = datetime.now().isoformat(timespec="seconds")
        t0 = time.time()
        self.control.check_deadline()
        self.control.register_action("deps_analyze", {"root": self.target.path})
        self._deps = deps_mod.analyze(self.target.path)
        novos = []
        for finding in self._deps["findings"]:
            entry = self.session.add_finding(finding)
            novos.append(entry["id"])
            if len(r.evidence) < 40:
                r.evidence.append(self.session.add_evidence(
                    f"achado-{entry['id']}-{finding.rule}",
                    {"finding_id": entry["id"], "rule": finding.rule,
                     "component": finding.component, "line": finding.line},
                    content=finding.snippet, finding_id=entry["id"],
                    method=f"leitura de manifesto: {_alvo_do_achado(finding)}"))
        r.findings = novos
        r.did = [f"manifestos analisados: {', '.join(self._deps['manifests']) or 'nenhum'}",
                 f"{len(self._deps['dependencies'])} dependência(s) declarada(s) inventariada(s)",
                 f"{len(novos)} indício(s) de dependência registrado(s)"]
        r.methods = ["comparação entre versão declarada e versão corrigida (tabela local)",
                     "detecção de dependência sem versão fixada"]
        r.negative = ([f"{len(self._deps['dependencies']) - len(novos)} dependência(s) sem "
                       "correspondência na tabela local de avisos"] if self._deps["dependencies"] else [])
        r.pending = [f"{i}: confirmar versão resolvida e uso efetivo" for i in novos]
        r.limits = [deps_mod.ADVISORY_SOURCE,
                    "tabela local não cobre todo o ecossistema; ausência de aviso não é segurança"]
        r.coverage_gaps = self._deps.get("unparsed") or []
        r.conclusion = (f"{len(novos)} dependência(s) abaixo da versão corrigida conhecida, "
                        f"de {len(self._deps['dependencies'])} declarada(s)."
                        if novos else
                        f"{len(self._deps['dependencies'])} dependência(s) inventariada(s) sem "
                        "correspondência na tabela local de avisos.")
        r.advance = True
        r.advance_reason = "dependências entram na correlação por poderem ampliar impacto."
        r.tools = [{"name": "analisador de dependências (interno)",
                    "purpose": "ler manifestos e comparar versões com tabela local"}]
        self.session.record_tool("dependency_analyzer", "inventariar dependências", kind="internal")
        r.seconds = round(time.time() - t0, 3)
        r.finished = datetime.now().isoformat(timespec="seconds")
        return r

    def _patch_review(self, stage: dict) -> StageResult:
        r = StageResult(key=stage["key"], title=stage["title"], index=stage["index"],
                        cycle=stage["cycle"], objective=stage["objective"], method=stage["method"])
        r.started = datetime.now().isoformat(timespec="seconds")
        t0 = time.time()
        self.control.check_deadline()
        self.control.register_action("patch_analyze", {"root": self.target.path})
        self._patch = patch_mod.analyze(self.target.path)
        novos = []
        for finding in self._patch["findings"]:
            entry = self.session.add_finding(finding)
            novos.append(entry["id"])
            if len(r.evidence) < 40:
                r.evidence.append(self.session.add_evidence(
                    f"achado-{entry['id']}-{finding.rule}",
                    {"finding_id": entry["id"], "rule": finding.rule,
                     "component": finding.component, "line": finding.line,
                     "commit": getattr(finding, "commit", "")},
                    content=finding.snippet, finding_id=entry["id"],
                    method=f"revisão de patch: {_alvo_do_achado(finding)}"))
        r.findings = novos
        r.did = [f"git log analisado: {len(self._patch.get('commits') or [])} commit(s)",
                 f"{len(self._patch.get('sensitive_files') or [])} arquivo(s) sensível(is) alterado(s) recentemente",
                 f"{len(novos)} indício(s) de patch/regressão registrado(s)"]
        r.metrics = {"commits": (self._patch.get("commits") or [])[:10],
                    "sensitive_files": (self._patch.get("sensitive_files") or [])[:15]}
        r.methods = ["git log -p limitado a arquivos sensíveis",
                     "busca de remoção de guards e introdução de padrões perigosos",
                     "comparação entre correção no histórico e ocorrências atuais"]
        r.pending = [f"{i}: revisar commit correspondente" for i in novos]
        r.negative = ([] if novos else
                      ["nenhuma remoção de guarda ou padrão perigoso novo nos commits analisados"])
        r.limits = ["apenas histórico local disponível; commits não enviados não aparecem",
                    "comparação textual; equivalência funcional não é avaliada"]
        r.conclusion = (f"{len(novos)} alteração(ões) de segurança relevante(s) identificada(s) "
                        f"em {len(self._patch.get('commits') or [])} commit(s)."
                        if novos else
                        "Nenhuma remoção de guarda ou introdução de padrão perigoso foi detectada "
                        "no histórico analisado.")
        r.advance = True
        r.advance_reason = "histórico entra na correlação para explicar causa e regressão."
        r.tools = [{"name": "git (execução local)", "purpose": "ler log/diff do repositório local"}]
        self.session.record_tool("git", "analisar histórico de alterações", kind="external")
        r.seconds = round(time.time() - t0, 3)
        r.finished = datetime.now().isoformat(timespec="seconds")
        return r

    def _refutation(self, stage: dict) -> StageResult:
        r = StageResult(key=stage["key"], title=stage["title"], index=stage["index"],
                        cycle=stage["cycle"], objective=stage["objective"], method=stage["method"])
        r.started = datetime.now().isoformat(timespec="seconds")
        t0 = time.time()
        self.control.check_deadline()
        inv = self.session.data.get("inventory") or {}
        objs = [Finding.from_dict(x) for x in self.session.findings]
        notes = refute(objs, inv)
        by_id = {o.id: o for o in objs}
        for f in self.session.findings:
            o = by_id.get(f["id"])
            if o:
                f.update({k: getattr(o, k) for k in ("state", "confidence", "refuted_by", "limitations")})
        self.session.save()
        r.did = [f"tentativa de refutação sobre {len(objs)} indício(s)",
                 f"{len(notes)} rebaixamento(s) por mitigação ou contexto",
                 "verificação de guarda global, arquivo de teste e material de exemplo"]
        r.methods = ["busca de controle compensatório (middleware, guarda global)",
                     "classificação de contexto (teste/exemplo)",
                     "rebaixamento explícito de confiança com motivo"]
        r.negative = [f"{f['id']} manteve o estado após tentativa de refutação"
                      for f in self.session.findings if f["id"] not in
                      {n["finding"] for n in notes}][:10]
        r.pending = [f"{n['finding']}: {n['why']}" for n in notes]
        r.limits = ["refutação estática não substitui teste de controle em execução"]
        r.conclusion = (f"{len(notes)} indício(s) rebaixado(s) por mitigação/contexto; "
                        f"{len(objs) - len(notes)} mantido(s) como hipótese a validar."
                        if objs else "Não havia indício para refutar nesta etapa.")
        r.advance = True
        r.advance_reason = "os indícios restantes precisam ser correlacionados entre componentes."
        r.tools = [{"name": "motor de refutação (interno)",
                    "purpose": "procurar controles que derrubem o indício"}]
        self.session.record_tool("refutation_engine", "tentar refutar indícios", kind="internal")
        r.seconds = round(time.time() - t0, 3)
        r.finished = datetime.now().isoformat(timespec="seconds")
        return r

    def _correlation(self, stage: dict) -> StageResult:
        r = StageResult(key=stage["key"], title=stage["title"], index=stage["index"],
                        cycle=stage["cycle"], objective=stage["objective"], method=stage["method"])
        r.started = datetime.now().isoformat(timespec="seconds")
        t0 = time.time()
        self.control.check_deadline()
        objs = [Finding.from_dict(x) for x in self.session.findings]
        inv = self.session.data.get("inventory") or {}
        dep_objs = [o for o in objs if o.category == "dependencia"]
        chains = correlate(objs, inv, dep_objs)
        self.session.data["correlations"] = chains
        for c in chains:
            self.session.add_evidence(f"correlacao-{c['key']}",
                                      {"chain": c}, content=c.get("reason", ""))
        r.did = [f"correlação de {len(objs)} indício(s) entre componentes",
                 f"{len(chains)} cadeia(s) de risco construída(s)",
                 "formulação de explicação alternativa para cada cadeia"]
        r.methods = ["regras de correlação por componente/proximidade",
                     "confronto com controles compensatórios declarados",
                     "explicação alternativa obrigatória"]
        r.confirmed = []
        r.pending = [f"{c['key']}: {c['title']}" for c in chains]
        r.negative = ([] if chains else
                      ["nenhuma combinação entre componentes atingiu critério de correlação"])
        r.limits = ["correlação estática não mede exploração; confiança permanece hipótese"]
        r.conclusion = (f"{len(chains)} cadeia(s) de risco correlacionada(s), todas em estado de "
                        "hipótese com explicação alternativa registrada." if chains else
                        "Nenhuma correlação entre componentes foi sustentada pelas evidências atuais.")
        r.advance = True
        r.advance_reason = "há material suficiente para consolidar o relatório final."
        r.tools = [{"name": "motor de correlação (interno)",
                    "purpose": "relacionar indícios de componentes diferentes"}]
        self.session.record_tool("correlation_engine", "correlacionar evidências", kind="internal")
        r.seconds = round(time.time() - t0, 3)
        r.finished = datetime.now().isoformat(timespec="seconds")
        return r

    def _final(self, stage: dict, encerramento: StageResult | None = None) -> StageResult:
        r = encerramento or StageResult(
            key=stage["key"], title=stage["title"], index=stage["index"], cycle=stage["cycle"],
            objective=stage["objective"], method=stage["method"])
        t0 = time.time()
        r.started = r.started or datetime.now().isoformat(timespec="seconds")
        md = final_report(self.session)
        path = self.session.write_report("05_final_report.md", md)
        self.session.write_report("03_stage_analysis.md", self._stages_bundle())
        self.session.write_report("04_stage_findings.md", self._findings_bundle())
        r.evidence = [self.session.add_evidence("relatorio-final",
                                                {"file": path.name, "chars": len(md)},
                                                content=md[:5000])]
        if encerramento is None:
            r.did = [f"relatório final consolidado em {path}",
                     f"{len(self.session.findings)} indício(s) e "
                     f"{len(self.session.data.get('correlations') or [])} correlação(ões) consolidados",
                     "cobertura, limitações e plano de validação registrados"]
            r.conclusion = ("Investigação encerrada com prestação de contas completa. "
                            "Nenhuma vulnerabilidade foi declarada confirmada sem prova.")
            r.advance = False
            r.advance_reason = ""
        else:
            r.did = list(dict.fromkeys(r.did + [f"relatório final consolidado em {path}"]))
        r.seconds = round(time.time() - t0, 3)
        r.finished = datetime.now().isoformat(timespec="seconds")
        return r

    # ------------------------------------------------------------ finalização de etapa
    def _stages_bundle(self) -> str:
        partes = ["# 03 — Relatórios por etapa", ""]
        for st in self.session.data.get("plan", []):
            res = self.session.stage(st["key"])
            if not res:
                continue
            partes += [stage_document(st, res, self.session), "", "---", ""]
        return "\n".join(partes)

    def _findings_bundle(self) -> str:
        from .reports import finding_table
        linhas = ["# 04 — Descobertas e evidências", "",
                  f"Sessão: {self.session.session_id} · alvo: "
                  f"{self.session.data.get('target', {}).get('canonical')}", "",
                  "## Tabela de indícios", ""]
        linhas += finding_table(self.session.findings)
        linhas += ["", "## Evidências registradas", ""]
        linhas += [f"- `{e['evidence_id']}` — {e['label']} ({e['file']})"
                   for e in self.session.evidence] or ["- nenhuma"]
        linhas += ["", "## Correlações", ""]
        for c in self.session.data.get("correlations") or []:
            linhas.append(f"- {c['key']}: {c['title']} (base: {', '.join(c['basis']) or '-'})")
        return "\n".join(linhas) + "\n"

    def _finish_stage(self, stage: dict, result: StageResult) -> None:
        self.session.set_stage(stage["key"], result)
        md = stage_document(stage, result.to_dict(), self.session)
        self.session.write_report(f"stage_{int(stage['index']):02d}_{stage['key']}.md", md)
        for campo, destino in (("limits", "limitations"), ("negative", "negative_results")):
            valores = getattr(result, campo) or []
            if valores:
                atual = self.session.data.setdefault(destino, [])
                for v in valores:
                    if v and v not in atual:
                        atual.append(v)
        if stage["key"] == "final_report" and result.status == "concluida":
            # 03/04 precisam incluir a própria etapa final
            self.session.write_report("03_stage_analysis.md", self._stages_bundle())
            self.session.write_report("04_stage_findings.md", self._findings_bundle())
        self.session.save()
        if self.on_stage is not None:
            try:
                self.on_stage(stage, result.to_dict(), stage_terminal(stage, result.to_dict(),
                                                                      self.session))
            except Exception:  # noqa: BLE001 — falha de exibição não invalida a etapa
                pass

    def _interrupted(self, stage: dict, exc: ExecutionStopped) -> StageResult:
        r = StageResult(key=stage["key"], title=stage["title"], index=stage["index"],
                        cycle=stage["cycle"], status="interrompida",
                        objective=stage.get("objective", ""), method=stage.get("method", ""),
                        did=[f"etapa iniciada e interrompida: {exc}"],
                        conclusion=("Etapa interrompida por controle de execução. Nenhum resultado "
                                    "parcial é apresentado como conclusão."),
                        limits=[str(exc)], advance=False,
                        advance_reason="parada controlada: sem justificativa para seguir",
                        stop_reason=str(exc))
        if isinstance(exc, StageTimeout):
            self.session.add_note(f"timeout em {stage['key']}", kind="limit")
        elif isinstance(exc, NoProgress):
            self.session.add_note(f"sem progresso em {stage['key']}", kind="limit")
        return r

    # ------------------------------------------------------------ utilidades
    def interrogate(self, question: str) -> dict:
        return answer_question(self.session, question)

    def status(self) -> dict:
        return {"session": self.session.summary(), "control": self.control.status(),
                "next_stage": (self.session.next_stage() or {}).get("key", ""),
                "plan": plan_summary([_StageView(s) for s in self.session.data.get("plan", [])])}

    def pause(self) -> None:
        self.control.pause()
        self.session.set_state("pausada")

    def resume(self) -> dict:
        if self.session.execution.get("cancelled"):
            return {"session_id": self.session.session_id, "state": "cancelada",
                    "stopped": "sessão cancelada não é retomável; inicie uma nova sessão",
                    "executed": 0, "findings": len(self.session.findings),
                    "next_stage": (self.session.next_stage() or {}).get("key", "")}
        self.control.resume()
        self.session.set_state("executando")
        return self.run()


class _StageView:
    """Adaptador de leitura do plano persistido (dict) para `plan_summary`."""

    def __init__(self, data: dict):
        self.__dict__.update(data)


def timestamp() -> str:
    return datetime.now().isoformat(timespec="seconds")
