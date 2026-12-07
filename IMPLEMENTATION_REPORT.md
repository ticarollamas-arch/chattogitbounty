# IMPLEMENTATION_REPORT — CyberHunt Intelligence Engine

**Projeto:** ChatToGitBounty / CyberHuntLab
**Versão resultante:** 3.2.0-dev (base auditada: 3.1.0-dev, commit `4690f6b`)
**Branch de trabalho:** `arena/4c0be5d0-chattogitbounty`
**Data:** 2026-12-07
**Missão complementar (qualidade/arquitetura):** fases A–E em `ef00edc` e `8603609`,
detalhadas em `QUALITY_AND_ARCHITECTURE_REPORT.md`

Este documento descreve o que foi **de fato alterado no código**, por quê, e como
verificar cada afirmação. Não há módulo fictício, mock de produção nem promessa de
funcionalidade: tudo que está descrito aqui existe em arquivo e tem teste
automatizado executado.

---

## 1. Escopo do trabalho

O pedido não era melhorar prompt. Era corrigir o comportamento interno do agente:
isolamento entre investigações, gestão de sessão, interpretação de respostas,
controle de execução, planejamento, análise de código, correlação de evidências,
transparência por etapa, interrogação e persistência.

Antes de alterar qualquer arquivo foi feita a auditoria do repositório (seção 2).
Depois disso:

- **5 arquivos existentes foram modificados** (compatibilidade preservada);
- **18 arquivos novos de motor** (17 em `chattogitbounty/intel/`, contando `__init__.py`, + `bounty_mode.py`);
- **9 arquivos novos de teste** (2 de apoio + 7 suítes);
- **68 testes automatizados novos**, todos executados.

Nenhum módulo funcional existente foi removido. Nenhuma funcionalidade que
funcionava foi substituída por simulação.

---

## 2. Diagnóstico da arquitetura original

### 2.1 Pontos de entrada

| Caminho | Papel |
|---|---|
| `chattogitbounty/cli.py::main` | REPL, comandos `/`, argparse, `--print`, `--resume` |
| `chattogitbounty/cli.py::handle_command` | 40+ comandos `/` |
| `chattogitbounty/agent.py::Agent.run` | loop LLM ⇄ ferramentas |
| `chattogitbounty/agent.py::Agent._execute_one` | permissão, execução, exibição |
| `chattogitbounty/tools/*` | 40+ ferramentas expostas ao modelo |
| `chattogitbounty/runner.py` | execução real de ferramentas com escopo/timeout/root |

### 2.2 Estado mutável compartilhado (causa raiz da contaminação)

| Arquivo (commit `4690f6b`) | Linha | Problema |
|---|---|---|
| `bounty.py` | 48 | `self.path = Path(cwd) / ".ctgb" / "bounty.json"` — **um único arquivo de alvos/achados por diretório**, sem `session_id` em nenhum registro |
| `scope.py` | 48–50 | `Scope(cwd)` escolhe **um** `scope.json` para o processo inteiro |
| `agent.py` | 53 | `self.messages` — histórico conversacional único, sem vínculo com alvo |
| `agent.py` | 55, 320, 336–337 | `allowed_tools` aprova **por nome de ferramenta**, não por operação |
| `config.py` | 25–31 | `SESSIONS_DIR`, `AUDIT_LOG`, `CASES_DIR` são globais da instalação |
| `report.py` | 24 | casos/relatórios em `CASES_DIR` sem vínculo com investigação |

Consequência verificável: ao iniciar uma nova investigação no mesmo diretório,
`bounty_status`, `make_report` e o próprio prompt do sistema carregavam alvos,
requisições e achados da investigação anterior. O `session_id` existente era
apenas um nome de arquivo de transcript (`YYYYMMDD-HHMMSS-xxxx`), não uma
fronteira de dados.

### 2.3 Interpretação de S/N

`agent.py::_ask_permission` (linhas 324–338 do commit base):

```python
ans = input("  › ").strip().lower()
if ans in ("s", "sim", "y", "yes") and not danger:
    self.allowed_tools.add(tool.name)          # aprovação por ferramenta
return ans in ("s", "sim", "y", "yes"), ""
```

Defeitos:

1. `"Sim, pode continuar"` → **negado** (comparação de string inteira).
2. `"S, mas somente análise estática"` → **negado**, sem registrar a limitação.
3. `"Não, faça isso"` → negado silenciosamente, sem detectar contradição.
4. `"Sou responsável pelo programa"` → negado, mas qualquer variante iniciada por
   `s` que coincidisse com a tupla seria aprovação sem contexto.
5. Aprovação em `allowed_tools` era **reutilizada** para toda operação futura da
   mesma ferramenta, contra o requisito de autorização por operação.
6. `_confirm` (linha 366) tinha o mesmo problema, usado inclusive para remover
   credenciais.

### 2.4 Controle de execução

Apenas `max_steps` por chamada de `run()` (`agent.py` 126–137). Não havia:
limite de tempo por etapa, cota de chamadas de ferramenta, limite de tentativas,
detecção de repetição, detecção de ausência de progresso, cancelamento
persistido, pausa, nem retomada de investigação (só de conversa).

### 2.5 Relatórios, transparência e interrogação

`report.write_report` produz um Markdown por "caso", **somente quando o modelo
decide chamar `make_report`**. Não existia relatório por etapa, nem apresentação
obrigatória no terminal, nem forma de o usuário perguntar o que foi feito e
receber resposta baseada em registro. Não existia fluxo de alvo → autorização →
escopo: `/agent bugbounty` apenas gravava uma persona no prompt.

### 2.6 O que já funcionava e foi preservado

- Loop LLM ⇄ ferramentas com schemas reais (`all_schemas`).
- Multi-provedor com fallback e streaming (`providers.py`).
- Execução de ferramentas do catálogo com modo/escopo/timeout/root (`runner.py`).
- Escopo declarado e rate limit (`scope.py`) — usado pelas ferramentas de rede.
- Dedupe de requisições/varreduras (`bounty.py`).
- Compactação de contexto, retomada de transcript, redação de segredos.
- `soc`, `wireless`, `forensics`, `resources`, `discovery`, `catalog`.
- Persistência atômica de JSON (`config.atomic_json`).
- Auditoria global append-only com `redact` (`audit.py`).

---

## 3. Problemas encontrados (e onde foram corrigidos)

| ID | Problema | Correção |
|---|---|---|
| P01 | Alvo ativo em estado compartilhado (`.ctgb/bounty.json`) | `intel/sessions.py` — uma sessão = um diretório; alvo dentro da sessão |
| P02 | Contexto do modelo mistura histórico de alvos | `intel/isolation.py` + `agent.system_message` (bloco de sessão; memória de projeto desativada) |
| P03 | Sem vínculo `session_id`/`target_id` em achados e evidências | `sessions.add_finding/add_evidence`, `Session.assert_isolated` |
| P04 | Aprovação binária por string | `intel/decisions.py` |
| P05 | Autorização reutilizada por ferramenta | `AuthorizationGate` por fingerprint de operação, uso único |
| P06 | Sem orçamento/limites | `intel/control.py` + integração em `Agent._execute_one` |
| P07 | Sem pausa/cancelamento/retomada de investigação | `ExecutionController` + `Investigation.run/resume` |
| P08 | Sem plano finito | `intel/planner.py` (etapas dependem de material; não aplicável é registrado) |
| P09 | Sem relatório por etapa no terminal | `intel/reports.py` + callback `on_stage` |
| P10 | Sem arquivos por etapa | `Session.write_report` + `stage_NN_*.md` |
| P11 | Sem interrogação | `intel/interrogation.py` |
| P12 | Análise de código dependia 100% do LLM | `intel/codeanalysis.py` (18 regras + análise estrutural) |
| P13 | Sem correlação entre componentes | `intel/evidence.py::correlate` |
| P14 | Sem tentativa de refutação | `intel/evidence.py::refute` |
| P15 | Sem análise de dependências/patches | `intel/deps.py`, `intel/patch.py` |
| P16 | Auditoria sem vínculo de sessão | `sessions.log` + `intel/auditlog.py` |
| P17 | Sem validação de escopo | `intel/scoping.py` |
| P18 | Fluxo obrigatório inexistente | `intel/intake.py` + `/bounty` |

---

## 4. Arquitetura implementada

Os 15 módulos pedidos, mapeados em código real (nada de stub):

| # | Responsabilidade pedida | Implementação |
|---|---|---|
| 1 | Target Manager | `intel/targets.py` — `build_target`, `Target`, `target_id` estável, inventário local |
| 2 | Session Manager | `intel/sessions.py` — `SessionStore`, `Session`, layout isolado |
| 3 | Scope Validator | `intel/scoping.py` — `parse_scope`, `validate_scope`, `scope_covers` |
| 4 | Context Isolation Engine | `intel/isolation.py` — `ContextIsolationEngine`, `ContextLeak` |
| 5 | Intelligent Decision Parser | `intel/decisions.py` — `parse_decision`, `parse_authorization`, `AuthorizationGate` |
| 6 | Research Planner | `intel/planner.py` — `build_plan` (6 ciclos, 8 etapas) |
| 7 | Source Code Analyzer | `intel/codeanalysis.py` — 18 regras + estrutura de rotas |
| 8 | Patch Analysis Engine | `intel/patch.py` — git log/diff, guard removido, regressão |
| 9 | Dependency Analyzer | `intel/deps.py` — 10 formatos de manifesto + tabela local |
| 10 | Evidence Correlation Engine | `intel/evidence.py` — `Finding`, `refute`, `correlate`, `coverage` |
| 11 | Execution Controller | `intel/control.py` — `Budget`, `ExecutionController` |
| 12 | Report Generator | `intel/reports.py` — por etapa + final |
| 13 | Session Interrogation Engine | `intel/interrogation.py` — 19 intenções |
| 14 | Audit Logger | `sessions.Session.log` + `intel/auditlog.py` |
| 15 | Final Report Engine | `intel/reports.py::final_report` |

Orquestração: `intel/engine.py::Investigation`. Fluxo de entrada:
`intel/intake.py::IntakeFlow`. Integração com o terminal: `bounty_mode.py`.

Não há módulo duplicado: `scope.py` (escopo de rede usado pelo `runner`) e
`bounty.py` (dedupe de requisições) continuam existindo e fazendo o que já
faziam; a nova camada é de investigação, não uma segunda cópia deles.

---

## 5. Fluxo obrigatório do Agente de Bounty

`IntakeFlow.run()` faz, nesta ordem:

1. **"Qual é o alvo que você deseja investigar?"** — laço de até 3 tentativas;
   sem alvo válido, aborta (`nenhum alvo válido informado`), sem criar sessão.
2. **"Você possui autorização para realizar essa investigação nesse alvo?"** —
   `parse_authorization` aceita linguagem natural; resposta ambígua é
   reperguntada uma vez; negativa ou não declaração **aborta**. O registro grava
   `declared: true, verified: false` e o aviso de que declaração não é prova.
3. **"Qual é o escopo autorizado para esta investigação?"** — `parse_scope`
   estrutura domínios, subdomínios, repositórios, aplicações, ambientes,
   restrições, proibições e frequência; `validate_scope` aponta inconsistências.
   Pendência bloqueante gera **pergunta de esclarecimento** (até 2 rodadas); se
   continuar insuficiente, aborta.
4. **Revisão** — imprime alvo, `target_id`, escopo recebido, recursos
   autorizados, excluídos, restrições, objetivo, metodologia e a natureza da
   autorização. A confirmação passa pelo parser com `Operation("start_investigation")`.
   `"Não, faça isso"` → esclarecimento; recusa → pergunta de correção, reparse,
   revalidação e nova revisão. Só depois nasce a sessão (`estado = pronta`).

Nada é executado antes da confirmação: `IntakeFlow` não chama nenhum motor de
análise. Testes: `tests/test_intel_intake.py` (9 casos).

---

## 6. Isolamento entre investigações

Layout em disco (`~/.chattogitbounty/investigations/<SESSION_ID>/`):

```
session.json          estado completo (alvo, autorização, escopo, plano, etapas,
                      achados, evidências, ferramentas, decisões, execução)
reports/ 00_session.md 01_target_scope.md 02_research_plan.md
          03_stage_analysis.md 04_stage_findings.md 05_final_report.md
          stage_01_inventory.md … stage_08_final_report.md
evidence/ E-XXXXXX-NNN-<label>.json
logs/     session.jsonl
```

Invariantes implementadas:

1. `SessionStore.dir_of` valida `CHL-YYYYMMDD-xxxxxx`; sessão só existe no próprio
   diretório — não há caminho de leitura cruzada.
2. Todo achado/evidência recebe `session_id` e `target_id`; `Session.assert_isolated()`
   levanta erro se algum registro apontar para outra sessão/alvo.
3. `ContextIsolationEngine.build_model_context` recalcula o bloco que vai ao
   modelo a partir do arquivo da sessão e **lança `ContextLeak`** se detectar
   alvo de outra sessão em achados, evidências, ferramentas ou no JSON final.
4. `Agent.system_message()` usa, quando há investigação ativa, o escopo da
   sessão e `include_memory=False` (memória de projeto poderia carregar alvo de
   outra investigação).
5. `bounty_mode.start` limpa `agent.messages` ao abrir sessão.
6. Nenhuma variável global de alvo: `Target` vive em `Session.data`.

Testes: `tests/test_intel_sessions.py` (7), incluindo dois alvos distintos
(`alpha-app` e `beta-service`), alternância entre eles, arquivos isolados,
descobertas isoladas e simulação de vazamento recusada com `ContextLeak`.

---

## 7. Parser de decisão

Casos cobertos (executados em `tests/test_intel_decisions.py`, 16 testes):

| Entrada | Resultado |
|---|---|
| `S` | aprova (confiança 0.97) |
| `N` | recusa |
| `SIM` / `NÃO` | aprova / recusa |
| `sim, pode continuar` | aprova |
| `S, mas faça somente análise estática` | aprova com `limitation=static_only` |
| `Não, prefiro analisar os arquivos primeiro` | recusa + nota registrada |
| `Não, faça isso` | `clarify` com conflitos listados |
| `sim, não execute` | `clarify` |
| `N, não execute essa operação` | recusa sem conflito |
| `Sou responsável pelo programa…` | não é aprovação |
| `talvez depois` | não aprova (padrão = esclarecer) |

Mecânica: normalização sem acento, divisão em cláusulas, cues de aprovação/recusa
com escopo de negação (token a até 2 posições), detecção de conflito entre
cláusulas, extração de limitação (`somente/aná­lise estática`). `AuthorizationGate`
guarda o `fingerprint` da operação (tipo + alvo + args), é de uso único e recusa
reutilização para outra operação — coberto por 4 testes.

---

## 8. Controle de execução

`Budget`: `stage_seconds=120`, `total_seconds=1800`, `total_tool_calls=80`,
`max_attempts=3`, `max_repeats=2`, `max_stages_without_progress=2`.

`ExecutionController` persiste contadores na sessão e levanta exceções
específicas: `Cancelled`, `Paused`, `StageTimeout`, `TotalTimeout`,
`ToolCallLimit`, `RepeatedAction`, `NoProgress`, `AttemptsExceeded`.
O motor captura essas exceções, registra a etapa como **interrompida** com
motivo, gera o relatório final (prestação de contas não é omitida) e marca o
estado (`pausada`, `cancelada`, `incompleta`). `Ctrl+C` dentro de uma etapa é
tratado como cancelamento controlado. Há ainda proteção contra laço
(`limite_laco = 3 × etapas`) e `next_stage()` só considera terminais
`concluida`/`nao_aplicavel` — o bug de etapa não aplicável em laço infinito foi
encontrado e corrigido durante a bateria de testes.

Integração com o modo agente: `Agent._execute_one` registra a ação no controlador
da investigação ativa e devolve `BLOQUEADO pelo controle de execução` quando o
orçamento estoura (teste em `test_intel_agent_bridge.py`).

---

## 9. Relatórios e transparência

Cada etapa emite, no terminal, o bloco exigido:

```
[ETAPA 03 CONCLUÍDA]
Objetivo: …
O que foi realizado: …
Ferramentas e métodos utilizados: …
Resultados:
- problemas confirmados: …
- hipóteses pendentes: …
- resultados negativos: …
- componentes não analisados: …
Conclusão: …
Justificativa para a próxima etapa: …
```

O mesmo conteúdo vira `reports/stage_NN_<etapa>.md`. No fim, `05_final_report.md`
consolida: escopo efetivo, resumo executivo, etapas, cobertura e limitações,
tabela de indícios com estado/confiança, detalhe por achado (arquivo:linha,
trecho, impacto, recomendação, refutação), correlações com explicação
alternativa, resultados negativos, plano de validação, prioridades de correção,
trilha de auditoria e declaração de honestidade.

A mesma estrutura de dados alimenta terminal e Markdown (`StageResult` →
`stage_terminal`/`stage_document`), então o documento não pode contradizer a tela.

---

## 10. Análise, correlação e evidência

### 10.1 Regras estáticas (com exclusão de falso positivo simples)

`SEC001` credencial embutida · `SEC002` chave privada · `SEC003` eval/exec ·
`SEC004` shell habilitado · `SEC005` desserialização insegura · `SEC006` SQL
interpolado (`f-string`, concatenação, `.format`, `%`) · `SEC007` entrada sem
validação visível · `SEC008` TLS desligado · `SEC009` debug · `SEC010` rota sem
guarda / assimetria entre rotas · `SEC011` HTML sem sanitização · `SEC012` JWT sem
assinatura · `SEC013` `.env` fora do `.gitignore` · `SEC014` cripto fraca ·
`SEC015` decisão de negócio vinda do cliente · `SEC016` path de entrada ·
`SEC017` atribuição em massa · `SEC018` SSRF por URL de entrada.

Limites aplicados: 2 500 arquivos, 400 KB/arquivo, 24 MB/etapa, 25 ocorrências
por regra, 250 achados. Arquivos não lidos são listados como não analisados.

### 10.2 Análise estrutural (não é palavra-chave)

Compara rotas do **mesmo arquivo**: se algumas têm guarda e outras não, emite
indício de inconsistência com severidade alta; se nenhuma tem, emite hipótese de
menor confiança; se existe guarda global (`before_request`, middleware,
`Depends`), a confiança cai e a limitação é registrada — e a etapa de refutação
rebaixa explicitamente (`refuted_by`).

### 10.3 Estados e correlação

`hipotese → indicio → reproduzido → confirmado`. O motor é estático: **não
promove acima de `indicio`**, e o relatório declara que nenhuma vulnerabilidade
foi confirmada. `correlate` produz cadeias com base explícita (IDs), impacto,
recomendação, confiança e **explicação alternativa** obrigatória
(`secret_reachable`, `authz_and_input`, `deserialization_boundary`,
`dependency_exposure`).

---

## 11. Interrogação

`answer_question` classifica 19 intenções (o que fez, arquivos, componentes,
ferramentas, métodos, por que, encontrou, não encontrou, pendências, evidências,
finalidade, o que falta, por que avançou, explicação leiga, PoC/dinâmico,
cobertura, escopo, decisões, desconhecida) e monta a resposta **somente** com
`session.stages/tools/findings/evidence/coverage`. Pergunta que presume
atividade não executada (ex.: "você executou nmap?") recebe `not_performed` com a
negativa explícita. Sessão vazia responde "Nenhuma etapa foi concluída… e eu não
vou inventar um resultado".

No REPL, durante investigação ativa, perguntas (`?` ou pronomes interrogativos)
são roteadas automaticamente para o motor de interrogação; `/bounty ask` faz o
mesmo de forma explícita.

---

## 12. Arquivos alterados e criados

### 12.1 Modificados (5)

| Arquivo | Mudança |
|---|---|
| `chattogitbounty/agent.py` | atributo `investigation`; `system_message` com bloco de isolamento; orçamento no `_execute_one` |
| `chattogitbounty/cli.py` | `/bounty` e subcomandos, `--bounty`, roteamento de perguntas, `/stop` cancela investigação, `/clear` desanexa |
| `chattogitbounty/prompts.py` | `environment_block(..., include_memory=True)` |
| `chattogitbounty/soc.py` | `integrity()` tolera arquivo ilegível (bug real: `PermissionError` derrubava o check) |
| `tests/test_v2.py` | skip explícito quando o binário `file` não existe no host |

### 12.2 Criados — motor

`chattogitbounty/intel/{__init__,targets,scoping,decisions,sessions,isolation,planner,control,evidence,codeanalysis,deps,patch,reports,interrogation,auditlog,engine,intake}.py`
(≈ 4 000 linhas) e `chattogitbounty/bounty_mode.py` (241 linhas).

### 12.3 Criados — testes

`tests/conftest.py`, `tests/intel_helpers.py`, `tests/test_intel_{decisions,scoping,sessions,intake,engine,interrogation,agent_bridge}.py`.

---

### 12.4 Missão complementar — módulos e testes adicionados

| Arquivo | Papel |
|---|---|
| `intel/contracts.py` | validação de fronteira (alvo, achado, evidência, etapa, decisão, interpretação, execução) |
| `intel/corpus.py` | varredura única do alvo compartilhada pelos analisadores |
| `intel/api.py` | inventário de superfície HTTP e hipóteses específicas de API |
| `intel/logic.py` | fluxos de negócio e hipóteses de abuso de lógica |
| `tests/test_intel_contracts.py` | 18 testes de contrato/corpus/invariantes |
| `tests/test_intel_integrity.py` | 6 testes de retomada, deriva e não herança |
| `tests/test_intel_api_logic.py` | 8 testes de API e lógica de negócio |
| `tests/test_intel_scoping.py` (+3), `test_intel_engine.py` (+1), `test_intel_interrogation.py` (+4) | escopo local, orçamento contínuo, interrogação ampliada |

Evoluídos (sem duplicar responsabilidade): `sessions.py`, `engine.py`, `evidence.py`,
`codeanalysis.py`, `targets.py`, `scoping.py`, `intake.py`, `control.py`,
`interrogation.py`.

## 13. Testes executados

Comando (venv, sem rede):

```bash
python -m pytest -q
```

Resultado desta execução (2026-12-07, Python 3.11.2):

```
169 passed, 1 skipped in 10.72s
```

A linha acima é a suíte final depois da missão complementar (antes dela:
`129 passed, 1 skipped`, e antes do motor: `60 passed, 2 failed`).
O salto de 129 → 169 vem de 40 testes novos que exercitam comportamento, não
existência de classe: contratos recusando dados inválidos, corpus único provado
por leitura proibida, retomada sem duplicação, deriva do alvo bloqueando,
superfície de API e lógica de negócio com linha/trecho, orçamento contínuo e
interrogação sem promessa de execução.

Antes da mudança, a mesma suíte dava `60 passed, 2 failed` (as duas falhas eram
ambiente: binário `file` ausente e `/root/.bashrc` ilegível; a segunda virou
correção de produto em `soc.integrity`, a primeira virou `skip` explícito).

### 13.1 Cobertura dos 18 testes exigidos

| # | Requisito | Teste |
|---|---|---|
| 1 | Duas investigações independentes | `test_intel_sessions.py::test_duas_investigacoes_independentes_e_alternancia` |
| 2 | Alternar entre targets | idem (alpha 3 etapas → beta completa → alpha resume) |
| 3 | Isolamento de históricos | `::test_historicos_de_sessao_nao_se_misturam` |
| 4 | Isolamento de arquivos | `::test_arquivos_de_cada_sessao_ficam_no_proprio_diretorio` |
| 5 | Isolamento de descobertas | `::test_descobertas_carregam_sessao_e_alvo_corretos`, `::test_motor_de_isolamento_recusa_contaminacao` |
| 6 | S isolado | `test_intel_decisions.py::test_s_isolado_aprova` |
| 7 | N isolado | `::test_n_isolado_recusa` |
| 8 | S com explicação | `::test_s_com_explicacao_limita_a_analise_estatica`, `::test_s_com_explicacao_generica_aprova_sem_limite` |
| 9 | N com explicação | `::test_n_com_explicacao_registra_orientacao` |
| 10 | Respostas contraditórias | `::test_n_com_instrucao_de_execucao_e_contraditorio`, `::test_sim_com_negacao_de_execucao_e_contraditorio` |
| 11 | Autorizações limitadas | `::test_autorizacao_limitada_nao_permite_dinamico`, `::test_autorizacao_e_de_uso_unico` |
| 12 | Interrupção | `test_intel_engine.py::test_cancelamento_controlado`, `::test_limite_de_tempo_por_etapa_interrompe_com_registro` |
| 13 | Retomada | `::test_interrupcao_e_retomada_preservam_contexto`, `::test_pausa_e_retomada` |
| 14 | Limites de execução | `::test_limite_de_chamadas_de_ferramenta`, `::test_deteccao_de_repeticao`, `::test_deteccao_de_ausencia_de_progresso` |
| 15 | Relatórios por etapa | `::test_cada_etapa_gera_relatorio_no_terminal_e_markdown` |
| 16 | Perguntas durante investigação | `test_intel_agent_bridge.py::test_pergunta_durante_investigacao_e_interrogacao` |
| 17 | Perguntas sobre o que foi realizado | `test_intel_interrogation.py::test_responde_o_que_realmente_foi_feito`, `::test_diz_quais_arquivos_leu`, `::test_diz_quais_ferramentas_e_metodos`, `::test_relata_achados_com_evidencia` |
| 18 | Perguntas sobre o que **não** foi realizado | `::test_admite_atividade_nao_realizada`, `::test_admite_poc_inexistente`, `::test_sessao_nova_nao_inventa_resultado` |

Além disso: fluxo de entrada (9), análise estática real (2), refutação (1),
correlação (1), etapa não aplicável (1), escopo (9), ponte com o agente (4).

### 13.2 Testes reprovados

Nenhum teste da suíte falhou nesta execução final. O único item não executado é
`tests/test_v2.py::test_runner_modo_e_escopo`, marcado `skip` porque o binário
`file` não existe neste sandbox — o teste é pulado com motivo, não declarado
aprovado.

---

## 14. Funcionalidades preservadas (verificadas pela suíte legada)

- Loop LLM ⇄ ferramentas e schemas (`test_agentic.py`, 7 testes).
- Escopo, runner, SOC, providers, catálogo (`test_v2.py`).
- Sessão de bounty, dedupe, receitas e background (`test_bounty.py`).
- CLI, config, segurança de credenciais (`test_core.py`, `test_rc1.py`).
- Recursos/RAM (`test_resources.py`).

---

## 15. Limitações restantes (declaradas, não escondidas)

1. **Somente análise estática local.** O motor não executa requisição, não
   explora, não reproduz comportamento. Nenhum achado passa de `indicio`.
   Validação dinâmica continua no modo agente (ferramentas + escopo + aprovação).
2. **Tabela local de dependências** com 13 componentes; não consulta OSV/NVD.
   Versão resolvida em produção não é verificada.
3. **Alvo remoto sem código local** (domínio/repositório não clonado) produz
   apenas inventário e relatório declarando a limitação; não há reconhecimento
   ativo no motor.
4. **Análise de fluxo de dados é intra-arquivo e heurística**; não há AST
   completa nem propagação interprocedural.
5. **Patch analysis** depende de git local e compara texto; equivalência
   funcional não é avaliada.
6. **Interrogação é determinística** (sem LLM): responde bem a perguntas
   mapeadas; perguntas muito fora do vocabulário recebem lista do que é
   suportado em vez de resposta inventada.
7. **Sem multiusuário/criptografia em disco**: sessões ficam em
   `~/.chattogitbounty/investigations` com permissão do diretório do app.
8. **Isolamento é lógico, não sandbox de processo**: o motor não usa containers.
9. Não há benchmark de tempo em repositórios grandes (limites cortam leitura).
10. **Fingerprint do alvo** usa nome/tamanho/mtime + HEAD git; edição de conteúdo
    que preserve os três não é detectada (deriva só é vista quando o inventário muda).
11. **API e lógica de negócio são estáticas**: roteamento dinâmico e middleware
    resolvido em runtime não aparecem; guarda/CSRF podem ser globais no framework.
12. **Legado concorrente preservado**: `bounty.py`, `scope.py` e `report.py`
    continuam no repositório; o `intel/` é a fonte de verdade da investigação e
    nenhum módulo novo concorrente foi criado.
13. **Interpretações do modelo** ficam em coleção própria (`session.interpretations`)
    e não são promovidas a achado; o gerador de relatório ainda não as cita.

---

## 16. Como executar

```bash
# instalação (venv)
python -m venv .venv && . .venv/bin/activate
pip install -e '.[dev]'

# suíte completa
python -m pytest -q

# modo Agente de Bounty (interativo)
ctgb --bounty
# ou dentro do REPL:
#   /bounty

# comandos de controle
/bounty status          # estado, orçamento, próxima etapa
/bounty ask o que você fez até agora?
/bounty pause           # pausa com estado preservado
/bounty resume          # retoma da etapa seguinte, sem perder achados
/bounty cancel          # encerra (não retomável)
/bounty report          # relatório final + lista de relatórios
/bounty findings        # indícios com componente:linha
/bounty evidence        # arquivos de evidência
/bounty log             # eventos da sessão
/bounty isolation       # prova de que nenhum registro é de outra sessão
/bounty fix <texto>     # correção de escopo (com autorização por operação)
/bounty sessions        # lista sessões
/bounty use <id>        # reabre sessão existente
```

Durante a investigação, uma pergunta em linguagem natural (ex.: "quais arquivos
você examinou?") é respondida pelos registros da sessão, sem chamar o LLM.

Artefatos em `~/.chattogitbounty/investigations/<SESSION_ID>/`.

---

## 17. Evidências verificáveis

```bash
# 1) testes
python -m pytest -q                     # 169 passed, 1 skipped

# 2) prova de isolamento entre dois alvos
python -m pytest tests/test_intel_sessions.py -q

# 3) prova do parser S/N
python -m pytest tests/test_intel_decisions.py -q

# 4) prova de relatório por etapa
python -m pytest tests/test_intel_engine.py::test_cada_etapa_gera_relatorio_no_terminal_e_markdown -q

# 5) inspeção de uma sessão real
ls ~/.chattogitbounty/investigations/<SESSION_ID>/reports
cat ~/.chattogitbounty/investigations/<SESSION_ID>/reports/05_final_report.md

# 6) prova de auditoria vinculada
grep -c '"session_id"' ~/.chattogitbounty/audit.log

# 7) contratos, corpus único e integridade de retomada
python -m pytest tests/test_intel_contracts.py tests/test_intel_integrity.py -q

# 8) superfície de API e lógica de negócio
python -m pytest tests/test_intel_api_logic.py -q

# 9) relatório completo da missão de qualidade
less QUALITY_AND_ARCHITECTURE_REPORT.md
```

---

## 18. Conclusão

Os critérios de aceitação do pedido estão atendidos no que é verificável por
código e teste: fluxo de alvo/autorização/escopo, sessões isoladas, parser de
decisão com limites e contradições, execução com orçamento e parada controlada,
retomada com contexto, relatório por etapa em terminal e Markdown, interrogação
ancorada em registros, evidências vinculadas à sessão e testes executados.

O que **não** foi feito está na seção 15. Em particular: este motor não substitui
o trabalho ofensivo autorizado do modo agente e não declara vulnerabilidade
confirmada — por desenho, e não por falta de tempo de implementação.
