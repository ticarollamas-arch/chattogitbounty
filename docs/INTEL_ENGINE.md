# CyberHunt Intelligence Engine — arquitetura

Camada de investigação introduzida na 3.2. Ela não substitui o modo agente
(LLM ⇄ ferramentas): acrescenta um motor determinístico, isolado por sessão, que
planeja, executa análise estática, correlaciona evidências, gera relatórios por
etapa e responde perguntas com base em registros.

## Princípios

1. **Uma investigação = um diretório.** Não existe alvo "ativo" global.
2. **Nada é inventado.** Toda afirmação aponta arquivo:linha, registro de
   ferramenta ou decisão gravada.
3. **O que não foi executado é declarado.** Etapa não aplicável, atividade não
   realizada e hipótese não confirmada aparecem com esse nome.
4. **Prestação de contas por etapa.** Terminal e Markdown saem do mesmo objeto.
5. **Escopo e autorização antecedem execução.** Sem alvo, autorização declarada e
   escopo validado, nada roda.

## Módulos

| Módulo | Responsabilidade | Principais símbolos |
|---|---|---|
| `intel/targets.py` | normaliza alvo (local/repo/domínio), `target_id` estável, inventário | `build_target`, `Target` |
| `intel/scoping.py` | estrutura o escopo declarado e aponta inconsistências | `parse_scope`, `validate_scope`, `scope_covers` |
| `intel/decisions.py` | interpreta S/N em linguagem natural; gate por operação | `parse_decision`, `parse_authorization`, `AuthorizationGate` |
| `intel/sessions.py` | persistência isolada e invariantes por sessão | `SessionStore`, `Session` |
| `intel/isolation.py` | impede contaminação de contexto | `ContextIsolationEngine`, `ContextLeak` |
| `intel/planner.py` | plano finito derivado do material | `build_plan` |
| `intel/control.py` | orçamento, repetição, progresso, pausa/cancelamento | `Budget`, `ExecutionController` |
| `intel/codeanalysis.py` | 18 regras estáticas + análise estrutural de rotas | `analyze` |
| `intel/deps.py` | manifestos e tabela local de avisos | `analyze` |
| `intel/patch.py` | git log/diff, guard removido, regressão | `analyze` |
| `intel/evidence.py` | `Finding`, refutação, correlação, cobertura | `refute`, `correlate` |
| `intel/reports.py` | relatórios por etapa e final | `stage_terminal`, `stage_document`, `final_report` |
| `intel/interrogation.py` | respostas ancoradas em registros | `answer_question` |
| `intel/auditlog.py` | trilha por sessão | `log_event`, `events`, `summary` |
| `intel/engine.py` | orquestra etapas e paradas | `Investigation`, `StageResult` |
| `intel/intake.py` | fluxo alvo → autorização → escopo → revisão | `IntakeFlow`, `IntakeOutcome` |

Integração de terminal: `chattogitbounty/bounty_mode.py` (comandos `/bounty` e
roteamento de perguntas).

## Contratos e corpus

- `intel/contracts.py` valida o que atravessa fronteira de módulo (achado,
  evidência, etapa, decisão, interpretação, execução). Violação levanta
  `ContractViolation`; não há gravação parcial.
- `intel/corpus.py` carrega o alvo **uma vez** por investigação (2 500 arquivos /
  24 MB) e é consumido por `codeanalysis`, `api` e `logic`; arquivos pulados
  aparecem em `skipped` e na cobertura — não desaparecem.
- O alvo local recebe um **fingerprint de inventário**; se o material mudar, a
  retomada é recusada até `Investigation.refresh_target()` marcar achados como
  antigos e evidências como `desatualizada`.

## Inteligência de API e de negócio

- `intel/api.py`: inventário de rotas declaradas (Flask/FastAPI, Django, Express)
  com guarda explícita e hipóteses específicas de API (CSRF, IDOR, atribuição em
  massa, caminho controlado). Não repete a regra SEC005 de rota sem guarda.
- `intel/logic.py`: fluxos de negócio (pagamento, cupom, estoque, papel, saldo) e
  hipóteses de abuso (valor/papel vindos do cliente, check-then-act, cupom sem uso
  único, cobrança sem idempotência). Ambos rodam dentro da etapa `static_rules` e
  registram `session.api_surface` e `session.business_logic`.

## Plano (6 ciclos, 8 etapas)

| Etapa | Ciclo | Motor | Aplicável quando |
|---|---|---|---|
| 1 inventory | 1 | `targets`/`codeanalysis.collect_files` | sempre |
| 2 architecture | 2 | `codeanalysis` (rotas, guards) | há material local |
| 3 static_rules | 3 | `codeanalysis` (18 regras) | há material local |
| 4 dependencies | 3 | `deps` | há manifesto |
| 5 patch_review | 3 | `patch` | há git com histórico |
| 6 refutation | 4 | `evidence.refute` | há material local |
| 7 correlation | 5 | `evidence.correlate` | há material local |
| 8 final_report | 6 | `reports.final_report` | sempre |

Etapa inaplicável gera registro `nao_aplicavel` com motivo e **não** é
reinsistida. O plano é finito por construção e há proteção contra laço.

## Estados de achado

`hipotese → indicio → reproduzido → confirmado`.

O motor atual é estático e para em `indicio`; a promoção exige reprodução em
ambiente autorizado, registrada com evidência. Relatórios declaram isso.

## Layout da sessão

```
~/.chattogitbounty/investigations/<CHL-YYYYMMDD-xxxxxx>/
  session.json
  reports/00_session.md … 05_final_report.md, stage_NN_*.md
  evidence/E-XXXXXX-NNN-*.json
  logs/session.jsonl
```

## Invariantes de isolamento

- `session_id` no formato `CHL-YYYYMMDD-xxxxxx`; caminho validado em leitura.
- achados e evidências carregam `session_id` + `target_id`;
  `Session.assert_isolated()` recusa registro alheio.
- `ContextIsolationEngine` lança `ContextLeak` se o contexto da sessão citar alvo
  de outra sessão conhecida em disco.
- `Agent.system_message` usa o escopo da sessão e desativa a memória de projeto
  quando há investigação ativa.
- abrir sessão limpa o histórico conversacional (`agent.messages`).

## Controle de execução

Orçamento padrão: 120 s por etapa, 1800 s no total, 80 chamadas de ferramenta,
3 tentativas, 2 repetições, 2 etapas seguidas sem progresso. Paradas geram etapa
`interrompida` com motivo, relatório final e estado (`pausada`, `cancelada`,
`incompleta`). `resume()` retoma da primeira etapa sem desfecho terminal e refaz
o relatório final.

## Auditoria

Cada evento da sessão vai para `logs/session.jsonl` e para o `audit.log` global
com `session_id`, com redação de segredos herdada de `audit.redact`.
