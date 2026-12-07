# Relatório de Qualidade e Arquitetura — CyberHunt Intelligence Engine

**Repositório:** `ticarollamas-arch/chattogitbounty` · **Branch:** `arena/4c0be5d0-chattogitbounty`
**Base da missão:** `fe8ad17` (motor + isolamento por sessão já entregues)
**Commits desta missão:** `ef00edc` (fases A–B) e `8603609` (fases C–E)
**Data:** 2026-12-07 · **Suíte final:** `169 passed, 1 skipped`

---

## 1. Diagnóstico

### 1.1 Antes desta missão

| Área | Estado encontrado | Risco real |
|---|---|---|
| Contratos de dados | Estruturas gravadas sem validação de fronteira | achado sem `session_id`/`target_id`, evidência órfã, etapa com status inventado |
| Leitura do alvo | `codeanalysis`, `deps` e `patch` varriam/liam arquivos de forma independente | custo repetido e divergência entre analisadores se o arquivo mudasse no meio da execução |
| Retomada | `run()` não distinguia sessão concluída; achados podiam ser readicionados pela etapa reexecutada | duplicação de achados e "atividade" sobre resultado fechado |
| Deriva do alvo | Nenhum registro de que o material mudou entre execução e retomada | descobertas antigas apresentadas como se valessem para o novo código |
| Orçamento de execução | `resume()` reiniciava o relógio total | orçamento infinito por retomadas sucessivas |
| Escopo local | `NO_ASSETS` bloqueava qualquer investigação cujo escopo fosse apenas um caminho local | fluxo real travado para o caso mais comum do modo local |
| Inteligência de API | Ausente (`intel/api.py` não existia) | superfície HTTP não inventariada, IDOR/CSRF/atribuição em massa não tratados |
| Lógica de negócio | Ausente (`intel/logic.py` não existia) | preço/papel/estoque definidos pelo cliente não eram sequer levantados como hipótese |
| Interrogação | Não cobria superfície de API, fluxos de negócio, interpretações nem material antigo | agente não conseguia explicar parte do que já registrava |

### 1.2 Depois desta missão

- Toda estrutura que atravessa fronteira é validada em `intel/contracts.py`; violação **levanta exceção**, não é silenciada.
- Existe **uma única varredura** do alvo por investigação (`intel/corpus.py`), compartilhada por `codeanalysis`, `api` e `logic`.
- Sessão concluída/cancelada **não reexecuta**; retomada **não duplica** achados; deriva do alvo **bloqueia** a retomada até `refresh_target()` explícito.
- Retomada **não devolve orçamento**: o tempo medido por etapa é acumulado.
- Escopo aceita caminho local e **bloqueia** alvo fora dos caminhos declarados.
- Há análise real de superfície HTTP e de lógica de negócio, integrada à etapa de regras estáticas (sem etapa duplicada, sem módulo concorrente).
- A interrogação responde sobre API, lógica de negócio, interpretações do modelo (rotuladas como tais) e achados marcados como antigos.

---

## 2. Decisões arquiteturais

1. **Fonte única por responsabilidade.** Nada de novo Session Manager, Target Manager, storage de evidência ou gerador de relatório. `sessions.py`, `targets.py`, `evidence.py` e `reports.py` foram **evoluídos**.
2. **Contratos nas fronteiras, não validação espalhada.** `contracts.py` concentra invariantes; `Session.add_finding/add_evidence/set_stage/record_decision/save` chamam o contrato antes de persistir.
3. **Corpus único.** `Corpus.load()` caminha o alvo uma vez; `codeanalysis.analyze(root, corpus=...)` consome o corpus. O teste `test_corpus_uma_leitura_e_reaproveitamento` falha se qualquer analisador reler um arquivo.
4. **Deriva do alvo é explícita.** `inventory_fingerprint()` (nome, tamanho, mtime + HEAD git) é gravado na criação da sessão. Mudança → `run()` recusa com motivo; `refresh_target()` marca achados como `stale` e evidências como `desatualizada`. Nada é atualizado automaticamente.
5. **Deduplicação de achados na origem.** `add_finding` devolve o achado existente quando `(rule, component, line, file)` coincide, registrando `finding.deduplicated` no log.
6. **API e lógica são analisadores, não motores paralelos.** `intel/api.py` e `intel/logic.py` são funções puras sobre o corpus, chamadas pela etapa `static_rules`; não criam plano próprio nem storage próprio.
7. **Hipótese é hipótese.** Toda regra nova nasce em `hipotese`, com confiança, trecho, arquivo:linha e limitação declarada. Nada é promovido sem validação dinâmica em ambiente autorizado — que este motor não executa.

---

## 3. Alterações por fase

### Fase A — Integridade arquitetural

| Arquivo | Alteração |
|---|---|
| `intel/contracts.py` (novo) | `ContractViolation`; validação de alvo/achado/evidência/etapa/decisão/interpretação/execução |
| `intel/corpus.py` (novo) | `Corpus`/`CorpusFile`: carga única, `MAX_FILES=2500`, `MAX_TOTAL_BYTES=24 MB`, `skipped`/`truncated`/`languages` |
| `intel/sessions.py` | contratos em `add_finding`, `add_evidence(finding_id, method)`, `set_stage`, `record_decision`, `save`; `add_interpretation`; `assert_target_consistent`; fingerprint do alvo |
| `intel/codeanalysis.py` | `analyze(root, corpus=None)` consome o corpus; `skipped_total` no inventário |
| `intel/evidence.py` | `Evidence.finding_id`; cobertura conta pulados (`not_analyzed` honesto) |
| `intel/engine.py` | corpus único na investigação; evidência linkada ao achado em regras, dependências e patch |

### Fase B — Integridade das investigações

| Arquivo | Alteração |
|---|---|
| `intel/targets.py` | `inventory_fingerprint()` (impressão de inventário, sem ler conteúdo) |
| `intel/engine.py` | sessão concluída/cancelada não reexecuta; deriva detectada bloqueia retomada; `refresh_target()` marca material antigo e registra evidência `deriva-do-alvo` |
| `intel/scoping.py` | campo `paths`; reconhecimento de caminho local; `PATH_NOT_LISTED` bloqueante; `scope_covers` para caminho declarado/ancestral |
| `intel/intake.py` | revisão mostra caminhos autorizados (antes o escopo local aparecia como "nenhum declarado") |

### Fase C — Execução controlada

| Arquivo | Alteração |
|---|---|
| `intel/control.py` | tempo acumulado entre retomadas (`_spent_before`), sem devolver orçamento |

Auditoria da fase: plano finito, limite por etapa, limite total de chamadas, detecção de repetição (`RepeatedAction`), ausência de progresso (`NoProgress`), tentativas (`AttemptsExceeded`), pausa/cancelamento/retomada — todos já implementados e cobertos por teste; a lacuna real encontrada foi o orçamento reiniciado na retomada.

### Fase D — Inteligência de segurança

| Arquivo | Alteração |
|---|---|
| `intel/api.py` (novo) | inventário de rotas (Flask/FastAPI, Django, Express), guarda explícita, `API001` CSRF, `API002` IDOR, `API003` atribuição em massa, `API004` caminho controlado |
| `intel/logic.py` (novo) | fluxos (pagamento, cupom, estoque, papel, saldo); `LOGIC001` valor do cliente, `LOGIC002` papel do cliente, `LOGIC003` check-then-act, `LOGIC004` cupom sem uso único, `LOGIC005` pagamento sem idempotência |
| `intel/engine.py` | etapa `static_rules` registra `session.api_surface` e `session.business_logic`, emite evidências `superficie-api` e `fluxos-de-negocio`, declara limites dos dois analisadores |

### Fase E — Transparência e interrogabilidade

| Arquivo | Alteração |
|---|---|
| `intel/interrogation.py` | intenções `api`, `business`, `interpretations`; aviso de achados `stale` em "o que você fez até agora" |

### Fase F — Integração e validação final

- Suíte completa, `pyflakes` limpo, e execução real por CLI com alvo local (`/tmp/fixapp`, 2 commits, guard removido no segundo).

---

## 4. Preservado sem alteração de contrato

`agent.py`, `cli.py`, `bounty_mode.py` (interface), `bounty.py`, `scope.py`, `report.py`, `audit.py`, `config.py`, `prompts.py`, `llm.py`, `tools/*`, `agents.py`, `soc.py` e todo o legado de caso/escopo/relatório anterior ao `intel/`.

O legado **continua existindo** e não foi removido. Decisão registrada: não criar Session/Target Manager concorrente; o `intel/` é a fonte de verdade da investigação, e o legado permanece isolado para compatibilidade.

---

## 5. Testes executados e resultados verificáveis

Comando: `CTGB_HOME=/tmp/ctgb_qa /tmp/venv/bin/python -m pytest` (também validado com `python3 -m venv` limpa).

```
169 passed, 1 skipped in 10.72s
```

| Suíte | Testes | O que verifica de fato |
|---|---|---|
| `test_intel_contracts.py` | 18 | recusa de achado sem alvo/sessão, estado/severidade/confiança/linha inválidos, id duplicado, evidência órfã, alvo adulterado, status de etapa inventado, execução negativa normalizada, corpus único (prova por `_read` proibido), limite de arquivos, binário pulado, invariantes do motor |
| `test_intel_integrity.py` | 6 | sessão concluída não reexecuta, retomada sem duplicar, deriva bloqueia, `refresh_target` marca antigo, nova sessão não herda descobertas, cancelada não retoma |
| `test_intel_api_logic.py` | 8 | rotas/linha/guarda, IDOR, download com caminho do cliente, CSRF + atribuição em massa, ausência de rota não inventa nada, cinco regras de lógica, ausência de alerta com transação, integração no motor |
| `test_intel_scoping.py` | +3 | escopo só com caminho local, alvo fora do caminho bloqueado, ancestral autorizado |
| `test_intel_engine.py` | +1 | retomada não devolve orçamento de tempo |
| `test_intel_interrogation.py` | +4 | resposta de API sem prometer execução, lógica declarada como hipótese, interpretação nunca vira fato, achados antigos anunciados |

Baseline anterior: `129 passed, 1 skipped`; final: `169 passed, 1 skipped` (+40). Nenhum teste existente foi removido ou enfraquecido.

### Execução real (não simulada)

```
alvo: local:/tmp/fixapp · sessão CHL-20261207-2a4478 · 8/8 etapas
9 achados (SEC001, SEC006, SEC007, SEC010, API002, DEP001×2, PAT001, PAT003)
17 evidências, 8 com vínculo válido a achado · 14 relatórios Markdown
api_surface: 2 rotas inventariadas · business_logic: 1 arquivo com fluxo
fp do alvo: 7eeea3a4891e:568d0edcc03 · alvo consistente: ok
```

---

## 6. Regressões encontradas e corrigidas durante a missão

1. **Evidência duplicada por rota vizinha** — o bloco de análise de uma rota incluía o corpo da rota seguinte e gerava IDOR falso. Corrigido com `_handler_body` limitado à próxima declaração de topo e `_bloco_apos_linha` interrompido na próxima rota.
2. **Guarda lida na direção errada** — o analisador procurava `@login_required` acima de `@app.route` (onde nunca está). Corrigido para percorrer a cadeia de decoradores abaixo da declaração.
3. **Rotas duplicadas** — `app.get(...)` era reconhecido tanto como decorador Flask quanto como Express. Corrigido com âncora de linha (`^[ \t]*(?:app|router)\.`).
4. **`Finding` sem atributo `file`** — o método da evidência usava `finding.file`; corrigido com `_alvo_do_achado()`.
5. **Escopo local recusado** — `NO_ASSETS` bloqueava investigação legítima com apenas caminho local; corrigido e coberto por 3 testes.
6. **`test_add_finding` incompatível com deduplicação** — ajustado para distinguir "mesmo conteúdo" (deduplicado) de "mesmo id com conteúdo diferente" (violação).
7. **Psicologia do relatório**: `NO_RATE_LIMIT`/`NO_PROHIBITED_OPS` apareciam mesmo com o texto declarado, porque a entrada interativa lê **uma linha**; o fluxo passou a ser validado com escopo em linha única e a revisão passou a mostrar caminhos.

Nenhuma dessas correções foi feita "para o teste passar": todas alteram comportamento observável e têm teste que falha sem a correção.

---

## 7. Limitações declaradas (não silenciadas)

- **Fingerprint de inventário** usa nome/tamanho/mtime + HEAD git. Alteração de conteúdo que preserve os três não é detectada. Não é hash de conteúdo.
- **API/lógica são estáticas**: reconhecem declaração, não roteamento dinâmico nem middleware resolvido. Guarda/CSRF podem ser globais e não aparecer no arquivo.
- **Nenhuma hipótese sai de `hipotese`** nesta versão: promoção exige validação dinâmica autorizada, que o motor não executa.
- **Sem cobertura total**: o relatório final declara cobertura e limites; "não encontrado" nunca é tratado como "seguro".
- **Nenhuma dependência nova** foi adicionada.
- **Legado concorrente** (`bounty.py`, `scope.py`, `report.py`) permanece; a decisão de mantê-lo isolado está registrada na seção 4.

## 8. Riscos e próximos passos

| Risco | Mitigação atual | Próximo passo |
|---|---|---|
| Falso positivo de API em framework não reconhecido | limite e confiança baixos, refutação na etapa 6 | ampliar frameworks com corpus de teste real |
| Fingerprint não detectar edição sutil | evidência de deriva e revalidação explícita | hash de conteúdo amostrado por arquivo |
| Duplicação entre legado e `intel/` | nenhum módulo novo concorrente | plano de deprecação documentado, sem remoção nesta missão |
| Interpretações do modelo vazarem para relatório | coleção própria, nunca convertida em achado | revisão do gerador de relatório para citar a origem |

## 9. Como reproduzir

```bash
python3 -m venv /tmp/venv
/tmp/venv/bin/pip install -e . pytest
CTGB_HOME=/tmp/ctgb_qa /tmp/venv/bin/python -m pytest
/tmp/venv/bin/python -m pyflakes chattogitbounty/intel/*.py tests/test_intel_*.py
```

Execução real: `chattogitbounty` → `/bounty` → alvo local → autorização declarada → escopo com caminho → `sim`.
