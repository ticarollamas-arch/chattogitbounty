# Changelog

## 3.2.1-dev (2026-12-08) — CVSS 3.1 calculado

- **`chattogitbounty/cvss.py` (novo):** calculadora de score base CVSS 3.1 a
  partir do vetor (`AV/AC/PR/UI/S/C/I/A`), com o *roundup* oficial do FIRST.org,
  rótulo de severidade (None/Low/Medium/High/Critical) e tradução pt-BR
  (informativa/baixa/media/alta/critica). O score é **calculado**, nunca
  estimado: sem vetor válido, não há número — `CVSSError` para vetor ausente,
  malformado ou com valor inválido. Validado com os vetores de aceite 9.8, 7.5 e
  5.3, mais *scope-changed* e local.
- **Mapa CWE → OWASP** (`cvss.CWE_OWASP` / `owasp_de_cwe`): dado o CWE do achado,
  aponta a classe OWASP Top 10 2021 / API Security Top 10 2023 (ex.: CWE-639 →
  API1 BOLA, CWE-89 → A03 Injection/SQLi, CWE-918 → A10 SSRF).
- **`report.py` / `make_report`:** o campo de severidade do relatório agora traz
  o **CVSS 3.1 calculado** e o vetor normalizado quando `cvss_vetor` é informado;
  o CWE ganha a classe OWASP ao lado. Removido o texto de exemplo (`CVSS 3.1
  (ex.: 5.x)`) que simulava um score. Sem vetor, o relatório diz "CVSS não
  calculado" em vez de inventar. Vetor inválido é sinalizado sem quebrar o
  relatório.
- **`tests/test_cvss.py` (novo):** 33 testes — vetores conhecidos, roundup,
  rótulos, vetores inválidos, CWE→OWASP e a ligação no `report.py` (não inventa
  score). Suíte total: 203 testes passando.

## 3.2.0-dev (2026-12-07) — CyberHunt Intelligence Engine

- **Isolamento real entre investigações.** Uma sessão = um diretório
  (`~/.chattogitbounty/investigations/CHL-…/`) com `session.json`, `reports/`,
  `evidence/` e `logs/`. Fim do alvo ativo global em `.ctgb/bounty.json`;
  achados/evidências carregam `session_id` e `target_id`; `ContextLeak` é
  levantado quando o contexto da sessão cita alvo de outra investigação.
- **Fluxo obrigatório de entrada** (`intel/intake.py`, `/bounty`, `--bounty`):
  alvo → autorização declarada → escopo validado com pedido de esclarecimento →
  revisão corrigível. Nada executa antes da confirmação.
- **Parser de decisão** (`intel/decisions.py`): S/N em linguagem natural,
  limitação ("somente análise estática"), detecção de contradição, autorização
  vinculada à operação e de uso único (fim do `allowed_tools` por ferramenta).
- **Controle de execução** (`intel/control.py`): tempo por etapa, orçamento
  total, cota de ferramentas, tentativas, repetição, ausência de progresso,
  pausa, cancelamento e retomada com estado persistido. Integrado ao loop do
  agente (`Agent._execute_one`).
- **Plano finito de 8 etapas em 6 ciclos** com etapa não aplicável registrada em
  vez de encenada; correção de laço infinito em `next_stage`.
- **Relatórios por etapa** no terminal e em Markdown, gerados da mesma estrutura
  de dados; `05_final_report.md` consolida cobertura, limitações, evidências,
  correlações, plano de validação e declaração de honestidade.
- **Análise real**: 18 regras estáticas com arquivo:linha, análise estrutural de
  rotas (assimetria de autorização), dependências (10 formatos + tabela local) e
  patches git (guard removido, regressão).
- **Refutação e correlação**: rebaixamento explícito de confiança com motivo e
  cadeias de risco com base em IDs e explicação alternativa obrigatória.
- **Interrogação** (`intel/interrogation.py`): 19 intenções, respostas ancoradas
  em registros; pergunta sobre atividade não executada recebe negativa explícita.
- **Auditoria por sessão** (`intel/auditlog.py`) além do `audit.log` global.
- `soc.integrity()` não derruba mais a verificação com arquivo ilegível.
- 68 testes novos (`tests/test_intel_*.py`); suíte completa em 129 passed,
  1 skip justificado (binário `file` ausente no ambiente).

### Missão complementar — qualidade e arquitetura (mesma versão)

- **Contratos de fronteira** (`intel/contracts.py`): achado, evidência, etapa,
  decisão, interpretação e execução validados antes de persistir; evidência com
  `finding_id` inexistente é recusada; `session.add_evidence` aceita vínculo e
  método.
- **Corpus único** (`intel/corpus.py`): uma varredura por investigação
  (2 500 arquivos / 24 MB), compartilhada com `codeanalysis`; fim da releitura
  divergente entre analisadores.
- **Integridade da investigação**: fingerprint do alvo detecta deriva e bloqueia
  retomada até `refresh_target()` explícito (achados ficam `stale`, evidências
  `desatualizada`); sessão concluída/cancelada não reexecuta; retomada não
  duplica achados; nova sessão não herda descobertas.
- **Orçamento contínuo**: retomada não zera o tempo total já consumido.
- **Escopo local**: caminho autorizado no escopo, `PATH_NOT_LISTED` bloqueante e
  revisão exibindo os caminhos declarados.
- **Inteligência de API** (`intel/api.py`): inventário de rotas (Flask/FastAPI,
  Django, Express) e hipóteses API001–API004 (CSRF, IDOR, atribuição em massa,
  caminho controlado).
- **Lógica de negócio** (`intel/logic.py`): fluxos (pagamento, cupom, estoque,
  papel, saldo) e hipóteses LOGIC001–LOGIC005 (valor/papel do cliente,
  check-then-act, cupom sem uso único, pagamento sem idempotência).
- **Interrogação ampliada**: superfície de API, lógica de negócio, interpretações
  do modelo (nunca como fato) e aviso de achados antigos por deriva.
- **Testes**: +40 (169 passed, 1 skip), `pyflakes` limpo, execução real por CLI
  com alvo local. Relatório em `QUALITY_AND_ARCHITECTURE_REPORT.md`.


## 3.1.0-dev (2026-12-05) — Sessão de bounty, dedupe e pipeline de achados (R1–R8)

- `bounty.py` (novo, R1): sessão persistente em `.ctgb/bounty.json` — programa,
  alvos vivos, requisições por host, varreduras e achados. Ferramentas
  `bounty_status` e `bounty_save_finding`.
- R2: escopo adicionado no meio da sessão entra no prompt do próximo turno
  (system_message reconstruído por chamada; coberto por teste).
- R3: dedupe de segundo nível — 3ª requisição idêntica ao mesmo endpoint e 3ª
  varredura idêntica (ferramenta+alvo+args) são recusadas com orientação.
- R4: `make_report(incluir_achados=true)` anexa tabela de achados da sessão
  (ID, severidade, CWE, ativo, título) + evidências request/response.
- R5: `SAFE_RECIPES` em `catalog.py` e ferramenta `safe_recipe(fase)` com flags
  de contenção por fase (recon/enumeracao/varredura/validacao).
- R6: `run_security_tool` com timeout>300 despacha para segundo plano mantendo
  TODAS as validações (`runner.precheck_tool`), reserva de slot liberada em
  `check_background` (conclusão ou kill).
- R7: `tests/test_bounty.py` com 11 testes (loop + API), 61 verdes no total.

## 3.1.0-dev (2026-12-05) — Loop agêntico + modo ultra-leve (4 GB RAM)

- Prompt orquestrador nativo (`prompts.py`): ética/escopo, PoCs inócuos, triagem,
  economia extrema de RAM, autocorreção (até 3 tentativas), updates e relatório
  padrão CWE/CVSS — versão melhorada também standalone em PROMPT_ORQUESTRADOR.md.
- `resources.py` (novo): monitor de RAM de /proc/meminfo sem dependências, piso
  configurável (`Config.min_ram_mb`, env `CTGB_MIN_RAM_MB`, padrão 450 MB) e slot
  de execução sequencial (1 ferramenta pesada por vez).
- `runner.py`: guarda de RAM ANTES da confirmação; recusa de ferramenta
  simultânea; slot liberado no finally; `precheck_tool` para background.
- Ferramenta `env_health` (nova): bloco [STATUS DE ATUALIZAÇÃO & AMBIENTE] com
  RAM, disco, git, ferramentas críticas do Kali e `pip list --outdated` opcional.
- `environment_block` injeta a RAM disponível a cada chamada do modelo.

## 3.1.0-dev (2026-12-05) — Loop agêntico restaurado

- O modelo volta a receber o inventário de ferramentas (`all_schemas`) e o loop
  executa as chamadas reais (`run()` → `_execute_calls`); lista branca de
  `discover_tools` removida.
- Prompt de sistema restaurado (SYSTEM_PROMPT + environment_block) com
  metodologia de bug bounty, escopo, especialização e ferramentas instaladas.
- Porta de permissões reescrita: risco real do catálogo para
  `run_security_tool`, `plan`/`soc` somente leitura, confirmação para
  intrusivas/instalação/shell perigoso, aprovação vale por sessão.
- Histórico completo vai ao payload (incl. `tool`/`tool_calls`), com redação
  de segredos mantida.
- Compactação real de contexto quando o limiar é atingido — a sessão segue
  em vez de abortar com `ContextTooLarge`.
- Novos testes ponta a ponta com LLM simulado (`tests/test_agentic.py`);
  `test_core.py` atualizado ao contrato novo (41/42 verdes; falha restante é
  de ambiente, pré-existente). Detalhes em DIAGNOSTICO.md e PROMPT_DE_MELHORIA.md.

## 3.0.0rc1 — 2026-12-05
- Catálogo NVIDIA NIM; contas numeradas no mapa de configuração e seleção explícita.
- Configuração e sessões por escrita atômica privada; correção do atributo Config.model inexistente.
- Erros HTTP sanitizados, limites de tentativas, Retry-After numérico longo interrompe a tentativa em vez de antecipá-la; sem fallback entre contas.
- Gemini usa cabeçalho de chave e preserva a parte functionCall original quando disponível no adaptador. CLI não oferece tool calling automático.
- Escopo recarregado, exclusões prioritárias e escopo inválido não reaproveitado.
- Consentimento explícito, entrada /paste e interface sem exibição de raciocínio privado.
- Instalador com venv por release, backup privado de configuração e rollback por links.
- Regressões locais. Não houve teste real de inferência ou instalação completa no Kali.

### Mudanças incompatíveis
- Execução arbitrária de comandos pelo modelo e via prefixo ! indisponível na CLI RC1. Sem fallback automático entre contas. Compactação remota substituída por preservação de histórico e parada no limite.
- FREE ONLY não tenta adivinhar gratuidade; bloqueia uso até política verificável ser implementada.
