# PROMPT DE MELHORIA — ChatToGitBounty 3.1

## STATUS DOS REQUISITOS (implementado em 2026-12-05)

| Req | Entregável | Status | Onde |
|---|---|---|---|
| R1 | Sessão de bounty persistente + `bounty_status` + `bounty_save_finding` | ✅ | `bounty.py`, `tools/security.py` |
| R2 | Escopo fresco no prompt a cada volta | ✅ | `agent.py::system_message` (teste incluso) |
| R3 | Dedupe de endpoint e varredura (3ª repetição recusada) | ✅ | `bounty.py::record_request/record_tool` |
| R4 | Pipeline de achados → tabela no relatório | ✅ | `make_report(incluir_achados=true)` |
| R5 | `SAFE_RECIPES` + `safe_recipe(fase)` | ✅ | `catalog.py` |
| R6 | Varredura >300s em background com validações | ✅ | `runner.precheck_tool` + `_run_long_scan` |
| R7 | Testes do ciclo completo | ✅ 61 verdes | `tests/test_bounty.py` (11) |
| R8 | README/CHANGELOG atualizados | ✅ | README.md, CHANGELOG.md |

Critérios de aceite: A1 ✅ (61/62; falha pré-existente de ambiente) · A2 ✅
(`bounty.json` + relatório com tabela) · A3 ✅ (fora de escopo não registra
requisição) · A4 ✅ (compactação não aborta sessão) · A5 ✅ (`/agent bugbounty`
no prompt de sistema, testado).

**Prompt B abaixo permanece como base para a iteração 3.2** — substituir os
requisitos concluídos pelos novos (R9+).

---

Este arquivo tem dois prompts prontos para uso:

- **Prompt A** — para você colar no próprio CTGB (ou em qualquer LLM) como
  **pedido de operação de bug bounty em escopo autorizado**. É o fluxo que a
  ferramenta agora executa de ponta a ponta.
- **Prompt B** — **prompt mestre de engenharia** para dar a um agente de
  código (o CTGB `/agent devsecops`, Claude Code, Cursor etc.) para continuar
  a evolução da ferramenta com critérios de aceite testáveis.

---

## Prompt A — Operação de bug bounty autorizado (usuário → agente)

```text
Conduza um bug bounty completo e operacional no programa abaixo. Você é a
operadora, não a consultora: execute cada fase com as ferramentas reais do
sistema e entregue evidências, não sugestões.

PROGRAMA: <nome do programa>
ESCOPO AUTORIZADO: <domínios/subdomínios explicitamente listados no programa>
FORA DE ESCOPO: <o que o programa declara fora>
AUTORIZAÇÃO: eu confirmo que este programa publica safe harbor e que os alvos
acima estão em escopo na data de hoje.

REGRAS INEGOCIÁVEIS
1. Antes da primeira requisição a cada alvo, rode check_scope. Se estiver fora
   do escopo, pare e me avise — nunca contorne o bloqueio.
2. Registre o escopo com /scope add antes de agir e respeite o rate limit.
3. Sem DoS, sem brute force agressivo em login, sem engenharia social, sem
   exfiltração de dados reais além do mínimo para provar impacto.
4. Intrusivas (sqlmap, exploits) só com minha confirmação explícita.
5. Toda saída que você relatar deve vir de uma ferramenta real. Se você não
   executou, diga "não executado".

FASES (execute em ordem, relatando achados ao final de cada uma)
F1 RECON — subfinder/amass + httpx para hosts vivos; whatweb para fingerprint;
   waybackurls para superfície histórica. Entregue a lista de ativos vivos.
F2 ENUMERAÇÃO — ffuf em diretórios/arquivos (wordlist pequena, rate limit),
   arjun para parâmetros ocultos, dnsx para subdomínios. Entregue superfície.
F3 TESTE CONTROLADO — nuclei (severidade crítica/alta) e validação manual por
   http_request dos candidatos: IDOR/BOLA, autenticação quebrada, SSRF,
   injeção, misconfiguration, exposição de dados. Para cada suspeita:
   hipótese → requisição de prova → resposta real → veredito.
F4 EVIDÊNCIA — para cada achado confirmado, capture requisição/resposta
   completas (método, URL, status, headers, corpo mínimo) e registre com
   bounty_save_finding (evidência fica na sessão).
F5 RELATÓRIO — consulte bounty_status e gere make_report com
   incluir_achados=true (monta a tabela severidade · ativo · classe · status
   automaticamente) + os próximos alvos recomendados.

ENTREGÁVEIS
- Relatórios Markdown em ~/casos/ via make_report.
- Resumo executivo em português no chat, com evidência citada por achado.
- Lista honesta do que ficou pendente e do porquê.
```

> Uso correto na CLI: `ctgb --auto`, depois `/agent bugbounty`,
> `/scope add <domínio>` (ou `/scope-import examples/scope.json`), e só então
> colar o Prompt A. No modo `--plan` ele devolve só o plano, como deve.

---

## Prompt B — Prompt mestre de melhoria da ferramenta (engenharia)

```text
Você é engenheiro(a) sênior responsável pela ChatToGitBounty 3.1, CLI de
assistência a bug bounty em Kali Linux (Python 3.10+, pacote em
chattogitbounty/, entry point `ctgb`). O loop agêntico já foi restaurado na
3.0: o modelo recebe schemas de ferramentas (`agent.py::_call_llm` →
`all_schemas()`), executa chamadas no loop (`run()` → `_execute_calls()`), e a
porta de permissões (`_permission`) aplica risco do catálogo, modos
plan/soc/ask/auto/lab, confirmação e escopo. NÃO regredir nenhuma dessas
garantias: escopo em scope.json com rate limit, runner com modo/root/timeout/
auditoria (`runner.py`), redação de segredos em payload e sessões, confirmação
para intrusivas/instalação/shell perigoso.

OBJETIVO DESTA ITERAÇÃO — transformar a assistência reativa em operação
autônoma de bug bounty, com estes 8 requisitos (ordem de prioridade):

R1. SESSÃO DE BOUNTY PERSISTENTE
    Criar `bounty.py`: estado do programa (alvos vivos, achados, requisições
    feitas, tokens gastos) em `.ctgb/bounty.json`. Ferramentas novas
    `bounty_status` e `bounty_save_finding` expostas ao modelo; atualizadas
    automaticamente após cada run_security_tool/http_request.

R2. MEMÓRIA DE ESCOPO NO PROMPT SEMPRE FRESCA
    `system_message()` já injeta `scope.summary()` — garantir que um
    `/scope add` feito no meio da sessão apareça na próxima volta do loop
    (hoje o system só é reconstruído por chamada: verificar e testar).

R3. DEDUPLICAÇÃO E RATE LIMIT DE SEGUNDO NÍVEL
    `http_request` e `run_security_tool` devem registrar cada alvo/requisição
    em bounty.json e recusar varredura repetida do mesmo endpoint na mesma
    sessão (mensagem orientando variar a superfície).

R4. PIPELINE DE ACHADOS
    `bounty_save_finding` recebe (titulo, ativo, classe/CWE, severidade,
    evidência request+response, hipótese) e grava em .ctgb/achados/.
    `make_report` passa a consumir achados salvos para montar o relatório
    final com tabela de severidades.

R5. WORDLISTS E COMANDOS SEGUROS PRÉ-APROVADOS
    Manter dicionário `SAFE_RECIPES` em catalog.py (recon/enumeração padrão
    por fase) usado pelo prompt como sugestão de argumentos — reduz erro de
    sintaxe do modelo e rajadas fora do rate limit.

R6. PARADA SEGURA DE VARREDURAS LONGAS
    `run_security_tool` com timeout>300 deve rodar em background
    (tools/shell.py já tem _run_background) e o loop do agente deve saber
    consultar `check_background` sem bloquear a sessão.

R7. TESTES
    Estender tests/test_agentic.py: (a) recusa de alvo fora de escopo mesmo
    com insistência do modelo em 2 voltas; (b) bounty.json atualizado após
    http_request; (c) relatório gerado a partir de bounty_save_finding;
    (d) dedupe recusa repetição. Todos com LLM simulado (FakeRouter), sem rede.

R8. DOCUMENTAÇÃO
    Atualizar README.md (seção Operação: fluxo /agent bugbounty + scope) e
    CHANGELOG.md (3.1.0) descrevendo o loop restaurado e os novos requisitos.

RESTRIÇÕES
- Python 3.10 stdlib + dependências atuais (rich, requests, prompt_toolkit).
- Nenhum dado de alvo real em testes; loopback/localhost apenas.
- Não adicionar execução automática de installs sem confirmação.
- Manter compatibilidade com config.json existente (migração suave).

CRITÉRIOS DE ACEITE (testáveis)
A1. `pytest -o addopts='' -q` verde (exceto test_soc_integrity_e_report, falha
    de ambiente conhecida).
A2. Sessão simulada recon→enumeração→achado→relatório completa com FakeRouter
    produz .ctgb/bounty.json + 1 relatório em ~/casos/ com tabela de achados.
A3. http_request a alvo fora de escopo retorna BLOQUEADO e não registra
    requisição em bounty.json como "executada".
A4. Contexto de 60k tokens simulado não aborta a sessão (compactação atua).
A5. `ctgb --auto` com `/agent bugbounty` exibe especialização e modo corretos
    no banner e no prompt de sistema (verificar via test unitário).

ENTREGA
- Patch por arquivo com resumo do porquê; commits pequenos e reversíveis.
- Ao final: lista de verificação A1–A5 com evidência (saída de testes).
```

---

## Como usar a ferramenta corrigida (receita rápida)

```bash
cd chattogitbounty
bash install.sh                       # ou: pip install -e '.[dev]'
export PATH="$HOME/.local/bin:$PATH"
ctgb --auto
# dentro da CLI:
#   /addkey groq            (chave de API; ou export GROQ_API_KEY)
#   /agent bugbounty
#   /scope program "Programa X"
#   /scope add alvo.autorizado.com
#   /scope-check alvo.autorizado.com
#   → cole o Prompt A
```
