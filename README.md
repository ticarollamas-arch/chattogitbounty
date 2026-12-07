# CyberHuntLab — ChatToGitBounty 3.0 RC1

**Professional AI Security Workspace** · Created by Ana Caroline Lamas

![CyberHuntLab](assets/banner.png)

Website: https://cyberhuntlab.com.br · Original: https://github.com/ticarollamas-arch/chattogitbounty

## Status da entrega

Esta é uma versão candidata (3.0.0rc1), derivada do ZIP original cujo identificador de revisão é `395b6430cdadc0619c28d1363bcb78d5959464d7`. O ZIP declara 2.0.0, não 2.1. Não é a conclusão integral dos 37 requisitos. Foco: configuração, APIs, persistência, comandos locais, controles e instalação reversível. Não houve publicação remota nem teste com chaves reais.

A CLI é um espaço de assistência profissional por API, inventário e diagnóstico locais explícitos, análise de dados fornecidos, administração e relatórios. Não é curso. O modelo não recebe acesso a shell, escrita arbitrária, ferramentas de rede, recuperação de segredos ou publicação automática. A execução direta `!comando` e o fallback automático de API foram desativados nesta candidata; módulos legados permanecem no código como referência de compatibilidade e não foram integralmente auditados. Não os exponha como executores do modelo. Os modos profissionais identificam o contexto; não garantem isolamento físico nem substituem revisão humana.

## Instalação em Kali/Debian Linux

Requisitos: Python >= 3.10, venv, 256 MiB livres, acesso à instalação de dependências Python; sem GPU, Ollama ou CUDA. Execute a partir da pasta extraída:

```bash
bash install.sh
export PATH="$HOME/.local/bin:$PATH"
ctgb --version
ctgb
```

O instalador prepara uma nova venv antes de trocar links, preserva o diretório de dados e cria backup privado de config.json quando existente. A instalação anterior em `~/.chattogitbounty/venv` não é removida. O rollback é da versão do software, não do formato das configurações. Consulte `docs/UPGRADE.md` antes de atualizar.

## Primeira configuração / diagnóstico

Dentro do CTGB:

```text
/diagnose
/keys
/provider nvidia#1
/models
/model IDENTIFICADOR_EXATO_LISTADO
/health
```

Se a conta não existir: `/addkey nvidia#1` (digite a chave no prompt oculto, nunca no comando). `/keys` informa cadastro, reconhecimento e habilitação, não prova conectividade. `/health` consulta catálogo da conta selecionada; não testa inferência. NVIDIA não tem modelo padrão inventado. Se a listagem não estiver disponível, consulte o catálogo oficial e selecione o identificador confirmado para sua conta. Não há garantia de cota gratuita ou preço. `/budget free` bloqueia inferência de todas as contas enquanto a gratuidade não estiver verificável. `/budget normal` permite voltar ao modo normal após confirmação; as configurações antigas continuam no modo normal se não possuírem free_only.

## Operação

- `/tools` e `/tools <categoria>`: inventário real conforme catálogo original.
- `/soc`, `/wireless`, `/forensics <arquivo>`, `/malware <arquivo>`: operações locais legadas iniciadas pela pessoa; não são enviadas automaticamente para o modelo. Use apenas dados e ambientes próprios/autorizados; não são uma sandbox.
- `/scope`, `/scope-import <arquivo.json>`, `/scope-check <alvo>`: regras declaradas, importação confirmada e verificação informativa; não comprovam autorização.
- `/paste` seguido por várias linhas e `/fim`: texto inteiro; `/cancel` descarta. Ctrl+C durante inferência interrompe.
- `/tasks`, `/history`, `/resume <id>`, `/clear`: sessões, histórico e recuperação do contexto conversacional. Não retomam processos interrompidos automaticamente.
- `/report`: lista relatórios existentes; o módulo legado gera Markdown. Não há validação automática de CVSS ou achados nesta RC.
- `/keys`, `/addkey`, `/removekey`, `/enablekey`, `/disablekey`, `/provider`, `/models`, `/model`, `/health`, `/api-status`, `/budget`, `/diagnose`, `/version`, `/help`, `/exit`.

## Operação de bug bounty (loop agêntico restaurado)

Nesta 3.1 o modelo volta a operar de verdade: recebe o inventário de ferramentas,
executa chamadas no loop e entrega evidência — com escopo, rate limit, confirmação
e auditoria intactos.

```bash
ctgb --auto
# na CLI:
/agent bugbounty                      # especialização + metodologia
/scope program "Programa X"           # e /scope add <domínio> por alvo autorizado
# fluxo autônomo: env_health → check_scope → recon → enumeração → PoC → relatório
```

Ferramentas do fluxo: `check_scope` · `run_security_tool` (escopo/timeout/root/
confirmação aplicados; >300s vai para segundo plano) · `http_request` (escopo +
rate limit + dedupe) · `env_health` · `bounty_status` · `bounty_save_finding` ·
`safe_recipe` · `make_report` (incluir_achados=true monta a tabela final).

Recursos ≤ 4 GB RAM / NetHunter/Termux: execução sequencial (1 ferramenta pesada
por vez), piso de RAM (`Config.min_ram_mb`, env `CTGB_MIN_RAM_MB`, padrão 450 MB)
bloqueia ferramenta pesada antes de executar, RLIMIT_AS de 1,5 GB por subprocesso,
saídas longas truncadas. Estado da sessão em `.ctgb/bounty.json`; escopo em
`.ctgb/scope.json` (importe com `/scope-import examples/scope.json`).

## Agente de Bounty — investigação isolada (3.2 / CyberHunt Intelligence Engine)

`ctgb --bounty` (ou `/bounty` dentro do REPL) abre o fluxo obrigatório:

1. **Qual é o alvo que você deseja investigar?** (domínio, repositório ou caminho local)
2. **Você possui autorização para realizar essa investigação nesse alvo?** — resposta em
   linguagem natural; fica registrada como declaração humana, não como prova técnica.
3. **Qual é o escopo autorizado para esta investigação?** — domínios, subdomínios,
   repositórios, aplicações, ambientes, proibições, limites de frequência.
4. **Revisão do escopo** (recursos autorizados/excluídos, restrições, objetivo e
   metodologia). Você pode corrigir. Só depois a investigação começa.

Cada investigação é uma sessão isolada em `~/.chattogitbounty/investigations/<ID>/`:
`session.json`, `reports/` (00…05 + um relatório por etapa), `evidence/`, `logs/`.
Nenhum alvo, achado ou evidência de outra sessão é reaproveitado.

Durante a execução, cada etapa publica no terminal o seu relatório (objetivo, o que foi
realizado, ferramentas e métodos, resultados, limitações, conclusão e justificativa de
avanço) e grava o mesmo conteúdo em Markdown.

Comandos: `/bounty status` · `ask <pergunta>` · `pause` · `resume` · `cancel` · `run` ·
`report` · `findings` · `evidence` · `log` · `isolation` · `fix <correção de escopo>` ·
`sessions` · `use <id>`. Perguntas em linguagem natural durante a sessão são respondidas
pelos registros reais ("quais arquivos você examinou?", "houve PoC?", "o que falta?").

Escopo desta camada: **análise estática local** (18 regras com arquivo:linha, análise
estrutural de rotas, dependências, patches git, refutação, correlação). Ela não executa
tráfego, não explora e **não declara vulnerabilidade confirmada**; achados ficam em
`hipótese`/`indício` com confiança e limitações. Validação dinâmica permanece no modo
agente, sob escopo e aprovação. Limitações completas em `IMPLEMENTATION_REPORT.md`.

## Testes

```bash
python -m pip install '.[dev]'
python -m pytest -o addopts='' -q
```

Use uma venv; não instale no Python de sistema do Kali. Testes locais usam mocks e servidores loopback. Veja `docs/INTEL_ENGINE.md` (arquitetura da investigação), `IMPLEMENTATION_REPORT.md` (diagnóstico, mudanças e resultados dos testes), `docs/TEST_RESULTS.md`, `docs/BUG_MATRIX.md`, `docs/PROVIDERS.md`, `SECURITY.md` e `CHANGELOG.md`.

## Limites

Não use esta candidata como produto estável ou como executor autônomo. Não houve verificação de todas as APIs, todos os formatos de importação, benchmark de modelos, auditoria completa de dependências, instalação em Kali real, integração GitHub autenticada ou testes de desempenho no hardware de referência. Não há evidências de correções desses itens. Os guias AGENTS.md e TOOLS.md originais são legados e não descrevem as permissões efetivas da RC1; o README e o código da CLI/agent são a referência desta entrega.
