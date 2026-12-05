<p align="center"><img src="assets/banner.svg" alt="ChatToGitBounty 2.1 — Kali Security Agent" width="100%"></p>

<h1 align="center">ChatToGitBounty 2.1 — Kali Security Agent</h1>

<p align="center">
  <b>Transforme o seu Kali Linux numa estação de cibersegurança controlada por linguagem natural.</b><br>
  por <b>Ana Caroline Lamas</b> · CyberHuntLab
</p>

<p align="center">
  <img src="https://img.shields.io/badge/Python-3.10%2B-3776AB?logo=python&logoColor=white" alt="Python 3.10+">
  <img src="https://img.shields.io/badge/IA-Groq_·_Gemini_·_OpenAI_·_Anthropic_·_DeepSeek_·_OpenRouter-8B5CF6" alt="Multi-provedor">
  <img src="https://img.shields.io/badge/RAM-4_GB-22D3EE" alt="Leve">
  <img src="https://img.shields.io/badge/escopo-primeiro-EF4444" alt="Escopo primeiro">
  <img src="https://img.shields.io/badge/versão-2.1-8B5CF6" alt="Versão 2.1">
  <img src="https://img.shields.io/badge/licença-MIT-22D3EE" alt="MIT">
</p>

---

Você fala em português; ela descobre a ferramenta certa do Kali, valida o escopo e o modo,
executa, interpreta a saída real e entrega evidência e relatório. Nada de modelo local:
a inteligência roda por API (seis provedores à escolha), então **cabe num notebook de 4 GB**.

<p align="center"><img src="assets/terminal.png" alt="Sessão de exemplo no terminal" width="92%"><br><sub>Exemplo ilustrativo de uma sessão.</sub></p>

## 🆕 Novidades da 2.1 (estabilidade)

- **Permissão corrigida:** aquele `negado: im` quando você digitava "sim" acabou — a leitura descarta sobras de stdin, aceita a resposta inteira e **nunca** autoriza ação perigosa por Enter vazio.
- **API resiliente:** separa **limite temporário (429)** de **cota esgotada** (abre circuit breaker e cai para outro provedor), respeita `Retry-After` e nunca entra em loop.
- **Múltiplas chaves com failover:** cadastre 3+ chaves (`/addkey`); em erro, tenta outro modelo do mesmo provedor e depois outra conta, **continuando a tarefa de onde parou**. Gerencie com `/keys`, `/priority`, `/autofailover on/off`, `/health`.
- **Tokens sob controle:** orçamento por modelo, corte de saídas gigantes e **sem compactação repetida** quando não adianta.
- **Diagnóstico sem alucinação:** `/diagnose` lê CPU/RAM/disco de `/proc` em Python — números coerentes (`usada + disponível == total`).
- **Checkpoints:** `/tasks`, `/history`, `/diagnose`; o progresso é salvo a cada passo.
- **Instalador seguro:** backup das chaves e **rollback** automático. Detalhes no [CHANGELOG](CHANGELOG.md).

## ✨ O que mudou na 2.0

| | |
|---|---|
| 🧠 **Multi-provedor de IA** | Groq, Gemini, OpenAI, Anthropic, DeepSeek e OpenRouter, com **fallback** automático, streaming e compactação de contexto. Sem Ollama, sem GPU, sem baixar modelos. |
| 🧰 **Integração com o Kali** | Descobre as ferramentas instaladas e versões, lê `--help`/man, escolhe a adequada, aponta dependências ausentes e pede aprovação para instalar. Catálogo **extensível** de 88 ferramentas. |
| 🛡️ **5 modos** | `PLAN` · `ASK` · `AUTO` · `SOC` (defensivo) · `LAB` (laboratório isolado). |
| 🎯 **22 especializações** | Red/Blue/Purple, Bug Bounty, Pentest, Wireless, Web, API, Android, Reversa, Malware, Forense, Resposta a incidentes, OSINT, Threat Intel, Netmon, Logs, DevSecOps, Containers, Auditoria de código/infra, Hardening. |
| 🔒 **Escopo primeiro + auditoria** | Alvo fora do escopo é bloqueado; tudo com timeout, limite de memória, recusa de root e log de auditoria com segredos redigidos. |
| 📋 **Relatórios técnicos** | Gera caso com evidências e relatório (CVSS, CWE, passos, PoC, impacto, remediação) no padrão HackerOne/Bugcrowd. |
| 🧪 **Honestidade** | Interpreta a saída real das ferramentas; nunca inventa resultado. |

## 🚀 Instalação (Kali / Debian — resolve o `externally-managed-environment`)

```bash
unzip chattogitbounty.zip && cd chattogitbounty
./install.sh
```

O `install.sh` cria um **ambiente virtual** em `~/.chattogitbounty/venv` (sem
`--break-system-packages`) e instala os comandos `ctgb`, `chattogitbounty` e
`chattogitbouty` em `~/.local/bin`. Se faltar o venv: `sudo apt-get install -y python3-venv`.

Na primeira execução ela pede a chave de **um** provedor de IA (as demais você
adiciona depois com `/providers`). As chaves ficam só no seu PC, em
`~/.chattogitbounty/config.json` (permissão `600`). Variáveis de ambiente
(`GROQ_API_KEY`, `GEMINI_API_KEY`, `OPENAI_API_KEY`, `ANTHROPIC_API_KEY`,
`DEEPSEEK_API_KEY`, `OPENROUTER_API_KEY`, `GITHUB_TOKEN`) têm prioridade.

## 🕹️ Uso

```bash
ctgb                      # abre a conversa
ctgb --soc                # já em modo defensivo
ctgb -a bugbounty         # começa na especialização de bug bounty
ctgb -p "liste as ferramentas de forense instaladas"   # roda e sai
```

Exemplos em português:

- `descubra quais scanners web eu tenho instalados`
- `faça recon passivo do escopo autorizado e me proponha um plano` (modo `/plan`)
- `rode um nmap de versão no alvo em escopo e interprete o resultado`
- `estou sob ataque? faça um panorama defensivo` (modo `/soc`)
- `faça a triagem estática deste arquivo suspeito sem executá-lo`
- `gere o relatório do IDOR em /api/orders/{id} no formato da HackerOne`

### Comandos

| Comando | O que faz |
|---|---|
| `/plan` `/ask` `/auto` `/soc` `/lab` | troca o modo de permissão |
| `/agent <área>` | ativa uma especialização (ver [docs/AGENTS.md](docs/AGENTS.md)) |
| `/tools [categoria]` | ferramentas do catálogo e quais estão instaladas |
| `/providers` · `/provider <nome>` · `/models` · `/model <nome>` | IA |
| `/keys` · `/addkey` · `/removekey <id>` | múltiplas chaves (failover) |
| `/priority <ids>` · `/autofailover on/off` · `/health` | ordem · alternância automática · testar provedores |
| `/key` · `/github-token` | chave do provedor ativo · token do GitHub |
| `/wireless` · `/soc` | diagnóstico wireless · panorama defensivo |
| `/forensics <arq>` · `/malware <arq>` | info forense · triagem estática |
| `/scope …` | escopo autorizado |
| `/report` · `/diagnose` | relatórios · diagnóstico determinístico do sistema |
| `/tasks` · `/history` · `/status` · `/stop` | tarefas (checkpoints) · auditoria · recursos · interromper |
| `/cd` `/compact` `/clear` `/sessions` `/resume` `/usage` `/config` `/banner` `/exit` | utilidades |

`!comando` roda no shell · termine a linha com `\` para várias linhas · `Ctrl+C` interrompe.

## 🎯 Bug bounty / pentest: escopo primeiro

```bash
/scope local
/scope program "Bugcrowd — exemplo"
/scope add *.exemplo.com.br
/scope rate 2
```

`run_security_tool` só dispara contra hosts em escopo; fora dele, bloqueia. No modo
`LAB`, só alvos privados/isolados.

## 🧱 Arquitetura

```
chattogitbounty/
├── cli.py          REPL, comandos /barra, setup
├── agent.py        laço LLM ⇄ ferramentas, modos, compactação, sessões
├── providers.py    Groq/Gemini/OpenAI/Anthropic/DeepSeek/OpenRouter + fallback
├── config.py       config.json (600), migração da v1, multi-provedor
├── catalog.py      catálogo extensível de ferramentas (metadados)
├── discovery.py    descoberta do que está instalado (versão, man/help)
├── runner.py       execução validada: modo, escopo, timeout, root, auditoria
├── scope.py        escopo autorizado + alvo privado (LAB)
├── audit.py        log de auditoria + redação de segredos
├── agents.py       22 especializações (personas)
├── soc.py          monitoramento defensivo (read-only)
├── wireless.py     diagnóstico wireless de redes próprias
├── forensics.py    forense + triagem estática de malware
├── report.py       casos e relatórios técnicos
├── prompts.py      prompt do sistema 2.0
├── banner.py       banner roxo do CyberHuntLab
└── tools/          files · shell · web · github · artifacts · planning · security
```

Detalhes: [docs/AGENTS.md](docs/AGENTS.md) · [docs/TOOLS.md](docs/TOOLS.md) · [docs/SECURITY.md](docs/SECURITY.md).

## 🧪 Testes

```bash
pip install -e ".[dev]" && pytest -q
```

`tests/test_v2.py` cobre, sem rede, a config e migração, as conversões e o streaming
dos provedores (servidor SSE falso), o catálogo, o discovery, o runner
(modos/escopo/root), o escopo privado, o SOC e o relatório. `tests/test_core.py`
cobre o laço do agente, o modo plano, o escopo e o ZIP sem segredos.

## ⚠️ Uso ético

Ferramenta para pesquisa de segurança **autorizada**. Teste apenas alvos em escopo de
programas de bug bounty ou sistemas com permissão por escrito. Wireless: só redes
próprias. Malware: nunca executado fora do LAB. Veja [docs/SECURITY.md](docs/SECURITY.md).

## 📄 Licença

MIT © 2026 Ana Caroline Lamas · [cyberhuntlab.com.br](https://cyberhuntlab.com.br)
