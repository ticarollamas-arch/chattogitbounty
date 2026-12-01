<p align="center"><img src="assets/banner.svg" alt="ChatToGitBounty — agente autônomo de bug bounty, ferramentas e GitHub" width="100%"></p>

<h1 align="center">ChatToGitBounty</h1>

<p align="center">
  <b>Agente autônomo de terminal que cria ferramentas, faz bug bounty dentro do escopo e cuida do seu GitHub — rodando na API do Groq.</b><br>
  por <b>Ana Caroline Lamas</b> · CyberHuntLab
</p>

<p align="center">
  <img src="https://img.shields.io/badge/Python-3.10%2B-3776AB?logo=python&logoColor=white" alt="Python 3.10+">
  <img src="https://img.shields.io/badge/LLM-Groq-8B5CF6" alt="Groq">
  <img src="https://img.shields.io/badge/modo-autônomo-C4B5FD" alt="Autônomo">
  <img src="https://img.shields.io/badge/bug_bounty-escopo_primeiro-EF4444" alt="Escopo primeiro">
  <img src="https://img.shields.io/badge/licença-MIT-22D3EE" alt="MIT">
</p>

---

Você escreve duas linhas; ele planeja, escreve o código, roda, testa, corrige, gera README com banner, CSV e imagens, empacota em `.zip` e, se você pedir, publica no GitHub. É um agente de verdade: tem acesso ao seu terminal, aos seus arquivos, à web e à API do GitHub, e trabalha em ciclo **entender → planejar → executar → verificar → relatar** até a tarefa estar pronta.

<p align="center"><img src="assets/terminal.png" alt="Sessão de exemplo no terminal" width="92%"><br><sub>Exemplo ilustrativo de uma sessão.</sub></p>

## ✨ Recursos

| | |
|---|---|
| 🤖 **Agente autônomo** | Loop de ferramentas com plano visível (checklist), chamadas em paralelo, autocorreção de erros e até 160 passos por pedido no modo `/auto`. |
| 🖥️ **Terminal real** | Executa comandos (bash/PowerShell), lembra o `cd`, roda servidores em segundo plano e lê os logs. |
| 📝 **Arquivos** | Lê, cria e edita com diff de confirmação; busca com glob e regex (usa `ripgrep` se tiver). |
| 🐙 **GitHub** | Cria repositório, envia pasta inteira, edita README do perfil, abre release com o `.zip` anexado, e acessa qualquer endpoint REST. |
| 🎨 **Banner no seu layout** | Gera banners SVG/PNG 1200×340 iguais ao do seu perfil: hexágono `>_`, gradiente ciano→roxo→vermelho, selos e terminal decorativo. |
| 📦 **Entrega completa** | README com banner e badges, CSV, imagens, testes, LICENSE e `.zip` sem `.env`, chaves ou `.git`. |
| 🎯 **Bug bounty com escopo** | Arquivo de escopo por projeto; `http_request` só sai para hosts autorizados e respeita o limite de requisições. Relatórios com CVSS, CWE, passos e PoC mínima. |
| 🧠 **Engenharia de prompt** | `/prompt <ideia>` transforma 2 linhas numa especificação completa com critérios de aceite. |
| 🔐 **Permissões** | `ask` (confirma), `auto` (autônomo), `plan` (só leitura). Comandos destrutivos (`rm -rf /`, `git push --force`, `curl … \| sh`…) **sempre** pedem confirmação. |
| 💾 **Memória e sessões** | Compacta o contexto sozinho, salva e retoma conversas, lê `CHATTOGITBOUNTY.md` da pasta como memória do projeto. |
| ⚡ **Groq** | Streaming, retentativa automática em limite de taxa (429), troca de modelo com `/model`. |

## 🚀 Instalação

Requisitos: Python 3.10+ e uma chave gratuita do Groq em <https://console.groq.com/keys>.

**Linux / macOS / WSL / Kali**

```bash
unzip chattogitbounty.zip && cd chattogitbounty
```

```bash
./install.sh
```

**Windows (PowerShell)**

```powershell
cd chattogitbounty; ./install.ps1
```

**Ou com pip direto**

```bash
pip install .
```

Na primeira execução ele pede a `GROQ_API_KEY` (valida na hora) e, opcionalmente, o `GITHUB_TOKEN` (escopos `repo` e `workflow`, crie em <https://github.com/settings/tokens>). Os dois ficam em `~/.chattogitbounty/config.json` com permissão `600`. Variáveis de ambiente `GROQ_API_KEY` e `GITHUB_TOKEN` têm prioridade.

## 🕹️ Uso

```bash
ctgb
```

```bash
ctgb --auto "crie um scanner passivo de subdomínios com crt.sh, README com banner e zip"
```

```bash
ctgb -p "resuma o que este repositório faz" -C ~/projetos/CWE-Cover-2.0
```

Também funcionam os nomes `chattogitbounty` e `chattogitbouty`.

### Exemplos de pedidos

Veja [`examples/pedidos.csv`](examples/pedidos.csv). Alguns:

- `crie uma ferramenta de detecção de CORS mal configurado, com testes, README, banner e zip`
- `adicione o projeto novo na tabela de soluções do meu README do GitHub`
- `publique a pasta ./recon-tool como repositório público e crie a release v1.0 com o zip`
- `escreva o relatório do IDOR em /api/orders/{id} no formato da HackerOne`
- `crie uma landing page do CyberHuntLab e rode localmente`
- `/prompt dashboard de achados de bug bounty com filtro por severidade`

### Comandos

| Comando | O que faz |
|---|---|
| `/auto` · `/ask` · `/plan` | modo autônomo · com confirmação · só leitura |
| `/prompt <ideia>` | gera um prompt profissional completo |
| `/scope add <host>` · `/scope out <host>` · `/scope rm <host>` · `/scope program <nome>` · `/scope rate <n>` · `/scope local` | escopo de bug bounty |
| `/model <nome>` · `/models` | trocar / listar modelos do Groq |
| `/key` · `/github-token` | configurar chaves |
| `/cd <pasta>` | mudar a pasta de trabalho |
| `/compact` · `/clear` | compactar contexto · nova conversa |
| `/sessions` · `/resume [id]` | listar / retomar conversas (`ctgb -r` retoma a última) |
| `/usage` · `/config` · `/banner` | tokens · configuração · banner |
| `!comando` | roda direto no shell |

Termine a linha com `\` para escrever em várias linhas. `Ctrl+C` interrompe a tarefa atual sem perder a conversa.

## 🎯 Bug bounty: escopo primeiro

```bash
cp examples/scope.json .ctgb/scope.json
```

Ou dentro do chat: `/scope local`, `/scope program Google VRP`, `/scope add *.example.com`.

- `http_request` recusa qualquer host fora de `in_scope` ou dentro de `out_of_scope` (suporta `*.dominio`, host exato e faixas CIDR).
- Limite de requisições por segundo configurável (padrão 2/s).
- O agente separa **suspeita → hipótese → achado confirmado** e só escreve relatório com evidência reprodutível.
- Nada de DoS, engenharia social, malware ou acesso a dados de terceiros além do mínimo para provar impacto.

## 🧱 Arquitetura

```mermaid
flowchart LR
  U[Você: 2 linhas] --> C[CLI · REPL roxo]
  C --> A[Agente<br/>loop de ferramentas]
  A <-->|streaming + tool calls| G[(Groq API)]
  A --> P{Permissões<br/>ask · auto · plan}
  P --> T1[Terminal]
  P --> T2[Arquivos]
  P --> T3[Web / http_request]
  P --> T4[GitHub REST]
  P --> T5[Banner · ZIP · PNG]
  T3 --> S[Escopo + rate limit]
  A --> M[Compactação de contexto<br/>sessões salvas]
```

```
chattogitbounty/
├── cli.py          REPL, comandos /barra, setup inicial
├── agent.py        loop LLM ⇄ ferramentas, permissões, compactação, sessões
├── llm.py          cliente Groq: SSE, tool calls, retry 429/5xx
├── prompts.py      prompt do sistema (autonomia, qualidade, GitHub, bug bounty)
├── banner.py       banner do terminal no layout do GitHub
├── scope.py        escopo autorizado e limite de taxa
├── config.py       ~/.chattogitbounty/config.json (600)
└── tools/          files · shell · web · github · artifacts · planning
```

## 🧪 Testes

```bash
pip install -e ".[dev]" && pytest -q
```

Os testes sobem um servidor Groq falso com SSE e verificam o ciclo completo (tool call fragmentado → execução → resposta final), o modo plano somente leitura, o escopo, a detecção de comandos perigosos, o zip sem segredos e o banner.

## ⚠️ Uso ético

Ferramenta para pesquisa de segurança **autorizada**. Teste apenas alvos em escopo de programas de bug bounty ou sistemas com permissão por escrito. No modo `/auto` o agente tem acesso ao seu terminal: use em pastas de projeto, revise o que ele publica e mantenha os tokens com o menor privilégio possível.

## 🗺️ Roadmap

- [ ] Integração MCP para ferramentas externas
- [ ] Modo multiagente (recon, validação de falso positivo, redação de relatório)
- [ ] Exportar relatório direto para HackerOne/Bugcrowd via API
- [ ] Imagens no chat (modelos de visão do Groq)

## 📄 Licença

MIT © 2026 Ana Caroline Lamas · [cyberhuntlab.com.br](https://cyberhuntlab.com.br)
