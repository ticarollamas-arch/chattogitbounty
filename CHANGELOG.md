# Changelog

## 2.1.0 — Estabilidade, resiliência e leveza

Foco em corrigir a causa dos problemas na arquitetura, não em escondê-los.

### Corrigido
- **Permissão "negado: im".** O `input()` cru reaproveitava sobras de stdin digitadas
  durante a operação (o "s" de "sim" se perdia) e, pior, Enter vazio autorizava ação
  perigosa. Agora a leitura **drena o stdin residual** (`termios.tcflush`) antes de
  perguntar, aceita a resposta inteira (`s/sim/y/yes` e `n/nao/não/no`) via módulo
  `confirm.py`, e **nunca** trata resposta vazia/ambígua como "sim" em ação perigosa.
- **`sudo <ferramenta>: comando não encontrado`.** Firewall (ufw/iptables/nft), serviços
  (systemctl) e afins entraram no catálogo; o agente é instruído a usar `run_security_tool`,
  que **checa a existência** (`shutil.which`) antes de executar e não insiste com sudo.
- **RAM contraditória nos relatórios.** Novo `/diagnose` e a ferramenta `system_diagnose`
  leem CPU/RAM/disco/uptime de `/proc` em Python — **uma fonte por número**, com
  `usada + disponível == total` garantido. Sem estimativa de cabeça.
- **`self.cfg.model` / `active_model`.** Conferido: toda a interface usa `active_model`
  (um modelo por provedor); nenhuma referência antiga restou.

### Adicionado
- **Multi-API Failover Manager.** Cadastre **várias chaves** (3+), de provedores iguais
  ou diferentes, cada uma como uma "conta". A ferramenta começa pela principal e, em erro,
  tenta **outro modelo do mesmo provedor** (`ModelUnavailable`) e depois **outra conta/provedor**,
  preservando o contexto, os resultados e o checkpoint — a tarefa **continua de onde parou**.
  Volta ao provedor principal quando ele fica são. Comandos: `/keys`, `/addkey`, `/removekey`,
  `/priority`, `/autofailover on|off`, `/health` (além de `/providers`, `/models`, `/usage`).
  Segurança: chaves mascaradas, validadas individualmente, nunca enviadas a outro provedor nem
  ao GitHub, preservadas na atualização; aviso ao cadastrar 2ª chave do mesmo provedor (não é
  para burlar cota/termos) e confirmação antes de provedores pagos.
- **Resiliência de API.** Distinção entre **429 temporário** (retenta com backoff +
  jitter, respeitando `Retry-After`) e **cota/créditos esgotados** (`QuotaExceeded`, 402
  ou corpo de quota) — que **abre o circuit breaker** do provedor na sessão em vez de
  reinsistir. Erro transitório coloca o provedor em pausa curta. `Router` nunca entra em
  loop infinito e cai para o próximo provedor configurado.
- **Gerenciador de tokens (`tokens.py`).** Estima tokens, conhece a janela de contexto de
  cada modelo, remove saídas duplicadas e **corta saídas gigantes** de ferramentas. A
  compactação **não roda repetidamente quando não reduz** o tamanho.
- **Checkpoints de tarefa (`checkpoints.py`).** Cada tarefa é salva em JSON (objetivo,
  ferramentas usadas, estado) a cada passo; se um provedor cair no meio, o progresso não
  se perde. Novos comandos **`/tasks`**, **`/history`** e **`/diagnose`** (os demais
  comandos foram preservados).
- **Auditoria** de cada execução/decisão, com segredos redigidos (já em 2.0, reforçada).

### Instalação
- `install.sh` detecta Kali, usa **ambiente virtual** (resolve `externally-managed-environment`),
  **faz backup** do `config.json` (suas chaves são preservadas), guarda o venv anterior e
  faz **rollback** automático se a instalação falhar.

### Testes
- `tests/test_v21.py` (sem rede): 429 temporário vs cota, 413, 400 tool-use-failed, 400
  contexto, internet indisponível, circuit breaker, orçamento/corte de tokens, timeout de
  comando, ferramenta ausente, diagnóstico coerente, sim/não e checkpoints.
- Mantidos `tests/test_v2.py` e `tests/test_core.py`.

### Limitações conhecidas
- Sem chave de API não há inteligência (por design, para 4 GB).
- As ferramentas de segurança (nmap, nuclei, volatility…) precisam estar instaladas no
  seu Kali; o agente as descobre e sugere instalar o que faltar.
- `install.sh` precisa de rede para baixar as dependências do venv.

## 2.0.0 — Kali Security Agent
Reescrita multi-provedor (Groq/Gemini/OpenAI/Anthropic/DeepSeek/OpenRouter), descoberta de
ferramentas do Kali, 22 especializações, modos plan/ask/auto/soc/lab, SOC/wireless/forense
e relatórios técnicos.

## 1.x
Agente de terminal para bug bounty, criação de ferramentas e GitHub (Groq).
