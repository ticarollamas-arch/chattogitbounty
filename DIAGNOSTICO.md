# Diagnóstico — por que a ChatToGitBounty "está genérica" e não faz bug bounty

Estudo realizado em 2026-12-05 sobre o código real da RC1 (`395b6430`). A
arquitetura de baixo está **intacta e boa** — o problema é que o elo entre o
modelo de IA e as ferramentas foi **desligado** na RC1. O resultado é um chat
comum que responde conselhos genéricos em vez de operar.

## O que a ferramenta TEM (e é bom)

| Componente | Arquivo | Estado |
|---|---|---|
| Registro de 38 ferramentas (leitura, escrita, shell, rede, GitHub, SOC, forense, relatório) | `tools/*.py` | ✅ completo |
| Runner com validação de modo/escopo/timeout/root/confirmação + auditoria | `runner.py` | ✅ completo |
| Escopo autorizado (`.ctgb/scope.json`), wildcards, CIDR, rate limit | `scope.py` | ✅ completo |
| Catálogo de ferramentas Kali com risco (`read/local/active/intrusive`) e `needs_scope` | `catalog.py` | ✅ completo |
| Adapters OpenAI/Gemini/Anthropic **já suportando tool calling** | `providers.py` | ✅ completo |
| 22 especializações (bugbounty, web, api, osint…) com metodologia | `agents.py` | ✅ completo |
| Prompt de sistema com metodologia de segurança | `prompts.py` | ✅ completo (não usado) |

## Os 4 defeitos que travam tudo (comprovados com LLM simulado)

### 1. O modelo nunca recebe o inventário de ferramentas
`agent.py::_call_llm()`:

```python
tools = None  # inventário real acessível pelo comando local /tools
```

Sem schemas, nenhum LLM sabe que `check_scope`, `http_request`,
`run_security_tool` ou `make_report` existem. Não é bug de API — os três
adapters já constroem o payload de ferramentas; a RC1 só passa `None`.

### 2. Mesmo quando o modelo chama uma ferramenta, nada é executado
`agent.py::run()` (comportamento original):

```python
if not calls:
    ...
    break
self.console.print(Text("Chamada de ferramenta não solicitada pela aplicação; não executada.", style=ERR))
self._repair_dangling()
break          # ← aborta a tarefa inteira
```

O método correto (`_execute_calls`) existia no arquivo — era **código morto**.

### 3. Execução dura bloqueada por lista branca
`agent.py::_execute_one()`:

```python
if name not in {"discover_tools"}:
    return "BLOQUEADO: operação não disponível no executor supervisionado desta versão."
```

Só 1 de 38 ferramentas passava; e nem essa era alcançada por causa do defeito 2.

### 4. O prompt de sistema real foi substituído por um aviso genérico
`agent.py::system_message()` ignorava `SYSTEM_PROMPT` e `environment_block` e
injetava um texto de 4 linhas que dizia explicitamente ao modelo:

> "Operações locais são acionadas explicitamente pela pessoa no terminal, **não
> pelo modelo**."

Ou seja: o agente era *instruído a não agir*. Sem metodologia de bug bounty,
sem escopo no contexto, sem especialização (`/agent bugbounty` não entrava no
prompt), sem lista de ferramentas instaladas.

### Defeitos secundários encontrados

| Defeito | Efeito |
|---|---|
| Contexto estourando abortava a sessão (`ContextTooLarge` no meio do loop) | sessões longas de recon morriam; `compact()` era um no-op |
| `_payload_messages()` descartava `tool_calls` e resultados `role="tool"` | o modelo nunca veria o resultado de ferramentas mesmo se fossem executadas |
| `compact_at_tokens` contava o system prompt — com limiar baixo nada funcionava | compactação inútil |
| `allowed_tools` nunca era preenchido | repetição de confirmações idênticas |

## Correções aplicadas (esta entrega)

1. `tools = all_schemas()` em `_call_llm()` — o modelo recebe os 38 schemas.
2. Loop agêntico real: `self._execute_calls(calls)` dentro do `while`, com
   `max_steps`, interrupção e reparo de chamadas pendentes preservados.
3. Lista branca removida; porta de permissões reescrita (`_permission`):
   - risco `read` → liberado;
   - `run_security_tool` usa o risco real do catálogo; `intrusive` sempre confirma;
   - `plan`/`soc` → somente leitura (schemas visíveis, execução negada);
   - `http_request` GET/HEAD/OPTIONS → liberado (escopo + rate limit aplicados
     dentro da própria ferramenta); métodos com efeito seguem o modo;
   - `install_tool` sempre confirma; `run_command` perigoso sempre confirma
     (`is_dangerous`); aprovação vale para a sessão (`allowed_tools`).
4. Prompt de sistema restaurado e reescrito com metodologia de bug bounty
   (escopo primeiro → recon → teste controlado → evidência → relatório),
   bloco de ambiente com modo, escopo, especialização e ferramentas instaladas.
5. `_payload_messages()` envia o histórico completo (com redação de segredos).
6. Compactação real via `COMPACT_PROMPT` quando o contexto estoura — a sessão
   continua em vez de abortar.
7. Testes: `tests/test_agentic.py` (6 novos, ponta a ponta com LLM simulado) +
   `test_core.py` atualizado ao contrato novo. **41/42 passam** (a 1 falha
   restante é de ambiente do sandbox, pré-existente: `test_soc_integrity_e_report`).

## Garantias de segurança preservadas

Nada disso mudou — e é o que torna legítimo reativar o loop:

- Escopo: `http_request` e o runner recusam qualquer alvo fora de
  `scope.json`; `check_scope` antes de agir está no prompt como regra.
- Rate limit por programa (`rate_limit_per_sec`).
- Confirmação humana para intrusivas, instalação, shell perigoso e
  GitHub DELETE; modos `plan`/`soc` são somente leitura.
- Runner recusa ação ativa como root; todo comando passa por auditoria
  (`~/.chattogitbounty/audit.log`) com redação de segredos.
- Segredos são redigidos do payload e das sessões salvas.
