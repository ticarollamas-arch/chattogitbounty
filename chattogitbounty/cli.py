"""Interface de terminal: setup inicial, REPL e comandos /barra."""
from __future__ import annotations

import argparse
import getpass
import os
import sys
from pathlib import Path

from rich.console import Console
from rich.markdown import Markdown
from rich.table import Table
from rich.text import Text

from . import __version__
from .agent import Agent
from .banner import PURPLE, PURPLE_L, render_banner
from .config import APP_DIR, FALLBACK_MODELS, HISTORY_FILE, MODES, Config, mask
from .llm import AuthError, GroqClient, LLMError
from .prompts import PROMPT_ENGINEER

DIM = "#64748B"

HELP = """\
**Converse normalmente** — peça ferramentas, sites, relatórios, mudanças no GitHub. Ela executa.

| Comando | O que faz |
|---|---|
| `/auto` | modo autônomo: executa sem pedir (comandos destrutivos ainda pedem) |
| `/ask` | modo padrão: pede confirmação antes de escrever, executar ou publicar |
| `/plan` | modo plano: só lê e investiga, entrega um plano |
| `/prompt <ideia>` | transforma 2 linhas num prompt completo e profissional |
| `/scope` · `/scope add <host>` · `/scope rm <host>` · `/scope out <host>` · `/scope program <nome>` | escopo de bug bounty |
| `/model [nome]` · `/models` | trocar/listar modelos do Groq |
| `/key` · `/github-token` | configurar chave do Groq / token do GitHub |
| `/cd <pasta>` | mudar a pasta de trabalho |
| `/compact` · `/clear` | compactar contexto · nova conversa |
| `/sessions` · `/resume <id>` | listar e retomar conversas |
| `/usage` | tokens usados nesta sessão |
| `/config` | ver configuração |
| `/banner` | mostrar o banner |
| `/exit` | sair |

Dicas: termine a linha com `\\` para várias linhas · Ctrl+C interrompe a tarefa atual · \
`!comando` roda direto no shell · crie `CHATTOGITBOUNTY.md` na pasta para dar memória de projeto.
"""


def build_console() -> Console:
    return Console(highlight=False, soft_wrap=False)


def first_run(cfg: Config, console: Console, force: bool = False) -> None:
    if cfg.groq_api_key and not force:
        return
    console.print(Text("\nConfiguração inicial", style=f"bold {PURPLE_L}"))
    console.print(Text("Chave do Groq: https://console.groq.com/keys  (fica salva só no seu computador,\n"
                       f"em {APP_DIR}/config.json com permissão 600)", style=DIM))
    while True:
        key = getpass.getpass("  GROQ_API_KEY › ").strip()
        if not key:
            if cfg.groq_api_key:
                break
            console.print(Text("  a chave é obrigatória.", style="red"))
            continue
        try:
            models = GroqClient(key, cfg.model).list_models()
            console.print(Text(f"  ✓ chave válida · {len(models)} modelos disponíveis", style="green"))
            cfg.groq_api_key = key
            if cfg.model not in models:
                cfg.model = next((m for m in FALLBACK_MODELS if m in models), models[0] if models else cfg.model)
            break
        except AuthError:
            console.print(Text("  ✕ chave inválida, tente de novo.", style="red"))
        except Exception as e:  # noqa: BLE001
            console.print(Text(f"  ! não consegui validar ({e}); salvando mesmo assim.", style="yellow"))
            cfg.groq_api_key = key
            break
    if not cfg.github_token:
        console.print(Text("\nToken do GitHub (opcional, para editar seu GitHub/publicar ferramentas).\n"
                           "Crie em https://github.com/settings/tokens — escopos: repo, workflow. "
                           "Enter para pular.", style=DIM))
        gh = getpass.getpass("  GITHUB_TOKEN › ").strip()
        if gh:
            cfg.github_token = gh
    cfg.save()
    console.print(Text("  ✓ configuração salva.\n", style="green"))


def read_input(session, console: Console, mode: str) -> str:
    badge = {"ask": "ask", "auto": "auto ⚡", "plan": "plan 🔍"}[mode]
    if session is not None:
        from prompt_toolkit.formatted_text import HTML
        prompt = HTML(f'<style fg="#8B5CF6"><b>⬡</b></style> <style fg="#64748B">[{badge}]</style> '
                      f'<style fg="#C4B5FD"><b>›</b></style> ')
        lines = [session.prompt(prompt)]
        while lines[-1].endswith("\\"):
            lines[-1] = lines[-1][:-1]
            lines.append(session.prompt(HTML('<style fg="#64748B">  … </style>')))
        return "\n".join(lines)
    console.print(Text(f"⬡ [{badge}] › ", style=PURPLE), end="")
    lines = [input()]
    while lines[-1].endswith("\\"):
        lines[-1] = lines[-1][:-1]
        lines.append(input("  … "))
    return "\n".join(lines)


def make_prompt_session():
    if not sys.stdin.isatty():
        return None
    try:
        from prompt_toolkit import PromptSession
        from prompt_toolkit.completion import WordCompleter
        from prompt_toolkit.history import FileHistory
        APP_DIR.mkdir(parents=True, exist_ok=True)
        words = ["/help", "/auto", "/ask", "/plan", "/prompt", "/scope", "/model", "/models", "/key",
                 "/github-token", "/cd", "/compact", "/clear", "/sessions", "/resume", "/usage",
                 "/config", "/banner", "/exit"]
        return PromptSession(history=FileHistory(str(HISTORY_FILE)),
                             completer=WordCompleter(words, sentence=True))
    except Exception:  # noqa: BLE001
        return None


# ---------------------------------------------------------------------- comandos
def handle_command(line: str, agent: Agent, console: Console) -> bool:
    """Retorna False para sair."""
    cfg = agent.cfg
    parts = line.strip().split(maxsplit=1)
    cmd, arg = parts[0].lower(), (parts[1].strip() if len(parts) > 1 else "")

    if cmd in ("/exit", "/quit", "/sair"):
        return False
    if cmd == "/help":
        console.print(Markdown(HELP))
    elif cmd in ("/auto", "/ask", "/plan"):
        cfg.mode = cmd[1:]
        cfg.save()
        desc = {"auto": "autônomo ⚡ — executa tudo sozinha (destrutivos ainda pedem confirmação)",
                "ask": "padrão — pede confirmação antes de ações com efeito",
                "plan": "plano 🔍 — somente leitura"}[cfg.mode]
        console.print(Text(f"modo: {desc}", style=PURPLE_L))
    elif cmd == "/banner":
        render_banner(console, cfg.model, cfg.mode)
    elif cmd == "/clear":
        agent.messages.clear()
        agent.session_id = Agent(cfg, console, agent.ctx.cwd).session_id
        console.clear()
        render_banner(console, cfg.model, cfg.mode, compact=True)
        console.print(Text("nova conversa.", style=DIM))
    elif cmd == "/compact":
        agent.compact(force=True)
    elif cmd == "/usage":
        u = agent.usage
        console.print(Text(f"requisições: {u['requests']} · entrada: {u['prompt']:,} · saída: "
                           f"{u['completion']:,} tokens · contexto atual ≈ {agent.estimate_tokens():,}",
                           style=PURPLE_L))
    elif cmd == "/config":
        t = Table(show_header=False, border_style=PURPLE)
        for k, v in [("modelo", cfg.model), ("modo", cfg.mode), ("groq", mask(cfg.groq_api_key)),
                     ("github", mask(cfg.github_token)), ("pasta", str(agent.ctx.cwd)),
                     ("temperatura", cfg.temperature), ("máx. passos", cfg.max_steps),
                     ("compactar em", f"{cfg.compact_at_tokens} tokens"), ("config", str(APP_DIR))]:
            t.add_row(k, str(v))
        console.print(t)
    elif cmd == "/key":
        first_run(cfg, console, force=True)
    elif cmd == "/github-token":
        tok = getpass.getpass("  GITHUB_TOKEN › ").strip()
        if tok:
            cfg.github_token = tok
            cfg.save()
            console.print(Text("✓ token do GitHub salvo.", style="green"))
    elif cmd == "/models":
        try:
            models = agent.client.list_models()
            for m in models:
                mark = "●" if m == cfg.model else "○"
                console.print(Text(f"  {mark} {m}", style=PURPLE_L if m == cfg.model else DIM))
        except (LLMError, Exception) as e:  # noqa: BLE001
            console.print(Text(f"✕ {e}", style="red"))
    elif cmd == "/model":
        if not arg:
            console.print(Text(f"modelo atual: {cfg.model}\nsugestões: {', '.join(FALLBACK_MODELS)}",
                               style=PURPLE_L))
        else:
            cfg.model = arg
            cfg.save()
            console.print(Text(f"✓ modelo: {arg}", style="green"))
    elif cmd == "/cd":
        p = agent.ctx.resolve(arg or str(Path.home()))
        if p.is_dir():
            agent.ctx.cwd = agent.cwd = p
            agent.scope.__init__(p)
            console.print(Text(f"pasta: {p}", style=PURPLE_L))
        else:
            console.print(Text(f"✕ {p} não existe", style="red"))
    elif cmd == "/scope":
        scope_cmd(arg, agent, console)
    elif cmd == "/prompt":
        if not arg:
            console.print(Text("uso: /prompt <sua ideia em 1-2 linhas>", style=DIM))
        else:
            with console.status(Text("criando prompt…", style=DIM)):
                try:
                    out = agent.client.complete([{"role": "system", "content": PROMPT_ENGINEER},
                                                 {"role": "user", "content": arg}], 0.4, 6000)
                except LLMError as e:
                    out = f"erro: {e}"
            console.print(Markdown(out))
            agent.messages += [{"role": "user", "content": f"/prompt {arg}"},
                               {"role": "assistant", "content": out}]
            console.print(Text("Diga 'execute esse prompt' para eu construir agora.", style=DIM))
    elif cmd == "/sessions":
        rows = agent.list_sessions()
        if not rows:
            console.print(Text("nenhuma sessão salva.", style=DIM))
        for r in rows:
            console.print(Text(f"  {r['id']}  {r['updated']}  ({r['n']} msgs)  {r['title']}", style=DIM))
    elif cmd == "/resume":
        sid = arg or (agent.list_sessions(1) or [{"id": ""}])[0]["id"]
        if sid and agent.load_session(sid):
            console.print(Text(f"✓ sessão {agent.session_id} retomada ({len(agent.messages)} msgs)", style="green"))
        else:
            console.print(Text("✕ sessão não encontrada", style="red"))
    else:
        console.print(Text(f"comando desconhecido: {cmd} — /help", style="yellow"))
    return True


def scope_cmd(arg: str, agent: Agent, console: Console) -> None:
    sc = agent.scope
    parts = arg.split(maxsplit=1)
    sub = parts[0].lower() if parts else ""
    val = parts[1].strip() if len(parts) > 1 else ""
    if sub in ("add", "out", "rm", "program", "rate", "notes", "local") and sub != "local" and not val:
        console.print(Text("uso: /scope add|out|rm|program|rate|notes <valor>", style=DIM))
        return
    if sub == "local":
        sc.path = agent.ctx.cwd / ".ctgb" / "scope.json"
    elif sub == "add":
        for v in val.replace(",", " ").split():
            if v not in sc.data["in_scope"]:
                sc.data["in_scope"].append(v)
    elif sub == "out":
        for v in val.replace(",", " ").split():
            if v not in sc.data["out_of_scope"]:
                sc.data["out_of_scope"].append(v)
    elif sub == "rm":
        for key in ("in_scope", "out_of_scope"):
            sc.data[key] = [x for x in sc.data[key] if x != val]
    elif sub == "program":
        sc.data["program"] = val
    elif sub == "rate":
        sc.data["rate_limit_per_sec"] = float(val)
    elif sub == "notes":
        sc.data["notes"] = val
    elif sub == "clear":
        sc.data.update({"in_scope": [], "out_of_scope": [], "program": "", "notes": ""})
    if sub:
        sc.save()
    console.print(Text(sc.summary(), style=PURPLE_L))
    if sub == "add":
        console.print(Text("Lembrete: só adicione alvos que o programa autoriza explicitamente.", style=DIM))


# ---------------------------------------------------------------------- main
def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(prog="chattogitbounty",
                                 description="ChatToGitBounty — agente autônomo de bug bounty, "
                                             "ferramentas e GitHub, rodando no Groq.")
    ap.add_argument("prompt", nargs="*", help="pedido direto (modo não interativo com -p)")
    ap.add_argument("-p", "--print", action="store_true", help="executa o pedido e sai")
    ap.add_argument("--auto", action="store_true", help="modo autônomo")
    ap.add_argument("--plan", action="store_true", help="modo plano (só leitura)")
    ap.add_argument("-m", "--model", help="modelo do Groq")
    ap.add_argument("-C", "--cwd", help="pasta de trabalho")
    ap.add_argument("-r", "--resume", nargs="?", const="__last__", help="retoma sessão")
    ap.add_argument("--setup", action="store_true", help="reconfigura chaves")
    ap.add_argument("-v", "--version", action="version", version=f"ChatToGitBounty {__version__}")
    a = ap.parse_args(argv)

    console = build_console()
    cfg = Config.load()
    if a.model:
        cfg.model = a.model
    if a.auto:
        cfg.mode = "auto"
    if a.plan:
        cfg.mode = "plan"
    cwd = Path(a.cwd).expanduser().resolve() if a.cwd else Path.cwd()
    if a.cwd:
        os.chdir(cwd)

    if not a.print:
        render_banner(console, cfg.model, cfg.mode)
    if not cfg.groq_api_key or a.setup:
        if not sys.stdin.isatty():
            console.print(Text("✕ defina GROQ_API_KEY (modo não interativo).", style="red"))
            return 2
        first_run(cfg, console, force=a.setup)

    agent = Agent(cfg, console, cwd)
    if a.resume:
        sid = (agent.list_sessions(1) or [{"id": ""}])[0]["id"] if a.resume == "__last__" else a.resume
        if sid and agent.load_session(sid):
            console.print(Text(f"✓ sessão {agent.session_id} retomada", style="green"))

    initial = " ".join(a.prompt).strip()
    if not initial and not sys.stdin.isatty():
        initial = sys.stdin.read().strip()
    if a.print:
        if not initial:
            console.print(Text("✕ nenhum pedido informado.", style="red"))
            return 2
        agent.run(initial)
        return 0

    console.print(Text(f"pasta: {agent.ctx.cwd}  ·  /help para comandos  ·  /auto para modo autônomo",
                       style=DIM))
    session = make_prompt_session()
    if initial:
        agent.run(initial)
    while True:
        try:
            console.print()
            line = read_input(session, console, cfg.mode).strip()
        except KeyboardInterrupt:
            continue
        except EOFError:
            break
        if not line:
            continue
        if line.startswith("/"):
            try:
                if not handle_command(line, agent, console):
                    break
            except KeyboardInterrupt:
                pass
            continue
        if line.startswith("!"):
            from .tools.shell import run_command
            console.print(Text(run_command(agent.ctx, line[1:]), style=DIM))
            agent.cwd = agent.ctx.cwd
            continue
        console.print()
        agent.run(line)
    console.print(Text("até a próxima, hacker. ⬡", style=PURPLE))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
