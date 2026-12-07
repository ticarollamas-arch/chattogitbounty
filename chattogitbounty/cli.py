"""Interface de terminal da ChatToGitBounty 2.0: setup, REPL e comandos /barra."""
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

from . import __version__, agents, bounty_mode
import json
from .config import atomic_json
from .agent import Agent
from .banner import PURPLE, PURPLE_L, render_banner
from .config import APP_DIR, CASES_DIR, MODES, Config, mask
from .providers import PROVIDER_META, AuthError, LLMError, Provider
from .prompts import PROMPT_ENGINEER

DIM = "#64748B"

HELP = """\
**CyberHuntLab RC1** — análise profissional por API e operações locais explícitas.

| Comando | O que faz |
|---|---|
| `/plan` `/ask` `/auto` `/soc` `/lab` | modo: análise · aprovação · autônomo · defensivo · laboratório |
| `/agent <área>` | ativa uma especialização (ex.: `/agent bugbounty`, `/agent forensics`) |
| `/bounty` | Agente de Bounty: alvo → autorização → escopo → revisão → investigação isolada |
| `/bounty status` · `ask` · `pause` · `resume` · `cancel` · `report` | controle humano da investigação |
| `/tools [categoria]` | ferramentas do catálogo e quais estão instaladas |
| `/providers` · `/provider <nome>` | lista provedores de IA · escolhe o ativo |
| `/models` · `/model <nome>` | modelos do provedor ativo · troca o modelo |
| `/key` · `/github-token` | chave do provedor ativo · token do GitHub |
| `/wireless` | diagnóstico wireless (redes próprias) |
| `/soc` | panorama de monitoramento defensivo |
| `/forensics <arquivo>` · `/malware <arquivo>` | info forense · triagem estática |
| `/scope` · `/scope add <host>` · `/scope out <host>` · `/scope program <nome>` | escopo autorizado |
| `/report` | lista os casos/relatórios gerados |
| `/status` | consumo de recursos e tokens |
| `/stop` | interrompe a tarefa atual (igual a Ctrl+C) |
| `/cd <pasta>` · `/compact` · `/clear` | pasta · compacta contexto · nova conversa |
| `/sessions` · `/resume [id]` · `/usage` · `/config` · `/banner` · `/exit` | utilidades |

Novos: `/keys`, `/addkey`, `/removekey`, `/enablekey`, `/disablekey`, `/health`, `/api-status`, `/diagnose`, `/scope-import`, `/scope-check`, `/tasks`, `/history`, `/budget`, `/version`, `/dfir`, `/appsec`.

Dicas: `/paste` e `/fim` para textos extensos · termine com `\\` para várias linhas · Ctrl+C interrompe.
"""


def build_console() -> Console:
    return Console(highlight=False, soft_wrap=False)


# ---------------------------------------------------------------- setup inicial
def first_run(cfg: Config, console: Console, force: bool = False) -> None:
    if cfg.configured_providers() and not force:
        return
    console.print(Text("\nConfiguração inicial — provedor de IA", style=f"bold {PURPLE_L}"))
    console.print(Text("Só modelos remotos por API (nada roda no seu PC). Escolha um provedor:", style=DIM))
    nomes = list(PROVIDER_META)
    for i, n in enumerate(nomes, 1):
        console.print(Text(f"  {i}. {PROVIDER_META[n]['label']}  ({PROVIDER_META[n]['keys_url']})", style=DIM))
    try:
        sel = input(f"  provedor [1-{len(nomes)}, Enter=1] › ").strip()
    except EOFError:
        sel = ""
    name = nomes[int(sel) - 1] if sel.isdigit() and 1 <= int(sel) <= len(nomes) else "groq"
    cfg.active_provider = name
    console.print(Text(f"Chave de {PROVIDER_META[name]['label']} "
                       f"(salva só no seu PC, em {APP_DIR}/config.json com permissão 600)", style=DIM))
    while True:
        key = getpass.getpass(f"  {PROVIDER_META[name]['env']} › ").strip()
        if not key:
            if cfg.provider_key(name):
                break
            console.print(Text("  a chave é obrigatória.", style="red"))
            continue
        cfg.providers.setdefault(name, {})["api_key"] = key
        cfg.providers[name]["enabled"] = True
        try:
            models = Provider(name, key).list_models()
            console.print(Text(f"  ✓ chave válida · {len(models)} modelos disponíveis", style="green"))
            if cfg.provider_model(name) not in models and models:
                cfg.providers[name]["model"] = _pick_model(name, models)
            break
        except AuthError:
            console.print(Text("  ✕ chave inválida, tente de novo.", style="red"))
        except Exception as e:  # noqa: BLE001
            console.print(Text(f"  ! não validei agora ({type(e).__name__}); salvando mesmo assim.", style="yellow"))
            break
    if not cfg.github_token:
        console.print(Text("\nToken do GitHub (opcional — publicar/editar repositórios). Enter para pular.",
                           style=DIM))
        gh = getpass.getpass("  GITHUB_TOKEN › ").strip()
        if gh:
            cfg.github_token = gh
    cfg.save()
    console.print(Text("  ✓ configuração salva.\n", style="green"))


def _pick_model(name: str, models: list[str]) -> str:
    default = PROVIDER_META[name]["default_model"]
    if default in models:
        return default
    return models[0]


def read_input(session, console: Console, mode: str) -> str:
    badge = {"ask": "ask", "auto": "auto ⚡", "plan": "plan 🔍", "soc": "soc 🛡", "lab": "lab 🧪"}.get(mode, mode)
    if session is not None:
        from prompt_toolkit.formatted_text import HTML
        p = HTML(f'<style fg="#8B5CF6"><b>⬡</b></style> <style fg="#64748B">[{badge}]</style> '
                 f'<style fg="#C4B5FD"><b>›</b></style> ')
        lines = [session.prompt(p)]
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
        from prompt_toolkit.history import InMemoryHistory
        APP_DIR.mkdir(parents=True, exist_ok=True)
        words = ["/help", "/plan", "/ask", "/auto", "/soc", "/lab", "/agent", "/tools", "/providers",
                 "/provider", "/models", "/model", "/key", "/github-token", "/wireless", "/soc",
                 "/forensics", "/malware", "/scope", "/report", "/status", "/stop", "/cd", "/compact",
                 "/clear", "/sessions", "/resume", "/usage", "/config", "/banner", "/exit",
                 "/bounty", "/bounty status", "/bounty ask", "/bounty pause", "/bounty resume",
                 "/bounty cancel", "/bounty report", "/bounty findings", "/bounty evidence",
                 "/bounty sessions"]
        words += [f"/agent {k}" for k in agents.names()]
        return PromptSession(history=InMemoryHistory(),
                             completer=WordCompleter(words, sentence=True))
    except Exception:  # noqa: BLE001
        return None


# ---------------------------------------------------------------- comandos
def handle_command(line: str, agent: Agent, console: Console) -> bool:
    cfg = agent.cfg
    parts = line.strip().split(maxsplit=1)
    cmd, arg = parts[0].lower(), (parts[1].strip() if len(parts) > 1 else "")

    if cmd in ("/exit", "/quit", "/sair"):
        return False
    if cmd == "/version":
        console.print(Text(__version__))
    elif cmd in ("/keys", "/providers"):
        for name, p in cfg.providers.items():
            recognized = name.split("#", 1)[0] in PROVIDER_META
            if not p.get("api_key") and cmd == "/keys":
                continue
            status = "desativada" if not p.get("enabled", True) else "cadastrada; não validada" if p.get("api_key") else "sem chave"
            console.print(Text(f"{name}: {status}; {'reconhecida' if recognized else 'desconhecida'}"))
    elif cmd in ("/addkey", "/removekey", "/enablekey", "/disablekey"):
        name = arg or cfg.active_provider
        if cmd == "/addkey" and name.split("#", 1)[0] in PROVIDER_META:
            key = getpass.getpass("Chave (oculta): ").strip()
            if not key:
                return True
            cfg.providers.setdefault(name, {}).update(api_key=key, enabled=True)
        elif name in cfg.providers:
            if cmd == "/removekey":
                if not agent._confirm("Remover credencial?", name):
                    return True
                cfg.providers[name]["api_key"] = ""
                cfg.providers[name].pop("key", None)
                cfg.providers[name]["enabled"] = False
            elif cmd in ("/enablekey", "/disablekey"):
                cfg.providers[name]["enabled"] = cmd == "/enablekey"
            else:
                return True
        else:
            console.print(Text("Conta desconhecida.")); return True
        cfg.save(); agent.refresh_clients()
        console.print(Text("Configuração salva; conectividade não verificada."))
    elif cmd in ("/health", "/api-status"):
        if not agent.client:
            console.print(Text("Nenhuma conta disponível para uso."))
        else:
            try:
                models = agent.client.list_models()
                console.print(Text(f"{agent.client.account_id}: catálogo consultado; {len(models)} modelos. Inferência não testada."))
            except Exception as exc:
                console.print(Text(f"Consulta falhou: {exc if isinstance(exc, LLMError) else type(exc).__name__}"))
    elif cmd == "/budget":
        if arg in ("free", "normal"):
            if arg == "normal" and not agent._confirm("Permitir API possivelmente paga?", "Consulte os preços da sua conta."):
                return True
            cfg.free_only = arg == "free"; cfg.save(); agent.refresh_clients()
        console.print(Text("FREE ONLY: bloqueado até verificação de gratuidade" if cfg.free_only else "NORMAL: confira preços e cotas da conta escolhida"))
    elif cmd in ("/dfir", "/appsec"):
        cfg.mode = cmd[1:]; cfg.save(); console.print(Text(f"Modo {cfg.mode.upper()}"))
    elif cmd == "/scope-check":
        ok, why = agent.scope.check(arg); console.print(Text(why, style="green" if ok else "yellow"))
    elif cmd == "/scope-import":
        try:
            data = json.loads(Path(arg).expanduser().read_text("utf-8"))
            if not isinstance(data, dict) or not isinstance(data.get("in_scope"), list) or any(not isinstance(data.get(k, []), list) or any(not isinstance(x, str) for x in data.get(k, [])) for k in ("in_scope", "out_of_scope")):
                raise ValueError()
            if agent._confirm("Importar escopo declarado?", "Revise as regras originais. A importação não comprova autorização."):
                atomic_json(agent.scope.path, data); agent.scope.load()
                console.print(Text(agent.scope.summary()))
        except (OSError, ValueError):
            console.print(Text("JSON de escopo inválido; original preservado."))
    elif cmd in ("/tasks", "/history"):
        for row in agent.list_sessions():
            console.print(Text(f"{row['id']} | {row['updated']} | {row.get('state', 'não registrado')}"))
    elif cmd == "/diagnose":
        console.print(Text(f"Versão: {__version__} | Python: {sys.version.split()[0]} | pacote: {Path(__file__).parent} | conta: {agent.client.account_id if agent.client else 'nenhuma'}"))
        _status(agent, console)
    elif cmd == "/help":
        console.print(Markdown(HELP))
    elif cmd in ("/plan", "/ask", "/auto", "/soc", "/lab"):
        cfg.mode = cmd[1:]
        cfg.save()
        desc = {"plan": "plano 🔍 — só análise/leitura", "ask": "padrão — pede confirmação",
                "auto": "autônomo ⚡ — executa o permitido no escopo",
                "soc": "SOC 🛡 — monitoramento defensivo (só leitura)",
                "lab": "laboratório 🧪 — alvos privados/isolados"}[cfg.mode]
        console.print(Text(f"modo: {desc}", style=PURPLE_L))
        if cmd == "/soc":
            _run_builtin(agent, console, "soc")
    elif cmd == "/bounty":
        bounty_mode.command(arg, agent, console)
    elif cmd == "/agent":
        if not arg:
            console.print(Text("especializações: " + ", ".join(agents.names()), style=PURPLE_L))
        else:
            s = agents.get(arg.split()[0])
            if not s:
                console.print(Text("especialização inválida. /agent para a lista.", style="yellow"))
            else:
                cfg.especializacao = s.key
                cfg.mode = s.mode
                cfg.save()
                console.print(Text(f"✓ {s.label} · modo {s.mode.upper()}\n{s.desc}", style=PURPLE_L))
    elif cmd == "/tools":
        _show_tools(console, arg)
    elif cmd == "/provider":
        if arg and arg.split("#", 1)[0] in PROVIDER_META and (arg in cfg.providers or arg in PROVIDER_META):
            if arg not in cfg.configured_providers():
                console.print(Text("Conta indisponível ou desativada; escolha uma conta habilitada.")); return True
            cfg.active_provider = arg
            cfg.save()
            agent.refresh_clients()
            console.print(Text(f"✓ provedor ativo: {arg}", style="green"))
        else:
            console.print(Text("uso: /provider <" + "|".join(PROVIDER_META) + ">", style=DIM))
    elif cmd == "/models":
        _list_models(agent, console)
    elif cmd == "/model":
        if not arg:
            console.print(Text(f"modelo atual: {agent.client.model if agent.client else cfg.active_model}", style=PURPLE_L))
        else:
            account = agent.client.account_id if agent.client else cfg.active_provider
            cfg.providers.setdefault(account, {})["model"] = arg
            cfg.save()
            agent.refresh_clients()
            console.print(Text(f"✓ modelo: {arg}", style="green"))
    elif cmd == "/key":
        _set_key(cfg, console, agent)
    elif cmd == "/github-token":
        tok = getpass.getpass("  GITHUB_TOKEN › ").strip()
        if tok:
            cfg.github_token = tok
            cfg.save()
            console.print(Text("✓ token do GitHub salvo.", style="green"))
    elif cmd == "/wireless":
        _run_builtin(agent, console, "wireless")
    elif cmd in ("/forensics", "/malware"):
        if not arg:
            console.print(Text(f"uso: {cmd} <caminho do arquivo>", style=DIM))
        else:
            from . import forensics
            fn = forensics.file_info if cmd == "/forensics" else forensics.triage
            console.print(Text(fn(arg), style=DIM))
    elif cmd == "/scope":
        scope_cmd(arg, agent, console)
    elif cmd == "/report":
        _list_cases(console)
    elif cmd == "/status":
        _status(agent, console)
    elif cmd == "/stop":
        inv = getattr(agent, "investigation", None)
        if inv is not None and inv.session.state in ("executando", "pausada", "pronta"):
            inv.control.cancel()
            inv.session.set_state("cancelada")
            console.print(Text("investigação cancelada; relatórios parciais preservados.", style="yellow"))
        else:
            console.print(Text("nada rodando agora (durante uma tarefa, use Ctrl+C).", style=DIM))
    elif cmd == "/prompt":
        _prompt_engineer(agent, console, arg)
    elif cmd == "/banner":
        render_banner(console, cfg.active_model, cfg.mode)
    elif cmd == "/clear":
        if getattr(agent, "investigation", None) is not None:
            console.print(Text("investigação destacada desta conversa; use /bounty use <sessão> "
                               "para retomá-la.", style=DIM))
            agent.investigation = None
        agent.save_session()
        agent.messages.clear()
        agent.task_state = "pendente"
        agent.usage = {"prompt": 0, "completion": 0, "requests": 0}
        agent.session_id = Agent(cfg, console, agent.ctx.cwd).session_id
        console.clear()
        render_banner(console, cfg.active_model, cfg.mode, compact=True)
        console.print(Text("nova conversa.", style=DIM))
    elif cmd == "/compact":
        agent.compact(force=True)
    elif cmd == "/usage":
        u = agent.usage
        console.print(Text(f"requisições: {u['requests']} · entrada: {u['prompt']:,} · saída: "
                           f"{u['completion']:,} tokens · contexto ≈ {agent.estimate_tokens():,}",
                           style=PURPLE_L))
    elif cmd == "/config":
        _show_config(cfg, agent, console)
    elif cmd == "/cd":
        p = agent.ctx.resolve(arg or str(Path.home()))
        if p.is_dir():
            agent.ctx.cwd = agent.cwd = p
            agent.scope.__init__(p)
            console.print(Text(f"pasta: {p}", style=PURPLE_L))
        else:
            console.print(Text(f"✕ {p} não existe", style="red"))
    elif cmd == "/sessions":
        rows = agent.list_sessions()
        for r in rows or []:
            console.print(Text(f"  {r['id']}  {r['updated']}  ({r['n']} msgs)  {r['title']}", style=DIM))
        if not rows:
            console.print(Text("nenhuma sessão salva.", style=DIM))
    elif cmd == "/resume":
        sid = arg or (agent.list_sessions(1) or [{"id": ""}])[0]["id"]
        if sid and agent.load_session(sid):
            console.print(Text(f"✓ sessão {agent.session_id} retomada ({len(agent.messages)} msgs)", style="green"))
        else:
            console.print(Text("✕ sessão não encontrada", style="red"))
    else:
        console.print(Text(f"comando desconhecido: {cmd} — /help", style="yellow"))
    return True


# ---------------------------------------------------------------- auxiliares de comando
def _run_builtin(agent: Agent, console: Console, kind: str) -> None:
    from . import soc, wireless
    with console.status(Text("coletando…", style=DIM)):
        out = soc.overview() if kind == "soc" else wireless.diagnose()
    console.print(Markdown(out))


def _show_tools(console: Console, category: str) -> None:
    from . import catalog, discovery
    if not category:
        t = Table(title="Ferramentas (instaladas/total)", border_style=PURPLE)
        t.add_column("Categoria"); t.add_column("Inst.", justify="right")
        for cat, v in discovery.summary().items():
            t.add_row(cat, f"{v[0]}/{v[1]}")
        console.print(t)
        console.print(Text("use /tools <categoria> para detalhar: " + ", ".join(catalog.CATEGORIES), style=DIM))
        return
    found = discovery.discover(category if category in catalog.CATEGORIES else None)
    t = Table(border_style=PURPLE)
    t.add_column("Ferramenta"); t.add_column("Status"); t.add_column("Versão"); t.add_column("Descrição")
    for f in found:
        st = Text("● instalada", style="green") if f.installed else Text(f"○ {f.install}", style=DIM)
        t.add_row(f.name, st, f.version or "-", f.desc)
    console.print(t)


def _show_providers(cfg: Config, console: Console) -> None:
    t = Table(title="Provedores de IA", border_style=PURPLE)
    t.add_column(""); t.add_column("Provedor"); t.add_column("Chave"); t.add_column("Modelo")
    for name, meta in PROVIDER_META.items():
        mark = "●" if name == cfg.active_provider else ("•" if cfg.provider_key(name) else "○")
        t.add_row(mark, meta["label"], mask(cfg.provider_key(name)), cfg.provider_model(name))
    console.print(t)
    console.print(Text("● ativo · • configurado · ○ sem chave. Troque com /provider <nome> e /key.", style=DIM))


def _list_models(agent: Agent, console: Console) -> None:
    try:
        models = (agent.client.list_models() if agent.client else [])
    except (LLMError, Exception) as e:  # noqa: BLE001
        console.print(Text(f"✕ {e if isinstance(e, LLMError) else type(e).__name__}", style="red")); return
    cur = agent.client.model if agent.client else agent.cfg.active_model
    for m in models:
        console.print(Text(f"  {'●' if m == cur else '○'} {m}", style=PURPLE_L if m == cur else DIM))
    if not models:
        console.print(Text("(sem modelos — confira a chave do provedor ativo)", style=DIM))


def _set_key(cfg: Config, console: Console, agent: Agent) -> None:
    name = cfg.active_provider
    base = name.split("#", 1)[0]
    key = getpass.getpass(f"  chave de {PROVIDER_META[base]['label']} ({PROVIDER_META[base]['env']}) › ").strip()
    if not key:
        return
    cfg.providers.setdefault(name, {})["api_key"] = key
    cfg.providers[name]["enabled"] = True
    cfg.save()
    agent.refresh_clients()
    console.print(Text("✓ chave salva.", style="green"))


def _list_cases(console: Console) -> None:
    if not CASES_DIR.exists():
        console.print(Text("nenhum relatório gerado ainda.", style=DIM)); return
    for d in sorted(CASES_DIR.iterdir(), reverse=True)[:20]:
        rep = d / "relatorio.md"
        console.print(Text(f"  {d.name}  {'· relatorio.md' if rep.exists() else ''}", style=DIM))


def _status(agent: Agent, console: Console) -> None:
    import shutil
    load = os.getloadavg() if hasattr(os, "getloadavg") else (0, 0, 0)
    mem = ""
    try:
        info = {}
        for ln in Path("/proc/meminfo").read_text().splitlines():
            k, _, v = ln.partition(":")
            info[k] = v.strip()
        mem = f"RAM livre: {info.get('MemAvailable', '?')} / total {info.get('MemTotal', '?')}"
    except OSError:
        pass
    du = shutil.disk_usage(str(Path.home()))
    u = agent.usage
    console.print(Text(
        f"carga: {load[0]:.2f} · {mem} · disco livre: {du.free // (1024**3)} GB\n"
        f"IA: {agent.client.account_id if agent.client else 'nenhuma'}/{agent.client.model if agent.client else '-'} · modo {agent.cfg.mode} · "
        f"tokens {u['prompt']+u['completion']:,}", style=PURPLE_L))


def _prompt_engineer(agent: Agent, console: Console, arg: str) -> None:
    if not arg:
        console.print(Text("uso: /prompt <sua ideia>", style=DIM)); return
    with console.status(Text("criando prompt…", style=DIM)):
        try:
            out = agent.client.complete([{"role": "system", "content": PROMPT_ENGINEER},
                                         {"role": "user", "content": arg}], 0.4, 6000)
        except (LLMError, AttributeError) as e:
            out = f"erro: {e}"
    console.print(Markdown(out))


def _show_config(cfg: Config, agent: Agent, console: Console) -> None:
    t = Table(show_header=False, border_style=PURPLE)
    for k, v in [("provedor", cfg.active_provider), ("modelo", cfg.active_model), ("modo", cfg.mode),
                 ("especialização", cfg.especializacao or "geral"), ("github", mask(cfg.github_token)),
                 ("pasta", str(agent.ctx.cwd)), ("máx. passos", cfg.max_steps),
                 ("instalar ferramentas", cfg.allow_install), ("config", str(APP_DIR))]:
        t.add_row(k, str(v))
    console.print(t)


def scope_cmd(arg: str, agent: Agent, console: Console) -> None:
    sc = agent.scope
    parts = arg.split(maxsplit=1)
    sub = parts[0].lower() if parts else ""
    val = parts[1].strip() if len(parts) > 1 else ""
    sc.load()
    if sub in ("add", "out", "rm", "program", "rate", "notes") and not val:
        console.print(Text("uso: /scope add|out|rm|program|rate|notes <valor>", style=DIM)); return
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
    if sub == "local":
        sc.load()
    elif sub in ("add", "out", "rm", "program", "rate", "notes", "clear"):
        sc.save()
    console.print(Text(sc.summary(), style=PURPLE_L))
    if sub == "add":
        console.print(Text("Lembrete: só adicione alvos que o programa autoriza explicitamente.", style=DIM))


# ---------------------------------------------------------------- main
def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(prog="chattogitbounty",
                                 description="CyberHuntLab — ChatToGitBounty 3.0 RC1")
    ap.add_argument("prompt", nargs="*", help="pedido direto (com -p, modo não interativo)")
    ap.add_argument("-p", "--print", action="store_true", help="executa o pedido e sai")
    ap.add_argument("--plan", action="store_true"); ap.add_argument("--auto", action="store_true")
    ap.add_argument("--soc", action="store_true"); ap.add_argument("--lab", action="store_true")
    ap.add_argument("--bounty", action="store_true",
                    help="inicia o Agente de Bounty (alvo, autorização, escopo, revisão)")
    ap.add_argument("-a", "--agent", help="especialização inicial")
    ap.add_argument("--provider", help="provedor de IA ativo")
    ap.add_argument("-m", "--model", help="modelo")
    ap.add_argument("-C", "--cwd", help="pasta de trabalho")
    ap.add_argument("-r", "--resume", nargs="?", const="__last__", help="retoma sessão")
    ap.add_argument("--setup", action="store_true", help="reconfigura provedores")
    ap.add_argument("-v", "--version", action="version", version=f"ChatToGitBounty {__version__}")
    a = ap.parse_args(argv)

    console = build_console()
    try:
        cfg = Config.load()
    except (ValueError, TypeError):
        console.print(Text("Configuração inválida; arquivo original não foi alterado.", style="red")); return 2
    if a.provider and a.provider.split("#", 1)[0] in PROVIDER_META:
        cfg.active_provider = a.provider
    if a.model:
        cfg.providers.setdefault(cfg.active_provider, {})["model"] = a.model
    for flag, mode in (("plan", "plan"), ("auto", "auto"), ("soc", "soc"), ("lab", "lab")):
        if getattr(a, flag):
            cfg.mode = mode
    if a.agent and agents.get(a.agent):
        cfg.especializacao = agents.get(a.agent).key
    cwd = Path(a.cwd).expanduser().resolve() if a.cwd else Path.cwd()
    if a.cwd:
        os.chdir(cwd)

    if not a.print:
        render_banner(console, cfg.active_model, cfg.mode)
    if a.setup and sys.stdin.isatty():
        first_run(cfg, console, force=True)
    elif not cfg.configured_providers():
        console.print(Text("Nenhuma conta disponível; use /keys e /addkey. Comandos locais continuam disponíveis.", style="yellow"))

    agent = Agent(cfg, console, cwd)
    if a.resume:
        sid = (agent.list_sessions(1) or [{"id": ""}])[0]["id"] if a.resume == "__last__" else a.resume
        if sid and agent.load_session(sid):
            console.print(Text(f"✓ sessão {agent.session_id} retomada", style="green"))

    initial = " ".join(a.prompt).strip()
    if a.print and not initial and not sys.stdin.isatty():
        initial = sys.stdin.read().strip()
    if a.print:
        if not initial:
            console.print(Text("✕ nenhum pedido informado.", style="red")); return 2
        agent.run(initial)
        return 0 if agent.task_state == "concluída" else 1

    console.print(Text(f"pasta: {agent.ctx.cwd}  ·  /help para comandos  ·  modo {cfg.mode.upper()}",
                       style=DIM))
    session = make_prompt_session()
    if a.bounty:
        if not sys.stdin.isatty():
            console.print(Text("--bounty exige terminal interativo (alvo, autorização e escopo "
                               "precisam de resposta humana).", style="yellow"))
        else:
            bounty_mode.start(agent, console)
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
        if line == "/paste":
            console.print(Text("Cole o texto; /fim envia, /cancel descarta."))
            lines = []
            try:
                while True:
                    part = input()
                    if part == "/cancel":
                        lines = []; break
                    if part == "/fim":
                        break
                    lines.append(part)
            except (EOFError, KeyboardInterrupt):
                lines = []
            if lines:
                agent.run("\n".join(lines))
            continue
        if line.startswith("/"):
            try:
                if not handle_command(line, agent, console):
                    break
            except KeyboardInterrupt:
                pass
            except (ValueError, OSError, LLMError) as exc:
                console.print(Text(f"Comando não concluído: {type(exc).__name__}", style="red"))
            continue
        if line.startswith("!"):
            console.print(Text("Execução shell arbitrária indisponível nesta versão. Use seu terminal diretamente.")); continue
        inv = getattr(agent, "investigation", None)
        if inv is not None and bounty_mode.is_question(line):
            console.print(Text(inv.interrogate(line)["answer"]))
            continue
        console.print()
        agent.run(line)
    console.print(Text("até a próxima, hacker. ⬡", style=PURPLE))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
