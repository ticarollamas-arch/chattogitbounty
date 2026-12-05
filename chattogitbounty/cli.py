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

from . import __version__, agents
from .agent import Agent
from .banner import PURPLE, PURPLE_L, render_banner
from .config import APP_DIR, CASES_DIR, MODES, Config, mask
from .providers import PROVIDER_META, AuthError, LLMError, Provider
from .prompts import PROMPT_ENGINEER

DIM = "#64748B"

HELP = """\
**Fale em português** — peça recon, scan, análise, defesa, relatório. Ela descobre a \
ferramenta certa do Kali e executa dentro do modo e do escopo.

| Comando | O que faz |
|---|---|
| `/plan` `/ask` `/auto` `/soc` `/lab` | modo: análise · aprovação · autônomo · defensivo · laboratório |
| `/agent <área>` | ativa uma especialização (ex.: `/agent bugbounty`, `/agent forensics`) |
| `/tools [categoria]` | ferramentas do catálogo e quais estão instaladas |
| `/providers` · `/provider <nome>` | lista provedores de IA · escolhe o ativo |
| `/keys` · `/addkey` · `/removekey <id>` | múltiplas chaves (failover) · cadastrar · remover |
| `/priority <ids>` · `/autofailover on/off` · `/health` | ordem de preferência · alternância automática · testar provedores |
| `/models` · `/model <nome>` | modelos do provedor ativo · troca o modelo |
| `/key` · `/github-token` | chave do provedor ativo · token do GitHub |
| `/wireless` | diagnóstico wireless (redes próprias) |
| `/soc` | panorama de monitoramento defensivo |
| `/forensics <arquivo>` · `/malware <arquivo>` | info forense · triagem estática |
| `/scope` · `/scope add <host>` · `/scope out <host>` · `/scope program <nome>` | escopo autorizado |
| `/report` | lista os casos/relatórios gerados |
| `/diagnose` | diagnóstico determinístico do sistema (CPU/RAM/disco) |
| `/tasks` · `/history` | tarefas salvas (checkpoints) · histórico de auditoria |
| `/status` | consumo de recursos e tokens |
| `/stop` | interrompe a tarefa atual (igual a Ctrl+C) |
| `/cd <pasta>` · `/compact` · `/clear` | pasta · compacta contexto · nova conversa |
| `/sessions` · `/resume [id]` · `/usage` · `/config` · `/banner` · `/exit` | utilidades |

Dicas: `!comando` roda no shell · termine com `\\` para várias linhas · Ctrl+C interrompe.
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
            console.print(Text(f"  ! não validei agora ({e}); salvando mesmo assim.", style="yellow"))
            break
    if not cfg.github_token:
        console.print(Text("\nToken do GitHub (opcional — publicar/editar repositórios). Enter para pular.",
                           style=DIM))
        gh = getpass.getpass("  GITHUB_TOKEN › ").strip()
        if gh:
            cfg.github_token = gh
    cfg._sync_accounts()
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
        from prompt_toolkit.history import FileHistory
        APP_DIR.mkdir(parents=True, exist_ok=True)
        words = ["/help", "/plan", "/ask", "/auto", "/soc", "/lab", "/agent", "/tools", "/providers",
                 "/provider", "/models", "/model", "/key", "/keys", "/addkey", "/removekey",
                 "/priority", "/autofailover", "/health", "/github-token", "/wireless", "/soc",
                 "/forensics", "/malware", "/scope", "/report", "/diagnose", "/tasks", "/history", "/status", "/stop", "/cd", "/compact",
                 "/clear", "/sessions", "/resume", "/usage", "/config", "/banner", "/exit"]
        words += [f"/agent {k}" for k in agents.names()]
        return PromptSession(history=FileHistory(str(APP_DIR / "history.txt")),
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
    if cmd == "/help":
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
    elif cmd == "/providers":
        _show_providers(cfg, console)
    elif cmd == "/provider":
        if cfg.active_provider != arg and arg in PROVIDER_META:
            cfg.active_provider = arg
            cfg.save()
            agent.refresh_clients()
            console.print(Text(f"✓ provedor ativo: {PROVIDER_META[arg]['label']}", style="green"))
        else:
            console.print(Text("uso: /provider <" + "|".join(PROVIDER_META) + ">", style=DIM))
    elif cmd == "/keys":
        _show_keys(cfg, agent, console)
    elif cmd == "/addkey":
        _add_key(cfg, agent, console, arg)
    elif cmd == "/removekey":
        if cfg.remove_key(arg.strip()):
            cfg.save(); agent.refresh_clients()
            console.print(Text(f"✓ conta {arg.strip()} removida.", style="green"))
        else:
            console.print(Text("conta não encontrada. Use /keys para ver os ids.", style="yellow"))
    elif cmd == "/priority":
        if not arg:
            console.print(Text("uso: /priority groq#1 gemini#1 …  (ordem de preferência)", style=DIM))
        else:
            cfg.set_priority(arg.replace(",", " ").split()); cfg.save(); agent.refresh_clients()
            console.print(Text("✓ prioridade: " + " › ".join(cfg.key_priority), style="green"))
    elif cmd == "/autofailover":
        v = arg.strip().lower()
        if v in ("on", "ligar", "sim"):
            cfg.autofailover = True
        elif v in ("off", "desligar", "nao", "não"):
            cfg.autofailover = False
        else:
            console.print(Text(f"autofailover está {'ON' if cfg.autofailover else 'OFF'}. "
                               "Use /autofailover on|off.", style=PURPLE_L)); return True
        cfg.save(); agent.refresh_clients()
        console.print(Text(f"✓ autofailover {'ligado' if cfg.autofailover else 'desligado'}.", style="green"))
    elif cmd == "/health":
        _health(agent, console)
    elif cmd == "/models":
        _list_models(agent, console)
    elif cmd == "/model":
        if not arg:
            console.print(Text(f"modelo atual: {cfg.active_model}", style=PURPLE_L))
        else:
            cfg.providers.setdefault(cfg.active_provider, {})["model"] = arg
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
    elif cmd == "/diagnose":
        from . import sysdiag
        with console.status(Text("coletando dados do sistema…", style=DIM)):
            out = sysdiag.report()
        console.print(Markdown(out))
    elif cmd == "/tasks":
        _list_tasks(console)
    elif cmd == "/history":
        _show_history(console)
    elif cmd == "/status":
        _status(agent, console)
    elif cmd == "/stop":
        console.print(Text("nada rodando agora (durante uma tarefa, use Ctrl+C).", style=DIM))
    elif cmd == "/prompt":
        _prompt_engineer(agent, console, arg)
    elif cmd == "/banner":
        render_banner(console, cfg.active_model, cfg.mode)
    elif cmd == "/clear":
        agent.messages.clear()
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
        console.print(Text(f"✕ {e}", style="red")); return
    cur = agent.cfg.active_model
    for m in models:
        console.print(Text(f"  {'●' if m == cur else '○'} {m}", style=PURPLE_L if m == cur else DIM))
    if not models:
        console.print(Text("(sem modelos — confira a chave do provedor ativo)", style=DIM))


def _set_key(cfg: Config, console: Console, agent: Agent) -> None:
    name = cfg.active_provider
    key = getpass.getpass(f"  chave de {PROVIDER_META[name]['label']} ({PROVIDER_META[name]['env']}) › ").strip()
    if not key:
        return
    cfg.providers.setdefault(name, {})["api_key"] = key
    cfg.providers[name]["enabled"] = True
    cfg._sync_accounts()
    cfg.save()
    agent.refresh_clients()
    console.print(Text("✓ chave salva.", style="green"))


def _list_tasks(console: Console) -> None:
    from . import checkpoints
    rows = checkpoints.listing()
    if not rows:
        console.print(Text("nenhuma tarefa registrada ainda.", style=DIM)); return
    t = Table(title="Tarefas (checkpoints)", border_style=PURPLE)
    t.add_column("Quando"); t.add_column("Estado"); t.add_column("Ferr."); t.add_column("Objetivo")
    for r in rows:
        est = r.get("estado", "?")
        cor = {"concluída": "green", "falha": "red", "interrompida": "yellow"}.get(est, DIM)
        t.add_row(r.get("id", ""), Text(est, style=cor), str(len(r.get("ferramentas", []))),
                  (r.get("objetivo", "") or "")[:60])
    console.print(t)
    console.print(Text("retome a conversa de uma tarefa com /resume (ela recarrega o contexto).", style=DIM))


def _show_history(console: Console) -> None:
    from . import audit
    rows = audit.tail(30)
    if not rows:
        console.print(Text("sem histórico de auditoria ainda.", style=DIM)); return
    for e in rows:
        extra = e.get("cmd") or e.get("tool") or e.get("aspect") or ""
        console.print(Text(f"  {e.get('ts', '')}  {e.get('action', '')}  {str(extra)[:70]}", style=DIM))


PAID = {"openai", "anthropic", "openrouter"}   # provedores tipicamente pagos → confirmar antes


def _show_keys(cfg: Config, agent: Config, console: Console) -> None:
    accs = cfg.api_keys
    if not accs:
        console.print(Text("nenhuma chave cadastrada. Use /addkey.", style=DIM)); return
    t = Table(title="Chaves cadastradas (failover)", border_style=PURPLE)
    t.add_column("id"); t.add_column("Provedor"); t.add_column("Modelo"); t.add_column("Chave"); t.add_column("Estado")
    down = getattr(agent.router, "down", {}) if agent.router else {}
    for a in accs:
        est = "desativada" if a["id"] in down else ("ativa" if a.get("enabled", True) else "off")
        t.add_row(a["id"], a["provider"], a.get("model", ""), mask(a.get("key", "")), est)
    console.print(t)
    console.print(Text(f"autofailover: {'ON' if cfg.autofailover else 'OFF'} · "
                       f"prioridade: {' › '.join(cfg.key_priority) or '(ordem de cadastro)'}", style=DIM))


def _add_key(cfg: Config, agent, console: Console, arg: str) -> None:
    prov = arg.strip().lower() or ""
    if prov not in PROVIDER_META:
        console.print(Text("provedores: " + ", ".join(PROVIDER_META), style=DIM))
        prov = input("  provedor › ").strip().lower()
    if prov not in PROVIDER_META:
        console.print(Text("provedor inválido.", style="yellow")); return
    # alerta de segurança: 2ª chave do mesmo provedor não é para burlar cota/termos
    if any(a["provider"] == prov for a in cfg.api_keys):
        console.print(Text("⚠ você já tem uma chave desse provedor. Cadastre outra apenas se for "
                           "uma conta legítima e distinta — não para contornar cota/limites compartilhados "
                           "ou os termos do provedor.", style="yellow"))
    if prov in PAID:
        console.print(Text(f"⚠ {PROVIDER_META[prov]['label']} costuma ser pago. Confirme que você "
                           "autoriza o uso pago antes de continuar.", style="yellow"))
        if input("  autorizar uso pago? [s/n] › ").strip().lower() not in ("s", "sim", "y", "yes"):
            console.print(Text("cancelado.", style=DIM)); return
    key = getpass.getpass(f"  chave de {PROVIDER_META[prov]['label']} ({PROVIDER_META[prov]['env']}) › ").strip()
    if not key:
        return
    try:
        models = Provider(prov, key).list_models()
        console.print(Text(f"  ✓ chave válida · {len(models)} modelos", style="green"))
    except AuthError:
        console.print(Text("  ✕ chave inválida — não cadastrei.", style="red")); return
    except Exception as e:  # noqa: BLE001
        console.print(Text(f"  ! não validei agora ({e}); cadastrando mesmo assim.", style="yellow"))
    acc = cfg.add_key(prov, key)
    cfg.save(); agent.refresh_clients()
    console.print(Text(f"✓ conta {acc['id']} cadastrada ({PROVIDER_META[prov]['label']}).", style="green"))


def _health(agent, console: Console) -> None:
    if not agent.router:
        console.print(Text("nenhum provedor configurado.", style="yellow")); return
    with console.status(Text("verificando provedores…", style=DIM)):
        rows = agent.router.health()
    t = Table(title="Saúde dos provedores", border_style=PURPLE)
    t.add_column("Conta"); t.add_column("Estado"); t.add_column("Detalhe")
    for r in rows:
        if r.get("ok"):
            t.add_row(r["conta"], Text("● ok", style="green"), f"{r.get('modelos', 0)} modelos")
        else:
            t.add_row(r["conta"], Text("○ falha", style="red"), r.get("motivo", ""))
    console.print(t)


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
        f"IA: {agent.cfg.active_provider}/{agent.cfg.active_model} · modo {agent.cfg.mode} · "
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
    if sub:
        sc.save()
    console.print(Text(sc.summary(), style=PURPLE_L))
    if sub == "add":
        console.print(Text("Lembrete: só adicione alvos que o programa autoriza explicitamente.", style=DIM))


# ---------------------------------------------------------------- main
def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(prog="chattogitbounty",
                                 description="ChatToGitBounty 2.0 — Kali Security Agent.")
    ap.add_argument("prompt", nargs="*", help="pedido direto (com -p, modo não interativo)")
    ap.add_argument("-p", "--print", action="store_true", help="executa o pedido e sai")
    ap.add_argument("--plan", action="store_true"); ap.add_argument("--auto", action="store_true")
    ap.add_argument("--soc", action="store_true"); ap.add_argument("--lab", action="store_true")
    ap.add_argument("-a", "--agent", help="especialização inicial")
    ap.add_argument("--provider", help="provedor de IA ativo")
    ap.add_argument("-m", "--model", help="modelo")
    ap.add_argument("-C", "--cwd", help="pasta de trabalho")
    ap.add_argument("-r", "--resume", nargs="?", const="__last__", help="retoma sessão")
    ap.add_argument("--setup", action="store_true", help="reconfigura provedores")
    ap.add_argument("-v", "--version", action="version", version=f"ChatToGitBounty {__version__}")
    a = ap.parse_args(argv)

    console = build_console()
    cfg = Config.load()
    if a.provider in PROVIDER_META:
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
    if (not cfg.configured_providers()) or a.setup:
        if not sys.stdin.isatty():
            console.print(Text("✕ defina uma chave de provedor (ex.: GROQ_API_KEY) no modo não interativo.",
                               style="red"))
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
            console.print(Text("✕ nenhum pedido informado.", style="red")); return 2
        agent.run(initial)
        return 0

    console.print(Text(f"pasta: {agent.ctx.cwd}  ·  /help para comandos  ·  modo {cfg.mode.upper()}",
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
