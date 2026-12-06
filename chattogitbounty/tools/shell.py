"""Execução de comandos no terminal, com cwd persistente e processos em segundo plano."""
from __future__ import annotations

import os
import re
import shlex
import subprocess
import time
from pathlib import Path

from . import ToolContext, tool

IS_WIN = os.name == "nt"
_MARK = "__CTGB_PWD__"
BACKGROUND: dict[int, dict] = {}

# Comandos que SEMPRE pedem confirmação, mesmo no modo autônomo.
DANGEROUS = [
    r"\brm\s+(-[a-zA-Z]*[rf][a-zA-Z]*\s+)+(/|~|\$HOME|/\*|\.\s*$|\*)(\s|$)",
    r"\bmkfs(\.|\s)", r"\bdd\s+.*of=/dev/", r">\s*/dev/sd[a-z]", r":\(\)\s*\{\s*:\|:&\s*\};:",
    r"\bchmod\s+-R\s+0?777\s+/(\s|$)", r"\bchown\s+-R\s+.*\s+/(\s|$)",
    r"\b(shutdown|reboot|halt|poweroff)\b", r"\bgit\s+push\s+.*(--force|-f)\b",
    r"\bgit\s+reset\s+--hard\b", r"\bgit\s+clean\s+-[a-z]*f", r"\bformat\s+[a-z]:",
    r"\bdel\s+/[sq]", r"Remove-Item\s+.*-Recurse", r"\bcurl\b[^|]*\|\s*(sudo\s+)?(ba)?sh\b",
    r"\bwget\b[^|]*\|\s*(sudo\s+)?(ba)?sh\b", r"\bdrop\s+(table|database)\b",
]


def is_dangerous(cmd: str) -> str | None:
    for pat in DANGEROUS:
        if re.search(pat, cmd, re.IGNORECASE):
            return pat
    return None


@tool("run_command",
      "Executa um comando no terminal do usuário (bash no Linux/macOS, PowerShell no Windows). "
      "O diretório atual persiste entre chamadas (cd funciona). Use background=true para "
      "servidores/processos longos e depois check_background para ler a saída.",
      {"properties": {
          "command": {"type": "string"},
          "timeout": {"type": "integer", "description": "Segundos (padrão 180, máx 1800)"},
          "background": {"type": "boolean"}},
       "required": ["command"]},
      risk="exec", summary=lambda a: a.get("command", ""))
def run_command(ctx: ToolContext, command: str, timeout: int = 180, background: bool = False) -> str:
    timeout = max(5, min(int(timeout or 180), 1800))
    if background:
        return _run_background(ctx, command)
    if IS_WIN:
        argv = ["powershell", "-NoProfile", "-Command", command]
    else:
        script = f"{command}\n__ctgb_rc=$?\necho; echo \"{_MARK}$(pwd)\"\nexit $__ctgb_rc"
        argv = ["bash", "-c", script]
    start = time.time()
    try:
        proc = subprocess.run(argv, cwd=str(ctx.cwd), capture_output=True, text=True,
                              timeout=timeout, errors="replace",
                              env={**os.environ, "GIT_TERMINAL_PROMPT": "0", "PAGER": "cat"})
    except subprocess.TimeoutExpired as e:
        out = (e.stdout or "") + (e.stderr or "") if isinstance(e.stdout, str) else ""
        return f"TIMEOUT após {timeout}s. Saída parcial:\n{out[-6000:]}\nDica: use background=true."
    except FileNotFoundError as e:
        return f"ERRO: shell não encontrado: {e}"
    stdout = proc.stdout or ""
    if not IS_WIN and _MARK in stdout:
        before, _, after = stdout.rpartition(_MARK)
        newcwd = after.strip().splitlines()[0] if after.strip() else ""
        if newcwd and Path(newcwd).is_dir():
            ctx.cwd = Path(newcwd)
        stdout = before.rstrip("\n")
    out = stdout
    if proc.stderr:
        out += ("\n" if out else "") + proc.stderr
    dur = time.time() - start
    return f"[exit {proc.returncode} · {dur:.1f}s · cwd {ctx.cwd}]\n{out.strip() or '(sem saída)'}"


def _run_background(ctx: ToolContext, command: str) -> str:
    from ..config import APP_DIR
    logdir = APP_DIR / "bg"
    logdir.mkdir(parents=True, exist_ok=True)
    log = logdir / f"bg_{int(time.time()*1000)}.log"
    fh = open(log, "w", encoding="utf-8")
    argv = ["powershell", "-NoProfile", "-Command", command] if IS_WIN else ["bash", "-c", command]
    kw = {} if IS_WIN else {"start_new_session": True}
    p = subprocess.Popen(argv, cwd=str(ctx.cwd), stdout=fh, stderr=subprocess.STDOUT, **kw)
    BACKGROUND[p.pid] = {"proc": p, "log": log, "cmd": command}
    time.sleep(1.5)
    return f"Iniciado em segundo plano: pid {p.pid}\nlog: {log}\n{_tail(log)}"


@tool("check_background", "Mostra status e últimas linhas de um processo em segundo plano; "
      "kill=true encerra o processo.",
      {"properties": {"pid": {"type": "integer"}, "kill": {"type": "boolean"}},
       "required": ["pid"]},
      risk="read", summary=lambda a: str(a.get("pid")))
def check_background(ctx: ToolContext, pid: int, kill: bool = False) -> str:
    info = BACKGROUND.get(int(pid))
    if not info:
        return f"pid {pid} não foi iniciado por esta sessão. Ativos: {list(BACKGROUND) or 'nenhum'}"
    p = info["proc"]
    if kill and p.poll() is None:
        p.terminate()
        try:
            p.wait(5)
        except subprocess.TimeoutExpired:
            p.kill()
    status = "rodando" if p.poll() is None else f"encerrado (exit {p.returncode})"
    if info.get("reserva") and not info.get("reserva_liberada") and p.poll() is not None:
        from .. import resources
        resources.bg_done()
        info["reserva_liberada"] = True
    return f"pid {pid}: {status} · {info['cmd']}\n{_tail(info['log'])}"


def _tail(path: Path, n: int = 60) -> str:
    try:
        lines = path.read_text("utf-8", errors="replace").splitlines()
        return "\n".join(lines[-n:])
    except OSError:
        return ""


def quote(s: str) -> str:
    return shlex.quote(s)
