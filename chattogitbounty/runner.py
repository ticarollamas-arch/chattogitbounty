"""Execução estruturada e segura de ferramentas do catálogo.

Centraliza TODA chamada de ferramenta de segurança: valida o modo de permissão,
o escopo do alvo, aplica timeout e limites de recurso, recusa rodar como root
operações ativas, registra auditoria e nunca inventa saída — devolve o que o
programa realmente imprimiu.
"""
from __future__ import annotations

import os
import subprocess
import time
from dataclasses import dataclass

from . import audit, catalog, discovery, resources, scope as scopemod
from .tools.shell import is_dangerous

# risco mínimo liberado por modo (quais níveis cada modo autoriza)
_RISK_BY_MODE = {
    "plan": {"read"},
    "soc": {"read"},
    "ask": {"read", "local", "active", "intrusive"},
    "auto": {"read", "local", "active", "intrusive"},
    "lab": {"read", "local", "active", "intrusive"},
}
# precisa de confirmação (quando há callback) para estes níveis, por modo
_CONFIRM = {
    "ask": {"local", "active", "intrusive"},
    "auto": {"intrusive"},
    "lab": set(),
    "plan": set(),
    "soc": set(),
}


@dataclass
class RunResult:
    ok: bool
    name: str
    cmd: str
    exit: int = 0
    duration: float = 0.0
    output: str = ""
    blocked: str = ""        # motivo, se bloqueado antes de executar

    def as_text(self, limit: int = 14000) -> str:
        if self.blocked:
            return f"BLOQUEADO ({self.name}): {self.blocked}"
        out = self.output
        if len(out) > limit:
            half = limit // 2
            out = out[:half] + f"\n… [{len(out)-limit} caracteres omitidos] …\n" + out[-half:]
        head = f"$ {self.cmd}\n[exit {self.exit} · {self.duration:.1f}s]\n"
        return head + (out or "(sem saída)")


def _limits():
    """Limites de recurso para não derrubar um notebook de 4 GB."""
    try:
        import resource
        # ~1.5 GB de endereço virtual e teto de CPU generoso
        resource.setrlimit(resource.RLIMIT_AS, (1536 * 1024 * 1024, resource.RLIM_INFINITY))
    except Exception:  # noqa: BLE001
        pass


def precheck_tool(name: str, args: list[str] | None = None, *, mode: str = "ask",
                  scope=None, target: str = "", timeout: int = 180, confirm=None,
                  allow_root: bool = False, min_ram_mb: int | None = None):
    """Validações (catálogo, instalação, modo, escopo, root, RAM) SEM executar.

    Retorna (spec, path, cmd, blocked) — blocked é RunResult quando há bloqueio,
    None quando pode executar. Usado por run_tool e por varreduras longas em
    segundo plano (que validam antes de despachar).
    """
    args = [str(a) for a in (args or [])]
    spec = catalog.get(name)
    if not spec:
        return None, None, name, RunResult(False, name, name, blocked="ferramenta fora do catálogo; "
                                           "peça para registrá-la ou use run_command com cuidado.")
    path = discovery.which(name)
    if not path:
        pkg = spec.install or name
        return spec, None, name, RunResult(False, name, name,
                                           blocked=f"'{name}' não está instalada. Instale com aprovação: "
                                                   f"sudo apt-get install -y {pkg}  (ou use /tools).")

    cmd = " ".join([name, *args])

    # 1) modo permite este nível de risco?
    allowed = _RISK_BY_MODE.get(mode, {"read"})
    if spec.risk not in allowed:
        return spec, path, cmd, RunResult(False, name, cmd,
                                          blocked=f"modo {mode.upper()} não executa ações de nível '{spec.risk}'. "
                                                  f"Troque para ASK/AUTO/LAB conforme a autorização.")

    # 2) escopo, para ferramentas que tocam um alvo de rede
    if spec.needs_scope:
        if not target:
            return spec, path, cmd, RunResult(False, name, cmd,
                                              blocked="esta ferramenta precisa de um alvo; informe o host/URL "
                                                      "e confirme que ele está autorizado.")
        if mode == "lab":
            if not scopemod.is_private(target):
                return spec, path, cmd, RunResult(False, name, cmd,
                                                  blocked=f"modo LAB só aceita alvos privados/isolados; '{target}' não é.")
        elif scope is not None:
            ok, why = scope.check(target)
            if not ok:
                return spec, path, cmd, RunResult(False, name, cmd,
                                                  blocked=f"alvo fora do escopo: {why}. Adicione com /scope add se "
                                                          "houver autorização do programa.")

    # 3) nunca rodar ação ativa como root sem autorização explícita
    if spec.risk in ("local", "active", "intrusive") and not allow_root:
        try:
            if hasattr(os, "geteuid") and os.geteuid() == 0:
                return spec, path, cmd, RunResult(False, name, cmd,
                                                  blocked="recusei rodar como root. Rode como usuária comum (ou use "
                                                          "sudo só na ferramenta específica, com aprovação).")
        except Exception:  # noqa: BLE001
            pass

    # 4) guarda de recursos ANTES de pedir confirmação: nada de interromper
    #    a pessoa para uma ação que será bloqueada por falta de RAM.
    ok_ram, why_ram = resources.ram_guard(min_ram_mb)
    if not ok_ram:
        audit.log("run.ram_blocked", {"tool": name, "cmd": cmd})
        return spec, path, cmd, RunResult(False, name, cmd, blocked=why_ram)

    return spec, path, cmd, None


def run_tool(name: str, args: list[str] | None = None, *, mode: str = "ask",
             scope=None, target: str = "", timeout: int = 180, confirm=None,
             allow_root: bool = False, min_ram_mb: int | None = None) -> RunResult:
    spec, path, cmd, blocked = precheck_tool(name, args, mode=mode, scope=scope, target=target,
                                             timeout=timeout, confirm=confirm, allow_root=allow_root,
                                             min_ram_mb=min_ram_mb)
    if blocked is not None:
        return blocked
    args = [str(a) for a in (args or [])]

    # 5) comando perigoso sempre pede confirmação
    danger = is_dangerous(cmd)
    need_confirm = danger or spec.risk in _CONFIRM.get(mode, set())
    if need_confirm:
        if confirm is None:
            return RunResult(False, name, cmd,
                             blocked="ação exige aprovação e não há como confirmar neste modo.")
        title = f"⚠ AÇÃO PERIGOSA — {name}" if danger else f"Executar {name} ({spec.risk})?"
        if not confirm(title, cmd + (f"\nalvo: {target}" if target else "")):
            audit.log("run.denied", {"tool": name, "cmd": cmd, "mode": mode, "target": target})
            return RunResult(False, name, cmd, blocked="a usuária não aprovou a execução.")

    # 6) slot sequencial: 1 ferramenta pesada por vez (modo ultra-leve)
    if not resources.try_acquire_slot():
        return RunResult(False, name, cmd,
                         blocked="outra ferramenta ainda está em execução (execução sequencial, "
                                 "1 por vez). Aguarde a conclusão ou consulte check_background.")

    # 7) executa de verdade, com timeout e limites
    timeout = max(5, min(int(timeout or 180), 1800))
    audit.log("run.exec", {"tool": name, "cmd": cmd, "mode": mode, "target": target, "risk": spec.risk})
    t0 = time.time()
    try:
        kw = {"preexec_fn": _limits} if os.name != "nt" else {}
        p = subprocess.run([path, *args], capture_output=True, text=True, timeout=timeout,
                           stdin=subprocess.DEVNULL, errors="replace",
                           env={**os.environ, "PAGER": "cat", "GIT_TERMINAL_PROMPT": "0"}, **kw)
        out = (p.stdout or "") + (("\n" + p.stderr) if p.stderr else "")
        dur = time.time() - t0
        audit.log("run.done", {"tool": name, "exit": p.returncode, "dur": round(dur, 1)})
        return RunResult(p.returncode == 0, name, cmd, p.returncode, dur, audit.redact(out.strip()))
    except subprocess.TimeoutExpired:
        audit.log("run.timeout", {"tool": name, "cmd": cmd, "timeout": timeout})
        return RunResult(False, name, cmd, 124, time.time() - t0,
                         f"TIMEOUT após {timeout}s — rode em segundo plano ou reduza o alvo.")
    except (OSError, ValueError) as e:
        return RunResult(False, name, cmd, 1, time.time() - t0, f"ERRO ao executar: {e}")
    finally:
        resources.release_slot()


def install_tool(name: str, *, confirm=None, allow: bool = False) -> str:
    """Instala uma ferramenta ausente — sempre com aprovação explícita."""
    spec = catalog.get(name)
    pkg = (spec.install if spec and spec.install else name)
    if discovery.which(name):
        return f"'{name}' já está instalada."
    if not allow:
        return (f"Instalação desativada. Peça autorização e ligue em /tools, ou rode você mesma: "
                f"sudo apt-get install -y {pkg}")
    if confirm and not confirm(f"Instalar {name}?", f"sudo apt-get install -y {pkg}"):
        return "instalação não aprovada."
    audit.log("install", {"tool": name, "pkg": pkg})
    t0 = time.time()
    try:
        p = subprocess.run(["sudo", "apt-get", "install", "-y", pkg],
                           capture_output=True, text=True, timeout=600, errors="replace")
        discovery._VERSION_CACHE.pop(name, None)
        ok = p.returncode == 0 and bool(discovery.which(name))
        tail = ((p.stdout or "") + (p.stderr or "")).strip()[-1500:]
        return f"[{'ok' if ok else 'falhou'} · {time.time()-t0:.0f}s]\n{tail}"
    except (subprocess.TimeoutExpired, OSError) as e:
        return f"ERRO na instalação: {e}"
