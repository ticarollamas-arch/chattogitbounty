"""Modo SOC — monitoramento defensivo, somente leitura.

Nenhuma função aqui altera o sistema: apenas observa conexões, processos,
autenticações, integridade de arquivos e indicadores de comprometimento, e
classifica a severidade. Usa ferramentas nativas do Linux.
"""
from __future__ import annotations

import hashlib
import json
import re
import subprocess
from pathlib import Path

from .config import APP_DIR
from . import audit

BASELINE = APP_DIR / "soc_baseline.json"
# conexões para IPs públicos em portas incomuns, processos de /tmp etc.
_SUSP_DIRS = ("/tmp/", "/dev/shm/", "/var/tmp/", "/run/user/")


def _sh(cmd: str, timeout: int = 15) -> str:
    try:
        p = subprocess.run(["bash", "-c", cmd], capture_output=True, text=True,
                           timeout=timeout, stdin=subprocess.DEVNULL, errors="replace")
        return (p.stdout or "") + (p.stderr or "")
    except (subprocess.TimeoutExpired, OSError) as e:
        return f"(falha: {e})"


def _have(binname: str) -> bool:
    from .discovery import which
    return bool(which(binname))


def connections() -> str:
    audit.log("soc.connections", {})
    if _have("ss"):
        est = _sh("ss -tunp state established 2>/dev/null | head -60")
        listen = _sh("ss -tulpn 2>/dev/null | head -40")
    else:
        est = _sh("netstat -tunp 2>/dev/null | head -60")
        listen = _sh("netstat -tulpn 2>/dev/null | head -40")
    return f"## Conexões estabelecidas\n{est}\n## Portas em escuta\n{listen}"


def processes() -> str:
    audit.log("soc.processes", {})
    top = _sh("ps aux --sort=-%cpu 2>/dev/null | head -15")
    # processos cujo executável foi apagado ou roda de diretório suspeito
    flags = []
    out = _sh("ls -l /proc/*/exe 2>/dev/null")
    for line in out.splitlines():
        if "(deleted)" in line or any(d in line for d in _SUSP_DIRS):
            flags.append(line.strip())
    alerta = "\n".join(flags) if flags else "nenhum processo com binário apagado/suspeito encontrado"
    return f"## Top processos (CPU)\n{top}\n## Alertas de processo\n{alerta}"


def logins() -> str:
    audit.log("soc.logins", {})
    if _have("journalctl"):
        fail = _sh("journalctl _COMM=sshd --since '-24h' 2>/dev/null | "
                   "grep -iE 'fail|invalid' | tail -20")
        ok = _sh("journalctl _COMM=sshd --since '-24h' 2>/dev/null | "
                 "grep -i 'accepted' | tail -10")
    else:
        fail = _sh("lastb -n 20 2>/dev/null")
        ok = _sh("last -n 10 2>/dev/null")
    fail = fail.strip() or "nenhuma falha de autenticação recente"
    ok = ok.strip() or "nenhum login recente registrado"
    return f"## Autenticações falhas (24h)\n{fail}\n## Logins aceitos (24h)\n{ok}"


def integrity(paths: list[str] | None = None, update: bool = False) -> str:
    """Compara hashes de arquivos sensíveis com uma linha de base salva."""
    paths = paths or ["/etc/passwd", "/etc/shadow", "/etc/ssh/sshd_config",
                      "/etc/hosts", "/etc/crontab", "/root/.bashrc"]
    cur = {}
    for p in paths:
        fp = Path(p)
        try:
            if not fp.is_file():
                continue
            cur[p] = hashlib.sha256(fp.read_bytes()).hexdigest()
        except OSError:
            # arquivo existe mas não é legível para este usuário: registra o fato,
            # não derruba a verificação de integridade
            cur[p] = "ilegível"
    base = {}
    if BASELINE.exists():
        try:
            base = json.loads(BASELINE.read_text("utf-8"))
        except (OSError, json.JSONDecodeError):
            base = {}
    if update or not base:
        BASELINE.parent.mkdir(parents=True, exist_ok=True)
        BASELINE.write_text(json.dumps(cur, indent=2), "utf-8")
        audit.log("soc.integrity.baseline", {"n": len(cur)})
        return f"Linha de base de integridade salva ({len(cur)} arquivos)."
    mudou = [p for p in cur if p in base and base[p] != cur[p]]
    novo = [p for p in cur if p not in base]
    audit.log("soc.integrity.check", {"mudou": len(mudou)})
    if not mudou and not novo:
        return f"Integridade OK: {len(cur)} arquivos conferem com a linha de base."
    linhas = [f"[ALTA] alterado: {p}" for p in mudou] + [f"[info] novo: {p}" for p in novo]
    return "Mudanças de integridade detectadas:\n" + "\n".join(linhas)


def check_iocs(iocs: list[str]) -> str:
    """Procura indicadores (IPs, domínios, hashes) em conexões, processos e hosts."""
    audit.log("soc.ioc", {"n": len(iocs)})
    haystack = connections() + "\n" + _sh("ps aux 2>/dev/null") + "\n" + _sh("cat /etc/hosts 2>/dev/null")
    hits = [ioc for ioc in iocs if ioc and ioc in haystack]
    if not hits:
        return f"Nenhum dos {len(iocs)} indicadores foi encontrado no sistema agora."
    return "[ALTA] indicadores encontrados:\n" + "\n".join(f"- {h}" for h in hits)


def overview() -> str:
    """Panorama rápido para o dashboard do modo SOC."""
    partes = [connections(), processes(), logins(), integrity()]
    texto = "\n\n".join(partes)
    sev = "baixa"
    if re.search(r"\[ALTA\]|\(deleted\)", texto) or "alterado:" in texto:
        sev = "ALTA — requer atenção"
    elif "falha" in texto.lower() and "nenhuma falha" not in texto.lower():
        sev = "média"
    return f"# Panorama SOC · severidade: {sev}\n\n{texto}"
