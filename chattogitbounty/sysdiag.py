"""Diagnóstico determinístico do sistema — fatos, não alucinação.

Os números (RAM, disco, CPU, uptime) vêm de UMA fonte cada, lida em Python
(/proc, shutil, os), então o relatório nunca se contradiz. O comando equivalente
é mostrado para a usuária conferir, mas o valor exibido é o calculado aqui.
"""
from __future__ import annotations

import os
import re
import shutil
import subprocess
import time


def _meminfo() -> dict:
    out = {}
    try:
        for ln in open("/proc/meminfo", encoding="utf-8"):
            k, _, v = ln.partition(":")
            m = re.search(r"\d+", v)
            if m:
                out[k.strip()] = int(m.group(0))  # kB
    except OSError:
        pass
    return out


def _mb(kb: int) -> int:
    return round(kb / 1024)


def facts() -> dict:
    """Fatos estruturados do sistema (determinísticos)."""
    f = {}
    mi = _meminfo()
    if mi:
        total, avail = mi.get("MemTotal", 0), mi.get("MemAvailable", 0)
        f["ram_total_mb"] = _mb(total)
        f["ram_disponivel_mb"] = _mb(avail)
        # derivado dos valores já arredondados → usada + disponível == total, sempre coerente
        f["ram_usada_mb"] = f["ram_total_mb"] - f["ram_disponivel_mb"]
        f["ram_uso_pct"] = round(f["ram_usada_mb"] / f["ram_total_mb"] * 100) if f["ram_total_mb"] else 0
        f["swap_total_mb"] = _mb(mi.get("SwapTotal", 0))
    # CPU
    try:
        f["cpus"] = os.cpu_count()
        model = ""
        for ln in open("/proc/cpuinfo", encoding="utf-8"):
            if ln.lower().startswith("model name"):
                model = ln.split(":", 1)[1].strip()
                break
        f["cpu"] = model
    except OSError:
        pass
    # carga
    if hasattr(os, "getloadavg"):
        la = os.getloadavg()
        f["carga_1_5_15"] = [round(x, 2) for x in la]
    # disco (/ e home)
    try:
        du = shutil.disk_usage("/")
        f["disco_raiz_gb"] = {"total": du.total // (1024**3), "livre": du.free // (1024**3),
                              "uso_pct": round((du.total - du.free) / du.total * 100) if du.total else 0}
    except OSError:
        pass
    # uptime
    try:
        up = float(open("/proc/uptime").read().split()[0])
        d, r = divmod(int(up), 86400)
        h, r = divmod(r, 3600)
        m = r // 60
        f["uptime"] = f"{d}d {h}h {m}min"
    except (OSError, ValueError):
        pass
    return f


def report() -> str:
    """Relatório legível, com os valores determinísticos já calculados."""
    f = facts()
    if not f:
        return "não consegui ler os dados do sistema (/proc indisponível)."
    linhas = ["# Diagnóstico do sistema (fatos coletados)"]
    if "cpu" in f:
        linhas.append(f"- CPU: {f.get('cpu') or '?'} · {f.get('cpus')} núcleos")
    if "carga_1_5_15" in f:
        linhas.append(f"- Carga (1/5/15 min): {', '.join(map(str, f['carga_1_5_15']))}")
    if "ram_total_mb" in f:
        linhas.append(f"- RAM: {f['ram_usada_mb']} MB usados de {f['ram_total_mb']} MB "
                      f"({f['ram_uso_pct']}%) · {f['ram_disponivel_mb']} MB disponíveis "
                      f"· swap {f.get('swap_total_mb', 0)} MB")
    if "disco_raiz_gb" in f:
        d = f["disco_raiz_gb"]
        linhas.append(f"- Disco /: {d['livre']} GB livres de {d['total']} GB ({d['uso_pct']}% usado)")
    if "uptime" in f:
        linhas.append(f"- Uptime: {f['uptime']}")
    linhas.append("\n> Valores lidos de /proc e do sistema de arquivos — uma fonte por número, "
                  "sem estimativa. Comandos equivalentes: lscpu · free -h · df -h · uptime")
    return "\n".join(linhas)


def raw_commands() -> str:
    """Saída bruta dos comandos clássicos, para anexar como evidência (se existirem)."""
    out = []
    for cmd in ("lscpu", "free -h", "df -h", "uptime"):
        bin0 = cmd.split()[0]
        if not shutil.which(bin0):
            out.append(f"$ {cmd}\n(comando '{bin0}' não instalado)")
            continue
        try:
            p = subprocess.run(["bash", "-c", cmd], capture_output=True, text=True,
                               timeout=10, stdin=subprocess.DEVNULL, errors="replace")
            out.append(f"$ {cmd}\n{(p.stdout or p.stderr).strip()}")
        except (subprocess.TimeoutExpired, OSError) as e:
            out.append(f"$ {cmd}\n(falha: {e})")
    return "\n\n".join(out)
