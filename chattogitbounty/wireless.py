"""Diagnóstico wireless — redes próprias e autorizadas, somente leitura.

Linha dura: NADA aqui acessa rede de terceiros. As funções descobrem o
adaptador e suas capacidades, escaneiam o ambiente (passivo), avaliam
WPA2/WPA3 e recuperam senhas de redes PRÓPRIAS já salvas no sistema
(NetworkManager) — o que é legítimo por serem credenciais da própria usuária.
"""
from __future__ import annotations

import re
import subprocess

from . import audit


def _sh(cmd: str, timeout: int = 15) -> str:
    try:
        p = subprocess.run(["bash", "-c", cmd], capture_output=True, text=True,
                           timeout=timeout, stdin=subprocess.DEVNULL, errors="replace")
        return (p.stdout or "") + (p.stderr or "")
    except (subprocess.TimeoutExpired, OSError) as e:
        return f"(falha: {e})"


def _have(b: str) -> bool:
    from .discovery import which
    return bool(which(b))


def interfaces() -> str:
    audit.log("wifi.interfaces", {})
    if _have("iw"):
        dev = _sh("iw dev 2>/dev/null")
    else:
        dev = _sh("iwconfig 2>/dev/null")
    nm = _sh("nmcli -t -f DEVICE,TYPE,STATE device 2>/dev/null | grep wifi") if _have("nmcli") else ""
    if not dev.strip():
        return "Nenhuma interface wireless detectada (ou 'iw'/'iwconfig' ausente)."
    return f"## Interfaces wireless\n{dev}\n## Estado (NetworkManager)\n{nm or '(nmcli ausente)'}"


def capabilities(iface: str = "") -> str:
    """Capacidades do rádio: modos suportados (monitor?), bandas, canais."""
    audit.log("wifi.capabilities", {"iface": iface})
    if not _have("iw"):
        return "'iw' não está instalado (pacote: iw). Sem ele não consigo ler as capacidades do rádio."
    out = _sh("iw list 2>/dev/null")
    if not out.strip():
        return "Não consegui ler 'iw list' (pode precisar de privilégio)."
    modos = re.search(r"Supported interface modes:(.*?)(?:\n\s*\w|\Z)", out, re.S)
    bandas = re.findall(r"Band \d+:", out)
    monitor = "monitor" in (modos.group(1) if modos else "").lower()
    resumo = (f"Monitor mode suportado: {'SIM' if monitor else 'não'} · "
              f"bandas: {len(bandas)}")
    trecho = (modos.group(0)[:600] if modos else "")
    return f"## Capacidades do adaptador\n{resumo}\n{trecho}"


def scan() -> str:
    """Varredura passiva do ambiente (SSID, sinal, segurança) — só observação."""
    audit.log("wifi.scan", {})
    if _have("nmcli"):
        out = _sh("nmcli -f SSID,SIGNAL,SECURITY,CHAN dev wifi list 2>/dev/null | head -40")
        if out.strip():
            return f"## Redes ao alcance\n{out}\n{_assess(out)}"
    return "Não consegui escanear (nmcli ausente ou Wi-Fi desligado)."


def _assess(scan_out: str) -> str:
    fracas = []
    for line in scan_out.splitlines()[1:]:
        low = line.lower()
        if " wep" in low or low.endswith("wep"):
            fracas.append("WEP (quebrado) em: " + line.strip()[:40])
        elif "--" in line and "ssid" not in low:
            fracas.append("rede aberta: " + line.strip()[:40])
    if fracas:
        return "### Avaliação WPA2/WPA3\n[ALERTA] " + "\n[ALERTA] ".join(fracas)
    return "### Avaliação WPA2/WPA3\nNenhuma rede aberta/WEP óbvia no alcance (confira WPA3 nas suas)."


def saved_networks() -> str:
    """Redes Wi-Fi já salvas NESTE sistema (próprias)."""
    audit.log("wifi.saved", {})
    if not _have("nmcli"):
        return "nmcli ausente; não há como listar redes salvas."
    out = _sh("nmcli -t -f NAME,TYPE connection show 2>/dev/null | grep wireless | cut -d: -f1")
    nomes = [n for n in out.splitlines() if n.strip()]
    if not nomes:
        return "Nenhuma rede Wi-Fi salva neste sistema."
    return "## Redes próprias salvas\n" + "\n".join(f"- {n}" for n in nomes)


def saved_password(name: str) -> str:
    """Recupera a senha de uma rede PRÓPRIA já salva (credencial da usuária)."""
    audit.log("wifi.saved_psk", {"name": name})
    if not _have("nmcli"):
        return "nmcli ausente."
    # confirma que a conexão existe e é wireless antes de ler o segredo
    existe = _sh(f"nmcli -t -f NAME,TYPE connection show 2>/dev/null | grep wireless | cut -d: -f1")
    if name not in [n.strip() for n in existe.splitlines()]:
        return (f"'{name}' não está entre as suas redes salvas. Só recupero senha de rede própria "
                "já configurada neste sistema.")
    psk = _sh(f"nmcli -s -g 802-11-wireless-security.psk connection show {subprocess.list2cmdline([name])} 2>/dev/null").strip()
    if not psk:
        return f"Sem senha armazenada para '{name}' (rede aberta ou segredo não salvo neste perfil)."
    return f"Senha salva da sua rede '{name}': {psk}"


def diagnose() -> str:
    return "\n\n".join([interfaces(), capabilities(), scan()])
