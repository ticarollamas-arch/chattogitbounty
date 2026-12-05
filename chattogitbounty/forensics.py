"""Forense e triagem estática de malware — nunca executa a amostra.

Tudo aqui é leitura: identifica tipo, calcula hashes, extrai strings e
metadados, roda YARA/ClamAV quando disponíveis e inspeciona firmware. Para
análise dinâmica, use o modo LAB (ambiente isolado) explicitamente.
"""
from __future__ import annotations

import hashlib
import subprocess
from pathlib import Path

from . import audit
from .discovery import which


def _sh(argv: list[str], timeout: int = 30) -> str:
    try:
        p = subprocess.run(argv, capture_output=True, text=True, timeout=timeout,
                           stdin=subprocess.DEVNULL, errors="replace")
        return (p.stdout or "") + (p.stderr or "")
    except (subprocess.TimeoutExpired, OSError) as e:
        return f"(falha: {e})"


def hashes(path: str) -> dict:
    p = Path(path)
    if not p.is_file():
        return {}
    data = p.read_bytes()
    return {"md5": hashlib.md5(data).hexdigest(),
            "sha1": hashlib.sha1(data).hexdigest(),
            "sha256": hashlib.sha256(data).hexdigest(),
            "tamanho": len(data)}


def file_info(path: str) -> str:
    p = Path(path)
    if not p.is_file():
        return f"arquivo não encontrado: {path}"
    audit.log("forensics.file_info", {"path": str(p)})
    h = hashes(path)
    tipo = _sh(["file", "-b", str(p)]).strip() if which("file") else "(file ausente)"
    meta = ""
    if which("exiftool"):
        meta = _sh(["exiftool", str(p)], timeout=20).strip()[:1500]
    linhas = [f"# {p.name}", f"tipo: {tipo}", f"tamanho: {h.get('tamanho')} bytes",
              f"md5: {h.get('md5')}", f"sha1: {h.get('sha1')}", f"sha256: {h.get('sha256')}"]
    if meta:
        linhas += ["", "## Metadados (exiftool)", meta]
    return "\n".join(linhas)


def strings_scan(path: str, minlen: int = 6, limit: int = 4000) -> str:
    p = Path(path)
    if not p.is_file():
        return f"arquivo não encontrado: {path}"
    audit.log("forensics.strings", {"path": str(p)})
    if which("strings"):
        out = _sh(["strings", "-n", str(minlen), str(p)])
    else:  # fallback puro em Python
        data = p.read_bytes()
        out, cur = [], bytearray()
        for b in data:
            if 32 <= b < 127:
                cur.append(b)
            else:
                if len(cur) >= minlen:
                    out.append(cur.decode("ascii", "ignore"))
                cur = bytearray()
        out = "\n".join(out)
    return out[:limit] or "(nenhuma string legível)"


def yara_scan(path: str, rules: str) -> str:
    if not which("yara"):
        return "YARA não instalado (pacote: yara)."
    if not Path(rules).exists():
        return f"regras YARA não encontradas: {rules}"
    audit.log("forensics.yara", {"path": path, "rules": rules})
    out = _sh(["yara", "-s", rules, path], timeout=60).strip()
    return out or "nenhuma regra YARA casou."


def clam_scan(path: str) -> str:
    if not which("clamscan"):
        return "ClamAV não instalado (pacote: clamav)."
    audit.log("forensics.clam", {"path": path})
    out = _sh(["clamscan", "--no-summary", "-r", path], timeout=120).strip()
    return out or "ClamAV não retornou saída."


def binwalk(path: str) -> str:
    if not which("binwalk"):
        return "binwalk não instalado (pacote: binwalk)."
    audit.log("forensics.binwalk", {"path": path})
    return _sh(["binwalk", path], timeout=60).strip() or "(sem saída)"


def triage(path: str, yara_rules: str = "") -> str:
    """Triagem estática completa de um arquivo suspeito — SEM executar."""
    p = Path(path)
    if not p.is_file():
        return f"arquivo não encontrado: {path}"
    partes = ["# Triagem estática (o arquivo NÃO foi executado)", file_info(path)]
    if which("clamscan"):
        partes += ["\n## ClamAV", clam_scan(path)]
    if yara_rules:
        partes += ["\n## YARA", yara_scan(path, yara_rules)]
    tipo = _sh(["file", "-b", str(p)]).lower() if which("file") else ""
    if any(k in tipo for k in ("elf", "pe32", "executable", "firmware")) and which("binwalk"):
        partes += ["\n## Binwalk", binwalk(path)]
    partes += ["\n## Strings (amostra)", strings_scan(path, limit=2000)]
    partes += ["\n> Para análise dinâmica, use o modo LAB em ambiente isolado."]
    return "\n".join(partes)


# ------------------------- memória (volatility) -------------------------
def memory(path: str, plugin: str = "windows.pslist") -> str:
    vol = "vol" if which("vol") else ("volatility3" if which("volatility3") else "")
    if not vol:
        return "volatility3 não instalado (pacote: volatility3)."
    audit.log("forensics.memory", {"path": path, "plugin": plugin})
    return _sh([vol, "-f", path, plugin], timeout=300).strip() or "(sem saída)"
