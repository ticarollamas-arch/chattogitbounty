"""Escopo autorizado de bug bounty.

Arquivo `.ctgb/scope.json` no projeto (ou ~/.chattogitbounty/scope.json):
{
  "program": "Google VRP",
  "in_scope": ["*.example.com", "api.example.org"],
  "out_of_scope": ["admin.example.com"],
  "rate_limit_per_sec": 2,
  "notes": "Sem DoS, sem engenharia social."
}
Requisições ativas da ferramenta http_request só saem para hosts em escopo.
"""
from __future__ import annotations

import fnmatch
import ipaddress
import json
import time
from pathlib import Path
from urllib.parse import urlparse

from .config import GLOBAL_SCOPE_FILE, atomic_json


def _host_of(target: str) -> str:
    t = target.strip()
    if "://" not in t:
        t = "http://" + t
    host = urlparse(t).hostname or ""
    return host.lower().rstrip(".")


def is_private(target: str) -> bool:
    """True se o alvo é loopback/rede privada/.local — permitido no modo LAB."""
    host = _host_of(target)
    if not host:
        return False
    if host in ("localhost",) or host.endswith(".local") or host.endswith(".lab"):
        return True
    try:
        ip = ipaddress.ip_address(host)
        return ip.is_private or ip.is_loopback or ip.is_link_local
    except ValueError:
        return False


class Scope:
    def __init__(self, cwd: Path):
        local = cwd / ".ctgb" / "scope.json"
        self.path = local if local.exists() else GLOBAL_SCOPE_FILE
        self.data = {"program": "", "in_scope": [], "out_of_scope": [],
                     "rate_limit_per_sec": 2, "notes": ""}
        self._last = 0.0
        self.load()

    def load(self) -> None:
        self.data = {"program": "", "in_scope": [], "out_of_scope": [], "rate_limit_per_sec": 2, "notes": ""}
        if self.path.exists():
            self._loaded_from_disk = True
            try:
                obj = json.loads(self.path.read_text("utf-8"))
                if not isinstance(obj, dict) or any(not isinstance(obj.get(k, []), list) or any(not isinstance(v, str) for v in obj.get(k, [])) for k in ("in_scope", "out_of_scope")):
                    raise ValueError("escopo inválido")
                self.data.update(obj)
            except (OSError, ValueError):
                self.data["notes"] = "Escopo inválido ou ilegível; autorização não presumida."

    def save(self) -> None:
        atomic_json(self.path, self.data)
        self._loaded_from_disk = True

    @property
    def defined(self) -> bool:
        return bool(self.data.get("in_scope"))

    def _match(self, host: str, pattern: str) -> bool:
        pattern = pattern.strip().lower()
        if "://" in pattern:
            pattern = _host_of(pattern)
        try:
            net = ipaddress.ip_network(pattern, strict=False)
            return ipaddress.ip_address(host) in net
        except ValueError:
            pass
        if pattern.startswith("*."):
            base = pattern[2:]
            return host == base or host.endswith("." + base)
        return fnmatch.fnmatch(host, pattern)

    def check(self, target: str) -> tuple[bool, str]:
        if hasattr(self, "path") and (self.path.exists() or getattr(self, "_loaded_from_disk", False)):
            self.load()
        host = _host_of(target)
        if not host:
            return False, "alvo sem host válido"
        for p in self.data.get("out_of_scope", []):
            if self._match(host, p):
                return False, f"{host} está FORA de escopo (regra: {p})"
        for p in self.data.get("in_scope", []):
            if self._match(host, p):
                return True, f"{host} está em escopo (regra: {p})"
        if not self.defined:
            return False, "nenhum escopo definido (use /scope add <domínio>)"
        return False, f"{host} não corresponde a nenhuma regra in_scope"

    def throttle(self) -> None:
        rate = float(self.data.get("rate_limit_per_sec") or 2)
        gap = 1.0 / max(rate, 0.1)
        wait = self._last + gap - time.time()
        if wait > 0:
            time.sleep(wait)
        self._last = time.time()

    def summary(self) -> str:
        d = self.data
        return (f"programa: {d.get('program') or '-'}\n"
                f"em escopo: {', '.join(d.get('in_scope', [])) or '-'}\n"
                f"fora de escopo: {', '.join(d.get('out_of_scope', [])) or '-'}\n"
                f"limite: {d.get('rate_limit_per_sec')} req/s\n"
                f"notas: {d.get('notes') or '-'}\n"
                f"arquivo: {self.path}")
