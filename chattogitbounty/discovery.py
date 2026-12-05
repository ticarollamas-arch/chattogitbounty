"""Descoberta das ferramentas de segurança realmente instaladas no sistema.

Não assume nada: consulta o PATH, roda o comando de versão de cada ferramenta
do catálogo e lê ajuda/man quando a IA precisa dos parâmetros reais. Tudo com
timeout e stdin fechado, para nunca travar numa ferramenta interativa.
"""
from __future__ import annotations

import re
import shutil
import subprocess
from dataclasses import dataclass

from . import catalog

_VERSION_CACHE: dict[str, str] = {}


@dataclass
class Found:
    name: str
    category: str
    risk: str
    desc: str
    installed: bool
    path: str
    version: str
    needs_scope: bool
    install: str

    def to_dict(self) -> dict:
        return self.__dict__.copy()


def which(name: str) -> str:
    spec = catalog.get(name)
    candidates = [name] + (spec.aliases if spec else [])
    for c in candidates:
        p = shutil.which(c)
        if p:
            return p
    return ""


def _run(argv: list[str], timeout: int = 8) -> tuple[int, str]:
    try:
        p = subprocess.run(argv, capture_output=True, text=True, timeout=timeout,
                           stdin=subprocess.DEVNULL, errors="replace")
        return p.returncode, (p.stdout or "") + (p.stderr or "")
    except subprocess.TimeoutExpired:
        return 124, "TIMEOUT"
    except (FileNotFoundError, OSError) as e:
        return 127, str(e)


def probe_version(name: str) -> str:
    if name in _VERSION_CACHE:
        return _VERSION_CACHE[name]
    spec = catalog.get(name)
    path = which(name)
    if not path:
        _VERSION_CACHE[name] = ""
        return ""
    args = spec.version_args if spec else ["--version"]
    _, out = _run([path, *args], timeout=8)
    line = ""
    for ln in out.splitlines():
        ln = ln.strip()
        if ln:
            line = ln
            break
    m = re.search(r"\d+\.\d+(\.\d+)?", line)
    ver = (m.group(0) if m else line)[:60]
    _VERSION_CACHE[name] = ver
    return ver


def discover(category: str | None = None, only_installed: bool = False) -> list[Found]:
    out = []
    specs = catalog.for_category(category) if category else list(catalog.REGISTRY.values())
    for spec in sorted(specs, key=lambda s: s.name):
        path = which(spec.name)
        installed = bool(path)
        if only_installed and not installed:
            continue
        out.append(Found(
            name=spec.name, category=spec.category, risk=spec.risk, desc=spec.desc,
            installed=installed, path=path,
            version=probe_version(spec.name) if installed else "",
            needs_scope=spec.needs_scope, install=spec.install))
    return out


def installed_names() -> list[str]:
    return [f.name for f in discover(only_installed=True)]


def summary() -> dict:
    """Contagem por categoria: quantas instaladas / total."""
    tot: dict[str, list[int]] = {}
    for f in discover():
        c = tot.setdefault(f.category, [0, 0])
        c[1] += 1
        if f.installed:
            c[0] += 1
    return {catalog.CATEGORIES.get(k, k): v for k, v in sorted(tot.items())}


def help_text(name: str, limit: int = 6000) -> str:
    spec = catalog.get(name)
    path = which(name)
    if not path:
        pkg = spec.install if spec else name
        return f"'{name}' não está instalada. Pacote sugerido: {pkg or name}."
    args = spec.help_args if spec else ["--help"]
    _, out = _run([path, *args], timeout=10)
    if not out.strip():
        _, out = _run([path, "-h"], timeout=10)
    return out[:limit] or "(sem saída de ajuda)"


def man_summary(name: str, limit: int = 8000) -> str:
    if not which(name):
        return help_text(name, limit)
    rc, out = _run(["bash", "-c", f"man {name} 2>/dev/null | col -b"], timeout=12)
    if rc == 0 and out.strip():
        return out[:limit]
    return help_text(name, limit)


def missing(name: str) -> str | None:
    """Retorna o pacote sugerido se a ferramenta não estiver instalada, senão None."""
    if which(name):
        return None
    spec = catalog.get(name)
    return (spec.install if spec and spec.install else name)


def suggest_for_task(query: str, limit: int = 8) -> list[Found]:
    """Sugere ferramentas (instaladas primeiro) cuja descrição/categoria casa com o pedido."""
    q = query.lower()
    words = [w for w in re.split(r"\W+", q) if len(w) > 2]
    scored = []
    for spec in catalog.REGISTRY.values():
        hay = f"{spec.name} {spec.category} {catalog.CATEGORIES.get(spec.category,'')} {spec.desc}".lower()
        score = sum(hay.count(w) for w in words)
        if spec.name in q:
            score += 5
        if score:
            scored.append((score, spec))
    scored.sort(key=lambda x: (-x[0], x[1].name))
    found = []
    for _, spec in scored[: limit * 2]:
        inst = bool(which(spec.name))
        found.append(Found(spec.name, spec.category, spec.risk, spec.desc, inst,
                           which(spec.name), probe_version(spec.name) if inst else "",
                           spec.needs_scope, spec.install))
    found.sort(key=lambda f: (not f.installed,))
    return found[:limit]
