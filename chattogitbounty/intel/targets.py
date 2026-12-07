"""Target Manager — normalização e identificação estável de alvos.

Um alvo pode ser:
    local      diretório/arquivo local (código-fonte disponível)
    repo       repositório GitHub declarado (sem material local ainda)
    domain     domínio/host (investigação sem material-fonte)

O `target_id` é derivado do alvo canônico (não do caminho absoluto), para que
duas sessões apontando para o mesmo alvo compartilhem identificador — e duas
sessões apontando para alvos diferentes **nunca** compartilhem.
"""
from __future__ import annotations

import hashlib
import os
import re
import subprocess
from dataclasses import dataclass, field
from pathlib import Path
from urllib.parse import urlparse

KIND_LOCAL = "local"
KIND_REPO = "repo"
KIND_DOMAIN = "domain"

_DOMAIN_RE = re.compile(r"^(?:\*\.)?(?:[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?\.)+[a-zA-Z]{2,}$")
_REPO_RE = re.compile(r"^(?:https?://)?(?:www\.)?github\.com/([A-Za-z0-9_.-]+)/([A-Za-z0-9_.-]+?)(?:\.git)?/?$")

_TEXT_EXT = {".py", ".js", ".ts", ".tsx", ".jsx", ".go", ".rb", ".php", ".java", ".kt", ".cs",
             ".c", ".h", ".cpp", ".rs", ".sh", ".sql", ".yml", ".yaml", ".json", ".toml",
             ".ini", ".cfg", ".conf", ".env", ".md", ".dockerfile", ".tf"}
_MANIFESTS = ("requirements.txt", "pyproject.toml", "setup.py", "package.json",
              "go.mod", "Gemfile", "pom.xml", "composer.json", "Cargo.toml", "Pipfile")
_SKIP_DIRS = {".git", "node_modules", "__pycache__", ".venv", "venv", "dist", "build",
              ".mypy_cache", ".pytest_cache", ".tox", "vendor", "target", "coverage"}

MAX_SCAN_FILES = 20000


class TargetError(ValueError):
    """Alvo vazio, ambíguo ou não reconhecido. Nunca inicia investigação."""


def _hash_id(canonical: str) -> str:
    return "TGT-" + hashlib.sha1(canonical.encode("utf-8")).hexdigest()[:10]


def _git(path: Path, *args: str) -> str:
    try:
        out = subprocess.run(["git", "-C", str(path), *args], capture_output=True,
                             text=True, timeout=10, check=False)
        return out.stdout.strip() if out.returncode == 0 else ""
    except (OSError, subprocess.SubprocessError):
        return ""


def _path_info(path: Path) -> dict:
    """Inventário real e limitado do material local (sem ler conteúdo ainda)."""
    info = {"files": 0, "text_files": 0, "bytes": 0, "languages": {}, "manifests": [],
            "has_git": (path / ".git").exists(), "git_head": "", "git_branch": "",
            "truncated": False}
    if path.is_file():
        info["files"] = 1
        info["bytes"] = path.stat().st_size
        info["languages"][path.suffix.lstrip(".") or "unknown"] = 1
        return info
    for root, dirs, files in os.walk(path):
        dirs[:] = sorted(d for d in dirs if d not in _SKIP_DIRS and not d.startswith("."))
        for name in files:
            full = Path(root) / name
            info["files"] += 1
            if info["files"] > MAX_SCAN_FILES:
                info["truncated"] = True
                break
            ext = full.suffix.lower()
            if ext in _TEXT_EXT or name.lower() in _MANIFESTS:
                info["text_files"] += 1
                lang = ext.lstrip(".") or name.lower()
                info["languages"][lang] = info["languages"].get(lang, 0) + 1
            if name in _MANIFESTS and name not in info["manifests"]:
                info["manifests"].append(name)
            try:
                info["bytes"] += full.stat().st_size
            except OSError:
                pass
        if info["truncated"]:
            break
    if info["has_git"]:
        info["git_head"] = _git(path, "rev-parse", "HEAD")[:40]
        info["git_branch"] = _git(path, "rev-parse", "--abbrev-ref", "HEAD")
    return info


def inventory_fingerprint(target: "Target", limit: int = 20000) -> str:
    """Impressão do inventário local (nome, tamanho, mtime), sem ler conteúdo.

    Serve para detectar deriva do alvo entre a criação da sessão e a retomada.
    Não é hash de conteúdo: alteração que preserve nome/tamanho/mtime não é
    detectada — limitação declarada no relatório, não silenciada.
    """
    if target is None or target.kind != KIND_LOCAL or not target.path:
        return ""
    path = Path(target.path)
    try:
        if path.is_file():
            st = path.stat()
            return hashlib.sha256(
                f"{path.name}\x00{st.st_size}\x00{st.st_mtime_ns}".encode()).hexdigest()[:16]
    except OSError:
        return ""
    h = hashlib.sha256()
    count = 0
    for root, dirs, files in os.walk(path):
        dirs[:] = sorted(d for d in dirs if d not in _SKIP_DIRS and not d.startswith("."))
        for name in sorted(files):
            full = Path(root) / name
            try:
                st = full.stat()
                rel = full.relative_to(path).as_posix()
            except (OSError, ValueError):
                continue
            h.update(f"{rel}\x00{st.st_size}\x00{st.st_mtime_ns}\n".encode("utf-8", "replace"))
            count += 1
            if count >= limit:
                return "truncated:" + h.hexdigest()[:16]
    head = (target.meta or {}).get("git_head") or ""
    return (head[:12] + ":" if head else "") + h.hexdigest()[:16]


@dataclass(frozen=True)
class Target:
    raw: str
    kind: str
    canonical: str
    target_id: str
    path: str | None = None
    meta: dict = field(default_factory=dict)

    @property
    def label(self) -> str:
        return self.canonical

    @property
    def has_local_material(self) -> bool:
        return self.kind == KIND_LOCAL and bool(self.path) and Path(self.path).exists()

    def to_dict(self) -> dict:
        return {"raw": self.raw, "kind": self.kind, "canonical": self.canonical,
                "target_id": self.target_id, "path": self.path, "meta": dict(self.meta)}

    @classmethod
    def from_dict(cls, data: dict) -> "Target":
        return cls(raw=data.get("raw", ""), kind=data.get("kind", KIND_DOMAIN),
                   canonical=data.get("canonical", ""), target_id=data.get("target_id", ""),
                   path=data.get("path"), meta=dict(data.get("meta") or {}))

    def describe(self) -> str:
        linhas = [f"alvo: {self.canonical}", f"identificador: {self.target_id}",
                  f"tipo: {self.kind}", f"origem informada: {self.raw}"]
        if self.path:
            linhas.append(f"caminho local: {self.path}")
        m = self.meta
        if m.get("files"):
            langs = sorted(m.get("languages", {}).items(), key=lambda kv: -kv[1])[:5]
            linhas.append(f"arquivos: {m['files']} (texto: {m.get('text_files', 0)}, "
                          f"{m.get('bytes', 0) // 1024} KiB)")
            if langs:
                linhas.append("linguagens: " + ", ".join(f"{k} ({v})" for k, v in langs))
        if m.get("manifests"):
            linhas.append("manifestos: " + ", ".join(m["manifests"]))
        if m.get("git_head"):
            linhas.append(f"git: {m.get('git_branch') or '-'} @ {m['git_head'][:12]}")
        return "\n".join(linhas)


def build_target(raw: str, cwd: Path | None = None) -> Target:
    """Converte a resposta em linguagem natural do usuário num alvo canônico.

    Levanta TargetError quando não é possível identificar um alvo — o chamador
    deve perguntar de novo em vez de assumir qualquer coisa.
    """
    text = (raw or "").strip().strip("'\"").lstrip("-• ").strip()
    if not text:
        raise TargetError("alvo vazio: nenhuma investigação pode iniciar sem alvo declarado.")
    if len(text) > 500:
        raise TargetError("resposta longa demais para ser um alvo; informe domínio, repositório ou caminho.")

    repo = _REPO_RE.match(text)
    if repo:
        canonical = f"github.com/{repo.group(1)}/{repo.group(2)}".lower()
        return Target(raw=text, kind=KIND_REPO, canonical=canonical,
                      target_id=_hash_id(canonical), meta={"host": "github.com",
                                                           "owner": repo.group(1),
                                                           "repo": repo.group(2)})

    # caminho local (existente) — aceita caminho relativo ao cwd
    candidate = Path(text).expanduser()
    if not candidate.is_absolute() and cwd is not None:
        candidate = Path(cwd) / candidate
    try:
        if candidate.exists():
            resolved = candidate.resolve()
            canonical = f"local:{resolved.as_posix()}".lower()
            return Target(raw=text, kind=KIND_LOCAL, canonical=canonical,
                          target_id=_hash_id(canonical), path=str(resolved),
                          meta=_path_info(resolved))
    except OSError:
        pass

    # domínio / host
    host_candidate = text
    if "://" in host_candidate:
        host_candidate = urlparse(host_candidate).hostname or ""
    else:
        host_candidate = host_candidate.split("/")[0].split(":")[0]
    host_candidate = host_candidate.lower().rstrip(".")
    if host_candidate and _DOMAIN_RE.match(host_candidate):
        return Target(raw=text, kind=KIND_DOMAIN, canonical=host_candidate,
                      target_id=_hash_id(host_candidate),
                      meta={"host": host_candidate, "has_local_material": False})

    raise TargetError(
        "não reconheci o alvo. Informe um domínio (ex.: app.exemplo.com), um repositório "
        "(ex.: https://github.com/org/repo) ou um caminho local existente.")
