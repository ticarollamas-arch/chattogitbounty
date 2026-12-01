"""Ferramentas de arquivos: ler, escrever, editar, listar, procurar."""
from __future__ import annotations

import fnmatch
import os
import re
import shutil
import subprocess
from pathlib import Path

from . import ToolContext, tool

SKIP_DIRS = {".git", "node_modules", "__pycache__", ".venv", "venv", ".mypy_cache",
             ".pytest_cache", "dist", "build", ".next", ".idea", ".tox"}


@tool("read_file",
      "Lê um arquivo de texto com números de linha. Use offset/limit para arquivos grandes.",
      {"properties": {
          "path": {"type": "string", "description": "Caminho do arquivo"},
          "offset": {"type": "integer", "description": "Linha inicial (1-based)"},
          "limit": {"type": "integer", "description": "Máximo de linhas (padrão 800)"}},
       "required": ["path"]},
      risk="read", summary=lambda a: a.get("path", ""))
def read_file(ctx: ToolContext, path: str, offset: int = 1, limit: int = 800) -> str:
    p = ctx.resolve(path)
    if not p.exists():
        return f"ERRO: {p} não existe."
    if p.is_dir():
        return f"ERRO: {p} é um diretório. Use list_dir."
    data = p.read_bytes()
    if b"\x00" in data[:4096]:
        return f"{p} é binário ({len(data)} bytes)."
    lines = data.decode("utf-8", errors="replace").splitlines()
    offset = max(1, int(offset or 1))
    limit = max(1, int(limit or 800))
    chunk = lines[offset - 1: offset - 1 + limit]
    body = "\n".join(f"{i:>6}\t{l}" for i, l in enumerate(chunk, start=offset))
    more = len(lines) - (offset - 1 + len(chunk))
    tail = f"\n… mais {more} linhas (use offset={offset + len(chunk)})" if more > 0 else ""
    return f"{p} ({len(lines)} linhas)\n{body}{tail}"


@tool("write_file",
      "Cria ou sobrescreve um arquivo com o conteúdo completo. Cria pastas automaticamente.",
      {"properties": {
          "path": {"type": "string"},
          "content": {"type": "string", "description": "Conteúdo completo do arquivo"}},
       "required": ["path", "content"]},
      risk="write", summary=lambda a: f"{a.get('path','')} ({len(a.get('content',''))} chars)")
def write_file(ctx: ToolContext, path: str, content: str) -> str:
    p = ctx.resolve(path)
    p.parent.mkdir(parents=True, exist_ok=True)
    existed = p.exists()
    p.write_text(content, encoding="utf-8")
    n = content.count("\n") + (1 if content and not content.endswith("\n") else 0)
    return f"{'Atualizado' if existed else 'Criado'}: {p} ({n} linhas)"


@tool("edit_file",
      "Substitui um trecho exato de um arquivo. old_string precisa ser único, "
      "a menos que replace_all=true. Inclua contexto suficiente para ser único.",
      {"properties": {
          "path": {"type": "string"},
          "old_string": {"type": "string"},
          "new_string": {"type": "string"},
          "replace_all": {"type": "boolean"}},
       "required": ["path", "old_string", "new_string"]},
      risk="write", summary=lambda a: a.get("path", ""))
def edit_file(ctx: ToolContext, path: str, old_string: str, new_string: str,
              replace_all: bool = False) -> str:
    p = ctx.resolve(path)
    if not p.exists():
        return f"ERRO: {p} não existe."
    text = p.read_text(encoding="utf-8", errors="replace")
    count = text.count(old_string)
    if count == 0:
        return "ERRO: old_string não encontrado. Leia o arquivo de novo e copie o trecho exato."
    if count > 1 and not replace_all:
        return f"ERRO: old_string aparece {count} vezes. Adicione contexto ou use replace_all."
    text = text.replace(old_string, new_string) if replace_all else text.replace(old_string, new_string, 1)
    p.write_text(text, encoding="utf-8")
    return f"Editado: {p} ({count if replace_all else 1} substituição(ões))"


@tool("list_dir", "Lista arquivos e pastas (árvore) até a profundidade indicada.",
      {"properties": {"path": {"type": "string"}, "depth": {"type": "integer"}}},
      risk="read", summary=lambda a: a.get("path", "."))
def list_dir(ctx: ToolContext, path: str = ".", depth: int = 2) -> str:
    root = ctx.resolve(path)
    if not root.is_dir():
        return f"ERRO: {root} não é diretório."
    out: list[str] = [str(root)]
    count = 0

    def walk(d: Path, level: int, prefix: str):
        nonlocal count
        try:
            items = sorted(d.iterdir(), key=lambda x: (not x.is_dir(), x.name.lower()))
        except PermissionError:
            return
        for it in items:
            if it.name in SKIP_DIRS:
                continue
            count += 1
            if count > 600:
                return
            if it.is_dir():
                out.append(f"{prefix}{it.name}/")
                if level < depth:
                    walk(it, level + 1, prefix + "  ")
            else:
                try:
                    size = it.stat().st_size
                except OSError:
                    size = 0
                out.append(f"{prefix}{it.name}  ({_human(size)})")

    walk(root, 1, "  ")
    if count > 600:
        out.append("  … (truncado)")
    return "\n".join(out)


@tool("glob_files", "Encontra arquivos por padrão glob, ex: '**/*.py'.",
      {"properties": {"pattern": {"type": "string"}, "path": {"type": "string"}},
       "required": ["pattern"]},
      risk="read", summary=lambda a: a.get("pattern", ""))
def glob_files(ctx: ToolContext, pattern: str, path: str = ".") -> str:
    root = ctx.resolve(path)
    res = []
    for p in root.glob(pattern):
        if any(part in SKIP_DIRS for part in p.parts):
            continue
        res.append(str(p.relative_to(root)) if p.is_relative_to(root) else str(p))
        if len(res) >= 500:
            break
    return "\n".join(sorted(res)) or "(nenhum arquivo)"


@tool("grep", "Procura regex no conteúdo dos arquivos. Retorna arquivo:linha:texto.",
      {"properties": {
          "pattern": {"type": "string"},
          "path": {"type": "string"},
          "glob": {"type": "string", "description": "Filtro de arquivos, ex: *.py"},
          "ignore_case": {"type": "boolean"}},
       "required": ["pattern"]},
      risk="read", summary=lambda a: a.get("pattern", ""))
def grep(ctx: ToolContext, pattern: str, path: str = ".", glob: str = "",
         ignore_case: bool = False) -> str:
    root = ctx.resolve(path)
    if shutil.which("rg"):
        cmd = ["rg", "-n", "--no-heading", "--max-columns", "300", "-m", "50"]
        if ignore_case:
            cmd.append("-i")
        if glob:
            cmd += ["-g", glob]
        cmd += ["--", pattern, str(root)]
        try:
            r = subprocess.run(cmd, capture_output=True, text=True, timeout=60)
            lines = r.stdout.splitlines()
            return "\n".join(lines[:400]) or "(sem resultados)"
        except (subprocess.SubprocessError, OSError):
            pass
    flags = re.IGNORECASE if ignore_case else 0
    try:
        rx = re.compile(pattern, flags)
    except re.error as e:
        return f"ERRO: regex inválida: {e}"
    res = []
    files = [root] if root.is_file() else _iter_files(root)
    for f in files:
        if glob and not fnmatch.fnmatch(f.name, glob):
            continue
        try:
            for i, line in enumerate(f.read_text("utf-8", errors="ignore").splitlines(), 1):
                if rx.search(line):
                    res.append(f"{f}:{i}:{line[:300]}")
                    if len(res) >= 400:
                        return "\n".join(res)
        except OSError:
            continue
    return "\n".join(res) or "(sem resultados)"


def _iter_files(root: Path):
    for dp, dns, fns in os.walk(root):
        dns[:] = [d for d in dns if d not in SKIP_DIRS]
        for fn in fns:
            yield Path(dp) / fn


def _human(n: int) -> str:
    for unit in ("B", "KB", "MB", "GB"):
        if n < 1024:
            return f"{n:.0f}{unit}"
        n /= 1024
    return f"{n:.1f}TB"
