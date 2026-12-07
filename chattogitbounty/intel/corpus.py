"""Corpus de leitura — uma única varredura de arquivos por investigação.

Antes, cada analisador caminhava o diretório e relia os arquivos. Além do custo,
isso permitia divergência entre analisadores (um lê o arquivo, outro lê uma
versão alterada no meio da execução). O `Corpus` é carregado uma vez pela etapa
de inventário e compartilhado por `codeanalysis`, `api`, `logic` e `deps`.
"""
from __future__ import annotations

from dataclasses import dataclass, field
from pathlib import Path

from .codeanalysis import MAX_FILE_BYTES, _is_binary

MAX_FILES = 2500
MAX_TOTAL_BYTES = 24_000_000


@dataclass
class CorpusFile:
    rel: str
    abs: str
    size: int
    text: str


@dataclass
class Corpus:
    root: Path
    files: list[CorpusFile] = field(default_factory=list)
    skipped: list[str] = field(default_factory=list)
    truncated: bool = False

    # ------------------------------------------------------------ acesso
    def texts(self) -> dict[str, str]:
        return {f.rel: f.text for f in self.files}

    def rel_paths(self) -> list[str]:
        return [f.rel for f in self.files]

    @property
    def total_bytes(self) -> int:
        return sum(f.size for f in self.files)

    def get(self, rel: str) -> str | None:
        return next((f.text for f in self.files if f.rel == rel), None)

    # ------------------------------------------------------------ carga
    @classmethod
    def load(cls, root: Path) -> "Corpus":
        from .codeanalysis import collect_files

        root = Path(root)
        corpus = cls(root=root)
        if root.is_file():
            text = _read(root)
            if text is not None:
                corpus.files.append(CorpusFile(root.name, str(root), root.stat().st_size, text))
            return corpus

        infos, skipped = collect_files(root)
        corpus.skipped = list(skipped)
        total = 0
        for info in infos:
            if total + info["size"] > MAX_TOTAL_BYTES:
                corpus.skipped.append(f"{info['rel']} (orçamento de bytes esgotado)")
                corpus.truncated = True
                continue
            text = _read(Path(info["abs"]))
            if text is None:
                corpus.skipped.append(f"{info['rel']} (binário ou ilegível)")
                continue
            total += info["size"]
            corpus.files.append(CorpusFile(info["rel"], info["abs"], info["size"], text))
            if len(corpus.files) >= MAX_FILES:
                corpus.skipped.append(f"limite de {MAX_FILES} arquivos atingido")
                corpus.truncated = True
                break
        return corpus

    def summary(self) -> dict:
        idiomas: dict[str, int] = {}
        for f in self.files:
            ext = Path(f.rel).suffix.lower().lstrip(".") or Path(f.rel).name
            idiomas[ext] = idiomas.get(ext, 0) + 1
        return {"files": len(self.files), "bytes": self.total_bytes,
                "skipped": len(self.skipped), "truncated": self.truncated,
                "languages": dict(sorted(idiomas.items(), key=lambda kv: -kv[1]))}


def _read(path: Path) -> str | None:
    try:
        with path.open("rb") as fh:
            sample = fh.read(4096)
            if _is_binary(sample):
                return None
            fh.seek(0)
            return fh.read(MAX_FILE_BYTES).decode("utf-8", errors="replace")
    except OSError:
        return None
