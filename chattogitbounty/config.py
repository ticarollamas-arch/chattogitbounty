"""Configuração persistente: tokens, modelo, modo de permissão.

Os segredos ficam em ~/.chattogitbounty/config.json com permissão 600.
Variáveis de ambiente (GROQ_API_KEY, GITHUB_TOKEN) têm prioridade.
"""
from __future__ import annotations

import json
import os
import stat
from dataclasses import asdict, dataclass, field
from pathlib import Path

APP_NAME = "ChatToGitBounty"
APP_DIR = Path(os.environ.get("CTGB_HOME", Path.home() / ".chattogitbounty"))
CONFIG_FILE = APP_DIR / "config.json"
SESSIONS_DIR = APP_DIR / "sessions"
HISTORY_FILE = APP_DIR / "history.txt"
GLOBAL_SCOPE_FILE = APP_DIR / "scope.json"

DEFAULT_MODEL = "llama-3.3-70b-versatile"
FALLBACK_MODELS = [
    "llama-3.3-70b-versatile",
    "moonshotai/kimi-k2-instruct-0905",
    "openai/gpt-oss-120b",
    "qwen/qwen3-32b",
    "openai/gpt-oss-20b",
]

MODES = ("ask", "auto", "plan")


@dataclass
class Config:
    groq_api_key: str = ""
    github_token: str = ""
    model: str = DEFAULT_MODEL
    mode: str = "ask"            # ask | auto | plan
    temperature: float = 0.3
    max_tokens: int = 8192
    max_steps: int = 40           # passos de ferramenta por pedido
    compact_at_tokens: int = 30000
    tool_output_limit: int = 14000
    git_name: str = ""
    git_email: str = ""
    extra: dict = field(default_factory=dict)

    # ------------------------------------------------------------------
    @classmethod
    def load(cls) -> "Config":
        data: dict = {}
        if CONFIG_FILE.exists():
            try:
                data = json.loads(CONFIG_FILE.read_text("utf-8"))
            except (OSError, json.JSONDecodeError):
                data = {}
        known = {k: v for k, v in data.items() if k in cls.__dataclass_fields__}
        cfg = cls(**known)
        # Migração: quem salvou o antigo modelo padrão (pesado, lento no plano
        # gratuito) passa automaticamente para o novo padrão rápido.
        if cfg.model == "openai/gpt-oss-120b":
            cfg.model = DEFAULT_MODEL
        cfg.groq_api_key = os.environ.get("GROQ_API_KEY", cfg.groq_api_key)
        cfg.github_token = os.environ.get("GITHUB_TOKEN", os.environ.get("GH_TOKEN", cfg.github_token))
        if os.environ.get("CTGB_MODEL"):
            cfg.model = os.environ["CTGB_MODEL"]
        if cfg.mode not in MODES:
            cfg.mode = "ask"
        return cfg

    def save(self) -> None:
        APP_DIR.mkdir(parents=True, exist_ok=True)
        tmp = CONFIG_FILE.with_suffix(".tmp")
        tmp.write_text(json.dumps(asdict(self), indent=2, ensure_ascii=False), "utf-8")
        try:
            os.chmod(tmp, stat.S_IRUSR | stat.S_IWUSR)
        except OSError:
            pass
        tmp.replace(CONFIG_FILE)


def mask(secret: str) -> str:
    if not secret:
        return "(não configurado)"
    if len(secret) <= 10:
        return "•" * len(secret)
    return f"{secret[:4]}…{secret[-4:]}"
