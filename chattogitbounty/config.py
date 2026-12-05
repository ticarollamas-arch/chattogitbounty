"""Configuração persistente: provedores de IA, modo de permissão, limites.

Segredos ficam em ~/.chattogitbounty/config.json com permissão 600.
Variáveis de ambiente (GROQ_API_KEY, GEMINI_API_KEY, OPENAI_API_KEY,
ANTHROPIC_API_KEY, DEEPSEEK_API_KEY, OPENROUTER_API_KEY, GITHUB_TOKEN)
têm prioridade sobre o arquivo.
"""
from __future__ import annotations

import json
import os
import stat
from dataclasses import asdict, dataclass, field
from pathlib import Path

from .providers import PROVIDER_META, PROVIDER_ORDER_DEFAULT

APP_NAME = "ChatToGitBounty"
APP_DIR = Path(os.environ.get("CTGB_HOME", Path.home() / ".chattogitbounty"))
CONFIG_FILE = APP_DIR / "config.json"
SESSIONS_DIR = APP_DIR / "sessions"
HISTORY_FILE = APP_DIR / "history.txt"
GLOBAL_SCOPE_FILE = APP_DIR / "scope.json"
AUDIT_LOG = APP_DIR / "audit.log"
CASES_DIR = APP_DIR / "casos"

# plan: só análise · ask: executa com aprovação · auto: executa o permitido no escopo
# soc: monitoramento defensivo (só leitura) · lab: laboratório isolado
MODES = ("plan", "ask", "auto", "soc", "lab")
DEFAULT_PROVIDER = "groq"


@dataclass
class Config:
    providers: dict = field(default_factory=dict)   # nome -> {api_key, model, base_url, enabled}
    provider_order: list = field(default_factory=lambda: list(PROVIDER_ORDER_DEFAULT))
    active_provider: str = DEFAULT_PROVIDER
    github_token: str = ""
    mode: str = "ask"
    especializacao: str = ""          # persona ativa (ver agents.py); "" = geral
    temperature: float = 0.3
    max_tokens: int = 8192
    max_steps: int = 40
    compact_at_tokens: int = 30000
    tool_output_limit: int = 14000
    allow_install: bool = False        # pode instalar ferramentas ausentes (sempre pede antes)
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
        cfg._migrate_v1(data)
        cfg._apply_env()
        if cfg.mode not in MODES:
            cfg.mode = "ask"
        if cfg.active_provider not in PROVIDER_META:
            cfg.active_provider = DEFAULT_PROVIDER
        # garante uma entrada por provedor conhecido
        for name, meta in PROVIDER_META.items():
            cfg.providers.setdefault(name, {})
            cfg.providers[name].setdefault("api_key", "")
            cfg.providers[name].setdefault("model", meta["default_model"])
            cfg.providers[name].setdefault("base_url", "")
            cfg.providers[name].setdefault("enabled", True)
        for name in PROVIDER_ORDER_DEFAULT:
            if name not in cfg.provider_order:
                cfg.provider_order.append(name)
        return cfg

    def _migrate_v1(self, data: dict) -> None:
        """Converte o config.json antigo (v1, só Groq) para o novo formato."""
        if "groq_api_key" in data and data.get("groq_api_key"):
            g = self.providers.setdefault("groq", {})
            g.setdefault("api_key", data["groq_api_key"])
            g.setdefault("enabled", True)
        old_model = data.get("model")
        if old_model:
            # o antigo padrão pesado vira o novo modelo rápido do Groq
            if old_model == "openai/gpt-oss-120b":
                old_model = PROVIDER_META["groq"]["default_model"]
            self.providers.setdefault("groq", {}).setdefault("model", old_model)

    def _apply_env(self) -> None:
        for name, meta in PROVIDER_META.items():
            env = os.environ.get(meta["env"])
            if env:
                self.providers.setdefault(name, {})["api_key"] = env
                self.providers[name].setdefault("enabled", True)
        self.github_token = os.environ.get("GITHUB_TOKEN",
                                           os.environ.get("GH_TOKEN", self.github_token))
        if os.environ.get("CTGB_PROVIDER") in PROVIDER_META:
            self.active_provider = os.environ["CTGB_PROVIDER"]

    def save(self) -> None:
        APP_DIR.mkdir(parents=True, exist_ok=True)
        tmp = CONFIG_FILE.with_suffix(".tmp")
        tmp.write_text(json.dumps(asdict(self), indent=2, ensure_ascii=False), "utf-8")
        try:
            os.chmod(tmp, stat.S_IRUSR | stat.S_IWUSR)
        except OSError:
            pass
        tmp.replace(CONFIG_FILE)

    # ------------------------------------------------------------------ helpers
    def provider_key(self, name: str) -> str:
        return (self.providers.get(name) or {}).get("api_key", "")

    def provider_model(self, name: str) -> str:
        p = self.providers.get(name) or {}
        return p.get("model") or PROVIDER_META[name]["default_model"]

    def configured_providers(self) -> list[str]:
        """Provedores com chave e habilitados, na ordem de fallback, com o ativo na frente."""
        order = [self.active_provider] + [p for p in self.provider_order if p != self.active_provider]
        out = []
        for name in order:
            p = self.providers.get(name) or {}
            if p.get("api_key") and p.get("enabled", True) and name not in out:
                out.append(name)
        return out

    def build_router(self):
        """Monta o Router com os provedores configurados (import tardio para evitar ciclo)."""
        from .providers import Provider, Router
        provs = []
        for name in self.configured_providers():
            p = self.providers.get(name) or {}
            provs.append(Provider(name, p.get("api_key", ""), p.get("model", ""),
                                  p.get("base_url", "")))
        return Router(provs)

    @property
    def active_model(self) -> str:
        return self.provider_model(self.active_provider)


def mask(secret: str) -> str:
    if not secret:
        return "(não configurado)"
    if len(secret) <= 10:
        return "•" * len(secret)
    return f"{secret[:4]}…{secret[-4:]}"
