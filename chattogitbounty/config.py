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
import tempfile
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
MODES = ("plan", "ask", "auto", "soc", "lab", "dfir", "appsec")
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
    min_ram_mb: int = 450              # piso de RAM p/ ferramentas pesadas (guarda de recursos)
    allow_install: bool = False        # pode instalar ferramentas ausentes (sempre pede antes)
    git_name: str = ""
    git_email: str = ""
    extra: dict = field(default_factory=dict)

    free_only: bool = False

    # ------------------------------------------------------------------
    @classmethod
    def load(cls) -> "Config":
        data: dict = {}
        if CONFIG_FILE.exists():
            try:
                data = json.loads(CONFIG_FILE.read_text("utf-8"))
            except (OSError, json.JSONDecodeError) as exc:
                raise ValueError("Configuração ilegível; arquivo original preservado.") from exc
        if not isinstance(data, dict):
            raise ValueError("Configuração inválida; arquivo original preservado.")
        known = {k: v for k, v in data.items() if k in cls.__dataclass_fields__}
        cfg = cls(**known)
        cfg._normalize_accounts(data)
        cfg._migrate_v1(data)
        cfg._apply_env()
        if cfg.mode not in MODES:
            cfg.mode = "ask"
        if not isinstance(cfg.active_provider, str):
            cfg.active_provider = DEFAULT_PROVIDER
        if cfg.active_provider.split("#", 1)[0] not in PROVIDER_META:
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

    def _normalize_accounts(self, data):
        # Keep unknown accounts intact; do not make them routable.
        if not isinstance(self.providers, dict):
            raise ValueError("providers inválido; arquivo original preservado")
        accounts = data.get("accounts", {})
        if isinstance(accounts, dict):
            for name, value in accounts.items():
                if isinstance(value, dict):
                    self.providers.setdefault(name, value.copy())
        for name, value in self.providers.items():
            if not isinstance(value, dict):
                raise ValueError("Conta inválida; arquivo original preservado.")
            if "api_key" not in value and isinstance(value.get("key"), str):
                value["api_key"] = value["key"]
            if "api_key" in value and not isinstance(value["api_key"], str):
                raise ValueError("Credencial inválida; arquivo original preservado.")
        if not isinstance(self.provider_order, list):
            self.provider_order = list(PROVIDER_ORDER_DEFAULT)
        self.provider_order = [n for n in self.provider_order if isinstance(n, str)]
        for name in self.providers:
            if name not in self.provider_order:
                self.provider_order.append(name)

    def _migrate_v1(self, data: dict) -> None:
        """Converte o config.json antigo (v1, só Groq) para o novo formato."""
        if "groq_api_key" in data and data.get("groq_api_key") and "groq" not in self.providers:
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
        if os.environ.get("CTGB_MIN_RAM_MB"):
            try:
                self.min_ram_mb = max(0, int(os.environ["CTGB_MIN_RAM_MB"]))
            except ValueError:
                pass

    def save(self) -> None:
        APP_DIR.mkdir(parents=True, exist_ok=True)
        atomic_json(CONFIG_FILE, asdict(self))

    # ------------------------------------------------------------------ helpers
    def provider_key(self, name: str) -> str:
        return (self.providers.get(name) or {}).get("api_key", "")

    def provider_model(self, name: str) -> str:
        p = self.providers.get(name) or {}
        return p.get("model") or PROVIDER_META.get(name.split("#", 1)[0], {}).get("default_model", "")

    def configured_providers(self) -> list[str]:
        """Provedores com chave e habilitados, na ordem de fallback, com o ativo na frente."""
        order = [self.active_provider] + [p for p in self.provider_order if p != self.active_provider] + list(self.providers)
        out = []
        for name in order:
            p = self.providers.get(name) or {}
            if (isinstance(p, dict) and name.split("#", 1)[0] in PROVIDER_META
                    and p.get("api_key") and p.get("enabled", True) and name not in out
                    and not self.free_only):
                out.append(name)
        return out

    def build_router(self):
        """Monta o Router com os provedores configurados (import tardio para evitar ciclo)."""
        from .providers import Provider, Router
        provs = []
        for name in self.configured_providers():
            p = self.providers.get(name) or {}
            prov = Provider(name.split("#", 1)[0], p.get("api_key", ""), p.get("model", ""),
                            p.get("base_url", ""))
            prov.account_id = name
            provs.append(prov)
        return Router(provs)

    @property
    def active_model(self) -> str:
        return self.provider_model(self.active_provider)


def mask(secret: str) -> str:
    if not secret:
        return "(não configurado)"
    if len(secret) <= 10:
        return "(cadastrada)"
    return "(cadastrada)"


def atomic_json(path: Path, data) -> None:
    path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
    fd, name = tempfile.mkstemp(prefix=".ctgb-", dir=path.parent)
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as stream:
            json.dump(data, stream, ensure_ascii=False, indent=2)
            stream.flush()
            os.fsync(stream.fileno())
        os.replace(name, path)
    finally:
        if os.path.exists(name):
            os.unlink(name)
