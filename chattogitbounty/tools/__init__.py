"""Registro de ferramentas do agente.

Cada ferramenta declara um nível de risco usado pelo sistema de permissões:
  read     – só leitura local (nunca pede confirmação)
  write    – cria/altera arquivos locais
  exec     – executa comandos no terminal
  network  – requisição de rede a alvo externo (passa pelo escopo)
  publish  – altera algo público/remoto (GitHub, deploy)
"""
from __future__ import annotations

import json
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Callable


@dataclass
class ToolContext:
    cwd: Path
    config: Any
    console: Any
    scope: Any
    ask: Callable[[str, str], bool]          # (titulo, detalhe) -> aprovado?
    plan_items: list = field(default_factory=list)
    bounty: Any = None                       # sessão de bounty persistente (.ctgb/bounty.json)

    def resolve(self, p: str) -> Path:
        path = Path(p).expanduser()
        if not path.is_absolute():
            path = self.cwd / path
        return path.resolve()


@dataclass
class Tool:
    name: str
    description: str
    parameters: dict
    risk: str
    func: Callable[..., str]
    summary: Callable[[dict], str] | None = None

    def schema(self) -> dict:
        return {"type": "function", "function": {
            "name": self.name, "description": self.description, "parameters": self.parameters}}


REGISTRY: dict[str, Tool] = {}


def tool(name: str, description: str, parameters: dict, risk: str = "read",
         summary: Callable[[dict], str] | None = None):
    def deco(fn):
        params = {"type": "object", "properties": parameters.get("properties", {}),
                  "required": parameters.get("required", [])}
        REGISTRY[name] = Tool(name, description, params, risk, fn, summary)
        return fn
    return deco


def all_schemas(read_only: bool = False) -> list[dict]:
    load_all()
    return [t.schema() for t in REGISTRY.values() if not read_only or t.risk == "read"]


def parse_args(raw: str) -> dict:
    raw = (raw or "").strip()
    if not raw:
        return {}
    try:
        v = json.loads(raw)
        return v if isinstance(v, dict) else {"value": v}
    except json.JSONDecodeError:
        # Alguns modelos mandam JSON com aspas simples ou vírgula sobrando.
        import ast
        try:
            v = ast.literal_eval(raw)
            if isinstance(v, dict):
                return v
        except (ValueError, SyntaxError):
            pass
        raise ValueError(f"argumentos não são JSON válido: {raw[:300]}")


_loaded = False


def load_all() -> None:
    global _loaded
    if _loaded:
        return
    from . import files, shell, web, github, artifacts, planning, security  # noqa: F401
    _loaded = True
