"""Compatibilidade retroativa.

Na v1 este módulo trazia o GroqClient. Na 2.0 a camada de IA é multi-provedor
(ver providers.py). Mantemos aqui os mesmos nomes de exceção e um GroqClient
fino (Groq é compatível com OpenAI) para não quebrar código/testes antigos.
"""
from __future__ import annotations

from .providers import (  # noqa: F401
    AuthError,
    ContextTooLarge,
    LLMError,
    Provider,
    StreamEvent,
    ToolUseFailed,
)


class GroqClient(Provider):
    """Cliente Groq legado, hoje um Provider('groq')."""

    def __init__(self, api_key: str, model: str = "", base_url: str = "",
                 timeout: float = 120.0, max_retries: int = 4):
        super().__init__("groq", api_key, model, base_url, timeout, max_retries)
