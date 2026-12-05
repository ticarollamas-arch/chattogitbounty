"""Interpretação de respostas de sim/não (robusta e testável).

Isolada da interface para ser testada sem rich e reusada em qualquer prompt.
Aceita a resposta inteira (não só o 1º caractere) e nunca é ambígua.
"""
from __future__ import annotations

YES = {"s", "sim", "si", "y", "yes", "yeah", "claro", "pode", "ok", "okay", "aceito", "positivo"}
NO = {"n", "nao", "não", "no", "nope", "nunca", "cancela", "cancelar", "negativo"}


def verdict(ans: str) -> str:
    """Retorna 'yes', 'no' ou 'other' para a resposta inteira (sem acento/caixa)."""
    low = (ans or "").strip().lower()
    if low in YES:
        return "yes"
    if low in NO:
        return "no"
    return "other"
