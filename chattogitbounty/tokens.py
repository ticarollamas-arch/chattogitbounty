"""Gerenciador leve de orçamento de tokens.

Sem tokenizer pesado (economia de RAM): estima por caracteres, conhece o limite
de contexto aproximado de cada modelo e sabe cortar saídas enormes de ferramentas
e remover duplicatas, para o contexto caber sem compactar à toa.
"""
from __future__ import annotations

import json

# limites de contexto aproximados (conservadores) por trecho do nome do modelo
MODEL_CONTEXT = {
    "gpt-oss-20b": 8192, "gpt-oss-120b": 8192,
    "llama-3.3-70b": 128000, "llama-3.1": 128000,
    "kimi-k2": 128000, "qwen3-32b": 32000, "qwen": 32000,
    "gemini-2.0-flash": 1000000, "gemini-1.5": 1000000, "gemini": 1000000,
    "gpt-4o": 128000, "gpt-4.1": 1000000, "o4": 200000, "gpt-4": 128000,
    "claude-3-5": 200000, "claude-3-7": 200000, "claude": 200000,
    "deepseek": 64000,
    "llama-3.3-70b-instruct": 128000,
}
DEFAULT_CONTEXT = 32000
CHARS_PER_TOKEN = 3.6


def cap_for(model: str) -> int:
    m = (model or "").lower()
    # usa o limite do trecho de nome mais específico (mais longo) que casar
    for key, val in sorted(MODEL_CONTEXT.items(), key=lambda kv: -len(kv[0])):
        if key in m:
            return val
    return DEFAULT_CONTEXT


def estimate(messages) -> int:
    return int(len(json.dumps(messages, ensure_ascii=False)) / CHARS_PER_TOKEN)


def budget(model: str, configured: int) -> int:
    """Teto de contexto a mirar: o menor entre o configurado e ~60% da janela do modelo,
    reservando espaço para a resposta."""
    return max(2000, min(configured, int(cap_for(model) * 0.6)))


def trim_tool_outputs(messages, target_tokens: int, keep_last: int = 4) -> int:
    """Encolhe as maiores saídas de ferramenta antigas até caber no alvo. Retorna
    quantas mensagens foram cortadas. Preserva as últimas `keep_last` mensagens."""
    cut = 0
    protected = set(range(max(0, len(messages) - keep_last), len(messages)))
    # índices de mensagens de ferramenta, das maiores para as menores
    idx = sorted((i for i, m in enumerate(messages)
                  if m.get("role") == "tool" and i not in protected),
                 key=lambda i: -len(str(messages[i].get("content", ""))))
    for i in idx:
        if estimate(messages) <= target_tokens:
            break
        c = str(messages[i].get("content", ""))
        if len(c) > 600:
            messages[i]["content"] = c[:400] + f"\n… [saída truncada: {len(c)-500} caracteres] …\n" + c[-100:]
            cut += 1
    return cut


def dedupe_tool_outputs(messages) -> int:
    """Remove saídas de ferramenta idênticas e repetidas (mantém a primeira)."""
    seen, removed = {}, 0
    for m in messages:
        if m.get("role") == "tool":
            c = str(m.get("content", ""))
            if len(c) > 200:
                if c in seen:
                    m["content"] = "[idêntico a uma saída anterior — ver acima]"
                    removed += 1
                else:
                    seen[c] = True
    return removed
