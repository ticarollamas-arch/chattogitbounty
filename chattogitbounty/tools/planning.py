"""Plano de execução visível (checklist) e pergunta ao usuário."""
from __future__ import annotations

from rich.text import Text

from . import ToolContext, tool

ICON = {"pending": ("○", "#64748B"), "in_progress": ("◐", "#C4B5FD"), "done": ("●", "#22C55E"),
        "blocked": ("✕", "#EF4444")}


@tool("update_plan",
      "Cria/atualiza o plano da tarefa (checklist visível ao usuário). Use em tarefas com 3+ passos; "
      "mantenha exatamente um item in_progress e marque done assim que concluir.",
      {"properties": {"items": {"type": "array", "items": {
          "type": "object",
          "properties": {"step": {"type": "string"},
                         "status": {"type": "string", "enum": ["pending", "in_progress", "done", "blocked"]}},
          "required": ["step", "status"]}}},
       "required": ["items"]},
      risk="read", summary=lambda a: f"{len(a.get('items', []))} passos")
def update_plan(ctx: ToolContext, items: list) -> str:
    ctx.plan_items = items
    t = Text()
    for it in items:
        icon, color = ICON.get(it.get("status", "pending"), ICON["pending"])
        style = f"{color} strike" if it.get("status") == "done" else color
        t.append(f"  {icon} ", style=color)
        t.append(f"{it.get('step', '')}\n", style=style)
    ctx.console.print(t, end="")
    done = sum(1 for i in items if i.get("status") == "done")
    return f"Plano atualizado ({done}/{len(items)} concluídos)."


@tool("ask_user",
      "Faz uma pergunta ao usuário quando falta uma decisão que só ele pode tomar "
      "(credencial, escopo, escolha de produto). Não use para pedir permissão de continuar.",
      {"properties": {"question": {"type": "string"}}, "required": ["question"]},
      risk="read", summary=lambda a: a.get("question", "")[:80])
def ask_user(ctx: ToolContext, question: str) -> str:
    ctx.console.print(Text(f"\n? {question}", style="bold #C4B5FD"))
    try:
        ans = input("  › ").strip()
    except (EOFError, KeyboardInterrupt):
        ans = ""
    return ans or "(o usuário não respondeu; siga com a opção mais segura e razoável)"
