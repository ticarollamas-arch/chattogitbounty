"""Banner no mesmo layout do banner do GitHub da Ana Caroline Lamas.

Layout: fundo escuro, logo hexagonal com `>_` (ciano/vermelho) à esquerda,
nome grande, subtítulo, linha mono ciano, três selos (roxo/vermelho/ciano),
trecho de terminal decorativo à direita, rodapé cyberhuntlab.com.br e
barra em gradiente ciano → roxo → vermelho embaixo. Aqui o roxo domina.
"""
from __future__ import annotations

from rich.console import Console, Group
from rich.panel import Panel
from rich.table import Table
from rich.text import Text

from . import __version__

CYAN = "#22D3EE"
PURPLE = "#8B5CF6"
PURPLE_L = "#C4B5FD"
PURPLE_D = "#6D28D9"
RED = "#EF4444"
INK = "#E6EDF7"
MUTED = "#CBD5E1"
DIM = "#64748B"
BG = "#0B0F1E"


def _hex(c: str) -> tuple[int, int, int]:
    c = c.lstrip("#")
    return int(c[0:2], 16), int(c[2:4], 16), int(c[4:6], 16)


def _mix(a: str, b: str, t: float) -> str:
    ra, ga, ba = _hex(a)
    rb, gb, bb = _hex(b)
    return "#{:02X}{:02X}{:02X}".format(
        round(ra + (rb - ra) * t), round(ga + (gb - ga) * t), round(ba + (bb - ba) * t)
    )


def gradient_color(t: float, stops=(CYAN, PURPLE, RED), mid: float = 0.55) -> str:
    t = max(0.0, min(1.0, t))
    if t <= mid:
        return _mix(stops[0], stops[1], t / mid)
    return _mix(stops[1], stops[2], (t - mid) / (1 - mid))


def gradient_text(s: str, bold: bool = False, stops=(CYAN, PURPLE, RED)) -> Text:
    out = Text()
    n = max(1, len(s) - 1)
    for i, ch in enumerate(s):
        out.append(ch, style=f"{'bold ' if bold else ''}{gradient_color(i / n, stops)}")
    return out


def gradient_bar(width: int) -> Text:
    return gradient_text("▀" * width)


# Hexágono com ">_" — mesmo símbolo do banner do GitHub.
# Cada linha: lista de (texto, papel). Papéis: e=borda, c=chevron, u=underscore.
_HEX = [
    [("    ▗▄▄▄▄▄▄▄▄▖    ", "e")],
    [("  ▗▞▘        ▝▚▖  ", "e")],
    [(" ▐▘", "e"), ("  ╲", "c"), (" " * 9, ""), ("▝▌ ", "e")],
    [(" ▐", "e"), ("    ❯", "c"), (" " * 9, ""), ("▌ ", "e")],
    [(" ▐▖", "e"), ("  ╱  ", "c"), ("━━━━", "u"), ("   ", ""), ("▗▌ ", "e")],
    [("  ▝▚▖        ▗▞▘  ", "e")],
    [("    ▝▀▀▀▀▀▀▀▀▘    ", "e")],
]
HEX_WIDTH = 18


def hex_logo() -> Text:
    rows = len(_HEX)
    t = Text()
    for r, parts in enumerate(_HEX):
        edge = gradient_color(r / (rows - 1), (CYAN, PURPLE, RED))
        for seg, role in parts:
            style = {"e": f"bold {edge}", "c": f"bold {CYAN}", "u": f"bold {RED}"}.get(role, "")
            t.append(seg, style=style)
        if r < rows - 1:
            t.append("\n")
    return t


def _badge(label: str, color: str, text_color: str) -> Text:
    b = Text()
    b.append("(", style=color)
    b.append(f" {label} ", style=f"bold {text_color}")
    b.append(")", style=color)
    return b


def render_banner(console: Console, model: str = "", mode: str = "", compact: bool = False) -> None:
    width = min(console.width, 118)
    if compact or width < 70:
        t = Text()
        t.append("⬡ ", style=f"bold {PURPLE}")
        t.append_text(gradient_text("ChatToGitBounty 3.0 RC1", bold=True, stops=(PURPLE_L, PURPLE, RED)))
        t.append(f"  v{__version__}", style=DIM)
        console.print(t)
        console.print(gradient_bar(min(width, 60)))
        return

    title = gradient_text("ChatToGitBounty 3.0 RC1", bold=True, stops=(PURPLE_L, PURPLE, PURPLE_D))
    title.append(f"  v{__version__}", style=DIM)
    sub = Text("Kali Security Agent · controle do Kali por linguagem natural", style=f"bold {MUTED}")
    mono = Text("Red · Blue · Purple · Bug Bounty · DFIR · CyberHuntLab", style=CYAN)
    by = Text("by Ana Caroline Lamas", style=f"italic {PURPLE_L}")

    badges = Text()
    badges.append_text(_badge("Multi-IA", PURPLE, PURPLE_L))
    badges.append("  ")
    badges.append_text(_badge("Escopo primeiro", RED, "#FCA5A5"))
    badges.append("  ")
    badges.append_text(_badge("4 GB RAM", CYAN, "#67E8F9"))

    center = Group(Text(""), title, sub, mono, by, Text(""), badges)

    term = Text(style="#475569")
    term.append("$ scope --check program.json\n")
    term.append("[ok] alvo dentro do escopo\n")
    term.append("$ agent --mode ", style="#475569")
    term.append(f"{mode or 'ask'}\n", style=PURPLE_L)
    term.append("[i] evidência registrada\n")
    term.append("$ model ", style="#475569")
    term.append((model or "-")[:26], style=PURPLE_L)

    grid = Table.grid(padding=(0, 2), expand=True)
    grid.add_column(width=20, no_wrap=True)
    grid.add_column(ratio=1)
    if width >= 100:
        grid.add_column(width=30, no_wrap=True)
        grid.add_row(hex_logo(), center, Group(Text(""), term))
    else:
        grid.add_row(hex_logo(), center)

    footer = Text("cyberhuntlab.com.br", style=DIM, justify="right")
    inner = width - 4
    body = Group(grid, footer, gradient_bar(inner))
    console.print(
        Panel(body, border_style=PURPLE, style=f"on {BG}", width=width, padding=(0, 1))
    )
