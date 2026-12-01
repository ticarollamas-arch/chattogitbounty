"""Artefatos: zip, banner SVG no layout do GitHub da Ana, conversão SVG→PNG."""
from __future__ import annotations

import fnmatch
import os
import shutil
import subprocess
import zipfile
from html import escape
from pathlib import Path

from . import ToolContext, tool
from .files import SKIP_DIRS

DEFAULT_EXCLUDE = ["*.pyc", ".env", "*.key", "*.pem", ".DS_Store", "*.zip"]


@tool("create_zip",
      "Compacta uma pasta num .zip (ignora .git, node_modules, caches, .env e chaves). "
      "Use depois de README, imagens e CSV estarem prontos.",
      {"properties": {
          "source_dir": {"type": "string"},
          "output": {"type": "string", "description": "caminho do .zip (padrão: <pasta>.zip)"},
          "exclude": {"type": "array", "items": {"type": "string"}}},
       "required": ["source_dir"]},
      risk="write", summary=lambda a: a.get("source_dir", ""))
def create_zip(ctx: ToolContext, source_dir: str, output: str = "", exclude: list | None = None) -> str:
    src = ctx.resolve(source_dir)
    if not src.is_dir():
        return f"ERRO: {src} não é pasta."
    out = ctx.resolve(output) if output else src.parent / f"{src.name}.zip"
    pats = DEFAULT_EXCLUDE + list(exclude or [])
    n = 0
    with zipfile.ZipFile(out, "w", zipfile.ZIP_DEFLATED, compresslevel=9) as z:
        for dp, dns, fns in os.walk(src):
            dns[:] = [d for d in dns if d not in SKIP_DIRS]
            for fn in fns:
                if any(fnmatch.fnmatch(fn, p) for p in pats):
                    continue
                p = Path(dp) / fn
                if p.resolve() == out.resolve():
                    continue
                z.write(p, Path(src.name) / p.relative_to(src))
                n += 1
    with zipfile.ZipFile(out) as z:
        names = z.namelist()
    listing = "\n".join(names[:80]) + ("\n…" if len(names) > 80 else "")
    return f"ZIP criado: {out} ({n} arquivos, {out.stat().st_size/1024:.1f} KB)\n{listing}"


def banner_svg(title: str, subtitle: str = "", tagline: str = "",
               badges: list | None = None, terminal: list | None = None,
               footer: str = "cyberhuntlab.com.br", accent: str = "purple") -> str:
    """Mesmo layout do banner do perfil: 1200x340, grade, brilhos, hexágono >_, selos."""
    badges = badges or ["Bug Bounty", "Red Team", "Open Source"]
    terminal = terminal if terminal is not None else [
        "$ scope --check program.json", "[ok] alvo dentro do escopo autorizado",
        "$ recon --passive --rate 2/s", "[i] evidência registrada · aguardando revisão"]
    glow = {"purple": "#8B5CF6", "cyan": "#22D3EE", "red": "#EF4444"}.get(accent, accent)
    colors = [("#8B5CF6", "#C4B5FD"), ("#EF4444", "#FCA5A5"), ("#22D3EE", "#67E8F9"),
              ("#A855F7", "#E9D5FF")]
    title_size = 52 if len(title) <= 22 else max(34, int(52 * 22 / len(title)))
    # selos
    sel, x = [], 260
    for i, b in enumerate(badges[:4]):
        w = max(150, 22 + len(b) * 9)
        stroke, fill = colors[i % len(colors)]
        sel.append(f'    <rect x="{x}" y="246" width="{w}" height="34" rx="17" fill="#0F172A" stroke="{stroke}"/>\n'
                   f'    <text x="{x + w/2:.0f}" y="268" text-anchor="middle" fill="{fill}">{escape(b)}</text>')
        x += w + 14
    term = "\n".join(f'    <text x="830" y="{60 + 20*i}">{escape(l)}</text>' for i, l in enumerate(terminal[:5]))
    return f'''<svg xmlns="http://www.w3.org/2000/svg" width="1200" height="340" viewBox="0 0 1200 340" role="img" aria-label="{escape(title)} — {escape(subtitle)}">
  <defs>
    <linearGradient id="bg" x1="0" y1="0" x2="1" y2="1">
      <stop offset="0" stop-color="#070B14"/><stop offset="0.6" stop-color="#0D1526"/><stop offset="1" stop-color="#1A0B2E"/>
    </linearGradient>
    <linearGradient id="ac" x1="0" y1="0" x2="1" y2="0">
      <stop offset="0" stop-color="#22D3EE"/><stop offset="0.55" stop-color="#8B5CF6"/><stop offset="1" stop-color="#EF4444"/>
    </linearGradient>
    <linearGradient id="tt" x1="0" y1="0" x2="1" y2="0">
      <stop offset="0" stop-color="#F5F3FF"/><stop offset="0.6" stop-color="#C4B5FD"/><stop offset="1" stop-color="#A78BFA"/>
    </linearGradient>
    <radialGradient id="glow" cx="0.12" cy="0.5" r="0.38">
      <stop offset="0" stop-color="{glow}" stop-opacity="0.42"/><stop offset="1" stop-color="{glow}" stop-opacity="0"/>
    </radialGradient>
    <radialGradient id="glowR" cx="0.95" cy="0.1" r="0.4">
      <stop offset="0" stop-color="#EF4444" stop-opacity="0.18"/><stop offset="1" stop-color="#EF4444" stop-opacity="0"/>
    </radialGradient>
    <pattern id="grid" width="28" height="28" patternUnits="userSpaceOnUse">
      <path d="M28 0H0V28" fill="none" stroke="#1E293B" stroke-width="1"/>
    </pattern>
  </defs>

  <rect width="1200" height="340" rx="20" fill="url(#bg)"/>
  <rect width="1200" height="340" rx="20" fill="url(#grid)" opacity="0.5"/>
  <rect width="1200" height="340" rx="20" fill="url(#glow)"/>
  <rect width="1200" height="340" rx="20" fill="url(#glowR)"/>

  <g font-family="JetBrains Mono, Consolas, monospace" font-size="13" fill="#3F4A63">
{term}
  </g>

  <g transform="translate(70 92)">
    <path d="M78 0 146 39v78L78 156 10 117V39Z" fill="#070B14" stroke="url(#ac)" stroke-width="6"/>
    <path d="M50 58l26 20-26 20" fill="none" stroke="#22D3EE" stroke-width="9" stroke-linecap="round" stroke-linejoin="round"/>
    <path d="M84 102h28" stroke="#EF4444" stroke-width="9" stroke-linecap="round"/>
  </g>

  <text x="260" y="140" font-family="Segoe UI, Inter, Helvetica, Arial, sans-serif" font-size="{title_size}" font-weight="700" fill="url(#tt)">{escape(title)}</text>
  <text x="260" y="184" font-family="Segoe UI, Inter, Helvetica, Arial, sans-serif" font-size="25" fill="#CBD5E1">{escape(subtitle)}</text>
  <text x="260" y="222" font-family="JetBrains Mono, Consolas, monospace" font-size="19" fill="#22D3EE">{escape(tagline)}</text>

  <g font-family="Segoe UI, Inter, Helvetica, Arial, sans-serif" font-size="15" font-weight="600">
{chr(10).join(sel)}
  </g>

  <text x="1130" y="314" text-anchor="end" font-family="Segoe UI, Inter, Helvetica, Arial, sans-serif" font-size="15" fill="#64748B">{escape(footer)}</text>
  <rect x="0" y="332" width="1200" height="8" fill="url(#ac)"/>
</svg>
'''


@tool("make_banner",
      "Gera um banner SVG 1200x340 no MESMO layout do banner do GitHub da Ana (hexágono >_, "
      "gradiente ciano→roxo→vermelho, selos, terminal decorativo). Opcionalmente gera PNG.",
      {"properties": {
          "output": {"type": "string", "description": "ex: assets/banner.svg"},
          "title": {"type": "string"}, "subtitle": {"type": "string"},
          "tagline": {"type": "string"},
          "badges": {"type": "array", "items": {"type": "string"}},
          "terminal_lines": {"type": "array", "items": {"type": "string"}},
          "footer": {"type": "string"},
          "png": {"type": "boolean"}},
       "required": ["output", "title"]},
      risk="write", summary=lambda a: f"{a.get('output')} · {a.get('title')}")
def make_banner(ctx: ToolContext, output: str, title: str, subtitle: str = "", tagline: str = "",
                badges: list | None = None, terminal_lines: list | None = None,
                footer: str = "cyberhuntlab.com.br", png: bool = False) -> str:
    out = ctx.resolve(output)
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(banner_svg(title, subtitle, tagline, badges, terminal_lines, footer), "utf-8")
    msg = f"Banner SVG: {out}"
    if png:
        msg += "\n" + svg_to_png(ctx, str(out))
    return msg


@tool("svg_to_png", "Converte SVG em PNG (cairosvg, rsvg-convert, inkscape ou Chromium/Playwright).",
      {"properties": {"svg_path": {"type": "string"}, "output": {"type": "string"},
                      "scale": {"type": "number"}},
       "required": ["svg_path"]},
      risk="write", summary=lambda a: a.get("svg_path", ""))
def svg_to_png(ctx: ToolContext, svg_path: str, output: str = "", scale: float = 2.0) -> str:
    src = ctx.resolve(svg_path)
    out = ctx.resolve(output) if output else src.with_suffix(".png")
    try:
        import cairosvg  # type: ignore
        cairosvg.svg2png(url=str(src), write_to=str(out), scale=scale)
        return f"PNG: {out}"
    except Exception:
        pass
    if shutil.which("rsvg-convert"):
        subprocess.run(["rsvg-convert", "-z", str(scale), "-o", str(out), str(src)], check=False)
        if out.exists():
            return f"PNG: {out}"
    if shutil.which("inkscape"):
        subprocess.run(["inkscape", str(src), "--export-type=png", f"--export-filename={out}"], check=False)
        if out.exists():
            return f"PNG: {out}"
    try:
        from playwright.sync_api import sync_playwright  # type: ignore
        svg = src.read_text("utf-8")
        with sync_playwright() as p:
            b = p.chromium.launch()
            pg = b.new_page(viewport={"width": 1200, "height": 340}, device_scale_factor=scale)
            pg.set_content(f"<html><body style='margin:0;background:transparent'>{svg}</body></html>")
            pg.locator("svg").screenshot(path=str(out), omit_background=True)
            b.close()
        return f"PNG: {out}"
    except Exception as e:
        return f"Não consegui converter para PNG ({e}). Instale: pip install cairosvg"
