"""Ferramentas de segurança expostas ao agente.

Fazem a ponte entre o modelo e os subsistemas (discovery, runner, soc, wireless,
forensics, report). Toda a verificação de modo/escopo/root/confirmação acontece
dentro do runner — por isso estas ferramentas são de risco 'read' para o laço do
agente: quem decide executar é o runner, com um único pedido de aprovação.
"""
from __future__ import annotations

import json
import re
import shlex
import shutil
import subprocess
import sys
from pathlib import Path

from . import ToolContext, tool
from .. import agents, audit, catalog, discovery, forensics, report, resources, runner, soc, wireless
from .shell import BACKGROUND, _run_background, is_dangerous


# --------------------------------------------------------------- descoberta
@tool("discover_tools",
      "Lista as ferramentas de segurança do catálogo e quais estão instaladas neste Kali "
      "(com versão). Filtre por categoria para focar. Use antes de planejar uma operação.",
      {"properties": {"category": {"type": "string",
        "description": "categoria opcional: " + ", ".join(catalog.CATEGORIES)},
                      "only_installed": {"type": "boolean"}}},
      risk="read", summary=lambda a: a.get("category", "todas"))
def discover_tools(ctx: ToolContext, category: str = "", only_installed: bool = False) -> str:
    found = discovery.discover(category or None, only_installed)
    if not found:
        return "nenhuma ferramenta encontrada para esse filtro."
    linhas = []
    for f in found:
        mark = "●" if f.installed else "○"
        extra = f" v{f.version}" if f.version else (f"  (instalar: {f.install})" if not f.installed else "")
        linhas.append(f"{mark} {f.name} [{f.category}/{f.risk}]{extra} — {f.desc}")
    return "\n".join(linhas)


@tool("tool_help",
      "Mostra a ajuda real (--help) ou o resumo do man de uma ferramenta instalada, para você "
      "usar os parâmetros corretos em vez de adivinhar.",
      {"properties": {"name": {"type": "string"}, "man": {"type": "boolean"}},
       "required": ["name"]}, risk="read", summary=lambda a: a.get("name", ""))
def tool_help(ctx: ToolContext, name: str, man: bool = False) -> str:
    return discovery.man_summary(name) if man else discovery.help_text(name)


@tool("suggest_tools",
      "Sugere as ferramentas mais adequadas para uma tarefa descrita em português "
      "(instaladas primeiro).",
      {"properties": {"task": {"type": "string"}}, "required": ["task"]},
      risk="read", summary=lambda a: a.get("task", "")[:60])
def suggest_tools(ctx: ToolContext, task: str) -> str:
    found = discovery.suggest_for_task(task)
    if not found:
        return "não encontrei ferramenta no catálogo para isso; descreva de outro jeito."
    return "\n".join(f"{'●' if f.installed else '○'} {f.name} [{f.category}] — {f.desc}"
                     + ("" if f.installed else f"  (instalar: {f.install})") for f in found)


# --------------------------------------------------------------- execução
@tool("run_security_tool",
      "Executa uma ferramenta do catálogo com argumentos validados. O modo de permissão, o "
      "escopo do alvo, o timeout e a confirmação são aplicados automaticamente — não burle isso "
      "com run_command. Passe 'args' como lista (ex.: ['-sV','-Pn','alvo']) e 'target' quando a "
      "ferramenta tocar um alvo de rede.",
      {"properties": {
          "name": {"type": "string"},
          "args": {"type": "array", "items": {"type": "string"}},
          "target": {"type": "string", "description": "host/URL do alvo, se for ferramenta de rede"},
          "timeout": {"type": "integer"}},
       "required": ["name"]},
      risk="read", summary=lambda a: a.get("name", "") + " " + " ".join(a.get("args", [])))
def run_security_tool(ctx: ToolContext, name: str, args: list | None = None,
                      target: str = "", timeout: int = 180) -> str:
    args = [str(a) for a in (args or [])]
    spec = catalog.get(name)
    if ctx.bounty is not None and spec is not None and spec.needs_scope and target:
        permitido, por_que = ctx.bounty.record_tool(name, target, args)
        if not permitido:
            return f"REPETIDA (dedupe da sessão): {por_que}"
        ctx.bounty.record_target(target)
    if timeout > 300:
        return _run_long_scan(ctx, name, args, target, timeout)
    res = runner.run_tool(name, args, mode=ctx.config.mode, scope=ctx.scope,
                          target=target, timeout=timeout, confirm=ctx.ask,
                          min_ram_mb=getattr(ctx.config, "min_ram_mb", None))
    return res.as_text(ctx.config.tool_output_limit)


def _run_long_scan(ctx: ToolContext, name: str, args: list, target: str, timeout: int) -> str:
    """Varredura >300s vai para segundo plano SEM perder validações (precheck + confirmação)."""
    spec, path, cmd, blocked = runner.precheck_tool(
        name, args, mode=ctx.config.mode, scope=ctx.scope, target=target,
        timeout=timeout, allow_root=False, min_ram_mb=getattr(ctx.config, "min_ram_mb", None))
    if blocked is not None:
        return blocked.as_text(ctx.config.tool_output_limit)
    if resources.bg_active():
        return ("BLOQUEADO: já existe uma varredura longa em segundo plano. Monitore com "
                "check_background e encerre com kill=true antes de iniciar outra.")
    danger = is_dangerous(cmd)
    if danger or spec.risk in ("intrusive",):
        title = f"⚠ AÇÃO PERIGOSA — {name}" if danger else f"Executar {name} ({spec.risk}) em segundo plano?"
        if not ctx.ask(title, cmd + (f"\nalvo: {target}" if target else "")):
            return "A usuária NEGOU esta ação."
    if not resources.bg_start():
        return "BLOQUEADO: outra varredura longa acabou de começar; aguarde e consulte check_background."
    try:
        msg = _run_background(ctx, shlex.join([path, *args]))
        m = re.search(r"pid (\d+)", msg)
        if not m:
            resources.bg_done()
            return f"ERRO ao iniciar em segundo plano: {msg}"
        pid = int(m.group(1))
        BACKGROUND[pid]["reserva"] = True
        audit.log("run.background", {"tool": name, "cmd": cmd, "target": target, "pid": pid})
        return (f"VARREDURA LONGA EM SEGUNDO PLANO (timeout de {timeout}s não se aplica aqui; "
                f"o piso de RAM e a execução sequencial continuam valendo).\n"
                f"Monitore com check_background(pid={pid}) e encerre com kill=true quando terminar.\n{msg}")
    except Exception as e:  # noqa: BLE001
        resources.bg_done()
        return f"ERRO ao iniciar em segundo plano: {type(e).__name__}: {e}"


@tool("install_tool",
      "Instala uma ferramenta ausente via apt (sempre pede aprovação; respeita a trava "
      "allow_install da configuração).",
      {"properties": {"name": {"type": "string"}}, "required": ["name"]},
      risk="read", summary=lambda a: a.get("name", ""))
def install_tool(ctx: ToolContext, name: str) -> str:
    return runner.install_tool(name, confirm=ctx.ask, allow=getattr(ctx.config, "allow_install", False))


# --------------------------------------------------------------- ambiente
_CRITICAS_KALI = ["nmap", "nuclei", "sqlmap", "httpx", "subfinder", "ffuf",
                  "gobuster", "nikto", "tshark", "volatility3", "binwalk",
                  "amass", "whatweb", "semgrep", "trivy", "yara"]


@tool("env_health",
      "Diagnóstico do ambiente para o bloco [STATUS DE ATUALIZAÇÃO & AMBIENTE]: RAM e disco "
      "livres, estado do git (sujidade/branch), ferramentas críticas do Kali instaladas "
      "(com versão) ou ausentes. check_updates=true consulta também pacotes Python "
      "desatualizados (rede, lento). Use no início de cada sessão.",
      {"properties": {"check_updates": {"type": "boolean",
        "description": "incluir pip list --outdated (lento, usa rede)"}}, "required": []},
      risk="read", summary=lambda a: "saúde do ambiente")
def env_health(ctx: ToolContext, check_updates: bool = False) -> str:
    linhas = ["[STATUS DE ATUALIZAÇÃO & AMBIENTE]"]
    ram = resources.mem_available_mb()
    piso = resources.min_ram_mb()
    if ram is not None:
        marca = "⚠" if ram < piso else "✓"
        linhas.append(f"{marca} RAM disponível: {ram} MB (piso p/ ferramentas pesadas: {piso} MB)")
    try:
        disco = shutil.disk_usage(str(ctx.cwd))
        linhas.append(f"✓ Disco livre: {disco.free // (1024 ** 3)} GB")
    except OSError:
        pass
    try:
        p = subprocess.run(["git", "status", "--porcelain", "-b"], cwd=str(ctx.cwd),
                           capture_output=True, text=True, timeout=10)
        if p.returncode == 0:
            out = [l for l in p.stdout.splitlines() if l]
            branch = out[0].lstrip("# ").strip() if out else "?"
            sujos = len([l for l in out[1:] if l])
            linhas.append(f"git: {branch}" + (f" · {sujos} arquivo(s) com mudanças locais" if sujos else " · limpo"))
    except (OSError, subprocess.TimeoutExpired):
        pass
    instaladas, ausentes = [], []
    for nome in _CRITICAS_KALI:
        if discovery.which(nome):
            ver = discovery.probe_version(nome)
            instaladas.append(f"{nome}{(' ' + ver) if ver else ''}")
        else:
            ausentes.append(nome)
    linhas.append("Ferramentas críticas instaladas: " + (", ".join(instaladas) or "nenhuma"))
    if ausentes:
        linhas.append("Ausentes (instalar só com aprovação): " + ", ".join(ausentes))
    if check_updates:
        try:
            p = subprocess.run([sys.executable, "-m", "pip", "list", "--outdated"],
                               capture_output=True, text=True, timeout=90)
            linhas += ["", "Pacotes Python desatualizados:",
                       (p.stdout.strip()[-1200:] or "(nenhum)")]
        except subprocess.TimeoutExpired:
            linhas.append("pip list --outdated: TIMEOUT (pule ou rode manualmente).")
    return "\n".join(linhas)


# --------------------------------------------------------------- sessão de bounty
@tool("bounty_status",
      "Resumo da sessão de bug bounty: programa, alvos registrados (vivos), requisições por "
      "host, varreduras executadas e achados por severidade. Use para decidir a próxima fase "
      "e evitar repetir superfície já coberta.",
      {"properties": {}}, risk="read", summary=lambda a: "status da sessão de bounty")
def bounty_status(ctx: ToolContext) -> str:
    if ctx.bounty is None:
        return "sessão de bounty indisponível neste contexto."
    return ctx.bounty.summary()


@tool("bounty_save_finding",
      "Registra um achado CONFIRMADO (com evidência request/response REAL capturada das "
      "ferramentas) na sessão de bounty. Depois, make_report com incluir_achados=true monta "
      "a tabela final pronta para submissão. severidade: baixa|media|alta|critica.",
      {"properties": {
          "titulo": {"type": "string"}, "ativo": {"type": "string"},
          "classe": {"type": "string", "description": "classe/CWE, ex.: CWE-639 IDOR"},
          "severidade": {"type": "string", "description": "baixa|media|alta|critica"},
          "evidencia_request": {"type": "string", "description": "requisição HTTP bruta sanitizada"},
          "evidencia_response": {"type": "string", "description": "resposta que comprova a anomalia"},
          "hipotese": {"type": "string"}}, "required": ["titulo", "ativo"]},
      risk="read", summary=lambda a: a.get("titulo", "")[:60])
def bounty_save_finding(ctx: ToolContext, titulo: str, ativo: str = "", classe: str = "",
                        severidade: str = "media", evidencia_request: str = "",
                        evidencia_response: str = "", hipotese: str = "") -> str:
    if ctx.bounty is None:
        return "sessão de bounty indisponível neste contexto."
    fid = ctx.bounty.add_finding(titulo=titulo, ativo=ativo, classe=classe, severidade=severidade,
                                 evidencia_request=evidencia_request,
                                 evidencia_response=evidencia_response, hipotese=hipotese)
    if ativo:
        ctx.bounty.record_target(ativo)
    return (f"Achado {fid} registrado (severidade {severidade}). Continue a caça; ao final, "
            "gere o relatório com make_report(incluir_achados=true).")


@tool("safe_recipe",
      "Receitas de argumentos SEGUROS por fase (recon, enumeracao, varredura, validacao), com "
      "flags de contenção (-t/-rate/-c/-rl, threads baixas) para hardware de até 4 GB. Use "
      "antes de montar os argumentos de run_security_tool.",
      {"properties": {"fase": {"type": "string"}}, "required": ["fase"]},
      risk="read", summary=lambda a: a.get("fase", ""))
def safe_recipe(ctx: ToolContext, fase: str) -> str:
    key = (fase or "").lower().strip()
    rec = catalog.SAFE_RECIPES.get(key)
    if not rec:
        return "fase inválida. Opções: " + ", ".join(catalog.SAFE_RECIPES)
    return json.dumps(rec, ensure_ascii=False, indent=2)


# --------------------------------------------------------------- SOC (defensivo)
@tool("soc_monitor",
      "Monitoramento defensivo somente-leitura. aspecto: connections | processes | logins | "
      "integrity | overview. Use no modo SOC ou para checagem rápida de postura.",
      {"properties": {"aspect": {"type": "string"}}, "required": ["aspect"]},
      risk="read", summary=lambda a: a.get("aspect", ""))
def soc_monitor(ctx: ToolContext, aspect: str) -> str:
    fn = {"connections": soc.connections, "processes": soc.processes, "logins": soc.logins,
          "integrity": soc.integrity, "overview": soc.overview}.get(aspect.lower())
    return fn() if fn else "aspecto inválido (use connections, processes, logins, integrity ou overview)."


@tool("soc_check_iocs", "Procura indicadores de comprometimento (IPs, domínios, hashes) no sistema agora.",
      {"properties": {"iocs": {"type": "array", "items": {"type": "string"}}}, "required": ["iocs"]},
      risk="read", summary=lambda a: f"{len(a.get('iocs', []))} IOCs")
def soc_check_iocs(ctx: ToolContext, iocs: list) -> str:
    return soc.check_iocs([str(i) for i in iocs])


# --------------------------------------------------------------- wireless
@tool("wireless_diag",
      "Diagnóstico wireless de redes próprias/autorizadas (somente leitura). aspecto: interfaces | "
      "capabilities | scan | saved | diagnose.",
      {"properties": {"aspect": {"type": "string"}, "iface": {"type": "string"}},
       "required": ["aspect"]}, risk="read", summary=lambda a: a.get("aspect", ""))
def wireless_diag(ctx: ToolContext, aspect: str, iface: str = "") -> str:
    a = aspect.lower()
    if a == "interfaces":
        return wireless.interfaces()
    if a == "capabilities":
        return wireless.capabilities(iface)
    if a == "scan":
        return wireless.scan()
    if a == "saved":
        return wireless.saved_networks()
    if a == "diagnose":
        return wireless.diagnose()
    return "aspecto inválido (interfaces, capabilities, scan, saved, diagnose)."


@tool("wireless_saved_password",
      "Recupera a senha de uma rede Wi-Fi PRÓPRIA já salva neste sistema (credencial da usuária). "
      "Não funciona para redes de terceiros.",
      {"properties": {"name": {"type": "string"}}, "required": ["name"]},
      risk="read", summary=lambda a: a.get("name", ""))
def wireless_saved_password(ctx: ToolContext, name: str) -> str:
    return wireless.saved_password(name)


# --------------------------------------------------------------- forense / malware
@tool("forensics_triage",
      "Triagem estática de um arquivo suspeito (hashes, tipo, strings, YARA/ClamAV/binwalk se "
      "houver) — NUNCA executa o arquivo.",
      {"properties": {"path": {"type": "string"}, "yara_rules": {"type": "string"}},
       "required": ["path"]}, risk="read", summary=lambda a: a.get("path", ""))
def forensics_triage(ctx: ToolContext, path: str, yara_rules: str = "") -> str:
    return forensics.triage(path, yara_rules)


@tool("forensics_file_info", "Tipo, tamanho, hashes (md5/sha1/sha256) e metadados de um arquivo.",
      {"properties": {"path": {"type": "string"}}, "required": ["path"]},
      risk="read", summary=lambda a: a.get("path", ""))
def forensics_file_info(ctx: ToolContext, path: str) -> str:
    return forensics.file_info(path)


@tool("forensics_memory", "Analisa um dump de memória com volatility3 (ex.: windows.pslist, linux.pstree).",
      {"properties": {"path": {"type": "string"}, "plugin": {"type": "string"}},
       "required": ["path"]}, risk="read", summary=lambda a: a.get("plugin", ""))
def forensics_memory(ctx: ToolContext, path: str, plugin: str = "windows.pslist") -> str:
    return forensics.memory(path, plugin)


# --------------------------------------------------------------- relatórios
@tool("make_report",
      "Gera um relatório técnico em Markdown (título, severidade, CWE, passos, PoC, impacto, "
      "remediação) num caso, pronto para HackerOne/Bugcrowd/cliente.",
      {"properties": {
          "titulo": {"type": "string"}, "programa": {"type": "string"},
          "severidade": {"type": "string", "description": "baixa|media|alta|critica"},
          "cwe": {"type": "string"},
          "cvss_vetor": {"type": "string", "description":
              "vetor CVSS 3.1 (ex.: CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H). "
              "O score é CALCULADO a partir dele; nunca invente score sem vetor."},
          "resumo": {"type": "string"},
          "ativos": {"type": "array", "items": {"type": "string"}},
          "passos": {"type": "array", "items": {"type": "string"}},
          "poc": {"type": "string"}, "impacto": {"type": "string"},
          "remediacao": {"type": "string"},
          "referencias": {"type": "array", "items": {"type": "string"}},
          "incluir_achados": {"type": "boolean", "description":
              "anexa a tabela de achados e evidências registrados via bounty_save_finding"}},
       "required": ["titulo"]}, risk="read", summary=lambda a: a.get("titulo", "")[:60])
def make_report(ctx: ToolContext, titulo: str, programa: str = "", severidade: str = "media",
                cwe: str = "", cvss_vetor: str = "", resumo: str = "", ativos: list | None = None,
                passos: list | None = None, poc: str = "", impacto: str = "",
                remediacao: str = "", referencias: list | None = None,
                incluir_achados: bool = False) -> str:
    case = report.new_case(titulo)
    path = report.write_report(case, titulo=titulo, programa=programa, severidade=severidade,
                               cwe=cwe, cvss_vetor=cvss_vetor, resumo=resumo, ativos=ativos,
                               passos=passos, poc=poc, impacto=impacto, remediacao=remediacao,
                               referencias=referencias)
    extra = ""
    if incluir_achados and ctx.bounty is not None and ctx.bounty.data.get("achados"):
        _append_findings_table(path, ctx.bounty)
        extra = f"\nTabela de achados da sessão anexada ({len(ctx.bounty.data['achados'])} achados)."
    return f"Relatório criado em: {path}\nCaso: {case}" + extra


def _append_findings_table(path: str, bounty) -> None:
    linhas = ["", "## Tabela de achados da sessão", "",
              "| ID | Severidade | Classe/CWE | Ativo | Título |", "|---|---|---|---|---|"]
    for a in bounty.data["achados"]:
        linhas.append(f"| {a['id']} | {a['severidade']} | {a.get('classe') or '-'} | "
                      f"{a.get('ativo') or '-'} | {a['titulo']} |")
    linhas += ["", "### Evidências (requisição/resposta reais)"]
    for a in bounty.data["achados"]:
        linhas.append(f"\n**[{a['id']}] {a['titulo']}** ({a['severidade']}) — {a.get('ativo') or '?'}")
        if a.get("hipotese"):
            linhas.append(f"- Hipótese: {a['hipotese']}")
        if a.get("evidencia_request"):
            linhas.append(f"\n```\nREQUEST\n{a['evidencia_request'][:1500]}\n```")
        if a.get("evidencia_response"):
            linhas.append(f"\n```\nRESPONSE\n{a['evidencia_response'][:1500]}\n```")
    with Path(path).open("a", encoding="utf-8") as fh:
        fh.write("\n".join(linhas) + "\n")


@tool("set_specialization",
      "Ativa uma especialização (persona) do agente. Chaves: " + ", ".join(agents.names()),
      {"properties": {"key": {"type": "string"}}, "required": ["key"]},
      risk="read", summary=lambda a: a.get("key", ""))
def set_specialization(ctx: ToolContext, key: str) -> str:
    s = agents.get(key)
    if not s:
        return "especialização inválida. Opções: " + ", ".join(agents.names())
    ctx.config.especializacao = s.key
    ctx.config.save()
    return f"Especialização ativa: {s.label}. Modo sugerido: {s.mode.upper()}."
