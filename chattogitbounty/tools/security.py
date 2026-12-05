"""Ferramentas de segurança expostas ao agente.

Fazem a ponte entre o modelo e os subsistemas (discovery, runner, soc, wireless,
forensics, report). Toda a verificação de modo/escopo/root/confirmação acontece
dentro do runner — por isso estas ferramentas são de risco 'read' para o laço do
agente: quem decide executar é o runner, com um único pedido de aprovação.
"""
from __future__ import annotations

import json

from . import ToolContext, tool
from .. import agents, catalog, discovery, forensics, report, runner, soc, sysdiag, wireless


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
    res = runner.run_tool(name, args or [], mode=ctx.config.mode, scope=ctx.scope,
                          target=target, timeout=timeout, confirm=ctx.ask)
    return res.as_text(ctx.config.tool_output_limit)


@tool("install_tool",
      "Instala uma ferramenta ausente via apt (sempre pede aprovação; respeita a trava "
      "allow_install da configuração).",
      {"properties": {"name": {"type": "string"}}, "required": ["name"]},
      risk="read", summary=lambda a: a.get("name", ""))
def install_tool(ctx: ToolContext, name: str) -> str:
    return runner.install_tool(name, confirm=ctx.ask, allow=getattr(ctx.config, "allow_install", False))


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


@tool("system_diagnose",
      "Diagnóstico determinístico do sistema (CPU, RAM, disco, carga, uptime), lido de /proc em "
      "Python — valores consistentes, sem alucinação. Prefira isto a rodar free/df/lscpu soltos "
      "quando perguntarem sobre recursos da máquina.",
      {"properties": {"raw": {"type": "boolean", "description": "incluir a saída bruta dos comandos"}}},
      risk="read", summary=lambda a: "sistema")
def system_diagnose(ctx: ToolContext, raw: bool = False) -> str:
    out = sysdiag.report()
    if raw:
        out += "\n\n## Saída bruta (evidência)\n" + sysdiag.raw_commands()
    return out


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
          "cwe": {"type": "string"}, "resumo": {"type": "string"},
          "ativos": {"type": "array", "items": {"type": "string"}},
          "passos": {"type": "array", "items": {"type": "string"}},
          "poc": {"type": "string"}, "impacto": {"type": "string"},
          "remediacao": {"type": "string"},
          "referencias": {"type": "array", "items": {"type": "string"}}},
       "required": ["titulo"]}, risk="read", summary=lambda a: a.get("titulo", "")[:60])
def make_report(ctx: ToolContext, titulo: str, programa: str = "", severidade: str = "media",
                cwe: str = "", resumo: str = "", ativos: list | None = None,
                passos: list | None = None, poc: str = "", impacto: str = "",
                remediacao: str = "", referencias: list | None = None) -> str:
    case = report.new_case(titulo)
    path = report.write_report(case, titulo=titulo, programa=programa, severidade=severidade,
                               cwe=cwe, resumo=resumo, ativos=ativos, passos=passos, poc=poc,
                               impacto=impacto, remediacao=remediacao, referencias=referencias)
    return f"Relatório criado em: {path}\nCaso: {case}"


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
