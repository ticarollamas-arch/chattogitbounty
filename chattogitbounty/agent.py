"""Loop do agente: LLM ⇄ ferramentas, permissões, compactação de contexto, sessões."""
from __future__ import annotations

import difflib
import json
import time
import uuid
import re
import requests
from datetime import datetime
from pathlib import Path

from rich.console import Console, Group
from rich.live import Live
from rich.markdown import Markdown
from rich.panel import Panel
from rich.syntax import Syntax
from rich.text import Text

from . import agents as agents_mod
from . import catalog, discovery
from .bounty import Bounty
from .config import SESSIONS_DIR, Config, atomic_json
from .providers import AllProvidersFailed, AuthError, ContextTooLarge, LLMError, ToolUseFailed
from .prompts import COMPACT_PROMPT, SYSTEM_PROMPT, environment_block
from .scope import Scope
from .tools import REGISTRY, ToolContext, all_schemas, load_all, parse_args
from .tools.shell import is_dangerous

P = "#8B5CF6"
PL = "#C4B5FD"
DIM = "#64748B"
OK = "#22C55E"
ERR = "#EF4444"
CY = "#22D3EE"


class Interrupted(Exception):
    pass


class Agent:
    def __init__(self, config: Config, console: Console, cwd: Path | None = None):
        load_all()
        self.cfg = config
        self.console = console
        self.cwd = (cwd or Path.cwd()).resolve()
        self.scope = Scope(self.cwd)
        self.router = None
        self.client = None
        self._tools_cache = ""
        self.refresh_clients()
        self.messages: list[dict] = []
        # investigação isolada em andamento (CyberHunt Intelligence Engine).
        # Quando presente, o contexto do modelo vem só da sessão — nunca do cwd.
        self.investigation = None
        self.session_id = datetime.now().strftime("%Y%m%d-%H%M%S-") + uuid.uuid4().hex[:4]
        self.allowed_tools: set[str] = set()
        self.task_state = "pendente"
        self.usage = {"prompt": 0, "completion": 0, "requests": 0}
        self.ctx = ToolContext(cwd=self.cwd, config=config, console=console,
                               scope=self.scope, ask=self._confirm)
        self.ctx.bounty = Bounty(self.ctx.cwd)

    # ------------------------------------------------------------------ provedores
    def refresh_clients(self) -> None:
        """(Re)constrói o roteador de provedores a partir da configuração."""
        try:
            self.router = self.cfg.build_router()
            if self.cfg.active_provider:
                self.router.set_active(self.cfg.active_provider)
            self.client = self.router.active
        except LLMError as exc:
            self.console.print(Text(str(exc), style=DIM))
            self.router = None
            self.client = None

    def tools_resumo(self) -> str:
        if not self._tools_cache:
            try:
                self._tools_cache = " · ".join(f"{k}: {v[0]}/{v[1]}"
                                               for k, v in discovery.summary().items())
            except Exception:  # noqa: BLE001
                self._tools_cache = ""
        return self._tools_cache

    # ------------------------------------------------------------------ prompt
    def system_message(self) -> dict:
        """Prompt do sistema real: SYSTEM_PROMPT + bloco de ambiente com modo, escopo e especialização."""
        try:
            installed = discovery.installed_names()
        except Exception:  # noqa: BLE001
            installed = []
        invest = getattr(self, "investigation", None)
        if invest is not None:
            # Isolamento: escopo e alvo vêm exclusivamente da sessão de investigação.
            from .intel.isolation import ContextIsolationEngine, ContextLeak
            sess = invest.session
            try:
                isolation_block = ContextIsolationEngine(sess.store).build_prompt_block(sess)
            except ContextLeak as exc:
                isolation_block = f"# ISOLAMENTO VIOLADO\n{exc}\nNão use dados de outra sessão."
            env = environment_block(
                self.ctx.cwd, self.cfg.mode,
                "\n".join(sess.scope.summary_lines()),
                plan_mode=self.cfg.mode == "plan",
                especializacao_txt=agents_mod.addendum(self.cfg.especializacao, installed),
                tools_resumo=self.tools_resumo(), include_memory=False,
            )
            return {"role": "system",
                    "content": SYSTEM_PROMPT + "\n\n" + env + "\n\n" + isolation_block}
        env = environment_block(
            self.ctx.cwd, self.cfg.mode, self.scope.summary(),
            plan_mode=self.cfg.mode == "plan",
            especializacao_txt=agents_mod.addendum(self.cfg.especializacao, installed),
            tools_resumo=self.tools_resumo(),
        )
        return {"role": "system", "content": SYSTEM_PROMPT + "\n\n" + env}

    def _payload_messages(self) -> list[dict]:
        # Histórico completo (user/assistant/tool, incluindo tool_calls) com segredos redigidos.
        data = [self.system_message()]
        for m in self.messages:
            if m.get("role") not in ("user", "assistant", "tool"):
                continue
            if m.get("role") == "assistant" and not m.get("content") and not m.get("tool_calls"):
                continue
            data.append(dict(m))
        raw = json.dumps(data, ensure_ascii=False)
        for key in [self.cfg.github_token] + [v.get("api_key", "") for v in self.cfg.providers.values() if isinstance(v, dict)]:
            if isinstance(key, str) and len(key) >= 6:
                raw = raw.replace(json.dumps(key, ensure_ascii=False)[1:-1], "[REDACTED]")
        return json.loads(raw)

    def estimate_tokens(self) -> int:
        return int(len(json.dumps(self._payload_messages(), ensure_ascii=False)) / 3.6)

    # ------------------------------------------------------------------ main loop
    def run(self, user_text: str) -> str:
        self.scope.load()
        self.allowed_tools.clear()
        self.task_state = "em andamento"
        self.messages.append({"role": "user", "content": user_text})
        final_text = ""
        steps = 0
        tool_fail_retries = 0
        max_steps = self.cfg.max_steps
        try:
            while True:
                if self.estimate_tokens() > self.cfg.compact_at_tokens:
                    self.compact()
                    if self.estimate_tokens() > self.cfg.compact_at_tokens:
                        raise ContextTooLarge("Contexto acima do limite mesmo após compactação; "
                                              "sessão preservada. Use /clear para novo contexto.")
                steps += 1
                if steps > max_steps:
                    self.console.print(Text(f"⚠ limite de {max_steps} passos atingido. "
                                            "Diga 'continue' para seguir.", style="yellow"))
                    self.task_state = "incompleta"
                    break
                try:
                    text, calls = self._call_llm()
                    tool_fail_retries = 0
                except ContextTooLarge as e:
                    if len(self.messages) > 2:
                        self.console.print(Text("⚠ Contexto excedido na API — compactando automaticamente...", style="yellow"))
                        self.compact(force=True)
                        try:
                            text, calls = self._call_llm()
                            tool_fail_retries = 0
                        except (ToolUseFailed, ContextTooLarge) as e2:
                            self.task_state = "incompleta"
                            self.console.print(Text(str(e2), style=ERR))
                            break
                    else:
                        self.task_state = "incompleta"
                        self.console.print(Text(str(e), style=ERR))
                        break
                except ToolUseFailed as e:
                    self.task_state = "incompleta"
                    self.console.print(Text(str(e), style=ERR))
                    break

                assistant: dict = {"role": "assistant", "content": text or None}
                if calls:
                    assistant["tool_calls"] = calls
                self.messages.append(assistant)
                if text:
                    final_text = text
                if not calls:
                    self.task_state = "concluída" if text else "incompleta"
                    break
                self.task_state = "incompleta"
                self._execute_calls(calls)  # executa e volta ao modelo com os resultados
        except (Interrupted, KeyboardInterrupt):
            self.task_state = "interrompida"
            self.console.print(Text("\n⏹ interrompido.", style="yellow"))
            self._repair_dangling()
        except AuthError as e:
            self.task_state = "aguardando API"
            self.console.print(Text(f"✕ {e}", style=ERR))
            self._repair_dangling()
        except (LLMError, requests.RequestException, ValueError) as e:
            self.task_state = "incompleta"
            self.console.print(Text(f"✕ erro da API: {e if isinstance(e, LLMError) else type(e).__name__}", style=ERR))
            self._repair_dangling()
        self.save_session()
        return final_text

    # ------------------------------------------------------------------ LLM call
    def _call_llm(self) -> tuple[str, list]:
        if self.router is None:
            self.refresh_clients()
        if self.router is None:
            raise LLMError("nenhum provedor de IA configurado. Use /providers para adicionar uma chave.")
        tools = all_schemas()  # inventário real de ferramentas vai ao modelo
        buf: list[str] = []
        reasoning: list[str] = []
        calls: list = []
        status = Text("⠿ pensando…", style=DIM)

        def on_wait(sec, why):
            status.plain = f"⏳ limite/erro da API ({why[:80]}) — nova tentativa em {sec:.0f}s"

        def render():


            return status

        try:
            with Live(render(), console=self.console, refresh_per_second=12,
                      transient=True, vertical_overflow="crop") as live:
                for ev in self.router.stream_chat(self._payload_messages(), tools,
                                                  self.cfg.temperature, self.cfg.max_tokens,
                                                  on_wait=on_wait):
                    if ev.kind == "text":
                        buf.append(ev.text)
                    elif ev.kind == "reasoning":
                        pass
                    elif ev.kind == "tool_calls":
                        calls = ev.tool_calls
                    elif ev.kind == "usage":
                        self.usage["prompt"] += int(ev.usage.get("prompt_tokens", 0))
                        self.usage["completion"] += int(ev.usage.get("completion_tokens", 0))
                    if ev.kind == "usage":
                        live.update(render())
                if not buf:
                    live.update(Text(""))
        except KeyboardInterrupt:
            if buf:
                self.messages.append({"role": "assistant", "content": "".join(buf) + "\n[interrompido]"})
            raise Interrupted()
        if buf:
            self.console.print(Markdown("".join(buf), code_theme="monokai"))
        self.usage["requests"] += 1
        # Normaliza: remove chamadas para ferramentas inexistentes
        clean = []
        for c in calls:
            name = c["function"]["name"].strip()
            c["function"]["name"] = name
            clean.append(c)
        return "".join(buf).strip(), clean

    # ------------------------------------------------------------------ tools
    def _execute_calls(self, calls: list) -> None:
        for i, call in enumerate(calls):
            name = call["function"]["name"]
            try:
                result = self._execute_one(call)
            except KeyboardInterrupt:
                for rest in calls[i:]:
                    self.messages.append({"role": "tool", "tool_call_id": rest["id"],
                                          "content": "Interrompido pela usuária."})
                raise Interrupted()
            limit = self.cfg.tool_output_limit
            if len(result) > limit:
                half = limit // 2
                result = (result[:half] + f"\n\n… [{len(result) - limit} caracteres omitidos] …\n\n"
                          + result[-half:])
            self.messages.append({"role": "tool", "tool_call_id": call["id"], "name": name,
                                  "content": result})

    def _execute_one(self, call: dict) -> str:
        name = call["function"]["name"]
        tool = REGISTRY.get(name)
        if not tool:
            self._show_call(name, "", ERR)
            return f"ERRO: ferramenta '{name}' não existe. Disponíveis: {', '.join(REGISTRY)}"
        try:
            args = parse_args(call["function"]["arguments"])
        except ValueError as e:
            self._show_call(name, "args inválidos", ERR)
            return f"ERRO: {e}. Reenvie com JSON válido."
        summary = tool.summary(args) if tool.summary else ""
        self._show_call(name, summary)

        invest = getattr(self, "investigation", None)
        if invest is not None:
            from .intel.control import ExecutionStopped
            try:
                invest.control.register_action(name, args)
            except ExecutionStopped as exc:
                self.console.print(Text(f"   ↳ bloqueado pelo controle: {exc}", style=ERR))
                return (f"BLOQUEADO pelo controle de execução da investigação: {exc}. "
                        "Não repita a mesma ação; use /bounty status para ver o orçamento.")

        allowed, reason = self._permission(tool, args)
        if not allowed:
            self.console.print(Text(f"   ↳ negado{': ' + reason if reason else ''}", style=ERR))
            return ("A usuária NEGOU esta ação." + (f" Comentário dela: {reason}" if reason else "")
                    + " Não tente de novo da mesma forma; ajuste o plano ou pergunte o que ela prefere.")
        t0 = time.time()
        try:
            result = tool.func(self.ctx, **args)
        except TypeError as e:
            result = f"ERRO de argumentos: {e}. Parâmetros: {json.dumps(tool.parameters, ensure_ascii=False)}"
        except KeyboardInterrupt:
            raise
        except Exception as e:  # noqa: BLE001 — erros viram feedback para o modelo
            result = f"ERRO: {type(e).__name__}: {e}"
        self.cwd = self.ctx.cwd
        self._show_result(name, str(result), time.time() - t0)
        return str(result)

    def _permission(self, tool, args) -> tuple[bool, str]:
        mode = self.cfg.mode
        risk = tool.risk
        danger = None
        if tool.name == "run_command":
            danger = is_dangerous(args.get("command", ""))
        if tool.name == "github_api" and args.get("method", "GET").upper() == "DELETE":
            danger = "DELETE no GitHub"
        if tool.name == "run_security_tool":
            # O risco real vem do catálogo (read/local/active/intrusive); o runner
            # reaplica modo, escopo, timeout, root e confirmação na execução.
            spec = catalog.get(args.get("name", ""))
            if spec:
                risk = spec.risk
                if spec.risk == "intrusive":
                    danger = danger or "ferramenta intrusiva (ex.: sqlmap)"
        if tool.name == "install_tool":
            danger = "instalação de pacote via apt"
        if risk == "read":
            return True, ""
        if mode in ("plan", "soc"):
            return False, f"modo {mode.upper()} (somente leitura)"
        if tool.name == "http_request" and args.get("method", "GET").upper() in ("GET", "HEAD", "OPTIONS"):
            return True, ""  # escopo + rate limit são aplicados dentro da ferramenta
        if mode == "auto" and not danger:
            return True, ""
        if tool.name in self.allowed_tools and not danger:
            return True, ""
        return self._ask_permission(tool, args, danger)

    def _ask_permission(self, tool, args, danger) -> tuple[bool, str]:
        body = self._preview(tool, args)
        title = f"Permitir {tool.name}?"
        if danger:
            title = f"⚠ AÇÃO PERIGOSA — {tool.name}"
        self.console.print(Panel(body, title=title, title_align="left",
                                 border_style=ERR if danger else P, padding=(0, 1)))
        self.console.print(Text("[s]im / [n]ão", style=DIM))
        try:
            ans = input("  › ").strip().lower()
        except (EOFError, KeyboardInterrupt):
            return False, ""
        if ans in ("s", "sim", "y", "yes") and not danger:
            self.allowed_tools.add(tool.name)  # aprovada uma vez na sessão
        return ans in ("s", "sim", "y", "yes"), ""

    def _preview(self, tool, args):
        n = tool.name
        if n == "run_command":
            return Syntax(args.get("command", ""), "bash", theme="monokai", word_wrap=True)
        if n == "write_file":
            p = self.ctx.resolve(args.get("path", ""))
            new = args.get("content", "")
            if p.exists():
                old = p.read_text("utf-8", errors="replace")
                diff = "".join(difflib.unified_diff(old.splitlines(True), new.splitlines(True),
                                                    str(p), str(p), n=2))
                return Syntax(diff[:6000] or "(sem diferença)", "diff", theme="monokai")
            lexer = Syntax.guess_lexer(str(p), new[:2000])
            return Group(Text(f"novo arquivo: {p}", style=CY),
                         Syntax("\n".join(new.splitlines()[:40]), lexer, theme="monokai"))
        if n == "edit_file":
            diff = "".join(difflib.unified_diff(args.get("old_string", "").splitlines(True),
                                                args.get("new_string", "").splitlines(True),
                                                "antes", "depois", n=1))
            return Group(Text(str(self.ctx.resolve(args.get("path", ""))), style=CY),
                         Syntax(diff[:6000], "diff", theme="monokai"))
        shown = {k: (v if not isinstance(v, str) or len(v) < 400 else v[:400] + "…")
                 for k, v in args.items()}
        return Syntax(json.dumps(shown, indent=2, ensure_ascii=False), "json", theme="monokai",
                      word_wrap=True)

    def _confirm(self, title: str, detail: str) -> bool:
        self.console.print(Panel(detail, title=title, border_style=P))
        try:
            return input("  [s/n] › ").strip().lower() in ("s", "sim", "y", "yes")
        except (EOFError, KeyboardInterrupt):
            return False

    # ------------------------------------------------------------------ display
    def _show_call(self, name: str, summary: str, color: str = P) -> None:
        t = Text()
        t.append("⏺ ", style=color)
        t.append(name, style=f"bold {PL}")
        if summary:
            s = summary.replace("\n", " ⏎ ")
            t.append(f"  {s[:160]}{'…' if len(s) > 160 else ''}", style=DIM)
        self.console.print(t)

    def _show_result(self, name: str, result: str, dur: float) -> None:
        if name == "update_plan":
            return
        lines = result.strip().splitlines()
        bad = result.startswith(("ERRO", "BLOQUEADO", "TIMEOUT", "FALHOU")) or "[exit " in result[:8] and not result.startswith("[exit 0")
        color = ERR if bad else DIM
        head = lines[:6]
        t = Text()
        for i, l in enumerate(head):
            t.append(("   ⎿ " if i == 0 else "     ") + l[:200] + "\n", style=color)
        if len(lines) > 6:
            t.append(f"     … +{len(lines) - 6} linhas · {dur:.1f}s\n", style=DIM)
        self.console.print(t, end="")

    # ------------------------------------------------------------------ context
    def _repair_dangling(self) -> None:
        """Garante que toda tool_call tenha resposta (senão a API rejeita o histórico)."""
        answered = {m.get("tool_call_id") for m in self.messages if m.get("role") == "tool"}
        fixed: list[dict] = []
        for m in self.messages:
            fixed.append(m)
            if m.get("role") == "assistant" and m.get("tool_calls"):
                for c in m["tool_calls"]:
                    if c["id"] not in answered:
                        fixed.append({"role": "tool", "tool_call_id": c["id"],
                                      "content": "Não executado (interrompido)."})
        self.messages = fixed

    def compact(self, force: bool = False) -> None:
        """Resume o histórico com o modelo, preservando objetivo, achados, escopo e próximos passos."""
        self.save_session()
        conversa = [m for m in self.messages if m.get("role") in ("user", "assistant")
                    and not m.get("tool_calls") and m.get("content")]
        if not self.router or not conversa:
            self.console.print(Text("Nada para compactar (sem provedor ou histórico vazio).", style=DIM))
            return
        try:
            buf: list[str] = []
            payload = [{"role": "system", "content": COMPACT_PROMPT}] + conversa[-40:]
            for ev in self.router.stream_chat(payload, None, 0.1, 3000):
                if ev.kind == "text":
                    buf.append(ev.text)
            resumo = "".join(buf).strip()
            if not resumo:
                raise LLMError("resposta vazia na compactação")
            self.messages = [{"role": "user",
                              "content": "[CONTEXTO COMPACTADO DA SESSÃO ANTERIOR]\n" + resumo
                                         + "\n\n[ESCOPO AUTORIZADO ATUAL]\n" + self.scope.summary()
                                         + "\n\nContinue a tarefa a partir deste estado."}]
            self.console.print(Text(f"✓ contexto compactado ({len(conversa)} → 1 mensagem).", style=OK))
        except (LLMError, requests.RequestException) as e:
            self.console.print(Text(f"Compactação falhou ({type(e).__name__}); histórico preservado. "
                                    "Use /clear para nova sessão.", style=ERR))

    def save_session(self) -> None:
        try:
            first = next((m.get("content", "") for m in self.messages if m.get("role") == "user"), "")
            active = self.router.active if self.router else None
            data = {"id": self.session_id, "cwd": str(self.ctx.cwd),
                    "model": active.model if active else self.cfg.active_model,
                    "provider": active.account_id if active else self.cfg.active_provider,
                    "state": self.task_state, "title": str(first)[:80],
                    "updated": datetime.now().isoformat(timespec="seconds"), "messages": self.messages}
            # Redact known credentials before writing session transcripts.
            raw = json.dumps(data, ensure_ascii=False)
            secrets = [self.cfg.github_token] + [v.get("api_key", "") for v in self.cfg.providers.values() if isinstance(v, dict)]
            for key in secrets:
                if key and len(key) >= 6:
                    raw = raw.replace(json.dumps(key, ensure_ascii=False)[1:-1], "[REDACTED]")
            atomic_json(SESSIONS_DIR / f"{self.session_id}.json", json.loads(raw))
        except (OSError, ValueError, TypeError, AttributeError):
            self.console.print(Text("Falha ao salvar sessão; histórico permanece em memória.", style=ERR))

    def load_session(self, sid: str) -> bool:
        if not re.fullmatch(r"[A-Za-z0-9-]{1,64}", sid):
            return False
        try:
            p = SESSIONS_DIR / f"{sid}.json"
            if not p.is_file():
                matches = sorted(SESSIONS_DIR.glob(f"{sid}*.json"))
                if len(matches) != 1:
                    return False
                p = matches[0]
            data = json.loads(p.read_text("utf-8"))
            if not isinstance(data.get("messages"), list) or any(not isinstance(m, dict) or m.get("role") not in {"user", "assistant", "tool"} for m in data["messages"]):
                return False
            if data.get("id") != p.stem:
                return False
            self.session_id = p.stem
            self.messages = data["messages"]
            self.task_state = data.get("state", "incompleta")
            self._repair_dangling()
            return True
        except (OSError, ValueError, KeyError, TypeError):
            return False

    @staticmethod
    def list_sessions(n: int = 15) -> list[dict]:
        if not SESSIONS_DIR.exists():
            return []
        out = []
        for p in sorted(SESSIONS_DIR.glob("*.json"), key=lambda x: x.stat().st_mtime, reverse=True)[:n]:
            try:
                d = json.loads(p.read_text("utf-8"))
                out.append({"id": d["id"], "title": d.get("title", ""), "updated": d.get("updated", ""),
                            "n": len(d.get("messages", [])), "state": d.get("state", "não registrado")})
            except (OSError, json.JSONDecodeError, KeyError):
                continue
        return out
