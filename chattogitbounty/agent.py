"""Loop do agente: LLM ⇄ ferramentas, permissões, compactação de contexto, sessões."""
from __future__ import annotations

import difflib
import json
import os
import sys
import time
import uuid
from datetime import datetime
from pathlib import Path

from rich.console import Console, Group
from rich.live import Live
from rich.markdown import Markdown
from rich.panel import Panel
from rich.syntax import Syntax
from rich.text import Text

from . import agents as agents_mod
from . import checkpoints
from . import confirm
from . import discovery
from . import tokens
from .config import SESSIONS_DIR, Config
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
        self._compact_gain = None   # ganho da última compactação (evita repetir sem efeito)
        self.checkpoint = None      # checkpoint da tarefa atual
        self.session_id = datetime.now().strftime("%Y%m%d-%H%M%S-") + uuid.uuid4().hex[:4]
        self.allowed_tools: set[str] = set()
        self.usage = {"prompt": 0, "completion": 0, "requests": 0}
        self.ctx = ToolContext(cwd=self.cwd, config=config, console=console,
                               scope=self.scope, ask=self._confirm)

    # ------------------------------------------------------------------ provedores
    def refresh_clients(self) -> None:
        """(Re)constrói o roteador de provedores a partir da configuração."""
        try:
            self.router = self.cfg.build_router()
            if self.cfg.active_provider:
                self.router.set_active(self.cfg.active_provider)
            self.client = self.router.active
        except LLMError:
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
        esp = ""
        if self.cfg.especializacao:
            try:
                esp = agents_mod.addendum(self.cfg.especializacao, discovery.installed_names())
            except Exception:  # noqa: BLE001
                esp = ""
        env = environment_block(self.ctx.cwd, self.cfg.mode, self.scope.summary(),
                                self.cfg.mode == "plan", esp, self.tools_resumo())
        return {"role": "system", "content": SYSTEM_PROMPT + "\n" + env}

    def _payload_messages(self) -> list[dict]:
        return [self.system_message()] + self.messages

    def estimate_tokens(self) -> int:
        return tokens.estimate(self._payload_messages())

    def _context_limit(self) -> int:
        return tokens.budget(self.cfg.active_model, self.cfg.compact_at_tokens)

    def _manage_context(self) -> None:
        """Mantém o contexto dentro do limite sem compactar em loop quando não adianta."""
        limit = self._context_limit()
        if self.estimate_tokens() <= limit:
            return
        tokens.dedupe_tool_outputs(self.messages)
        before = self.estimate_tokens()
        if before <= limit:
            return
        # se a última compactação quase não reduziu, não resuma de novo: corte saídas grandes
        if self._compact_gain is not None and self._compact_gain < 0.1:
            cut = tokens.trim_tool_outputs(self.messages, int(limit * 0.8))
            if cut:
                self.console.print(Text(f"✂ cortei {cut} saída(s) grande(s) para caber no contexto", style=DIM))
            if self.estimate_tokens() > limit:   # ainda grande: compacta uma vez mais
                self.compact()
            return
        self.compact()

    # ------------------------------------------------------------------ main loop
    def run(self, user_text: str) -> str:
        self.messages.append({"role": "user", "content": user_text})
        final_text = ""
        steps = 0
        tool_fail_retries = 0
        max_steps = self.cfg.max_steps
        self.checkpoint = checkpoints.new(user_text, self.session_id)
        try:
            while True:
                self._manage_context()
                steps += 1
                if steps > max_steps:
                    self.console.print(Text(f"⚠ limite de {max_steps} passos atingido. "
                                            "Diga 'continue' para seguir.", style="yellow"))
                    break
                try:
                    text, calls = self._call_llm()
                    tool_fail_retries = 0
                except ToolUseFailed as e:
                    tool_fail_retries += 1
                    if tool_fail_retries > 3:
                        self.console.print(Text(f"✕ o modelo errou a chamada de ferramenta 3x: {e}", style=ERR))
                        break
                    self.messages.append({"role": "user", "content":
                        "[sistema] Sua última chamada de ferramenta foi rejeitada pela API "
                        f"(JSON/nome inválido): {str(e)[:300]}. Refaça a chamada com o nome exato da "
                        "ferramenta e argumentos JSON válidos. Para conteúdos longos, divida em "
                        "partes menores."})
                    continue
                except ContextTooLarge:
                    self.console.print(Text("contexto grande demais — compactando…", style=DIM))
                    self.compact(force=True)
                    continue

                assistant: dict = {"role": "assistant", "content": text or None}
                if calls:
                    assistant["tool_calls"] = calls
                self.messages.append(assistant)
                if text:
                    final_text = text
                if not calls:
                    break
                self._execute_calls(calls)
            checkpoints.finish(self.checkpoint, "concluída")
        except Interrupted:
            self.console.print(Text("\n⏹ interrompido.", style="yellow"))
            self._repair_dangling()
            checkpoints.finish(self.checkpoint, "interrompida")
        except AuthError as e:
            self.console.print(Text(f"✕ {e}", style=ERR))
            self.messages.pop() if self.messages and self.messages[-1]["role"] == "user" else None
            checkpoints.finish(self.checkpoint, "falha", str(e))
        except LLMError as e:
            self.console.print(Text(f"✕ erro da API: {e}", style=ERR))
            self._repair_dangling()
            checkpoints.finish(self.checkpoint, "falha", str(e))
        self.save_session()
        return final_text

    # ------------------------------------------------------------------ LLM call
    def _call_llm(self) -> tuple[str, list]:
        if self.router is None:
            self.refresh_clients()
        if self.router is None:
            raise LLMError("nenhum provedor de IA configurado. Use /providers para adicionar uma chave.")
        tools = all_schemas(read_only=self.cfg.mode in ("plan", "soc"))
        buf: list[str] = []
        reasoning: list[str] = []
        calls: list = []
        status = Text("⠿ pensando…", style=DIM)

        def on_wait(sec, why):
            status.plain = f"⏳ limite/erro da API ({why[:80]}) — nova tentativa em {sec:.0f}s"

        def render():
            if buf:
                return Markdown("".join(buf), code_theme="monokai")
            if reasoning:
                r = "".join(reasoning)[-300:].replace("\n", " ")
                return Text(f"⠿ {r}", style=f"italic {DIM}")
            return status

        try:
            with Live(render(), console=self.console, refresh_per_second=12,
                      transient=False, vertical_overflow="visible") as live:
                for ev in self.router.stream_chat(self._payload_messages(), tools,
                                                  self.cfg.temperature, self.cfg.max_tokens,
                                                  on_wait=on_wait):
                    if ev.kind == "text":
                        buf.append(ev.text)
                    elif ev.kind == "reasoning":
                        reasoning.append(ev.text)
                    elif ev.kind == "tool_calls":
                        calls = ev.tool_calls
                    elif ev.kind == "usage":
                        self.usage["prompt"] += int(ev.usage.get("prompt_tokens", 0))
                        self.usage["completion"] += int(ev.usage.get("completion_tokens", 0))
                    live.update(render())
                if not buf:
                    live.update(Text(""))
        except KeyboardInterrupt:
            if buf:
                self.messages.append({"role": "assistant", "content": "".join(buf) + "\n[interrompido]"})
            raise Interrupted()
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

        allowed, reason = self._permission(tool, args)
        if not allowed:
            self.console.print(Text(f"   ↳ negado{': ' + reason if reason else ''}", style=ERR))
            return ("A usuária NEGOU esta ação." + (f" Comentário dela: {reason}" if reason else "")
                    + " Não tente de novo da mesma forma; ajuste o plano ou pergunte o que ela prefere.")
        checkpoints.record_tool(self.checkpoint, name)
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
        if tool.risk == "read":
            return True, ""
        if mode == "plan":
            return False, "modo plano (somente leitura)"
        danger = None
        if tool.name == "run_command":
            danger = is_dangerous(args.get("command", ""))
        if tool.name == "github_api" and args.get("method", "GET").upper() == "DELETE":
            danger = "DELETE no GitHub"
        if tool.name == "github_api" and args.get("method", "GET").upper() in ("GET", "HEAD") and not danger:
            return True, ""
        if mode == "auto" and not danger:
            return True, ""
        if tool.name in self.allowed_tools and not danger:
            return True, ""
        return self._ask_permission(tool, args, danger)

    def _read_line(self, prompt: str) -> str:
        """Lê uma linha descartando qualquer sobra digitada durante a operação.
        Sem o flush, uma tecla adiantada vira o 1º caractere e 'sim' chega como 'im'."""
        try:
            if sys.stdin.isatty() and os.name != "nt":
                import termios
                termios.tcflush(sys.stdin.fileno(), termios.TCIFLUSH)
        except Exception:  # noqa: BLE001
            pass
        try:
            return input(prompt).strip()
        except EOFError:
            return ""

    def _verdict(self, ans: str) -> str:
        return confirm.verdict(ans)

    def _ask_permission(self, tool, args, danger) -> tuple[bool, str]:
        body = self._preview(tool, args)
        title = f"Permitir {tool.name}?"
        if danger:
            title = f"⚠ AÇÃO PERIGOSA — {tool.name}"
        self.console.print(Panel(body, title=title, title_align="left",
                                 border_style=ERR if danger else P, padding=(0, 1)))
        opts = "[s]im  [n]ão  [t]sempre esta ferramenta  [a]modo autônomo  (ou escreva uma instrução)"
        if danger:
            opts = "[s]im  [n]ão  (ou escreva uma instrução)"
        self.console.print(Text(opts, style=DIM))
        ans = self._read_line("  › ")
        verdict = self._verdict(ans)
        low = ans.lower()
        if verdict == "yes":
            return True, ""
        if low in ("t", "sempre") and not danger:
            self.allowed_tools.add(tool.name)
            return True, ""
        if low in ("a", "auto") and not danger:
            self.cfg.mode = "auto"
            self.console.print(Text("modo autônomo ativado (/ask para voltar).", style=PL))
            return True, ""
        if verdict == "no":
            return False, ""
        # resposta vazia: conveniência fora de perigo; em ação perigosa, NUNCA é sim
        if ans == "":
            return (not danger), ""
        # qualquer outra coisa é uma instrução, nunca uma autorização perigosa
        return False, ans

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
        # ctx.ask: o runner só chama quando a confirmação é obrigatória (intrusivo/perigoso),
        # então aqui SEMPRE exigimos "sim" explícito — Enter/ambíguo nunca autoriza.
        danger = title.startswith("⚠") or "PERIGOSA" in title
        self.console.print(Panel(detail, title=title, border_style=ERR if danger else P))
        return self._verdict(self._read_line("  [s/n] › ")) == "yes"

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
        if len(self.messages) < 6 and not force:
            return
        before = self.estimate_tokens()
        # Mantém as mensagens recentes a partir de uma mensagem de usuária.
        keep_from = len(self.messages)
        users_seen = 0
        for i in range(len(self.messages) - 1, -1, -1):
            if self.messages[i]["role"] == "user":
                users_seen += 1
                keep_from = i
                if users_seen >= 1 and len(self.messages) - i >= 4:
                    break
        old, recent = self.messages[:keep_from], self.messages[keep_from:]
        if not old:
            old, recent = self.messages[:-1], self.messages[-1:]
            if recent and recent[0]["role"] != "user":
                old, recent = self.messages, []
        transcript = []
        for m in old:
            c = m.get("content") or ""
            if m.get("tool_calls"):
                c += " " + " ".join(f"[chamou {x['function']['name']}({x['function']['arguments'][:300]})]"
                                    for x in m["tool_calls"])
            transcript.append(f"{m['role'].upper()}: {c[:3000]}")
        text = "\n".join(transcript)[-60000:]
        with self.console.status(Text("compactando contexto…", style=DIM)):
            try:
                if self.client is None:
                    raise LLMError("sem provedor")
                summary = self.client.complete(
                    [{"role": "system", "content": COMPACT_PROMPT}, {"role": "user", "content": text}],
                    max_tokens=2500)
            except LLMError:
                summary = text[-8000:]
        self.messages = [{"role": "user", "content": f"[Resumo da conversa até aqui]\n{summary}"},
                         {"role": "assistant", "content": "Entendido, contexto carregado. Continuando."}] + recent
        self._repair_dangling()
        after = self.estimate_tokens()
        self._compact_gain = (before - after) / before if before else 0.0
        self.console.print(Text(f"✓ contexto compactado (~{after} tokens, "
                                f"-{int(self._compact_gain*100)}%)", style=DIM))

    # ------------------------------------------------------------------ sessions
    def save_session(self) -> None:
        try:
            SESSIONS_DIR.mkdir(parents=True, exist_ok=True)
            first = next((m["content"] for m in self.messages if m["role"] == "user"
                          and not str(m["content"]).startswith("[")), "")
            data = {"id": self.session_id, "cwd": str(self.ctx.cwd), "model": self.cfg.model,
                    "title": str(first)[:80], "updated": datetime.now().isoformat(timespec="seconds"),
                    "messages": self.messages}
            (SESSIONS_DIR / f"{self.session_id}.json").write_text(
                json.dumps(data, ensure_ascii=False), "utf-8")
        except OSError:
            pass

    def load_session(self, sid: str) -> bool:
        p = SESSIONS_DIR / f"{sid}.json"
        if not p.exists():
            matches = sorted(SESSIONS_DIR.glob(f"{sid}*.json"))
            if not matches:
                return False
            p = matches[-1]
        data = json.loads(p.read_text("utf-8"))
        self.session_id = data["id"]
        self.messages = data["messages"]
        cwd = Path(data.get("cwd", str(self.cwd)))
        if cwd.is_dir():
            self.ctx.cwd = self.cwd = cwd
        self._repair_dangling()
        return True

    @staticmethod
    def list_sessions(n: int = 15) -> list[dict]:
        if not SESSIONS_DIR.exists():
            return []
        out = []
        for p in sorted(SESSIONS_DIR.glob("*.json"), key=lambda x: x.stat().st_mtime, reverse=True)[:n]:
            try:
                d = json.loads(p.read_text("utf-8"))
                out.append({"id": d["id"], "title": d.get("title", ""), "updated": d.get("updated", ""),
                            "n": len(d.get("messages", []))})
            except (OSError, json.JSONDecodeError, KeyError):
                continue
        return out
