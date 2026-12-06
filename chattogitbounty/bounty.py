"""Sessão de bug bounty persistente: `.ctgb/bounty.json` no projeto.

Registra alvos vivos, requisições (com dedupe de nível de sessão), varreduras
executadas e achados com evidência — a memória operacional que o agente consulta
via bounty_status e alimenta com bounty_save_finding / make_report.
"""
from __future__ import annotations

import json
import re
import time
import unicodedata
from pathlib import Path
from urllib.parse import urlparse

from .config import atomic_json

# 3ª repetição idêntica na mesma sessão é recusada (varre de novo = mude a superfície)
MAX_ENDPOINT_REPEATS = 3
MAX_SCAN_REPEATS = 3

_DEFAULTS = {
    "program": "",
    "started": "",
    "alvos": {},          # host -> {status, visto_em, ferramentas: []}
    "requisicoes": {"total": 0, "por_host": {}, "endpoints": {}},   # endpoint -> contagem
    "varreduras": {},     # chave da varredura -> contagem
    "achados": [],        # {id, titulo, ativo, classe, severidade, evidencias...}
    "notas": "",
}


def _slug(t: str) -> str:
    t = unicodedata.normalize("NFKD", t or "").encode("ascii", "ignore").decode().lower()
    return re.sub(r"[^a-z0-9]+", "-", t).strip("-")[:40] or "achado"


def _host_of(url: str) -> str:
    try:
        host = urlparse(url if "://" in url else "http://" + url).hostname or ""
        return host.lower().rstrip(".")
    except ValueError:
        return ""


class Bounty:
    def __init__(self, cwd: Path):
        self.path = Path(cwd) / ".ctgb" / "bounty.json"
        self.data = json.loads(json.dumps(_DEFAULTS))
        self.load()

    # ---------------------------------------------------------------- io
    def load(self) -> None:
        try:
            if self.path.exists():
                obj = json.loads(self.path.read_text("utf-8"))
                if isinstance(obj, dict):
                    base = json.loads(json.dumps(_DEFAULTS))
                    base.update({k: v for k, v in obj.items() if k in base})
                    self.data = base
        except (OSError, ValueError):
            pass  # arquivo corrompido: segue com estado novo, original preservado

    def save(self) -> None:
        try:
            atomic_json(self.path, self.data)
        except OSError:
            pass

    def set_program(self, program: str) -> None:
        self.data["program"] = program
        if not self.data["started"]:
            self.data["started"] = time.strftime("%Y-%m-%dT%H:%M:%S")
        self.save()

    # ---------------------------------------------------------------- alvos
    def record_target(self, target: str, status: str = "vivo") -> None:
        host = _host_of(target)
        if not host:
            return
        alvo = self.data["alvos"].setdefault(host, {"status": status, "visto_em": "", "ferramentas": []})
        alvo["status"] = status
        alvo["visto_em"] = time.strftime("%Y-%m-%dT%H:%M:%S")
        self.save()

    # ---------------------------------------------------------------- dedupe
    def record_request(self, method: str, url: str) -> tuple[bool, str]:
        """Registra a requisição; False quando é a (N+1)ª repetição idêntica."""
        method = (method or "GET").upper()
        key = f"{method} {url}"
        endpoints = self.data["requisicoes"].setdefault("endpoints", {})
        count = int(endpoints.get(key, 0))
        if count >= MAX_ENDPOINT_REPEATS:
            return False, (f"{key} já foi requisitado {count}x nesta sessão. Varie a superfície "
                           "(outro parâmetro, endpoint ou técnica) em vez de repetir.")
        endpoints[key] = count + 1
        self.data["requisicoes"]["total"] = int(self.data["requisicoes"].get("total", 0)) + 1
        host = _host_of(url)
        if host:
            ph = self.data["requisicoes"].setdefault("por_host", {})
            ph[host] = int(ph.get(host, 0)) + 1
        self.save()
        return True, ""

    def record_tool(self, name: str, target: str, args: list | None = None) -> tuple[bool, str]:
        """Registra varredura de ferramenta de rede; False quando repetida demais."""
        key = f"{name} {target} {json.dumps([str(a) for a in (args or [])], sort_keys=True)}"
        scans = self.data.setdefault("varreduras", {})
        count = int(scans.get(key, 0))
        if count >= MAX_SCAN_REPEATS:
            return False, (f"{name} em {target} já rodou {count}x com estes mesmos argumentos "
                           "nesta sessão. Ajuste os argumentos, avance para outra fase ou revise bounty_status.")
        scans[key] = count + 1
        host = _host_of(target)
        if host:
            alvo = self.data["alvos"].setdefault(host, {"status": "vivo", "visto_em": "", "ferramentas": []})
            if name not in alvo["ferramentas"]:
                alvo["ferramentas"].append(name)
        self.save()
        return True, ""

    # ---------------------------------------------------------------- achados
    def add_finding(self, titulo: str, ativo: str = "", classe: str = "", severidade: str = "media",
                    evidencia_request: str = "", evidencia_response: str = "",
                    hipotese: str = "") -> str:
        n = len(self.data["achados"]) + 1
        fid = f"A{n}"
        self.data["achados"].append({
            "id": fid, "titulo": titulo, "ativo": ativo, "classe": classe,
            "severidade": (severidade or "media").lower(), "hipotese": hipotese,
            "evidencia_request": evidencia_request[:8000],
            "evidencia_response": evidencia_response[:8000],
            "registrado_em": time.strftime("%Y-%m-%dT%H:%M:%S"),
        })
        self.save()
        return fid

    # ---------------------------------------------------------------- resumo
    def summary(self) -> str:
        d = self.data
        por_sev: dict[str, int] = {}
        for a in d.get("achados", []):
            por_sev[a.get("severidade", "media")] = por_sev.get(a.get("severidade", "media"), 0) + 1
        vivos = [h for h, v in d.get("alvos", {}).items() if v.get("status") == "vivo"]
        linhas = [
            f"programa: {d.get('program') or '-'}",
            f"alvos registrados: {len(d.get('alvos', {}))} (vivos: {len(vivos)})",
            f"requisições: {d.get('requisicoes', {}).get('total', 0)}",
            f"varreduras: {len(d.get('varreduras', {}))}",
            f"achados: {len(d.get('achados', []))}" +
            (f" ({', '.join(f'{k}: {v}' for k, v in sorted(por_sev.items()))})" if por_sev else ""),
            f"arquivo: {self.path}",
        ]
        for a in d.get("achados", [])[-5:]:
            linhas.append(f"  [{a['id']}] ({a['severidade']}) {a['titulo']} — {a.get('ativo') or '?'}")
        return "\n".join(linhas)
