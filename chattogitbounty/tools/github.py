"""Ferramentas do GitHub via REST API (token pessoal do usuário).

github_api cobre qualquer endpoint; as outras são atalhos que acertam os
detalhes chatos (sha do arquivo, base64, binários, pastas inteiras).
"""
from __future__ import annotations

import base64
import json
import os
from pathlib import Path

import requests

from . import ToolContext, tool
from .files import SKIP_DIRS

API = "https://api.github.com"


def _h(ctx: ToolContext) -> dict:
    tok = ctx.config.github_token
    if not tok:
        raise RuntimeError("GitHub token não configurado. Use /github-token ou defina GITHUB_TOKEN.")
    return {"Authorization": f"Bearer {tok}", "Accept": "application/vnd.github+json",
            "X-GitHub-Api-Version": "2022-11-28", "User-Agent": "ChatToGitBounty/1.0"}


def _req(ctx, method, path, body=None, params=None):
    url = path if path.startswith("http") else f"{API}/{path.lstrip('/')}"
    r = requests.request(method, url, headers=_h(ctx), json=body, params=params, timeout=60)
    return r


def _fmt(r: requests.Response, limit: int = 30000) -> str:
    try:
        data = r.json()
        text = json.dumps(data, indent=2, ensure_ascii=False)
    except ValueError:
        text = r.text
    return f"HTTP {r.status_code}\n{text[:limit]}"


def _is_write(method: str) -> bool:
    return method.upper() not in ("GET", "HEAD")


@tool("github_whoami", "Mostra o usuário dono do token do GitHub e os escopos do token.",
      {"properties": {}}, risk="read")
def github_whoami(ctx: ToolContext) -> str:
    r = _req(ctx, "GET", "user")
    if r.status_code != 200:
        return _fmt(r)
    u = r.json()
    return (f"login: {u.get('login')}\nnome: {u.get('name')}\nrepos públicos: {u.get('public_repos')}\n"
            f"escopos do token: {r.headers.get('x-oauth-scopes', '(token fine-grained)')}")


@tool("github_api",
      "Chama qualquer endpoint REST do GitHub. path ex: 'repos/OWNER/REPO/issues'. "
      "Métodos de escrita (POST/PUT/PATCH/DELETE) alteram o GitHub do usuário.",
      {"properties": {
          "method": {"type": "string"},
          "path": {"type": "string"},
          "body": {"type": "object"},
          "params": {"type": "object"}},
       "required": ["method", "path"]},
      risk="publish", summary=lambda a: f"{a.get('method','GET')} {a.get('path','')}")
def github_api(ctx: ToolContext, method: str, path: str, body: dict | None = None,
               params: dict | None = None) -> str:
    return _fmt(_req(ctx, method.upper(), path, body, params))


@tool("github_get_file", "Lê um arquivo de um repositório do GitHub (texto).",
      {"properties": {"repo": {"type": "string", "description": "OWNER/REPO"},
                      "path": {"type": "string"}, "ref": {"type": "string"}},
       "required": ["repo", "path"]},
      risk="read", summary=lambda a: f"{a.get('repo')}:{a.get('path')}")
def github_get_file(ctx: ToolContext, repo: str, path: str, ref: str = "") -> str:
    r = _req(ctx, "GET", f"repos/{repo}/contents/{path.lstrip('/')}", params={"ref": ref} if ref else None)
    if r.status_code != 200:
        return _fmt(r)
    j = r.json()
    if isinstance(j, list):
        return "\n".join(f"{x['type']:4} {x['path']}" for x in j)
    raw = base64.b64decode(j.get("content", ""))
    try:
        return f"{j['path']} (sha {j['sha'][:10]}, {j['size']} bytes)\n" + raw.decode("utf-8")
    except UnicodeDecodeError:
        return f"{j['path']} é binário ({j['size']} bytes)"


def _put(ctx, repo, path, data: bytes, message, branch):
    params = {"ref": branch} if branch else None
    cur = _req(ctx, "GET", f"repos/{repo}/contents/{path}", params=params)
    body = {"message": message, "content": base64.b64encode(data).decode()}
    if branch:
        body["branch"] = branch
    if cur.status_code == 200 and isinstance(cur.json(), dict):
        existing = cur.json()
        if base64.b64decode(existing.get("content", "")) == data:
            return "inalterado"
        body["sha"] = existing["sha"]
    r = _req(ctx, "PUT", f"repos/{repo}/contents/{path}", body)
    if r.status_code in (200, 201):
        return "atualizado" if "sha" in body else "criado"
    return f"FALHOU {r.status_code}: {r.text[:300]}"


@tool("github_put_file",
      "Cria/atualiza UM arquivo num repositório do GitHub (faz commit). Passe content (texto) "
      "OU local_path (qualquer arquivo, inclusive imagem). Cuida do sha automaticamente.",
      {"properties": {
          "repo": {"type": "string", "description": "OWNER/REPO"},
          "path": {"type": "string", "description": "caminho no repositório"},
          "content": {"type": "string"},
          "local_path": {"type": "string"},
          "message": {"type": "string"},
          "branch": {"type": "string"}},
       "required": ["repo", "path", "message"]},
      risk="publish", summary=lambda a: f"{a.get('repo')}:{a.get('path')}")
def github_put_file(ctx: ToolContext, repo: str, path: str, message: str, content: str | None = None,
                    local_path: str | None = None, branch: str = "") -> str:
    if local_path:
        data = ctx.resolve(local_path).read_bytes()
    elif content is not None:
        data = content.encode("utf-8")
    else:
        return "ERRO: passe content ou local_path."
    res = _put(ctx, repo, path.lstrip("/"), data, message, branch)
    return f"{repo}/{path}: {res}\nhttps://github.com/{repo}/blob/{branch or 'HEAD'}/{path.lstrip('/')}"


@tool("github_upload_dir",
      "Envia uma pasta local inteira para um repositório (um commit por arquivo alterado). "
      "Ignora .git, node_modules etc. Ideal para publicar uma ferramenta pronta.",
      {"properties": {
          "repo": {"type": "string"},
          "local_dir": {"type": "string"},
          "dest_prefix": {"type": "string", "description": "subpasta no repo (vazio = raiz)"},
          "message": {"type": "string"},
          "branch": {"type": "string"}},
       "required": ["repo", "local_dir", "message"]},
      risk="publish", summary=lambda a: f"{a.get('local_dir')} → {a.get('repo')}")
def github_upload_dir(ctx: ToolContext, repo: str, local_dir: str, message: str,
                      dest_prefix: str = "", branch: str = "") -> str:
    root = ctx.resolve(local_dir)
    if not root.is_dir():
        return f"ERRO: {root} não é pasta."
    results = []
    for dp, dns, fns in os.walk(root):
        dns[:] = [d for d in dns if d not in SKIP_DIRS]
        for fn in sorted(fns):
            if fn in (".env",) or fn.endswith((".pyc", ".key", ".pem")):
                results.append(f"pulado (sensível/cache): {fn}")
                continue
            p = Path(dp) / fn
            rel = p.relative_to(root).as_posix()
            dest = f"{dest_prefix.strip('/')}/{rel}" if dest_prefix.strip("/") else rel
            results.append(f"{dest}: {_put(ctx, repo, dest, p.read_bytes(), message, branch)}")
    return f"https://github.com/{repo}\n" + "\n".join(results)


@tool("github_create_repo", "Cria um repositório novo na conta do usuário.",
      {"properties": {
          "name": {"type": "string"},
          "description": {"type": "string"},
          "private": {"type": "boolean"},
          "homepage": {"type": "string"},
          "topics": {"type": "array", "items": {"type": "string"}}},
       "required": ["name"]},
      risk="publish", summary=lambda a: a.get("name", ""))
def github_create_repo(ctx: ToolContext, name: str, description: str = "", private: bool = False,
                       homepage: str = "", topics: list | None = None) -> str:
    r = _req(ctx, "POST", "user/repos", {"name": name, "description": description,
                                         "private": private, "homepage": homepage,
                                         "auto_init": True})
    if r.status_code not in (200, 201):
        return _fmt(r)
    full = r.json()["full_name"]
    if topics:
        _req(ctx, "PUT", f"repos/{full}/topics", {"names": [t.lower() for t in topics]})
    return f"Repositório criado: https://github.com/{full}"


@tool("github_create_release",
      "Cria uma release (tag) e opcionalmente anexa um arquivo (ex.: o .zip da ferramenta).",
      {"properties": {
          "repo": {"type": "string"}, "tag": {"type": "string"}, "name": {"type": "string"},
          "body": {"type": "string"}, "asset_path": {"type": "string"}},
       "required": ["repo", "tag"]},
      risk="publish", summary=lambda a: f"{a.get('repo')} {a.get('tag')}")
def github_create_release(ctx: ToolContext, repo: str, tag: str, name: str = "", body: str = "",
                          asset_path: str = "") -> str:
    r = _req(ctx, "POST", f"repos/{repo}/releases", {"tag_name": tag, "name": name or tag, "body": body})
    if r.status_code not in (200, 201):
        return _fmt(r)
    rel = r.json()
    msg = f"Release: {rel['html_url']}"
    if asset_path:
        p = ctx.resolve(asset_path)
        up = rel["upload_url"].split("{")[0]
        h = {**_h(ctx), "Content-Type": "application/octet-stream"}
        a = requests.post(up, headers=h, params={"name": p.name}, data=p.read_bytes(), timeout=300)
        msg += f"\nanexo {p.name}: HTTP {a.status_code}"
        if a.status_code in (200, 201):
            msg += f" · {a.json().get('browser_download_url')}"
    return msg
