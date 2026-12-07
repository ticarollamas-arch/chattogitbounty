"""Fixtures e utilidades dos testes do CyberHunt Intelligence Engine.

Nada aqui toca rede: os alvos são repositórios locais temporários.
"""
from __future__ import annotations

import os
import shutil
import subprocess
from pathlib import Path

from chattogitbounty.intel.scoping import parse_scope
from chattogitbounty.intel.sessions import SessionStore
from chattogitbounty.intel.targets import build_target

GIT_ENV = {
    "GIT_AUTHOR_NAME": "Test", "GIT_AUTHOR_EMAIL": "t@example.com",
    "GIT_COMMITTER_NAME": "Test", "GIT_COMMITTER_EMAIL": "t@example.com",
    "PATH": os.environ.get("PATH", "/usr/bin:/bin"),
}

ALPHA_FILES = {
    "app/server.py": (
        "from flask import Flask, request, jsonify\n"
        "from flask_login import login_required\n"
        "import sqlite3\n\n"
        "app = Flask(__name__)\n"
        "API_TOKEN = 'ghp_ALPHAALPHAALPHAALPHA0000'\n"
        "DB_PASSWORD = 'Alpha-Super-Secret-2026'\n\n"
        "@app.route('/admin')\n"
        "@login_required\n"
        "def admin():\n"
        "    return jsonify({'ok': True})\n\n"
        "@app.route('/account')\n"
        "def account():\n"
        "    uid = request.args.get('id')\n"
        "    db = sqlite3.connect('alpha.db')\n"
        "    return jsonify(db.execute('SELECT * FROM t WHERE id=%s' % uid).fetchall())\n"
    ),
    "config.py": "TLS_VERIFY = False\n",
    "requirements.txt": "requests==2.28.0\n",
}
ALPHA_EXTRA_FILES = {
    ".env": "AWS_KEY=AKIAALPHAALPHAALPHA12\n",
    ".gitignore": "*.pyc\n__pycache__/\n",
}

BETA_FILES = {
    "src/handler.js": (
        "const express = require('express');\n"
        "const app = express();\n"
        "app.get('/beta/run', (req, res) => {\n"
        "  const code = req.query.code;\n"
        "  res.send(eval(code));\n"
        "});\n"
        "app.get('/beta/user', (req, res) => {\n"
        "  res.send(req.query.name);\n"
        "});\n"
    ),
    "src/pki.js": "const key = '-----BEGIN RSA PRIVATE KEY-----';\n",
    "package.json": '{"dependencies": {"lodash": "4.17.20"}}',
}


def write_tree(root: Path, files: dict) -> None:
    for rel, content in files.items():
        path = root / rel
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(content, encoding="utf-8")


def init_git(root: Path, message: str = "base") -> bool:
    if not shutil.which("git"):
        return False
    subprocess.run(["git", "init", "-q", str(root)], check=False,
                   capture_output=True, env=GIT_ENV)
    subprocess.run(["git", "-C", str(root), "add", "-A"], check=False,
                   capture_output=True, env=GIT_ENV)
    done = subprocess.run(["git", "-C", str(root), "commit", "-qm", message], check=False,
                          capture_output=True, env=GIT_ENV)
    return done.returncode == 0


def make_alpha(root: Path) -> Path:
    repo = root / "alpha-app"
    write_tree(repo, ALPHA_FILES)
    write_tree(repo, ALPHA_EXTRA_FILES)
    init_git(repo)
    return repo


def make_beta(root: Path) -> Path:
    repo = root / "beta-service"
    write_tree(repo, BETA_FILES)
    init_git(repo)
    return repo


def scope_for(name: str, extra: str = "") -> str:
    texto = (f"programa: teste local\nem escopo: {name}.local\n"
             f"repositorio github.com/acme/{name}\nambiente de teste\n"
             f"proibido DoS e engenharia social\nlimite 2 req/s")
    return texto + (("\n" + extra) if extra else "")


def new_session(store: SessionStore, path: Path, scope_name: str = "alpha",
                objective: str = "teste automatizado"):
    target = build_target(str(path))
    spec = parse_scope(scope_for(scope_name))
    return store.create(target=target, scope=spec, objective=objective,
                        authorization={"declared": True, "verified": False,
                                       "text": "autorização de teste", "confidence": 0.9,
                                       "recorded_at": "2026-01-01T00:00:00"})


def all_text(root: Path) -> str:
    chunks = []
    for path in Path(root).rglob("*"):
        if path.is_file() and path.suffix in (".md", ".json", ".jsonl"):
            try:
                chunks.append(path.read_text("utf-8", errors="replace"))
            except OSError:
                continue
    return "\n".join(chunks)
