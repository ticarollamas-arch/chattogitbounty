#!/usr/bin/env bash
# Instalador do ChatToGitBounty (Linux / macOS / WSL / Kali)
set -euo pipefail
cd "$(dirname "$0")"
PY=${PYTHON:-python3}
command -v "$PY" >/dev/null || { echo "Python 3.10+ não encontrado"; exit 1; }
if command -v pipx >/dev/null; then
  pipx install --force .
else
  "$PY" -m venv "$HOME/.chattogitbounty/venv"
  "$HOME/.chattogitbounty/venv/bin/pip" install -q --upgrade pip
  "$HOME/.chattogitbounty/venv/bin/pip" install -q .
  mkdir -p "$HOME/.local/bin"
  for c in ctgb chattogitbounty chattogitbouty; do
    ln -sf "$HOME/.chattogitbounty/venv/bin/$c" "$HOME/.local/bin/$c"
  done
  case ":$PATH:" in *":$HOME/.local/bin:"*) ;; *)
    echo 'export PATH="$HOME/.local/bin:$PATH"' >> "$HOME/.bashrc"
    echo "Adicionado ~/.local/bin ao PATH (abra um novo terminal)";;
  esac
fi
echo
echo "✓ Instalado. Rode:  ctgb"
