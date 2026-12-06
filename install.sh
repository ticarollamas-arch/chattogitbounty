#!/usr/bin/env bash
# Instalação isolada, sem sudo; troca de versão por link atômico.
set -euo pipefail
umask 077
HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
ROOT="${CTGB_HOME:-$HOME/.chattogitbounty}"
BIN="${CTGB_BIN:-$HOME/.local/bin}"
mkdir -p "$ROOT/releases" "$BIN"
ROOT="$(cd "$ROOT" && pwd)"
BIN="$(cd "$BIN" && pwd)"
CURRENT="$ROOT/current"
PREVIOUS="$ROOT/previous"
link_replace() { local tmp="$2.tmp.$$"; ln -s "$1" "$tmp"; mv -Tf "$tmp" "$2"; }
if [[ "${1:-}" == --rollback ]]; then
  [[ -L "$PREVIOUS" ]] || { echo 'Sem versão anterior registrada.'; exit 1; }
  old="$(readlink "$PREVIOUS")"
  [[ -x "$old/bin/ctgb" ]] || { echo 'Versão anterior inválida.'; exit 1; }
  "$old/bin/ctgb" --version
  now="$(readlink "$CURRENT")"
  link_replace "$old" "$CURRENT"
  link_replace "$now" "$PREVIOUS"
  echo 'Rollback concluído (configuração não revertida).'; exit 0
fi
[[ $# == 0 ]] || { echo 'Uso: bash install.sh [--rollback]'; exit 2; }
python3 -c 'import sys,venv; assert sys.version_info >= (3,10), "Python 3.10+ necessário"'
if [[ -r /etc/os-release ]]; then grep '^PRETTY_NAME=' /etc/os-release || true; fi
[[ $(df -Pk "$ROOT" | awk 'NR==2{print $4}') -ge 262144 ]] || { echo 'Menos de 256 MiB livres.'; exit 1; }
for n in ctgb chattogitbounty chattogitbouty; do
  [[ ! -e "$BIN/$n" || -L "$BIN/$n" ]] || { echo "Arquivo existente não será sobrescrito: $BIN/$n"; exit 1; }
done
for l in "$CURRENT" "$PREVIOUS"; do
  [[ ! -e "$l" || -L "$l" ]] || { echo "Caminho existente não será sobrescrito: $l"; exit 1; }
done
STAMP="$(date +%Y%m%d-%H%M%S)-$$"
if [[ -f "$ROOT/config.json" ]]; then
  mkdir -p "$ROOT/backups"; chmod 700 "$ROOT/backups"
  install -m 600 "$ROOT/config.json" "$ROOT/backups/config-$STAMP.json"
fi
RELEASE="$ROOT/releases/3.0.0rc1-$STAMP"
python3 -m venv "$RELEASE"
"$RELEASE/bin/python" -m pip install --disable-pip-version-check "$HERE"
"$RELEASE/bin/ctgb" --version | grep -F '3.0.0rc1'
if [[ -L "$CURRENT" ]]; then
  link_replace "$(readlink "$CURRENT")" "$PREVIOUS"
elif [[ -x "$ROOT/venv/bin/ctgb" ]]; then
  link_replace "$ROOT/venv" "$PREVIOUS"
fi
link_replace "$RELEASE" "$CURRENT"
for n in ctgb chattogitbounty chattogitbouty; do link_replace "$CURRENT/bin/$n" "$BIN/$n"; done
printf 'Instalado: %s\nExecute: %s/ctgb\nRollback: bash install.sh --rollback\n' "$RELEASE" "$BIN"
