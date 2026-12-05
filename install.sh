#!/usr/bin/env bash
# Instalador da ChatToGitBounty 2.0 — Kali Security Agent.
# Usa um ambiente virtual Python para contornar o erro
# "externally-managed-environment" do Kali/Debian (PEP 668), sem --break-system-packages.
set -euo pipefail

AZUL='\033[0;36m'; ROXO='\033[0;35m'; VERDE='\033[0;32m'; AMAR='\033[0;33m'; FIM='\033[0m'
msg(){ echo -e "${ROXO}⬡${FIM} $*"; }
ok(){ echo -e "${VERDE}✓${FIM} $*"; }
avisar(){ echo -e "${AMAR}!${FIM} $*"; }

HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
APP="${CTGB_HOME:-$HOME/.chattogitbounty}"
VENV="${CTGB_VENV:-$APP/venv}"
BIN_DIR="${CTGB_BIN:-$HOME/.local/bin}"
STAMP="$(date +%Y%m%d-%H%M%S)"

echo -e "${AZUL}ChatToGitBounty 2.1 — Kali Security Agent${FIM}"
msg "instalando a partir de: $HERE"

# detecta Kali (só informativo)
if grep -qi kali /etc/os-release 2>/dev/null; then ok "Kali Linux detectado"; fi

# 1) Python 3.10+
if ! command -v python3 >/dev/null 2>&1; then
  echo "python3 não encontrado. Instale com: sudo apt-get install -y python3 python3-venv"; exit 1
fi
PYV="$(python3 -c 'import sys;print("%d.%d"%sys.version_info[:2])')"
msg "python $PYV"

# 0) PRESERVAR configurações/chaves e preparar ROLLBACK ---------------------
mkdir -p "$APP"
if [ -f "$APP/config.json" ]; then
  cp -p "$APP/config.json" "$APP/config.json.bak-$STAMP"
  ok "backup das suas chaves/config: $APP/config.json.bak-$STAMP (o instalador NÃO toca nelas)"
fi
ROLLBACK_VENV=""
if [ -d "$VENV" ]; then
  ROLLBACK_VENV="$VENV.bak-$STAMP"
  mv "$VENV" "$ROLLBACK_VENV"
  msg "venv anterior guardado para rollback: $ROLLBACK_VENV"
fi
rollback(){
  avisar "falha na instalação — revertendo."
  rm -rf "$VENV"
  [ -n "$ROLLBACK_VENV" ] && [ -d "$ROLLBACK_VENV" ] && mv "$ROLLBACK_VENV" "$VENV" && ok "venv anterior restaurado."
  exit 1
}
trap rollback ERR

# 2) módulo venv disponível?
if ! python3 -c 'import venv' >/dev/null 2>&1; then
  avisar "módulo venv ausente. Instale com: sudo apt-get install -y python3-venv e rode de novo."
  exit 1
fi

# 3) cria/atualiza o ambiente virtual (isola as dependências → sem PEP 668)
msg "criando ambiente virtual em: $VENV"
python3 -m venv "$VENV"
# shellcheck disable=SC1091
source "$VENV/bin/activate"
python -m pip install --upgrade pip >/dev/null
msg "instalando dependências (rich, requests, prompt_toolkit)…"
pip install "$HERE" >/dev/null
# extra opcional para PNG do banner (ignora falha)
pip install "cairosvg>=2.7" >/dev/null 2>&1 || avisar "cairosvg não instalado (PNG do banner é opcional)."
deactivate

# 4) atalho no PATH do usuário
mkdir -p "$BIN_DIR"
for nome in ctgb chattogitbounty chattogitbouty; do
  ln -sf "$VENV/bin/$nome" "$BIN_DIR/$nome"
done
ok "comandos instalados em $BIN_DIR: ctgb, chattogitbounty, chattogitbouty"

case ":$PATH:" in
  *":$BIN_DIR:"*) : ;;
  *) avisar "adicione ao seu ~/.bashrc:  export PATH=\"$BIN_DIR:\$PATH\"" ;;
esac

# sucesso: limpa o backup do venv e desarma o rollback
trap - ERR
[ -n "$ROLLBACK_VENV" ] && [ -d "$ROLLBACK_VENV" ] && rm -rf "$ROLLBACK_VENV"

echo
ok "pronto! rode:  ctgb"
msg "na 1ª vez ela pede a chave de um provedor de IA (Groq/Gemini/OpenAI/Anthropic/DeepSeek/OpenRouter)."
msg "nada é baixado como modelo local: tudo roda por API — leve para 4 GB de RAM."
