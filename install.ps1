# Instalador da ChatToGitBounty 2.0 para Windows (PowerShell).
# Usa um ambiente virtual Python, evitando mexer no Python do sistema.
$ErrorActionPreference = "Stop"
$here = Split-Path -Parent $MyInvocation.MyCommand.Path
$venv = Join-Path $env:USERPROFILE ".chattogitbounty\venv"

Write-Host "ChatToGitBounty 2.0 — Kali Security Agent" -ForegroundColor Cyan
if (-not (Get-Command python -ErrorAction SilentlyContinue)) {
    Write-Error "Python nao encontrado. Instale o Python 3.10+ e tente de novo."; exit 1
}
Write-Host "criando ambiente virtual em: $venv" -ForegroundColor Magenta
python -m venv $venv
& "$venv\Scripts\python.exe" -m pip install --upgrade pip | Out-Null
& "$venv\Scripts\pip.exe" install "$here" | Out-Null
try { & "$venv\Scripts\pip.exe" install "cairosvg>=2.7" | Out-Null } catch {}
Write-Host "OK! rode:  $venv\Scripts\ctgb.exe" -ForegroundColor Green
Write-Host "dica: adicione $venv\Scripts ao PATH para chamar 'ctgb' direto." -ForegroundColor Yellow
