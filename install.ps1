# Instalador do ChatToGitBounty (Windows PowerShell)
$ErrorActionPreference = "Stop"
Set-Location $PSScriptRoot
$venv = "$HOME\.chattogitbounty\venv"
python -m venv $venv
& "$venv\Scripts\pip.exe" install -q --upgrade pip
& "$venv\Scripts\pip.exe" install -q .
$bin = "$venv\Scripts"
$userPath = [Environment]::GetEnvironmentVariable("Path", "User")
if ($userPath -notlike "*$bin*") {
  [Environment]::SetEnvironmentVariable("Path", "$userPath;$bin", "User")
  Write-Host "Adicionado ao PATH. Abra um novo terminal."
}
Write-Host "`n✓ Instalado. Rode:  ctgb"
