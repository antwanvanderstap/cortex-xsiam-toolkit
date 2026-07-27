<#
  One-time setup for Windows (PowerShell).
    - creates %USERPROFILE%\.xsoar\credentials.yaml from the template (if absent)
    - restricts it to the current user
  Run from anywhere:  powershell -ExecutionPolicy Bypass -File scripts\bootstrap.ps1
#>
$ErrorActionPreference = "Stop"

$RepoRoot = Split-Path -Parent $PSScriptRoot
$XsoarDir = Join-Path $HOME ".xsoar"
$Creds    = Join-Path $XsoarDir "credentials.yaml"
$Template = Join-Path $RepoRoot "config\credentials.example.yaml"

Write-Host "> Ensuring $XsoarDir exists"
New-Item -ItemType Directory -Force -Path $XsoarDir | Out-Null

if (Test-Path $Creds) {
    Write-Host "> $Creds already exists - leaving it untouched"
} else {
    Write-Host "> Creating $Creds from template"
    Copy-Item $Template $Creds
}

# Restrict the file to the current user (Windows ACL equivalent of chmod 600).
Write-Host "> Restricting ACLs on $Creds to the current user"
icacls $Creds /inheritance:r /grant:r "$($env:USERNAME):(R,W)" | Out-Null

Write-Host ""
Write-Host "OK Bootstrap complete."
Write-Host ""
Write-Host "Next:"
Write-Host "  1. Edit your credentials:   notepad $Creds"
Write-Host "  2. Create the virtualenv:   py -3.11 -m venv .venv"
Write-Host "                              .venv\Scripts\pip install -r requirements.txt -e ."
Write-Host "  3. Verify connectivity:     .venv\Scripts\python -m xsoar_dev.cli test"
