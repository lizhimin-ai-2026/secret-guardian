# Secret Guardian · config save hook template (PowerShell)
#
# Behavior: scan before saving a config file; plaintext secret hit → intercept the save (exit 1).
# Setup: call before the host "save" action handler:
#   powershell -File <path-to-this-file> -Target <path>; if ($LASTEXITCODE -ne 0) { reject save }
param(
  [string]$Target = $env:CONFIG_TARGET
)
$ErrorActionPreference = "Stop"
$SG_SCRIPT = $env:SG_SCRIPT
if (-not $SG_SCRIPT) {
  $SG_SCRIPT = Join-Path (Split-Path -Parent $PSScriptRoot) "assets\scripts\secret_guard.py"
}
$SG_PYTHON = $env:SG_PYTHON
if (-not $SG_PYTHON) { $SG_PYTHON = "python" }

if (-not $Target) {
  Write-Host "Usage: config-save-hook.ps1 -Target <config file or dir>"
  exit 2
}
if (-not (Test-Path $SG_SCRIPT)) {
  Write-Warning "secret-guardian: secret_guard.py not found ($SG_SCRIPT); set SG_SCRIPT; allowing (not enabled)"
  exit 0
}

if (Test-Path $Target -PathType Container) {
  $scanRoot = $Target
} else {
  $scanRoot = Split-Path -Parent $Target
}

Write-Host "secret-guardian: config-save precheck → $Target"
& $SG_PYTHON $SG_SCRIPT scan --root $scanRoot --mode save
$rc = $LASTEXITCODE
if ($rc -eq 1) {
  Write-Host ""
  Write-Host "=============================================="
  Write-Host " Secret Guardian: plaintext secret found, save intercepted!"
  Write-Host " Use environment variables / a key management service instead of plaintext."
  Write-Host "=============================================="
  exit 1
}
Write-Host "secret-guardian: precheck passed, save allowed"
exit 0
