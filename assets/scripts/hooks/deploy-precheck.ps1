# Secret Guardian · cloud function deploy precheck template (PowerShell)
#
# Behavior: scan the function source directory before deploy; plaintext secret hit → abort deploy (exit 1).
# Setup: insert at the top of the deploy script:
#   powershell -File <path-to-this-file> -ScanRoot <function source dir>; if ($LASTEXITCODE -ne 0) { exit 1 }
# Config (env): SG_SCRIPT / SG_PYTHON; parameter -ScanRoot or $env:SCAN_ROOT
param(
  [string]$ScanRoot = $env:SCAN_ROOT
)
$ErrorActionPreference = "Stop"
$SG_SCRIPT = $env:SG_SCRIPT
if (-not $SG_SCRIPT) {
  $SG_SCRIPT = Join-Path (Split-Path -Parent $PSScriptRoot) "assets\scripts\secret_guard.py"
}
$SG_PYTHON = $env:SG_PYTHON
if (-not $SG_PYTHON) { $SG_PYTHON = "python" }

if (-not $ScanRoot) {
  Write-Host "Usage: deploy-precheck.ps1 -ScanRoot <function source dir> or set SCAN_ROOT"
  exit 2
}
if (-not (Test-Path $SG_SCRIPT)) {
  Write-Warning "secret-guardian: secret_guard.py not found ($SG_SCRIPT); set SG_SCRIPT; allowing (not enabled)"
  exit 0
}

Write-Host "secret-guardian: deploy precheck → $ScanRoot"
& $SG_PYTHON $SG_SCRIPT scan --root $ScanRoot --mode deploy --deep
$rc = $LASTEXITCODE
if ($rc -eq 1) {
  Write-Host ""
  Write-Host "=============================================="
  Write-Host " Secret Guardian: plaintext secret found, deploy aborted!"
  Write-Host " Remove/rotate the secret and redeploy (blocking never deletes files)."
  Write-Host "=============================================="
  exit 1
}
if ($rc -ne 0) {
  Write-Host "secret-guardian: scan error (rc=$rc), aborting deploy per fail-closed policy"
  exit 1
}
Write-Host "secret-guardian: precheck passed, deploy allowed"
exit 0
