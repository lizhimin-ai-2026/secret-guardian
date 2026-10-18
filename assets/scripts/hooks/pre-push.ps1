# Secret Guardian · git pre-push hook template (PowerShell)
#
# Behavior: scan files involved in this push; plaintext secret hit → block push (exit 1).
#           Local commit is never blocked (policy unchanged).
# Setup: copy to <repo>/.git/hooks/pre-push.ps1 and call it from .git/hooks/pre-push (sh),
#        or manage via core.hooksPath; use this script to self-manage when no sh hook runner exists on Windows.
# Config (env): SG_SCRIPT=absolute path to secret_guard.py; SG_PYTHON=python

$ErrorActionPreference = "Stop"
$SG_SCRIPT = $env:SG_SCRIPT
if (-not $SG_SCRIPT) {
  $SG_SCRIPT = Join-Path (Split-Path -Parent $PSScriptRoot) "assets\scripts\secret_guard.py"
}
$SG_PYTHON = $env:SG_PYTHON
if (-not $SG_PYTHON) { $SG_PYTHON = "python" }

if (-not (Test-Path $SG_SCRIPT)) {
  Write-Warning "secret-guardian: secret_guard.py not found ($SG_SCRIPT); set SG_SCRIPT; allowing (not enabled)"
  exit 0
}

$ZERO = "0000000000000000000000000000000000000000"
$repoRoot = git rev-parse --show-toplevel
$fileList = New-Object System.Collections.Generic.List[string]
$fullScan = $false

# stdin: <local_ref> <local_sha> <remote_ref> <remote_sha>
foreach ($line in $input) {
  if (-not $line) { continue }
  $parts = $line -split "\s+"
  if ($parts.Count -lt 4) { continue }
  $localSha, $remoteSha = $parts[1], $parts[3]
  if ($remoteSha -eq $ZERO) { $fullScan = $true; continue }
  $diff = git diff --name-only "$remoteSha..$localSha" 2>$null
  if ($diff) { foreach ($f in $diff) { $fileList.Add($f) } }
}

if ($fullScan) {
  Write-Host "secret-guardian: new branch / force push → full repo scan"
  & $SG_PYTHON $SG_SCRIPT scan --root $repoRoot --mode push
  $rc = $LASTEXITCODE
} else {
  if ($fileList.Count -eq 0) { Write-Host "secret-guardian: no changed files, allowing"; exit 0 }
  $tmp = Join-Path ([System.IO.Path]::GetTempPath()) ("sg_push_" + [Guid]::NewGuid().ToString("N"))
  New-Item -ItemType Directory -Path $tmp | Out-Null
  try {
    foreach ($f in ($fileList | Select-Object -Unique)) {
      if (Test-Path $f -PathType Leaf) {
        $dest = Join-Path $tmp $f
        New-Item -ItemType Directory -Path (Split-Path -Parent $dest) -Force | Out-Null
        Copy-Item $f $dest
      }
    }
    & $SG_PYTHON $SG_SCRIPT scan --root $tmp --mode push
    $rc = $LASTEXITCODE
  } finally {
    Remove-Item $tmp -Recurse -Force -ErrorAction SilentlyContinue
  }
}

if ($rc -eq 1) {
  Write-Host ""
  Write-Host "=============================================="
  Write-Host " Secret Guardian: plaintext secret found, push blocked!"
  Write-Host " Remove/rotate the secret and retry (local commit unaffected)."
  Write-Host "=============================================="
  exit 1
}
exit 0
