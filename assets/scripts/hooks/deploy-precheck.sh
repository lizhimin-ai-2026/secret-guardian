#!/bin/sh
# Secret Guardian · cloud function deploy precheck template
#
# Behavior: scan the function source directory before deploy; plaintext secret hit → abort deploy (exit 1).
# Setup: insert at the top of the deploy script:
#   sh <path-to-this-file> <function source dir> || exit 1
# or set SCAN_ROOT and run this script directly.
# Config (env): SG_SCRIPT (secret_guard.py path), SG_PYTHON, SCAN_ROOT (or first argument)

SG_SCRIPT="${SG_SCRIPT:-}"
if [ -z "$SG_SCRIPT" ]; then
  SG_SCRIPT="$(cd "$(dirname "$0")/../.." && pwd)/assets/scripts/secret_guard.py"
fi
SG_PYTHON="${SG_PYTHON:-python3}"
command -v "$SG_PYTHON" >/dev/null 2>&1 || SG_PYTHON="python"
SCAN_ROOT="${SCAN_ROOT:-$1}"

if [ -z "$SCAN_ROOT" ]; then
  echo "Usage: $0 <function source dir>  or set SCAN_ROOT" >&2
  exit 2
fi
if [ ! -f "$SG_SCRIPT" ]; then
  echo "secret-guardian: secret_guard.py not found ($SG_SCRIPT); set SG_SCRIPT; allowing (not enabled)" >&2
  exit 0
fi

echo "secret-guardian: deploy precheck → $SCAN_ROOT"
"$SG_PYTHON" "$SG_SCRIPT" scan --root "$SCAN_ROOT" --mode deploy --deep
RC=$?
if [ "$RC" = "1" ]; then
  echo "" >&2
  echo "==============================================" >&2
  echo " Secret Guardian: plaintext secret found, deploy aborted!" >&2
  echo " Remove/rotate the secret and redeploy (blocking never deletes files)." >&2
  echo "==============================================" >&2
  exit 1
fi
if [ "$RC" != "0" ]; then
  echo "secret-guardian: scan error (rc=$RC), aborting deploy per fail-closed policy" >&2
  exit 1
fi
echo "secret-guardian: precheck passed, deploy allowed"
exit 0
