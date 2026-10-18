#!/bin/sh
# Secret Guardian · config save hook template
#
# Behavior: scan before saving a config file; plaintext secret hit → intercept the save (exit 1).
# Setup (host config-save flow):
#   call before the "save" action handler:
#     sh <path-to-this-file> <config file or dir to save> || reject save and prompt
# Config (env): SG_SCRIPT / SG_PYTHON; argument 1 = target path (file or dir)

SG_SCRIPT="${SG_SCRIPT:-}"
if [ -z "$SG_SCRIPT" ]; then
  SG_SCRIPT="$(cd "$(dirname "$0")/../.." && pwd)/assets/scripts/secret_guard.py"
fi
SG_PYTHON="${SG_PYTHON:-python3}"
command -v "$SG_PYTHON" >/dev/null 2>&1 || SG_PYTHON="python"
TARGET="${1:-}"

if [ -z "$TARGET" ]; then
  echo "Usage: $0 <config file or dir to save>" >&2
  exit 2
fi
if [ ! -f "$SG_SCRIPT" ]; then
  echo "secret-guardian: secret_guard.py not found ($SG_SCRIPT); set SG_SCRIPT; allowing (not enabled)" >&2
  exit 0
fi

if [ -d "$TARGET" ]; then
  SCAN_ROOT="$TARGET"
else
  # Single file: scan its parent directory (dir-level excludes still apply); hit lines point at the original file
  SCAN_ROOT="$(dirname "$TARGET")"
fi

echo "secret-guardian: config-save precheck → $TARGET"
"$SG_PYTHON" "$SG_SCRIPT" scan --root "$SCAN_ROOT" --mode save
RC=$?
if [ "$RC" = "1" ]; then
  echo "" >&2
  echo "==============================================" >&2
  echo " Secret Guardian: plaintext secret found, save intercepted!" >&2
  echo " Use environment variables / a key management service instead of plaintext." >&2
  echo "==============================================" >&2
  exit 1
fi
echo "secret-guardian: precheck passed, save allowed"
exit 0
