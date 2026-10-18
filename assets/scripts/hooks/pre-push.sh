#!/bin/sh
# Secret Guardian · git pre-push hook template
#
# Behavior: scan all files involved in this push; plaintext secret hit → block push (exit 1).
#           Local commit is never blocked (policy unchanged).
# Setup:
#   Option A (single repo): copy to <repo>/.git/hooks/pre-push, chmod +x
#   Option B (many repos): git config core.hooksPath <this dir>, then cp + chmod +x
# Config (env):
#   SG_SCRIPT  absolute path to secret_guard.py (default: relative guess — set explicitly in production)
#   SG_PYTHON  Python interpreter (default python3, falls back to python)
#
# Redaction: scan outputs contain 0 sensitive values (file + line + rule + evidence hash only).

SG_SCRIPT="${SG_SCRIPT:-}"
if [ -z "$SG_SCRIPT" ]; then
  # Default assumes the skill package sits next to or above the repo; set an absolute path for production.
  SG_SCRIPT="$(cd "$(dirname "$0")/../.." && pwd)/assets/scripts/secret_guard.py"
fi
SG_PYTHON="${SG_PYTHON:-python3}"
command -v "$SG_PYTHON" >/dev/null 2>&1 || SG_PYTHON="python"

if [ ! -f "$SG_SCRIPT" ]; then
  echo "secret-guardian: secret_guard.py not found ($SG_SCRIPT); set SG_SCRIPT" >&2
  echo "secret-guardian: allowing (key scanning not enabled)" >&2
  exit 0
fi

ZERO="0000000000000000000000000000000000000000"
FILELIST=""
FULL_SCAN=0

# pre-push hook reads stdin: <local_ref> <local_sha> <remote_ref> <remote_sha>
while read -r local_ref local_sha remote_ref remote_sha; do
  [ -z "$local_ref" ] && continue
  if [ "$remote_sha" = "$ZERO" ]; then
    FULL_SCAN=1
    continue
  fi
  DIFF=$(git diff --name-only "$remote_sha".."$local_sha" 2>/dev/null)
  if [ -n "$DIFF" ]; then
    FILELIST="$FILELIST
$DIFF"
  fi
done

if [ "$FULL_SCAN" = "1" ]; then
  echo "secret-guardian: new branch / force push detected → full repo scan"
  "$SG_PYTHON" "$SG_SCRIPT" scan --root "$(git rev-parse --show-toplevel)" --mode push
  RC=$?
else
  if [ -z "$FILELIST" ]; then
    echo "secret-guardian: no changed files, allowing"
    exit 0
  fi
  # Symlink pushed files into a temp dir (relative paths preserved); scanning it equals scanning the push content
  TMPD=$(mktemp -d)
  echo "$FILELIST" | sort -u | while read -r f; do
    [ -f "$f" ] || continue
    mkdir -p "$TMPD/$(dirname "$f")"
    ln -s "$(pwd)/$f" "$TMPD/$f" 2>/dev/null || cp "$f" "$TMPD/$f"
  done
  "$SG_PYTHON" "$SG_SCRIPT" scan --root "$TMPD" --mode push
  RC=$?
  rm -rf "$TMPD"
fi

if [ "$RC" = "1" ]; then
  echo "" >&2
  echo "==============================================" >&2
  echo " Secret Guardian: plaintext secret found, push blocked!" >&2
  echo " Remove/rotate the secret and retry (local commit unaffected)." >&2
  echo "==============================================" >&2
  exit 1
fi
exit 0
