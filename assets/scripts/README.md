#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
Secret Guardian — script notes v2.0

secret_guard.py is the scan/verdict core (see ../README.md for the main guide).

Scenario mapping:
  --mode push     = triggered before git push (hooks/pre-push.sh)
  --mode deploy   = triggered before cloud function deploy (hooks/deploy-precheck)
  --mode save     = triggered on config file save (hooks/config-save-hook)

Host integration contract:
  - This script only emits verdicts (exit 0=CLEAN allow / exit 1=FOUND block / exit 2=input error);
    the actual blocking actions (git push abort, deploy rejection, config-save rollback) are
    executed by the host layer.
  - findings_<mode>.csv is the desensitized record (no secret values), pushable to an external audit base.
  - Hard-excluded directories (.git/node_modules etc.) are never entered; hits never misfire on user data.
  - Sensitive key files (.pem/.key/.p12) are flagged by name and never opened (secret red line).

Subcommand overview (--base-dir works before or after the subcommand):
  scan --root <dir> [--mode M] [--incremental] [--deep] [--push-audit]
  query [--result R] [--rule R] [--target T] [--date-from D] [--date-to D] [--limit N] [--format table|csv]
  export --format md|json|csv [--out F]
  alert [--mode M] [--push-audit]           # alert payload + host push channel + audit base ingest
  undo --list | --restore <undo_id>         # undo restore
  clean --file <path>                       # safe delete (moved to undo area)
  migrate                                   # legacy in-package findings -> %LOCALAPPDATA%\SecretGuardian

Pushing to an external audit base:
  - env SECRETGUARD_AUDIT_SCRIPT points to the audit base core script (no built-in path);
  - SECRETGUARD_AUDIT_BASE sets the audit storage dir (default %LOCALAPPDATA%\AuditBase\audit);
  - secret.found/blocked -> alert payload (16 columns + anomaly_type) -> ingest -> weekly exception TOP visible.

Storage: default %LOCALAPPDATA%\SecretGuardian\ (findings/ reports/ .undo/),
         --base-dir falls back to in-package dev paths.
"""

import os

if __name__ == "__main__":
    print(__doc__)
    print(f"Rules file: {os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), 'secret_rules.json')}")
