# Secret Guardian (secret-guardian)

Scans code, config and cloud-function sources for plaintext secrets (API keys, AppSecrets, database passwords, private key blocks, generic secrets) and blocks with an alert on hits. Redaction core: scan code, not people.

## Core capabilities

- **Three scan strategies**: full / incremental (git diff, mtime fallback without git) / deep (base64 re-encoding, string concat, YAML-JSON nested values → rule_id=secret-leak-deep)
- **Sensitive files flagged by name**: key files (.pem/.key/.p12) and identity-document files (name keywords required) are flagged by name only, **never opened or read**
- **Trigger scenarios**: git push / cloud function deploy / config save (auto-triggered; commit never blocked)
- **Zero sensitive values on disk**: findings/reports/alert payloads record only "file + line + rule type + evidence hash", **never a secret value**
- **Dual alert channels**: host push (security console forwards the stdout payload section) + audit-base weekly exception TOP; alert payloads pushable to an external audit base ingest in one step
- **Dual-channel host interfaces**: query / export subcommands (no UI dependency); voice commands and click entries in SKILL.md
- **Undo protection**: findings/report file deletion goes through an undo mechanism (backup area + manifest, keep last 3, sha256 verified)
- **CI/deploy integration**: assets/scripts/hooks/ provides git pre-push / deploy precheck / config-save templates (sh + ps1)

## Structure

```
secret-guardian/
├── SKILL.md                        # skill spec + trigger mechanism + red lines + dual-channel spec
├── assets/
│   ├── secret_rules.json           # patterns/sensitive extensions/ignore/deep/incremental/storage/alert/undo (computable)
│   ├── findings/                   # dev-period findings (findings_<mode>.csv, desensitized)
│   └── scripts/
│       ├── secret_guard.py         # core script: scan+verdict+alert+query/export+undo (v2.0)
│       ├── README.md               # script usage
│       └── hooks/                  # CI/deploy templates (pre-push.sh/deploy precheck/config save + guide)
```

## Usage

```bash
# Scan a directory (legacy entry, equals scan)
python secret_guard.py --root <root> [--mode push|deploy|save]

# Scan (v2.0 subcommand): incremental / deep / push to audit base on hit
python secret_guard.py scan --root <dir> --mode push --incremental --deep --push-audit

# Dual-channel query / export (no UI dependency)
python secret_guard.py query --result FOUND --rule api-key --limit 20 [--format table|csv]
python secret_guard.py export --format md|json|csv [--out file]

# Alerts: build payload + host push channel + push to audit base ingest
python secret_guard.py alert [--mode push] [--push-audit]

# Undo: delete → restore (hash verified)
python secret_guard.py clean --file <findings/report file path>
python secret_guard.py undo --list
python secret_guard.py undo --restore <undo_id>

# Migrate legacy in-package findings to %LOCALAPPDATA%\SecretGuardian (copy, source kept)
python secret_guard.py migrate

# Self-test gate (8 legacy + 15 new cases)
python secret_guard.py --selftest
```

Pushing to an external audit base: set `SECRETGUARD_AUDIT_SCRIPT` (path to the audit base core script)
and optionally `SECRETGUARD_AUDIT_BASE` (audit storage dir); `--push-audit` ingests each alert payload item.

Storage: default `%LOCALAPPDATA%\SecretGuardian\` (findings/ reports/ .undo/); `--base-dir` overrides (dev fallback to in-package paths).

## Verdicts

| Result | Meaning | Action |
|---|---|---|
| FOUND | plaintext secret hit | block push/deploy/config-save (CRIT) |
| CLEAN | no hit | allow (writes one secret.pass INFO row) |
| BLOCKED | block summary | one secret.blocked row per blocked round (human_decision=pending) |

## Red lines

Scan code, not people (sensitive files flagged by name, never read / identity images keyword-filtered / personal dirs excluded) / zero sensitive values on disk / commit never blocked / only the asset owner may view or fill secrets.

## Version

- v2.0.0 (2026-10-18): alert integration with an external audit base, query/export dual-channel interfaces, incremental + deep scan, CI/deploy hook trio, storage migration + bilingual reports, undo protection, enhanced desensitization self-checks, 23-case selftest gate
- v1.0.0 (2026-10-17): initial release
