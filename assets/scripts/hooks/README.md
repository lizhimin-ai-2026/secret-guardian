# CI/Deploy Integration Templates · Setup Guide

Secret Guardian ships three blocking hook templates.
**Policy red line unchanged: local git commit is never blocked; git push / cloud function deploy / config save are fully blocked.**

## Template list

| Template | Block scenario | Platform |
|---|---|---|
| `pre-push.sh` | git push | sh (Git Bash / Linux / macOS) |
| `pre-push.ps1` | git push | PowerShell (Windows) |
| `deploy-precheck.sh` | before cloud function deploy | sh |
| `deploy-precheck.ps1` | before cloud function deploy | PowerShell (Windows) |
| `config-save-hook.sh` | before config file save | sh |
| `config-save-hook.ps1` | before config file save | PowerShell (Windows) |

## Common configuration (env vars)

| Var | Description | Default |
|---|---|---|
| `SG_SCRIPT` | absolute path to `secret_guard.py` | relative guess from hook location (**set an absolute path in production**) |
| `SG_PYTHON` | Python interpreter | `python3` (falls back to `python`) / `python` |

## Setup

### 1. git pre-push (push blocking)

Single repo:
```bash
cp pre-push.sh <repo>/.git/hooks/pre-push
chmod +x <repo>/.git/hooks/pre-push
# set SG_SCRIPT at the top of the hook or in the environment
export SG_SCRIPT="/absolute/path/secret-guardian/assets/scripts/secret_guard.py"
```

Central management for many repos:
```bash
git config --global core.hooksPath /absolute/path/secret-guardian/assets/scripts/hooks
# hooks inside core.hooksPath do not get +x automatically — copy and chmod on first use
```

Windows (no sh hook runner): self-manage with `pre-push.ps1`, or forward from `.git/hooks/pre-push` with one line:
`powershell -ExecutionPolicy Bypass -File "/absolute/path/pre-push.ps1"`.

### 2. Cloud function deploy precheck

Insert at the very top of the deploy script:
```bash
sh /absolute/path/deploy-precheck.sh /function-source-dir || exit 1
```
PowerShell:
```powershell
powershell -File /absolute/path/deploy-precheck.ps1 -ScanRoot /function-source-dir
if ($LASTEXITCODE -ne 0) { exit 1 }
```

### 3. Config save hook

Call before the "save" action handler in the host (security console / config manager):
```bash
sh /absolute/path/config-save-hook.sh /config-file-or-dir || reject save and prompt
```

## Behavior and exit codes

| Scenario | Exit code | Behavior |
|---|---|---|
| No secret hit | 0 | allow (push/deploy/save continues) |
| Plaintext secret hit | 1 | **block**: hook prints hits (file/line/rule, no values) then exit 1 |
| Input error (missing path, etc.) | 2 | caller treats as failure |
| SG_SCRIPT unset and script not found | 0 | warns and allows (not enabled; does not break normal flow) |

## Redaction and red lines

- Hooks only call `secret_guard.py scan`; all outputs (findings CSV / alert JSON / reports) contain 0 sensitive values
- Sensitive key files (.pem/.key/.p12) are flagged by name and never opened
- Blocking intercepts actions and never deletes files; disposition (delete/rotate/allow) goes through human final review
