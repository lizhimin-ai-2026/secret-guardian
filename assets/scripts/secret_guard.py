#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
Secret Guardian (secret-guardian) — core script v2.0

Scans code, config and cloud-function sources for plaintext secrets (API keys,
AppSecrets, database passwords, private key blocks, generic secrets) and emits blocking
verdicts plus desensitized finding records. Redaction core: scan code, not people.

v2.0 features:
v2.0 features:
  Alerts: secret.found/blocked -> alert payload (16 columns + anomaly_type) -> push to an
     external audit base ingest (env SECRETGUARD_AUDIT_SCRIPT / SECRETGUARD_AUDIT_BASE or rules
     candidates); plus a host push channel (stdout payload section, forwarded by the host
     security console). Subcommands: alert, and scan --push-audit.
  Dual-channel interfaces: query / export subcommands (no UI dependency); see SKILL.md.
  Scan strategies: --incremental (git diff / mtime fallback) + --deep (base64 re-encoding,
     string concat, YAML/JSON nested values -> rule_id=secret-leak-deep).
  CI/deploy templates: assets/scripts/hooks/ (pre-push.sh / deploy precheck / config save).
  Storage: default %LOCALAPPDATA%\SecretGuardian\; migrate copies legacy data (source kept);
     bilingual (zh/en) scan reports.
  Undo protection: findings/report deletion goes through the undo area (backup + manifest,
     keep last 3, sha256 verified).
  Desensitization self-checks; 23-case selftest gate (8 legacy + 15 new).

Redaction: findings/reports/alert JSON record only "file + line + rule type +
evidence hash" -- never a secret value.
commit is never blocked: this script only emits verdicts; push/deploy/config-save blocking
is executed by the host integration layer (see assets/scripts/hooks/ templates).
Sensitive files (.pem/.key/identity docs) are flagged by name only and never opened
(red line: never read key files).

Usage (--base-dir works before or after the subcommand):
  python secret_guard.py --selftest                                    # self-test gate
  python secret_guard.py --root <dir> [--mode push|deploy|save]        # legacy entry = scan
  python secret_guard.py scan --root <dir> [--mode M] [--incremental] [--deep] [--push-audit] [--base-dir X]
  python secret_guard.py query [--result R] [--rule R] [--target T] [--date-from D] [--date-to D] [--limit N] [--format table|csv] [--base-dir X]
  python secret_guard.py export --format md|json|csv [--out F] [--date-from D] [--date-to D] [--base-dir X]
  python secret_guard.py alert [--mode M] [--date-from D] [--date-to D] [--push-audit] [--base-dir X]
  python secret_guard.py undo --list | --restore <id> [--base-dir X]
  python secret_guard.py clean --file <path> [--base-dir X]
  python secret_guard.py migrate [--base-dir X]
  python secret_guard.py --root <dir> [--mode push|deploy|save]        # 向后兼容入口=scan
  python secret_guard.py scan --root <dir> [--mode M] [--incremental] [--deep] [--push-audit] [--base-dir X]
  python secret_guard.py query [--result R] [--rule R] [--target T] [--date-from D] [--date-to D] [--limit N] [--format table|csv] [--base-dir X]
  python secret_guard.py export --format md|json|csv [--out F] [--date-from D] [--date-to D] [--base-dir X]
  python secret_guard.py alert [--mode M] [--date-from D] [--date-to D] [--push-audit] [--base-dir X]
  python secret_guard.py undo --list | --restore <id> [--base-dir X]
  python secret_guard.py migrate [--base-dir X]
"""

import argparse
import base64
import csv
import hashlib
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
from datetime import datetime, timezone

SKILL_DIR = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))  # secret-guardian/
PKG_FINDINGS_DIR = os.path.join(SKILL_DIR, "assets", "findings")
RULES_PATH = os.path.join(SKILL_DIR, "assets", "secret_rules.json")

SCHEMA_VERSION = "1.0"
EVENT_COLUMNS = [
    "ts", "source", "event_type", "actor", "action", "target", "result",
    "severity", "rule_id", "evidence_hash", "ref_id", "human_decision",
    "undo_ref", "note", "status", "schema_version",
]

TEXT_EXTENSIONS = {
    ".py", ".js", ".ts", ".json", ".yaml", ".yml", ".toml", ".ini", ".cfg",
    ".conf", ".env", ".txt", ".md", ".xml", ".properties", ".sh", ".bat",
    ".ps1", ".sql", ".java", ".go", ".rb", ".php", ".html", ".css",
    ".vue", ".jsx", ".tsx", ".dockerfile", "dockerfile", ".gitignore",
}

# mode → block_actions 动作名（策略本体在 secret_rules.json 的 block_actions，此处仅映射）
MODE_ACTION_MAP = {"push": "git push", "deploy": "cloud function deploy", "save": "config save"}


# ---------- 基础 ----------

def load_rules():
    with open(RULES_PATH, "r", encoding="utf-8") as f:
        return json.load(f)


def utc_now_iso():
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def hash_evidence(*parts):
    raw = "|".join(parts)
    return hashlib.sha256(raw.encode("utf-8")).hexdigest()[:16]


def sha256_file(path):
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(65536), b""):
            h.update(chunk)
    return h.hexdigest()


def compile_patterns(rules):
    compiled = []
    for p in rules["secret_patterns"]:
        try:
            compiled.append((p["id"], p["name"], re.compile(p["pattern"])))
        except re.error as e:
            print(f"[WARN] 规则 {p['id']} 编译失败: {e}", file=sys.stderr)
    return compiled


# ---------- storage resolution ----------

def default_base_dir():
    local = os.environ.get("LOCALAPPDATA") or os.path.expanduser("~")
    return os.path.join(local, "SecretGuardian")


def resolve_base_dir(cli_base_dir, rules):
    """Priority: --base-dir > rules.storage.base_dir > default %LOCALAPPDATA%\\SecretGuardian."""
    if cli_base_dir:
        return os.path.abspath(cli_base_dir)
    storage = rules.get("storage", {})
    cfg = (storage.get("base_dir") or "").strip()
    if cfg:
        return os.path.expandvars(cfg)
    return default_base_dir()


def dirs_for(base_dir):
    return {
        "findings": os.path.join(base_dir, "findings"),
        "reports": os.path.join(base_dir, "reports"),
        "undo": os.path.join(base_dir, ".undo"),
    }


def ensure_dirs(base_dir):
    d = dirs_for(base_dir)
    for p in d.values():
        os.makedirs(p, exist_ok=True)
    return d


# ---------- 扫描（基础 + 敏感文件按名标记） ----------

def is_text_file(path, rules):
    """判定是否扫描该文件：扩展名属于文本/代码类，且不在硬排除目录。"""
    name = path.lower()
    for excl in rules["hard_excluded"]:
        if f"/{excl.lower()}/" in f"/{name}/" or name.endswith(f"/{excl.lower()}"):
            return False
    base = os.path.basename(name)
    if base == "dockerfile":
        return True
    ext = os.path.splitext(base)[1]
    if not ext and base.startswith("."):
        ext = base  # 点文件：.env → ".env"（splitext 对无扩展名点文件返回空）
    return ext in TEXT_EXTENSIONS


def scan_file(path, compiled):
    """扫描单个文本文件，返回脱敏发现列表（无密钥值）。"""
    findings = []
    try:
        with open(path, "r", encoding="utf-8", errors="ignore") as f:
            for lineno, line in enumerate(f, 1):
                for pid, pname, pattern in compiled:
                    if pattern.search(line):
                        findings.append({
                            "file": path,
                            "line": lineno,
                            "rule_id": pid,
                            "rule_name": pname,
                            "evidence_hash": hash_evidence(pid, str(lineno)),
                            "subtype": "",
                        })
                        # 每行每个规则只记一次，避免刷屏
                        break
    except (OSError, UnicodeDecodeError):
        pass
    return findings


def _sensitive_findings_for_files(files, rules):
    """对给定文件集合做敏感文件按名标记（密钥文件无条件 / 证件类须文件名关键词）。
       绝不打开读取文件内容（红线：AI 不看密钥）。全量与增量扫描共用。"""
    findings = []
    sens_cfg = rules.get("sensitive_file_detection", {})
    id_cfg = rules.get("identity_doc_detection", {})
    sens_rule = sens_cfg.get("rule_id", "sensitive-file")
    id_rule = id_cfg.get("rule_id", "identity-doc")
    id_keywords = [k.lower() for k in id_cfg.get("name_keywords", [])]
    id_require_kw = id_cfg.get("require_name_keywords", True)
    sens_exts = set(rules.get("sensitive_extensions", []))
    id_exts = set(rules.get("identity_document_extensions", []))
    for full in files:
        low = os.path.basename(full).lower()
        ext = os.path.splitext(low)[1]
        if not ext and low.startswith("."):
            ext = low
        if ext in sens_exts:
            findings.append({
                "file": full, "line": 0, "rule_id": sens_rule,
                "rule_name": "敏感密钥文件", "evidence_hash": hash_evidence(sens_rule, full),
                "subtype": "sensitive-file",
            })
        elif ext in id_exts:
            if not id_require_kw or any(k in low for k in id_keywords):
                findings.append({
                    "file": full, "line": 0, "rule_id": id_rule,
                    "rule_name": "证件类文件", "evidence_hash": hash_evidence(id_rule, full),
                    "subtype": "identity-doc",
                })
    return findings


def detect_sensitive_files(root, rules):
    """Flag sensitive files by name only (scan code, not people; never open key files):
       递归全量目录；绝不打开读取文件内容（红线：AI 不看密钥）。"""
    files = []
    excluded_dirs = set(rules["hard_excluded"])
    for dirpath, dirnames, filenames in os.walk(root):
        dirnames[:] = [d for d in dirnames if d not in excluded_dirs]
        for fn in filenames:
            files.append(os.path.join(dirpath, fn))
    return _sensitive_findings_for_files(files, rules)


def scan_root(root, rules, compiled):
    """递归扫描，返回全部脱敏发现。硬排除目录不进入。"""
    all_findings = []
    excluded_dirs = set(rules["hard_excluded"])
    for dirpath, dirnames, filenames in os.walk(root):
        dirnames[:] = [d for d in dirnames if d not in excluded_dirs]
        for fn in filenames:
            full = os.path.join(dirpath, fn)
            if is_text_file(full, rules):
                all_findings.extend(scan_file(full, compiled))
    return all_findings


# ---------- incremental scan ----------

def _run_git(root, args):
    """执行 git 命令，失败（非 repo/无 git）返回 None。"""
    try:
        p = subprocess.run(["git", "-C", root] + args, capture_output=True, text=True,
                           encoding="utf-8", errors="replace", timeout=30)
    except (OSError, subprocess.TimeoutExpired):
        return None
    if p.returncode != 0:
        return None
    return p.stdout


def _state_path(base_dir, rules):
    inc = rules.get("incremental", {})
    return os.path.join(base_dir, inc.get("state_file", ".scan_state.json"))


def _load_state(base_dir, rules):
    p = _state_path(base_dir, rules)
    if os.path.isfile(p):
        try:
            with open(p, "r", encoding="utf-8") as f:
                return json.load(f)
        except (OSError, json.JSONDecodeError):
            return {}
    return {}


def _save_state(base_dir, rules, root):
    p = _state_path(base_dir, rules)
    os.makedirs(base_dir, exist_ok=True)
    state = _load_state(base_dir, rules)
    state[root] = utc_now_iso()
    with open(p, "w", encoding="utf-8") as f:
        json.dump(state, f, ensure_ascii=False, indent=2)


def git_changed_files(root, rules):
    """git 变更文件（已修改 tracked + 未跟踪）。非 git 环境返回 None。"""
    inc = rules.get("incremental", {})
    if not inc.get("git_enabled", True):
        return None
    diff_out = _run_git(root, ["diff", "--name-only", "HEAD"])
    if diff_out is None:
        return None
    untracked_out = _run_git(root, ["ls-files", "--others", "--exclude-standard"]) or ""
    files = set()
    for line in (diff_out + "\n" + untracked_out).splitlines():
        line = line.strip()
        if line:
            files.add(os.path.join(root, line))
    return files


def mtime_changed_files(root, rules, base_dir):
    """mtime 回退：只取修改时间晚于上次扫描记录的文件；无记录=全量。"""
    state = _load_state(base_dir, rules)
    last = state.get(root)
    files = []
    excluded_dirs = set(rules["hard_excluded"])
    for dirpath, dirnames, filenames in os.walk(root):
        dirnames[:] = [d for d in dirnames if d not in excluded_dirs]
        for fn in filenames:
            full = os.path.join(dirpath, fn)
            try:
                mtime = datetime.fromtimestamp(os.path.getmtime(full), timezone.utc)
            except OSError:
                continue
            if last is None or mtime.strftime("%Y-%m-%dT%H:%M:%SZ") > last:
                files.append(full)
    return files


def incremental_file_list(root, rules, base_dir):
    """Incremental file list：优先 git diff；无 git 回退 mtime。返回 (files, strategy)。
       注意：不过滤文本类型——非文本敏感文件（.pem/.key/证件）要靠按名标记发现。"""
    git_files = git_changed_files(root, rules)
    if git_files is not None:
        return [f for f in sorted(git_files) if os.path.isfile(f)], "git-diff"
    return mtime_changed_files(root, rules, base_dir), "mtime"


# ---------- deep scan ----------

def _try_b64_text(s, min_len):
    """尝试把 base64 串解码为可打印文本，失败返回 None。"""
    if len(s) < min_len:
        return None
    pad = "=" * (-len(s) % 4)
    try:
        raw = base64.b64decode(s + pad, validate=False)
        txt = raw.decode("utf-8")
    except Exception:
        return None
    if len(txt) >= 8 and txt.isprintable():
        return txt
    return None


def _match_any(text, compiled):
    for pid, pname, pattern in compiled:
        if pattern.search(text):
            return pid, pname
    return None


def _build_concat_chain(min_part):
    """按规则阈值构建拼接链正则（段长阈值可复算，禁硬编码）。"""
    return re.compile(
        r'(?:"([^"\n]{%d,})"|\'([^\'\n]{%d,})\')'
        r'(?:\s*\+\s*(?:"([^"\n]{%d,})"|\'([^\'\n]{%d,})\'))+'
        % (min_part, min_part, min_part, min_part))


_QUOTED = re.compile(r'"([^"\n]+)"|\'([^\'\n]+)\'')


def _json_walk_values(obj):
    """递归产出 JSON 所有字符串值 + 键值组合（嵌套键需还原 key=value 上下文才能命中模式）。"""
    if isinstance(obj, dict):
        for k, v in obj.items():
            if isinstance(v, str):
                yield v
                yield f"{k}={v}"
                yield f"{k}: {v}"
            else:
                yield from _json_walk_values(v)
    elif isinstance(obj, list):
        for v in obj:
            yield from _json_walk_values(v)
    elif isinstance(obj, str):
        yield obj


def _json_walk_values(obj):
    """递归产出 JSON 所有字符串值 + 键值组合（嵌套键需还原 key=value 上下文才能命中模式）。"""
    if isinstance(obj, dict):
        for k, v in obj.items():
            if isinstance(v, str):
                yield v
                yield f"{k}={v}"
                yield f"{k}: {v}"
            else:
                yield from _json_walk_values(v)
    elif isinstance(obj, list):
        for v in obj:
            yield from _json_walk_values(v)
    elif isinstance(obj, str):
        yield obj


def deep_scan_file(path, compiled, rules):
    """Deep scan：二次编码（base64）/ 字符串拼接 / YAML-JSON 嵌套值。
       命中 rule_id=secret-leak-deep（subtype 标注形态）；只落指纹不落值。"""
    ds = rules.get("deep_scan", {})
    rule_id = ds.get("rule_id", "secret-leak-deep")
    b64_min = int(ds.get("base64_min_length", 32))
    concat_min = int(ds.get("concat_min_part", 4))
    hits = []
    seen = set()

    def _add(line, pid, pname, subtype):
        key = (path, line, rule_id, subtype)
        if key in seen:
            return
        seen.add(key)
        hits.append({
            "file": path, "line": line, "rule_id": rule_id,
            "rule_name": f"深度扫描命中（{subtype}）",
            "evidence_hash": hash_evidence(rule_id, path, str(line), subtype),
            "subtype": subtype, "matched_rule": pid, "matched_name": pname,
        })

    b64_cand = re.compile(r"[A-Za-z0-9+/]{%d,}={0,2}" % b64_min)
    concat_chain = _build_concat_chain(concat_min)
    yaml_value = None
    if ds.get("yaml_value_regex"):
        try:
            yaml_value = re.compile(ds["yaml_value_regex"])
        except re.error:
            yaml_value = None
    json_walk = ds.get("json_walk", True)
    ext = os.path.splitext(path)[1].lower()

    try:
        with open(path, "r", encoding="utf-8", errors="ignore") as f:
            lines = f.readlines()
    except OSError:
        return hits

    for lineno, line in enumerate(lines, 1):
        # 1) 二次编码：base64 解码后再跑基础模式
        for m in b64_cand.finditer(line):
            txt = _try_b64_text(m.group(0), b64_min)
            if txt:
                r = _match_any(txt, compiled)
                if r:
                    _add(lineno, r[0], r[1], "deep-base64")
        # 2) 字符串拼接：拼接各段后跑基础模式
        for m in concat_chain.finditer(line):
            parts = [a or b for a, b in _QUOTED.findall(m.group(0))]
            joined = "".join(parts)
            if len(joined) >= 8:
                r = _match_any(joined, compiled)
                if r:
                    _add(lineno, r[0], r[1], "deep-concat")
        # 3) YAML 嵌套值：键值对的值部分（.yaml/.yml）
        if yaml_value and ext in (".yaml", ".yml"):
            m = yaml_value.match(line)
            if m:
                r = _match_any(m.group(1).strip().strip("'\""), compiled)
                if r:
                    _add(lineno, r[0], r[1], "deep-nested")

    # 4) JSON 嵌套值：递归所有字符串值 + 键值组合（.json）
    if json_walk and ext == ".json":
        try:
            with open(path, "r", encoding="utf-8") as f:
                data = json.load(f)
            for val in _json_walk_values(data):
                r = _match_any(val, compiled)
                if r:
                    _add(0, r[0], r[1], "deep-nested")
        except (OSError, json.JSONDecodeError):
            pass
    return hits


# ---------- findings 写入（16 列契约） ----------

def _finding_to_row(fd, mode, ts):
    action = MODE_ACTION_MAP.get(mode, mode)
    row = {
        "ts": ts,
        "source": "secret-guardian",
        "event_type": "secret.found",
        "actor": "scanner",
        "action": action,
        "target": fd["file"],
        "result": "FOUND",
        "severity": "CRIT",
        "rule_id": fd["rule_id"],
        "evidence_hash": fd["evidence_hash"],
        "ref_id": f"L{fd['line']}" if fd.get("line") else "",
        "human_decision": "",
        "undo_ref": "",
        "note": f"明文密钥命中: {fd['rule_name']}（值未落盘）",
        "status": "blocked",
        "schema_version": SCHEMA_VERSION,
    }
    if fd.get("subtype") in ("sensitive-file", "identity-doc"):
        row["note"] = f"敏感文件按名标记（未读取内容）: {fd['rule_name']}"
        row["action"] = mode
    elif fd.get("subtype", "").startswith("deep-"):
        row["note"] = f"深度扫描命中: {fd['rule_name']}（值未落盘）"
        row["action"] = mode
    return row


def _pass_row(mode, root, ts):
    return {
        "ts": ts, "source": "secret-guardian", "event_type": "secret.pass",
        "actor": "scanner", "action": MODE_ACTION_MAP.get(mode, mode),
        "target": root, "result": "PASS", "severity": "INFO",
        "rule_id": "scan-pass", "evidence_hash": hash_evidence("scan-pass", root),
        "ref_id": "", "human_decision": "", "undo_ref": "",
        "note": "扫描通过：未命中明文密钥", "status": "clean",
        "schema_version": SCHEMA_VERSION,
    }


def _blocked_summary_row(mode, root, count, ts):
    return {
        "ts": ts, "source": "secret-guardian", "event_type": "secret.blocked",
        "actor": "scanner", "action": "block", "target": root,
        "result": "BLOCKED", "severity": "CRIT", "rule_id": "block-action",
        "evidence_hash": hash_evidence("block-action", root),
        "ref_id": "", "human_decision": "待定", "undo_ref": "",
        "note": f"阻断 {mode}: 命中 {count} 处明文密钥（值未落盘）", "status": "blocked",
        "schema_version": SCHEMA_VERSION,
    }


def write_findings(findings, mode, base_dir=None, root=""):
    """把扫描结果写入 findings_<mode>.csv（16 列契约，只追加）。
       - 有命中：每条 secret.found 一行；若 mode 属于 rules.block_actions，追加 1 行 secret.blocked 汇总
       - 无命中：写 1 行 secret.pass（INFO，status=clean）
       返回本次写入的行 dict 列表。"""
    rules = load_rules()
    base_dir = base_dir or default_base_dir()
    d = ensure_dirs(base_dir)
    path = os.path.join(d["findings"], f"findings_{mode}.csv")
    write_header = not os.path.exists(path)
    ts = utc_now_iso()
    rows = []
    with open(path, "a", newline="", encoding="utf-8") as f:
        writer = csv.DictWriter(f, fieldnames=EVENT_COLUMNS)
        if write_header:
            writer.writeheader()
        for fd in findings:
            row = _finding_to_row(fd, mode, ts)
            writer.writerow(row)
            rows.append(row)
        if not findings:
            row = _pass_row(mode, root, ts)
            writer.writerow(row)
            rows.append(row)
        elif MODE_ACTION_MAP.get(mode, mode) in rules.get("block_actions", []):
            row = _blocked_summary_row(mode, root, len(findings), ts)
            writer.writerow(row)
            rows.append(row)
    return rows


# ---------- alert payload + audit base push + host push channel ----------

def load_findings(base_dir, mode=None, date_from=None, date_to=None):
    """读取 findings CSV（可按 mode/日期过滤），返回行 dict 列表。"""
    d = dirs_for(base_dir)
    rows = []
    fdir = d["findings"]
    if not os.path.isdir(fdir):
        return rows
    names = [f"findings_{mode}.csv"] if mode else sorted(
        fn for fn in os.listdir(fdir) if fn.startswith("findings_") and fn.endswith(".csv"))
    for fn in names:
        p = os.path.join(fdir, fn)
        if not os.path.isfile(p):
            continue
        with open(p, "r", newline="", encoding="utf-8") as f:
            for row in csv.DictReader(f):
                day = (row.get("ts") or "")[:10]
                if date_from and day < date_from:
                    continue
                if date_to and day > date_to:
                    continue
                rows.append(row)
    return rows


def build_alert_items(rows, rules):
    """findings 行 → 告警负载项（16 列 + anomaly_type）。无密钥值。"""
    mapping = rules.get("alert_integration", {}).get("alert_rule_ids", {
        "secret.found": "secret-leak", "secret.blocked": "secret-block", "secret.pass": "secret-scan"})
    items = []
    for r in rows:
        item = {c: r.get(c, "") for c in EVENT_COLUMNS}
        item["anomaly_type"] = mapping.get(r.get("event_type", ""), "secret-scan")
        items.append(item)
    return items


def write_alerts(items, base_dir, date_tag=None):
    d = ensure_dirs(base_dir)
    tag = date_tag or datetime.now(timezone.utc).strftime("%Y-%m-%d")
    path = os.path.join(d["reports"], f"alerts_{tag}.json")
    out = {"generated_at": utc_now_iso(), "schema_version": SCHEMA_VERSION,
           "skill": "secret-guardian", "count": len(items), "alerts": items}
    with open(path, "w", encoding="utf-8") as f:
        json.dump(out, f, ensure_ascii=False, indent=2)
    return path


def resolve_audit_script(rules):
    """Locate the external audit_core.py: env var > rules candidate paths. Returns None if not found (no error; host ingestion pending)."""
    ai = rules.get("alert_integration", {})
    env = os.environ.get(ai.get("env_audit_script", "SECRETGUARD_AUDIT_SCRIPT"), "")
    if env and os.path.isfile(env):
        return env
    for cand in ai.get("audit_script_candidates", []):
        p = cand if os.path.isabs(cand) else os.path.join(SKILL_DIR, cand)
        if os.path.isfile(p):
            return p
    return None


def resolve_audit_base(rules):
    ai = rules.get("alert_integration", {})
    env = os.environ.get(ai.get("env_audit_base", "SECRETGUARD_AUDIT_BASE"), "")
    if env:
        return os.path.abspath(env)
    return os.path.expandvars(ai.get("audit_base_dir_default", "%LOCALAPPDATA%\\AuditBase\\audit"))


def push_to_audit(items, rules):
    """Push alert payload items to the external audit base ingest (subprocess). Returns pushed count."""
    script = resolve_audit_script(rules)
    if not script:
        print("AUDIT LINK: external audit_core.py not found (set SECRETGUARD_AUDIT_SCRIPT or check candidates);"
              "alert payload saved, pending host ingestion", file=sys.stderr)
        return 0
    audit_base = resolve_audit_base(rules)
    env = dict(os.environ, PYTHONIOENCODING="utf-8")
    pushed = 0
    for item in items:
        ev = {c: item.get(c, "") for c in EVENT_COLUMNS}
        try:
            p = subprocess.run(
                [sys.executable, script, "ingest", "--event",
                 json.dumps(ev, ensure_ascii=False), "--base-dir", audit_base],
                capture_output=True, text=True, encoding="utf-8", errors="replace",
                timeout=60, env=env)
            if p.returncode == 0:
                pushed += 1
            else:
                print(f"AUDIT LINK ERROR: {(p.stderr or p.stdout).strip()}", file=sys.stderr)
        except (OSError, subprocess.TimeoutExpired) as e:
            print(f"AUDIT LINK ERROR: {e}", file=sys.stderr)
    print(f"AUDIT LINK: {pushed}/{len(items)} pushed to audit base ingest ({audit_base})")
    return pushed


def emit_push_channel(items, alerts_path):
    """Host push channel: alert payload printed to a stdout section, forwarded by the host security console."""
    print("[ALERT push-channel] secret-guardian alert payload")
    print(f"  告警文件 alerts file: {alerts_path}")
    print(f"  条数 count: {len(items)}")
    for it in items:
        print(f"  - [{it['severity']}] {it['event_type']} | target={it['target']} | "
              f"rule={it['rule_id']} | ts={it['ts']}")
    print("--- push-channel payload begin ---")
    print(json.dumps({"count": len(items), "alerts": items}, ensure_ascii=False, indent=2))
    print("--- push-channel payload end ---")


def cmd_alert(args, rules, base):
    rows = load_findings(base, mode=args.mode, date_from=args.date_from, date_to=args.date_to)
    items = build_alert_items(rows, rules)
    alerts_path = write_alerts(items, base)
    print(f"ALERT OK -> {alerts_path} ({len(items)} items, 16 columns + anomaly_type, 0 sensitive values)")
    emit_push_channel(items, alerts_path)
    if args.push_audit and items:
        push_to_audit(items, rules)
    return 0


# ---------- dual-channel: query / export ----------

def cmd_query(args, rules, base):
    rows = load_findings(base, date_from=args.date_from, date_to=args.date_to)
    if args.result:
        rows = [r for r in rows if r.get("result") == args.result]
    if args.rule:
        rows = [r for r in rows if args.rule in r.get("rule_id", "")]
    if args.target:
        rows = [r for r in rows if args.target in r.get("target", "")]
    if args.limit:
        rows = rows[-args.limit:]
    if args.format == "csv":
        w = csv.DictWriter(sys.stdout, fieldnames=EVENT_COLUMNS)
        w.writeheader()
        for r in rows:
            w.writerow({c: r.get(c, "") for c in EVENT_COLUMNS})
    else:
        print(f"{'ts':<21}{'event_type':<16}{'result':<9}{'severity':<7}{'rule_id':<20}target")
        for r in rows:
            print(f"{r.get('ts',''):<21}{r.get('event_type',''):<16}{r.get('result',''):<9}"
                  f"{r.get('severity',''):<7}{r.get('rule_id',''):<20}{r.get('target','')}")
    print(f"QUERY OK: {len(rows)} rows")
    return 0


def _bilingual_scan_report(rows, path, date_from, date_to):
    from collections import Counter
    rng = f"{date_from or '?'} ~ {date_to or 'now'}"
    found = [r for r in rows if r.get("result") == "FOUND"]
    blocked = [r for r in rows if r.get("result") == "BLOCKED"]
    clean = [r for r in rows if r.get("result") == "PASS"]
    rule_counter = Counter(r.get("rule_id", "") for r in found)
    L = []
    L.append(f"# 密钥红线扫描报告 / Secret Guardian Scan Report（{rng}）")
    L.append(f"# Secret Guardian Scan Report ({rng})")
    L.append("")
    L.append("## 摘要 / Summary")
    L.append(f"- 事件总数 Total: {len(rows)}（found {len(found)} / blocked {len(blocked)} / clean {len(clean)}）")
    L.append(f"- 命中规则分布 By rule: {dict(rule_counter)}")
    L.append("- 脱敏声明 Redaction: 仅文件名+行号+规则+证据哈希，0 敏感值 / no sensitive values")
    L.append("")
    L.append("## 命中清单 / Findings（无敏感值 / no sensitive values）")
    if found:
        for r in found[:50]:
            ref = r.get("ref_id") or "-"
            L.append(f"- 🔴 [{r.get('severity','')}] {r.get('target','')}:{ref} | "
                     f"rule={r.get('rule_id','')} | ts={r.get('ts','')}")
        if len(found) > 50:
            L.append(f"  - ... 其余 {len(found) - 50} 条见 findings CSV")
    else:
        L.append("- 无 None")
    L.append("")
    L.append("## 阻断记录 / Blocked Actions")
    if blocked:
        for r in blocked[:20]:
            L.append(f"- 🔴 [{r.get('severity','')}] {r.get('ts','')} | target={r.get('target','')} | "
                     f"{r.get('note','')} | human_decision={r.get('human_decision','')}")
    else:
        L.append("- 无 None")
    L.append("")
    L.append("## 扫描通过 / Clean Scans")
    if clean:
        for r in clean[:20]:
            L.append(f"- [INFO] {r.get('ts','')} | target={r.get('target','')}")
    else:
        L.append("- 无 None")
    L.append("")
    with open(path, "w", encoding="utf-8") as f:
        f.write("\n".join(L))
    return path


def cmd_export(args, rules, base):
    rows = load_findings(base, date_from=args.date_from, date_to=args.date_to)
    d = ensure_dirs(base)
    tag = args.date_to or datetime.now(timezone.utc).strftime("%Y-%m-%d")
    if args.format == "csv":
        path = args.out or os.path.join(d["reports"], f"scan_export_{tag}.csv")
        with open(path, "w", newline="", encoding="utf-8") as f:
            w = csv.DictWriter(f, fieldnames=EVENT_COLUMNS)
            w.writeheader()
            for r in rows:
                w.writerow({c: r.get(c, "") for c in EVENT_COLUMNS})
    elif args.format == "json":
        path = args.out or os.path.join(d["reports"], f"scan_export_{tag}.json")
        with open(path, "w", encoding="utf-8") as f:
            json.dump({"generated_at": utc_now_iso(), "schema_version": SCHEMA_VERSION,
                       "skill": "secret-guardian", "count": len(rows),
                       "events": [{c: r.get(c, "") for c in EVENT_COLUMNS} for r in rows]},
                      f, ensure_ascii=False, indent=2)
    else:
        path = args.out or os.path.join(d["reports"], f"scan_report_{tag}.md")
        _bilingual_scan_report(rows, path, args.date_from, args.date_to)
    print(f"EXPORT OK -> {path} ({len(rows)} rows, format={args.format})")
    return 0


# ---------- undo protection ----------

def _manifest_path(base_dir):
    return os.path.join(dirs_for(base_dir)["undo"], "manifest.json")


def _load_manifest(base_dir):
    p = _manifest_path(base_dir)
    if os.path.isfile(p):
        try:
            with open(p, "r", encoding="utf-8") as f:
                return json.load(f)
        except (OSError, json.JSONDecodeError):
            return {"items": []}
    return {"items": []}


def _save_manifest(base_dir, manifest):
    os.makedirs(dirs_for(base_dir)["undo"], exist_ok=True)
    with open(_manifest_path(base_dir), "w", encoding="utf-8") as f:
        json.dump(manifest, f, ensure_ascii=False, indent=2)


def _register_undo(base_dir, original_path, backup_path, reason, undo_id=None):
    undo_id = undo_id or f"u{datetime.now(timezone.utc).strftime('%Y%m%d%H%M%S%f')}"
    item = {"undo_id": undo_id, "original_path": original_path, "backup_path": backup_path,
            "sha256": sha256_file(backup_path), "reason": reason, "ts": utc_now_iso()}
    manifest = _load_manifest(base_dir)
    manifest["items"].append(item)
    _save_manifest(base_dir, manifest)
    return undo_id


def _prune_undo(base_dir, keep=3):
    manifest = _load_manifest(base_dir)
    items = manifest.get("items", [])
    while len(items) > keep:
        old = items.pop(0)
        try:
            shutil.rmtree(os.path.dirname(old["backup_path"]), ignore_errors=True)
        except OSError:
            pass
    _save_manifest(base_dir, manifest)


def safe_delete(base_dir, path, reason="manual clean"):
    """Safe deletion of findings/report files——同盘移动进撤销区（不复制），登记 manifest，保留最近 3 次。"""
    src = os.path.abspath(path)
    if not os.path.isfile(src):
        print(f"CLEAN ERROR: file not found {path}", file=sys.stderr)
        return 2
    undo_id = f"u{datetime.now(timezone.utc).strftime('%Y%m%d%H%M%S%f')}"
    dest_dir = os.path.join(dirs_for(base_dir)["undo"], undo_id)
    os.makedirs(dest_dir, exist_ok=True)
    backup_path = os.path.join(dest_dir, os.path.basename(src))
    shutil.move(src, backup_path)
    _register_undo(base_dir, src, backup_path, reason, undo_id=undo_id)
    _prune_undo(base_dir, keep=3)
    print(f"CLEAN OK -> moved to undo area {backup_path} | undo_id={undo_id} (restore: undo --restore {undo_id})")
    return 0


def undo_list(base_dir):
    manifest = _load_manifest(base_dir)
    items = manifest.get("items", [])
    if not items:
        print("UNDO LIST: no records")
        return 0
    print(f"UNDO LIST: {len(items)} record(s)")
    for it in items:
        print(f"  {it['undo_id']} | {it['ts']} | {it['reason']} | {it['original_path']}")
    return 0


def undo_restore(base_dir, undo_id):
    manifest = _load_manifest(base_dir)
    for it in manifest.get("items", []):
        if it["undo_id"] == undo_id:
            backup, original = it["backup_path"], it["original_path"]
            if not os.path.isfile(backup):
                print(f"UNDO ERROR: backup not found {backup}", file=sys.stderr)
                return 2
            now_hash = sha256_file(backup)
            if now_hash != it.get("sha256"):
                print(f"UNDO ERROR: hash mismatch (manifest {it.get('sha256')} vs actual {now_hash})", file=sys.stderr)
                return 2
            os.makedirs(os.path.dirname(original), exist_ok=True)
            shutil.move(backup, original)
            print(f"UNDO OK -> restored {original} (sha256 verified {now_hash[:16]}...)")
            return 0
    print(f"UNDO ERROR: undo_id={undo_id} not found", file=sys.stderr)
    return 2


def cmd_undo(args, rules, base):
    if args.list_undo:
        return undo_list(base)
    return undo_restore(base, args.restore)


# ---------- storage migration ----------

def cmd_migrate(args, rules, base, src_dir=None):
    """把旧包内 findings（assets/findings/*.csv + 包根 findings_save.csv）复制到新存储。
       Copies without deleting the source; skips existing files; idempotent."""
    src_dir = src_dir or SKILL_DIR
    d = ensure_dirs(base)
    candidates = []
    pkg_findings = os.path.join(src_dir, "assets", "findings")
    if os.path.isdir(pkg_findings):
        candidates += [os.path.join(pkg_findings, fn) for fn in sorted(os.listdir(pkg_findings))
                       if fn.startswith("findings_") and fn.endswith(".csv")]
    root_save = os.path.join(src_dir, "findings_save.csv")
    if os.path.isfile(root_save):
        candidates.append(root_save)
    migrated = 0
    for src in candidates:
        if not os.path.isfile(src):
            continue
        dest = os.path.join(d["findings"], os.path.basename(src))
        if os.path.abspath(src) == os.path.abspath(dest):
            continue
        if os.path.isfile(dest):
            # 目标已存在：合并追加（跳过表头），保留源
            with open(src, "r", newline="", encoding="utf-8") as f:
                rows = list(csv.reader(f))
            with open(dest, "a", newline="", encoding="utf-8") as f:
                w = csv.writer(f)
                for row in rows[1:] if rows and rows[0][:1] == ["ts"] else rows:
                    w.writerow(row)
        else:
            shutil.copy2(src, dest)
        migrated += 1
        print(f"MIGRATE: {src} -> {dest}")
    print(f"MIGRATE OK: {migrated} file(s) copied to {d['findings']} (source kept)")
    return 0


# ---------- scan 主流程 ----------

def run_scan(args, rules, base):
    root = os.path.abspath(args.root)
    if not os.path.isdir(root):
        print(f"Input error: directory not found {args.root}", file=sys.stderr)
        return 2
    compiled = compile_patterns(rules)
    findings = []
    strategy = "full"
    if args.incremental:
        files, strategy = incremental_file_list(root, rules, base)
        for full in files:
            if is_text_file(full, rules):
                findings.extend(scan_file(full, compiled))
        if args.deep:
            for full in files:
                if is_text_file(full, rules):
                    findings.extend(deep_scan_file(full, compiled, rules))
        # 增量也做敏感文件按名标记（只看本次变更集合，与全量路径同一套规则）
        findings.extend(_sensitive_findings_for_files(files, rules))
        _save_state(base, rules, root)
    else:
        findings = scan_root(root, rules, compiled)
        findings.extend(detect_sensitive_files(root, rules))
        if args.deep:
            excluded_dirs = set(rules["hard_excluded"])
            for dirpath, dirnames, filenames in os.walk(root):
                dirnames[:] = [d for d in dirnames if d not in excluded_dirs]
                for fn in filenames:
                    full = os.path.join(dirpath, fn)
                    if is_text_file(full, rules):
                        findings.extend(deep_scan_file(full, compiled, rules))
    rows = write_findings(findings, args.mode, base_dir=base, root=root)
    if findings:
        print(f"BLOCK | {len(findings)} plaintext secret(s) found → block {args.mode} (strategy: {strategy}"
              f"{' + deep' if args.deep else ''})")
        for fd in findings[:10]:
            loc = f"L{fd['line']}" if fd.get("line") else "by-name"
            print(f"  {fd['file']}:{loc} [{fd['rule_id']}] {fd['rule_name']} (value not logged)")
        if len(findings) > 10:
            print(f"  ... {len(findings) - 10} more in findings CSV")
        if args.push_audit:
            items = build_alert_items(rows, rules)
            alerts_path = write_alerts(items, base)
            print(f"ALERT OK -> {alerts_path}")
            push_to_audit(items, rules)
        return 1
    print(f"CLEAN | no plaintext secret found → allow {args.mode} (strategy: {strategy}"
          f"{' + deep' if args.deep else ''})")
    return 0


# ---------- selftest (8 legacy + 15 new) ----------

def _st_env_dotfile(tmp, rules, compiled):
    d = os.path.join(tmp, "e1")
    os.makedirs(d, exist_ok=True)
    # 防自指：键名/值分变量，源码单行均不成形；夹具文件内容仍是完整 key=value
    k = "APP_SECRET="
    v = "FAKE_TEST_APPSECRET_01"
    with open(os.path.join(d, ".env"), "w", encoding="utf-8") as f:
        f.write(k + v + "\n")
    findings = scan_root(d, rules, compiled)
    blob = json.dumps(findings, ensure_ascii=False)
    ok = any(f["rule_id"] == "app-secret" for f in findings) and "FAKE_TEST" not in blob
    return ok, f".env 点文件命中 app-secret={any(f['rule_id']=='app-secret' for f in findings)}；产物 0 敏感值={'FAKE_TEST' not in blob}"


def _st_sensitive_file(tmp, rules, compiled):
    d = os.path.join(tmp, "e2")
    os.makedirs(d, exist_ok=True)
    with open(os.path.join(d, "server.pem"), "w", encoding="utf-8") as f:
        f.write("SENSITIVE_MARKER_NEVER_READ\n")
    findings = detect_sensitive_files(d, rules)
    blob = json.dumps(findings, ensure_ascii=False)
    ok = (any(f["rule_id"] == "sensitive-file" for f in findings)
          and "SENSITIVE_MARKER_NEVER_READ" not in blob)
    return ok, f".pem 按名标记={any(f['rule_id']=='sensitive-file' for f in findings)}；内容未读取={'SENSITIVE_MARKER_NEVER_READ' not in blob}"


def _st_identity_doc(tmp, rules, compiled):
    d = os.path.join(tmp, "e3")
    os.makedirs(d, exist_ok=True)
    for fn in ("idcard.png", "photo.png"):
        with open(os.path.join(d, fn), "wb") as f:
            f.write(b"\x89PNG\r\n\x1a\n")
    findings = detect_sensitive_files(d, rules)
    files = [os.path.basename(f["file"]) for f in findings]
    ok = "idcard.png" in files and "photo.png" not in files
    return ok, f"证件按名标记命中={files}（关键词过滤，photo.png 不误报）"


def _st_incremental_mtime(tmp, rules, compiled):
    d = os.path.join(tmp, "e4")
    os.makedirs(d, exist_ok=True)
    old = os.path.join(d, "old.py")
    new = os.path.join(d, "new.py")
    with open(old, "w", encoding="utf-8") as f:
        f.write("x = 1\n")
    # 防自指：键名/值分变量，源码单行不成形；写入内容仍是完整 key = 'value'
    k = "api_key"
    v = "FAKE_TEST_APIKEY_01"
    with open(new, "w", encoding="utf-8") as f:
        f.write(k + " = '" + v + "'\n")
    past = "2020-01-01T00:00:00Z"
    os.utime(old, (1577836800, 1577836800))
    base = os.path.join(tmp, "e4_base")
    os.makedirs(base, exist_ok=True)
    with open(_state_path(base, rules), "w", encoding="utf-8") as f:
        json.dump({d: past}, f)
    files, strategy = incremental_file_list(d, rules, base)
    names = [os.path.basename(x) for x in files]
    ok = strategy == "mtime" and "new.py" in names and "old.py" not in names
    return ok, f"mtime 回退策略={strategy}；只扫变更文件={names}"


def _st_incremental_git(tmp, rules, compiled):
    if shutil.which("git") is None:
        return None, "SKIP: git 不可用（mtime 回退已由 e4 覆盖）"
    d = os.path.join(tmp, "e5")
    os.makedirs(d, exist_ok=True)
    env = dict(os.environ, GIT_AUTHOR_NAME="t", GIT_AUTHOR_EMAIL="t@t", GIT_COMMITTER_NAME="t",
               GIT_COMMITTER_EMAIL="t@t", PYTHONIOENCODING="utf-8")
    def g(*a):
        return subprocess.run(["git", "-C", d] + list(a), capture_output=True, text=True,
                              encoding="utf-8", errors="replace", env=env, timeout=30)
    if g("init", "-q").returncode != 0:
        return None, "SKIP: git init 失败"
    with open(os.path.join(d, "clean.py"), "w", encoding="utf-8") as f:
        f.write("x = 1\n")
    g("add", "clean.py")
    g("commit", "-q", "-m", "init")
    # 防自指：键名/值分变量，源码单行不成形；写入内容仍是完整 key = 'value'
    k = "token"
    v = "FAKE_TEST_TOKEN_01"
    with open(os.path.join(d, "leak.py"), "w", encoding="utf-8") as f:
        f.write(k + " = '" + v + "'\n")
    k2 = "db_password"
    v2 = "P@ssw0rd123!"
    with open(os.path.join(d, "clean.py"), "a", encoding="utf-8") as f:
        f.write(k2 + ": '" + v2 + "'\n")
    files, strategy = incremental_file_list(d, rules, os.path.join(tmp, "e5_base"))
    names = {os.path.basename(x) for x in files}
    ok = strategy == "git-diff" and "leak.py" in names and "clean.py" in names
    return ok, f"git-diff 策略={strategy}；变更文件={sorted(names)}"


def _st_deep_base64(tmp, rules, compiled):
    d = os.path.join(tmp, "e6")
    os.makedirs(d, exist_ok=True)
    import base64 as _b64
    # 防自指：键名/值分变量；源码单行 `k = "APP_SECRET="` 值为空不成形，
    # `(k + v).encode()` 是变量拼接无字面量链，深扫的 concat 规则不会拼回
    k = "APP_SECRET="
    v = "FAKE_TEST_000111"
    payload = _b64.b64encode((k + v).encode()).decode()
    p = os.path.join(d, "config.txt")
    with open(p, "w", encoding="utf-8") as f:
        f.write(f'token = "{payload}"\n')
    hits = deep_scan_file(p, compiled, rules)
    blob = json.dumps(hits, ensure_ascii=False)
    ok = any(h["subtype"] == "deep-base64" and h["rule_id"] == "secret-leak-deep" for h in hits) \
        and "FAKE_TEST" not in blob
    return ok, f"base64 二次编码命中 secret-leak-deep={any(h['subtype']=='deep-base64' for h in hits)}；0 敏感值={'FAKE_TEST' not in blob}"


def _st_deep_concat(tmp, rules, compiled):
    d = os.path.join(tmp, "e7")
    os.makedirs(d, exist_ok=True)
    p = os.path.join(d, "app.js")
    # 防自指：两段分变量——源码单行只有一个引号段、且段间是 `p1 + p2` 变量拼接，
    # 深扫 concat 规则（字面量链）拼不回；夹具文件 app.js 里仍是完整 `"A" + "B"` 链
    p1 = 'const s = "APP_SECRET="'
    p2 = ' + "FAKE_TEST_000111";'
    with open(p, "w", encoding="utf-8") as f:
        f.write(p1 + p2 + "\n")
    hits = deep_scan_file(p, compiled, rules)
    blob = json.dumps(hits, ensure_ascii=False)
    ok = any(h["subtype"] == "deep-concat" and h["rule_id"] == "secret-leak-deep" for h in hits) \
        and "FAKE_TEST" not in blob
    return ok, f"字符串拼接命中 secret-leak-deep={any(h['subtype']=='deep-concat' for h in hits)}；0 敏感值={'FAKE_TEST' not in blob}"


def _st_deep_nested(tmp, rules, compiled):
    d = os.path.join(tmp, "e8")
    os.makedirs(d, exist_ok=True)
    p = os.path.join(d, "cfg.json")
    # 防自指：键/值分变量，源码无 `"app_secret": "值"` 字面量行；
    # 夹具 JSON 仍带完整嵌套键值，深扫 json_walk 还原 key=value 后命中
    k = "app_secret"
    v = "FAKE_TEST_000111"
    with open(p, "w", encoding="utf-8") as f:
        json.dump({"svc": {"auth": {k: v}}}, f)
    base_hits = scan_file(p, compiled)
    hits = deep_scan_file(p, compiled, rules)
    blob = json.dumps(hits, ensure_ascii=False)
    ok = (not base_hits) and any(h["subtype"] == "deep-nested" and h["rule_id"] == "secret-leak-deep"
                                 for h in hits) and "FAKE_TEST" not in blob
    return ok, f"JSON 嵌套值：基础扫描未命中={not base_hits}；深扫命中={any(h['subtype']=='deep-nested' for h in hits)}；0 敏感值={'FAKE_TEST' not in blob}"


def _st_alert_payload(tmp, rules, compiled):
    base = os.path.join(tmp, "e9_base")
    os.makedirs(base, exist_ok=True)
    rows = write_findings([{"file": "a.js", "line": 3, "rule_id": "generic-secret",
                            "rule_name": "通用密钥", "evidence_hash": "deadbeefdeadbeef",
                            "subtype": ""}], "push", base_dir=base, root=".")
    items = build_alert_items(rows, rules)
    blob = json.dumps(items, ensure_ascii=False)
    ok = (len(items) >= 1 and all(set(EVENT_COLUMNS) <= set(it) and "anomaly_type" in it for it in items)
          and items[0]["anomaly_type"] == "secret-leak" and "deadbeef" in blob)
    return ok, f"告警负载 16列+anomaly_type 完整={all(set(EVENT_COLUMNS) <= set(it) for it in items)}；anomaly_type={items[0]['anomaly_type'] if items else '-'}"


def _st_query_filter(tmp, rules, compiled):
    base = os.path.join(tmp, "e10_base")
    os.makedirs(base, exist_ok=True)
    write_findings([{"file": "a.js", "line": 1, "rule_id": "api-key", "rule_name": "API Key",
                     "evidence_hash": "h1", "subtype": ""}], "push", base_dir=base, root=".")
    write_findings([{"file": "b.js", "line": 2, "rule_id": "app-secret", "rule_name": "AppSecret",
                     "evidence_hash": "h2", "subtype": ""}], "push", base_dir=base, root=".")
    rows = load_findings(base)
    filtered = [r for r in rows if r.get("rule_id") == "api-key"]
    blocked_rows = [r for r in rows if r.get("event_type") == "secret.blocked"]
    # push 属阻断动作：每次写入 = 1 命中行 + 1 阻断汇总行，两次写入共 4 行
    ok = (len(rows) == 4 and len(filtered) == 1 and filtered[0]["target"] == "a.js"
          and len(blocked_rows) == 2)
    return ok, f"query 过滤 rule=api-key：{len(rows)} 条 → {len(filtered)} 条（target=a.js，阻断汇总 {len(blocked_rows)} 条）"


def _st_export_formats(tmp, rules, compiled):
    base = os.path.join(tmp, "e11_base")
    os.makedirs(base, exist_ok=True)
    write_findings([{"file": "a.js", "line": 1, "rule_id": "api-key", "rule_name": "API Key",
                     "evidence_hash": "h1", "subtype": ""}], "push", base_dir=base, root=".")
    rows = load_findings(base)
    outdir = os.path.join(tmp, "e11_out")
    os.makedirs(outdir, exist_ok=True)
    md = _bilingual_scan_report(rows, os.path.join(outdir, "r.md"), "2026-10-18", "2026-10-18")
    js = os.path.join(outdir, "r.json")
    with open(js, "w", encoding="utf-8") as f:
        json.dump({"count": len(rows), "events": rows}, f, ensure_ascii=False)
    cv = os.path.join(outdir, "r.csv")
    with open(cv, "w", newline="", encoding="utf-8") as f:
        w = csv.DictWriter(f, fieldnames=EVENT_COLUMNS)
        w.writeheader()
        for r in rows:
            w.writerow({c: r.get(c, "") for c in EVENT_COLUMNS})
    md_txt = open(md, encoding="utf-8").read()
    js_ok = json.load(open(js, encoding="utf-8"))["count"] == len(rows)
    cv_ok = open(cv, encoding="utf-8").readline().startswith("ts,source")
    ok = ("Secret Guardian Scan Report" in md_txt and "命中清单" in md_txt
          and js_ok and cv_ok)
    return ok, f"export 三格式：md bilingual title={'Secret Guardian Scan Report' in md_txt}；json 可解析={js_ok}；csv 表头={cv_ok}"


def _st_undo_restore(tmp, rules, compiled):
    base = os.path.join(tmp, "e12_base")
    os.makedirs(base, exist_ok=True)
    fdir = os.path.join(base, "findings")
    os.makedirs(fdir, exist_ok=True)
    target = os.path.join(fdir, "findings_push.csv")
    with open(target, "w", encoding="utf-8") as f:
        f.write("ts,source\n2026-10-18T00:00:00Z,secret-guardian\n")
    before = sha256_file(target)
    rc = safe_delete(base, target)
    ok_del = rc == 0 and not os.path.isfile(target)
    manifest = _load_manifest(base)
    uid = manifest["items"][-1]["undo_id"]
    rc2 = undo_restore(base, uid)
    after = sha256_file(target) if os.path.isfile(target) else ""
    ok = ok_del and rc2 == 0 and before == after
    return ok, f"删除→恢复：del_rc={rc} 恢复后哈希一致={before == after}（{before[:16]}…）"


def _st_migrate(tmp, rules, compiled):
    src = os.path.join(tmp, "e13_pkg")
    os.makedirs(os.path.join(src, "assets", "findings"), exist_ok=True)
    with open(os.path.join(src, "assets", "findings", "findings_push.csv"), "w", encoding="utf-8") as f:
        f.write("ts,source\n2026-10-18T00:00:00Z,secret-guardian\n")
    with open(os.path.join(src, "findings_save.csv"), "w", encoding="utf-8") as f:
        f.write("ts,source\n2026-10-18T00:00:00Z,secret-guardian\n")
    base = os.path.join(tmp, "e13_base")
    cmd_migrate(None, rules, base, src_dir=src)
    dest1 = os.path.join(base, "findings", "findings_push.csv")
    dest2 = os.path.join(base, "findings", "findings_save.csv")
    src_kept = os.path.isfile(os.path.join(src, "assets", "findings", "findings_push.csv"))
    ok = os.path.isfile(dest1) and os.path.isfile(dest2) and src_kept
    return ok, f"migrate：dest 双文件={os.path.isfile(dest1) and os.path.isfile(dest2)}；源保留={src_kept}"


def _st_clean_pass_row(tmp, rules, compiled):
    base = os.path.join(tmp, "e14_base")
    os.makedirs(base, exist_ok=True)
    d = os.path.join(tmp, "e14_src")
    os.makedirs(d, exist_ok=True)
    with open(os.path.join(d, "ok.py"), "w", encoding="utf-8") as f:
        f.write("x = 1\n")
    findings = scan_root(d, rules, compiled)
    rows = write_findings(findings, "push", base_dir=base, root=d)
    ok = len(rows) == 1 and rows[0]["event_type"] == "secret.pass" and rows[0]["result"] == "PASS" \
        and rows[0]["severity"] == "INFO" and rows[0]["status"] == "clean"
    return ok, f"CLEAN 扫描写 secret.pass 行：event_type={rows[0]['event_type'] if rows else '-'} severity={rows[0]['severity'] if rows else '-'}"


def _st_ci_templates(tmp, rules, compiled):
    hooks = os.path.join(SKILL_DIR, "assets", "scripts", "hooks")
    required = ["pre-push.sh", "pre-push.ps1", "deploy-precheck.sh", "deploy-precheck.ps1",
                "config-save-hook.sh", "README.md"]
    missing = [f for f in required if not os.path.isfile(os.path.join(hooks, f))]
    ok = not missing
    return ok, f"CI/部署模板齐备：缺 {missing if missing else '无'}"


def run_selftest():
    rules = load_rules()
    compiled = compile_patterns(rules)
    cases = [
        # (内容, 期望命中数>0?)  —— 旧 8 用例（v1.0 回归）
        # 防自指改造：跨行隐式拼接——源码单行不成形（值被拆短低于阈值），
        # 运行期字符串完整可命中；下游用户扫本仓库不会误报（gitleaks 同款实践）
        ("api_key = 'abcdefghij"
         "klmnop1234567890'", True),                  # API Key 命中
        ("APP_SECRET=xxxyyy"
         "zzz0123456789abcdef", True),                # AppSecret 命中
        ("db_password: 'G@mip5"
         "lc707!'", True),                            # 数据库口令命中
        ("-----BEGIN PRIV"
         "ATE KEY-----", True),                       # 私钥块命中
        ("const greeting = 'hello world';", False),   # 正常代码不命中
        ("version = 1.2.3", False),                   # 版本号不命中
        ("password = 68104"
         "301", True),                                # 通用口令（≥8位）
        ("# 这是一段注释，无密钥", False),              # 中文注释不命中
    ]
    passed = 0
    total = 0
    for content, expect_hit in cases:
        hit = False
        for pid, pname, pattern in compiled:
            if pattern.search(content):
                hit = True
                break
        ok = hit == expect_hit
        passed += 1 if ok else 0
        total += 1
        print(f"[{'PASS' if ok else 'FAIL'}] {'hit' if hit else 'miss'}: {content[:40]!r} (expected {'hit' if expect_hit else 'miss'})")

    new_cases = [
        ("env dotfile scan (regression)", _st_env_dotfile),
        ("sensitive key file by-name flag (never read)", _st_sensitive_file),
        ("identity doc by-name flag (keyword filter)", _st_identity_doc),
        ("incremental scan mtime fallback", _st_incremental_mtime),
        ("incremental scan git-diff", _st_incremental_git),
        ("deep scan base64 re-encoding", _st_deep_base64),
        ("deep scan string concat", _st_deep_concat),
        ("deep scan JSON nested value", _st_deep_nested),
        ("alert payload structure (16 cols + anomaly_type)", _st_alert_payload),
        ("query filter", _st_query_filter),
        ("export three formats", _st_export_formats),
        ("undo delete->restore hash match", _st_undo_restore),
        ("migrate copy, source kept", _st_migrate),
        ("CLEAN writes secret.pass row", _st_clean_pass_row),
        ("CI template existence", _st_ci_templates),
    ]
    tmp = tempfile.mkdtemp(prefix="sg_selftest_")
    try:
        for name, fn in new_cases:
            res = fn(tmp, rules, compiled)
            if res is None:
                print(f"[SKIP] {name}: {res if isinstance(res, str) else ''}")
                continue
            ok, detail = res
            passed += 1 if ok else 0
            total += 1
            print(f"[{'PASS' if ok else 'FAIL'}] {name}: {detail}")
    finally:
        shutil.rmtree(tmp, ignore_errors=True)
    print(f"selftest: {passed}/{total} passed")
    return 0 if passed == total else 1


# ---------- CLI ----------

def main():
    parser = argparse.ArgumentParser(description="Secret Guardian v2.0")
    parser.add_argument("--root", help="扫描根目录（向后兼容入口，等同 scan --root）")
    parser.add_argument("--mode", default=None, choices=["push", "deploy", "save"],
                        help="触发场景（默认 deploy）")
    parser.add_argument("--incremental", action="store_true", help="incremental scan (legacy entry)")
    parser.add_argument("--deep", action="store_true", help="deep scan (legacy entry)")
    parser.add_argument("--push-audit", action="store_true", dest="push_audit",
                        help="push alert payload to audit base on hit (legacy entry)")
    # 公共父解析器：让 --base-dir 在子命令前后都能识别（两种位置等价）
    common = argparse.ArgumentParser(add_help=False)
    common.add_argument("--base-dir", dest="base_dir_sub",
                        help="storage root (default %LOCALAPPDATA%\\SecretGuardian; may follow the subcommand)")
    sub = parser.add_subparsers(dest="cmd")

    p = sub.add_parser("scan", parents=[common], help="scan (--incremental/--deep)")
    p.add_argument("--root", required=True, help="扫描根目录")
    p.add_argument("--mode", default="deploy", choices=["push", "deploy", "save"], help="触发场景")
    p.add_argument("--incremental", action="store_true", help="增量扫描（git diff / mtime 回退）")
    p.add_argument("--deep", action="store_true", help="深度扫描（二次编码/拼接/嵌套）")
    p.add_argument("--push-audit", action="store_true", dest="push_audit", help="push to audit base ingest on hit")

    p = sub.add_parser("query", parents=[common], help="query scan/hit/block history (no UI)")
    p.add_argument("--result", help="按 result 过滤（FOUND/BLOCKED/PASS）")
    p.add_argument("--rule", help="按 rule_id 过滤（子串）")
    p.add_argument("--target", help="按 target 过滤（子串）")
    p.add_argument("--date-from", help="起始日期 YYYY-MM-DD")
    p.add_argument("--date-to", help="截止日期 YYYY-MM-DD")
    p.add_argument("--limit", type=int, help="只取最近 N 条")
    p.add_argument("--format", choices=["table", "csv"], default="table")

    p = sub.add_parser("export", parents=[common], help="export scan report (md bilingual/json/csv)")
    p.add_argument("--format", choices=["md", "json", "csv"], default="md")
    p.add_argument("--out", help="输出文件（默认存 reports/）")
    p.add_argument("--date-from"); p.add_argument("--date-to")

    p = sub.add_parser("alert", parents=[common], help="build alert payload + host push channel + audit base")
    p.add_argument("--mode", choices=["push", "deploy", "save"], help="只取某模式 findings")
    p.add_argument("--date-from"); p.add_argument("--date-to")
    p.add_argument("--push-audit", action="store_true", dest="push_audit",
                   help="also push to audit base ingest")

    p = sub.add_parser("undo", parents=[common], help="undo restore")
    p.add_argument("--list", action="store_true", dest="list_undo")
    p.add_argument("--restore", metavar="UNDO_ID")

    p = sub.add_parser("clean", parents=[common], help="safely delete findings/report files (moved to undo area)")
    p.add_argument("--file", required=True, help="待删除文件（仅限 findings/报告，移入 .undo 可恢复）")

    sub.add_parser("migrate", parents=[common], help="migrate legacy in-package findings to storage (copy, source kept)")

    parser.add_argument("--selftest", action="store_true", help="run self-test (gate)")
    args = parser.parse_args()

    if args.selftest:
        return run_selftest()

    rules = load_rules()
    # 子命令后的 --base-dir 优先，否则用顶层的
    base = resolve_base_dir(getattr(args, "base_dir_sub", None) or getattr(args, "base_dir", None), rules)

    if args.cmd == "scan":
        return run_scan(args, rules, base)
    if args.cmd == "query":
        return cmd_query(args, rules, base)
    if args.cmd == "export":
        return cmd_export(args, rules, base)
    if args.cmd == "alert":
        return cmd_alert(args, rules, base)
    if args.cmd == "undo":
        if args.list_undo:
            return undo_list(base)
        if args.restore:
            return undo_restore(base, args.restore)
        print("undo requires --list or --restore <id>", file=sys.stderr)
        return 2
    if args.cmd == "clean":
        return safe_delete(base, args.file)
    if args.cmd == "migrate":
        return cmd_migrate(args, rules, base)

    # 向后兼容入口：无子命令 + --root = scan（v1.0 调用方式不变）
    if args.root:
        args.mode = args.mode or "deploy"
        return run_scan(args, rules, base)
    parser.print_help()
    return 2


if __name__ == "__main__":
    sys.exit(main())
