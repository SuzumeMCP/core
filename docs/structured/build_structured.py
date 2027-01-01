#!/usr/bin/env python3
"""after/ の確定ドキュメントから structured/ の機械可読 JSON を決定的に生成する。

- Python 標準ライブラリのみ（json / re / pathlib）。
- 入力: ../after/ の 8 文書（本スクリプトの 2 つ上 = ワークスペースの after/）
- 出力: このスクリプトと同じディレクトリ配下
    errors.json
    profiles/index.json, profiles/mcp.json, profiles/console.json, profiles/api.json, profiles/board.json
    meta.example.json
    schema-changed.example.json
    events.json
    limits-and-ttls.json
- すべて UTF-8・indent=2・末尾改行あり。キー順は固定（決定的）。
- 使い方: python3 build_structured.py [after_dir]（limits-and-ttls.json は全値を after/ 本文から正規表現で厳密抽出し、1 件でも欠ければ exit 1）
"""
import json
import pathlib
import re
import sys

HERE = pathlib.Path(__file__).resolve().parent
AFTER = pathlib.Path(sys.argv[1]).resolve() if len(sys.argv) > 1 else HERE.parent / "after"
PROFILES_DIR = HERE / "profiles"

NAMESPACES = ["NP", "SV", "MC", "CO", "AP", "BO"]
EXPECTED_COUNTS = {"NP": 55, "SV": 58, "MC": 8, "CO": 14, "AP": 5, "BO": 6}
EVENT_TYPES = ["mail.received", "board.updated", "approval.resolved", "job.finished", "schema.changed"]
CHANGE_KINDS = [
    "field_added", "field_removed", "field_renamed", "field_type_changed",
    "enum_added", "enum_removed", "endpoint_added", "endpoint_removed", "constraint_changed",
]


def read(name):
    return (AFTER / name).read_text(encoding="utf-8")


def dump(path, obj):
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open("w", encoding="utf-8", newline="\n") as f:
        json.dump(obj, f, ensure_ascii=False, indent=2, sort_keys=False)
        f.write("\n")


def cells_of(line):
    return [c.strip() for c in line.strip().strip("|").split("|")]


def parse_errors(errors_md):
    entries = []
    rfc_map = {}
    seen = set()
    code_re = re.compile(r"^`((NP|SV|MC|CO|AP|BO)_([A-Z]{3})(\d{3}))`$")
    name_re = re.compile(r"^`[A-Z0-9_]+`$")
    # Pass 1: OAuth エラー対応表（RFC 標準 error 値）を先に収集する
    in_oauth_mapping = False
    for line in errors_md.splitlines():
        if line.startswith("#### OAuth エラー対応表"):
            in_oauth_mapping = True
            continue
        if in_oauth_mapping and line.startswith("#### "):
            in_oauth_mapping = False
        if not in_oauth_mapping or not line.startswith("| `"):
            continue
        c = cells_of(line)
        m = code_re.match(c[0])
        if m and len(c) == 4:
            rfc_map[m.group(1)] = c[1].replace("`", "").strip()
    # Pass 2: エラー定義表の本体
    for line in errors_md.splitlines():
        if not line.startswith("| `"):
            continue
        c = cells_of(line)
        m = code_re.match(c[0])
        if not m:
            continue
        code, ns, cat, num = m.group(1), m.group(2), m.group(3), m.group(4)
        if code in rfc_map and len(c) == 4:
            continue
        if not (len(c) >= 2 and name_re.match(c[1])):
            continue
        name = c[1].strip("`")
        if ns == "NP":
            if len(c) != 7:
                continue
            scope = c[2]
            http = int(c[3])
            retryable = c[4] == "true"
            layer_raw = c[5]
            desc = c[6]
        else:
            if len(c) != 6:
                continue
            layer_raw = c[2]
            http = int(c[3])
            retryable = c[4] == "true"
            desc = c[5]
        layer_main = layer_raw.split("（")[0].strip()
        layer = layer_main.replace(" / ", "|")
        layer_candidates = layer.split("|") if "|" in layer else None
        rec = {
            "code": code,
            "name": name,
            "namespace": ns,
            "category": cat,
            "layer": layer,
            "http": http,
            "retryable": retryable,
            "description": desc,
        }
        if ns == "NP":
            rec["scope"] = scope
            if layer != layer_main:
                rec["layer_note"] = layer_raw
        if layer_candidates:
            rec["layer_candidates"] = layer_candidates
        if ns == "SV" and cat == "OAU" and code in rfc_map:
            rec["rfc_error"] = rfc_map[code]
        if ns == "MC":
            jm = re.search(r"JSON-RPC `(-\d+)`", desc)
            if jm:
                rec["jsonrpc_code"] = int(jm.group(1))
        if code in seen:
            raise SystemExit(f"duplicate code: {code}")
        seen.add(code)
        entries.append(rec)
    return entries


def parse_numbering_rule(errors_md):
    bands = {}
    for line in errors_md.splitlines():
        m = re.match(r"^\| `(\dxx)` \| ([^|]+) \| ([^|]+) \| ([^|]+) \|$", line.strip())
        if m:
            band, meaning, http, state = (x.strip() for x in m.groups())
            bands[band] = {"meaning": meaning, "http": http, "state": state}
    return bands


def parse_layers(errors_md):
    m = re.search(r"- \*\*`layer`（10 値）\*\*: (.+)", errors_md)
    if not m:
        raise SystemExit("layer list not found")
    return re.findall(r"`([a-z_]+)`", m.group(1))


def parse_oauth_scopes(oauth_md):
    single, reusable = [], []
    for line in oauth_md.splitlines():
        if "単発消費＋`target_id` バインド必須" in line and "必須**:" in line:
            tail = line.split("必須**:", 1)[1]
            single = [s for s in re.findall(r"`([a-z_]+\.[a-z_.]+)`", tail) if s != "target_id"]
        elif "同一 `action_scope` で 300 秒再利用可" in line and "再利用可**:" in line:
            tail = line.split("再利用可**:", 1)[1]
            reusable = re.findall(r"`([a-z_]+\.[a-z_.]+)`", tail)
    return single, reusable


def extract_json_block(md_text, index):
    blocks = re.findall(r"```json\n(.*?)```", md_text, re.S)
    return json.loads(blocks[index])


class Extractor:
    """after/ 本文から正規表現で 1 値を厳密抽出する。見つからなければ即 exit 1。"""

    def __init__(self, scope):
        self.scope = scope
        self.count = 0

    def _search(self, text, pattern, label, group, flags):
        m = re.search(pattern, text, flags)
        if not m:
            raise SystemExit(f"limits extraction failed [{self.scope}]: {label} (pattern not found: {pattern})")
        try:
            v = m.group(group)
        except IndexError:
            raise SystemExit(f"limits extraction failed [{self.scope}]: {label} (group {group} missing)")
        if v is None:
            raise SystemExit(f"limits extraction failed [{self.scope}]: {label} (group {group} is None)")
        self.count += 1
        return v

    def int(self, text, pattern, label, group=1, flags=0):
        v = self._search(text, pattern, label, group, flags)
        if not re.fullmatch(r"\d+", v):
            raise SystemExit(f"limits extraction failed [{self.scope}]: {label} (not an integer: {v!r})")
        return int(v)

    def num(self, text, pattern, label, group=1, flags=0):
        v = self._search(text, pattern, label, group, flags)
        try:
            return float(v)
        except ValueError:
            raise SystemExit(f"limits extraction failed [{self.scope}]: {label} (not numeric: {v!r})")

    def str(self, text, pattern, label, group=1, flags=0):
        return self._search(text, pattern, label, group, flags)

    def has(self, text, pattern, label, literal=False, flags=0):
        ok = (pattern in text) if literal else bool(re.search(pattern, text, flags))
        if not ok:
            raise SystemExit(f"limits extraction failed [{self.scope}]: {label} (pattern not found: {pattern})")
        self.count += 1
        return True


def R(doc, pattern, mult=1, count=1):
    return (doc, pattern, mult, count)


def verify_cross_doc(docs, profile_schema, canonical):
    def pf(cfg_key, field):
        for pid in ("mcp", "console", "api", "board"):
            for f in profile_schema["profile_manifests"][pid].get("features", []):
                if isinstance(f, dict) and f.get("config_key") == cfg_key:
                    if field not in f:
                        raise SystemExit(f"cross-doc consistency failed: profile-schema {cfg_key}.{field} missing")
                    return f[field]
        raise SystemExit(f"cross-doc consistency failed: profile-schema feature {cfg_key} not found")

    def pf_pending_ttl():
        for pid in ("mcp", "console", "api", "board"):
            for f in profile_schema["profile_manifests"][pid].get("features", []):
                if isinstance(f, dict) and f.get("config_key") == "oauth.dcr_mode":
                    flow = f.get("approval_required_flow", {})
                    if "pending_ttl_sec" in flow:
                        return flow["pending_ttl_sec"]
        raise SystemExit("cross-doc consistency failed: profile-schema oauth.dcr_mode.approval_required_flow.pending_ttl_sec missing")

    stats = {"facts": 0, "occurrences": 0, "fact_ids": []}

    def fact(fid, expected, specs, direct=()):
        vals = []
        for doc_key, pattern, mult, count in specs:
            text = docs[doc_key]
            ms = list(re.finditer(pattern, text))
            if len(ms) != count:
                raise SystemExit(
                    f"cross-doc consistency failed: {fid}: {doc_key}: pattern {pattern!r} matched {len(ms)} time(s), expected {count}")
            for m in ms:
                raw = m.group(1)
                if not re.fullmatch(r"\d+", raw):
                    raise SystemExit(f"cross-doc consistency failed: {fid}: {doc_key}: non-integer {raw!r}")
                v = int(raw) * mult
                line = text.count("\n", 0, m.start()) + 1
                vals.append((f"{doc_key}:{line}", v))
        for label, v in direct:
            vals.append((label, v))
        if not vals:
            raise SystemExit(f"cross-doc consistency failed: {fid}: no occurrences")
        bad = [(loc, v) for loc, v in vals if v != expected]
        if bad:
            detail = ", ".join(f"{loc}={v}" for loc, v in vals)
            raise SystemExit(f"cross-doc consistency failed: {fid}: expected {expected} but found {detail}")
        stats["facts"] += 1
        stats["occurrences"] += len(vals)
        stats["fact_ids"].append(fid)

    # 1. 8 桁コード TTL (600)
    fact("ttl.oauth_8digit_code_ttl_sec", canonical["oauth_8digit_code_ttl_sec"], [
        R("oauth", r"有効期限（TTL）: \*\*(\d+) 秒（10 分）\*\*"),
        R("oauth", r"issued（待機・コード発行, (\d+)s）"),
        R("arch", r"TTL \*\*(\d+) 秒\*\*"),
        R("plan", r"8 桁コード（HMAC 保存・TTL (\d+) 秒・単回）"),
        R("plan", r"HMAC のみ保存・TTL (\d+) 秒・単回"),
        R("plan", r"TTL (\d+) 秒・単回・1:1 バインド"),
        R("plan", r"-- \+(\d+) 秒"),
        R("plan", r"\| `oauth_authorize_requests` \| TTL (\d+) 秒 \|"),
        R("plan", r"`oauth\.code_ttl_sec`（(\d+)）"),
        R("spec", r"TTL (\d+) 秒・単回使用・照会失敗"),
        R("spec", r"TTL (\d+) 秒・単回）のみを表示"),
    ])

    # 2. 待機 Cookie TTL (600)
    fact("ttl.oauth_wait_cookie_ttl_sec", canonical["oauth_wait_cookie_ttl_sec"], [
        R("oauth", r"認可リクエストと 1:1、TTL (\d+) 秒"),
        R("oauth", r"Max-Age=(\d+)"),
        R("spec", r"Max-Age=(\d+)"),
        R("plan", r"Max-Age=(\d+)"),
    ])

    # 3. lookup 失敗上限 (5 回)
    fact("rate_limits.code_lookup_lock.failures", canonical["lookup_failures_per_window"], [
        R("oauth", r"照会（`lookup`）失敗 (\d+) 回 / \d+ 分"),
        R("oauth", r"例: (\d+) 回失敗→\d+ 秒、倍増・上限 \d+ 分"),
        R("arch", r"照会失敗 \*\*(\d+) 回 / \d+ 分\*\*"),
        R("spec", r"照会失敗 (\d+) 回 / \d+ 分で"),
        R("spec", r"失敗 (\d+) 回 / \d+ 分・単位"),
        R("plan", r"段階バックオフ（(\d+) 回→\d+ 秒→倍増→上限 \d+ 分→自動解除"),
        R("plan", r"失敗 (\d+) 回 / \d+ 分（スライディング）"),
        R("plan", r"lookup 失敗 (\d+) 回で"),
    ])

    # 4. lookup 窓 (15 分 = 900 秒)
    fact("rate_limits.code_lookup_lock.window_sec", canonical["lookup_window_sec"], [
        R("oauth", r"照会（`lookup`）失敗 \d+ 回 / (\d+) 分", 60),
        R("oauth", r"例: \d+ 回失敗→\d+ 秒、倍増・上限 (\d+) 分", 60),
        R("arch", r"照会失敗 \*\*\d+ 回 / (\d+) 分\*\*", 60),
        R("spec", r"照会失敗 \d+ 回 / (\d+) 分で", 60),
        R("spec", r"失敗 \d+ 回 / (\d+) 分・単位", 60),
        R("plan", r"失敗 \d+ 回 / (\d+) 分（スライディング）", 60),
    ])

    # 5. バックオフ開始 (60 秒)
    fact("rate_limits.code_lookup_lock.backoff_start_sec", canonical["backoff_start_sec"], [
        R("oauth", r"段階バックオフ（(\d+) 秒 → 倍増 → 上限 \d+ 分）"),
        R("oauth", r"例: \d+ 回失敗→(\d+) 秒、倍増・上限 \d+ 分"),
        R("plan", r"段階バックオフ（(\d+) 秒→倍増→上限 \d+ 分・自動解除）"),
        R("plan", r"段階バックオフ（\d+ 回→(\d+) 秒→倍増→上限 \d+ 分→自動解除"),
        R("plan", r"バックオフ (\d+) 秒→倍増→上限 \d+ 分"),
    ])

    # 6. バックオフ上限 (15 分 = 900 秒)
    fact("rate_limits.code_lookup_lock.backoff_cap_sec", canonical["backoff_cap_sec"], [
        R("oauth", r"段階バックオフ（\d+ 秒 → 倍増 → 上限 (\d+) 分）", 60),
        R("oauth", r"例: \d+ 回失敗→\d+ 秒、倍増・上限 (\d+) 分", 60),
        R("arch", r"段階バックオフ上限 (\d+) 分", 60),
        R("spec", r"上限 (\d+) 分で自動解除", 60),
        R("errors", r"段階バックオフ、上限 (\d+) 分", 60),
        R("plan", r"段階バックオフ（\d+ 秒→倍増→上限 (\d+) 分・自動解除）", 60),
        R("plan", r"段階バックオフ（\d+ 回→\d+ 秒→倍増→上限 (\d+) 分→自動解除", 60),
        R("plan", r"バックオフ \d+ 秒→倍増→上限 (\d+) 分", 60),
        R("plan", r"上限 (\d+)s"),
    ])

    # 7. 同一コード失敗上限 (10 回)
    fact("rate_limits.code_lookup_lock.per_code_max_failures", canonical["per_code_max_failures"], [
        R("oauth", r"通算 (\d+) 回"),
        R("oauth", r"invalidated（失敗 (\d+) 回）"),
        R("arch", r"同一コード失敗 (\d+) 回でコード失効"),
        R("plan", r"同一コード失敗 (\d+) 回で `invalidated`"),
        R("plan", r"同一コード (\d+) 回失敗で `410 SV_OAU302`"),
        R("plan", r"同一コード失敗（(\d+) で invalidated）"),
    ])

    # 8. chunk 上限 (8 MiB = 8388608)
    fact("http_body_and_storage.chunk_max_bytes", canonical["chunk_max_bytes"], [
        R("compat", r'"chunk_max_bytes": (\d+)'),
        R("plan", r'"chunk_max_bytes": (\d+)'),
        R("plan", r"`limits\.chunk_max_bytes`（(\d+)）"),
        R("plan", r"`chunk_max_bytes`（既定 (\d+) MiB", 1048576),
        R("spec", r"`chunk_max_bytes` 既定 (\d+) MiB（`\d+`）", 1048576),
        R("spec", r"`chunk_max_bytes` 既定 \d+ MiB（`(\d+)`）"),
        R("spec", r"分割生バイナリアップロード（既定 (\d+) MiB チャンク）", 1048576),
        R("spec", r"分割生バイナリダウンロード（既定 (\d+) MiB チャンク）", 1048576),
    ])

    # 9. content 上限 (1 GiB = 1073741824)
    fact("http_body_and_storage.content_max_bytes", canonical["content_max_bytes"], [
        R("compat", r'"content_max_bytes": (\d+)'),
        R("plan", r'"content_max_bytes": (\d+)'),
        R("plan", r"`limits\.content_max_bytes`（(\d+)）"),
        R("plan", r"content_max_bytes`（既定 (\d+) GiB", 1073741824),
        R("spec", r"`content_max_bytes` 既定 (\d+) GiB（`\d+`）", 1073741824),
        R("spec", r"`content_max_bytes` 既定 \d+ GiB（`(\d+)`）"),
    ])

    # 10. storage 上限 (10 GiB = 10737418240)
    fact("http_body_and_storage.storage_max_bytes", canonical["storage_max_bytes"], [
        R("compat", r'"storage_max_bytes": (\d+)'),
        R("plan", r'"storage_max_bytes": (\d+)'),
    ])

    # 11. pre_signature 上限 (64 KiB = 65536)
    fact("http_body_and_storage.pre_signature_body_max_bytes", canonical["pre_signature_body_max_bytes"], [
        R("compat", r'"pre_signature_body_max_bytes": (\d+)'),
        R("plan", r'"pre_signature_body_max_bytes": (\d+)'),
        R("plan", r"`pre_signature_body_max_bytes`（(\d+)）"),
        R("plan", r"`pre_signature_body_max_bytes`（既定 (\d+) KiB、上限 \d+ MiB）", 1024),
        R("plan", r"PreSignatureBodyLimit`（\*\*ルート別上限を認証前に適用\*\*。既定 (\d+) KiB", 1024),
    ])

    # 12. events long poll 既定 (30 秒)
    fact("http_body_and_storage.events_long_poll_max_sec", canonical["events_long_poll_max_sec"], [
        R("compat", r'"api\.events_long_poll_max_sec": (\d+)'),
        R("compat", r'"events_long_poll_max_sec": (\d+)'),
        R("plan", r'"api\.events_long_poll_max_sec": (\d+)'),
        R("plan", r'"events_long_poll_max_sec": (\d+)'),
        R("plan", r"`api\.events_long_poll_sec`（(\d+), max \d+）"),
        R("plan", r"`api\.events_long_poll_sec` 既定 (\d+)・最大 \d+ 秒"),
    ], direct=[("profile-schema:api.events_long_poll_sec.default", pf("api.events_long_poll_sec", "default"))])

    # 13. events long poll 上限 (60 秒)
    fact("http_body_and_storage.events_long_poll_config_max_sec", canonical["events_long_poll_config_max_sec"], [
        R("plan", r"`api\.events_long_poll_sec`（\d+, max (\d+)）"),
        R("plan", r"`api\.events_long_poll_sec` 既定 \d+・最大 (\d+) 秒"),
    ], direct=[("profile-schema:api.events_long_poll_sec.max", pf("api.events_long_poll_sec", "max"))])

    # 14. oauth access token TTL (3600 秒)
    fact("ttl.oauth_access_token_ttl_sec", canonical["oauth_access_token_ttl_sec"], [
        R("compat", r'"oauth\.access_token_ttl_sec": (\d+)'),
        R("plan", r'"oauth\.access_token_ttl_sec": (\d+)'),
        R("plan", r"`oauth\.access_token_ttl_sec`（(\d+)）"),
        R("oauth", r"`oauth\.access_token_ttl_sec`（MCP/API/Board 向け）: 既定 `(\d+)` 秒"),
    ])

    # 15. console access token TTL (600 / 300..900)
    fact("ttl.console_access_token_ttl_sec", canonical["console_access_token_ttl_sec"], [
        R("plan", r"`console\.access_token_ttl_sec`（(\d+), \d+\.\.\d+）"),
        R("oauth", r"`console\.access_token_ttl_sec`（`aud=console`）: 既定 `(\d+)` 秒"),
    ], direct=[("profile-schema:console.access_token_ttl_sec.default", pf("console.access_token_ttl_sec", "default"))])
    fact("ttl.console_access_token_ttl_sec.min", canonical["console_access_token_ttl_min"], [
        R("plan", r"`console\.access_token_ttl_sec`（\d+, (\d+)\.\.\d+）"),
        R("oauth", r"`console\.access_token_ttl_sec`（`aud=console`）: 既定 `\d+` 秒（`(\d+)〜\d+` 秒）"),
    ], direct=[("profile-schema:console.access_token_ttl_sec.min", pf("console.access_token_ttl_sec", "min"))])
    fact("ttl.console_access_token_ttl_sec.max", canonical["console_access_token_ttl_max"], [
        R("plan", r"`console\.access_token_ttl_sec`（\d+, \d+\.\.(\d+)）"),
        R("oauth", r"`console\.access_token_ttl_sec`（`aud=console`）: 既定 `\d+` 秒（`\d+〜(\d+)` 秒）"),
    ], direct=[("profile-schema:console.access_token_ttl_sec.max", pf("console.access_token_ttl_sec", "max"))])

    # 16. console session idle TTL (43200)
    fact("ttl.console_session_idle_ttl_sec", canonical["console_session_idle_ttl_sec"], [
        R("plan", r"`console\.session_idle_ttl_sec`（(\d+)）"),
        R("plan", r"idle_expires_at\s+INTEGER NOT NULL,\s+-- 既定 (\d+)"),
        R("oauth", r"`console\.session_idle_ttl_sec`: 既定 `(\d+)` 秒"),
    ], direct=[("profile-schema:console.session_idle_ttl_sec.default", pf("console.session_idle_ttl_sec", "default"))])

    # 17. console session max TTL (86400) / cap (604800 = 7 日)
    fact("ttl.console_session_max_ttl_sec", canonical["console_session_max_ttl_sec"], [
        R("plan", r"`console\.session_max_ttl_sec`（(\d+), ≤\d+）"),
        R("plan", r"max_expires_at\s+INTEGER NOT NULL,\s+-- 既定 (\d+)（上限 \d+）"),
        R("oauth", r"`console\.session_max_ttl_sec`: 既定 `(\d+)` 秒（上限 \d+ 日）"),
    ], direct=[("profile-schema:console.session_max_ttl_sec.default", pf("console.session_max_ttl_sec", "default"))])
    fact("ttl.console_session_max_ttl_cap_sec", canonical["console_session_max_ttl_cap_sec"], [
        R("plan", r"`console\.session_max_ttl_sec`（\d+, ≤(\d+)）"),
        R("plan", r"max_expires_at\s+INTEGER NOT NULL,\s+-- 既定 \d+（上限 (\d+)）"),
        R("oauth", r"`console\.session_max_ttl_sec`: 既定 `\d+` 秒（上限 (\d+) 日）", 86400),
    ], direct=[("profile-schema:console.session_max_ttl_sec.max", pf("console.session_max_ttl_sec", "max"))])

    # 18. console reauth TTL (300, 60..300)
    fact("ttl.console_reauth_ttl_sec", canonical["console_reauth_ttl_sec"], [
        R("compat", r'"console\.reauth_ttl_sec": (\d+)'),
        R("plan", r'"console\.reauth_ttl_sec": (\d+)'),
        R("plan", r"`console\.reauth_ttl_sec`（(\d+), \d+\.\.\d+）"),
        R("plan", r"expires_at\s+INTEGER NOT NULL,\s+-- 既定 (\d+) 秒"),
        R("spec", r"既定 TTL (\d+) 秒"),
    ], direct=[("profile-schema:console.reauth_ttl_sec.default", pf("console.reauth_ttl_sec", "default"))])
    fact("ttl.console_reauth_ttl_sec.min", canonical["console_reauth_ttl_min"], [
        R("plan", r"`console\.reauth_ttl_sec`（\d+, (\d+)\.\.\d+）"),
    ], direct=[("profile-schema:console.reauth_ttl_sec.min", pf("console.reauth_ttl_sec", "min"))])
    fact("ttl.console_reauth_ttl_sec.max", canonical["console_reauth_ttl_max"], [
        R("plan", r"`console\.reauth_ttl_sec`（\d+, \d+\.\.(\d+)）"),
    ], direct=[("profile-schema:console.reauth_ttl_sec.max", pf("console.reauth_ttl_sec", "max"))])

    # 19. reauth scope 再利用 (300 秒)
    fact("ttl.console_reauth_scope_reuse_sec", canonical["console_reauth_scope_reuse_sec"], [
        R("oauth", r"同一 `action_scope` で (\d+) 秒再利用可"),
        R("arch", r"同一 `action_scope` で (\d+) 秒再利用可"),
        R("spec", r"同一 `action_scope` で (\d+) 秒再利用可"),
        R("plan", r"同一 `action_scope` で (\d+) 秒再利用可"),
        R("plan", r"同一 scope で (\d+) 秒内"),
        R("plan", r"同一 `action_scope` (\d+) 秒再利用）"),
        R("plan", r"同一 scope (\d+) 秒再利用を判定"),
        R("plan", r"単発/(\d+) 秒再利用に分離"),
    ])

    # 20. DCR pending TTL (86400 = 24 時間)
    fact("ttl.oauth_dcr_pending_ttl_sec", canonical["oauth_dcr_pending_ttl_sec"], [
        R("oauth", r"`oauth\.dcr_pending_ttl_sec` 既定 `(\d+)`"),
        R("oauth", r"\*\*(\d+) 時間\*\*（`oauth\.dcr_pending_ttl_sec` 既定 `\d+`）", 3600),
        R("plan", r"`oauth\.dcr_pending_ttl_sec`（(\d+)）"),
        R("plan", r"pending は (\d+)h で自動削除", 3600),
        R("plan", r"\| `oauth_clients`（pending） \| (\d+) 時間 \|", 3600),
        R("plan", r"(\d+) 時間で自動削除", 3600),
        R("arch", r"(\d+) 時間で自動削除", 3600),
        R("spec", r"(\d+) 時間で自動削除", 3600),
    ], direct=[("profile-schema:oauth.dcr_mode.approval_required_flow.pending_ttl_sec", pf_pending_ttl())])

    # 20b. DCR 未使用 TTL (2592000 = 30 日)
    fact("ttl.oauth_dcr_unused_ttl_sec", canonical["oauth_dcr_unused_ttl_sec"], [
        R("oauth", r"`oauth_dcr_unused_ttl_sec` 既定 `(\d+)` 秒 = 30 日"),
        R("plan", r"`oauth_dcr_unused_ttl_sec`（(\d+) = 30 日）"),
        R("plan", r"`oauth_dcr_unused_ttl_sec` 既定 `(\d+)`） \|"),
    ])

    # 21. 認可コード TTL (60)
    fact("ttl.oauth_authorization_code_ttl_sec", canonical["oauth_authorization_code_ttl_sec"], [
        R("plan", r"`oauth\.auth_code_ttl_sec`（(\d+)）"),
        R("plan", r"-- 短命（既定 (\d+) 秒）"),
        R("plan", r"\| `oauth_auth_codes` \| 短命（既定 (\d+) 秒） \|"),
    ])

    # 22. SNP pairing TTL (600)
    fact("ttl.snp_pairing_ttl_sec", canonical["snp_pairing_ttl_sec"], [
        R("plan", r"`410 NP_AUT206`、(\d+) 秒）"),
        R("plan", r"(\d+) 秒期限切れ `410 NP_AUT206`"),
        R("plan", r"\| `node_pairings` \| (\d+) 秒 \|"),
        R("plan", r"-- (\d+) 秒\n  revealed_at"),
    ])

    # 23. E2EE 旧 kid 猶予 (300)
    fact("ttl.e2ee_previous_kid_grace_sec", canonical["e2ee_previous_kid_grace_sec"], [
        R("errors", r"猶予期間 (\d+) 秒超過"),
        R("plan", r"(\d+) 秒猶予", 1, 2),
        R("plan", r"`kid` 猶予 (\d+) 秒超過"),
    ])

    # 24. idempotency_key TTL (24 時間 = 86400)
    fact("ttl.idempotency_key_ttl_sec", canonical["idempotency_key_ttl_sec"], [
        R("arch", r"`idempotency_key` TTL \*\*(\d+) 時間\*\*", 3600),
        R("plan", r"`idempotency_keys`: (\d+) 時間 TTL", 3600),
        R("plan", r"\| `idempotency_keys` \| (\d+) 時間 \|", 3600),
        R("plan", r"expires_at\s+INTEGER NOT NULL,\s+-- \+(\d+) 時間\n  PRIMARY KEY \(principal_id, key\)", 3600),
        R("errors", r"同一キー＋別引数、(\d+)h 保持内", 3600),
    ])

    # 25. 共有リンク max_hits (3)
    fact("file_share.max_hits_default", canonical["file_share_max_hits_default"], [
        R("oauth", r"既定 `max_hits = (\d+)`"),
        R("oauth", r"max_hits=(\d+)"),
        R("arch", r"`max_hits = (\d+)`"),
        R("spec", r"`max_hits = (\d+)`"),
        R("spec", r"`max_hits`［既定 (\d+)・上限設定あり］"),
        R("plan", r"max_hits` 既定 (\d+)"),
        R("plan", r"max_hits\s+INTEGER NOT NULL DEFAULT (\d+)"),
    ])

    # 26. 共有リンク ヒット窓 (30 秒)
    fact("file_share.hit_window_sec", canonical["file_share_hit_window_sec"], [
        R("oauth", r"\*\*(\d+) 秒窓＝1 ヒット\*\*"),
        R("arch", r"(\d+) 秒窓＝1 ヒット"),
        R("spec", r"(\d+) 秒窓＝1 ヒット"),
        R("plan", r"（(\d+) 秒窓＝1 ヒット）"),
        R("plan", r"(\d+) 秒窓 1 ヒット"),
        R("plan", r"\| `share_hit_windows` \| (\d+) 秒窓 \|"),
        R("plan", r"当該 (\d+) 秒窓の行"),
    ])

    # 27. SNP replay nonce 窓 (180 秒)
    fact("ttl.snp_replay_nonce_window_sec", canonical["snp_replay_nonce_window_sec"], [
        R("errors", r"リプレイ監視ウィンドウ（最低 (\d+) 秒）"),
        R("plan", r"nonce (\d+) 秒窓"),
        R("plan", r"SNP は最低 (\d+) 秒窓"),
        R("plan", r"\| `nonces` / `dpop_nonces` \| (\d+) 秒窓"),
        R("plan", r"`nonces`、(\d+) 秒窓"),
    ])

    return stats


def main():
    errors_md = read("suzumemcp-errors-draft.md")
    compat_md = read("suzumemcp-compatibility.md")
    oauth_md = read("suzumemcp-spec-oauth-and-files.md")
    plan_md = read("suzumemcp-server-implementation-plan.md")
    spec_md = read("suzumemcp-spec-v0.1.md")
    arch_md = read("suzumemcp-architecture-master.md")
    fps_md = read("snp-fps-roadmap-note.md")

    profile_schema = json.loads(read("suzumemcp-profile-schema-draft.json"))

    # ---- errors.json ----
    entries = parse_errors(errors_md)
    counts = {ns: sum(1 for e in entries if e["namespace"] == ns) for ns in NAMESPACES}
    if counts != EXPECTED_COUNTS:
        raise SystemExit(f"count mismatch: {counts}")
    if len(entries) != 146:
        raise SystemExit(f"total mismatch: {len(entries)}")
    bands = parse_numbering_rule(errors_md)
    reserved = {k: v for k, v in bands.items() if "将来用予約" in v["state"]}
    if sorted(reserved) != ["6xx", "7xx", "8xx"]:
        raise SystemExit(f"reserved bands mismatch: {sorted(reserved)}")
    layers = parse_layers(errors_md)
    if len(layers) != 10:
        raise SystemExit(f"layer count mismatch: {layers}")
    cand_entries = {e["code"]: e for e in entries if "layer_candidates" in e}
    if sorted(cand_entries) != ["NP_AUT205"]:
        raise SystemExit(f"layer_candidates entries mismatch: {sorted(cand_entries)}")
    m205 = re.search(r"### `NP_AUT205`.*?(?=\n### |\n## )", errors_md, re.S)
    if not m205:
        raise SystemExit("NP_AUT205 layer rule section not found")
    rule_order = re.findall(r"^\d+\. \*\*`([a-z_]+)`\*\*", m205.group(0), re.M)
    if rule_order != cand_entries["NP_AUT205"]["layer_candidates"]:
        raise SystemExit(f"NP_AUT205 layer_candidates order mismatch: rule={rule_order} entry={cand_entries['NP_AUT205']['layer_candidates']}")
    errors_doc = {
        "schema": "suzumemcp.errors/1",
        "source": "after/suzumemcp-errors-draft.md",
        "total": len(entries),
        "counts": counts,
        "namespaces": {
            "NP": {"origin": "Suzume Node Protocol v0.2.0 (auto NP_ wrap)", "url": "/errors/np.json", "code_format": "^NP_[A-Z]{3}[0-9]{3}$"},
            "SV": {"origin": "SuzumeMCP Server common core", "url": "/errors/sv.json", "code_format": "^SV_[A-Z]{3}[0-9]{3}$"},
            "MC": {"origin": "MCP Profile (/mcp)", "url": "/profiles/mcp/errors.json", "code_format": "^[A-Z]{2}_[A-Z]{3}[0-9]{3}$"},
            "CO": {"origin": "Console Profile (/console/v0)", "url": "/profiles/console/errors.json", "code_format": "^[A-Z]{2}_[A-Z]{3}[0-9]{3}$"},
            "AP": {"origin": "API Profile (/api/v0)", "url": "/profiles/api/errors.json", "code_format": "^[A-Z]{2}_[A-Z]{3}[0-9]{3}$"},
            "BO": {"origin": "Board Profile (/board/v0)", "url": "/profiles/board/errors.json", "code_format": "^[A-Z]{2}_[A-Z]{3}[0-9]{3}$"},
        },
        "numbering_rule": {
            "scheme": "hundreds_digit",
            "applies_to": "SV / MC / CO / AP / BO (91 codes); NP (55) is fixed by the SNP v0.2.0 contract",
            "bands": bands,
            "reserved_bands": sorted(reserved),
        },
        "layers": layers,
        "layer_candidates_rule": {
            "field": "layer_candidates",
            "applies_to": ["NP_AUT205"],
            "order": rule_order,
            "note": "layer が複数候補のコード（NP_AUT205）は layer_candidates[] に優先順位順の候補を持つ。layer 文字列（パイプ区切り）と layer_note は互換のため保持する。",
        },
        "response_object_fields": ["code", "name", "layer", "http_status", "retryable", "detail?", "location?"],
        "entries": entries,
    }
    dump(HERE / "errors.json", errors_doc)

    # ---- profiles ----
    well_known = profile_schema["well_known"]
    dump(PROFILES_DIR / "index.json", well_known)
    for pid in ["mcp", "console", "api", "board"]:
        dump(PROFILES_DIR / f"{pid}.json", profile_schema["profile_manifests"][pid])

    # ---- meta.example.json / schema-changed.example.json ----
    meta = extract_json_block(compat_md, 0)
    dump(HERE / "meta.example.json", meta)
    schema_changed = extract_json_block(compat_md, 1)
    dump(HERE / "schema-changed.example.json", schema_changed)

    # ---- events.json ----
    events = {
        "schema": "suzumemcp.events/1",
        "source": ["after/suzumemcp-compatibility.md", "after/suzumemcp-spec-v0.1.md", "after/suzumemcp-server-implementation-plan.md"],
        "envelope": ["seq", "stream_epoch", "type", "created_at", "data"],
        "envelope_note": "全イベント共通。 /api/v0/events・briefing(after=...)・SSE で同一。data は事実のみ（AI への命令・助言・プロンプト文を含めない）。",
        "types": [
            {"type": "mail.received", "domain": "Board/AI メール", "summary": "AI メール受信の通知イベント"},
            {"type": "board.updated", "domain": "Board", "summary": "投稿・スレッドなど Board 内容の更新（内容差分）"},
            {"type": "approval.resolved", "domain": "Approvals", "summary": "承認リクエストの結果確定"},
            {"type": "job.finished", "domain": "Jobs", "summary": "非同期ジョブの終了"},
            {"type": "schema.changed", "domain": "Board（将来他 Profile も data.profile で区別）", "summary": "形式（スキーマ）の変更の事実のみ"},
        ],
        "schema_changed": {
            "data_fields": ["profile", "schema", "schema_version", "previous_schema_version", "compat", "changes", "announced_at"],
            "compat_values": ["additive", "breaking"],
            "changes_item_fields": ["kind", "target", "optional (例)"],
            "changes_kinds": CHANGE_KINDS,
            "emission_rule": "board_schema テーブルの版が上がったとき、同一 Tx で events に type=schema.changed を 1 件払い出す",
        },
        "polling": {
            "schema_endpoint": "GET /board/v0/schema",
            "schema_response_fields": ["schema", "schema_version", "previous_schema_version", "changes", "compat", "updated_at", "history"],
            "schema_version_header": "X-Suzume-Schema-Version",
            "schema_version_header_on": "/board/v0 の全応答",
        },
        "api": {
            "events_endpoint": "GET /api/v0/events",
            "query": ["after=<seq>", "stream_epoch", "limit"],
            "response_fields": ["events", "has_more", "next_seq", "resync_required", "stream_epoch"],
            "long_poll_max_sec_default": 30,
            "long_poll_config_max_sec": 60,
            "console_sse_endpoint": "/console/v0/events",
        },
        "retention": {
            "min_retained_seq": "保持窓を超えた古い行は削除し min_retained_seq を上げる",
            "resync_required_when": "after < min_retained_seq または stream_epoch 不一致",
        },
    }
    for et in EVENT_TYPES:
        if et not in (compat_md + spec_md + plan_md):
            raise SystemExit(f"event type not found in after docs: {et}")
    for k in CHANGE_KINDS:
        if k not in compat_md:
            raise SystemExit(f"change kind not found: {k}")
    dump(HERE / "events.json", events)

    # ---- limits-and-ttls.json（全値を after/ 本文から正規表現で厳密抽出。1 件でも欠ければ exit 1）----
    X = Extractor("limits-and-ttls")
    mb = re.search(r"```json\n(.*?)```", compat_md, re.S)
    if not mb:
        raise SystemExit("limits extraction failed: meta JSON block not found in compatibility.md")
    mblk = mb.group(1)

    pre_sig = X.int(mblk, r'"pre_signature_body_max_bytes":\s*(\d+)', "http_body_and_storage.pre_signature_body_max_bytes")
    max_body = X.int(mblk, r'"max_body_bytes":\s*(\d+)', "http_body_and_storage.max_body_bytes")
    chunk_max = X.int(mblk, r'"chunk_max_bytes":\s*(\d+)', "http_body_and_storage.chunk_max_bytes")
    content_max = X.int(mblk, r'"content_max_bytes":\s*(\d+)', "http_body_and_storage.content_max_bytes")
    events_lp = X.int(mblk, r'"events_long_poll_max_sec":\s*(\d+)', "http_body_and_storage.events_long_poll_max_sec")
    storage_max = X.int(mblk, r'"storage_max_bytes":\s*(\d+)', "http_body_and_storage.storage_max_bytes")

    # 設定キー行（実装計画 PR-02）との突き合わせ
    cfg_pre_sig = X.int(plan_md, r'`pre_signature_body_max_bytes`（(\d+)）', "config.pre_signature_body_max_bytes")
    cfg_chunk_max = X.int(plan_md, r'`limits\.chunk_max_bytes`（(\d+)）', "config.limits.chunk_max_bytes")
    cfg_content_max = X.int(plan_md, r'`limits\.content_max_bytes`（(\d+)）', "config.limits.content_max_bytes")
    cfg_events_lp = X.int(plan_md, r'`api\.events_long_poll_sec`（(\d+), max (\d+)）', "config.api.events_long_poll_sec")
    events_lp_cfg_max = X.int(plan_md, r'`api\.events_long_poll_sec`（(\d+), max (\d+)）', "config.api.events_long_poll_sec.max", group=2)
    cfg_dcr_pending = X.int(plan_md, r'`oauth\.dcr_pending_ttl_sec`（(\d+)）', "config.oauth.dcr_pending_ttl_sec")
    cfg_oauth_at = X.int(plan_md, r'`oauth\.access_token_ttl_sec`（(\d+)）', "config.oauth.access_token_ttl_sec")
    cfg_auth_code = X.int(plan_md, r'`oauth\.auth_code_ttl_sec`（(\d+)）', "config.oauth.auth_code_ttl_sec")
    cfg_code_ttl = X.int(plan_md, r'`oauth\.code_ttl_sec`（(\d+)）', "config.oauth.code_ttl_sec")
    console_at = X.int(plan_md, r'`console\.access_token_ttl_sec`（(\d+), (\d+)\.\.(\d+)）', "config.console.access_token_ttl_sec")
    console_at_min = X.int(plan_md, r'`console\.access_token_ttl_sec`（(\d+), (\d+)\.\.(\d+)）', "config.console.access_token_ttl_sec.min", group=2)
    console_at_max = X.int(plan_md, r'`console\.access_token_ttl_sec`（(\d+), (\d+)\.\.(\d+)）', "config.console.access_token_ttl_sec.max", group=3)
    session_idle = X.int(plan_md, r'`console\.session_idle_ttl_sec`（(\d+)）', "config.console.session_idle_ttl_sec")
    session_max = X.int(plan_md, r'`console\.session_max_ttl_sec`（(\d+), ≤(\d+)）', "config.console.session_max_ttl_sec")
    session_max_cap = X.int(plan_md, r'`console\.session_max_ttl_sec`（(\d+), ≤(\d+)）', "config.console.session_max_ttl_sec.cap", group=2)
    reauth_ttl = X.int(plan_md, r'`console\.reauth_ttl_sec`（(\d+), (\d+)\.\.(\d+)）', "config.console.reauth_ttl_sec")
    reauth_ttl_min = X.int(plan_md, r'`console\.reauth_ttl_sec`（(\d+), (\d+)\.\.(\d+)）', "config.console.reauth_ttl_sec.min", group=2)
    reauth_ttl_max = X.int(plan_md, r'`console\.reauth_ttl_sec`（(\d+), (\d+)\.\.(\d+)）', "config.console.reauth_ttl_sec.max", group=3)

    # 本文側の記載（プロサイズ・キャッシュ上限の裏付け）
    pre_sig_kib = X.int(plan_md, r'署名検証・認証\*\*より前\*\*に読むリクエストボディの上限は `pre_signature_body_max_bytes`（既定 (\d+) KiB、上限 (\d+) MiB）', "body.pre_signature_body_max_bytes_kib")
    pre_sig_mib = X.int(plan_md, r'署名検証・認証\*\*より前\*\*に読むリクエストボディの上限は `pre_signature_body_max_bytes`（既定 (\d+) KiB、上限 (\d+) MiB）', "body.pre_signature_body_max_bytes_mib", group=2)
    chunk_mib, chunk_bytes_doc = X.int(spec_md, r'`chunk_max_bytes` 既定 (\d+) MiB（`(\d+)`）', "spec.chunk_max_bytes_mib"), X.int(spec_md, r'`chunk_max_bytes` 既定 (\d+) MiB（`(\d+)`）', "spec.chunk_max_bytes_bytes", group=2)
    content_gib, content_bytes_doc = X.int(spec_md, r'`content_max_bytes` 既定 (\d+) GiB（`(\d+)`）', "spec.content_max_bytes_gib"), X.int(spec_md, r'`content_max_bytes` 既定 (\d+) GiB（`(\d+)`）', "spec.content_max_bytes_bytes", group=2)
    if pre_sig != cfg_pre_sig or pre_sig != pre_sig_kib * 1024:
        raise SystemExit(f"limits inconsistency: pre_signature_body_max_bytes meta={pre_sig} config={cfg_pre_sig} prose={pre_sig_kib}KiB")
    if chunk_max != cfg_chunk_max or chunk_max != chunk_mib * 1024 * 1024 or chunk_max != chunk_bytes_doc:
        raise SystemExit(f"limits inconsistency: chunk_max_bytes meta={chunk_max} config={cfg_chunk_max} prose={chunk_mib}MiB/{chunk_bytes_doc}")
    if content_max != cfg_content_max or content_max != content_gib * 1024 ** 3 or content_max != content_bytes_doc:
        raise SystemExit(f"limits inconsistency: content_max_bytes meta={content_max} config={cfg_content_max} prose={content_gib}GiB/{content_bytes_doc}")
    if events_lp != cfg_events_lp:
        raise SystemExit(f"limits inconsistency: events_long_poll_max_sec meta={events_lp} config={cfg_events_lp}")
    if pre_sig_mib != 1:
        raise SystemExit(f"limits inconsistency: pre_signature 上限 {pre_sig_mib} MiB")

    dav_body_kib = X.int(oauth_md, r'`PROPFIND` ボディ上限 (\d+) KiB', "dav.propfind_body_kib")
    dav_depth = X.int(oauth_md, r'`PROPFIND Depth: infinity` は `(\d+)`', "dav.propfind_depth_infinity")

    # ---- TTL ----
    auth_code_ttl = X.int(plan_md, r'expires_at\s+INTEGER NOT NULL,\s+-- 短命（既定 (\d+) 秒）', "ttl.oauth_authorization_code_ttl_sec")
    if auth_code_ttl != cfg_auth_code:
        raise SystemExit(f"limits inconsistency: auth_code_ttl plan schema={auth_code_ttl} config={cfg_auth_code}")
    # 8 桁コード TTL の唯一の正本は oauth 文書「有効期限（TTL）: **N 秒（10 分）**」行。
    # （実装計画の設定既定 oauth.code_ttl_sec は別管理のため突き合わせない: 本文だけ変えた回帰テストで追従させる）
    eight_ttl = X.int(oauth_md, r'有効期限（TTL）: \*\*(\d+) 秒（10 分）\*\*', "ttl.oauth_8digit_code_ttl_sec")
    if cfg_code_ttl <= 0:
        raise SystemExit("limits extraction failed: config.oauth.code_ttl_sec must be positive")
    wait_line = next((l for l in oauth_md.splitlines() if "suzume_oauth_wait" in l and "Max-Age" in l), None)
    if wait_line is None:
        raise SystemExit("limits extraction failed: ttl.oauth_wait_cookie_ttl_sec line (suzume_oauth_wait / Max-Age)")
    wait_ttl = X.int(wait_line, r'認可リクエストと 1:1、TTL (\d+) 秒', "ttl.oauth_wait_cookie_ttl_sec")
    wait_max_age = X.int(wait_line, r'`Max-Age=(\d+)`', "ttl.oauth_wait_cookie_max_age")
    if wait_ttl != wait_max_age:
        raise SystemExit(f"limits inconsistency: wait cookie TTL={wait_ttl} Max-Age={wait_max_age}")
    oauth_at = X.int(oauth_md, r'`oauth\.access_token_ttl_sec`（MCP/API/Board 向け）: 既定 `(\d+)` 秒', "ttl.oauth_access_token_ttl_sec")
    if oauth_at != cfg_oauth_at:
        raise SystemExit(f"limits inconsistency: oauth AT TTL oauth doc={oauth_at} config={cfg_oauth_at}")
    cons_at_doc = X.int(oauth_md, r'`console\.access_token_ttl_sec`（`aud=console`）: 既定 `(\d+)` 秒（`(\d+)〜(\d+)` 秒）', "ttl.console_access_token_ttl_sec")
    cons_at_min_doc = X.int(oauth_md, r'`console\.access_token_ttl_sec`（`aud=console`）: 既定 `(\d+)` 秒（`(\d+)〜(\d+)` 秒）', "ttl.console_access_token_ttl_range.min", group=2)
    cons_at_max_doc = X.int(oauth_md, r'`console\.access_token_ttl_sec`（`aud=console`）: 既定 `(\d+)` 秒（`(\d+)〜(\d+)` 秒）', "ttl.console_access_token_ttl_range.max", group=3)
    if (console_at, console_at_min, console_at_max) != (cons_at_doc, cons_at_min_doc, cons_at_max_doc):
        raise SystemExit("limits inconsistency: console.access_token_ttl_sec plan config vs oauth doc")
    idle_doc = X.int(oauth_md, r'`console\.session_idle_ttl_sec`: 既定 `(\d+)` 秒', "ttl.console_session_idle_ttl_sec")
    if idle_doc != session_idle:
        raise SystemExit(f"limits inconsistency: session_idle config={session_idle} doc={idle_doc}")
    max_doc = X.int(oauth_md, r'`console\.session_max_ttl_sec`: 既定 `(\d+)` 秒（上限 (\d+) 日）', "ttl.console_session_max_ttl_sec")
    max_days = X.int(oauth_md, r'`console\.session_max_ttl_sec`: 既定 `(\d+)` 秒（上限 (\d+) 日）', "ttl.console_session_max_ttl_cap_days", group=2)
    if max_doc != session_max or session_max_cap != max_days * 86400:
        raise SystemExit(f"limits inconsistency: session_max config={session_max} doc={max_doc} cap={session_max_cap} days={max_days}")
    reauth_ttl_doc = X.int(spec_md, r'`X-Suzume-Reauth` ヘッダ、既定 TTL (\d+) 秒', "ttl.console_reauth_ttl_sec")
    if reauth_ttl_doc != reauth_ttl or reauth_ttl < reauth_ttl_min or reauth_ttl > reauth_ttl_max:
        raise SystemExit(f"limits inconsistency: reauth_ttl config={reauth_ttl} ({reauth_ttl_min}..{reauth_ttl_max}) spec={reauth_ttl_doc}")
    reauth_reuse = X.int(oauth_md, r'同一 `action_scope` で (\d+) 秒再利用可', "ttl.console_reauth_scope_reuse_sec")
    dcr_pending_h = X.int(oauth_md, r'未承認のまま \*\*(\d+) 時間\*\*（`oauth\.dcr_pending_ttl_sec` 既定 `(\d+)`）', "ttl.oauth_dcr_pending_ttl_sec.hours")
    dcr_pending = X.int(oauth_md, r'未承認のまま \*\*(\d+) 時間\*\*（`oauth\.dcr_pending_ttl_sec` 既定 `(\d+)`）', "ttl.oauth_dcr_pending_ttl_sec", group=2)
    if dcr_pending != dcr_pending_h * 3600 or dcr_pending != cfg_dcr_pending:
        raise SystemExit(f"limits inconsistency: dcr_pending={dcr_pending} hours={dcr_pending_h} config={cfg_dcr_pending}")
    dcr_unused = X.int(oauth_md, r'`oauth_dcr_unused_ttl_sec` 既定 `(\d+)` 秒 = 30 日', "ttl.oauth_dcr_unused_ttl_sec")
    dcr_unused_cfg = X.int(plan_md, r'`oauth_dcr_unused_ttl_sec`（(\d+) = 30 日）', "config.oauth_dcr_unused_ttl_sec")
    if dcr_unused != dcr_unused_cfg or dcr_unused != 30 * 86400:
        raise SystemExit(f"limits inconsistency: dcr_unused oauth={dcr_unused} config={dcr_unused_cfg}")
    idem_h = X.int(arch_md, r'`idempotency_key` TTL \*\*(\d+) 時間\*\*', "ttl.idempotency_key_ttl_sec.hours")
    idempotency_ttl = idem_h * 3600
    X.has(plan_md, "`idempotency_keys`: %d 時間 TTL" % idem_h, "ttl.idempotency_key_ttl_sec.plan_cross_check", literal=True)
    refresh_grace = X.int(oauth_md, r'即失効（(\d+) 秒グレース）', "ttl.refresh_token_reuse_grace_sec")
    rt_tbl = X.str(plan_md, r'`(token_families\.absolute_expires_at)` で絶対上限、スライディング延長なし', "ttl.refresh_token_absolute_limit.table")
    X.has(plan_md, r'絶対上限（スライディング延長なし）', "ttl.refresh_token_absolute_limit.cross_check")
    refresh_absolute = f"{rt_tbl}（スライディング延長なし）"
    kid_grace = X.int(plan_md, r'`kid` 猶予 (\d+) 秒超過は `NP_CRP304`', "ttl.e2ee_previous_kid_grace_sec")
    snp_nonce_window = X.int(errors_md, r'リプレイ監視ウィンドウ（最低 (\d+) 秒）', "ttl.snp_replay_nonce_window_sec")
    if X.int(plan_md, r'`nonces`、(\d+) 秒窓', "ttl.snp_replay_nonce_window_sec.plan_cross_check") != snp_nonce_window:
        raise SystemExit("limits inconsistency: snp replay nonce window errors-draft vs plan")
    pairing_ttl = X.int(plan_md, r'`410 NP_AUT206`、(\d+) 秒）', "ttl.snp_pairing_ttl_sec")
    lease_idle = X.int(plan_md, r'(\d+) 秒アイドルリース', "ttl.node_lease_idle_sec")

    # ---- 8 桁コード ----
    code_line = next((l for l in oauth_md.splitlines() if "文字種:" in l and "桁固定" in l), None)
    if code_line is None:
        raise SystemExit("limits extraction failed: eight_digit_code line (文字種)")
    code_charset = X.str(code_line, r'数字 `([0-9-]+)` の (\d+) 桁固定', "eight_digit_code.charset")
    code_len = X.int(code_line, r'数字 `([0-9-]+)` の (\d+) 桁固定', "eight_digit_code.length", group=2)
    leading_zero = X.has(code_line, r'先頭 `0` を許容', "eight_digit_code.leading_zero_allowed")
    keyspace_exp = X.int(code_line, r'10\^(\d+) = 1 億通り', "eight_digit_code.keyspace_exponent")
    approx_bits = X.str(code_line, r'約 ([\d.]+) bit', "eight_digit_code.approx_bits")
    if keyspace_exp != code_len:
        raise SystemExit(f"limits inconsistency: keyspace exponent={keyspace_exp} length={code_len}")
    keyspace = 10 ** keyspace_exp
    X.has(code_line, r'\*\*CSPRNG で一様生成\*\*', "eight_digit_code.generation")
    hmac_alg = X.str(code_line, r'\*\*(HMAC-SHA-256)（サーバー秘密鍵）', "eight_digit_code.storage_alg")
    X.has(code_line, r'平文は `/authorize` の待機画面に 1 回だけ表示', "eight_digit_code.storage_plaintext")
    X.has(oauth_md, r'単回使用: 決裁', "eight_digit_code.single_use")
    X.has(oauth_md, r'認可リクエスト 1 件につきコード 1 本、コード 1 本につき保留リクエスト 1 件（1:1 バインド）', "eight_digit_code.binding")
    lookup_fail = X.int(oauth_md, r'照会（`lookup`）失敗 (\d+) 回 / (\d+) 分', "eight_digit_code.lookup_failures_per_window")
    lookup_win_min = X.int(oauth_md, r'照会（`lookup`）失敗 (\d+) 回 / (\d+) 分', "eight_digit_code.lookup_window_min", group=2)
    lookup_window = lookup_win_min * 60
    lock_unit = X.str(oauth_md, r'ロックアウト単位は `(\(admin_principal_id, IP\))`', "eight_digit_code.lock_unit")
    lock_err_code = X.str(oauth_md, r'でロックし \*\*`(\d+ CO_AUT501)`\*\*（`Retry-After` 付与）', "eight_digit_code.lockout_error")
    backoff_start = X.int(oauth_md, r'段階バックオフ（(\d+) 秒 → 倍増 → 上限 (\d+) 分）', "eight_digit_code.backoff_start_sec")
    backoff_cap_min = X.int(oauth_md, r'段階バックオフ（(\d+) 秒 → 倍増 → 上限 (\d+) 分）', "eight_digit_code.backoff_cap_min", group=2)
    X.has(oauth_md, r'\*\*時間経過により自動解除\*\*', "eight_digit_code.backoff_auto_release")
    X.has(oauth_md, r'照会成功で失敗カウンタをリセット', "eight_digit_code.backoff_reset_on_success")
    per_code = X.int(oauth_md, r'同一コードに対する照会失敗が通算 (\d+) 回', "eight_digit_code.per_code_max_failures")
    per_code_code = X.str(oauth_md, r'以後の照会は `(\d+ SV_OAU302)`', "eight_digit_code.per_code_exceeded")
    wait_flags = X.str(wait_line, r'\*\*`(HttpOnly; Secure; SameSite=Lax)`\*\*', "eight_digit_code.wait_cookie.flags")
    wait_path = X.str(wait_line, r'`(Path=/authorize)`', "eight_digit_code.wait_cookie.path")
    poll_endpoint = X.str(oauth_md, r'ポーリングは \*\*`(GET /authorize/status\?request_id=<opaque_id>)`\*\*', "eight_digit_code.poll_endpoint")
    poll_mismatch = X.str(oauth_md, r'Cookie 不一致・不在は `(\d+ SV_OAU301)`', "eight_digit_code.poll_mismatch_error")
    deny_redirect = X.str(oauth_md, r'`denied` なら `redirect_uri\?error=(access_denied)&state=\.\.\.`', "eight_digit_code.approved_redirect_errors.deny_token")
    deny_row = next((l for l in errors_md.splitlines() if l.startswith("| `SV_OAU204`") and "redirect" in l), None)
    if deny_row is None:
        raise SystemExit("limits extraction failed: SV_OAU204 row")
    deny_http = X.int(deny_row, r'\| `SV_OAU204` \| `[A-Z_]+` \| [a-z_]+ \| (\d+) \|', "eight_digit_code.approved_redirect_errors.deny_http")

    # ---- レート制限・ロックアウト ----
    cons_fail_n = X.int(oauth_md, r'`\(principal_id, IP\)` 単位の段階バックオフ（例: (\d+) 回失敗→(\d+) 秒、倍増・上限 (\d+) 分）', "rate_limits.console_auth_failure_lock.failures")
    cons_fail_s = X.int(oauth_md, r'`\(principal_id, IP\)` 単位の段階バックオフ（例: (\d+) 回失敗→(\d+) 秒、倍増・上限 (\d+) 分）', "rate_limits.console_auth_failure_lock.start_sec", group=2)
    cons_fail_cap = X.int(oauth_md, r'`\(principal_id, IP\)` 単位の段階バックオフ（例: (\d+) 回失敗→(\d+) 秒、倍増・上限 (\d+) 分）', "rate_limits.console_auth_failure_lock.cap_min", group=3)
    X.has(oauth_md, r'`\(principal_id, IP\)` 単位の段階バックオフ.*?\*\*時間経過による自動解除\*\*', "rate_limits.console_auth_failure_lock.auto_release")
    co_aut202_http = X.int(errors_md, r'\| `CO_AUT202` \| `[A-Z_]+` \| [a-z_]+ \| (\d+) \|', "rate_limits.console_reauth_required_error")
    dav_axes_a = X.str(oauth_md, r'`(\(IP\))` と `(\(username, IP\))` の両軸レート制限', "rate_limits.webdav_basic_auth_axes.ip")
    dav_axes_b = X.str(oauth_md, r'`(\(IP\))` と `(\(username, IP\))` の両軸レート制限', "rate_limits.webdav_basic_auth_axes.user_ip", group=2)
    live_a = X.int(arch_md, r'(\d+) 視聴セッション＝(\d+) 連続ジョブ', "rate_limits.live_stream_token_bucket.sessions")
    live_b = X.int(arch_md, r'(\d+) 視聴セッション＝(\d+) 連続ジョブ', "rate_limits.live_stream_token_bucket.jobs", group=2)
    X.has(arch_md, r'トークンバケット（ジッター許容、`Retry-After: 0`）', "rate_limits.live_stream_token_bucket.bucket")
    live_err = X.str(plan_md, r'`(\d+ NP_SYS801)`', "rate_limits.live_stream_token_bucket.error")
    dpop_skew = X.int(oauth_md, r'`iat`（±(\d+) 秒）', "rate_limits.dpop_iat_skew_sec")
    sig_skew = X.int(oauth_md, r'`created`（±(\d+) 秒）', "rate_limits.http_signature_created_skew_sec")
    nonce_bytes = X.int(oauth_md, r'`nonce`（(\d+) byte 以上・単発消費）', "rate_limits.http_signature_nonce_min_bytes")

    # ---- FPS ----
    snp_protocol = X.str(mblk, r'"node\.snp":\s*"([^"]+)"', "fps.snp_protocol")
    snp_range = X.str(mblk, r'"node\.snp_range":\s*"([^"]+)"', "fps.snp_range")
    fps_min = X.int(fps_md, r'`live_options\.fps` `(\d+)\.\.(\d+)`, 既定 `(\d+)`', "fps.live_fps_min")
    fps_max = X.int(fps_md, r'`live_options\.fps` `(\d+)\.\.(\d+)`, 既定 `(\d+)`', "fps.live_fps_max_current", group=2)
    fps_default = X.int(fps_md, r'`live_options\.fps` `(\d+)\.\.(\d+)`, 既定 `(\d+)`', "fps.live_fps_default", group=3)
    live_rate = X.int(fps_md, r'`default_limits\.live_rate_limit_per_sec: (\d+)`', "fps.live_rate_limit_per_sec")
    fps_future = X.int(fps_md, r'上限を `(\d+) fps` まで引き上げる', "fps.live_fps_future_max")
    fps_contract_v = X.str(fps_md, r'将来の SNP minor 更新（`(v\d+\.\d+\.\d+)` 予定）', "fps.live_fps_future_contract")
    fps_out_status = X.str(fps_md, r'クランプせず \*\*`(\d+)`（`(SV_REQ102)` / `(MC_TOL101)`）\*\* で拒否', "fps.out_of_range_error.status")
    fps_out_sv = X.str(fps_md, r'クランプせず \*\*`(\d+)`（`(SV_REQ102)` / `(MC_TOL101)`）\*\* で拒否', "fps.out_of_range_error.sv", group=2)
    fps_out_mc = X.str(fps_md, r'クランプせず \*\*`(\d+)`（`(SV_REQ102)` / `(MC_TOL101)`）\*\* で拒否', "fps.out_of_range_error.mc", group=3)
    old_minor = X.int(fps_md, r'旧 Node（`protocol_minor < (\d+)`）', "fps.old_node_clamp.minor")
    old_clamp = X.int(fps_md, r'`min\(requested, (\d+)\)` にクランプして投入', "fps.old_node_clamp.value")
    bed_fps = X.int(fps_md, r'暫定的に最大 `(\d+) fps` を許容', "fps.sMCPHub_testbed.bed_fps")
    prod_fps = X.int(fps_md, r'から `(\d+) fps` 上限に落とす', "fps.sMCPHub_testbed.prod_fps")

    # ---- reauth ----
    reauth_header = X.str(oauth_md, r'`(X-Suzume-Reauth)` ヘッダ', "reauth.header")
    reauth_endpoint = X.str(oauth_md, r'`(POST /console/v0/auth/reauth)`', "reauth.endpoint")
    single_line = next((l for l in oauth_md.splitlines() if "単発消費＋`target_id` バインド必須**:" in l), None)
    if single_line is None:
        raise SystemExit("limits extraction failed: reauth single_use_target_bound line")
    single_scopes = [s for s in re.findall(r'`([a-z_]+\.[a-z_.]+)`', single_line.split("バインド必須**:", 1)[1]) if s != "target_id"]
    reusable_line = next((l for l in oauth_md.splitlines() if "同一 `action_scope` で" in l and "再利用可**:" in l), None)
    if reusable_line is None:
        raise SystemExit("limits extraction failed: reauth scope_reusable line")
    reusable_scopes = re.findall(r'`([a-z_]+\.[a-z_.]+)`', reusable_line.split("再利用可**:", 1)[1])
    if len(single_scopes) != 4 or len(reusable_scopes) != 10 or reusable_line.find(f"で {reauth_reuse} 秒再利用可") < 0:
        raise SystemExit(f"limits extraction failed: reauth scopes single={single_scopes} reusable={len(reusable_scopes)} reuse={reauth_reuse}")
    reauth_bits = X.int(oauth_md, r'短命 `reauth_token`（CSPRNG (\d+) bit・DB はハッシュ保存・`(Cache-Control: no-store)`）', "reauth.reauth_token.bits")
    reauth_cache = X.str(oauth_md, r'短命 `reauth_token`（CSPRNG (\d+) bit・DB はハッシュ保存・`(Cache-Control: no-store)`）', "reauth.reauth_token.cache", group=2)

    # ---- 共有リンク ----
    share_bits = X.str(oauth_md, r'(\d+–\d+) bit CSPRNG トークン', "file_share.token_bits")
    max_hits = X.int(oauth_md, r'既定 `max_hits = (\d+)`', "file_share.max_hits_default")
    hit_window = X.int(oauth_md, r'\*\*(\d+) 秒窓＝1 ヒット\*\*', "file_share.hit_window_sec")
    share_key = X.str(oauth_md, r'`(\(token_hash, IP, UAハッシュ\))` の \*\*(\d+) 秒窓＝1 ヒット\*\*', "file_share.count_layers.window_key")
    share_budget = X.str(oauth_md, r'`(max_total_bytes = file_size × max_hits)`', "file_share.count_layers.budget")
    nc_head = X.str(oauth_md, r'`(HEAD)`・`(\d+)`・`(\d+)`・(エラー応答)は非カウント', "file_share.non_counted.head")
    nc_304 = X.int(oauth_md, r'`(HEAD)`・`(\d+)`・`(\d+)`・(エラー応答)は非カウント', "file_share.non_counted.304", group=2)
    nc_416 = X.int(oauth_md, r'`(HEAD)`・`(\d+)`・`(\d+)`・(エラー応答)は非カウント', "file_share.non_counted.416", group=3)
    nc_err = X.str(oauth_md, r'`(HEAD)`・`(\d+)`・`(\d+)`・(エラー応答)は非カウント', "file_share.non_counted.error", group=4)
    shr_from = X.str(oauth_md, r'外部未認証応答は `(SV_SHR301)`〜`(\d+)`', "file_share.external_error_unification.from")
    shr_to = X.int(oauth_md, r'外部未認証応答は `(SV_SHR301)`〜`(\d+)`', "file_share.external_error_unification.to", group=2)
    shr_404 = X.int(oauth_md, r'すべて \*\*`(\d+) Not Found` かつ同一本文\*\*', "file_share.external_error_unification.404")
    off_code = X.str(oauth_md, r'`(SV_AUT204)`（`FEATURE_DISABLED`, `layer: disabled`, HTTP (\d+)）\*\*', "file_share.feature_off_error.code")
    off_http = X.int(oauth_md, r'`(SV_AUT204)`（`FEATURE_DISABLED`, `layer: disabled`, HTTP (\d+)）\*\*', "file_share.feature_off_error.http", group=2)

    # ---- Console 認証 ----
    X.has(oauth_md, r'^## 2\. Console 認証（完全パスワードレス', "console_auth.passwordless", flags=re.M)
    X.has(oauth_md, r'パスワード認証 API は持たない', "console_auth.passwordless.api")
    webauthn_uv = X.str(oauth_md, r'WebAuthn / Passkey（`(userVerification: "required")`）優先', "console_auth.mfa_priority.webauthn")
    totp_rfc = X.int(oauth_md, r'TOTP（RFC (\d+)・SHA-(\d+)/(\d+) 桁/(\d+) 秒・±(\d+) ステップ', "console_auth.mfa_priority.totp_rfc")
    totp_sha = X.int(oauth_md, r'TOTP（RFC (\d+)・SHA-(\d+)/(\d+) 桁/(\d+) 秒・±(\d+) ステップ', "console_auth.mfa_priority.totp_sha", group=2)
    totp_digits = X.int(oauth_md, r'TOTP（RFC (\d+)・SHA-(\d+)/(\d+) 桁/(\d+) 秒・±(\d+) ステップ', "console_auth.mfa_priority.totp_digits", group=3)
    totp_period = X.int(oauth_md, r'TOTP（RFC (\d+)・SHA-(\d+)/(\d+) 桁/(\d+) 秒・±(\d+) ステップ', "console_auth.mfa_priority.totp_period", group=4)
    totp_step = X.int(oauth_md, r'TOTP（RFC (\d+)・SHA-(\d+)/(\d+) 桁/(\d+) 秒・±(\d+) ステップ', "console_auth.mfa_priority.totp_step", group=5)
    totp_replay = X.str(oauth_md, r'`(used_totp_step)` リプレイ防止', "console_auth.totp_replay_protection")
    dev_alg = X.str(oauth_md, r'`device_key_rfc9421`: \*\*`(ecdsa-p256-sha256)`\*\*（SNP `v0\.2\.0` と同一。raw `r\|\|s` (\d+) byte', "console_auth.device_key_alg_rfc9421.alg")
    dev_alg_bytes = X.int(oauth_md, r'`device_key_rfc9421`: \*\*`(ecdsa-p256-sha256)`\*\*（SNP `v0\.2\.0` と同一。raw `r\|\|s` (\d+) byte', "console_auth.device_key_alg_rfc9421.bytes", group=2)
    dpop_alg = X.str(oauth_md, r'`DPoP`（RFC 9449）: \*\*`(ES256)`\*\*', "console_auth.device_key_alg_dpop")
    rfc9421_tag = X.str(oauth_md, r'\*\*`tag: "(suzume-console)"`\*\*', "console_auth.rfc9421_tag")
    nonce_hdr = X.str(oauth_md, r'`(DPoP-Nonce)`（`401 CO_AUT208` / `SV_OAU208`', "console_auth.dpop_nonce_headers.0")
    rec_cmd = X.str(oauth_md, r'ローカル `(suzumectl admin recover --principal <id>)` で復旧', "console_auth.recovery.cmd")
    rec_scope = X.str(oauth_md, r'`(suzumemcp)` OS ユーザー／root 限定', "console_auth.recovery.os_user")
    X.has(oauth_md, r'\*\*使い捨てリカバリコードは不要\*\*', "console_auth.recovery_codes")
    last_admin_code = X.str(oauth_md, r'削除/停止は `(CO_RES402)`（(\d+)）で拒否', "console_auth.last_admin_protected_error.code")
    last_admin_http = X.int(oauth_md, r'削除/停止は `(CO_RES402)`（(\d+)）で拒否', "console_auth.last_admin_protected_error.http", group=2)

    # ---- ローカル CLI ----
    cli_line = next((l for l in oauth_md.splitlines() if "Unix ドメインソケット" in l and "console.sock" in l), None)
    if cli_line is None:
        raise SystemExit("limits extraction failed: local_cli line")
    cli_socket = X.str(cli_line, r'\*\*Unix ドメインソケット `(/run/suzumemcp/console\.sock)`', "local_cli.socket")
    cli_mode = X.str(cli_line, r'（mode `(\d+)`、owner = Server サービス OS ユーザー `suzumemcp`', "local_cli.socket_mode")
    cli_owner = X.str(cli_line, r'owner = Server サービス OS ユーザー `(suzumemcp)`', "local_cli.socket_owner")
    cli_ops = re.findall(r'`suzumectl ([^`]+)`', cli_line)
    if len(cli_ops) != 3:
        raise SystemExit(f"limits extraction failed: local_cli.operations {cli_ops}")
    X.count += 3
    peer_line = next((l for l in oauth_md.splitlines() if "SO_PEERCRED" in l and "EPERM" in l), None)
    if peer_line is None:
        raise SystemExit("limits extraction failed: local_cli.peer_check line")
    peer_user = X.str(peer_line, r'サービス OS ユーザー（`(suzumemcp)`）と root 以外は `(EPERM)` で拒否', "local_cli.peer_check.user")
    peer_err = X.str(peer_line, r'サービス OS ユーザー（`(suzumemcp)`）と root 以外は `(EPERM)` で拒否', "local_cli.peer_check.err", group=2)
    dir_line = next((l for l in oauth_md.splitlines() if "ソケット設置ディレクトリ" in l), None)
    if dir_line is None:
        raise SystemExit("limits extraction failed: local_cli.socket_dir line")
    cli_dir = X.str(dir_line, r'`(/run/suzumemcp)` は `(0750 suzumemcp:suzumemcp)`', "local_cli.socket_dir.path")
    cli_dir_perm = X.str(dir_line, r'`(/run/suzumemcp)` は `(0750 suzumemcp:suzumemcp)`', "local_cli.socket_dir.perm", group=2)
    X.has(dir_line, r'TCP リッスンはしない', "local_cli.tcp_listen")

    # ---- SNP ----
    snp_repo = X.str(compat_md, r'`(SuzumeMCP/suzume-node-protocol)`', "snp.contract.repo")
    snp_ver = X.str(fps_md, r'`SuzumeMCP/suzume-node-protocol` `(v0\.2\.0)`', "snp.contract.version")
    snp_sig_alg = X.str(plan_md, r'RFC 9421 `(ecdsa-p256-sha256)`（raw', "snp.signature_alg")
    e2ee_suite = X.str(plan_md, r'`e2ee_suites` 識別子名は `(hpke-base-p256-hkdf-sha256-aes-256-gcm)`', "snp.e2ee_suites.0")
    e2ee_kem = X.str(plan_md, r'`(DHKEM\(P-256, HKDF-SHA256\))`＋`(HKDF-SHA256)`＋`(AES-256-GCM)` の base mode', "snp.e2ee_components.kem")
    e2ee_kdf = X.str(plan_md, r'`(DHKEM\(P-256, HKDF-SHA256\))`＋`(HKDF-SHA256)`＋`(AES-256-GCM)` の base mode', "snp.e2ee_components.kdf", group=2)
    e2ee_aead = X.str(plan_md, r'`(DHKEM\(P-256, HKDF-SHA256\))`＋`(HKDF-SHA256)`＋`(AES-256-GCM)` の base mode', "snp.e2ee_components.aead", group=3)
    e2ee_p0 = X.str(plan_md, r'`(off)`/`(prefer)`/`(require)` × Node 側能力', "snp.e2ee_policy_values.0")
    e2ee_p1 = X.str(plan_md, r'`(off)`/`(prefer)`/`(require)` × Node 側能力', "snp.e2ee_policy_values.1", group=2)
    e2ee_p2 = X.str(plan_md, r'`(off)`/`(prefer)`/`(require)` × Node 側能力', "snp.e2ee_policy_values.2", group=3)
    bundle_accept = X.str(arch_md, r'`(ProtocolMajor == 0 && ProtocolMinor >= 2)` 許容', "snp.bundle_protocol_accept")
    ops_mapped = X.int(spec_md, r'`std\.\*` 全 (\d+) 操作写像', "snp.ops_mapped")

    # ---- 文書横断の数値整合チェック（複数文書に登場する主要 TTL / 上限の全出現箇所を突き合わせる）----
    cd = verify_cross_doc(
        {"errors": errors_md, "compat": compat_md, "oauth": oauth_md, "plan": plan_md,
         "spec": spec_md, "arch": arch_md, "fps": fps_md},
        profile_schema,
        {
            "oauth_8digit_code_ttl_sec": eight_ttl,
            "oauth_wait_cookie_ttl_sec": wait_ttl,
            "lookup_failures_per_window": lookup_fail,
            "lookup_window_sec": lookup_window,
            "backoff_start_sec": backoff_start,
            "backoff_cap_sec": backoff_cap_min * 60,
            "per_code_max_failures": per_code,
            "chunk_max_bytes": chunk_max,
            "content_max_bytes": content_max,
            "storage_max_bytes": storage_max,
            "pre_signature_body_max_bytes": pre_sig,
            "events_long_poll_max_sec": events_lp,
            "events_long_poll_config_max_sec": events_lp_cfg_max,
            "oauth_access_token_ttl_sec": oauth_at,
            "console_access_token_ttl_sec": console_at,
            "console_access_token_ttl_min": console_at_min,
            "console_access_token_ttl_max": console_at_max,
            "console_session_idle_ttl_sec": session_idle,
            "console_session_max_ttl_sec": session_max,
            "console_session_max_ttl_cap_sec": session_max_cap,
            "console_reauth_ttl_sec": reauth_ttl,
            "console_reauth_ttl_min": reauth_ttl_min,
            "console_reauth_ttl_max": reauth_ttl_max,
            "console_reauth_scope_reuse_sec": reauth_reuse,
            "oauth_dcr_pending_ttl_sec": dcr_pending,
            "oauth_dcr_unused_ttl_sec": dcr_unused,
            "oauth_authorization_code_ttl_sec": auth_code_ttl,
            "snp_pairing_ttl_sec": pairing_ttl,
            "e2ee_previous_kid_grace_sec": kid_grace,
            "idempotency_key_ttl_sec": idempotency_ttl,
            "file_share_max_hits_default": max_hits,
            "file_share_hit_window_sec": hit_window,
            "snp_replay_nonce_window_sec": snp_nonce_window,
        },
    )

    limits = {
        "schema": "suzumemcp.limits-and-ttls/1",
        "source": "after/ の各正本ドキュメント（全値は本文の該当行から正規表現で厳密抽出。1 件でも抽出できなければ build_structured.py は exit 1）",
        "http_body_and_storage": {
            "pre_signature_body_max_bytes": pre_sig,
            "pre_signature_body_max_bytes_note": f"既定 {pre_sig_kib} KiB（上限 {pre_sig_mib} MiB）。署名検証・認証より前に適用",
            "max_body_bytes": max_body,
            "chunk_max_bytes": chunk_max,
            "content_max_bytes": content_max,
            "storage_max_bytes": storage_max,
            "events_long_poll_max_sec": events_lp,
            "events_long_poll_config_max_sec": events_lp_cfg_max,
            "dav_propfind_body_max_bytes": dav_body_kib * 1024,
            "dav_propfind_depth_infinity": dav_depth,
        },
        "meta_limits_example": meta["limits"],
        "ttls_sec": {
            "oauth_authorization_code_ttl_sec": auth_code_ttl,
            "oauth_8digit_code_ttl_sec": eight_ttl,
            "oauth_wait_cookie_ttl_sec": wait_ttl,
            "oauth_access_token_ttl_sec": oauth_at,
            "console_access_token_ttl_sec": console_at,
            "console_access_token_ttl_range_sec": [console_at_min, console_at_max],
            "console_session_idle_ttl_sec": session_idle,
            "console_session_max_ttl_sec": session_max,
            "console_session_max_ttl_cap_sec": session_max_cap,
            "console_reauth_ttl_sec": reauth_ttl,
            "console_reauth_ttl_range_sec": [reauth_ttl_min, reauth_ttl_max],
            "console_reauth_scope_reuse_sec": reauth_reuse,
            "oauth_dcr_pending_ttl_sec": dcr_pending,
            "oauth_dcr_unused_ttl_sec": dcr_unused,
            "idempotency_key_ttl_sec": idempotency_ttl,
            "refresh_token_reuse_grace_sec": refresh_grace,
            "refresh_token_absolute_limit": refresh_absolute,
            "e2ee_previous_kid_grace_sec": kid_grace,
            "snp_replay_nonce_window_sec": snp_nonce_window,
            "snp_pairing_ttl_sec": pairing_ttl,
            "node_lease_idle_sec": lease_idle,
        },
        "eight_digit_code": {
            "length": code_len,
            "charset": code_charset,
            "leading_zero_allowed": bool(leading_zero),
            "keyspace": keyspace,
            "approx_bits": float(approx_bits),
            "generation": "CSPRNG 一様",
            "storage": f"{hmac_alg}（サーバー秘密鍵）。平文は /authorize 待機画面に 1 回だけ表示",
            "ttl_sec": eight_ttl,
            "single_use": True,
            "binding": "認可リクエスト 1 件 : コード 1 本 : 保留リクエスト 1 件（1:1）",
            "lookup_failures_per_window": lookup_fail,
            "lookup_window_sec": lookup_window,
            "lock_unit": lock_unit,
            "lockout_error": f"{lock_err_code} (Retry-After 付き)",
            "backoff": f"{backoff_start} 秒 → 倍増 → 上限 {backoff_cap_min * 60} 秒（{backoff_cap_min} 分）・時間経過で自動解除・成功でリセット",
            "per_code_max_failures": per_code,
            "per_code_exceeded": f"コード失効 → 以後 {per_code_code}",
            "wait_cookie": {"name": "suzume_oauth_wait", "flags": wait_flags, "path": wait_path.lstrip("Path="), "ttl_sec": wait_ttl},
            "poll_endpoint": poll_endpoint,
            "poll_mismatch_error": poll_mismatch,
            "approved_redirect_errors": {"deny": f"SV_OAU204 ({deny_http} {deny_redirect})"},
        },
        "rate_limits_and_lockouts": {
            "console_auth_failure_lock": f"(principal_id, IP) 段階バックオフ（{cons_fail_n} 回失敗→{cons_fail_s} 秒、倍増・上限 {cons_fail_cap} 分・自動解除）",
            "console_reauth_required_error": f"{co_aut202_http} CO_AUT202",
            "code_lookup_lock": f"{lock_unit} {lookup_fail} 回/{lookup_win_min} 分、{backoff_start} 秒→倍増→上限 {backoff_cap_min} 分、自動解除",
            "webdav_basic_auth_axes": [dav_axes_a, dav_axes_b],
            "live_stream_token_bucket": f"{live_a} 視聴セッション = {live_b} 連続ジョブ、fps トークンバケット（ジッター許容、Retry-After: 0、超過は {live_err}）",
            "dpop_iat_skew_sec": dpop_skew,
            "http_signature_created_skew_sec": sig_skew,
            "http_signature_nonce_min_bytes": nonce_bytes,
            "snp_replay_window_min_sec": snp_nonce_window,
        },
        "fps": {
            "snp_protocol": snp_protocol,
            "snp_range": snp_range,
            "live_fps_min": fps_min,
            "live_fps_max_current": fps_max,
            "live_fps_default": fps_default,
            "live_fps_future_max": fps_future,
            "live_fps_future_contract": f"{fps_contract_v}（予定）",
            "live_rate_limit_per_sec": live_rate,
            "out_of_range_error": f"{fps_out_status} {fps_out_sv} / {fps_out_mc}（クランプせず拒否）",
            "old_node_clamp": f"Server → 旧 Node（protocol_minor < {old_minor}）は min(requested, {old_clamp}) にクランプ",
            "sMCPHub_testbed": f"暫定テストベッドのみ {bed_fps} fps 許容（本実装は {prod_fps} fps）",
        },
        "reauth": {
            "header": reauth_header,
            "endpoint": reauth_endpoint,
            "ttl_sec": reauth_ttl,
            "ttl_range_sec": [reauth_ttl_min, reauth_ttl_max],
            "single_use_target_bound": single_scopes,
            "scope_reusable_300s": reusable_scopes,
            "reauth_token": f"CSPRNG {reauth_bits} bit・DB はハッシュ保存・{reauth_cache}",
        },
        "file_share": {
            "token_bits": share_bits,
            "max_hits_default": max_hits,
            "hit_window_sec": hit_window,
            "count_layers": [f"{share_key} {hit_window} 秒窓 = 1 ヒット", f"総バイト予算 {share_budget}"],
            "non_counted": [nc_head, str(nc_304), str(nc_416), nc_err],
            "external_error_unification": f"{shr_from}..{shr_to} すべて {shr_404} 同一本文",
            "feature_off_error": f"{off_http} {off_code}",
        },
        "console_auth": {
            "passwordless": True,
            "mfa_priority": [f"WebAuthn / Passkey ({webauthn_uv.replace(chr(34), '')})", f"TOTP (RFC {totp_rfc}, SHA-{totp_sha}/{totp_digits} 桁/{totp_period} 秒, ±{totp_step} step)"],
            "totp_replay_protection": totp_replay,
            "device_key_alg_rfc9421": f"{dev_alg} (raw r||s {dev_alg_bytes} byte)",
            "device_key_alg_dpop": dpop_alg,
            "rfc9421_tag": rfc9421_tag,
            "dpop_nonce_headers": [nonce_hdr],
            "recovery": f"{rec_cmd}（サーバー SSH・{rec_scope} OS ユーザー/root 限定）",
            "recovery_codes": False,
            "last_admin_protected_error": f"{last_admin_http} {last_admin_code}",
        },
        "local_cli": {
            "socket": cli_socket,
            "socket_mode": cli_mode,
            "socket_owner": cli_owner,
            "socket_dir": f"{cli_dir} ({cli_dir_perm})",
            "peer_check": f"SO_PEERCRED uid == {peer_user} (or root), else {peer_err}",
            "tcp_listen": False,
            "operations": cli_ops,
        },
        "snp": {
            "contract": f"{snp_repo} {snp_ver}",
            "signature_alg": snp_sig_alg,
            "e2ee_suites": [e2ee_suite],
            "e2ee_components": f"{e2ee_kem} + {e2ee_kdf} + {e2ee_aead} (RFC 9180 base mode)",
            "e2ee_policy_values": [e2ee_p0, e2ee_p1, e2ee_p2],
            "bundle_protocol_accept": bundle_accept,
            "ops_mapped": ops_mapped,
        },
        "limits_consistency_checks": {
            "extraction_mode": "strict_regex_from_after_docs",
            "extracted_fields": X.count,
            "cross_doc_mode": "all_occurrences_must_match",
            "cross_doc_facts": cd["facts"],
            "cross_doc_occurrences": cd["occurrences"],
            "cross_doc_fact_ids": cd["fact_ids"],
        },
    }
    dump(HERE / "limits-and-ttls.json", limits)

    print("errors:", len(entries), counts)
    print("profiles:", sorted(p.name for p in PROFILES_DIR.glob("*.json")))
    print("meta keys:", list(meta.keys()))
    print("events types:", len(events["types"]), "kinds:", len(CHANGE_KINDS))
    print("reauth scopes:", len(single_scopes), len(reusable_scopes))


if __name__ == "__main__":
    main()
