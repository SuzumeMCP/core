#!/usr/bin/env python3
"""SuzumeMCP 正本の外出し仕様 3 ファイルを決定的に生成する。

入力（すべてリポジトリ内）:
  - internal/entry/console/*.go, internal/entry/api/api.go
      登録ルート（HandleFunc）とハンドラ実装（リクエストボディ・クエリ・戻り値）
  - internal/entry/mcp/testdata/tools_list_ai_enabled.golden.json
      MCP tools/list golden（全 59 ツール = 標準 55 + オプション ai_* 4）
  - docs/suzumemcp-spec-v0.1.md
      §2.4（Console ルート表の分類・役割）と §2.5（API ルート表）
  - docs/structured/events.json
      SSE / events のイベント型定義
  - docs/structured/meta.example.json
      GET /api/v0/meta の例（スキーマ生成に使用）

出力:
  - docs/openapi-console.yaml   Console API（OpenAPI 3.1）＋ SSE イベント定義
  - docs/openapi-api.yaml       /api/v0 最小分（OpenAPI 3.1）
  - docs/mcp-profile.md         MCP Profile のツールスキーマ＋呼び出し規約

Python 標準ライブラリのみ。使い方:
  python3 docs/gen-spec-exports.py          # 生成（3 ファイルを書き換える）
  python3 docs/gen-spec-exports.py --check  # 生成内容と現物の一致を確認（差分があれば exit 1）
"""
import glob
import json
import os
import re
import sys

DOCS = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(DOCS)


def read_text(rel):
    with open(os.path.join(ROOT, rel), encoding="utf-8") as f:
        return f.read()


def read_json(rel):
    return json.loads(read_text(rel))


# ---------------------------------------------------------------------------
# 小さな決定的 YAML エミッタ（標準ライブラリのみ。文字列は JSON のダブルクォート表記）
# ---------------------------------------------------------------------------

_IDENT = re.compile(r"^[A-Za-z_][A-Za-z0-9_.-]*$")


def _key(k):
    return k if _IDENT.match(k) else json.dumps(k, ensure_ascii=False)


def _scalar(v):
    if v is None:
        return "null"
    if v is True:
        return "true"
    if v is False:
        return "false"
    if isinstance(v, (int, float)):
        return str(v)
    return json.dumps(str(v), ensure_ascii=False)


def _emit(obj, indent):
    sp = "  " * indent
    lines = []
    if isinstance(obj, dict):
        if not obj:
            return [sp + "{}"]
        for k, v in obj.items():
            if isinstance(v, dict) and v:
                lines.append(sp + _key(k) + ":")
                lines.extend(_emit(v, indent + 1))
            elif isinstance(v, list) and v:
                lines.append(sp + _key(k) + ":")
                lines.extend(_emit(v, indent + 1))
            elif isinstance(v, dict):
                lines.append(sp + _key(k) + ": {}")
            elif isinstance(v, list):
                lines.append(sp + _key(k) + ": []")
            else:
                lines.append(sp + _key(k) + ": " + _scalar(v))
        return lines
    if isinstance(obj, list):
        for item in obj:
            if isinstance(item, dict) and item:
                sub = _emit(item, indent + 1)
                lines.append(sp + "- " + sub[0].lstrip())
                lines.extend(sub[1:])
            elif isinstance(item, list) and item:
                lines.append(sp + "-")
                lines.extend(_emit(item, indent + 1))
            else:
                lines.append(sp + "- " + _scalar(item))
        return lines
    return [sp + _scalar(obj)]


def to_yaml(obj, header_comment):
    return header_comment + "\n".join(_emit(obj, 0)) + "\n"


# ---------------------------------------------------------------------------
# Go ソースからのルート・ハンドラ情報抽出
# ---------------------------------------------------------------------------


def go_sources(go_dir):
    srcs = []
    for p in sorted(glob.glob(os.path.join(ROOT, go_dir, "*.go"))):
        if p.endswith("_test.go"):
            continue
        with open(p, encoding="utf-8") as f:
            srcs.append(f.read())
    return "\n".join(srcs)


def go_handlers(src):
    funcs = {}
    pat = re.compile(r"func \(h \*handler\) (\w+)\([^\n]*\)\s*(?:func\([^)]*\))?\s*\{")
    for m in pat.finditer(src):
        i = m.end()
        depth = 1
        while i < len(src) and depth > 0:
            c = src[i]
            if c == "{":
                depth += 1
            elif c == "}":
                depth -= 1
            i += 1
        funcs[m.group(1)] = src[m.end():i]
    return funcs


def go_routes(go_dir, register_rel, prefix):
    src = go_sources(go_dir)
    consts = {}
    for name, val in re.findall(r'\b(Path\w+)\s*=\s*"([^"]+)"', src):
        if val.startswith(prefix):
            consts[name] = val
    reg = read_text(register_rel)
    routes = []
    pat = re.compile(r"r\.HandleFunc\(http\.Method(\w+),\s*(\w+),\s*h\.(?:withSession\(h\.)?(\w+)\)?\)")
    for m in pat.finditer(reg):
        method = m.group(1).upper()
        path = consts[m.group(2)]
        routes.append((method, path, m.group(3)))
    return routes, go_handlers(src)


def body_info(body):
    """(has_body, required) をハンドラ本文から判定する。"""
    if not body:
        return False, False
    if "readJSONBody(w, r, false)" in body:
        return True, True
    if "readJSONBody(w, r, true)" in body:
        return True, False
    if "readBody(w, r)" in body or "readBody(" in body:
        optional = "len(body) > 0" in body and "decodeJSON" in body
        return True, not optional
    if "json.NewDecoder" in body:
        return True, True
    return False, False


def query_params(body):
    names = set()
    for pat in (r'Query\(\)\.Get\("(\w+)"\)', r'\bq\.Get\("(\w+)"\)', r'\bq\["(\w+)"\]',
                r'queryBool\(r,\s*"(\w+)"\)'):
        for m in re.findall(pat, body or ""):
            names.add(m)
    return names


# ---------------------------------------------------------------------------
# 正本 §2.4 / §2.5 のルート表パース
# ---------------------------------------------------------------------------


def parse_console_spec(md):
    sec = md.split("### 2.4", 1)[1].split("### 2.5", 1)[0]
    out = []
    for line in sec.splitlines():
        if not line.startswith("|"):
            continue
        cells = [c.strip() for c in line.strip().strip("|").split("|")]
        if len(cells) != 4 or set(cells[0]) <= set("-: "):
            continue
        if not cells[2].startswith("`/console"):
            continue
        path = cells[2].strip("`")
        for meth in [x for x in re.split(r"\s*/\s*", cells[1]) if re.fullmatch(r"[A-Z]+", x)]:
            out.append((meth, path, cells[0], cells[3]))
    return out


def parse_api_spec(md):
    sec = md.split("### 2.5", 1)[1].split("### 2.6", 1)[0]
    out = []
    for line in sec.splitlines():
        if not line.startswith("|"):
            continue
        cells = [c.strip() for c in line.strip().strip("|").split("|")]
        if len(cells) != 4 or set(cells[0]) <= set("-: "):
            continue
        if cells[0] in ("Method",) or not cells[1].startswith("`/api/"):
            continue
        path = cells[1].strip("`")
        for meth in [x for x in re.split(r"\s*/\s*", cells[0]) if re.fullmatch(r"[A-Z]+", x)]:
            out.append((meth, path, "API", cells[3]))
    return out


# ---------------------------------------------------------------------------
# 共通のスキーマ部品
# ---------------------------------------------------------------------------

ERROR_SCHEMA = {
    "type": "object",
    "required": ["code", "name", "http_status", "retryable"],
    "properties": {
        "code": {"type": "string", "description": "エラーコード（例: SV_REQ101。全 146 件は docs/suzumemcp-errors-draft.md）"},
        "name": {"type": "string", "description": "機械可読な NAME（例: REQUEST_INVALID）"},
        "layer": {"type": "string", "enum": ["disabled", "stop", "grant", "guardrail", "sign", "approval", "rate_limit", "quota_node", "quota_server", "protocol"]},
        "http_status": {"type": "integer", "description": "HTTP ステータス"},
        "retryable": {"type": "boolean"},
        "detail": {"type": "string"},
        "location": {"type": "string"},
        "server_time": {"type": "string", "format": "date-time"},
        "last_seq": {"type": "integer"},
    },
}

JSON_OBJECT = {"type": "object", "additionalProperties": True}

ERROR_RESPONSE = {
    "description": "共通エラー JSON（code / name / layer / http_status / retryable / detail? / location?）。エラーコード一覧は docs/structured/errors.json と docs/suzumemcp-errors-draft.md。",
    "headers": {
        "WWW-Authenticate": {"description": "401/403 のとき resource_metadata 付きで返る（RFC 6750）", "schema": {"type": "string"}},
        "Retry-After": {"description": "429 CO_AUT501・NP_SYS801 等のとき", "schema": {"type": "integer"}},
    },
    "content": {"application/json": {"schema": {"$ref": "#/components/schemas/Error"}}},
}

OAUTH_LOOKUP_SCHEMA = {
    "type": "object",
    "required": ["request_id", "client_id", "client_name", "redirect_uri", "redirect_host", "resource",
                 "registration_method", "scope", "scopes", "created_at", "expires_at", "remaining_sec", "phishing_warning"],
    "properties": {
        "request_id": {"type": "string"},
        "client_id": {"type": "string"},
        "client_name": {"type": "string"},
        "redirect_uri": {"type": "string"},
        "redirect_host": {"type": "string"},
        "resource": {"type": "string", "enum": ["mcp", "api", "board", "console"]},
        "registration_method": {"type": "string", "enum": ["pre_registered", "dcr", "cimd"]},
        "scope": {"type": "string"},
        "scopes": {"type": "array", "items": {"type": "string"}},
        "created_at": {"type": "integer"},
        "expires_at": {"type": "integer"},
        "remaining_sec": {"type": "integer"},
        "phishing_warning": {"$ref": "#/components/schemas/PhishingWarning"},
    },
}

PHISHING_WARNING_SCHEMA = {
    "type": "object",
    "required": ["level", "reasons", "message_ja"],
    "properties": {
        "level": {"type": "string", "enum": ["none", "caution", "danger"]},
        "reasons": {"type": "array", "items": {"type": "string"}},
        "message_ja": {"type": "string"},
    },
}

DCR_CLIENT_VIEW_SCHEMA = {
    "type": "object",
    "required": ["client_id", "client_name", "redirect_uris", "redirect_hosts", "grant_types", "scope",
                 "token_endpoint_auth_method", "registration_method", "registration_status", "created_at",
                 "expires_at", "remaining_sec", "phishing_warning"],
    "properties": {
        "client_id": {"type": "string"},
        "client_name": {"type": "string"},
        "client_uri": {"type": "string"},
        "redirect_uris": {"type": "array", "items": {"type": "string"}},
        "redirect_hosts": {"type": "array", "items": {"type": "string"}},
        "grant_types": {"type": "array", "items": {"type": "string"}},
        "response_types": {"type": "array", "items": {"type": "string"}},
        "scope": {"type": "string"},
        "token_endpoint_auth_method": {"type": "string"},
        "registration_method": {"type": "string", "enum": ["dcr"]},
        "registration_status": {"type": "string", "enum": ["pending_approval", "approved", "denied"]},
        "created_at": {"type": "integer"},
        "expires_at": {"type": "integer"},
        "remaining_sec": {"type": "integer"},
        "phishing_warning": {"$ref": "#/components/schemas/PhishingWarning"},
        "metadata": {"type": "object", "additionalProperties": True},
        "approved_at": {"type": "integer"},
        "approved_by": {"type": "string"},
    },
}

TOKEN_VIEW_SCHEMA = {
    "type": "object",
    "required": ["id", "token_type", "principal_id", "audience", "scope", "issued_at", "expires_at", "active"],
    "properties": {
        "id": {"type": "string"},
        "token_type": {"type": "string", "enum": ["access", "refresh", "static_bearer"]},
        "family_id": {"type": "string"},
        "client_id": {"type": "string"},
        "principal_id": {"type": "string"},
        "audience": {"type": "string", "enum": ["mcp", "api", "board", "console", "dav"]},
        "scope": {"type": "string"},
        "cnf_jkt": {"type": "string"},
        "issued_at": {"type": "integer"},
        "expires_at": {"type": "integer"},
        "used_at": {"type": "integer"},
        "revoked_at": {"type": "integer"},
        "revoked_reason": {"type": "string"},
        "label": {"type": "string"},
        "active": {"type": "boolean"},
    },
}

CONSOLE_SCHEMAS = {
    "Error": ERROR_SCHEMA,
    "JsonObject": JSON_OBJECT,
    "LoginRequest": {
        "type": "object",
        "required": ["method"],
        "properties": {
            "method": {"type": "string", "enum": ["webauthn", "totp", "device_key_dpop", "device_key_rfc9421"],
                       "description": "パスワードは存在しない。端末鍵は DPoP / RFC 9421 ヘッダでもログインできる"},
            "principal": {"type": "string", "description": "WebAuthn 開始・TOTP で使う principal（省略時はサーバー設定の管理者）"},
            "code": {"type": "string", "description": "TOTP 6 桁コード（method=totp）"},
            "challenge_id": {"type": "string", "description": "method=webauthn の完了時"},
            "credential": {"type": "object", "additionalProperties": True, "description": "WebAuthn アサーション"},
        },
    },
    "PrincipalView": {
        "type": "object",
        "required": ["id", "name", "kind", "is_console_admin"],
        "properties": {
            "id": {"type": "string"}, "name": {"type": "string"}, "display_name": {"type": "string"},
            "kind": {"type": "string", "enum": ["owner", "ai", "node"]}, "is_console_admin": {"type": "boolean"},
        },
    },
    "SessionView": {
        "type": "object",
        "required": ["id", "auth_method", "created_at", "last_seen_at", "idle_expires_at", "max_expires_at"],
        "properties": {
            "id": {"type": "string"},
            "auth_method": {"type": "string", "enum": ["cookie_webauthn", "cookie_totp", "device_key_dpop", "device_key_rfc9421"]},
            "created_at": {"type": "integer"}, "last_seen_at": {"type": "integer"},
            "idle_expires_at": {"type": "integer"}, "max_expires_at": {"type": "integer"},
        },
    },
    "LoginResult": {
        "type": "object",
        "required": ["principal", "session", "csrf_token", "methods", "preferred"],
        "properties": {
            "principal": {"$ref": "#/components/schemas/PrincipalView"},
            "session": {"$ref": "#/components/schemas/SessionView"},
            "csrf_token": {"type": "string", "description": "不安全メソッドで X-Suzume-CSRF に載せる"},
            "methods": {"type": "array", "items": {"type": "string"}},
            "preferred": {"type": "string"},
        },
    },
    "ReauthRequest": {
        "type": "object",
        "required": ["action_scope", "mfa_proof"],
        "properties": {
            "action_scope": {"type": "string", "enum": [
                "oauth.decide", "keys.manage", "stops.release", "admin.credential.manage",
                "grants.write", "guardrails.write", "settings.write", "features.write", "mcp_aliases.write",
                "manifest.approve", "files.force_delete", "nodes.revoke", "principals.wake", "screenshots.delete"]},
            "target_id": {"type": "string", "maxLength": 256,
                          "description": "単発スコープでは必須。keys.manage=新規登録は \"new\"、admin.credential.manage は credential の {id}、oauth.decide は request_id / client_id、stops.release は stop の {id}"},
            "challenge_id": {"type": "string"},
            "mfa_proof": {
                "type": "object",
                "required": ["method"],
                "properties": {
                    "method": {"type": "string", "enum": ["totp", "webauthn"]},
                    "code": {"type": "string"},
                    "challenge_id": {"type": "string"},
                    "credential": {"type": "object", "additionalProperties": True},
                },
            },
        },
    },
    "ReauthResult": {
        "type": "object",
        "required": ["reauth_token", "action_scope", "mode", "expires_at", "ttl_sec"],
        "properties": {
            "reauth_token": {"type": "string", "description": "X-Suzume-Reauth に載せる短命トークン"},
            "action_scope": {"type": "string"}, "target_id": {"type": "string"},
            "mode": {"type": "string", "enum": ["single_use", "scope_reusable"]},
            "expires_at": {"type": "integer"}, "ttl_sec": {"type": "integer"},
        },
    },
    "MeResult": {
        "type": "object",
        "required": ["principal", "session", "credentials", "methods", "preferred"],
        "properties": {
            "principal": {"$ref": "#/components/schemas/PrincipalView"},
            "session": {"$ref": "#/components/schemas/SessionView"},
            "credentials": {"$ref": "#/components/schemas/CredentialList"},
            "methods": {"type": "array", "items": {"type": "string"}},
            "preferred": {"type": "string"},
        },
    },
    "DeviceKeyRegisterRequest": {
        "type": "object",
        "required": ["alg", "public_key"],
        "additionalProperties": False,
        "properties": {
            "label": {"type": "string", "description": "端末鍵の識別名（任意）"},
            "alg": {"type": "string", "enum": ["ecdsa-p256-sha256", "ES256"],
                    "description": "排他: ES256=DPoP 専用、ecdsa-p256-sha256=RFC 9421 専用"},
            "public_key": {"type": "string",
                           "description": "base64 standard（パディング付き）の SPKI DER（P-256 のみ）"},
        },
    },
    "CredentialView": {
        "type": "object",
        "required": ["id", "type", "status", "created_at"],
        "properties": {
            "id": {"type": "string"}, "type": {"type": "string", "enum": ["webauthn", "totp", "device_key"]},
            "name": {"type": "string"}, "label": {"type": "string"}, "alg": {"type": "string"},
            "key_id": {"type": "string"},
            "jkt": {"type": "string", "description": "RFC 7638 JWK thumbprint（端末鍵登録応答で返る。cnf_jkt と照合）"},
            "status": {"type": "string", "enum": ["active", "disabled", "revoked"]},
            "created_at": {"type": "integer"}, "last_used_at": {"type": "integer"},
        },
    },
    "CredentialList": {
        "type": "object",
        "required": ["webauthn", "totp", "device_keys"],
        "properties": {
            "webauthn": {"type": "array", "items": {"$ref": "#/components/schemas/CredentialView"}},
            "totp": {"type": "array", "items": {"$ref": "#/components/schemas/CredentialView"}},
            "device_keys": {"type": "array", "items": {"$ref": "#/components/schemas/CredentialView"}},
        },
    },
    "WebAuthnRegisterBegin": {
        "type": "object",
        "required": ["challenge_id", "publicKey", "expires_at"],
        "properties": {
            "challenge_id": {"type": "string"},
            "publicKey": {"type": "object", "additionalProperties": True, "description": "WebAuthn PublicKeyCredentialCreationOptions"},
            "expires_at": {"type": "integer"},
        },
    },
    "WebAuthnRegisterFinishRequest": {
        "type": "object",
        "required": ["challenge_id", "credential"],
        "properties": {
            "challenge_id": {"type": "string"},
            "credential": {"type": "object", "additionalProperties": True},
            "name": {"type": "string", "maxLength": 64},
        },
    },
    "TOTPEnrollBegin": {
        "type": "object",
        "required": ["challenge_id", "secret", "otpauth_uri", "expires_at", "algorithm", "digits", "period"],
        "properties": {
            "challenge_id": {"type": "string"}, "secret": {"type": "string"}, "otpauth_uri": {"type": "string"},
            "expires_at": {"type": "integer"}, "algorithm": {"type": "string", "const": "SHA1"},
            "digits": {"type": "integer", "const": 6}, "period": {"type": "integer", "const": 30},
        },
    },
    "TOTPEnrollFinishRequest": {
        "type": "object", "required": ["challenge_id", "code"],
        "properties": {"challenge_id": {"type": "string"}, "code": {"type": "string"}},
    },
    "CodeLookupRequest": {
        "type": "object", "required": ["code"],
        "properties": {"code": {"type": "string", "pattern": "^[0-9]{8}$", "description": "数字 8 桁の承認コード"}},
    },
    "CodeLookupResult": OAUTH_LOOKUP_SCHEMA,
    "PhishingWarning": PHISHING_WARNING_SCHEMA,
    "DecideRequest": {
        "type": "object", "required": ["decision"],
        "properties": {
            "request_id": {"type": "string", "description": "request_id か code のどちらかが必要"},
            "code": {"type": "string", "pattern": "^[0-9]{8}$"},
            "decision": {"type": "string", "enum": ["approve", "deny"]},
            "acknowledge_redirect_host": {"type": "boolean", "description": "phishing_warning.level=danger のとき必須"},
            "reason": {"type": "string", "maxLength": 1000},
        },
    },
    "DecideResult": {
        "type": "object",
        "required": ["request_id", "decision", "client_id", "redirect_uri", "decided_at", "acknowledged_redirect_host", "phishing_warning"],
        "properties": {
            "request_id": {"type": "string"}, "decision": {"type": "string", "enum": ["approve", "deny"]},
            "client_id": {"type": "string"}, "redirect_uri": {"type": "string"},
            "decided_at": {"type": "integer"}, "acknowledged_redirect_host": {"type": "boolean"},
            "phishing_warning": {"$ref": "#/components/schemas/PhishingWarning"},
        },
    },
    "DCRClientView": DCR_CLIENT_VIEW_SCHEMA,
    "DCRApproveRequest": {
        "type": "object",
        "properties": {"approve": {"type": "boolean", "const": True, "description": "拒否は /deny を使う（false は 400 SV_REQ102）"}},
    },
    "DCRDenyRequest": {"type": "object", "properties": {"reason": {"type": "string", "maxLength": 1000}}},
    "DCRDenyResult": {
        "type": "object", "required": ["client_id", "status", "deleted"],
        "properties": {"client_id": {"type": "string"}, "status": {"type": "string"}, "deleted": {"type": "boolean"}},
    },
    "SchemaChange": {
        "type": "object", "required": ["kind", "target"],
        "properties": {
            "kind": {"type": "string", "enum": [
                "field_added", "field_removed", "field_renamed", "field_type_changed", "enum_added",
                "enum_removed", "endpoint_added", "endpoint_removed", "constraint_changed"]},
            "target": {"type": "string"},
            "optional": {"type": "boolean"},
        },
    },
    "BoardSchemaView": {
        "type": "object",
        "required": ["schema", "schema_version", "previous_schema_version", "changes", "compat", "updated_at", "history"],
        "properties": {
            "schema": {"type": "string", "const": "suzumemcp.board/1"},
            "schema_version": {"type": "string", "description": "日付文字列 YYYY-MM-DD"},
            "previous_schema_version": {"type": ["string", "null"]},
            "changes": {"type": "array", "items": {"$ref": "#/components/schemas/SchemaChange"}},
            "compat": {"type": "string", "enum": ["additive", "breaking"]},
            "updated_at": {"type": "integer"},
            "history": {"type": "array", "items": {"type": "object", "additionalProperties": True}},
        },
    },
    "BoardSchemaUpdateRequest": {
        "type": "object", "required": ["schema_version", "compat", "changes"],
        "additionalProperties": False,
        "description": "事実のみ（命令・助言フィールドは未知キーとして拒否される）",
        "properties": {
            "schema_version": {"type": "string"},
            "compat": {"type": "string", "enum": ["additive", "breaking"]},
            "changes": {"type": "array", "items": {"$ref": "#/components/schemas/SchemaChange"}},
        },
    },
    "DAVAppPasswordIssueRequest": {
        "type": "object",
        "properties": {
            "principal_id": {"type": "string", "description": "省略時はセッションの principal"},
            "label": {"type": "string"},
            "expires_in_sec": {"type": "integer", "minimum": 1},
        },
    },
    "TokenView": TOKEN_VIEW_SCHEMA,
    "DAVAppPasswordView": {
        "allOf": [
            {"$ref": "#/components/schemas/TokenView"},
            {"type": "object", "properties": {
                "username": {"type": "string"},
                "password": {"type": "string", "description": "平文パスワード。発行応答（POST）にのみ含まれ、一覧・失効応答には含まれない"},
            }},
        ],
    },
    "DAVAppPasswordList": {
        "type": "object", "required": ["app_passwords"],
        "properties": {"app_passwords": {"type": "array", "items": {"$ref": "#/components/schemas/DAVAppPasswordView"}}},
    },
    "EventEnvelope": {
        "type": "object", "required": ["seq", "stream_epoch", "type", "created_at", "data"],
        "properties": {
            "seq": {"type": "integer"},
            "stream_epoch": {"type": "string"},
            "type": {"type": "string", "enum": ["mail.received", "board.updated", "approval.resolved", "job.finished", "schema.changed"]},
            "created_at": {"type": "string", "format": "date-time"},
            "data": {"type": "object", "additionalProperties": True},
        },
    },
    "SchemaChangedData": {
        "type": "object",
        "required": ["profile", "schema", "schema_version", "previous_schema_version", "compat", "changes", "announced_at"],
        "properties": {
            "profile": {"type": "string"},
            "schema": {"type": "string"},
            "schema_version": {"type": "string"},
            "previous_schema_version": {"type": ["string", "null"]},
            "compat": {"type": "string", "enum": ["additive", "breaking"]},
            "changes": {"type": "array", "items": {"$ref": "#/components/schemas/SchemaChange"}},
            "announced_at": {"type": "string", "format": "date-time"},
        },
    },
    "ResyncEvent": {
        "type": "object", "required": ["resync_required", "stream_epoch", "next_seq"],
        "properties": {
            "resync_required": {"type": "boolean", "const": True},
            "stream_epoch": {"type": "string"},
            "next_seq": {"type": "integer"},
        },
    },
}

# ---------------------------------------------------------------------------
# Console API（§2.4）
# ---------------------------------------------------------------------------

PATH_PARAM_DESC = {
    "id": "リソース ID",
    "client_id": "OAuth クライアント ID（DCR の client_id）",
    "op": "Node が宣言した操作名（dev.* / x.*）",
    "doc": "node_docs の doc_id",
    "gid": "Node グループ ID",
    "rid": "ガードレールルール ID",
    "node_id": "Node ID",
    "tid": "トークン ID",
}

# 正本 §2.4 の reauth 範囲（Q8 確定の target_id を含む）
REAUTH = {
    ("POST", "/console/v0/oauth/code/decide"): ("oauth.decide", "request_id", "single_use"),
    ("POST", "/console/v0/oauth/dcr/{client_id}/approve"): ("oauth.decide", "client_id", "single_use"),
    ("POST", "/console/v0/oauth/dcr/{client_id}/deny"): ("oauth.decide", "client_id", "single_use"),
    ("POST", "/console/v0/auth/webauthn/register/begin"): ("keys.manage", "\"new\"", "single_use"),
    ("POST", "/console/v0/auth/webauthn/register/finish"): ("keys.manage", "\"new\"", "single_use"),
    ("POST", "/console/v0/auth/totp/enroll/begin"): ("keys.manage", "\"new\"", "single_use"),
    ("POST", "/console/v0/auth/totp/enroll/finish"): ("keys.manage", "\"new\"", "single_use"),
    ("POST", "/console/v0/auth/device-keys"): ("keys.manage", "\"new\"", "single_use"),
    ("DELETE", "/console/v0/auth/credentials/{id}"): ("admin.credential.manage", "{id}", "single_use"),
    ("POST", "/console/v0/auth/credentials/{id}/disable"): ("admin.credential.manage", "{id}", "single_use"),
    ("DELETE", "/console/v0/stops/{id}"): ("stops.release", "{id}", "single_use"),
    ("PUT", "/console/v0/principals/{id}/grants"): ("grants.write", None, "scope_reusable"),
    ("PUT", "/console/v0/principals/{id}/wake"): ("principals.wake", None, "scope_reusable"),
    ("PUT", "/console/v0/guardrails"): ("guardrails.write", None, "scope_reusable"),
    ("POST", "/console/v0/guardrails/rules"): ("guardrails.write", None, "scope_reusable"),
    ("PUT", "/console/v0/guardrails/rules/{rid}"): ("guardrails.write", None, "scope_reusable"),
    ("DELETE", "/console/v0/guardrails/rules/{rid}"): ("guardrails.write", None, "scope_reusable"),
    ("PUT", "/console/v0/settings"): ("settings.write", None, "scope_reusable"),
    ("PUT", "/console/v0/board/schema"): ("settings.write", None, "scope_reusable"),
    ("PUT", "/console/v0/features"): ("features.write", None, "scope_reusable"),
    ("POST", "/console/v0/mcp-aliases"): ("mcp_aliases.write", None, "scope_reusable"),
    ("DELETE", "/console/v0/mcp-aliases/{id}"): ("mcp_aliases.write", None, "scope_reusable"),
    ("PUT", "/console/v0/nodes/{id}/manifest/operations/{op}"): ("manifest.approve", None, "scope_reusable"),
    ("PUT", "/console/v0/nodes/{id}/manifest/docs/{doc}"): ("manifest.approve", None, "scope_reusable"),
    ("DELETE", "/console/v0/nodes/{id}"): ("nodes.revoke", None, "scope_reusable"),
    ("DELETE", "/console/v0/files/{id}"): ("files.force_delete", None, "scope_reusable"),
    ("DELETE", "/console/v0/screenshots/{id}"): ("screenshots.delete", None, "scope_reusable"),
}

REQUEST_BODY_REFS = {
    ("POST", "/console/v0/auth/login"): "LoginRequest",
    ("POST", "/console/v0/auth/reauth"): "ReauthRequest",
    ("POST", "/console/v0/auth/webauthn/register/finish"): "WebAuthnRegisterFinishRequest",
    ("POST", "/console/v0/auth/totp/enroll/finish"): "TOTPEnrollFinishRequest",
    ("POST", "/console/v0/auth/device-keys"): "DeviceKeyRegisterRequest",
    ("POST", "/console/v0/oauth/code/lookup"): "CodeLookupRequest",
    ("POST", "/console/v0/oauth/code/decide"): "DecideRequest",
    ("POST", "/console/v0/oauth/dcr/{client_id}/approve"): "DCRApproveRequest",
    ("POST", "/console/v0/oauth/dcr/{client_id}/deny"): "DCRDenyRequest",
    ("PUT", "/console/v0/board/schema"): "BoardSchemaUpdateRequest",
    ("POST", "/console/v0/dav/app-passwords"): "DAVAppPasswordIssueRequest",
}

RESPONSE_REFS = {
    ("POST", "/console/v0/auth/login"): "LoginResult",
    ("POST", "/console/v0/auth/reauth"): "ReauthResult",
    ("GET", "/console/v0/auth/me"): "MeResult",
    ("GET", "/console/v0/auth/credentials"): "CredentialList",
    ("POST", "/console/v0/auth/webauthn/register/begin"): "WebAuthnRegisterBegin",
    ("POST", "/console/v0/auth/device-keys"): "CredentialView",
    ("POST", "/console/v0/oauth/code/lookup"): "CodeLookupResult",
    ("POST", "/console/v0/oauth/code/decide"): "DecideResult",
    ("GET", "/console/v0/oauth/dcr/{client_id}"): "DCRClientView",
    ("POST", "/console/v0/oauth/dcr/{client_id}/approve"): "DCRClientView",
    ("POST", "/console/v0/oauth/dcr/{client_id}/deny"): "DCRDenyResult",
    ("GET", "/console/v0/board/schema"): "BoardSchemaView",
    ("PUT", "/console/v0/board/schema"): "BoardSchemaView",
    ("GET", "/console/v0/dav/app-passwords"): "DAVAppPasswordList",
    ("POST", "/console/v0/dav/app-passwords"): "DAVAppPasswordView",
    ("DELETE", "/console/v0/dav/app-passwords/{id}"): "DAVAppPasswordView",
}

RESPONSE_ARRAY_REFS = {
    ("GET", "/console/v0/oauth/dcr/pending"): "DCRClientView",
}

CREATED_ROUTES = {
    ("POST", "/console/v0/oauth/clients"),
    ("POST", "/console/v0/principals"),
    ("POST", "/console/v0/principals/{id}/tokens"),
    ("POST", "/console/v0/stops"),
    ("POST", "/console/v0/guardrails/rules"),
    ("POST", "/console/v0/mcp-aliases"),
    ("POST", "/console/v0/node-groups"),
    ("POST", "/console/v0/node-groups/{gid}/stop"),
    ("POST", "/console/v0/guides"),
    ("POST", "/console/v0/dav/app-passwords"),
    ("POST", "/console/v0/auth/device-keys"),
}

EXTRA_QUERY = {
    ("GET", "/console/v0/mail"): [("limit", {"type": "integer", "minimum": 1, "maximum": 200}, "件数上限（1..200）")],
    ("GET", "/console/v0/board/threads"): [("limit", {"type": "integer", "minimum": 1, "maximum": 200}, "件数上限（1..200）")],
}

QUERY_DESC = {
    "limit": "件数上限",
    "after": "この seq より後のイベント（未指定なら接続時点以降）",
    "stream_epoch": "期待する stream_epoch（不一致・保持窓切れで event: resync）",
    "challenge": "再接続チャレンジ（Last-Event-ID 送信時。Last-Event-Challenge ヘッダでも可）",
    "principal_id": "principal で絞り込み",
    "audience": "audience で絞り込み",
    "active": "有効な行のみ（1/true/yes）",
    "status": "status で絞り込み",
    "kind": "kind で絞り込み（owner/ai/node）",
    "group_id": "Node グループで絞り込み",
    "all": "全件（1/true/yes）",
    "state": "state で絞り込み",
    "node_id": "Node で絞り込み",
    "folder": "フォルダパスで絞り込み",
    "include_deleted": "削除済みを含める（1/true/yes）",
    "reason": "失効理由",
    "actor_type": "actor_type で絞り込み（owner/ai/node/client/system/cli）",
    "actor_id": "actor_id（主体 ID）で絞り込み",
    "action": "action で絞り込み（監査アクション種別）",
    "target_type": "target_type で絞り込み",
    "target_id": "target_id で絞り込み",
    "outcome": "outcome で絞り込み（success/failure/denied）",
    "request_id": "request_id で絞り込み",
    "since": "この Unix 秒以降（含む）",
    "until": "この Unix 秒以前（含む）",
    "before_id": "この id より古い行（新しい順のカーソルページング）",
    "source": "ログ源で絞り込み（job/node）",
    "job_id": "ジョブ ID で絞り込み（node イベントは対象外）",
}

HTTP_METHODS = ["GET", "HEAD", "OPTIONS", "POST", "PUT", "PATCH", "DELETE"]


def op_id(method, path, prefix):
    rest = path[len(prefix):].strip("/")
    rest = re.sub(r"\{(\w+)\}", r"by_\1", rest)
    rest = re.sub(r"[^A-Za-z0-9]+", "_", rest).strip("_").lower()
    return rest + "_" + method.lower()


def path_params(path):
    out = []
    for name in re.findall(r"\{(\w+)\}", path):
        out.append({
            "name": name, "in": "path", "required": True,
            "description": PATH_PARAM_DESC.get(name, name),
            "schema": {"type": "string"},
        })
    return out


def security_for(method, public=False):
    if public:
        return []
    if method in ("GET", "HEAD", "OPTIONS"):
        return [
            {"ConsoleSession": []},
            {"DeviceKeyDPoP": []},
            {"DeviceKeyRFC9421": []},
        ]
    return [
        {"ConsoleSession": [], "ConsoleCSRF": []},
        {"DeviceKeyDPoP": []},
        {"DeviceKeyRFC9421": []},
    ]


def build_console_openapi():
    spec_md = read_text("docs/suzumemcp-spec-v0.1.md")
    spec_routes = parse_console_spec(spec_md)
    reg_routes, handlers = go_routes("internal/entry/console", "internal/entry/console/console.go", "/console/v0")
    reg_by_key = {(m, p): fn for m, p, fn in reg_routes}
    spec_by_key = {(m, p): (tag, role) for m, p, tag, role in spec_routes}

    keys = sorted(set(reg_by_key) | set(spec_by_key),
                  key=lambda k: (k[1], list(HTTP_METHODS).index(k[0]) if k[0] in HTTP_METHODS else 99))
    paths = {}
    for method, path in keys:
        fn = reg_by_key.get((method, path))
        body = handlers.get(fn, "")
        implemented = fn is not None
        tag, role = spec_by_key.get((method, path), ("未分類", ""))
        if not role:
            role = f"（§2.4 未記載: 実装ルート {method} {path}）"
        op = {
            "tags": [tag],
            "summary": role,
            "operationId": "console_" + op_id(method, path, "/console/v0"),
            "security": security_for(method, public=((method, path) == ("POST", "/console/v0/auth/login"))),
            "x-suzume-implementation": "registered" if implemented else "spec-only",
        }
        params = path_params(path)
        has_body, required_body = body_info(body) if implemented else (False, False)
        qnames = query_params(body) if implemented else set()
        for name, schema, desc in EXTRA_QUERY.get((method, path), []):
            params.append({"name": name, "in": "query", "required": False, "description": desc, "schema": schema})
            qnames.discard(name)
        for qname in sorted(qnames):
            params.append({
                "name": qname, "in": "query", "required": False,
                "description": QUERY_DESC.get(qname, f"{qname} パラメータ"),
                "schema": {"type": "string"},
            })
        if (method, path) == ("GET", "/console/v0/events"):
            params.append({
                "name": "Last-Event-ID", "in": "header", "required": False,
                "description": "再接続時のカーソル（seq）。付ける場合は challenge 必須（401 CO_SSE201）",
                "schema": {"type": "integer", "minimum": 0},
            })
            params.append({
                "name": "Last-Event-Challenge", "in": "header", "required": False,
                "description": "直前の応答の X-Suzume-SSE-Challenge（?challenge= の代替）",
                "schema": {"type": "string"},
            })
        if params:
            op["parameters"] = params
        if has_body or (method, path) in REQUEST_BODY_REFS:
            ref = REQUEST_BODY_REFS.get((method, path))
            schema = {"$ref": "#/components/schemas/" + ref} if ref else {"$ref": "#/components/schemas/JsonObject"}
            op["requestBody"] = {
                "required": required_body if implemented else True,
                "content": {"application/json": {"schema": schema}},
            }
        if (method, path) in REAUTH:
            scope, target, mode = REAUTH[(method, path)]
            rr = {"action_scope": scope, "mode": mode}
            if target is not None:
                rr["target_id"] = target
            op["x-suzume-reauth"] = rr
            op["description"] = ("`reauth` 必須: `X-Suzume-Reauth` ヘッダ（`POST /console/v0/auth/reauth` で `action_scope="
                                 + scope + "`" + (f"、`target_id={target}`" if target is not None else "")
                                 + f" を発行。mode={mode}）。欠落・不一致・再利用は 403 CO_AUT202。")
        if (method, path) == ("GET", "/console/v0/events"):
            op["description"] = (
                "Console 向け SSE（WebSocket は不可、`Upgrade: websocket` は 400 SV_REQ101）。\n"
                "フレーミング: `id: <seq>` / `event: <type>` / `data: <EventEnvelope JSON>`。15 秒ごとに `: ping`。\n"
                "初回応答ヘッダ `X-Suzume-SSE-Challenge` を発行し、再接続では `Last-Event-ID` ＋ challenge（`?challenge=` または `Last-Event-Challenge`）を検証する（不一致・欠落・再利用・期限切れは 401 CO_SSE201）。\n"
                "保持窓より古い / stream_epoch 不一致のときは先頭に `event: resync`（data: ResyncEvent）を流し、以降の差分を続ける。\n"
                "イベント型は `x-suzume-sse-events` を参照。"
            )
            op["responses"] = {
                "200": {
                    "description": "SSE ストリーム（text/event-stream）",
                    "headers": {
                        "X-Suzume-SSE-Challenge": {"description": "次回再接続に提示する単発チャレンジ", "schema": {"type": "string"}},
                    },
                    "content": {"text/event-stream": {"schema": {"type": "string"}}},
                },
                "default": {"$ref": "#/components/responses/ErrorResponse"},
            }
            op["x-suzume-sse-events"] = {
                "framing": {"id": "seq", "event": "イベント型（または resync）", "data": "EventEnvelope JSON（resync は ResyncEvent）"},
                "reconnect": {"request_header": "Last-Event-ID", "challenge_header": "X-Suzume-SSE-Challenge", "challenge_param": "challenge", "challenge_alt_header": "Last-Event-Challenge", "mismatch_error": "401 CO_SSE201"},
                "types": [
                    {"type": "mail.received", "description": "AI メール受信の通知イベント", "data": {"$ref": "#/components/schemas/JsonObject"}},
                    {"type": "board.updated", "description": "投稿・スレッドなど Board 内容の更新（内容差分）", "data": {"$ref": "#/components/schemas/JsonObject"}},
                    {"type": "approval.resolved", "description": "承認リクエストの結果確定", "data": {"$ref": "#/components/schemas/JsonObject"}},
                    {"type": "job.finished", "description": "非同期ジョブの終了", "data": {"$ref": "#/components/schemas/JsonObject"}},
                    {"type": "schema.changed", "description": "形式（スキーマ）の変更の事実のみ（命令文なし）", "data": {"$ref": "#/components/schemas/SchemaChangedData"}},
                    {"type": "resync", "description": "event 名 resync。カーソルが保持窓外/epoch 不一致のとき先頭に 1 回", "data": {"$ref": "#/components/schemas/ResyncEvent"}},
                ],
            }
        else:
            if (method, path) in RESPONSE_REFS:
                ok_schema = {"$ref": "#/components/schemas/" + RESPONSE_REFS[(method, path)]}
            elif (method, path) in RESPONSE_ARRAY_REFS:
                ok_schema = {"type": "array", "items": {"$ref": "#/components/schemas/" + RESPONSE_ARRAY_REFS[(method, path)]}}
            else:
                ok_schema = {"$ref": "#/components/schemas/JsonObject"}
            code = "201" if (method, path) in CREATED_ROUTES else "200"
            op["responses"] = {
                code: {
                    "description": "成功",
                    "content": {"application/json": {"schema": ok_schema}},
                },
                "default": {"$ref": "#/components/responses/ErrorResponse"},
            }
        paths.setdefault(path, {})[method.lower()] = op

    doc = {
        "openapi": "3.1.0",
        "info": {
            "title": "SuzumeMCP Console API",
            "version": "0.1.0",
            "description": (
                "SuzumeMCP Console Profile（ベースパス /console/v0）の機械可読仕様。正本は docs/suzumemcp-spec-v0.1.md §2.4 と "
                "docs/suzumemcp-spec-oauth-and-files.md（reauth・認証）。本書は docs/gen-spec-exports.py が実装のルート登録と正本から決定的に生成する。\n"
                "認証は完全パスワードレス（WebAuthn/Passkey・TOTP・P-256 端末鍵 DPoP/RFC 9421）。認証済み全ルートは Cookie セッションまたは毎リクエスト端末鍵認証（RFC 9421 推奨 / DPoP）を受理し、毎リクエスト端末鍵認証はセッションを偽造しない。"
                "AI 主体のトークン（Authorization: Bearer）は 403 CO_AUT201。"
                "Cookie セッションと端末鍵認証ヘッダ（DPoP / Signature-Input / Signature / Authorization: DPoP）の混在は 400 SV_REQ102 で即拒否。"
                "不安全メソッド（POST/PUT/DELETE/PATCH）の X-Suzume-CSRF と Origin/Sec-Fetch-Site 検証は Cookie セッション時のみ必須（403 CO_AUT203）。"
                "端末鍵登録 POST /console/v0/auth/device-keys は 201 CredentialView（key_id=sha256:+hex(SHA-256(SPKI DER))、jkt=RFC 7638 thumbprint）で、単発 reauth keys.manage（target_id=\"new\"）必須、alg 排他（ES256=DPoP 専用 / ecdsa-p256-sha256=RFC 9421 専用）、非 P-256・重複は 400 SV_REQ102。"
                "単発/再利用の reauth は各操作の x-suzume-reauth（action_scope / target_id / mode）を参照。\n"
                "x-suzume-implementation は internal/entry/console に登録済みのルートが registered、未登録の正本ルートが spec-only（現時点は POST /console/v0/auth/device-keys の 1 本のみ・PR-S2 で registered 予定）。"
            ),
        },
        "servers": [{"url": "/", "description": "同一オリジン（public_url）"}],
        "tags": [{"name": t} for t in ["認証", "監視・SSE", "主体管理", "OAuth 管理", "安全・設定", "承認・ガイド",
                                       "Node グループ", "Node (SNP)", "表札管理", "連絡・掲示板", "ファイル・CAS",
                                       "ジョブ管理", "監査・ログ"]],
        "paths": paths,
        "components": {
            "securitySchemes": {
                "ConsoleSession": {"type": "apiKey", "in": "cookie", "name": "__Host-suzume_session",
                                   "description": "Console セッション Cookie（HttpOnly; Secure; SameSite=Strict; Path=/）。端末鍵認証ヘッダ（DPoP / Signature-Input / Signature / Authorization: DPoP）との混在は 400 SV_REQ102 で即拒否"},
                "ConsoleCSRF": {"type": "apiKey", "in": "header", "name": "X-Suzume-CSRF",
                                "description": "セッションの csrf_token。Cookie セッションの不安全メソッドでのみ必須（403 CO_AUT203）。非 Cookie 端末鍵認証では不要"},
                "DeviceKeyDPoP": {"type": "apiKey", "in": "header", "name": "DPoP",
                                  "description": "P-256 端末鍵の毎リクエスト DPoP 証明（ES256、aud=console。セッションを偽造しない）。DPoP ヘッダ＋単発 DPoP-Nonce（欠落/不正は 401 CO_AUT208 retryable:true ＋新 DPoP-Nonce）、必要時 Authorization: DPoP <token>（ath 定数時間比較＋cnf.jkt 紐付け必須）。Cookie セッションとの混在は 400 SV_REQ102"},
                "DeviceKeyRFC9421": {"type": "apiKey", "in": "header", "name": "Signature-Input",
                                     "description": "RFC 9421 端末鍵署名（ecdsa-p256-sha256、tag=\"suzume-console\"、raw r||s 64B・DER 拒否、nonce 16〜512 文字単発、created ±60s、@method/@authority/@path 必須＋query 時 @query＋body 時 content-digest SHA-256 必須）。Signature-Input と Signature の両ヘッダが必要。Cookie セッションとの混在は 400 SV_REQ102"},
                "ReauthHeader": {"type": "apiKey", "in": "header", "name": "X-Suzume-Reauth",
                                 "description": "POST /console/v0/auth/reauth で得た短命 reauth_token（既定 TTL 300 秒）。x-suzume-reauth 付き操作で必須"},
            },
            "responses": {"ErrorResponse": ERROR_RESPONSE},
            "schemas": CONSOLE_SCHEMAS,
        },
    }
    return doc


# ---------------------------------------------------------------------------
# API Profile（§2.5）
# ---------------------------------------------------------------------------


def schema_of_example(v):
    if isinstance(v, bool):
        return {"type": "boolean"}
    if isinstance(v, int):
        return {"type": "integer"}
    if isinstance(v, float):
        return {"type": "number"}
    if isinstance(v, str):
        return {"type": "string"}
    if isinstance(v, list):
        return {"type": "array", "items": schema_of_example(v[0]) if v else {}}
    if isinstance(v, dict):
        return {"type": "object", "properties": {k: schema_of_example(x) for k, x in v.items()}}
    return {}


def build_api_openapi():
    meta_example = read_json("docs/structured/meta.example.json")
    meta_schema = schema_of_example(meta_example)
    meta_schema["description"] = "GET /api/v0/meta の確定形（例は docs/structured/meta.example.json）"

    api_schemas = {
        "Error": ERROR_SCHEMA,
        "JsonObject": JSON_OBJECT,
        "MetaResponse": meta_schema,
        "EventEnvelope": CONSOLE_SCHEMAS["EventEnvelope"],
        "SchemaChangedData": CONSOLE_SCHEMAS["SchemaChangedData"],
        "EventsQueryResult": {
            "type": "object",
            "required": ["events", "has_more", "next_seq", "resync_required", "stream_epoch"],
            "properties": {
                "events": {"type": "array", "items": {"$ref": "#/components/schemas/EventEnvelope"}},
                "has_more": {"type": "boolean"},
                "next_seq": {"type": "integer"},
                "resync_required": {"type": "boolean"},
                "stream_epoch": {"type": "string"},
            },
        },
        "UploadCreateRequest": {
            "type": "object", "required": ["declared_size"], "additionalProperties": False,
            "properties": {
                "declared_size": {"type": "integer", "minimum": 0},
                "sha256": {"type": "string", "pattern": "^[0-9a-f]{64}$"},
            },
        },
        "UploadView": {
            "type": "object",
            "required": ["id", "principal_id", "declared_size", "received_bytes", "next_part", "status",
                         "reserved_bytes", "created_at", "updated_at", "expires_at"],
            "properties": {
                "id": {"type": "string"}, "principal_id": {"type": "string"},
                "declared_size": {"type": "integer"}, "sha256": {"type": "string"},
                "received_bytes": {"type": "integer"}, "next_part": {"type": "integer"},
                "status": {"type": "string", "enum": ["open", "completed", "aborted", "expired"]},
                "reserved_bytes": {"type": "integer"}, "created_at": {"type": "integer"},
                "updated_at": {"type": "integer"}, "expires_at": {"type": "integer"},
            },
        },
        "UploadCompleteResult": {
            "type": "object", "required": ["upload_id", "status", "sha256", "size", "blob_sha256"],
            "properties": {
                "upload_id": {"type": "string"}, "status": {"type": "string"},
                "sha256": {"type": "string"}, "size": {"type": "integer"}, "blob_sha256": {"type": "string"},
            },
        },
    }

    bearer_security = [{"ApiBearer": []}, {"ApiDPoP": []}]
    paths = {
        "/api/v0/meta": {
            "get": {
                "tags": ["API"], "operationId": "api_meta_get",
                "summary": "Server バージョン・api_version・profiles・features（実行時の実効値）・limits・time を返す。認証不要・Cache-Control: no-store・ETag なし",
                "security": [],
                "responses": {
                    "200": {"description": "成功", "content": {"application/json": {"schema": {"$ref": "#/components/schemas/MetaResponse"}}}},
                    "default": {"$ref": "#/components/responses/ErrorResponse"},
                },
            },
        },
        "/api/v0/events": {
            "get": {
                "tags": ["API"], "operationId": "api_events_get",
                "summary": "差分イベント取得（briefing(after=...) と同一エンベロープ・カーソル）。after 指定でロングポーリング（最大 api.events_long_poll_sec 既定 30・最大 60 秒）",
                "security": bearer_security,
                "parameters": [
                    {"name": "after", "in": "query", "required": False, "description": "この seq より後のイベント。指定するとロングポーリングする", "schema": {"type": "integer", "minimum": 0}},
                    {"name": "stream_epoch", "in": "query", "required": False, "description": "期待する stream_epoch（最大 128 文字）", "schema": {"type": "string", "maxLength": 128}},
                    {"name": "limit", "in": "query", "required": False, "description": "ページ件数（1..200）", "schema": {"type": "integer", "minimum": 1, "maximum": 200}},
                    {"name": "wait", "in": "query", "required": False, "description": "待機秒数（0..api.events_long_poll_sec。省略時は after があれば長ポーリング）", "schema": {"type": "integer", "minimum": 0, "maximum": 60}},
                ],
                "responses": {
                    "200": {"description": "成功", "content": {"application/json": {"schema": {"$ref": "#/components/schemas/EventsQueryResult"}}}},
                    "default": {"$ref": "#/components/responses/ErrorResponse"},
                },
            },
        },
        "/api/v0/uploads": {
            "post": {
                "tags": ["API"], "operationId": "api_uploads_create",
                "summary": "分割アップロード開始（宣言サイズ分のクォータを予約）。api.uploads_enabled=false は 403 SV_AUT204",
                "security": bearer_security,
                "requestBody": {"required": True, "content": {"application/json": {"schema": {"$ref": "#/components/schemas/UploadCreateRequest"}}}},
                "responses": {
                    "201": {"description": "作成", "content": {"application/json": {"schema": {"$ref": "#/components/schemas/UploadView"}}}},
                    "default": {"$ref": "#/components/responses/ErrorResponse"},
                },
            },
        },
        "/api/v0/uploads/{id}/parts/{n}": {
            "put": {
                "tags": ["API"], "operationId": "api_uploads_part_put",
                "summary": "チャンク送信（順序・オフセット検証 AP_UPL101、100 MB 未満）。本文は application/octet-stream",
                "security": bearer_security,
                "parameters": [
                    {"name": "id", "in": "path", "required": True, "description": "アップロード ID（upl_...）", "schema": {"type": "string"}},
                    {"name": "n", "in": "path", "required": True, "description": "パート番号（1 始まり、連番）", "schema": {"type": "integer", "minimum": 1}},
                    {"name": "Upload-Offset", "in": "header", "required": False, "description": "任意の開始オフセット（非負整数）", "schema": {"type": "integer", "minimum": 0}},
                ],
                "requestBody": {"required": True, "content": {"application/octet-stream": {"schema": {"type": "string", "format": "binary"}}}},
                "responses": {
                    "200": {"description": "成功", "content": {"application/json": {"schema": {"$ref": "#/components/schemas/UploadView"}}}},
                    "default": {"$ref": "#/components/responses/ErrorResponse"},
                },
            },
        },
        "/api/v0/uploads/{id}/complete": {
            "post": {
                "tags": ["API"], "operationId": "api_uploads_complete",
                "summary": "結合して SHA-256 を照合し CAS へ格納（不一致 AP_UPL401、期限切れ AP_UPL302）",
                "security": bearer_security,
                "parameters": [{"name": "id", "in": "path", "required": True, "description": "アップロード ID", "schema": {"type": "string"}}],
                "responses": {
                    "200": {"description": "成功", "content": {"application/json": {"schema": {"$ref": "#/components/schemas/UploadCompleteResult"}}}},
                    "default": {"$ref": "#/components/responses/ErrorResponse"},
                },
            },
        },
        "/api/v0/uploads/{id}": {
            "delete": {
                "tags": ["API"], "operationId": "api_uploads_delete",
                "summary": "分割アップロード中断・破棄（予約バイトと一時ファイルを解放）",
                "security": bearer_security,
                "parameters": [{"name": "id", "in": "path", "required": True, "description": "アップロード ID", "schema": {"type": "string"}}],
                "responses": {
                    "200": {"description": "成功", "content": {"application/json": {"schema": {"$ref": "#/components/schemas/UploadView"}}}},
                    "default": {"$ref": "#/components/responses/ErrorResponse"},
                },
            },
        },
    }

    doc = {
        "openapi": "3.1.0",
        "info": {
            "title": "SuzumeMCP API Profile",
            "version": "0.1.0",
            "description": (
                "SuzumeMCP API Profile（ベースパス /api/v0）の最小 HTTP API。正本は docs/suzumemcp-spec-v0.1.md §2.5。"
                "認証は OAuth Opaque Bearer（aud=api）または主体トークン（aud=api）。DPoP（ES256）にも対応する。"
                "Discovery（/.well-known/*, /profiles/*, /errors/*）は §2.1 を参照。"
                "本書は docs/gen-spec-exports.py が実装のルート登録と正本から決定的に生成する。"
            ),
        },
        "servers": [{"url": "/", "description": "同一オリジン（public_url）"}],
        "tags": [{"name": "API"}],
        "paths": paths,
        "components": {
            "securitySchemes": {
                "ApiBearer": {"type": "http", "scheme": "bearer",
                              "description": "OAuth Opaque Access Token（aud=api）または主体トークン（aud=api）。欠落・不正は 401 SV_OAU201/202 + WWW-Authenticate（resource_metadata 付き）"},
                "ApiDPoP": {"type": "apiKey", "in": "header", "name": "DPoP",
                            "description": "DPoP（RFC 9449）ES256 証明。トークンは Authorization: DPoP <token> と併用"},
            },
            "responses": {"ErrorResponse": ERROR_RESPONSE},
            "schemas": api_schemas,
        },
    }
    return doc


# ---------------------------------------------------------------------------
# MCP Profile（docs/mcp-profile.md）
# ---------------------------------------------------------------------------

MCP_GROUPS = [
    ("共通・状況・拡張", [
        "whoami", "briefing", "check_access", "directory_list", "node_sign_set", "jobs_list", "job_get",
        "job_cancel", "approvals_list", "approval_get", "guides_list", "guide_get", "guide_propose",
        "guide_proposals_list", "guide_proposal_get", "node_ops", "node_call",
    ]),
    ("コミュニケーション", [
        "mail_list", "mail_get", "mail_send", "board_threads_list", "board_thread_get",
        "board_thread_create", "board_post_create",
    ]),
    ("ファイル（仮想 POSIX ツリー＋CAS）", [
        "file_list", "file_stat", "file_read", "file_write", "file_edit", "file_mkdir", "file_copy",
        "file_move", "file_delete", "file_search", "file_archive", "file_extract", "file_probe",
        "file_versions", "file_restore", "file_share_create", "file_share_list", "file_share_revoke",
        "file_stats",
    ]),
    ("デスクトップ・シェル・モデル（std.* 写像）", [
        "command_run", "monitors_list", "windows_list", "window_elements", "screenshot", "window_state",
        "window_input", "clipboard_get", "clipboard_set", "kvm_power", "model_list", "model_generate",
    ]),
    ("ai_*（オプション・既定非露出）", ["ai_models_list", "ai_task", "ai_tasks_list", "ai_result"]),
]


def prop_summary(p):
    t = p.get("type", "any")
    bits = []
    if "enum" in p:
        bits.append("列挙: " + " / ".join(str(x) for x in p["enum"]))
    if t == "array":
        item = p.get("items", {})
        it = item.get("type", "any")
        s = f"array<{it}>"
        if "enum" in item:
            s += "（" + " / ".join(str(x) for x in item["enum"]) + "）"
        t = s
    for key, label in (("minimum", "≥"), ("maximum", "≤"), ("minLength", "minLength"), ("maxLength", "maxLength"),
                       ("minItems", "minItems"), ("maxItems", "maxItems")):
        if key in p:
            bits.append(f"{label} {p[key]}")
    if "pattern" in p:
        bits.append("pattern " + str(p["pattern"]).replace("|", "\\|"))
    return t, "、".join(bits).replace("|", "\\|")


def build_mcp_profile():
    golden = read_json("internal/entry/mcp/testdata/tools_list_ai_enabled.golden.json")
    tools = golden["tools"]
    by_name = {t["name"]: t for t in tools}
    grouped = [n for _, names in MCP_GROUPS for n in names]
    if sorted(grouped) != sorted(by_name):
        missing = sorted(set(by_name) - set(grouped))
        extra = sorted(set(grouped) - set(by_name))
        raise SystemExit(f"tool groups out of sync with golden: missing={missing} extra={extra}")

    events = read_json("docs/structured/events.json")

    L = []
    L.append("# SuzumeMCP MCP Profile 仕様（ツールスキーマ・呼び出し規約）")
    L.append("")
    L.append("更新日: 2027-01-01  ")
    L.append("状態: 確定仕様（正本 `docs/suzumemcp-spec-v0.1.md` §3・`docs/suzumemcp-errors-draft.md` の外出し。`docs/gen-spec-exports.py` が `tools/list` golden と正本から決定的に生成する）  ")
    L.append("対象: `SuzumeMCP/server` の MCP Profile `/mcp`（MCP `2026-07-28` 正＋Legacy 3 版）")
    L.append("")
    L.append("---")
    L.append("")
    L.append("## 1. トランスポートとプロトコル版")
    L.append("")
    L.append("| Method | Path | 役割 |")
    L.append("| --- | --- | --- |")
    L.append("| POST | `/mcp` | JSON-RPC 2.0 受信。`2026-07-28` は**ステートレス**（`Mcp-Session-Id` なし・`initialize` 任意）。Legacy は `initialize` で `Mcp-Session-Id` を発行するステートフル |")
    L.append("| GET | `/mcp` | SSE ストリーム（`text/event-stream`、`: connected` の後 15 秒ごとに `: ping`） |")
    L.append("| DELETE | `/mcp` | Legacy セッション終了（`Mcp-Session-Id` 必須、応答 `{\"terminated\": true}`）。modern（`MCP-Protocol-Version: 2026-07-28`）では `405 SV_REQ302`＋`Allow: GET, POST` |")
    L.append("")
    L.append("- **対応版**: modern `2026-07-28`（正・ステートレス）／Legacy `2025-11-25`・`2025-06-18`・`2025-03-26`（新しい順）。")
    L.append("- **Legacy `initialize`**: `params.protocolVersion` が未対応なら `2025-11-25` にネゴシエーションし、`Mcp-Session-Id` ヘッダと `MCP-Protocol-Version` を返す（Legacy セッションの idle TTL は 24 時間）。")
    L.append("- **modern（`2026-07-28`）の必須条件**: 各リクエストに `MCP-Protocol-Version: 2026-07-28` ヘッダ、`params._meta.protocolVersion = \"2026-07-28\"`、`Mcp-Method` ヘッダ（method と一致）、`params.name` があるときは `Mcp-Name` ヘッダも一致。欠落・不一致は `-32020`（`MC_PRO102`）、未対応版は `-32022`（`MC_PRO101`、`data.supported` / `data.requested`）。")
    L.append("- **capabilities**: サーバーは `tools`（`listChanged: false`）のみ広告する。resources / prompts は提供しない（`resources/list`・`resources/read`・`resources/templates/list`・`prompts/list`・`prompts/get` は `-32602`＋`MC_TOL301`）。")
    L.append("- **通知**: `id` のない `notifications/*` は `202 Accepted`（本文なし）。それ以外の id なしリクエストは `-32600`。")
    L.append("- **リクエストサイズ上限**: `POST /mcp` の本文は 1 MiB（超過は 413 `SV_REQ501`）。")
    L.append("")
    L.append("## 2. 認証・Audience")
    L.append("")
    L.append("- `Authorization: Bearer <Opaque トークン>`（OAuth アクセストークンまたは静的 Bearer、**`aud=mcp` 必須**）。DPoP（`ES256`）は `DPoP` ヘッダ＋`Authorization: DPoP <token>`。")
    L.append("- 認証・Audience の失敗は JSON-RPC ではなく **HTTP ステータス＋`WWW-Authenticate`（`resource_metadata` 必須）＋共通エラー JSON** で返す: 欠落 `401 SV_OAU201`、不正・期限切れ `401 SV_OAU202`、別 Audience `403 SV_AUT202`、スコープ不足 `403 SV_AUT201`（`error=\"insufficient_scope\"`）、`mcp.static_bearer_enabled=false` の静的 Bearer は `403 SV_AUT204`。")
    L.append("- 各ツールは `core.MCPCallTool` を通り、`authz.Evaluate()`（`disabled` ＞ `stops` ＞ `signs` ＞ `guardrails` ＞ `grants` ＞ 既定拒否）と `jobs.Enqueue()` を必ず経由する。MCP 独自の認可判定は持たない。")
    L.append("")
    L.append("## 3. JSON-RPC メソッドとエラー対応")
    L.append("")
    L.append("| Method | 役割 |")
    L.append("| --- | --- |")
    L.append("| `initialize` | サーバー情報（`serverInfo: {name: \"SuzumeMCP\", version: \"0.1.0\"}`）と対応版・capabilities を返す |")
    L.append("| `ping` | 空オブジェクトを返す |")
    L.append("| `tools/list` | 露出中のツール一覧 `{tools: [{name, description, inputSchema}]}`（§4 の露出ルール） |")
    L.append("| `tools/call` | `params: {name, arguments?, _meta?}` でツールを実行（§5） |")
    L.append("")
    L.append("**JSON-RPC エラー対応（一意ルール）**:")
    L.append("")
    L.append("| JSON-RPC `error.code` | `error.data.suzume_code` | HTTP ステータス | 発生条件 |")
    L.append("| --- | --- | --- | --- |")
    L.append("| `-32700` | （なし） | 400 | 本文が JSON として不正（ParseError） |")
    L.append("| `-32600` | （なし） | 400 | `jsonrpc != \"2.0\"`・method 欠落・id 不正・id なし非通知 等 |")
    L.append("| `-32601` | （なし） | modern 404 / Legacy 200 | 未知の method（MethodNotFound） |")
    L.append("| `-32602` | `MC_TOL301` | 200 | 不明なツール・存在しないリソース/プロンプト |")
    L.append("| `-32602` | `MC_TOL101` | 200 | `tools/call` 引数の JSON Schema 違反・`params.name` 欠落・引数がオブジェクトでない |")
    L.append("| `-32020` | `MC_PRO102` | 400 | modern の `_meta` / `MCP-Protocol-Version` / `Mcp-Method` / `Mcp-Name` の欠落・不一致 |")
    L.append("| `-32021` | `MC_PRO103` | 400 | ツールが必要とする client capability の未宣言（`data.requiredCapabilities`） |")
    L.append("| `-32022` | `MC_PRO101` | 400 | 未対応プロトコル版（`data.supported` / `data.requested`） |")
    L.append("| `-32603` | （なし） | 500 | 内部エラー |")
    L.append("| （Legacy セッションのみ） | `MC_PRO301` | 404 | `Mcp-Session-Id` 不在・期限切れ（modern では発行しない） |")
    L.append("")
    L.append("**ツール実行失敗は JSON-RPC `error` に載せない**: すべて HTTP 200 の `result.isError: true`（`content[0].text` に共通エラー JSON の文字列）。対象は `MC_TOL401`・`MC_TOL901` と全 `NP_*`・`SV_*`・`CO_*`・`AP_*`・`BO_*`。`result.isError` の付かない成功時も `content: [{type: \"text\", text: \"<結果 JSON>\"}]` で返す。")
    L.append("")
    L.append("## 4. ツール露出ルール")
    L.append("")
    L.append("- **標準（つねに `tools/list` に表示）**: 表の 55 ツール。Node 未接続・非対応でも維持し、実行時に構造化エラーで返す（接続状態と対応 capability は `briefing` で判定できる）。")
    L.append("- **`ai_*`（オプション・既定非露出）**: `mcp.ai_tools_enabled`（既定 `false`）または実行時 features が true のときだけ `tools/list` に出す。false のとき呼び出すと `-32602`＋`MC_TOL301`。`ai_task` は client capability `sampling` が必要（未宣言は `-32021`＋`MC_PRO103`）。")
    L.append("- **`dev.*`（実験・2 段階ゲート）**: `experimental.enabled=true` かつ `experimental_features[op]=true` の `dev.*` 操作だけを `dev_` プレフィックス付きのツール（例: `dev.acme.echo` → `dev_acme_echo`）として `tools/list` に追加する。引数は `{node_id, args?, timeout_ms?, async?, idempotency_key?}` で `node_call` と同じ実行経路。")
    L.append("- **`x.*` / 未定義 `dev.*`**: `node_ops` / `node_call` 経由。管理者が `/console/v0/mcp-aliases` に登録した `x.*` エイリアスの短い別名昇格は正本 §3.1 の規定による（本 golden 59 ツールには含まれない）。")
    L.append("- ツール入力の検証は registry の `inputSchema` の JSON Schema サブセット（`type` / `properties` / `required` / `additionalProperties` / `items` / `enum` / `const` / `minimum` / `maximum` / `minLength` / `maxLength` / `pattern` / `minItems` / `maxItems` / `anyOf` / `oneOf` / `allOf`）。違反は `-32602`＋`MC_TOL101`。")
    L.append("")
    L.append("## 5. 呼び出し規約")
    L.append("")
    L.append("- **結果**: `result = {content: [{type: \"text\", text: <JSON 文字列>}], isError?: true}`。`isError` は失敗時のみ `true`。")
    L.append("- **`$suzume_ref` 返却**: 成功結果の JSON が 64 KiB を超えるとき、Server は結果を CAS に保存して `$suzume_ref` エンベロープ（`cas:<sha256>` 参照）を `content[0].text` に返す。許可スキームは `cas:<sha256>` と `node://<node_id>/...` のみで、解決時に呼び出し元の `grants` / `guardrails` / `stops` を再評価する。`command_run` 等の文字列展開ツールでは `$suzume_ref` を禁止する。")
    L.append("- **冪等キー**: 変更系ツールは任意の `idempotency_key` を受け付ける（`^[A-Za-z0-9._:-]+$`、最大 128 文字）。job を伴うツールは `jobs.Enqueue` 経由で `idempotency_keys`（TTL 24 時間）、job を伴わない MCP 変更系（`mail_send`・`file_write`・`file_edit`・`file_share_create`・`board_post_create` 等）も同じ `idempotency_keys`（`endpoint='mcp:<tool>'`、`response_json_enc` は AES-256-GCM(KEK) 暗号化保存）へ統合する。同一キー＋別引数は `409 SV_REQ401`、ヒット時も現在の認可を再評価し、機微応答はキャッシュしない。")
    L.append("- **非同期ジョブ**: `command_run`・`node_call`・`screenshot` 等は `job_id` を返す。状態・出力は `job_get`、中止は `job_cancel`、一覧は `jobs_list`。承認待ちはエラーではなく `status: \"pending\"` で返り、却下は `SV_APR201`。")
    L.append("- **経路と権限**: ファイル系は `/server/...`（`server_file.*`）と `/nodes/<node_id>/...`（`node_file.*`）。`path_mode` は既定 `\"posix\"`、`\"native\"` は `node_id` 必須（欠落は `SV_FIL102`）。`command_run` はネイティブ実パスのみ（POSIX 仮想パス禁止）。")
    L.append("- **イベント**: `briefing(after=<seq>)` は `GET /api/v0/events` と同一のエンベロープ `{seq, stream_epoch, type, created_at, data}` とカーソルを返す。イベント型: " + "、".join("`" + t["type"] + "`" for t in events["types"]) + "。")
    L.append("")
    L.append("## 6. ツール一覧（59 ツール = 標準 55 ＋ オプション `ai_*` 4）")
    L.append("")
    L.append("すべてのツールの `inputSchema` は `additionalProperties: false`（`ai_*` の一部は true）。完全な JSON Schema は `tools/list` 応答（golden: `internal/entry/mcp/testdata/tools_list_ai_enabled.golden.json`、`ai_*` なしは `tools_list_default.golden.json`）と一致する。")
    L.append("")
    for gname, names in MCP_GROUPS:
        L.append(f"### {gname}")
        L.append("")
        L.append("| ツール | 概要 |")
        L.append("| --- | --- |")
        for n in names:
            desc = by_name[n]["description"].replace("|", "\\|")
            L.append(f"| `{n}` | {desc} |")
        L.append("")
        for n in names:
            t = by_name[n]
            L.append(f"#### `{n}`")
            L.append("")
            L.append(t["description"])
            if n == "ai_task":
                L.append("")
                L.append("- **RequiredCapabilities**: `sampling`（未宣言は `-32021`＋`MC_PRO103`、`data.requiredCapabilities: [\"sampling\"]`）")
            props = t["inputSchema"].get("properties", {})
            req = t["inputSchema"].get("required", [])
            addl = t["inputSchema"].get("additionalProperties", False)
            L.append("")
            if not props:
                L.append("- 引数なし" + ("（`additionalProperties: true`）" if addl else "（`additionalProperties: false`）"))
            else:
                L.append("| 引数 | 型・制約 | 必須 | 説明 |")
                L.append("| --- | --- | --- | --- |")
                for pname in sorted(props):
                    p = props[pname]
                    ptype, bits = prop_summary(p)
                    if bits:
                        ptype = f"{ptype}（{bits}）"
                    desc = str(p.get("description", "")).replace("|", "\\|")
                    L.append(f"| `{pname}` | `{ptype}` | {'必須' if pname in req else '任意'} | {desc} |")
                if addl:
                    L.append("")
                    L.append("- 未知の追加引数も受け付ける（`additionalProperties: true`）")
            L.append("")
    L.append("---")
    L.append("")
    L.append("参考: `docs/suzumemcp-spec-v0.1.md` §3（ツール露出・`std.*` 22 操作写像）、`docs/suzumemcp-errors-draft.md`（146 エラー）、`docs/structured/events.json`（イベント型）。")
    L.append("")
    return "\n".join(L)


# ---------------------------------------------------------------------------
# main
# ---------------------------------------------------------------------------

CONSOLE_HEADER = (
    "# SuzumeMCP Console API（OpenAPI 3.1）＋ SSE イベント定義\n"
    "# 生成物: docs/gen-spec-exports.py が internal/entry/console と正本 docs/ から決定的に生成する。手編集しない。\n"
    "# 正本: docs/suzumemcp-spec-v0.1.md §2.4 / docs/suzumemcp-spec-oauth-and-files.md\n"
)

API_HEADER = (
    "# SuzumeMCP API Profile（OpenAPI 3.1・/api/v0 最小分）\n"
    "# 生成物: docs/gen-spec-exports.py が internal/entry/api と正本 docs/ から決定的に生成する。手編集しない。\n"
    "# 正本: docs/suzumemcp-spec-v0.1.md §2.5\n"
)


def generated():
    return {
        "docs/openapi-console.yaml": to_yaml(build_console_openapi(), CONSOLE_HEADER),
        "docs/openapi-api.yaml": to_yaml(build_api_openapi(), API_HEADER),
        "docs/mcp-profile.md": build_mcp_profile(),
    }


def main():
    check = "--check" in sys.argv[1:]
    files = generated()
    diffs = []
    for rel, content in files.items():
        path = os.path.join(ROOT, rel)
        if check:
            if not os.path.exists(path):
                diffs.append(rel + " (missing)")
                continue
            with open(path, encoding="utf-8") as f:
                cur = f.read()
            if cur != content:
                diffs.append(rel)
        else:
            with open(path, "w", encoding="utf-8", newline="\n") as f:
                f.write(content)
            print("wrote", rel, len(content), "bytes")
    if check:
        if diffs:
            print("out of date:", ", ".join(diffs))
            return 1
        print("up to date:", ", ".join(sorted(files)))
    return 0


if __name__ == "__main__":
    sys.exit(main())
