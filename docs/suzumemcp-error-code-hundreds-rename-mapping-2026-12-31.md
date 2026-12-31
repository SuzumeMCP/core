# SuzumeMCP エラーコード 百の位ルール 旧→新 対応表（2026-12-31）

更新日: 2026-12-31  
状態: 確定（案 A 百の位ルール・ユーザー承認済み。正本 `suzumemcp-errors-draft.md` へ反映済み）  
目的: 案 A（百の位ルール）適用前の旧番号と適用後の新番号の対応を履歴として保存する。**新規実装では新番号のみを使う**（この文書は移行履歴用であり、コード定義の正本ではない）。

## サマリー

- 変更対象: `SV` / `MC` / `CO` / `AP` / `BO` の既存 90 件を振り直し、新規 `SV_REQ402` を追加 → 計 **91 件**（`NP` 55 件は SNP `v0.2.0` 契約固定で不変）。
- 総数: **145 件 → 146 件**（内訳 `NP 55 / SV 58 / MC 8 / CO 14 / AP 5 / BO 6`、重複 0）。
- 番号が変わったもの: **85 件** / 変わらないもの: **5 件**（`SV_REQ101`・`SV_REQ102`・`MC_PRO101`・`CO_CFG101`・`AP_REQ101`） / 新規: **1 件**（`SV_REQ402`）。
- 旧 `SV_OAU116`（旧「クライアント側 `iss` 不一致」）は前版で Server カタログから削除済み（クライアント実装要件へ移動）。新番号では欠番なし。

## 百の位ルール（新番号の意味）

| 百の位 | 意味 | 対応する HTTP ステータス | 状態 |
| :---: | --- | --- | --- |
| `1xx` | 入力・構文・形式エラー | 400 / 415 | 使用中 |
| `2xx` | 認証・権限・停止・拒否 | 401 / 403 / 423 / 302 拒否 | 使用中 |
| `3xx` | 不存在・ルート・期限切れ・廃止 | 404 / 405 / 410 | 使用中 |
| `4xx` | 競合・前提条件・冪等 | 409 / 412 | 使用中 |
| `5xx` | 制限・上限・容量・レート | 413 / 429 / 507 | 使用中 |
| `6xx` | データ・暗号・ファイル整合性 | — | 将来用予約（未使用） |
| `7xx` | 外部サービス・上流連携失敗 | 502 系 | 将来用予約（未使用） |
| `8xx` | 実験的機能・未対応拡張 | — | 将来用予約（未使用） |
| `9xx` | 内部エラー・一時障害・未実装・タイムアウト | 500 / 501 / 503 / 504 | 使用中 |

※ `NP_*` 55 件は SNP `v0.2.0` の契約で固定のため、百の位ルールは適用しない（旧番号のまま）。

## 旧→新 対応表（全 91 件）

### `SV_REQ`（9 件）

| 旧 Code | `name` | 新 Code | `layer` | HTTP | `retryable` | 備考 |
| --- | --- | --- | --- | ---: | :---: | --- |
| `SV_REQ101` | `BAD_REQUEST` | `SV_REQ101` | protocol | 400 | false | 変更なし |
| `SV_REQ102` | `INVALID_PARAMETER` | `SV_REQ102` | protocol | 400 | false | 変更なし |
| `SV_REQ104` | `UNSUPPORTED_MEDIA_TYPE` | `SV_REQ103` | protocol | 415 | false | 番号変更 |
| `SV_REQ106` | `NOT_FOUND` | `SV_REQ301` | protocol | 404 | false | 番号変更 |
| `SV_REQ107` | `METHOD_NOT_ALLOWED` | `SV_REQ302` | protocol | 405 | false | 番号変更 |
| `SV_REQ108` | `PROFILE_SUNSET` | `SV_REQ303` | protocol | 410 | false | 番号変更 |
| `SV_REQ105` | `IDEMPOTENCY_CONFLICT` | `SV_REQ401` | protocol | 409 | false | 番号変更 |
| —（新規） | `PRECONDITION_FAILED` | `SV_REQ402` | protocol | 412 | false | 新規追加（汎用 412 `PRECONDITION_FAILED`） |
| `SV_REQ103` | `PAYLOAD_TOO_LARGE` | `SV_REQ501` | protocol | 413 | false | 番号変更 |

### `SV_OAU`（19 件）

| 旧 Code | `name` | 新 Code | `layer` | HTTP | `retryable` | 備考 |
| --- | --- | --- | --- | ---: | :---: | --- |
| `SV_OAU103` | `REFRESH_TOKEN_REUSE_OR_INVALID` | `SV_OAU101` | protocol | 400 | false | 番号変更 |
| `SV_OAU104` | `PKCE_INVALID` | `SV_OAU102` | protocol | 400 | false | 番号変更 |
| `SV_OAU106` | `CIMD_FETCH_FAILED` | `SV_OAU103` | protocol | 400 | false | 番号変更 |
| `SV_OAU110` | `INVALID_REDIRECT_URI` | `SV_OAU104` | protocol | 400 | false | 番号変更 |
| `SV_OAU111` | `UNSUPPORTED_RESPONSE_TYPE` | `SV_OAU105` | protocol | 400 | false | 番号変更 |
| `SV_OAU112` | `INVALID_SCOPE` | `SV_OAU106` | protocol | 400 | false | 番号変更 |
| `SV_OAU113` | `UNSUPPORTED_GRANT_TYPE` | `SV_OAU107` | protocol | 400 | false | 番号変更 |
| `SV_OAU114` | `DCR_INVALID_REDIRECT_URI` | `SV_OAU108` | protocol | 400 | false | 番号変更 |
| `SV_OAU115` | `DCR_INVALID_CLIENT_METADATA` | `SV_OAU109` | protocol | 400 | false | 番号変更 |
| `SV_OAU101` | `MISSING_OR_INVALID_CREDENTIALS` | `SV_OAU201` | protocol | 401 | false | 番号変更 |
| `SV_OAU102` | `INVALID_OR_EXPIRED_TOKEN` | `SV_OAU202` | protocol | 401 | false | 番号変更 |
| `SV_OAU105` | `DCR_DENIED` | `SV_OAU203` | protocol | 403 | false | 番号変更 |
| `SV_OAU108` | `AUTH_ACCESS_DENIED` | `SV_OAU204` | protocol | 302 | false | 番号変更 |
| `SV_OAU109` | `INVALID_CLIENT` | `SV_OAU205` | protocol | 401 | false | 番号変更 |
| `SV_OAU118` | `INVALID_DPOP_PROOF` | `SV_OAU206` | protocol | 401 | false | 番号変更 |
| `SV_OAU119` | `INVALID_HTTP_SIGNATURE` | `SV_OAU207` | protocol | 401 | false | 番号変更 |
| `SV_OAU120` | `USE_DPOP_NONCE` | `SV_OAU208` | protocol | 401 | true | 番号変更 |
| `SV_OAU107` | `AUTH_CODE_NOT_FOUND` | `SV_OAU301` | protocol | 404 | false | 番号変更 |
| `SV_OAU117` | `AUTH_CODE_EXPIRED` | `SV_OAU302` | protocol | 410 | false | 番号変更 |

### `SV_AUT`（4 件）

| 旧 Code | `name` | 新 Code | `layer` | HTTP | `retryable` | 備考 |
| --- | --- | --- | --- | ---: | :---: | --- |
| `SV_AUT101` | `INSUFFICIENT_SCOPE` | `SV_AUT201` | grant | 403 | false | 番号変更 |
| `SV_AUT102` | `AUDIENCE_MISMATCH` | `SV_AUT202` | grant | 403 | false | 番号変更 |
| `SV_AUT103` | `PRINCIPAL_DISABLED` | `SV_AUT203` | disabled | 403 | false | 番号変更 |
| `SV_AUT104` | `FEATURE_DISABLED` | `SV_AUT204` | disabled | 403 | false | 番号変更 |

### `SV_APR`（4 件）

| 旧 Code | `name` | 新 Code | `layer` | HTTP | `retryable` | 備考 |
| --- | --- | --- | --- | ---: | :---: | --- |
| `SV_APR101` | `APPROVAL_DENIED` | `SV_APR201` | approval | 403 | false | 番号変更 |
| `SV_APR103` | `APPROVAL_NOT_FOUND` | `SV_APR301` | approval | 404 | false | 番号変更 |
| `SV_APR102` | `APPROVAL_EXPIRED` | `SV_APR302` | approval | 410 | false | 番号変更 |
| `SV_APR104` | `APPROVAL_ALREADY_DECIDED` | `SV_APR401` | approval | 409 | false | 番号変更 |

### `SV_GRD`（3 件）

| 旧 Code | `name` | 新 Code | `layer` | HTTP | `retryable` | 備考 |
| --- | --- | --- | --- | ---: | :---: | --- |
| `SV_GRD101` | `DENY_PATH_BLOCKED` | `SV_GRD201` | guardrail | 403 | false | 番号変更 |
| `SV_GRD102` | `COMMAND_RULE_BLOCKED` | `SV_GRD202` | guardrail | 403 | false | 番号変更 |
| `SV_GRD103` | `EMERGENCY_STOP_ACTIVE` | `SV_GRD203` | stop | 423 | false | 番号変更 |

### `SV_FIL`（10 件）

| 旧 Code | `name` | 新 Code | `layer` | HTTP | `retryable` | 備考 |
| --- | --- | --- | --- | ---: | :---: | --- |
| `SV_FIL104` | `INVALID_PATH` | `SV_FIL101` | protocol | 400 | false | 番号変更 |
| `SV_FIL105` | `INVALID_PATH_MODE` | `SV_FIL102` | protocol | 400 | false | 番号変更 |
| `SV_FIL108` | `ARCHIVE_REJECTED` | `SV_FIL103` | protocol | 400 | false | 番号変更 |
| `SV_FIL110` | `MIME_NOT_ALLOWED` | `SV_FIL104` | protocol | 415 | false | 番号変更 |
| `SV_FIL101` | `FILE_NOT_FOUND` | `SV_FIL301` | protocol | 404 | false | 番号変更 |
| `SV_FIL107` | `VERSION_NOT_FOUND` | `SV_FIL302` | protocol | 404 | false | 番号変更 |
| `SV_FIL102` | `FILE_CONFLICT` | `SV_FIL401` | protocol | 409 | false | 番号変更 |
| `SV_FIL103` | `IF_MATCH_FAILED` | `SV_FIL402` | protocol | 412 | false | 番号変更 |
| `SV_FIL106` | `STORAGE_QUOTA_EXCEEDED` | `SV_FIL501` | quota_server | 507 | false | 番号変更 |
| `SV_FIL109` | `PROBE_UNAVAILABLE` | `SV_FIL901` | protocol | 501 | false | 番号変更 |

### `SV_SHR`（4 件）

| 旧 Code | `name` | 新 Code | `layer` | HTTP | `retryable` | 備考 |
| --- | --- | --- | --- | ---: | :---: | --- |
| `SV_SHR101` | `SHARE_NOT_FOUND` | `SV_SHR301` | protocol | 404 | false | 番号変更 |
| `SV_SHR102` | `SHARE_EXPIRED` | `SV_SHR302` | protocol | 404 | false | 番号変更 |
| `SV_SHR103` | `SHARE_REVOKED` | `SV_SHR303` | protocol | 404 | false | 番号変更 |
| `SV_SHR104` | `SHARE_HITS_EXCEEDED` | `SV_SHR304` | protocol | 404 | false | 番号変更 |

### `SV_DAV`（2 件）

| 旧 Code | `name` | 新 Code | `layer` | HTTP | `retryable` | 備考 |
| --- | --- | --- | --- | ---: | :---: | --- |
| `SV_DAV102` | `WEBDAV_ACCESS_DENIED` | `SV_DAV201` | grant | 403 | false | 番号変更 |
| `SV_DAV101` | `WEBDAV_WRITE_NOT_ALLOWED` | `SV_DAV301` | protocol | 405 | false | 番号変更 |

### `SV_SYS`（3 件）

| 旧 Code | `name` | 新 Code | `layer` | HTTP | `retryable` | 備考 |
| --- | --- | --- | --- | ---: | :---: | --- |
| `SV_SYS101` | `RATE_LIMITED` | `SV_SYS501` | rate_limit | 429 | true | 番号変更 |
| `SV_SYS102` | `SERVICE_UNAVAILABLE` | `SV_SYS901` | protocol | 503 | true | 番号変更 |
| `SV_SYS103` | `INTERNAL_ERROR` | `SV_SYS902` | protocol | 500 | false | 番号変更 |

### `MC_PRO`（4 件）

| 旧 Code | `name` | 新 Code | `layer` | HTTP | `retryable` | 備考 |
| --- | --- | --- | --- | ---: | :---: | --- |
| `MC_PRO101` | `UNSUPPORTED_MCP_VERSION` | `MC_PRO101` | protocol | 400 | false | 変更なし |
| `MC_PRO103` | `MCP_HEADER_MISMATCH` | `MC_PRO102` | protocol | 400 | false | 番号変更 |
| `MC_PRO104` | `MCP_MISSING_CLIENT_CAPABILITY` | `MC_PRO103` | protocol | 400 | false | 番号変更 |
| `MC_PRO102` | `MCP_SESSION_NOT_FOUND` | `MC_PRO301` | protocol | 404 | false | 番号変更 |

### `MC_TOL`（4 件）

| 旧 Code | `name` | 新 Code | `layer` | HTTP | `retryable` | 備考 |
| --- | --- | --- | --- | ---: | :---: | --- |
| `MC_TOL102` | `MCP_INVALID_ARGUMENTS` | `MC_TOL101` | protocol | 400 | false | 番号変更 |
| `MC_TOL101` | `MCP_TARGET_NOT_FOUND` | `MC_TOL301` | protocol | 404 | false | 番号変更 |
| `MC_TOL103` | `MCP_PRECONDITION_FAILED` | `MC_TOL401` | protocol | 409 | false | 番号変更 |
| `MC_TOL104` | `MCP_TOOL_TIMEOUT` | `MC_TOL901` | protocol | 504 | true | 番号変更 |

### `CO_AUT`（9 件）

| 旧 Code | `name` | 新 Code | `layer` | HTTP | `retryable` | 備考 |
| --- | --- | --- | --- | ---: | :---: | --- |
| `CO_AUT101` | `CONSOLE_CLIENT_FORBIDDEN` | `CO_AUT201` | grant | 403 | false | 番号変更 |
| `CO_AUT102` | `REAUTH_REQUIRED` | `CO_AUT202` | protocol | 403 | false | 番号変更 |
| `CO_AUT103` | `CSRF_OR_ORIGIN_INVALID` | `CO_AUT203` | protocol | 403 | false | 番号変更 |
| `CO_AUT104` | `MFA_FAILED` | `CO_AUT204` | protocol | 401 | false | 番号変更 |
| `CO_AUT105` | `CONSOLE_SESSION_EXPIRED` | `CO_AUT205` | protocol | 401 | false | 番号変更 |
| `CO_AUT107` | `CONSOLE_INVALID_DPOP_PROOF` | `CO_AUT206` | protocol | 401 | false | 番号変更 |
| `CO_AUT108` | `CONSOLE_INVALID_HTTP_SIGNATURE` | `CO_AUT207` | protocol | 401 | false | 番号変更 |
| `CO_AUT109` | `CONSOLE_USE_DPOP_NONCE` | `CO_AUT208` | protocol | 401 | true | 番号変更 |
| `CO_AUT106` | `CONSOLE_RATE_LIMITED` | `CO_AUT501` | protocol | 429 | true | 番号変更 |

### `CO_CFG`（1 件）

| 旧 Code | `name` | 新 Code | `layer` | HTTP | `retryable` | 備考 |
| --- | --- | --- | --- | ---: | :---: | --- |
| `CO_CFG101` | `INVALID_CONFIG` | `CO_CFG101` | protocol | 400 | false | 変更なし |

### `CO_RES`（3 件）

| 旧 Code | `name` | 新 Code | `layer` | HTTP | `retryable` | 備考 |
| --- | --- | --- | --- | ---: | :---: | --- |
| `CO_RES101` | `CONSOLE_RESOURCE_NOT_FOUND` | `CO_RES301` | protocol | 404 | false | 番号変更 |
| `CO_RES102` | `PAIRING_STATE_CONFLICT` | `CO_RES401` | protocol | 409 | false | 番号変更 |
| `CO_RES103` | `LAST_ADMIN_PROTECTED` | `CO_RES402` | protocol | 409 | false | 番号変更 |

### `CO_SSE`（1 件）

| 旧 Code | `name` | 新 Code | `layer` | HTTP | `retryable` | 備考 |
| --- | --- | --- | --- | ---: | :---: | --- |
| `CO_SSE101` | `SSE_CHALLENGE_INVALID` | `CO_SSE201` | protocol | 401 | false | 番号変更 |

### `AP_UPL`（4 件）

| 旧 Code | `name` | 新 Code | `layer` | HTTP | `retryable` | 備考 |
| --- | --- | --- | --- | ---: | :---: | --- |
| `AP_UPL103` | `UPLOAD_INVALID_CHUNK` | `AP_UPL101` | protocol | 400 | false | 番号変更 |
| `AP_UPL101` | `UPLOAD_NOT_FOUND` | `AP_UPL301` | protocol | 404 | false | 番号変更 |
| `AP_UPL102` | `UPLOAD_EXPIRED` | `AP_UPL302` | protocol | 410 | false | 番号変更 |
| `AP_UPL104` | `UPLOAD_CHECKSUM_MISMATCH` | `AP_UPL401` | protocol | 409 | false | 番号変更 |

### `AP_REQ`（1 件）

| 旧 Code | `name` | 新 Code | `layer` | HTTP | `retryable` | 備考 |
| --- | --- | --- | --- | ---: | :---: | --- |
| `AP_REQ101` | `INVALID_PAGINATION` | `AP_REQ101` | protocol | 400 | false | 変更なし |

### `BO_RES`（3 件）

| 旧 Code | `name` | 新 Code | `layer` | HTTP | `retryable` | 備考 |
| --- | --- | --- | --- | ---: | :---: | --- |
| `BO_RES101` | `BOARD_RESOURCE_NOT_FOUND` | `BO_RES301` | protocol | 404 | false | 番号変更 |
| `BO_RES102` | `RECIPIENT_NOT_FOUND` | `BO_RES302` | protocol | 404 | false | 番号変更 |
| `BO_RES103` | `ATTACHMENT_NOT_FOUND` | `BO_RES303` | protocol | 404 | false | 番号変更 |

### `BO_REQ`（1 件）

| 旧 Code | `name` | 新 Code | `layer` | HTTP | `retryable` | 備考 |
| --- | --- | --- | --- | ---: | :---: | --- |
| `BO_REQ101` | `BOARD_PAYLOAD_TOO_LARGE` | `BO_REQ501` | protocol | 413 | false | 番号変更 |

### `BO_AUT`（1 件）

| 旧 Code | `name` | 新 Code | `layer` | HTTP | `retryable` | 備考 |
| --- | --- | --- | --- | ---: | :---: | --- |
| `BO_AUT101` | `BOARD_ACCESS_DENIED` | `BO_AUT201` | grant | 403 | false | 番号変更 |

### `BO_SYS`（1 件）

| 旧 Code | `name` | 新 Code | `layer` | HTTP | `retryable` | 備考 |
| --- | --- | --- | --- | ---: | :---: | --- |
| `BO_SYS101` | `BOARD_RATE_LIMITED` | `BO_SYS501` | rate_limit | 429 | true | 番号変更 |

