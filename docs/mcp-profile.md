# SuzumeMCP MCP Profile 仕様（ツールスキーマ・呼び出し規約）

更新日: 2027-01-01  
状態: 確定仕様（正本 `docs/suzumemcp-spec-v0.1.md` §3・`docs/suzumemcp-errors-draft.md` の外出し。`docs/gen-spec-exports.py` が `tools/list` golden と正本から決定的に生成する）  
対象: `SuzumeMCP/server` の MCP Profile `/mcp`（MCP `2026-07-28` 正＋Legacy 3 版）

---

## 1. トランスポートとプロトコル版

| Method | Path | 役割 |
| --- | --- | --- |
| POST | `/mcp` | JSON-RPC 2.0 受信。`2026-07-28` は**ステートレス**（`Mcp-Session-Id` なし・`initialize` 任意）。Legacy は `initialize` で `Mcp-Session-Id` を発行するステートフル |
| GET | `/mcp` | SSE ストリーム（`text/event-stream`、`: connected` の後 15 秒ごとに `: ping`） |
| DELETE | `/mcp` | Legacy セッション終了（`Mcp-Session-Id` 必須、応答 `{"terminated": true}`）。modern（`MCP-Protocol-Version: 2026-07-28`）では `405 SV_REQ302`＋`Allow: GET, POST` |

- **対応版**: modern `2026-07-28`（正・ステートレス）／Legacy `2025-11-25`・`2025-06-18`・`2025-03-26`（新しい順）。
- **Legacy `initialize`**: `params.protocolVersion` が未対応なら `2025-11-25` にネゴシエーションし、`Mcp-Session-Id` ヘッダと `MCP-Protocol-Version` を返す（Legacy セッションの idle TTL は 24 時間）。
- **modern（`2026-07-28`）の必須条件**: 各リクエストに `MCP-Protocol-Version: 2026-07-28` ヘッダ、`params._meta.protocolVersion = "2026-07-28"`、`Mcp-Method` ヘッダ（method と一致）、`params.name` があるときは `Mcp-Name` ヘッダも一致。欠落・不一致は `-32020`（`MC_PRO102`）、未対応版は `-32022`（`MC_PRO101`、`data.supported` / `data.requested`）。
- **capabilities**: サーバーは `tools`（`listChanged: false`）のみ広告する。resources / prompts は提供しない（`resources/list`・`resources/read`・`resources/templates/list`・`prompts/list`・`prompts/get` は `-32602`＋`MC_TOL301`）。
- **通知**: `id` のない `notifications/*` は `202 Accepted`（本文なし）。それ以外の id なしリクエストは `-32600`。
- **リクエストサイズ上限**: `POST /mcp` の本文は 1 MiB（超過は 413 `SV_REQ501`）。

## 2. 認証・Audience

- `Authorization: Bearer <Opaque トークン>`（OAuth アクセストークンまたは静的 Bearer、**`aud=mcp` 必須**）。DPoP（`ES256`）は `DPoP` ヘッダ＋`Authorization: DPoP <token>`。
- 認証・Audience の失敗は JSON-RPC ではなく **HTTP ステータス＋`WWW-Authenticate`（`resource_metadata` 必須）＋共通エラー JSON** で返す: 欠落 `401 SV_OAU201`、不正・期限切れ `401 SV_OAU202`、別 Audience `403 SV_AUT202`、スコープ不足 `403 SV_AUT201`（`error="insufficient_scope"`）、`mcp.static_bearer_enabled=false` の静的 Bearer は `403 SV_AUT204`。
- 各ツールは `core.MCPCallTool` を通り、`authz.Evaluate()`（`disabled` ＞ `stops` ＞ `signs` ＞ `guardrails` ＞ `grants` ＞ 既定拒否）と `jobs.Enqueue()` を必ず経由する。MCP 独自の認可判定は持たない。

## 3. JSON-RPC メソッドとエラー対応

| Method | 役割 |
| --- | --- |
| `initialize` | サーバー情報（`serverInfo: {name: "SuzumeMCP", version: "0.1.0"}`）と対応版・capabilities を返す |
| `ping` | 空オブジェクトを返す |
| `tools/list` | 露出中のツール一覧 `{tools: [{name, description, inputSchema}]}`（§4 の露出ルール） |
| `tools/call` | `params: {name, arguments?, _meta?}` でツールを実行（§5） |

**JSON-RPC エラー対応（一意ルール）**:

| JSON-RPC `error.code` | `error.data.suzume_code` | HTTP ステータス | 発生条件 |
| --- | --- | --- | --- |
| `-32700` | （なし） | 400 | 本文が JSON として不正（ParseError） |
| `-32600` | （なし） | 400 | `jsonrpc != "2.0"`・method 欠落・id 不正・id なし非通知 等 |
| `-32601` | （なし） | modern 404 / Legacy 200 | 未知の method（MethodNotFound） |
| `-32602` | `MC_TOL301` | 200 | 不明なツール・存在しないリソース/プロンプト |
| `-32602` | `MC_TOL101` | 200 | `tools/call` 引数の JSON Schema 違反・`params.name` 欠落・引数がオブジェクトでない |
| `-32020` | `MC_PRO102` | 400 | modern の `_meta` / `MCP-Protocol-Version` / `Mcp-Method` / `Mcp-Name` の欠落・不一致 |
| `-32021` | `MC_PRO103` | 400 | ツールが必要とする client capability の未宣言（`data.requiredCapabilities`） |
| `-32022` | `MC_PRO101` | 400 | 未対応プロトコル版（`data.supported` / `data.requested`） |
| `-32603` | （なし） | 500 | 内部エラー |
| （Legacy セッションのみ） | `MC_PRO301` | 404 | `Mcp-Session-Id` 不在・期限切れ（modern では発行しない） |

**ツール実行失敗は JSON-RPC `error` に載せない**: すべて HTTP 200 の `result.isError: true`（`content[0].text` に共通エラー JSON の文字列）。対象は `MC_TOL401`・`MC_TOL901` と全 `NP_*`・`SV_*`・`CO_*`・`AP_*`・`BO_*`。`result.isError` の付かない成功時も `content: [{type: "text", text: "<結果 JSON>"}]` で返す。

## 4. ツール露出ルール

- **標準（つねに `tools/list` に表示）**: 表の 55 ツール。Node 未接続・非対応でも維持し、実行時に構造化エラーで返す（接続状態と対応 capability は `briefing` で判定できる）。
- **`ai_*`（オプション・既定非露出）**: `mcp.ai_tools_enabled`（既定 `false`）または実行時 features が true のときだけ `tools/list` に出す。false のとき呼び出すと `-32602`＋`MC_TOL301`。`ai_task` は client capability `sampling` が必要（未宣言は `-32021`＋`MC_PRO103`）。
- **`dev.*`（実験・2 段階ゲート）**: `experimental.enabled=true` かつ `experimental_features[op]=true` の `dev.*` 操作だけを `dev_` プレフィックス付きのツール（例: `dev.acme.echo` → `dev_acme_echo`）として `tools/list` に追加する。引数は `{node_id, args?, timeout_ms?, async?, idempotency_key?}` で `node_call` と同じ実行経路。
- **`x.*` / 未定義 `dev.*`**: `node_ops` / `node_call` 経由。管理者が `/console/v0/mcp-aliases` に登録した `x.*` エイリアスの短い別名昇格は正本 §3.1 の規定による（本 golden 59 ツールには含まれない）。
- ツール入力の検証は registry の `inputSchema` の JSON Schema サブセット（`type` / `properties` / `required` / `additionalProperties` / `items` / `enum` / `const` / `minimum` / `maximum` / `minLength` / `maxLength` / `pattern` / `minItems` / `maxItems` / `anyOf` / `oneOf` / `allOf`）。違反は `-32602`＋`MC_TOL101`。

## 5. 呼び出し規約

- **結果**: `result = {content: [{type: "text", text: <JSON 文字列>}], isError?: true}`。`isError` は失敗時のみ `true`。
- **`$suzume_ref` 返却**: 成功結果の JSON が 64 KiB を超えるとき、Server は結果を CAS に保存して `$suzume_ref` エンベロープ（`cas:<sha256>` 参照）を `content[0].text` に返す。許可スキームは `cas:<sha256>` と `node://<node_id>/...` のみで、解決時に呼び出し元の `grants` / `guardrails` / `stops` を再評価する。`command_run` 等の文字列展開ツールでは `$suzume_ref` を禁止する。
- **冪等キー**: 変更系ツールは任意の `idempotency_key` を受け付ける（`^[A-Za-z0-9._:-]+$`、最大 128 文字）。job を伴うツールは `jobs.Enqueue` 経由で `idempotency_keys`（TTL 24 時間）、job を伴わない MCP 変更系（`mail_send`・`file_write`・`file_edit`・`file_share_create`・`board_post_create` 等）も同じ `idempotency_keys`（`endpoint='mcp:<tool>'`、`response_json_enc` は AES-256-GCM(KEK) 暗号化保存）へ統合する。同一キー＋別引数は `409 SV_REQ401`、ヒット時も現在の認可を再評価し、機微応答はキャッシュしない。
- **非同期ジョブ**: `command_run`・`node_call`・`screenshot` 等は `job_id` を返す。状態・出力は `job_get`、中止は `job_cancel`、一覧は `jobs_list`。承認待ちはエラーではなく `status: "pending"` で返り、却下は `SV_APR201`。
- **経路と権限**: ファイル系は `/server/...`（`server_file.*`）と `/nodes/<node_id>/...`（`node_file.*`）。`path_mode` は既定 `"posix"`、`"native"` は `node_id` 必須（欠落は `SV_FIL102`）。`command_run` はネイティブ実パスのみ（POSIX 仮想パス禁止）。
- **イベント**: `briefing(after=<seq>)` は `GET /api/v0/events` と同一のエンベロープ `{seq, stream_epoch, type, created_at, data}` とカーソルを返す。イベント型: `mail.received`、`board.updated`、`approval.resolved`、`job.finished`、`schema.changed`。

## 6. ツール一覧（59 ツール = 標準 55 ＋ オプション `ai_*` 4）

すべてのツールの `inputSchema` は `additionalProperties: false`（`ai_*` の一部は true）。完全な JSON Schema は `tools/list` 応答（golden: `internal/entry/mcp/testdata/tools_list_ai_enabled.golden.json`、`ai_*` なしは `tools_list_default.golden.json`）と一致する。

### 共通・状況・拡張

| ツール | 概要 |
| --- | --- |
| `whoami` | Return the calling principal's id, name, kind, status, wake_policy and grant summary. |
| `briefing` | With no arguments: a snapshot of Nodes, capabilities, signs, guides and latest seq/stream_epoch. With after: the differential event feed (same cursor as GET /api/v0/events). |
| `check_access` | Evaluate the multi-layer guardrails/grants/approval decision for a prospective operation without executing it. |
| `directory_list` | List members (owner / ai / node) of this Server. |
| `node_sign_set` | Set the usage sign of a Node: free, in_use or forbidden. |
| `jobs_list` | List the caller's asynchronous jobs newest first. |
| `job_get` | Get the state and output of one of the caller's jobs. |
| `job_cancel` | Request cancellation of one of the caller's cancellable jobs. |
| `approvals_list` | List the caller's approval requests and their results. |
| `approval_get` | Get the details and state of one of the caller's approval requests. |
| `guides_list` | List approved guides (standard; always exposed). |
| `guide_get` | Get the body of one approved guide. |
| `guide_propose` | Propose a new guide or an update to an existing approved guide. |
| `guide_proposals_list` | List the caller's guide proposals. |
| `guide_proposal_get` | Get the details of one of the caller's guide proposals. |
| `node_ops` | List the declared operations (dev.* / x.* and std.*) of a Node with input_schema, risk and exclusive group. |
| `node_call` | Execute a declared dev.* / x.* operation on a Node through jobs.Enqueue (guardrails evaluated per node_id+op; long jobs return job_id; large output returns $suzume_ref). |

#### `whoami`

Return the calling principal's id, name, kind, status, wake_policy and grant summary.

- 引数なし（`additionalProperties: false`）

#### `briefing`

With no arguments: a snapshot of Nodes, capabilities, signs, guides and latest seq/stream_epoch. With after: the differential event feed (same cursor as GET /api/v0/events).

| 引数 | 型・制約 | 必須 | 説明 |
| --- | --- | --- | --- |
| `after` | `integer（≥ 0）` | 任意 | Return events with seq > after. |
| `limit` | `integer（≥ 1、≤ 200）` | 任意 | Page size (1..200). |
| `stream_epoch` | `string（maxLength 128）` | 任意 | Expected stream_epoch; mismatch sets resync_required. |

#### `check_access`

Evaluate the multi-layer guardrails/grants/approval decision for a prospective operation without executing it.

| 引数 | 型・制約 | 必須 | 説明 |
| --- | --- | --- | --- |
| `command` | `string` | 任意 | Command line for command_rules evaluation. |
| `node_id` | `string` | 任意 | Target Node id. |
| `operation` | `string` | 任意 | SNP or tool operation name (for example std.shell.exec). |
| `path` | `string` | 任意 | Virtual or native path to evaluate. |
| `path_mode` | `string（列挙: posix / native）` | 任意 | Path mode: posix (default; /server/... or /nodes/<node_id>/<mount>/...) or native (requires node_id). |
| `resource` | `string` | 任意 | Grant resource (for example server_file.read, node_file.read, command.run). |

#### `directory_list`

List members (owner / ai / node) of this Server.

- 引数なし（`additionalProperties: false`）

#### `node_sign_set`

Set the usage sign of a Node: free, in_use or forbidden.

| 引数 | 型・制約 | 必須 | 説明 |
| --- | --- | --- | --- |
| `expires_at` | `integer（≥ 0）` | 任意 | Optional expiry (Unix seconds). |
| `node_id` | `string（minLength 1）` | 必須 | Target Node id. |
| `state` | `string（列挙: free / in_use / forbidden）` | 必須 | Sign state to set. |

#### `jobs_list`

List the caller's asynchronous jobs newest first.

| 引数 | 型・制約 | 必須 | 説明 |
| --- | --- | --- | --- |
| `limit` | `integer（≥ 1、≤ 200）` | 任意 | Maximum rows (1..200). |
| `node_id` | `string` | 任意 | Optional Node id filter. |
| `state` | `string` | 任意 | Optional job state filter. |

#### `job_get`

Get the state and output of one of the caller's jobs.

| 引数 | 型・制約 | 必須 | 説明 |
| --- | --- | --- | --- |
| `job_id` | `string` | 必須 | Job id. |

#### `job_cancel`

Request cancellation of one of the caller's cancellable jobs.

| 引数 | 型・制約 | 必須 | 説明 |
| --- | --- | --- | --- |
| `job_id` | `string` | 必須 | Job id. |
| `reason` | `string` | 任意 | Optional cancellation reason. |

#### `approvals_list`

List the caller's approval requests and their results.

| 引数 | 型・制約 | 必須 | 説明 |
| --- | --- | --- | --- |
| `status` | `string` | 任意 | Optional approval status filter. |

#### `approval_get`

Get the details and state of one of the caller's approval requests.

| 引数 | 型・制約 | 必須 | 説明 |
| --- | --- | --- | --- |
| `approval_id` | `string` | 必須 | Approval id. |

#### `guides_list`

List approved guides (standard; always exposed).

- 引数なし（`additionalProperties: false`）

#### `guide_get`

Get the body of one approved guide.

| 引数 | 型・制約 | 必須 | 説明 |
| --- | --- | --- | --- |
| `guide_id` | `string` | 必須 | Guide id. |

#### `guide_propose`

Propose a new guide or an update to an existing approved guide.

| 引数 | 型・制約 | 必須 | 説明 |
| --- | --- | --- | --- |
| `body` | `string` | 必須 | Proposal body. |
| `guide_id` | `string` | 任意 | Existing guide id when proposing an update. |
| `title` | `string（minLength 1、maxLength 200）` | 必須 | Proposal title. |

#### `guide_proposals_list`

List the caller's guide proposals.

| 引数 | 型・制約 | 必須 | 説明 |
| --- | --- | --- | --- |
| `status` | `string` | 任意 | Optional proposal status filter. |

#### `guide_proposal_get`

Get the details of one of the caller's guide proposals.

| 引数 | 型・制約 | 必須 | 説明 |
| --- | --- | --- | --- |
| `proposal_id` | `string` | 必須 | Proposal id. |

#### `node_ops`

List the declared operations (dev.* / x.* and std.*) of a Node with input_schema, risk and exclusive group.

| 引数 | 型・制約 | 必須 | 説明 |
| --- | --- | --- | --- |
| `node_id` | `string（minLength 1）` | 必須 | Target Node id. |

#### `node_call`

Execute a declared dev.* / x.* operation on a Node through jobs.Enqueue (guardrails evaluated per node_id+op; long jobs return job_id; large output returns $suzume_ref).

| 引数 | 型・制約 | 必須 | 説明 |
| --- | --- | --- | --- |
| `args` | `object` | 任意 | Operation arguments validated against the declared input_schema. |
| `async` | `boolean` | 任意 | Return the job id immediately. |
| `idempotency_key` | `string（minLength 1、maxLength 128、pattern ^[A-Za-z0-9._:-]+$）` | 任意 | Idempotency key: a retried change call with the same key and arguments replays the first result instead of executing twice (24 h). |
| `node_id` | `string（minLength 1）` | 必須 | Target Node id. |
| `op` | `string（minLength 3）` | 必須 | Operation name (for example dev.acme.echo or x.acme.echo). |
| `timeout_ms` | `integer（≥ 1、≤ 86400000）` | 任意 | Job timeout in milliseconds (default 60000). |

### コミュニケーション

| ツール | 概要 |
| --- | --- |
| `mail_list` | List internal mail visible to the caller. |
| `mail_get` | Get one internal mail message. |
| `mail_send` | Send an internal mail message (accepts idempotency_key). |
| `board_threads_list` | List shared Board threads. |
| `board_thread_get` | Get one Board thread with its posts. |
| `board_thread_create` | Create a Board thread (accepts idempotency_key). |
| `board_post_create` | Reply to a Board thread (accepts idempotency_key). |

#### `mail_list`

List internal mail visible to the caller.

| 引数 | 型・制約 | 必須 | 説明 |
| --- | --- | --- | --- |
| `limit` | `integer（≥ 1、≤ 200）` | 任意 | Maximum messages (1..200). |

#### `mail_get`

Get one internal mail message.

| 引数 | 型・制約 | 必須 | 説明 |
| --- | --- | --- | --- |
| `mail_id` | `string` | 必須 | Mail id. |

#### `mail_send`

Send an internal mail message (accepts idempotency_key).

| 引数 | 型・制約 | 必須 | 説明 |
| --- | --- | --- | --- |
| `attachment_ids` | `array<string>` | 任意 | Attachment ids to link. |
| `body` | `string` | 必須 | Mail body (UTF-8). |
| `idempotency_key` | `string（minLength 1、maxLength 128、pattern ^[A-Za-z0-9._:-]+$）` | 任意 | Idempotency key: a retried change call with the same key and arguments replays the first result instead of executing twice (24 h). |
| `notify` | `object` | 任意 | Optional notify object. |
| `refs` | `object` | 任意 | Optional refs object. |
| `subject` | `string（minLength 1、maxLength 512）` | 必須 | Mail subject. |
| `thread_id` | `string` | 任意 | Optional Board thread id. |
| `to` | `array<string>（minItems 1、maxItems 50）` | 必須 | Recipient principal ids or names. |
| `urgency` | `string（列挙: low / normal / high / urgent）` | 任意 | Urgency. |

#### `board_threads_list`

List shared Board threads.

| 引数 | 型・制約 | 必須 | 説明 |
| --- | --- | --- | --- |
| `limit` | `integer（≥ 1、≤ 200）` | 任意 | Maximum threads (1..200). |

#### `board_thread_get`

Get one Board thread with its posts.

| 引数 | 型・制約 | 必須 | 説明 |
| --- | --- | --- | --- |
| `thread_id` | `string` | 必須 | Thread id. |

#### `board_thread_create`

Create a Board thread (accepts idempotency_key).

| 引数 | 型・制約 | 必須 | 説明 |
| --- | --- | --- | --- |
| `body` | `string` | 任意 | Optional first post body. |
| `idempotency_key` | `string（minLength 1、maxLength 128、pattern ^[A-Za-z0-9._:-]+$）` | 任意 | Idempotency key: a retried change call with the same key and arguments replays the first result instead of executing twice (24 h). |
| `title` | `string（minLength 1、maxLength 256）` | 必須 | Thread title. |

#### `board_post_create`

Reply to a Board thread (accepts idempotency_key).

| 引数 | 型・制約 | 必須 | 説明 |
| --- | --- | --- | --- |
| `body` | `string（minLength 1）` | 必須 | Post body. |
| `idempotency_key` | `string（minLength 1、maxLength 128、pattern ^[A-Za-z0-9._:-]+$）` | 任意 | Idempotency key: a retried change call with the same key and arguments replays the first result instead of executing twice (24 h). |
| `thread_id` | `string` | 必須 | Thread id. |

### ファイル（仮想 POSIX ツリー＋CAS）

| ツール | 概要 |
| --- | --- |
| `file_list` | List a folder under /server (server_file.read) or a Node mount under /nodes/<node_id>/<mount>/... (std.fs.list via jobs.Enqueue). |
| `file_stat` | Get metadata of a file or folder (/server/... or Node path mapped to std.fs.stat). |
| `file_read` | Read a file by byte range (offset/length) or by 1-based line range (line_start/line_count), with optional content encoding (utf8, utf8_bom, utf16le, utf16be, cp932, shift_jis [alias of cp932] or base64 for raw bytes). /server/... reads the CAS; Node paths map to std.fs.read and accept only offset/length and encoding=base64. |
| `file_write` | Create, overwrite or append a file (/server maps to the CAS; Node paths map to std.fs.write; accepts if_match, encoding and idempotency_key). |
| `file_edit` | Replace one exact occurrence of old_string with new_string in a text file (accepts encoding, if_match and idempotency_key). Node paths follow std.fs.read -> Server-side diff -> std.fs.write + if_match through the job queue. |
| `file_mkdir` | Create a folder (/server/... folder row; Node paths map to std.fs.mkdir). |
| `file_copy` | Copy a /server file to another /server path (accepts overwrite and idempotency_key). |
| `file_move` | Move/rename a file (/server paths; Node paths on the same Node map to std.fs.move; accepts idempotency_key). |
| `file_delete` | Delete a file (/server matches std.fs.delete; Node paths map to std.fs.delete; accepts idempotency_key). |
| `file_search` | Search /server file names and paths (server-side processing). |
| `file_archive` | Create a zip archive of /server paths as a new CAS blob. |
| `file_extract` | Extract a CAS zip archive into /server (zip slip and zip bomb defenses apply). |
| `file_probe` | Lightweight metadata probe of a CAS blob (by sha256 or /server path). |
| `file_versions` | List the generations of a /server logical file (by file_id or path). |
| `file_restore` | Restore an older generation of a /server file as a new version. |
| `file_share_create` | Create a /f/{token} share link for a /server file (CAS only; SV_AUT204 when sharing is disabled). |
| `file_share_list` | List the caller's active share links (tokens are never re-shown). |
| `file_share_revoke` | Revoke one of the caller's share links. |
| `file_stats` | Return storage and deduplication statistics. |

#### `file_list`

List a folder under /server (server_file.read) or a Node mount under /nodes/<node_id>/<mount>/... (std.fs.list via jobs.Enqueue).

| 引数 | 型・制約 | 必須 | 説明 |
| --- | --- | --- | --- |
| `cursor` | `string` | 任意 | Opaque continuation cursor (Node listing). |
| `limit` | `integer（≥ 1、≤ 500）` | 任意 | Maximum entries. |
| `node_id` | `string` | 任意 | Node id (with path_mode native or /nodes paths). |
| `path` | `string` | 任意 | Folder path (/server/... default /server, or /nodes/<node_id>/<mount>/...). |
| `path_mode` | `string（列挙: posix / native）` | 任意 | Path mode: posix (default; /server/... or /nodes/<node_id>/<mount>/...) or native (requires node_id). |

#### `file_stat`

Get metadata of a file or folder (/server/... or Node path mapped to std.fs.stat).

| 引数 | 型・制約 | 必須 | 説明 |
| --- | --- | --- | --- |
| `node_id` | `string` | 任意 | Node id (with path_mode native). |
| `path` | `string` | 必須 | Path (/server/... or /nodes/<node_id>/<mount>/...). |
| `path_mode` | `string（列挙: posix / native）` | 任意 | Path mode: posix (default; /server/... or /nodes/<node_id>/<mount>/...) or native (requires node_id). |

#### `file_read`

Read a file by byte range (offset/length) or by 1-based line range (line_start/line_count), with optional content encoding (utf8, utf8_bom, utf16le, utf16be, cp932, shift_jis [alias of cp932] or base64 for raw bytes). /server/... reads the CAS; Node paths map to std.fs.read and accept only offset/length and encoding=base64.

| 引数 | 型・制約 | 必須 | 説明 |
| --- | --- | --- | --- |
| `encoding` | `string` | 任意 | Content encoding: utf8, utf8_bom, utf16le, utf16be, cp932, shift_jis (alias of cp932) or base64 (raw bytes, no conversion). Omit for the default (utf8 text, or content_base64 for binary). Unknown encodings return NP_ENC401; strict conversion failures return NP_ENC402. |
| `length` | `integer（≥ 1）` | 任意 | Byte length to return. Cannot be combined with line_start/line_count. |
| `line_count` | `integer` | 任意 | Number of lines to return starting at line_start (must be >= 1; SV_REQ102 otherwise). Default: to the end of the file. Cannot be combined with offset/length. |
| `line_start` | `integer` | 任意 | 1-based first line to return (must be >= 1; a smaller value is 400 SV_REQ102). Cannot be combined with offset/length (also SV_REQ102). |
| `node_id` | `string` | 任意 | Node id (with path_mode native). |
| `offset` | `integer（≥ 0）` | 任意 | Byte offset (default 0). Cannot be combined with line_start/line_count. |
| `path` | `string` | 必須 | File path (/server/... or /nodes/<node_id>/<mount>/...). |
| `path_mode` | `string（列挙: posix / native）` | 任意 | Path mode: posix (default; /server/... or /nodes/<node_id>/<mount>/...) or native (requires node_id). |

#### `file_write`

Create, overwrite or append a file (/server maps to the CAS; Node paths map to std.fs.write; accepts if_match, encoding and idempotency_key).

| 引数 | 型・制約 | 必須 | 説明 |
| --- | --- | --- | --- |
| `content` | `string` | 必須 | File content (UTF-8 text or binary string; with encoding=base64, base64 text decoded to raw bytes). |
| `encoding` | `string` | 任意 | Content encoding used to store content: utf8, utf8_bom, utf16le, utf16be, cp932, shift_jis (alias of cp932) or base64 (content is base64 text decoded to raw bytes). Omit to store content as UTF-8 / raw bytes. Unknown encodings return NP_ENC401; strict conversion failures return NP_ENC402. |
| `idempotency_key` | `string（minLength 1、maxLength 128、pattern ^[A-Za-z0-9._:-]+$）` | 任意 | Idempotency key: a retried change call with the same key and arguments replays the first result instead of executing twice (24 h). |
| `if_match` | `string` | 任意 | CAS precondition (SHA-256, ETag or version). |
| `mime_type` | `string` | 任意 | Optional MIME type override. |
| `mode` | `string（列挙: create / overwrite / append）` | 任意 | Write mode (default overwrite). |
| `node_id` | `string` | 任意 | Node id (with path_mode native). |
| `path` | `string` | 必須 | File path (/server/... or /nodes/<node_id>/<mount>/...). |
| `path_mode` | `string（列挙: posix / native）` | 任意 | Path mode: posix (default; /server/... or /nodes/<node_id>/<mount>/...) or native (requires node_id). |

#### `file_edit`

Replace one exact occurrence of old_string with new_string in a text file (accepts encoding, if_match and idempotency_key). Node paths follow std.fs.read -> Server-side diff -> std.fs.write + if_match through the job queue.

| 引数 | 型・制約 | 必須 | 説明 |
| --- | --- | --- | --- |
| `encoding` | `string` | 任意 | Character encoding of the file and of old_string/new_string: utf8, utf8_bom, utf16le, utf16be, cp932, shift_jis (alias of cp932); base64 treats old_string/new_string as base64-encoded raw bytes. Omit for UTF-8 text. Unknown encodings return NP_ENC401; strict conversion failures return NP_ENC402. |
| `idempotency_key` | `string（minLength 1、maxLength 128、pattern ^[A-Za-z0-9._:-]+$）` | 任意 | Idempotency key: a retried change call with the same key and arguments replays the first result instead of executing twice (24 h). |
| `if_match` | `string` | 任意 | CAS precondition. |
| `new_string` | `string` | 必須 | Replacement text. With encoding=base64, base64-encoded raw bytes. |
| `node_id` | `string` | 任意 | Node id (with path_mode native). |
| `old_string` | `string（minLength 1）` | 必須 | Exact text to replace (must match once). With encoding=base64, base64-encoded raw bytes. |
| `path` | `string` | 必須 | File path (/server/... or /nodes/...). |
| `path_mode` | `string（列挙: posix / native）` | 任意 | Path mode: posix (default; /server/... or /nodes/<node_id>/<mount>/...) or native (requires node_id). |

#### `file_mkdir`

Create a folder (/server/... folder row; Node paths map to std.fs.mkdir).

| 引数 | 型・制約 | 必須 | 説明 |
| --- | --- | --- | --- |
| `node_id` | `string` | 任意 | Node id (with path_mode native). |
| `parents` | `boolean` | 任意 | Create missing ancestors. |
| `path` | `string` | 必須 | Folder path. |
| `path_mode` | `string（列挙: posix / native）` | 任意 | Path mode: posix (default; /server/... or /nodes/<node_id>/<mount>/...) or native (requires node_id). |

#### `file_copy`

Copy a /server file to another /server path (accepts overwrite and idempotency_key).

| 引数 | 型・制約 | 必須 | 説明 |
| --- | --- | --- | --- |
| `dst` | `string` | 必須 | Destination /server path. |
| `idempotency_key` | `string（minLength 1、maxLength 128、pattern ^[A-Za-z0-9._:-]+$）` | 任意 | Idempotency key: a retried change call with the same key and arguments replays the first result instead of executing twice (24 h). |
| `overwrite` | `boolean` | 任意 | Replace an existing destination. |
| `src` | `string` | 必須 | Source /server path. |

#### `file_move`

Move/rename a file (/server paths; Node paths on the same Node map to std.fs.move; accepts idempotency_key).

| 引数 | 型・制約 | 必須 | 説明 |
| --- | --- | --- | --- |
| `dst` | `string` | 必須 | Destination path. |
| `idempotency_key` | `string（minLength 1、maxLength 128、pattern ^[A-Za-z0-9._:-]+$）` | 任意 | Idempotency key: a retried change call with the same key and arguments replays the first result instead of executing twice (24 h). |
| `overwrite` | `boolean` | 任意 | Replace an existing destination. |
| `src` | `string` | 必須 | Source path. |

#### `file_delete`

Delete a file (/server matches std.fs.delete; Node paths map to std.fs.delete; accepts idempotency_key).

| 引数 | 型・制約 | 必須 | 説明 |
| --- | --- | --- | --- |
| `idempotency_key` | `string（minLength 1、maxLength 128、pattern ^[A-Za-z0-9._:-]+$）` | 任意 | Idempotency key: a retried change call with the same key and arguments replays the first result instead of executing twice (24 h). |
| `node_id` | `string` | 任意 | Node id (with path_mode native). |
| `path` | `string` | 必須 | File path. |
| `path_mode` | `string（列挙: posix / native）` | 任意 | Path mode: posix (default; /server/... or /nodes/<node_id>/<mount>/...) or native (requires node_id). |

#### `file_search`

Search /server file names and paths (server-side processing).

| 引数 | 型・制約 | 必須 | 説明 |
| --- | --- | --- | --- |
| `folder` | `string` | 任意 | Folder to search (default /server). |
| `limit` | `integer（≥ 1、≤ 200）` | 任意 | Maximum results. |
| `query` | `string（minLength 1）` | 必須 | Case-insensitive substring. |

#### `file_archive`

Create a zip archive of /server paths as a new CAS blob.

| 引数 | 型・制約 | 必須 | 説明 |
| --- | --- | --- | --- |
| `paths` | `array<string>（minItems 1）` | 必須 | Virtual /server paths (files or folders). |

#### `file_extract`

Extract a CAS zip archive into /server (zip slip and zip bomb defenses apply).

| 引数 | 型・制約 | 必須 | 説明 |
| --- | --- | --- | --- |
| `folder` | `string` | 任意 | Destination folder under /server (default /server/extracted). |
| `sha256` | `string（pattern ^[0-9a-f]{64}$）` | 必須 | CAS blob SHA-256 of the archive. |

#### `file_probe`

Lightweight metadata probe of a CAS blob (by sha256 or /server path).

| 引数 | 型・制約 | 必須 | 説明 |
| --- | --- | --- | --- |
| `path` | `string` | 任意 | /server path (used when sha256 is omitted). |
| `sha256` | `string（pattern ^[0-9a-f]{64}$）` | 任意 | CAS blob SHA-256. |

#### `file_versions`

List the generations of a /server logical file (by file_id or path).

| 引数 | 型・制約 | 必須 | 説明 |
| --- | --- | --- | --- |
| `file_id` | `string` | 任意 | File generation id. |
| `path` | `string` | 任意 | /server path. |

#### `file_restore`

Restore an older generation of a /server file as a new version.

| 引数 | 型・制約 | 必須 | 説明 |
| --- | --- | --- | --- |
| `file_id` | `string` | 必須 | Generation id to restore. |

#### `file_share_create`

Create a /f/{token} share link for a /server file (CAS only; SV_AUT204 when sharing is disabled).

| 引数 | 型・制約 | 必須 | 説明 |
| --- | --- | --- | --- |
| `file_id` | `string` | 任意 | File generation id. |
| `idempotency_key` | `string（minLength 1、maxLength 128、pattern ^[A-Za-z0-9._:-]+$）` | 任意 | Idempotency key: a retried change call with the same key and arguments replays the first result instead of executing twice (24 h). |
| `max_hits` | `integer（≥ 1、≤ 1000）` | 任意 | Maximum hits (default 3). |
| `path` | `string` | 任意 | /server path (alternative to file_id). |
| `ttl_sec` | `integer（≥ 60、≤ 31536000）` | 任意 | Share lifetime in seconds. |

#### `file_share_list`

List the caller's active share links (tokens are never re-shown).

- 引数なし（`additionalProperties: false`）

#### `file_share_revoke`

Revoke one of the caller's share links.

| 引数 | 型・制約 | 必須 | 説明 |
| --- | --- | --- | --- |
| `share_id` | `string` | 必須 | Share id. |

#### `file_stats`

Return storage and deduplication statistics.

- 引数なし（`additionalProperties: false`）

### デスクトップ・シェル・モデル（std.* 写像）

| ツール | 概要 |
| --- | --- |
| `command_run` | Run a shell command on a Node (std.shell.exec; native paths only; destructive, approval-bound, idempotency_key supported). |
| `monitors_list` | List monitors of a Node (std.desktop.monitors). |
| `windows_list` | List windows of a Node (std.desktop.windows). |
| `window_elements` | List UI elements of a Node window (std.desktop.elements). |
| `screenshot` | Capture a screenshot on a Node (std.desktop.screenshot). Returns the job and, once delivered, the stored /server/screenshots/<node_id>/... path; never a URL. fps must be 1..10 for live captures. |
| `window_state` | Change the state of a Node window (std.desktop.window). |
| `window_input` | Send input to a window (window_id -> std.input.send) or explicitly to a screen target (screen/screen:all/monitor:<n> -> std.input.send_screen; separate grants and approvals, no implicit screen fallback). |
| `clipboard_get` | Read the clipboard of a Node (std.clipboard.get). |
| `clipboard_set` | Write the clipboard of a Node (std.clipboard.set). |
| `kvm_power` | Power-control a Node through its KVM (std.kvm.power; destructive, approval-bound). |
| `model_list` | List models available on a Node (std.model.list). |
| `model_generate` | Run model generation on a Node (std.model.generate). |

#### `command_run`

Run a shell command on a Node (std.shell.exec; native paths only; destructive, approval-bound, idempotency_key supported).

| 引数 | 型・制約 | 必須 | 説明 |
| --- | --- | --- | --- |
| `command` | `string（minLength 1、maxLength 32768）` | 必須 | Command line to execute. |
| `cwd` | `string` | 任意 | Absolute native working directory. |
| `elevated` | `boolean` | 任意 | Request elevated execution. |
| `env` | `object` | 任意 | Environment variables. |
| `idempotency_key` | `string（minLength 1、maxLength 128、pattern ^[A-Za-z0-9._:-]+$）` | 任意 | Idempotency key: a retried change call with the same key and arguments replays the first result instead of executing twice (24 h). |
| `node_id` | `string（minLength 1）` | 必須 | Target Node id. |
| `timeout_ms` | `integer（≥ 1、≤ 86400000）` | 任意 | Job timeout in milliseconds. |

- 未知の追加引数も受け付ける（`additionalProperties: true`）

#### `monitors_list`

List monitors of a Node (std.desktop.monitors).

| 引数 | 型・制約 | 必須 | 説明 |
| --- | --- | --- | --- |
| `node_id` | `string（minLength 1）` | 必須 | Target Node id. |

- 未知の追加引数も受け付ける（`additionalProperties: true`）

#### `windows_list`

List windows of a Node (std.desktop.windows).

| 引数 | 型・制約 | 必須 | 説明 |
| --- | --- | --- | --- |
| `node_id` | `string（minLength 1）` | 必須 | Target Node id. |

- 未知の追加引数も受け付ける（`additionalProperties: true`）

#### `window_elements`

List UI elements of a Node window (std.desktop.elements).

| 引数 | 型・制約 | 必須 | 説明 |
| --- | --- | --- | --- |
| `node_id` | `string（minLength 1）` | 必須 | Target Node id. |
| `window_id` | `string` | 任意 | Target window id. |

- 未知の追加引数も受け付ける（`additionalProperties: true`）

#### `screenshot`

Capture a screenshot on a Node (std.desktop.screenshot). Returns the job and, once delivered, the stored /server/screenshots/<node_id>/... path; never a URL. fps must be 1..10 for live captures.

| 引数 | 型・制約 | 必須 | 説明 |
| --- | --- | --- | --- |
| `fps` | `integer（≥ 1、≤ 10）` | 任意 | Live frame rate 1..10. |
| `idempotency_key` | `string（minLength 1、maxLength 128、pattern ^[A-Za-z0-9._:-]+$）` | 任意 | Idempotency key: a retried change call with the same key and arguments replays the first result instead of executing twice (24 h). |
| `live` | `boolean` | 任意 | Stream live frames. |
| `max_frames` | `integer（≥ 1）` | 任意 | Live frame cap. |
| `node_id` | `string（minLength 1）` | 必須 | Target Node id. |
| `screen` | `string` | 任意 | Screen target (screen, screen:all or monitor:<n>). |
| `timeout_ms` | `integer（≥ 1、≤ 86400000）` | 任意 | Job timeout in milliseconds. |
| `window_id` | `string` | 任意 | Window id for a window capture. |

- 未知の追加引数も受け付ける（`additionalProperties: true`）

#### `window_state`

Change the state of a Node window (std.desktop.window).

| 引数 | 型・制約 | 必須 | 説明 |
| --- | --- | --- | --- |
| `node_id` | `string（minLength 1）` | 必須 | Target Node id. |
| `window_id` | `string` | 任意 | Target window id. |

- 未知の追加引数も受け付ける（`additionalProperties: true`）

#### `window_input`

Send input to a window (window_id -> std.input.send) or explicitly to a screen target (screen/screen:all/monitor:<n> -> std.input.send_screen; separate grants and approvals, no implicit screen fallback).

| 引数 | 型・制約 | 必須 | 説明 |
| --- | --- | --- | --- |
| `actions` | `array<any>（minItems 1、maxItems 100）` | 必須 | Input actions. |
| `capture_id` | `string` | 任意 | Capture id whose rect defines coordinates. |
| `coord_mode` | `string（列挙: pixel / normalized）` | 任意 | Coordinate mode. |
| `element_id` | `string` | 任意 | Element id within the window. |
| `idempotency_key` | `string（minLength 1、maxLength 128、pattern ^[A-Za-z0-9._:-]+$）` | 任意 | Idempotency key: a retried change call with the same key and arguments replays the first result instead of executing twice (24 h). |
| `node_id` | `string（minLength 1）` | 必須 | Target Node id. |
| `screen` | `string（pattern ^(screen\\|screen:all\\|monitor:(0\\|[1-9][0-9]*))$）` | 任意 | Explicit screen target (std.input.send_screen). |
| `timeout_ms` | `integer（≥ 1、≤ 86400000）` | 任意 | Job timeout in milliseconds. |
| `window_id` | `string（minLength 1）` | 任意 | Target window id (std.input.send). |

- 未知の追加引数も受け付ける（`additionalProperties: true`）

#### `clipboard_get`

Read the clipboard of a Node (std.clipboard.get).

| 引数 | 型・制約 | 必須 | 説明 |
| --- | --- | --- | --- |
| `node_id` | `string（minLength 1）` | 必須 | Target Node id. |

- 未知の追加引数も受け付ける（`additionalProperties: true`）

#### `clipboard_set`

Write the clipboard of a Node (std.clipboard.set).

| 引数 | 型・制約 | 必須 | 説明 |
| --- | --- | --- | --- |
| `node_id` | `string（minLength 1）` | 必須 | Target Node id. |

- 未知の追加引数も受け付ける（`additionalProperties: true`）

#### `kvm_power`

Power-control a Node through its KVM (std.kvm.power; destructive, approval-bound).

| 引数 | 型・制約 | 必須 | 説明 |
| --- | --- | --- | --- |
| `node_id` | `string（minLength 1）` | 必須 | Target Node id. |

- 未知の追加引数も受け付ける（`additionalProperties: true`）

#### `model_list`

List models available on a Node (std.model.list).

| 引数 | 型・制約 | 必須 | 説明 |
| --- | --- | --- | --- |
| `node_id` | `string（minLength 1）` | 必須 | Target Node id. |

- 未知の追加引数も受け付ける（`additionalProperties: true`）

#### `model_generate`

Run model generation on a Node (std.model.generate).

| 引数 | 型・制約 | 必須 | 説明 |
| --- | --- | --- | --- |
| `node_id` | `string（minLength 1）` | 必須 | Target Node id. |

- 未知の追加引数も受け付ける（`additionalProperties: true`）

### ai_*（オプション・既定非露出）

| ツール | 概要 |
| --- | --- |
| `ai_models_list` | [optional ai_*] List configured AI models. |
| `ai_task` | [optional ai_*] Submit an AI task; requires the client sampling capability. |
| `ai_tasks_list` | [optional ai_*] List AI tasks. |
| `ai_result` | [optional ai_*] Fetch an AI task result. |

#### `ai_models_list`

[optional ai_*] List configured AI models.

- 引数なし（`additionalProperties: true`）

#### `ai_task`

[optional ai_*] Submit an AI task; requires the client sampling capability.

- **RequiredCapabilities**: `sampling`（未宣言は `-32021`＋`MC_PRO103`、`data.requiredCapabilities: ["sampling"]`）

| 引数 | 型・制約 | 必須 | 説明 |
| --- | --- | --- | --- |
| `model` | `string` | 任意 | Optional model name. |
| `node_id` | `string` | 任意 | Optional Node id. |
| `prompt` | `string（minLength 1）` | 必須 | Task prompt. |

- 未知の追加引数も受け付ける（`additionalProperties: true`）

#### `ai_tasks_list`

[optional ai_*] List AI tasks.

- 引数なし（`additionalProperties: true`）

#### `ai_result`

[optional ai_*] Fetch an AI task result.

| 引数 | 型・制約 | 必須 | 説明 |
| --- | --- | --- | --- |
| `task_id` | `string（minLength 1）` | 必須 | Task id. |

- 未知の追加引数も受け付ける（`additionalProperties: true`）

---

参考: `docs/suzumemcp-spec-v0.1.md` §3（ツール露出・`std.*` 22 操作写像）、`docs/suzumemcp-errors-draft.md`（146 エラー）、`docs/structured/events.json`（イベント型）。
