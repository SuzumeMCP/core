# SuzumeMCP 互換性ルール・プロトコル方針

更新日: 2027-01-01  
状態: 確定仕様

## 1. 対象と正本

| 対象 | 正本の置き場所 |
| --- | --- |
| Suzume Node Protocol（SNP） | `SuzumeMCP/suzume-node-protocol`（`SPEC.md` / `protocol.json` / `operations.json` / `errors.json`） |
| Server API・設計・エラー・Profile 仕様 | `SuzumeMCP/server` の `server/docs/`（この文書を含む） |
| Org 共通規約（鍵運用・命名・リポジトリ構成） | `SuzumeMCP/.github` の `.github/docs/`（`CONVENTIONS.md` / `REPOSITORY_LAYOUT.md`） |
| `suzumemcp` | 総合案内と統合リリース（Stable / PreRelease）の窓口のみ |
| Console API の定義（`openapi-console.yaml`・SSE イベント定義） | `SuzumeMCP/server` の `server/docs/openapi-console.yaml`（専用リポジトリは作らない） |
| API Profile の定義（`/api/v0`） | `SuzumeMCP/server` の `server/docs/openapi-api.yaml` |
| MCP Profile のツール定義（ツールスキーマ・呼び出し規約） | `SuzumeMCP/server` の `server/docs/mcp-profile.md`（`tools/list` golden 準拠） |

- 上記以外のリポジトリ（`console-web`、`console-cli`、`consoles`、`nodes`、`apt`、`rpm`、`suzumemcp.github.io`、`.github`）は正本を持たず、正本への案内・カタログ・配布・公開を担う。

## 2. 互換性ルール

1. **追加は互換** — 項目・イベント・選択肢・フィールドの追加は可。読み手は未知の項目・イベント・選択肢を無視する。
2. **破壊的変更** — 削除・改名・型や意味の変更・必須項目の省略は破壊的変更として扱う。
3. **廃止手順** — 機能の廃止は新旧併存＋非推奨告知（`Deprecation` / `Sunset` ヘッダ、Profile の `status: "deprecated"` と `deprecated_at` / `sunset_at`）を経てから削除する。緊急のセキュリティ対応はこの限りでない（例外として記録を残す）。
4. **0.x の扱い** — 1.0 未満（0.x）の間は破壊的変更があり得る。0.x の間も上記 1〜3 を原則とし、破壊的変更は Release Notes と `server/docs/` に明記する。

## 3. プロトコル別方針

| 対象 | 方針 |
| --- | --- |
| **MCP（`/mcp`）** | MCP 仕様が変わっても、ある程度の旧版互換を保ち、ツールの中身はほぼ同じに保つ（`2026-07-28` 正＋legacy 3 版の併存を維持）。 |
| **SNP（`/node/v0`）** | 多くの Node を作る前提のため、独立リポジトリ `suzume-node-protocol` で厳密に定義し、版ごとに契約ファイルで固定する。 |
| **Board（`/board/v0`）** | 読み手は AI と AI が作ったフックコードだけ。人・外部アプリ向けには設計しない。形式の更新は `schema.changed` イベント（変更の事実のみを伝え、AI への命令は書かない）で読み手に知らせる。読み手がイベントを見ない場合も、ポーリングで最新のスキーマ・形式を確認すれば検知できる（ポーリング確認のみでも可）。 |
| **Console（`/console/v0`）** | WebUI（console-web）と CLI（console-cli）に加え、将来 Android / iOS などのネイティブアプリを作る。**古いネイティブアプリのサポート期間は廃止告知から 6 か月以上**（`Deprecation` / `Sunset` ヘッダ、`profile.status: "deprecated"` の告知から数える）。リアルタイム配信は**必要になるまで SSE のみ**。 |

## 4. Server の版・機能の返却（`GET /api/v0/meta`）

- Server は `GET /api/v0/meta` で `server`（`name` / `version` / `commit` / `build_time`）に加え、`api_version`（API 版）・`profiles`（4 Profile の `version` / `status` / `mandatory` / `endpoint`）・`features`（有効な機能の実効値一覧）・`limits`・`time` を返す。認証不要（public）・`Cache-Control: no-store`・`ETag` なし。
- **`api_version`** は `"YYYY-MM-DD"` の日付文字列（`/api/v0` の契約に破壊的変更が入った日。追加変更では変えない。初版は `"2026-12-31"`）。
- **`features`** はドット区切りのフラットなマップ（値は bool / 文字列 / 数値 / 配列）。値は**実行時の実効値**（例: `oauth.dcr` は設定値の 4 文字列、`files.share` は `/f/` 設定、`experimental.features` はマスター OFF なら `[]`）。
- Console クライアント（console-web / console-cli / 将来のネイティブアプリ）は**接続時に `GET /api/v0/meta` を確認**し、`api_version` と `features` から自分の対応範囲を判断する（対応外の機能は呼び出さない）。
- **`api_version` 比較規則**: Console は `min_supported_api_version <= server.api_version` を必須とし、`server.api_version` が自分の `max_tested` より新しくても未知の `features` キーは無視して接続可（互換性ルール「追加は互換」）。

```json
{
  "server": {
    "name": "SuzumeMCP",
    "version": "0.1.0",
    "commit": "0000000",
    "build_time": "2026-12-31T00:00:00Z"
  },
  "api_version": "2026-12-31",
  "profiles": {
    "mcp":     { "version": "0.1.0", "status": "recommended", "mandatory": true, "endpoint": "/mcp" },
    "console": { "version": "0.1.0", "status": "recommended", "mandatory": true, "endpoint": "/console/v0" },
    "api":     { "version": "0.1.0", "status": "recommended", "mandatory": true, "endpoint": "/api/v0" },
    "board":   { "version": "0.1.0", "status": "recommended", "mandatory": true, "endpoint": "/board/v0" }
  },
  "features": {
    "oauth.pkce_s256": true,
    "oauth.opaque_tokens": true,
    "oauth.dcr": "disabled",
    "oauth.cimd": true,
    "oauth.console_audience": "pre_registered_only",
    "oauth.access_token_ttl_sec": 3600,
    "console.webauthn": true,
    "console.totp": true,
    "console.device_key_dpop": true,
    "console.device_key_rfc9421": true,
    "console.sse": true,
    "console.reauth_ttl_sec": 300,
    "mcp.protocol_modern": "2026-07-28",
    "mcp.protocol_legacy": ["2025-11-25", "2025-06-18", "2025-03-26"],
    "mcp.static_bearer": true,
    "mcp.ai_tools": false,
    "api.events_long_poll": true,
    "api.events_long_poll_max_sec": 30,
    "api.uploads": true,
    "board.enabled": true,
    "board.schema": "suzumemcp.board/1",
    "board.schema_version": "2026-12-31",
    "board.schema_changed_event": true,
    "files.share": true,
    "files.webdav": true,
    "files.path_modes": ["posix", "native"],
    "files.cas_versions": true,
    "node.snp": "0.2.0",
    "node.snp_range": ">=0.2.0 <1.0.0",
    "node.live_fps_max": 10,
    "node.live_fps_default": 5,
    "node.e2ee_policy": "prefer",
    "experimental.enabled": false,
    "experimental.features": []
  },
  "limits": {
    "pre_signature_body_max_bytes": 65536,
    "max_body_bytes": 1048576,
    "chunk_max_bytes": 8388608,
    "content_max_bytes": 1073741824,
    "events_long_poll_max_sec": 30,
    "storage_max_bytes": 10737418240
  },
  "time": "2026-12-31T12:00:00Z"
}
```

- 実装との対応: `go` の `profile.json` の `features[]` と `features` のキーの対応関係をテストで固定する。

## 5. イベント・フック

- **フックは `/api/v0/events` を読む**。`/api/v0` は `events` と分割アップロードのために残す（`/mcp` と二重持ちしない）。
- **Board の更新通知**: `schema.changed` イベント（事実のみ・AI への命令は書かない）＋ポーリング確認のみでも可。既存の `board.updated` との役割分担は、`board.updated` が投稿・スレッドなど Board 内容の更新、`schema.changed` が形式（スキーマ）の変更の通知。
- **`schema.changed` の形**:
  - 全イベントは共通エンベロープ `{seq, stream_epoch, type, created_at, data}`（`/api/v0/events`・`briefing(after=...)`・SSE で同一）。`data` は**事実のみ**（AI への命令・助言・プロンプト文を含めない）。

```json
{
  "seq": 412,
  "stream_epoch": "ep_01JGF7Q2Z3M8V0H9K4T6Y8A1BC",
  "type": "schema.changed",
  "created_at": "2026-12-31T12:00:00Z",
  "data": {
    "profile": "board",
    "schema": "suzumemcp.board/1",
    "schema_version": "2027-01-15",
    "previous_schema_version": "2026-12-31",
    "compat": "additive",
    "changes": [
      { "kind": "field_added", "target": "thread.pinned_at", "optional": true },
      { "kind": "field_added", "target": "post.edited_at", "optional": true }
    ],
    "announced_at": "2026-12-31T12:00:00Z"
  }
}
```

  - `changes[].kind` は閉じた列挙: `field_added` / `field_removed` / `field_renamed` / `field_type_changed` / `enum_added` / `enum_removed` / `endpoint_added` / `endpoint_removed` / `constraint_changed`。
  - `compat` は `"additive"`（追加のみ）または `"breaking"`。読み手（AI・フック）は `compat: "breaking"` のときだけ自身の処理更新を検討すればよい。
  - `board.updated` は内容差分（投稿・スレッド等）で従来どおり。`schema.changed` は形式の変更の事実だけ。混同しない。
  - **ポーリングのみでも検知可能**: `GET /board/v0/schema` が `{schema, schema_version, previous_schema_version, changes[], compat, updated_at, history[]}` を返し、`/board/v0` の全応答に `X-Suzume-Schema-Version` ヘッダを付ける。`board_schema` テーブルの版が上がったとき、同一 Tx で `events` に `type: "schema.changed"` を 1 件払い出す。
  - 将来他 Profile でも使う場合は `data.profile` で区別（`schema.changed` の `type` 名は変えない）。
- **Console のイベント配信**: 必要になるまで SSE のみ（`/console/v0/events`）。WebSocket は必要になった時点で検討する。

## 6. 確定状況

- `/api/v0/meta` の `api_version`・`features` のキー名・型は §4 のとおり。
- `schema.changed` イベントの詳細（`seq` / `stream_epoch` の共通エンベロープ、`changes[]`、`compat`、`GET /board/v0/schema`、`X-Suzume-Schema-Version`）は §5 のとおり。
- 未確定項目なし。
