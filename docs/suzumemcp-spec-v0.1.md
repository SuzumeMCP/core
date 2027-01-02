# SuzumeMCP 完全版 機能一覧・エンドポイント一覧（v0.1）

更新日: 2027-01-02  
状態: 確定仕様  
前提: 既存 MCPHub との後方互換性は考慮しない完全新規設計。Node 側プロトコルは **Suzume Node Protocol (SNP) `v0.2.0`**（`/node/v0`、当面 `live_options.fps` 上限 10）に準拠し、将来の minor 更新（`v0.3.0` 予定）で上限 20 fps へ引き上げる方針（`snp-fps-roadmap-note.md`）。

---

## 1. アーキテクチャ全体原則

- **1 コア・薄い複数入口**: ドメインロジック（OAuth・主体・多層ガードレール・CAS・Mail・Board・イベント `seq`・Node 調停・監査ログ）は Server コア層に 1 か所だけ置き、`/mcp`・`/node/v0`・`/console/v0`・`/api/v0`・`/f`・`/dav` は薄いアダプタにする。MCP から内部 REST を擬似 HTTP 呼び出しする構成は持たない。
- **Node の単位**: **1 接続鍵（1 プロセス）＝ 1 Node**。物理 PC や論理グループでまとめたい場合は Server 側の Node グループで管理する。
- **ID 形式と予約語**: すべての識別子を `node_id` に統一（`device_id` は使わない）。`node_id` / `file_id` / `group_id` 等はプレフィックス付き ULID/UUID（例: `node_01J...`）を採用し、`pairings` / `requests` / `stats` 等の静的パス語を予約語として拒否する。
- **外部サービス依存は Server 本体から切り離す**:
  - 外部 AI プロバイダー実行・予算・課金管理 → Server には持たせず、`std.model.*` を実装した Node（Node 自律管理 `NP_SYS802`）または `x.*` に寄せる。
  - S3 / R2 等の外部ストレージ・Presigned URL → Node 側で実装し、必要なら Server 側の `/f/{token}` を OFF にする。
  - Resend / Gmail 等の外部メール送信 → Server 本体には持たせず、`wake_policy: "node"`（アダプタ Node）または `webhook` に逃がす。
  - 特定コマンド起動による AI WakeUP → `wake_policy: "node"` でランチャー Node に逃がす。
  - 他 MCP サーバーの接続（SNP to MCP） → 将来の `dev.mcp.list` / `dev.mcp.call`（または `x.*`）の汎用口（`server`, `tool`, `arguments` を JSON 引数へ逃がす）で扱う。
- **多層安全ガードレール評価順**:  
  `disabled` / `stops` / `signs` ＞ `guardrails`（`deny_paths`・`command_rules`・Server 処理禁止設定等） ＞ `grants`（`server_file.*` / `node_file.*` / 操作権限） ＞ **既定拒否**
- **認証の一本化と Audience 分離**:
  - Node 登録: SNP `/node/v0/pair`（RFC 9421 署名＋任意 HPKE E2EE）
  - AI / クライアント登録: OAuth 2.0（事前登録 `client_id`+`secret`、および DCR/CIMD＋PKCE `S256` 必須・`plain` 拒否。**MCP `2026-07-28` で DCR は非推奨（互換用）・CIMD を推奨**）。RFC 8707 `resource` による Audience 分離を強制し、`/mcp`・`/api/v0`・`/dav/` 間のトークン流用を禁止する。
  - 管理者（Console: WebUI / CLI / 将来のネイティブアプリ）: **完全パスワードレス**な Console 認証（WebAuthn/Passkey 優先＋TOTP フォールバック＋端末鍵 **`ecdsa-p256-sha256`（ECDSA P-256）**。DPoP `ES256` / RFC 9421 `tag: "suzume-console"`）。重要操作は `POST /console/v0/auth/reauth`（`X-Suzume-Reauth`）必須。端末鍵の登録は `POST /console/v0/auth/device-keys`（認証済み管理者＋`reauth` 単発 `keys.manage`・`target_id`=`"new"`）。Console Profile の認証済み全ルートは Cookie セッションまたは毎リクエスト端末鍵認証（RFC 9421 推奨／DPoP）を受理し、混在時は `400 SV_REQ102`、`Authorization: Bearer` は `403 CO_AUT201`。リカバリコードは不要（サーバー SSH → `suzumectl admin recover`）。
  - トークン形式: 全 Access / Refresh Token を **Opaque トークン**（CSPRNG 256 bit・DB ハッシュ保存）に統一。JWT は使わず、公開鍵配布エンドポイント（JWKS）も提供しない。
  - **OAuth 承認・DCR**: 8 桁コードは数字 `0-9` の 8 桁固定（CSPRNG・HMAC-SHA-256 保存）・TTL 600 秒・単回使用・照会失敗 5 回 / 15 分で `429 CO_AUT501`（単位 `(admin_principal_id, IP)`・上限 15 分で自動解除）。`lookup` は認証済み Console セッション必須で、`client_name` / `redirect_uri` / `redirect_host` / `resource`（`aud`）/ `registration_method`（`pre_registered` / `dcr` / `cimd`）/ `scope` / 作成時刻・残り時間 / `phishing_warning` を必ず返す。**DCR / CIMD クライアントには `aud=console` を絶対に発行しない**。DCR `approval_required` は Console API（`GET /console/v0/oauth/dcr/pending`・`POST /console/v0/oauth/dcr/{client_id}/approve` / `deny`、`reauth` 単発消費 `oauth.decide`）で承認し、承認前の `/authorize` は `403 SV_OAU203`。待機画面は `HttpOnly; Secure; SameSite=Lax` Cookie `suzume_oauth_wait` と `GET /authorize/status` で承認結果と紐付け、ローカル `suzumectl` CLI は `/run/suzumemcp/console.sock`（`0600`・owner `suzumemcp`・`SO_PEERCRED`）で OS ユーザーを限定する。詳細は `suzumemcp-spec-oauth-and-files.md` §1。
  - RO WebDAV: スコープ限定アプリパスワード（Basic Auth + HTTPS 必須 + ブルートフォース防御）。

### 1.1 統一エラー構造と `errors.json` 対応（全 146 件）
正本は `suzumemcp-errors-draft.md`。`SV`/`MC`/`CO`/`AP`/`BO` は番号の百の位で種類を表す（`1xx` 入力・形式 / `2xx` 認証・権限・拒否 / `3xx` 不存在・期限切れ / `4xx` 競合・前提条件 / `5xx` 制限・上限 / `6xx〜8xx` 将来用予約 / `9xx` 内部・一時障害）。`NP` 55 件は SNP 契約固定で対象外。SNP `v0.2.0` の `error_object` 必須 3 項目（**`code`・`name`・`retryable`**）を維持し、Server 拡張として **`layer`・`http_status`** を追加する（Server 返却時の SNP コードには **`NP_`** を前置。`/node/v0` のみ SNP 原文）。

| `layer` | 該当コード（例） | 用途 |
| :--- | :--- | :--- |
| `disabled` | `NP_AUT205`（`disabled[]` 時）/ `SV_AUT203` / `SV_AUT204` | `disabled[]`・Server 機能フラグによる既定拒否（`/f/` OFF は `SV_AUT204`） |
| `stop` | `NP_AUT207` / `NP_AUT205`（stop 時）/ `SV_GRD203` | 緊急停止ルールによる拒否 |
| `grant` | `NP_AUT205`（grant 時）/ `SV_AUT201` / `SV_AUT202` / `SV_DAV201` / `CO_AUT201` / `BO_AUT201` | 権限不足・Audience 不一致・既定拒否 |
| `guardrail` | `NP_AUT205`（guardrail 時）/ `NP_OPS701` / `NP_OPS702` / `NP_OPS711` / `NP_OPS715` / `SV_GRD201` / `SV_GRD202` | `deny_paths`・symlink 脱出・`command_rules` 拒否 |
| `sign` | `NP_JOB503` (`RESOURCE_BUSY`) / `NP_AUT205`（表札 `forbidden` 時） | 表札（`in_use` / `forbidden`）および排他ロック競合 |
| `approval` | `NP_JOB502` / `SV_APR201`・`SV_APR301`/`302`・`SV_APR401`（承認待ちは非エラー `status: "pending"`） | 人の明示承認が必要な操作・承認却下・未承認操作定義 |
| `rate_limit` | `NP_SYS801` / `SV_SYS501` / `BO_SYS501` (`retryable: true`) | レート上限超過 |
| `quota_node` | `NP_SYS802` (`QUOTA_EXCEEDED`, HTTP 429, `retryable: false`) | Node 固有クォータ・予算超過（`std.model.generate` 等） |
| `quota_server` | `SV_FIL501` / `NP_DAT605` (`INSUFFICIENT_STORAGE`, HTTP 507, `retryable: false`) | Server CAS 保存容量上限（`limits.storage_max_bytes`） |
| `protocol` | `TRN*` / `CRP*` / `ENC*` / `DAT*` / `OPS*`（上記以外）/ `AUT201`〜`204`・`AUT206`・`JOB501`/`504`〜`506`・`SYS803`/`804` 等 | SNP プロトコル・署名・E2EE・文字コード・パラメータエラー（例: `supports_if_match: false` 時の `NP_OPS718`、`if_match` 不一致の `412 SV_FIL402` / `NP_DAT603`） |

- **`NP_AUT205` の `layer` は一意に判定**: `disabled` → `stop` → `sign` → `guardrail` → `grant` の優先順位で最初に該当した原因を採用（`approval` は使わない）。
- **MCP JSON-RPC**: `MC_PRO101` → `-32022`、`MC_TOL301` / `MC_TOL101` → `-32602`、`MC_PRO102` → `-32020`、`MC_PRO103` → `-32021`。`MC_PRO301` は Legacy 互換モード専用。ツール実行失敗（`MC_TOL401`/`MC_TOL901`・全 `NP_*`・`SV_*`）は `result.isError: true`（HTTP 200）。

---

## 2. エンドポイント一覧

ルーティングはすべてのグループで **静的パスを動的パス（`{id}`）より先に評価** し、ID 予約語チェックと併用する。

### 2.1 Discovery・OAuth 2.0（RFC 準拠）
| Method | Path | 認証 | 役割・セキュリティ要件 |
| :--- | :--- | :--- | :--- |
| GET | `/.well-known/suzume-node` | public | SNP discovery（セキュリティ項目は `signed_bundle` の Ed25519 署名で検証必須） |
| GET | `/.well-known/oauth-protected-resource` | public | OAuth 保護リソースメタデータ（共通） |
| GET | `/.well-known/oauth-protected-resource/mcp` | public | `/mcp` 向け OAuth 保護リソースメタデータ（Audience 分離） |
| GET | `/.well-known/suzume-mcp` | public | 4 Profile 索引（正本は `/profiles/{id}/profile.json`） |
| GET | `/profiles/{id}/profile.json` | public | 各 Profile マニフェスト（`mcp`/`console`/`api`/`board`） |
| GET | `/profiles/{id}/errors.json` | public | 各 Profile エラーカタログ |
| GET | `/errors/sv.json` | public | Server 共通エラーカタログ（58 件） |
| GET | `/errors/np.json` | public | SNP ラップエラーカタログ（55 件） |
| GET | `/.well-known/oauth-protected-resource/api` | public | `/api/v0` 向け OAuth 保護リソースメタデータ（Audience 分離） |
| GET | `/.well-known/oauth-protected-resource/board` | public | `/board/v0` 向け OAuth 保護リソースメタデータ（Audience 分離） |
| GET | `/.well-known/oauth-authorization-server` | public | OAuth 認可サーバーメタデータ（RFC 9207 `iss`・**`"client_id_metadata_document_supported": true`** 含む） |
| POST | `/register` | public（`dcr_mode` 制御） | OAuth DCR 動的クライアント登録（**MCP `2026-07-28` で非推奨（互換用）。推奨は CIMD**）。`dcr_mode`: `disabled` / `approval_required` / `open` / `initial_access_token`。**`approval_required` では `201` に `registration_status: "pending_approval"` を付け、承認までは `/authorize` は `403 SV_OAU203`・`/token` は `401 SV_OAU205`。未承認 24 時間で自動削除**。**DCR 登録（`/register`）で `console` の `resource` / `scope` を要求する登録は `400 SV_OAU106`（JSON 応答）で拒否**。レート制限・最大登録件数・未使用クライアント TTL 自動掃除を必須化（承認済み DCR クライアントが `last_used_at IS NULL` のまま `oauth_dcr_unused_ttl_sec` 既定 30 日 = `2592000` を過ぎたら定期掃除で削除。`last_used_at` は `/token` 成功時に更新） |
| GET | `/authorize` | public | OAuth 認可リクエスト受付。**8 桁コード（数字 `0-9`・CSPRNG・TTL 600 秒・単回）のみを表示して待機**（承認前は認可コード・トークンを発行しない。PKCE `S256` 必須・`plain` 拒否、`redirect_uri` 完全一致、`frame-ancestors 'none'`、`Referrer-Policy: no-referrer`）。待機セッション Cookie `suzume_oauth_wait`（`HttpOnly; Secure; SameSite=Lax; Path=/authorize; Max-Age=600`、DB はハッシュ保存）を発行し、待機画面と承認結果を紐付ける。**`/authorize` で DCR / CIMD クライアントが `resource=console` を要求した場合は `400 SV_OAU106`（JSON 応答）で拒否** |
| GET | `/authorize/status` | public（待機セッション Cookie 必須） | 待機画面のポーリング。`?request_id=<opaque_id>`＋一致した `suzume_oauth_wait` Cookie のときだけ `pending` / `approved` / `denied` / `expired` を返す（不一致・欠落は `404 SV_OAU301`）。結果配信は 1 回限りで Cookie 失効 |
| POST | `/token` | クライアント認証 / PKCE / DPoP | Opaque トークン発行・リフレッシュトークンローテーション（**再利用検知時は 0 秒グレースでファミリー全体を即失効**、`SV_OAU101`） |
| POST | `/revoke` | クライアント認証 | トークン失効（RFC 7009） |

- **CIMD SSRF 防御**: `client_id` URL 取得時は HTTPS 必須、内部 IP 遮断（接続直前検証）、リダイレクト拒否、サイズ・タイムアウト上限、`Content-Type` 検証を必須とする。CIMD は MCP `2026-07-28` で推奨される登録方式。**CIMD 文書の取得・検証時（`/authorize` の `client_id` URL 解決時）に文書内に `console` 系 scope があれば `400 SV_OAU109`（JSON 応答、リダイレクト禁止）で拒否する**。

### 2.2 AI 入口（`/mcp`）
| Method | Path | 認証 | 役割 |
| :--- | :--- | :--- | :--- |
| POST | `/mcp` | OAuth 2.0 Opaque Bearer / DPoP（`aud=mcp`） | **Suzume MCP Profile** JSON-RPC 受信（**`2026-07-28` 正・ステートレス** ＋ 互換 `2025-11-25` / `2025-06-18` / `2025-03-26`） |
| GET | `/mcp` | OAuth 2.0 Opaque Bearer / DPoP（`aud=mcp`） | MCP SSE ストリーム（対応クライアント向け） |
| DELETE | `/mcp` | OAuth 2.0 Opaque Bearer / DPoP（`aud=mcp`） | MCP セッション終了（**`2025-11-25` 以前の Legacy 互換モード向け**） |

※ AI は SNP `/node/v0` を直接呼ばない。

### 2.3 Node 入口（`/node/v0` — SNP `v0.2.0` 準拠）
Request に署名がないのは `GET /.well-known/suzume-node` と `POST /node/v0/pair`（**応答には `server_key` 署名あり・検証必須**）のみ。それ以外はすべて RFC 9421 HTTP Message Signatures ＋ RFC 9530 `Content-Digest` が必須。`setup` 区分は E2EE `policy=require` でも署名付き平文を許可する。`chunk_max_bytes` 既定 8 MiB（`8388608`）、`content_max_bytes` 既定 1 GiB（`1073741824`）。

| Method | Path | 区分 | 署名・役割 |
| :--- | :--- | :--- | :--- |
| POST | `/node/v0/pair` | setup | Request 署名なし（`201` 応答は `server_key` 署名あり）。ペアリング申請 |
| POST | `/node/v0/pair/{id}/reveal` | setup | **新しい `node_key` 署名必須**。承認コード／状態開示 |
| GET | `/node/v0/pair/{id}` | setup | **`node_key` 署名必須**（`reveal` 前は `401 AUT201`）。ペアリング状態ポーリング |
| GET | `/node/v0/keys` | setup | `node_key` 署名必須。`server_key` / `next_server_key` の取得 |
| PUT | `/node/v0/keys` | setup | **旧鍵 `sig1` ＋ 新鍵 `sig2` の二重署名必須**。`node_key` ローテーション |
| GET | `/node/v0/e2ee` | setup | E2EE 対応・ポリシー（`off` / `prefer` / `require`）・鍵情報の取得 |
| PUT | `/node/v0/e2ee` | setup | E2EE ポリシー・HPKE 公開鍵のネゴシエーション／更新 |
| POST | `/node/v0/ping` | setup | 疎通確認 |
| POST | `/node/v0/heartbeat` | prod | 生存報告・`targets[]` 状態・`security_reload` / `protocol_reload` 通知 |
| GET | `/node/v0/manifest` | prod | 登録済み manifest の承認状態取得（`manifest_hash`, `operations[]`, `docs[]` の `approved` / `pending` / `rejected`） |
| PUT | `/node/v0/manifest` | prod | `operations[]` / `features{}` / `limits{}` / `docs[]` 申告（`docs[]` は人の承認まで `node_docs` 隔離、`(doc_id, hash)` 管理） |
| GET | `/node/v0/jobs` | prod | ジョブのロングポーリング取得 |
| POST | `/node/v0/jobs/{id}/ack` | prod | ジョブ引き受け／拒否 |
| POST | `/node/v0/jobs/{id}/events` | prod | ストリーム出力・進捗（`model_delta` 含む） |
| POST | `/node/v0/jobs/{id}/result` | prod | 最終ジョブ結果 |
| HEAD | `/node/v0/jobs/{id}/content` | prod | 分割生バイナリメタ確認 |
| PUT | `/node/v0/jobs/{id}/content` | prod | 分割生バイナリアップロード（既定 8 MiB チャンク） |
| GET | `/node/v0/jobs/{id}/content` | prod | 分割生バイナリダウンロード（既定 8 MiB チャンク） |
| POST | `/node/v0/jobs/{id}/live` | prod | ライブ画面フレーム送信 |
| POST | `/node/v0/requests` | prod | 人の承認・入力依頼 |
| GET | `/node/v0/requests/{id}` | prod | 承認返答の取得 |
| DELETE | `/node/v0/requests/{id}` | prod | 承認依頼の取り下げ |
| POST | `/node/v0/events` | prod | Node 起因イベント通知 |

※ 備考: SNP `v0.2.0` 仕様上の `/node/v0/streams` は v0.2 以降の予約枠。

### 2.4 管理者入口（`/console/v0` — Suzume Console API）
人間の管理者（Console: WebUI / CLI / 将来のネイティブアプリ）専用。OpenAPI（`docs/openapi-console.yaml`、SSE イベント定義を含む）として分離公開する。AI 主体のトークンではアクセス不可。Console は Web / CLI に加え将来 Android / iOS などのネイティブアプリを作る予定で、古いネイティブアプリのサポート期間は**廃止告知から 6 か月以上**。リアルタイム配信は**必要になるまで SSE のみ**（`/console/v0/events`）。Console クライアントは接続時に `GET /api/v0/meta` で Server の `api_version`・`features` を確認する。詳細は `suzumemcp-compatibility.md`。

**再認証（`reauth`）必須範囲（`POST /console/v0/auth/reauth` → `X-Suzume-Reauth` ヘッダ、既定 TTL 300 秒）**:
- **単発消費＋`target_id` バインド必須**: `POST /console/v0/oauth/code/decide`（`oauth.decide`、`target_id`=`request_id`）、**DCR 承認/却下 `POST /console/v0/oauth/dcr/{client_id}/approve` / `deny`（`oauth.decide`、`target_id`=`client_id`）**、端末鍵・MFA 登録（`keys.manage`、`target_id`=`"new"`）: `POST /console/v0/auth/webauthn/register/{begin,finish}`・`POST /console/v0/auth/totp/enroll/{begin,finish}`・`POST /console/v0/auth/device-keys`、`stops` 解除（`DELETE /console/v0/stops/{id}`、`stops.release`、`target_id`=`{id}`）、Console 資格情報管理（`admin.credential.manage`、`target_id`=credential `{id}`）: `DELETE /console/v0/auth/credentials/{id}`・`POST /console/v0/auth/credentials/{id}/disable`。
- **同一 `action_scope` で 300 秒再利用可**: `grants` / `guardrails` / `settings`（`PUT /console/v0/settings`・`PUT /console/v0/board/schema`）/ `features` / `mcp-aliases` 変更、`manifest/operations`・`manifest/docs` 承認、`/console/v0/files` 強制削除、Node 失効/削除（`DELETE /console/v0/nodes/{id}`）、WakeUP 設定変更（`PUT /console/v0/principals/{id}/wake`）、画面ログ即時削除（`DELETE /console/v0/screenshots/{id}`）。

**Console Profile の認証方式（Cookie なし API 環境の毎リクエスト端末鍵認証・案1）**:
- **認証済み全ルート**は **Cookie セッション（`__Host-suzume_session`）** または **毎リクエスト端末鍵認証（RFC 9421 / DPoP）** を受理する。`POST /console/v0/auth/login` でのログインも引き続き可能。毎リクエスト端末鍵認証はセッションを偽造しない（`console_sessions` 行・`Set-Cookie` なし）。
- **RFC 9421（推奨）**: `Signature-Input` ＋ `Signature`（`alg="ecdsa-p256-sha256"`, `tag="suzume-console"`, raw `r||s` 64 byte のみ・DER 拒否, `nonce` 16〜512 文字・DB で単発消費, `created` ±60 秒, covered `@method`/`@authority`/`@path` 必須 ＋ query あり時 `@query` 必須 ＋ ボディあり時 `content-digest` SHA-256 必須）。
- **DPoP**: `DPoP`（`typ=dpop+jwt`, `alg=ES256`, 登録済み `jkt` 一致, 単発 `DPoP-Nonce`・欠落/不正時は `401 CO_AUT208`（`retryable: true`）＋新 `DPoP-Nonce`, `jti` 単発, `htm`/`htu`/`iat` ±60 秒）。`Authorization: DPoP <aud=console トークン>` 併用時は `ath`（定数時間比較）＋ `cnf.jkt` 紐付け必須。
- **混在認証の拒否**: Cookie セッションと端末鍵認証ヘッダ（`DPoP` / `Signature-Input` / `Signature` / `Authorization: DPoP`）が同時に送られた場合は **`400 SV_REQ102` で即拒否**。`Authorization: Bearer` は引き続き即 `403 CO_AUT201`。
- **CSRF / Origin**: `X-Suzume-CSRF`・`Origin`・`Sec-Fetch-Site` 検証は **Cookie セッション時のみ必須**。非 Cookie 端末鍵認証では不要（毎リクエスト署名＋単発 nonce＋`content-digest` が代替）。
- **監査**: セッションを偽造せず、`auth_method`（`session_cookie` / `device_key_rfc9421` / `device_key_dpop`）＋端末鍵時は `key_id` を監査ログに必ず記録。
- **`reauth` の二要素維持と束縛**: `mfa_proof.method` は **`totp` または `webauthn` のみ**（端末鍵 proof 単体での `reauth` 発行は禁止）。`reauth` トークンは Cookie セッション時は `session_id` に束縛、非 Cookie 端末鍵時は `(principal_id, key_id)` に束縛（別端末鍵・別主体での流用不可）＋単発/短命 TTL。CLI 等からは TOTP を非エコー入力して `POST /console/v0/auth/reauth` を呼ぶ。

| 分類 | Method | Path | 役割 |
| :--- | :--- | :--- | :--- |
| 認証 | POST | `/console/v0/auth/login` | 管理者ログイン（**完全パスワードレス**: WebAuthn/Passkey 優先＋端末鍵 ECDSA P-256、TOTP フォールバック） |
| 認証 | POST | `/console/v0/auth/logout` | ログアウト（セッション即時失効） |
| 認証 | POST | `/console/v0/auth/reauth` | 高権限操作前の再認証（`reauth_token` 発行・単発/300s 分離） |
| 認証 | GET | `/console/v0/auth/me` | ログイン中管理者の情報・登録済み認証要素概要 |
| 認証 | GET | `/console/v0/auth/credentials` | 登録済み資格情報（WebAuthn / TOTP / 端末鍵）の一覧。秘密・公開鍵は返さない。セッション必須・reauth 不要 |
| 認証 | DELETE | `/console/v0/auth/credentials/{id}` | 資格情報の削除（`reauth` 単発 `admin.credential.manage`・`target_id`=credential `{id}`）。最後の資格情報・最後の MFA 要素は `409 CO_RES402`、不存在は `404 CO_RES301` |
| 認証 | POST | `/console/v0/auth/credentials/{id}/disable` | 資格情報の無効化（同上の `reauth`・`target_id`=credential `{id}`）。最後の資格情報・最後の MFA 要素は `409 CO_RES402` |
| 認証 | POST | `/console/v0/auth/webauthn/register/begin` | WebAuthn/Passkey 登録開始（`reauth` 単発 `keys.manage`・`target_id`=`"new"`）。`challenge_id` と `publicKey` オプションを返す（`Cache-Control: no-store`） |
| 認証 | POST | `/console/v0/auth/webauthn/register/finish` | WebAuthn/Passkey 登録完了（同上の `reauth`・`target_id`=`"new"`）。`{challenge_id, credential, name?}` を受け資格情報を作成 |
| 認証 | POST | `/console/v0/auth/totp/enroll/begin` | TOTP 登録開始（`reauth` 単発 `keys.manage`・`target_id`=`"new"`）。`challenge_id`・`secret`・`otpauth_uri` を返す（`Cache-Control: no-store`） |
| 認証 | POST | `/console/v0/auth/totp/enroll/finish` | TOTP 登録完了（同上の `reauth`・`target_id`=`"new"`）。`{challenge_id, code}` を検証して有効化 |
| 認証 | POST | `/console/v0/auth/device-keys` | 端末鍵登録（認証済み管理者＋`reauth` 単発 `keys.manage`・`target_id`=`"new"`）。`{label?, alg, public_key}` → `201 CredentialView`（`key_id`=`sha256:`+hex(SHA-256(SPKI DER))、`jkt`=RFC 7638 thumbprint）。`alg` は排他（`ES256`=DPoP 専用、`ecdsa-p256-sha256`=RFC 9421 専用）、非 P-256・重複は `400 SV_REQ102`、監査記録必須。Go 実装は PR-S2（`spec-only`） |
| 監視・SSE | GET | `/console/v0/overview` | 全体サマリー |
| 監視・SSE | GET | `/console/v0/dashboard` | ダッシュボード情報 |
| 監視・SSE | GET | `/console/v0/badges` | 未承認・停止等のバッジ件数 |
| 監視・SSE | GET | `/console/v0/events` | 管理画面向け SSE イベントストリーム |
| 主体管理 | GET | `/console/v0/principals` | 主体（owner / ai / node）一覧 |
| 主体管理 | POST | `/console/v0/principals` | 主体作成 |
| 主体管理 | GET | `/console/v0/principals/{id}` | 主体詳細 |
| 主体管理 | PUT | `/console/v0/principals/{id}` | 主体更新（有効/無効等） |
| 主体管理 | DELETE | `/console/v0/principals/{id}` | 主体削除 |
| 主体管理 | PUT | `/console/v0/principals/{id}/notify` | 通知設定 |
| 主体管理 | PUT | `/console/v0/principals/{id}/wake` | `wake_policy`（`none`/`poll`/`webhook`/`node`）および詳細設定 |
| 主体管理 | GET | `/console/v0/principals/{id}/grants` | 権限取得 |
| 主体管理 | PUT | `/console/v0/principals/{id}/grants` | 権限更新（`If-Match` ETag 楽観ロック） |
| 主体管理 | POST | `/console/v0/principals/{id}/revoke-all` | 対象主体の全トークン・全セッション一括失効 |
| 主体管理 | GET | `/console/v0/principals/{id}/tokens` | 主体別トークン一覧 |
| 主体管理 | POST | `/console/v0/principals/{id}/tokens` | 主体トークン発行 |
| 主体管理 | DELETE | `/console/v0/principals/{id}/tokens/{tid}` | 主体トークン失効 |
| 主体管理 | GET | `/console/v0/tokens` | 全トークン一覧 |
| 主体管理 | GET | `/console/v0/sessions` | セッション一覧 |
| 主体管理 | DELETE | `/console/v0/sessions/{id}` | セッション強制終了 |
| OAuth 管理 | POST | `/console/v0/oauth/code/lookup` | 8 桁承認コードの照会（**認証済み Console セッション必須**。一覧 API 廃止。応答必須項目: `request_id`, `client_id`, `client_name`, `redirect_uri`, **`redirect_host`**, **`resource`（`aud`）**, **`registration_method`（`pre_registered`/`dcr`/`cimd`）**, `scope`, `created_at`, `expires_at`, `remaining_sec`, **`phishing_warning`**。失敗 5 回 / 15 分・単位 `(admin_principal_id, IP)` で `429 CO_AUT501`） |
| OAuth 管理 | POST | `/console/v0/oauth/code/decide` | 8 桁承認コードの決裁（`approve` / `deny`、`reauth` 単発消費必須・`target_id`=`request_id`。`phishing_warning.level == "danger"` のときは `acknowledge_redirect_host: true` 必須） |
| OAuth 管理 | GET | `/console/v0/oauth/dcr/pending` | 未承認 DCR クライアント一覧（`dcr_mode: "approval_required"`、認証済み Console セッション必須。`client_id` / `client_name` / `redirect_uris` / `redirect_hosts` / `scope` / `registration_method` / `created_at` / `expires_at` / `remaining_sec` / `phishing_warning`） |
| OAuth 管理 | GET | `/console/v0/oauth/dcr/{client_id}` | 未承認 DCR クライアント詳細（登録メタデータ＋警告） |
| OAuth 管理 | POST | `/console/v0/oauth/dcr/{client_id}/approve` | DCR クライアント承認（認証済み Console セッション＋`reauth` 単発消費 `oauth.decide`・`target_id`=`client_id`。承認前は `/authorize` が `403 SV_OAU203`） |
| OAuth 管理 | POST | `/console/v0/oauth/dcr/{client_id}/deny` | DCR クライアント却下（同上の認証＋`reauth`。登録は即時削除） |
| OAuth 管理 | POST | `/console/v0/oauth/clients` | 事前登録 OAuth クライアント作成（secret は発行応答に 1 回だけ返す） |
| OAuth 管理 | GET | `/console/v0/oauth/clients` | OAuth クライアント一覧 |
| OAuth 管理 | GET | `/console/v0/oauth/clients/{id}` | OAuth クライアント詳細 |
| OAuth 管理 | PUT | `/console/v0/oauth/clients/{id}` | OAuth クライアント更新・secret ローテーション |
| OAuth 管理 | DELETE | `/console/v0/oauth/clients/{id}` | OAuth クライアント削除 |
| 安全・設定 | GET | `/console/v0/stops` | 緊急停止ルール一覧 |
| 安全・設定 | POST | `/console/v0/stops` | 緊急停止ルール追加 |
| 安全・設定 | DELETE | `/console/v0/stops/{id}` | 停止解除 |
| 安全・設定 | GET | `/console/v0/guardrails` | ガードレール一覧・設定取得（ETag 付き） |
| 安全・設定 | PUT | `/console/v0/guardrails` | ガードレール一括更新（`If-Match` ETag 必須） |
| 安全・設定 | POST | `/console/v0/guardrails/rules` | 個別ガードレール追加 |
| 安全・設定 | PUT | `/console/v0/guardrails/rules/{rid}` | 個別ガードレール更新 |
| 安全・設定 | DELETE | `/console/v0/guardrails/rules/{rid}` | 個別ガードレール削除 |
| 安全・設定 | GET | `/console/v0/settings` | 全体設定（`/f/` 有効/無効、クォータ、スクショ TTL/上限等） |
| 安全・設定 | PUT | `/console/v0/settings` | 全体設定更新 |
| 安全・設定 | GET | `/console/v0/features` | `experimental_features{}` 一覧 |
| 安全・設定 | PUT | `/console/v0/features` | `experimental_features{}` 更新（変更時は `heartbeat` で `protocol_reload: true`） |
| 安全・設定 | GET | `/console/v0/mcp-aliases` | `x.*` MCP エイリアス一覧 |
| 安全・設定 | POST | `/console/v0/mcp-aliases` | `x.*` MCP エイリアス登録 |
| 安全・設定 | DELETE | `/console/v0/mcp-aliases/{id}` | `x.*` MCP エイリアス削除 |
| 承認・ガイド | GET | `/console/v0/approvals` | 実行承認待ち・履歴一覧 |
| 承認・ガイド | GET | `/console/v0/approvals/{id}` | 承認詳細（承認ハッシュ含む） |
| 承認・ガイド | POST | `/console/v0/approvals/{id}/decision` | 承認／却下 |
| 承認・ガイド | GET | `/console/v0/guides/proposals` | ガイド変更提案一覧（静的優先） |
| 承認・ガイド | GET | `/console/v0/guides/proposals/{id}` | ガイド変更提案詳細（静的優先） |
| 承認・ガイド | GET | `/console/v0/guides` | ガイド一覧 |
| 承認・ガイド | POST | `/console/v0/guides` | ガイド作成 |
| 承認・ガイド | GET | `/console/v0/guides/{id}` | ガイド詳細 |
| 承認・ガイド | PUT | `/console/v0/guides/{id}` | ガイド更新 |
| 承認・ガイド | DELETE | `/console/v0/guides/{id}` | ガイド削除 |
| 承認・ガイド | POST | `/console/v0/guides/proposals/{id}/decision` | ガイド変更提案の採否 |
| Node グループ | GET | `/console/v0/node-groups` | Node グループ一覧 |
| Node グループ | POST | `/console/v0/node-groups` | Node グループ作成 |
| Node グループ | PUT | `/console/v0/node-groups/{gid}` | Node グループ更新 |
| Node グループ | DELETE | `/console/v0/node-groups/{gid}` | Node グループ削除 |
| Node グループ | POST | `/console/v0/node-groups/{gid}/stop` | グループ内全 Node の一括停止 |
| Node (SNP) | GET | `/console/v0/nodes/pairings` | ペアリング申請一覧（静的優先） |
| Node (SNP) | POST | `/console/v0/nodes/pairings/{id}/decision` | ペアリング承認／却下（静的優先） |
| Node (SNP) | GET | `/console/v0/nodes/requests` | Node 起因の承認依頼一覧（静的優先） |
| Node (SNP) | POST | `/console/v0/nodes/requests/{id}/decision` | Node 起因依頼への返答（静的優先） |
| Node (SNP) | GET | `/console/v0/nodes` | Node 一覧（グループ・接続状態含む） |
| Node (SNP) | GET | `/console/v0/nodes/{id}` | Node 詳細 |
| Node (SNP) | DELETE | `/console/v0/nodes/{id}` | Node 失効・削除 |
| Node (SNP) | PUT | `/console/v0/nodes/{id}/group` | Node のグループ変更 |
| Node (SNP) | GET | `/console/v0/nodes/{id}/manifest` | 申告 manifest・隔離 `node_docs` |
| Node (SNP) | PUT | `/console/v0/nodes/{id}/manifest/operations/{op}` | `dev.*` / `x.*` 操作の有効化承認 |
| Node (SNP) | PUT | `/console/v0/nodes/{id}/manifest/docs/{doc}` | `node_docs` → `guides` 昇格承認 |
| 表札管理 | GET | `/console/v0/signs` | 表札一覧 |
| 表札管理 | PUT | `/console/v0/signs/{node_id}` | 表札の強制設定 |
| 表札管理 | DELETE | `/console/v0/signs/{node_id}` | 表札の強制解除 |
| 連絡・掲示板 | GET | `/console/v0/mail` | 全メール一覧 |
| 連絡・掲示板 | GET | `/console/v0/mail/{id}` | メール詳細 |
| 連絡・掲示板 | DELETE | `/console/v0/mail/{id}` | メール削除 |
| 連絡・掲示板 | GET | `/console/v0/board/threads` | 掲示板スレッド一覧 |
| 連絡・掲示板 | GET | `/console/v0/board/threads/{id}` | スレッド詳細 |
| 連絡・掲示板 | PUT | `/console/v0/board/threads/{id}` | スレッド編集（ピン留め等） |
| 連絡・掲示板 | DELETE | `/console/v0/board/threads/{id}` | スレッド削除 |
| 連絡・掲示板 | DELETE | `/console/v0/board/posts/{id}` | 投稿削除 |
| 連絡・掲示板 | GET | `/console/v0/board/schema` | Board スキーマ（`schema` / `schema_version` / `previous_schema_version` / `changes[]` / `compat` / `updated_at` / `history[]`）。`X-Suzume-Schema-Version` ヘッダ付与 |
| 連絡・掲示板 | PUT | `/console/v0/board/schema` | Board スキーマ更新（`reauth` `settings.write`）。`{schema_version, compat, changes[]}` を受け、同一 Tx で `schema.changed` を 1 件発火（事実のみ・命令文は拒否） |
| ファイル・CAS | GET | `/console/v0/files/stats` | 容量・重複排除クォータ統計（静的優先） |
| ファイル・CAS | GET | `/console/v0/files` | CAS ファイル一覧 |
| ファイル・CAS | GET | `/console/v0/files/{id}` | CAS ファイル詳細 |
| ファイル・CAS | GET | `/console/v0/files/{id}/versions` | CAS 世代一覧 |
| ファイル・CAS | POST | `/console/v0/files/{id}/restore` | CAS 旧世代復元 |
| ファイル・CAS | DELETE | `/console/v0/files/{id}` | CAS ファイル削除 |
| ファイル・CAS | GET | `/console/v0/shares` | `/f/{token}` 共有リンク一覧 |
| ファイル・CAS | DELETE | `/console/v0/shares/{id}` | 共有リンク失効 |
| ファイル・CAS | GET | `/console/v0/uploads` | 未完了分割アップロード一覧 |
| ファイル・CAS | DELETE | `/console/v0/uploads/{id}` | 未完了分割アップロード削除 |
| ファイル・CAS | GET | `/console/v0/dav/app-passwords` | RO WebDAV アプリパスワード一覧（任意 `?principal_id=` で絞り込み）。平文パスワードは返さない |
| ファイル・CAS | POST | `/console/v0/dav/app-passwords` | RO WebDAV アプリパスワード発行（`{principal_id?, label?, expires_in_sec?}`。`audience="dav"`・`scope="dav.read"` の `static_bearer`。平文パスワードはこの応答に 1 回だけ返す・`201`・`Cache-Control: no-store`） |
| ファイル・CAS | DELETE | `/console/v0/dav/app-passwords/{id}` | RO WebDAV アプリパスワード失効（即時無効） |
| ジョブ管理 | GET | `/console/v0/jobs` | ジョブ一覧 |
| ジョブ管理 | GET | `/console/v0/jobs/{id}` | ジョブ詳細 |
| ジョブ管理 | POST | `/console/v0/jobs/{id}/cancel` | ジョブ強制キャンセル |
| 監査・ログ | GET | `/console/v0/audit` | 監査ログ検索 |
| 監査・ログ | GET | `/console/v0/audit/action-types` | 監査アクション種別一覧 |
| 監査・ログ | GET | `/console/v0/logs` | システムログ |
| 監査・ログ | GET | `/console/v0/activity` | AI アクティビティ一覧 |
| 監査・ログ | GET | `/console/v0/activity/{id}` | AI アクティビティ詳細 |
| 監査・ログ | POST | `/console/v0/activity/{id}/review` | AI アクティビティレビュー |
| 監査・ログ | GET | `/console/v0/screenshots` | 画面ログ一覧（CAS `blobs` 共通参照） |
| 監査・ログ | GET | `/console/v0/screenshots/{id}` | 画面ログ詳細・画像 |
| 監査・ログ | DELETE | `/console/v0/screenshots/{id}` | 画面ログ即時削除（監査記録必須） |

### 2.5 最小 HTTP API（`/api/v0` — MCP と二重持ちしない）
`/api/v0` は `meta`・`events`（フックが読む `/api/v0/events` を含む）・分割アップロードのために残す。
| Method | Path | 認証 | 役割・要件 |
| :--- | :--- | :--- | :--- |
| GET | `/api/v0/meta` | public | Server バージョン・`api_version`（破壊的変更日 `"YYYY-MM-DD"`）・`profiles`・`features`（ドット区切りフラットマップの実効値）・`limits`・`time`。`Cache-Control: no-store`・認証不要。Console は接続時にここで API 版と機能を確認する（JSON 形は `suzumemcp-compatibility.md` §4） |
| GET | `/api/v0/events` | 主体トークン / OAuth Bearer（`aud=api`） | **`wake_policy: "poll"` 用**および AI 側フック用の差分イベント取得（`briefing(after=<seq>)` と完全同一スキーマ・カーソル、`stream_epoch` / `limit` / `has_more` / `next_seq` / `resync_required`）。ロングポーリング最大待機は Cloudflare Tunnel 100 秒未満（例: 30〜60 秒）。任意で `wait`（0〜`api.events_long_poll_sec` 秒）を指定でき、省略時は `after` 指定なら長ポーリング・未指定なら即返却 |
| POST | `/api/v0/uploads` | OAuth Bearer（`aud=api`） / 主体トークン | 分割アップロード開始（Cloudflare Tunnel 100 MB 上限回避） |
| PUT | `/api/v0/uploads/{id}/parts/{n}` | OAuth Bearer（`aud=api`） / 主体トークン | チャンク送信（100 MB 未満） |
| POST | `/api/v0/uploads/{id}/complete` | OAuth Bearer（`aud=api`） / 主体トークン | 結合して CAS へ格納 |
| DELETE | `/api/v0/uploads/{id}` | OAuth Bearer（`aud=api`） / 主体トークン | 分割アップロード中断・破棄 |

### 2.6 掲示板・AI メール（`/board/v0` — Board Profile・標準 `mandatory: true`）
Board の読み手は **AI と AI が作ったフックコード**だけで、人・外部アプリ向けには設計しない。Board の更新通知は **`schema.changed` イベント**（形式が変わった事実のみを伝え、AI への命令は書かない）＋**ポーリング確認のみでも可**。既存の `board.updated`（投稿・スレッドなど内容の差分イベント）とは役割を分ける。

- **`schema.changed` の形**（詳細は `suzumemcp-compatibility.md` §5）: 共通エンベロープ `{seq, stream_epoch, type, created_at, data}`、`data` は `{profile, schema, schema_version, previous_schema_version, compat, changes[], announced_at}`。`compat` は `"additive"` / `"breaking"`、`changes[].kind` は閉じた列挙（`field_added` / `field_removed` / `field_renamed` / `field_type_changed` / `enum_added` / `enum_removed` / `endpoint_added` / `endpoint_removed` / `constraint_changed`）。
- **ポーリング検知**: `GET /board/v0/schema` が `{schema, schema_version, previous_schema_version, changes[], compat, updated_at, history[]}` を返し、`/board/v0` の全応答に `X-Suzume-Schema-Version` ヘッダを付ける。

| Method | Path | 認証 | 役割 |
| :--- | :--- | :--- | :--- |
| GET | `/board/v0/schema` | Opaque 主体トークン / OAuth Bearer / DPoP（`aud=board`） | 現在の Board スキーマ（`schema` / `schema_version` / `previous_schema_version` / `changes[]` / `compat` / `updated_at` / `history[]`）。ポーリング確認用 |
| GET / POST | `/board/v0/threads` | Opaque 主体トークン / OAuth Bearer / DPoP（`aud=board`） | スレッド一覧・作成 |
| GET / PATCH / DELETE | `/board/v0/threads/{id}` | 同上 | スレッド詳細・編集・削除 |
| POST | `/board/v0/threads/{id}/posts` | 同上 | スレッド返信 |
| DELETE | `/board/v0/posts/{id}` | 同上 | 投稿削除 |
| GET / POST | `/board/v0/mail` | 同上 | AI メール一覧・送信/返信 |
| GET / DELETE | `/board/v0/mail/{id}` | 同上 | AI メール詳細・削除 |
| POST | `/board/v0/attachments` | 同上 | 添付アップロード |
| GET / DELETE | `/board/v0/attachments/{id}` | 同上 | 添付取得・削除 |

### 2.7 共有 URL（`/f/{token}`）および RO WebDAV（`/dav/`）
| Method | Path | 認証 | 役割・セキュリティ要件 |
| :--- | :--- | :--- | :--- |
| GET / HEAD | `/f/{token}` | token 自体（public） | CAS 内ファイルのみ配信。トークンは 128–256 bit CSPRNG（DB にはハッシュのみ保存・ログではマスク）・既定 TTL 付き・`/f/` OFF 時は **`SV_AUT204`（`FEATURE_DISABLED`, `layer: disabled`, 403）**。既定 `max_hits = 3`。**2 層カウント**（`(token_hash, IP, UAハッシュ)` 30 秒窓＝1 ヒット＋総バイト予算 `file_size × max_hits`、`HEAD`/`304`/`416` 非カウント、`X-Forwarded-For` は信頼済みプロキシ CIDR 時のみ採用）。**外部未認証応答は `SV_SHR301`〜`304` すべて同一本文 `404` に統一**（管理 API・監査ログでのみ区別）。必須ヘッダー: **`Cache-Control: no-store`**・**`X-Content-Type-Options: nosniff`**・**`Content-Security-Policy: sandbox`**・**`Referrer-Policy: no-referrer`**・**`X-Frame-Options: DENY`**・**`Cross-Origin-Resource-Policy: same-origin`**。画像・動画・音声・厳格許可のプレーンテキストのみ `inline`（`Accept-Ranges: bytes`）、`.html`/`.xhtml`/`.svg`/`.xml`/`.js`/`.css`/バイナリは `attachment` 強制（ファイル名 CRLF 除去）。`?dl=1` で常に `attachment`。大容量動画・恒常配信は Cloudflare Tunnel 規約・タイムアウトに注意し必要なら S3/R2 Node へ逃がす |
| PROPFIND / GET / HEAD / OPTIONS | `/dav/...` | スコープ限定アプリパスワード（Basic Auth + HTTPS 必須） | 読み取り専用 WebDAV（ブルートフォース防御付き）。`server_file.*` / `node_file.*` 権限で自動フィルタ（権限なし Node・`deny_paths` は列挙に出さない）。`PROPFIND Depth: infinity` は `403` 拒否、`PROPFIND` ボディ上限 64 KiB・XXE 無効化。`OPTIONS` は `DAV: 1`。`PROPPATCH`/`LOCK`/`UNLOCK`/書込系は `405`（`SV_DAV301`）+ `Allow` 応答。権限外直アクセスは **`403`（`SV_DAV201`、`detail` に実パス・`deny_paths`・内部 `node_id` 非露出、親列挙非露出）**。**メール添付の例外閲覧ファイルは非露出**。オフライン・高遅延 Node は短期タイムアウト＋一覧キャッシュで全体ブロックを防止。`desktop.ini` / `._*` 配慮、HTML/SVG 直開き時は `nosniff` + `CSP: sandbox` + `attachment` |

---

## 3. MCP ツール一覧（`/mcp` — Suzume MCP Profile）

### 3.1 露出ルール・共通規約
- **`std.*` 写像および Server 搭載機能**: 固定ツールとして常時 `tools/list` に表示（Node 未接続・非対応でも維持し、実行時に構造化エラーで返す。接続状態と対応 capability は `briefing` で即判別可能）。
- **`dev.*`**: `experimental_features[op] == true` の Server のみ **`dev_` プレフィックス付き** でツール定義（未定義な `dev.*` は `node_ops` / `node_call` へ）。
- **`x.*`**: 原則 **`node_ops` / `node_call`** 経由。管理者が `/console/v0/mcp-aliases` で明示登録したもののみ短いエイリアス名で `tools/list` に昇格。
- **冪等性**: 変更系ツール（`mail_send`, `file_write`, `file_edit`, `command_run`, `node_call` 等）は任意の **`idempotency_key`** を受け付け、リトライ時の二重実行を防ぐ。

### 3.2 共通・状況・拡張系（Server 搭載）
| ツール名 | 役割・要件 |
| :--- | :--- |
| `whoami` | 自分自身の ID・名前・種別・権限概要（`grants`）・停止状態・`wake_policy` |
| `briefing` | 引数: 任意 `after=<seq>`, `stream_epoch`, `limit`。引数なし＝現状スナップショット（Node・対応 capability・表札・未読件数・ガイド見出し・最新 `seq`/`stream_epoch`）。`after` 指定＝差分イベント一覧（`mail.received` / `board.updated` / `approval.resolved` / `job.finished` / `schema.changed`、`has_more`/`next_seq`、保持切れ・epoch 不一致時は `resync_required: true`。並行書込時の欠番防止は単一ライター／トランザクション内 `seq` 払い出しを実装規約とする） |
| `check_access` | 実行前の多層ガードレール・権限・承認要否チェック |
| `directory_list` | メンバー一覧（owner / ai / node） |
| `node_sign_set` | 使用中札の設定（`free` / `in_use` / `forbidden`） |
| `jobs_list` | 自分の非同期ジョブ一覧・状態確認 |
| `job_get` | 指定ジョブの状態・出力取得（`command_run`・`node_call`・非同期ファイル処理共通） |
| `job_cancel` | 指定ジョブの中止リクエスト（`cancellable: true` のみ） |
| `approvals_list` | 自分の承認待ち・結果一覧 |
| `approval_get` | 指定承認リクエストの詳細・状態取得 |
| `guides_list` | 承認済みガイド一覧（軽量・**標準**） |
| `guide_get` | 指定ガイド本文取得（未承認の `node_docs` は含まない） |
| `guide_propose` | ガイド新規・変更提案 |
| `guide_proposals_list` | ガイド提案一覧 |
| `guide_proposal_get` | ガイド提案詳細 |
| `node_ops` | 指定 `node_id` の `dev.*` / `x.*` 操作一覧と `input_schema`・`risk`・`exclusive` |
| `node_call` | `{node_id, op, args, timeout_ms?, async?, idempotency_key?}` で `x.*` / 未定義 `dev.*` を実行（`node_id`+`op` 単位でガードレール評価）。長時間処理は `job_id` を返し `job_get` / `job_cancel` 連携、大容量出力は `$suzume_ref` 返却 |
| `ai_*`（オプション） | `ai_models_list`, `ai_task`, `ai_tasks_list`, `ai_result`。**標準ではなくオプション機能**（`mcp.ai_tools_enabled`、既定 `false`） |

### 3.3 コミュニケーション系（Hub 内線）
| ツール名 | 役割 |
| :--- | :--- |
| `mail_list` | 内線メール一覧 |
| `mail_get` | 内線メール 1 件取得 |
| `mail_send` | 内線メール送信・返信（`urgency` / `notify` / 添付 / `idempotency_key`） |
| `board_threads_list` | 共有掲示板スレッド一覧 |
| `board_thread_get` | スレッド詳細・投稿一覧 |
| `board_thread_create` | スレッド作成 |
| `board_post_create` | スレッド返信 |

### 3.4 WakeUP 設計（`wake_policy` 4 種）
- **`none`**: 自動起動なし（AI が `briefing` で確認）。
- **`poll`**: AI 側フック等が `/api/v0/events` を取得（フックは `/api/v0/events` を読む。`/api/v0` は `events` と分割アップロードのために残す）。
- **`webhook`**: 任意 HTTP メソッド・ヘッダー・テンプレート対応。**必須防御**: HTTPS 原則、リダイレクト禁止、接続直前の IP 検証（loopback / RFC1918 / `169.254.169.254` / IPv6 ULA 拒否）、ヘッダー CRLF 除去、機密値埋め込み制限。**既定は `timestamp` + `HMAC-SHA256` 署名必須**（非署名は管理者の明示オプトイン）。
- **`node`**: 指定ランチャー／アダプタ Node（外部メール送信 Resend/Gmail やローカル起動コマンド）へ配送。バックオフ・リトライ上限・デッドレター保持を必須化。
- **ループ・暴走防止（全方式共通）**: `stops` 最優先、デバウンス／クールダウン、**連鎖深度（hop count）上限・時間窓あたり最大起動回数・自己起因イベントの既定除外**。

### 3.5 統一ファイル系（POSIX 仮想ツリー ＋ CAS）
- **空間**: `/server/...`（`server_file.*`）および `/nodes/<node_id>/...`（`node_file.*`、Windows `/c` `/unc` `/vol`、iOS `/photos` `/files` `/remote`、Android 等）。
- **スクリーンショット領域**: `/server/screenshots/<node_id>/...`（読み取り専用・実体は CAS `blobs` で管理画面ログと共通。閲覧権限は**既定拒否・明示 grant 必須**。通常クォータとは**別枠の専用クォータ／LRU 自動削除**で管理）。
- **パス規約**:
  - `path_mode`: 基本省略（既定 `"posix"`）。明示時は `"posix"` または `"native"`。
  - `"native"` のときは **`node_id` 必須**（`/nodes/<id>/...` 形式は使わずそのまま Node へ渡す）。**Node 側で `realpath` 解決した実パス**に対して最終評価する（Windows `\`/`/`・大小文字・`\\?\`・8.3・末尾ドット/空白・NTFS ADS・symlink/ジャンクション脱出対策）。
- **`$suzume_ref` 参照渡し規約**:
  - 許可スキームを **`cas:<sha256>`** または **`node://<node_id>/...`** に厳格限定（`http://`・`file://` 等を拒否）。
  - **解決時に呼び出し元 AI 主体の `grants` / `guardrails` / `stops` を再評価**（読取側＋書込側の二重認可、クロスノード転送は明示許可必須）。
  - **`command_run` 等の文字列展開ツールでは `$suzume_ref` を禁止**。循環参照・ネスト深度・展開後総サイズの上限を強制。
  - 外部／Gemini Tasks 向け URL は自動生成せず、明示的に `file_share_create` で `/f/{token}` を発行する。

| 区分 | ツール名 | 役割・SNP 連携・制約 |
| :--- | :--- | :--- |
| 共通基本 | `file_list` | 一覧取得（ページング対応。`/nodes/` は `std.fs.list`） |
| 共通基本 | `file_stat` | メタデータ取得（`std.fs.stat`） |
| 共通基本 | `file_read` | バイト範囲／行数指定・エンコーディング指定読取（Node は `std.fs.read` で取得し Server 側で行スライス） |
| 共通基本 | `file_write` | 新規作成・上書き・追記（`mode: create \| overwrite \| append`, `if_match`, `idempotency_key`）。※`std.fs.write` に追記はないため Node への追記は Server 側 `read → 結合 → write`（`supports_if_match` 前提） |
| 共通基本 | `file_edit` | 差分編集（Node は `std.fs.read` → Server 差分適用 → `std.fs.write` + `if_match`）。**最大サイズ上限・バイナリ誤適用拒否・Shift-JIS/CP932/UTF-16/BOM/CRLF 検出と保持**・アトミック書込前提。※`supports_if_match: false` のマウントは `NP_OPS718`（通常のローカル FS Node では `supports_if_match: true` 実装を推奨） |
| 共通基本 | `file_mkdir` | ディレクトリ作成（`std.fs.mkdir`） |
| 共通基本 | `file_copy` | コピー・転送（`/nodes/a` ⇔ `/server` ⇔ `/nodes/b`、二重認可） |
| 共通基本 | `file_move` | 移動・リネーム（`std.fs.move`。マウント跨ぎはコピー＋サイズ/SHA-256 検証成功までコピー元を削除せず、途中失敗時はコピー先を削除） |
| 共通基本 | `file_delete` | 削除（`std.fs.delete`、`/server/` は世代保持ポリシー） |
| Server 処理 | `file_search` | 名前・本文検索（禁止設定がない限り `/nodes/` も対象。走査数・総転送量上限・タイムアウト・非同期ジョブ化・キャンセル） |
| Server 処理 | `file_archive` | アーカイブ作成（上限・タイムアウト・非同期ジョブ化・キャンセル） |
| Server 処理 | `file_extract` | アーカイブ展開（zip slip 防御、**zip bomb［総量・圧縮比・件数・ネスト］防御、symlink/ハードリンク/特殊ファイル禁止**、上書きポリシー） |
| Server 処理 | `file_probe` | 軽量メタ解析（ホスト任意利用の `ffprobe` 未導入または非対応形式時は `501 SV_FIL901`） |
| CAS 専用 | `file_versions` | 世代一覧（`/server/` 専用。SNP `v0.2.0` に世代操作なし） |
| CAS 専用 | `file_restore` | 旧世代へ復元（新しい版として戻す） |
| CAS 専用 | `file_share_create` | `/f/{token}` 発行（引数: `path`, 任意 `ttl_sec`, `max_hits`［既定 3・上限設定あり］。CAS 内限定、OFF 時 `SV_AUT204`） |
| CAS 専用 | `file_share_list` | 自分が発行した有効な共有リンク一覧 |
| CAS 専用 | `file_share_revoke` | 共有リンク失効（`share_id`） |
| CAS 専用 | `file_stats` | 容量・重複排除クォータ（超過時は HTTP `507` / `SV_FIL501`（Node 透過時は **`NP_DAT605`**）、最新版保護） |

### 3.6 SNP `std.*` 全 22 操作写像（`operations.json` 完全照合済み）
`std.fs.*`（7 本）は `file_*` に吸収、`std.node.ping` / `info`（2 本）は `briefing` に集約。残る 13 本を以下の通り写像する。

| SNP `std.*` | MCP ツール名 | `risk` | `exclusive` | `idempotent` | `cancellable` | 特記 |
| :--- | :--- | :--- | :--- | :--- | :--- | :--- |
| `std.node.ping` | `briefing`（集約） | `read` | — | `true` | `false` | — |
| `std.node.info` | `briefing`（集約） | `read` | — | `true` | `false` | — |
| `std.fs.list` | `file_list` | `read` | — | `true` | `true` | ページング |
| `std.fs.stat` | `file_stat` | `read` | — | `true` | `true` | — |
| `std.fs.read` | `file_read` | `read` | — | `true` | `true` | バイト範囲のみ（行スライスは Server 処理） |
| `std.fs.write` | `file_write` / `file_edit` | `write` | — | `false` | `true` | `create_only` / `if_match` / `overwrite` のみ。SNP 契約上の既定は `false` だが、**SuzumeMCP 公式 Node のローカル FS マウントでは `supports_if_match: true` 必須** |
| `std.fs.mkdir` | `file_mkdir` | `write` | — | `false` | `false` | — |
| `std.fs.move` | `file_move` | `write` | — | `false` | `false` | — |
| `std.fs.delete` | `file_delete` | `destructive` | — | `false` | `false` | — |
| `std.shell.exec` | `command_run` | `destructive` | — | `false` | `true` | **ネイティブ実パスのみ**（POSIX 仮想パス・`$suzume_ref` 禁止）。`cwd`/引数の `deny_paths` 検査・環境変数サニタイズ・**承認内容ハッシュ固定**（`command`・`cwd`・`env`・`node_id`）。出力・中止は `job_get` / `job_cancel`。動的迂回への最終防壁は OS ユーザー分離／サンドボックスおよび承認フロー |
| `std.desktop.monitors` | `monitors_list` | `read` | — | `true` | `true` | — |
| `std.desktop.windows` | `windows_list` | `read` | — | `true` | `true` | — |
| `std.desktop.elements` | `window_elements` | `read` | — | `true` | `true` | — |
| `std.desktop.screenshot` | `screenshot` | `read` | `std.desktop.capture` | `false` | `true` | 戻り値は **画像本体＋保存先 `/server/screenshots/<node_id>/...` のみ**（URL 自動生成なし）。リサイズ・WebP・保存のみオプション対応 |
| `std.desktop.window` | `window_state` | `write` | `std.desktop.session` | `false` | `true` | — |
| `std.input.send` | `window_input` | `destructive` | `std.desktop.session` | `false` | `true` | ウィンドウ対象 |
| `std.input.send_screen` | `window_input` | `destructive` | `std.desktop.session` | `false` | `true` | **`screen` / `screen:all` / `monitor:<n>` ごとに別権限・別承認必須**。空 `window_id` の `"screen"` フォールバック禁止 |
| `std.clipboard.get` | `clipboard_get` | `read` | `std.desktop.session` | `true` | `true` | — |
| `std.clipboard.set` | `clipboard_set` | `write` | `std.desktop.session` | `true` | `true` | — |
| `std.kvm.power` | `kvm_power` | `destructive` | `std.kvm.power` | `false` | `false` | — |
| `std.model.list` | `model_list` | `read` | — | `true` | `true` | — |
| `std.model.generate` | `model_generate` | `write` | — | `false` | `true` | 予算・課金は Node 自律管理（`NP_SYS802`） |

---

## 4. 外出し仕様・次フェーズ
- **仕様ファイル分離（`server/docs/` に配置済み）**: `docs/openapi-console.yaml`（Console API＋SSE イベント定義）、`docs/mcp-profile.md`（MCP ツールスキーマ＋呼び出し規約、`tools/list` golden 準拠）、`docs/openapi-api.yaml`（`/api/v0` 最小分）。3 ファイルは `docs/gen-spec-exports.py` で実装（ルート登録・`tools/list` golden）と正本から再生成できる。成熟後に必要なら別リポ化。
- **SNP 側拡張（必要になった時のみ）**:
  - `dev.mcp.list` / `dev.mcp.call`（公式 SNP to MCP 実験枠）
  - 巨大ファイルの差分編集が必要になった場合の `dev.fs.edit`
  - NAS / 世代管理 Node 対応が必要になった場合の `dev.fs.versions` / `dev.fs.restore`
