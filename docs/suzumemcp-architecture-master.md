# SuzumeMCP 全体設計・規約（親文書）

更新日: 2027-01-02  
状態: 確定仕様  
前提: **`DTT-JP/mcphub` との後方互換性は一切持たない完全新規設計**。  
正本群（すべて `server/docs/` に配置）:
- `suzumemcp-spec-oauth-and-files.md`（OAuth・完全パスワードレス Console 認証・仮想 POSIX ファイル系）
- `suzumemcp-spec-v0.1.md`（機能一覧・エンドポイント・MCP ツール・`std.*` 22 操作写像）
- `suzumemcp-errors-draft.md`（エラーコード体系・全 146 件・百の位ルール）
- `suzumemcp-profile-schema-draft.json`（`/.well-known/suzume-mcp` 索引・4 Profile `profile.json` サンプル）
- `snp-fps-roadmap-note.md`（リモート FPS 公的方針: 当面 10 fps・将来 minor で 20 fps）
- `suzumemcp-compatibility.md`（互換性ルール・プロトコル別方針・`GET /api/v0/meta`・`schema.changed`）
- 外出し仕様: `openapi-console.yaml`（Console API＋SSE イベント定義）・`openapi-api.yaml`（`/api/v0`）・`mcp-profile.md`（MCP ツールスキーマ＋呼び出し規約）

---

## 1. Org リポジトリ構成（1 リポ＝1 役割・完全フラット）

詳細は `.github/docs/REPOSITORY_LAYOUT.md` および `.github/docs/CONVENTIONS.md` が正。
- **`server` に閉じる仕様・設計は `server/docs/` に集約**。
- **汎用・横並びのプロトコルや規約は独立リポ**（`suzume-node-protocol`・`.github/docs/`）。
- **`node-<name>`** は `headless`（GUI 依存ゼロ）と `gui`（任意）を完全分離。`console-cli`（`suzumectl`）は GUI 依存ゼロ。
- **`update/{stable,prerelease}.json`** は `https://suzumemcp.dttjp.com/update/{stable,prerelease}.json` を公開 URL とし、`suzumemcp` Release 公開時に CI が自動生成・Ed25519 署名して同期。

---

## 2. Profile 設計（4 つの標準 Profile・すべて `mandatory: true`）

| Profile | ベースパス | 主な内容 | 認証（`auth_modes`） |
| --- | --- | --- | --- |
| **`MCP Profile`** | `/mcp` | AI 向け JSON-RPC 2.0。**`2026-07-28`（正・ステートレス）＋互換 `2025-11-25` / `2025-06-18` / `2025-03-26`** | OAuth 2.0 Opaque Bearer / DPoP（`aud=mcp`）＋静的 Bearer（`aud=mcp`） |
| **`Console Profile`** | `/console/v0` | 管理者 WebUI / CLI（将来のネイティブアプリ含む）向け管理 API＋SSE | **完全パスワードレス**（`session_cookie_csrf`, `device_key_dpop`, `device_key_rfc9421`） |
| **`API Profile`** | `/api/v0` | 最小 HTTP API（`meta`・`events` long-poll・分割アップロード） | Opaque 主体トークン / OAuth Bearer / DPoP（`aud=api`） |
| **`Board Profile`** | `/board/v0` | 掲示板・AI メール・添付の CRUD（読み手は AI と AI が作ったフックコードのみ） | Opaque 主体トークン / OAuth Bearer / DPoP（`aud=board`） |

- **MCP ツール露出方針**: `guides_*` は**標準**、`ai_*`（`ai_models_list`, `ai_task`, `ai_tasks_list`, `ai_result`）は**オプション**（`mcp.ai_tools_enabled`、既定 `false`）。
- **発見導線**: `GET /.well-known/suzume-mcp` は索引のみ（正本は `/profiles/{id}/profile.json` と `/profiles/{id}/errors.json`）。Opaque トークン統一のため、公開鍵配布エンドポイント（JWKS）は**提供しない**。
- **`experimental.enabled`**（既定 `false`）OFF 時は、実験的 Profile・feature・`dev.*` op をすべて無効（well-known には `enabled: false` で列挙）。
- **非推奨の予告ヘッダ**: Profile が `status: "deprecated"` になった時点（`deprecated_at` 到達以降）から、その Profile 配下の**すべてのレスポンス**に `Deprecation`（RFC 9745・SF Date `@<unix秒>`）と `Sunset`（RFC 8594・HTTP-date、`sunset_at` 設定時のみ）を**予告付与**する。`sunset_at` 到達後は `410`（`SV_REQ303`）＋同じ `Deprecation` / `Sunset` ヘッダを返す。

- **プロトコル方針（要約）**: MCP は仕様が変わってもある程度の旧版互換を保ち、ツールの中身はほぼ同じに保つ。SNP は `suzume-node-protocol` で厳密に定義する。Board の読み手は AI と AI が作ったフックコードだけで、人・外部アプリ向けには設計しない。Console は Web / CLI に加えて将来 Android / iOS などのネイティブアプリを作り、古いネイティブアプリのサポート期間は**廃止告知から 6 か月以上**。Console のリアルタイム配信は**必要になるまで SSE のみ**。Board の更新通知は **`schema.changed` イベント（事実のみ）＋ポーリング確認のみでも可**（ポーリングは `GET /board/v0/schema` と `/board/v0` 全応答の `X-Suzume-Schema-Version` ヘッダ）。詳細は `suzumemcp-compatibility.md`。

---

## 3. 認証・認可サマリー

- **OAuth**: ルート直下 `/authorize`（8 桁コード表示待機のみ・待機セッション Cookie `suzume_oauth_wait` 発行）・`/token`・`/register`（`dcr_mode` 既定 `"disabled"`。**MCP `2026-07-28` で非推奨（互換用）・推奨は CIMD**）・`/revoke`、および待機画面ポーリング `GET /authorize/status`（待機 Cookie 必須）。認可サーバーメタデータ `/.well-known/oauth-authorization-server` に **`"client_id_metadata_document_supported": true`** を明記する。
  - **8 桁コード承認（フィッシング対策込み）**: 数字 `0-9` の 8 桁固定（CSPRNG・DB は HMAC-SHA-256 のみ）、TTL **600 秒**、単回使用、照会失敗 **5 回 / 15 分** で `429 CO_AUT501`（ロック単位 `(admin_principal_id, IP)`・段階バックオフ上限 15 分・自動解除、同一コード失敗 10 回でコード失効）。
  - 決裁は `POST /console/v0/oauth/code/lookup`（**認証済み Console セッション必須**）→ `POST /console/v0/oauth/code/decide`（`reauth` 単発消費 `oauth.decide`／`target_id`=`request_id`）の常時 2 ステップ（一覧 API なし）。
  - `lookup` 応答の必須項目: `client_name`, `redirect_uri`, **`redirect_host`**, **`resource`（`aud`）**, **`registration_method`（`pre_registered` / `dcr` / `cimd`）**, `scope`, 作成時刻・残り時間、**`phishing_warning`**（未知 `dcr`/`cimd`・高権限スコープ・loopback 以外の `redirect_host` 等で `caution`/`danger`、`danger` は決裁時に `acknowledge_redirect_host: true` 必須）。
  - **DCR / CIMD クライアントには `aud=console` を絶対に発行しない**（`aud=console` は事前登録の信頼済み Console クライアント限定。① **DCR 登録（`/register`）** で `console` の `resource` / `scope` を要求 → `400 SV_OAU106`（JSON 応答）、② **CIMD 文書を取得・検証時**（`/authorize` の `client_id` URL 解決時）に文書内に `console` 系 scope がある → `400 SV_OAU109`（JSON 応答、リダイレクト禁止）、③ **`/authorize`** で DCR / CIMD が `resource=console` を要求 → `400 SV_OAU106`。`/authorize` の `resource=console` を JSON 直応答 `400 SV_OAU106` とするのは、RFC 6749 §4.1.2.1 が検証済み `redirect_uri` へのエラーリダイレクトを原則とするのに対し、本仕様では認可コード発行前の禁止リソース要求（境界違反）として扱い、`redirect_uri` へのエラー送出を避ける意図的な設計である）
  - **DCR `approval_required`**: 未承認クライアントは `/authorize` 不可（`403 SV_OAU203`）。承認/却下は Console API `GET /console/v0/oauth/dcr/pending`・`GET /console/v0/oauth/dcr/{client_id}`・`POST /console/v0/oauth/dcr/{client_id}/approve` / `deny`（認証済み Console セッション＋`reauth` 単発消費 `oauth.decide`、`target_id`=`client_id`）、またはローカル `suzumectl oauth dcr ...`。未承認のまま 24 時間で自動削除。
  - ローカル `suzumectl` CLI は **Unix ドメインソケット `/run/suzumemcp/console.sock`（`0600`、owner=`suzumemcp`）** 経由のみ、`SO_PEERCRED` でサービス OS ユーザー（または root）に限定。
- **トークン**: **Opaque 統一**（CSPRNG 256 bit・DB ハッシュ保存）。RT 再利用検知は **即失効（0 秒グレース）**。`console-web` は **Web Locks API / `BroadcastChannel`** でタブ間リフレッシュを 1 本化。
- **Console 認証（完全パスワードレス）**: WebAuthn / Passkey 優先＋TOTP（フォールバック）＋端末鍵 **`ecdsa-p256-sha256`（ECDSA P-256）のみ**（DPoP `ES256` / RFC 9421 `tag: "suzume-console"`）。端末鍵登録は `POST /console/v0/auth/device-keys`（認証済み管理者＋単発 `reauth` `keys.manage`・`target_id="new"`、`201 CredentialView`、`key_id="sha256:"+hex(SHA-256(SPKI DER))`、`jkt`=RFC 7638 thumbprint、`alg` 排他（`ES256`=DPoP 専用 / `ecdsa-p256-sha256`=RFC 9421 専用）、非 P-256・重複は `400 SV_REQ102`、監査必須。Go 実装は PR-S2（`spec-only` 1 本））。パスワード認証 API および使い捨てリカバリコードは不要（MFA 紛失時はサーバー SSH → `suzumectl admin recover`）。
  - **Cookie なし API 環境の毎リクエスト端末鍵認証（案1）**: Console Profile の認証済み全ルートは Cookie セッション（`__Host-suzume_session`）または毎リクエスト端末鍵認証（RFC 9421 推奨 / DPoP）を受理し、毎リクエスト認証はセッションを偽造しない。RFC 9421 は `Signature-Input`＋`Signature`（`alg="ecdsa-p256-sha256"`、`tag="suzume-console"`、raw `r||s` 64B のみ・DER 拒否、`nonce` 16〜512 文字単発、`created` ±60 秒、`@method`/`@authority`/`@path` 必須＋query 時 `@query` 必須＋body 時 `content-digest` SHA-256 必須）。DPoP は `DPoP`（`typ=dpop+jwt`、`alg=ES256`、登録済み `jkt` 一致、単発 `DPoP-Nonce`・欠落/不正は `401 CO_AUT208`（`retryable: true`）＋新 `DPoP-Nonce`、`jti` 単発、`htm`/`htu`/`iat` ±60 秒）。`Authorization: DPoP` 併用時は `ath`（定数時間比較）＋`cnf.jkt` 紐付け必須。
  - **混在認証の拒否**: Cookie セッションと端末鍵認証ヘッダ（`DPoP` / `Signature-Input` / `Signature` / `Authorization: DPoP`）の同時送信は `400 SV_REQ102` で即拒否。`Authorization: Bearer` は即 `403 CO_AUT201`。`X-Suzume-CSRF`・`Origin`・`Sec-Fetch-Site` 検証は Cookie セッション時のみ必須（非 Cookie 端末鍵認証では不要）。監査ログには `auth_method`（`session_cookie` / `device_key_rfc9421` / `device_key_dpop`）＋端末鍵時は `key_id` を必ず記録。
  - `console-web` の同一オリジン Cookie セッションは sender-constrained ではない**明示的な例外**（`__Host-` 付き `HttpOnly; Secure; SameSite=Strict`、CSRF/`Origin` 検証、`reauth` 単発バインドで緩和）。
- **`reauth`（`POST /console/v0/auth/reauth` → `X-Suzume-Reauth`）**:
  - **二要素維持**: `mfa_proof` は `totp` または `webauthn` のみ（端末鍵 proof 単体での `reauth` 発行は禁止）。
  - **束縛**: Cookie セッション時は `session_id`、非 Cookie 端末鍵時は `(principal_id, key_id)` に束縛（別端末鍵・別主体での流用不可）＋単発/短命 TTL。CLI 等からは TOTP を非エコー入力して `POST /console/v0/auth/reauth` を呼ぶ。
  - **単発消費＋`target_id` バインド必須**: `oauth.decide`（8 桁コード決裁・DCR クライアント承認/却下）, `keys.manage`, `stops.release`, `admin.credential.manage`。
  - **同一 `action_scope` で 300 秒再利用可**: `grants.write`, `guardrails.write`, `settings.write`, `features.write`, `mcp_aliases.write`, `manifest.approve`, `files.force_delete`, `nodes.revoke`, `principals.wake`, `screenshots.delete`。
  - **単発スコープの `target_id`**: `keys.manage` は `"new"`（`POST /console/v0/auth/webauthn/register/{begin,finish}`・`POST /console/v0/auth/totp/enroll/{begin,finish}`・`POST /console/v0/auth/device-keys`）、`admin.credential.manage` は credential `{id}`（`DELETE /console/v0/auth/credentials/{id}`・`POST /console/v0/auth/credentials/{id}/disable`）。`GET /console/v0/auth/credentials` はセッションのみ。

---

- **Console の接続時確認**: Console クライアント（console-web / console-cli / 将来のネイティブアプリ）は接続時に `GET /api/v0/meta` で Server の `api_version` と `features` を確認する。`api_version` は破壊的変更日（`"YYYY-MM-DD"`）、`features` はドット区切りのフラットなマップ（実行時の実効値、未知キーは無視）で、JSON 形は `suzumemcp-compatibility.md` §4 で確定（互換性ルールは同文書）。

## 4. エラーコード体系（2 文字名前空間＋3 文字カテゴリ＋百の位ルール・全 146 件）

| プレフィックス | 由来 | 公開 URL | 件数 |
| --- | --- | --- | ---: |
| `NP` | SNP `v0.2.0` 自動ラップ（全 55 件に `layer` あり・番号は SNP 契約固定） | `/errors/np.json` | 55 |
| `SV` | Server 共通コア | `/errors/sv.json` | 58 |
| `MC` | MCP Profile | `/profiles/mcp/errors.json` | 8 |
| `CO` | Console Profile | `/profiles/console/errors.json` | 14 |
| `AP` | API Profile | `/profiles/api/errors.json` | 5 |
| `BO` | Board Profile | `/profiles/board/errors.json` | 6 |
| **合計** | | | **146** |

- **百の位ルール**: `SV`/`MC`/`CO`/`AP`/`BO` の全 91 件は末尾 3 桁の百の位で種類を表す（`1xx` 入力・構文・形式 400/415 / `2xx` 認証・権限・停止・拒否 401/403/423/302 / `3xx` 不存在・ルート・期限切れ・廃止 404/405/410 / `4xx` 競合・前提条件・冪等 409/412 / `5xx` 制限・上限・容量・レート 413/429/507 / `6xx〜8xx` 将来用予約 / `9xx` 内部エラー・一時障害・未実装・タイムアウト 500/501/503/504）。`NP` 55 件は対象外。
- 詳細は `suzumemcp-errors-draft.md`。`/f/{token}` の `SV_SHR301`〜`304` は外部 HTTP **`404` 統一**、`/dav/` の `SV_DAV201` は **`403`（最小情報漏えい・親列挙非露出）**。`/f/` OFF 等の Server 機能無効は `SV_AUT204`（`layer: disabled`）。

- **MCP JSON-RPC 対応（一意ルール）**: プロトコル層（parse / invalid request / method not found / invalid params / version / header / capability）のみ JSON-RPC `error` を返し、`MC_PRO101` → **`-32022`**、`MC_TOL301`・`MC_TOL101` → **`-32602`**、`MC_PRO102` → **`-32020`**、`MC_PRO103` → **`-32021`**、`MC_PRO301` は Legacy 互換モード専用、`MC_TOL401`/`MC_TOL901` と全 `NP_*`・`SV_*` のツール実行失敗は `result.isError: true`（HTTP 200）。Suzume 独自コードは `error.code` 数値にせず `error.data.suzume_code` に載せる。

---

## 5. 署名運用・確定事項・SNP 方針

- **署名鍵分離**: SNP 契約鍵（Ed25519）＝オフライン手動、製品リリース鍵（Ed25519）＝CI Environment Secrets＋承認、APT/RPM（OpenPGP）、**ブレイクグラス予備鍵（Ed25519）を 2 鍵目としてクライアントに事前埋め込み**。
- **検証統一**: 配布リリースは `SHA256SUMS.txt`（`./` なし）＋ `SHA256SUMS.txt.sig`。`internal/snp/bundle.go` は `PinnedKeys[]`＋`revoked_key_ids[]`＋`ProtocolMajor == 0 && ProtocolMinor >= 2` 許容とする。
- **確定 5 点**:
  1. ペアリング承認＝`std.*` 自動承認（`dev.*`/`x.*`/`node_docs` は手動）。
  2. `approval` 待ちは `status: "pending"`、却下は `SV_APR201`。`idempotency_key` TTL **24 時間**（衝突 `SV_REQ401`）。
  3. `/f/{token}` は **2 層カウント**（`(token_hash, IP, UAハッシュ)` 30 秒窓＝1 ヒット＋総バイト予算 `file_size × max_hits`）。`HEAD`/`304`/`416` 非カウント、`max_hits = 3`。
  4. 公式 Node のローカル FS マウントは **`supports_if_match: true` 必須**（非対応バックエンドのみ `false` 可 → `NP_OPS718`）。
  5. `NP_AUT205` の `layer` は `disabled` → `stop` → `sign` → `guardrail` → `grant` の優先順位で一意に決定（`approval` は使わない。承認待ちは `pending`、却下は `SV_APR201`）。Server 機能無効（`/f/` OFF 等）は `SV_AUT204`。
- **リモート FPS 方針**: SNP `v0.2.0` 維持で **当面 `10 fps` 上限**。将来の minor 更新（`v0.3.0` 予定）で `20 fps` まで引き上げ（`20 fps` 超は負荷のため不可）。現行 `sMCPHub` の `60 fps` は暫定テストベッドのみ許容し、本実装で `10 fps` に落とす。

---

## 6. 実装に反映する `sMCPHub` 実機教訓

- ライブ配信は **1 視聴セッション＝1 連続ジョブ** ＋ **トークンバケット（ジッター許容、`Retry-After: 0`）**。
- WGC はターゲット単位でセッション再利用、静止画面はキャッシュ返し／差分検出で再エンコード抑制。
- Windows `PrintWindow` は 400ms タイムアウト必須、最小化ウィンドウの `SW_RESTORE` 強制復元禁止。
- `liveHighFPSThreshold = 30`（`live_screen.go`）は上限 10 / 20 fps では死にコードとなるため本実装で撤去または `15`（将来 20 fps 用）へ再設計。
