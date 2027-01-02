# SuzumeMCP 仕様 正本（OAuth・Console 認証・ファイル系）

更新日: 2027-01-02  
状態: 確定仕様

## 1. OAuth & トークン

- **実エンドポイント**: ルート直下の `/authorize`・`/token`・`/register`・`/revoke`（`/oauth` 接頭辞のパスは提供しない）。待機画面の状態確認用に `GET /authorize/status` を提供する。
- **トークン形式（Opaque 統一）**:
  - Access Token / Refresh Token はすべて **Opaque トークン**（CSPRNG 256 bit・DB には SHA-256 ハッシュのみ保存）。
  - 単一 Server コア構成で毎リクエスト `stops` / `grants` / `guardrails` を評価するため、JWT は使わず、公開鍵配布エンドポイント（JWKS）も提供しない。
  - DB `tokens` テーブル必須列: `audience`（`mcp` / `api` / `board` / `console` / `dav`）、`family_id`、`parent_token_id`、`cnf_jkt`（DPoP / 鍵紐付け）、`used_at`（RT 再利用検知）、`label`（任意・管理画面での識別名。既定 NULL）。`audience='dav'` は RO WebDAV のスコープ限定アプリパスワード専用（`token_type='static_bearer'`・`scope='dav.read'`・`family_id` なし）。`token_families.audience` は従来どおり `mcp` / `api` / `board` / `console` の 4 値。
- **2 方式に両対応**:
  - **事前登録方式（`client_id` + `client_secret`）**: Console API 経由で発行。`client_secret` はハッシュのみ保存。
  - **自動設定方式（DCR `/register`・CIMD）**: PKCE `S256` 必須（`plain` 拒否）。`dcr_mode: "disabled" | "approval_required" | "open" | "initial_access_token"`（既定 `"disabled"`）＋レート制限・上限・未使用クライアント TTL 自動掃除（`oauth_clients.last_used_at` 既定 NULL を `/token` 成功時に更新し、承認済み DCR クライアントが `last_used_at IS NULL` のまま `oauth_dcr_unused_ttl_sec` 既定 `2592000` 秒 = 30 日を超えたら定期掃除で削除する。CIMD・事前登録には適用しない）。CIMD は HTTPS 必須・接続直前 IP 検証による SSRF 多層防御・リダイレクト拒否。**登録方式の位置づけ（MCP `2026-07-28` 追従）**: **CIMD を推奨**し、**DCR `/register` は非推奨（互換用）**として維持する（`dcr_mode` 4 値と動作は上記のとおり）。認可サーバーメタデータ `/.well-known/oauth-authorization-server` に **`"client_id_metadata_document_supported": true`** を明記する。
  - **DCR / CIMD クライアントには `aud=console` を絶対に発行しない**: `aud=console` の OAuth 発行は**事前登録（`pre_registered`）の信頼済み Console クライアント**（`console-web` / `console-android`）に限定する。拒否は次の 3 分岐で一意に定める: ① **DCR 登録（`/register`）** で `console` の `resource` / `scope` を要求 → **`400 SV_OAU106`**（JSON 応答）、② **CIMD 文書を取得・検証時**（`/authorize` の `client_id` URL 解決時）に文書内に `console` 系 scope がある → **`400 SV_OAU109`**（JSON 応答、リダイレクト禁止）、③ **`/authorize`** で DCR / CIMD が `resource=console` を要求 → **`400 SV_OAU106`**。（`/authorize` の `resource=console` を JSON 直応答 `400 SV_OAU106` とするのは、RFC 6749 §4.1.2.1 が検証済み `redirect_uri` へのエラーリダイレクトを原則とするのに対し、本仕様では認可コード発行前の禁止リソース要求（境界違反）として扱い、`redirect_uri` へのエラー送出を避ける意図的な設計であるため）
- **DCR `approval_required` の承認フロー**:
  - `/register` は `dcr_mode: "approval_required"` のとき、`201 Created` で `client_id` / `client_secret` / `client_id_issued_at` に加え **`registration_status: "pending_approval"`** を返す。**承認前は利用不可**（`/authorize` → `403 SV_OAU203`、`/token` → `401 SV_OAU205`）。
  - 未承認クライアントの一覧・詳細・承認・却下は **Console API** で行う（**認証済み Console セッション必須**。AI 主体のトークン・OAuth クライアントではアクセス不可）:
    - `GET /console/v0/oauth/dcr/pending` — 未承認クライアント一覧。各要素に `client_id`, `client_name`, `redirect_uris[]`, `redirect_hosts[]`, `grant_types`, `scope`, `token_endpoint_auth_method`, `registration_method: "dcr"`, `client_uri`, `created_at`, `expires_at`, `remaining_sec`, `phishing_warning` を返す。
    - `GET /console/v0/oauth/dcr/{client_id}` — 未承認クライアント詳細（登録メタデータ全文＋警告）。
    - `POST /console/v0/oauth/dcr/{client_id}/approve` — 承認（`{ "approve": true }` 任意）。**認証済み Console セッション＋`reauth` 単発消費（`action_scope: "oauth.decide"`, `target_id: client_id`）必須**。未承認一覧から消え、`registration_status: "approved"` になる。監査ログ `oauth.dcr.approved`。
    - `POST /console/v0/oauth/dcr/{client_id}/deny` — 却下（任意の `reason`）。同上の認証＋`reauth` 必須。クライアント登録は即時削除（`client_id` は再利用不可）し、監査ログ `oauth.dcr.denied`。
  - 承認・却下の対象が存在しない／既に決裁済み: `404 SV_REQ301` / `409 SV_APR401`（`detail.state` に `approved`/`denied`）。未承認のまま **24 時間**（`oauth.dcr_pending_ttl_sec` 既定 `86400`）経過した登録は自動削除する。
  - ローカル端末の `suzumectl` CLI からも同じ操作が可能（`suzumectl oauth dcr pending|approve <client_id>|deny <client_id>`。実行権限は §1 末尾の CLI 権限に従う）。
- **8 桁コード承認フロー（Web 管理画面なし・URL 流出／フィッシング対策・常時 2 ステップ・一覧 API なし）**:
  - **コードの仕様**:
    - 文字種: **数字 `0-9` の 8 桁固定**（先頭 `0` を許容。10^8 = 1 億通り・約 26.6 bit）。**CSPRNG で一様生成**し、DB には **HMAC-SHA-256（サーバー秘密鍵）ハッシュのみ**保存（平文は `/authorize` の待機画面に 1 回だけ表示、ログ・URL に残さない）。
    - 有効期限（TTL）: **600 秒（10 分）**。待機画面は残り時間をカウントダウン表示し、期限切れは再認可を促す。期限切れコードの照会・決裁は `410 SV_OAU302`。
    - 単回使用: 決裁（`approve`/`deny`）で即時消費。認可リクエスト 1 件につきコード 1 本、コード 1 本につき保留リクエスト 1 件（1:1 バインド）。
    - 試行回数上限・ロックアウト: **照会（`lookup`）失敗 5 回 / 15 分**（窓はスライディング）でロックし **`429 CO_AUT501`**（`Retry-After` 付与）を返す。**ロックアウト単位は `(admin_principal_id, IP)`**（IP は信頼済みプロキシからの `CF-Connecting-IP`）。段階バックオフ（60 秒 → 倍増 → 上限 15 分）で**時間経過により自動解除**し、アカウント単独の恒久ロックはしない。照会成功で失敗カウンタをリセット。**同一コードに対する照会失敗が通算 10 回**に達したら当該コードを即時失効させる（以後の照会は `410 SV_OAU302`）。
  - **`/authorize`（認可開始）**: アクセスが来たら 8 桁コードだけを表示して待機（保留中リクエスト一覧 API や他情報の露出はなし。承認前は認可コード・トークンを発行しない）。
  - **待機セッション Cookie（待機画面と承認結果の紐付け）**:
    - `/authorize` の待機画面発行時に、**`HttpOnly; Secure; SameSite=Lax`** の待機セッション Cookie **`suzume_oauth_wait`**（CSPRNG 128 bit 以上、値は DB にハッシュ保存、認可リクエストと 1:1、TTL 600 秒）を発行する（`Path=/authorize`・`Max-Age=600`）。
    - 待機画面のポーリングは **`GET /authorize/status?request_id=<opaque_id>`** で行い、**同一の待機セッション Cookie が一致する場合に限り**状態（`pending` / `approved` / `denied` / `expired`）を返す。Cookie 不一致・不在は `404 SV_OAU301`（存在を漏らさない）。`request_id` のみ知る第三者は状態を取得できない。
    - 承認後の最終結果は、この待機セッションに紐づいた画面へ一度だけ配信する（`approved` なら `Location: <redirect_uri>?code=...&state=...&iss=...`、`denied` なら `redirect_uri?error=access_denied&state=...`、`expired` なら待機画面でエラー表示）。結果配信後に Cookie は失効・消去する。
  - **Step 1（照会・`POST /console/v0/oauth/code/lookup`）**:
    - **認証済み Console セッション必須**（`console-web` の `HttpOnly; Secure; SameSite=Strict` セッション Cookie＋CSRF トークン／`Origin` 検証、または Console 端末鍵 DPoP／RFC 9421）。未認証は `401 CO_AUT205`、CSRF 不正は `403 CO_AUT203`、AI 主体トークンは `403 CO_AUT201`。
    - 入力 `{ "code": "12345678" }`。**応答に必ず含める項目**: `request_id`, `client_id`, `client_name`, `redirect_uri`, **`redirect_host`**（`redirect_uri` のスキーム・ホスト・ポート）, **`resource`（`aud`）**, **`registration_method`（`"pre_registered"` / `"dcr"` / `"cimd"`）**, `scope`（配列＋原文）, `created_at`, `expires_at`, **`remaining_sec`**, **`phishing_warning`**（`{ "level": "none" | "caution" | "danger", "reasons": [...], "message_ja": "..." }`）。
    - **フィッシング警告（`phishing_warning`）**: 次のいずれかで `caution`、複数該当または高リスクで `danger` とする: ① `registration_method` が `dcr` または `cimd`、② `resource` が高権限（`aud=console`・書込/破壊系 scope を含む）、③ `scope` に書込・実行・破壊系（`file_write`, `command_run`, `window_input` 等）を含む、④ `redirect_host` が loopback（`127.0.0.1`/`[::1]`/`localhost`）以外、⑤ `client_name` が既知の信頼済みクライアント名と類似。警告は決裁画面に赤字・確認文とともに表示し、`danger` の場合は決裁 API に **`acknowledge_redirect_host: true`**（リダイレクト先ホストを確認したチェック）が無いと `400 SV_REQ102` で拒否する。
    - レート制限・失敗ロック `CO_AUT501` 必須（上記コード仕様の回数・単位）。
  - **Step 2（決裁・`POST /console/v0/oauth/code/decide`）**:
    - 入力 `{ "request_id"（または "code"）, "decision": "approve" | "deny", "acknowledge_redirect_host"?: true, "reason"?: "..." }`。
    - **認証済み Console セッション＋`reauth` 単発消費（`action_scope: "oauth.decide"`, `target_id` = 内部 `request_id`）**を必須とする。`approve` は認可コードを発行し待機セッションへ配信、`deny` は RFC 6749 §4.1.2.1 に従い `redirect_uri?error=access_denied` でリダイレクト（`SV_OAU204`）。
    - 既決裁の再決裁は `409 SV_APR401`、期限切れは `410 SV_OAU302`、不存在は `404 SV_OAU301`。
  - **状態遷移**: `issued（待機・コード発行, 600s）` → `looked_up（照会済み）` → `approved | denied | expired | invalidated（失敗 10 回）`。`approved` で認可コード（RFC 6749 の短命コード）発行 → `/token` で Opaque トークン交換。どの段階でもトークンは決裁後にしか発行されない。
- **ローカル `suzumectl` CLI の実行権限**:
  - Server と同一ホスト上の **Unix ドメインソケット `/run/suzumemcp/console.sock`（mode `0600`、owner = Server サービス OS ユーザー `suzumemcp` の単一所有）** を介してのみ管理操作（`suzumectl admin recover`・`suzumectl oauth code approve`・`suzumectl oauth dcr pending|approve|deny` 等）を実行できる。
  - Server は接続ごとに **`SO_PEERCRED` でピア UID を検証し、サービス OS ユーザー（`suzumemcp`）と root 以外は `EPERM` で拒否**する。CLI バイナリ自体は root 所有 `0755`（全ユーザー実行可）でもソケットへ接続できなければ何もできない。
  - したがって実質的に **サーバーの OS ユーザー `suzumemcp` としてログイン（SSH）できる者、または `sudo -u suzumemcp` を使える管理者のみ**が実行可能。ソケット設置ディレクトリ `/run/suzumemcp` は `0750 suzumemcp:suzumemcp`、起動時に systemd の `RuntimeDirectory=` で再作成。リモートからの CLI 実行は SSH 経由のみで、TCP リッスンはしない。
  - `console-ssh` の管理者アカウントと `suzumemcp` サービスユーザーは別 OS ユーザーとし、SSH ログインできるグループはサーバー管理者に限定する。
- **リフレッシュトークン・ローテーション**:
  - 使用済み（`used_at IS NOT NULL`）RT の再提示は **即失効（0 秒グレース）** とし、同一 `family_id` の全 AT/RT を即時失効＋`SV_OAU101`（`invalid_grant`）＋監査記録。
  - **`console-web` 必須要件**: マルチタブ・回線瞬断での同時リフレッシュによる誤失効を防ぐため、**Web Locks API / `BroadcastChannel`（single-flight ミューテックス）** でタブ間のリフレッシュを 1 本化する。
- **セキュリティ維持**: RFC 9207 `iss`（不一致はクライアント側で中止）、RFC 8707 `resource` による Audience 分離、RFC 6750（**`401` の `WWW-Authenticate` には欠落・不正・期限切れいずれも `resource_metadata="https://<host>/.well-known/oauth-protected-resource/<profile>"` を付与**。欠落時は `error` なし、不正・期限切れ（`SV_OAU202`）時は `error="invalid_token"`、`403` スコープ不足は `error="insufficient_scope"` ＋ `scope` ＋ `resource_metadata`）、DPoP（RFC 9449）。

## 2. Console 認証（完全パスワードレス・最高水準）

- **完全パスワードレス**: パスワード認証 API は持たない（パスワード設定・変更用の管理 API も存在しない）。
- **MFA**: WebAuthn / Passkey（`userVerification: "required"`）優先、TOTP（RFC 6238・SHA-1/6 桁/30 秒・±1 ステップ・暗号化保管・`used_totp_step` リプレイ防止）をフォールバック。
- **端末鍵署名アルゴリズム（ECDSA P-256 のみ）**:
  - `device_key_rfc9421`: **`ecdsa-p256-sha256`**（SNP `v0.2.0` と同一。raw `r||s` 64 byte 統一、DER 混在禁止）。
  - `DPoP`（RFC 9449）: **`ES256`**（`none` / `HS*` 禁止、秘密鍵パラメータ `d` 混入拒否）。
  - **`alg` は排他**: **`ES256` は DPoP 専用、`ecdsa-p256-sha256` は RFC 9421 専用**。
  - Ed25519 は契約署名鍵・製品リリース署名鍵専用であり、端末鍵署名には使わない。
- **端末鍵登録（`POST /console/v0/auth/device-keys`）**:
  - ガード: 認証済み管理者 ＋ **単発 `reauth`（`action_scope: "keys.manage"`, `target_id: "new"`）**。
  - リクエスト JSON: `{ "label"?: string, "alg": "ecdsa-p256-sha256" | "ES256", "public_key": string }`。`public_key` は **base64 standard（パディング付き）の SPKI DER**（P-256 のみ）。
  - レスポンス: **`201 CredentialView`**（`type: "device_key"`、`key_id = "sha256:" + hex(SHA-256(SPKI DER))`、`jkt` = RFC 7638 thumbprint）。
  - `alg` 排他（`ES256`＝DPoP 専用、`ecdsa-p256-sha256`＝RFC 9421 専用）。非 P-256 鍵・重複（`key_id` または `jkt` の既存一致）・不正 `alg` は **`400 SV_REQ102`**。登録・拒否は監査記録必須。
  - Go 実装済み（PR-S2）。`docs/openapi-console.yaml` では `x-suzume-implementation: registered`（正本 §2.4 の全ルートが実装済み・`spec-only` 0 本）。
- **Cookie なし API 環境の毎リクエスト端末鍵認証（案1）**:
  - Console Profile の認証済み全ルートは **Cookie セッション（`__Host-suzume_session`）** または **毎リクエスト端末鍵認証（RFC 9421 / DPoP）** を受理する。`POST /console/v0/auth/login` でのログインも引き続き可能。
  - 毎リクエスト端末鍵認証は**セッションを偽造しない**（`console_sessions` 行も `Set-Cookie` も作らない）。リクエストごとに端末鍵署名を検証する。
  - **RFC 9421（推奨）**: `Signature-Input` ＋ `Signature` ヘッダ。`alg="ecdsa-p256-sha256"`、`tag="suzume-console"`、raw `r||s` 64 byte のみ（DER 拒否）、`nonce` は **16〜512 文字**を DB で単発消費、`created` ±60 秒、covered コンポーネントは `@method` / `@authority` / `@path` 必須 ＋ query あり時 `@query` 必須 ＋ ボディあり時 `content-digest`（RFC 9530 SHA-256）必須。
  - **DPoP**: `DPoP` ヘッダ（`typ=dpop+jwt`、`alg=ES256`、登録済み `jkt` 一致）、単発 `DPoP-Nonce`（欠落・不正時は **`401 CO_AUT208`（`retryable: true`）＋新しい `DPoP-Nonce`**）、`jti` 単発、`htm` / `htu` / `iat`（±60 秒）。`Authorization: DPoP <aud=console トークン>` を併用する場合は **`ath`（定数時間比較）＋ `cnf.jkt` 紐付け必須**。
  - **混在認証の拒否**: Cookie セッション（`__Host-suzume_session`）と端末鍵認証ヘッダ（`DPoP` / `Signature-Input` / `Signature` / `Authorization: DPoP`）が**同時に**送られた場合は曖昧さ排除のため **`400 SV_REQ102` で即拒否**（混在すり抜けゼロ）。
  - **`Authorization: Bearer`** は引き続き即 **`403 CO_AUT201`**（混在判定の対象外）。
  - **CSRF / Origin の線引き**: `X-Suzume-CSRF`・`Origin`・`Sec-Fetch-Site` 検証は **Cookie セッション時のみ必須**。非 Cookie 端末鍵認証では不要（毎リクエスト署名＋単発 nonce＋`content-digest` が代替）。
  - **監査・識別**: セッションを偽造せず、`auth_method`（`session_cookie` / `device_key_rfc9421` / `device_key_dpop`）＋端末鍵時は **`key_id`** を監査ログに必ず記録する（`audit_logs.detail_json` の `auth_method` / `key_id`）。
- **DPoP 検証必須項目**: `typ: "dpop+jwt"`、`alg: "ES256"`、`htm`、`htu`（query/fragment 除外・`public_url` 基準）、`jti`（単発・リプレイ検知）、`iat`（±60 秒）、`ath`（定数時間比較）、登録済み `jkt` 一致、`DPoP-Nonce`（`401 CO_AUT208` / `SV_OAU208`、`retryable: true`。単発で、欠落・不正時は新しい `DPoP-Nonce` を付与）、`cnf.jkt` 紐付け（`Authorization: DPoP` 併用時）。
- **RFC 9421 検証必須項目**: `@method`, `@authority`, `@path`, `@query`（query あり時は必須）, `content-digest`（ボディあり時は RFC 9530 SHA-256 必須）, `authorization`（`Authorization: DPoP` 併用時）, `created`（±60 秒）, `nonce`（16 byte 以上・単発消費）（16〜512 文字・DB で単発消費）, `keyid`, `alg`（`ecdsa-p256-sha256`）, **`tag: "suzume-console"`**（SNP の `"suzume-node"` と分離してクロスプロトコルリプレイを防止）。raw `r||s` 64 byte のみ・DER 拒否。
- **トークン・セッション寿命**:
  - `oauth.access_token_ttl_sec`（MCP/API/Board 向け）: 既定 `3600` 秒。
  - `console.access_token_ttl_sec`（`aud=console`）: 既定 `600` 秒（`300〜900` 秒）。
  - `console.session_idle_ttl_sec`: 既定 `43200` 秒（12 時間）/ `console.session_max_ttl_sec`: 既定 `86400` 秒（上限 7 日）。
- **`reauth` プロトコル（`POST /console/v0/auth/reauth` → `X-Suzume-Reauth` ヘッダ）**:
  - 入力: `{ action_scope, target_id?, challenge_id?, mfa_proof }` → 出力: 短命 `reauth_token`（CSPRNG 256 bit・DB はハッシュ保存・`Cache-Control: no-store`）。
  - **`reauth` は二要素維持**: `mfa_proof.method` は引き続き **`totp` または `webauthn` のみ**。端末鍵 proof 単体での `reauth` 発行は禁止（鍵 1 本の漏えいで新鍵登録・他鍵削除まで行かれるのを防ぐ）。
  - **単発消費＋`target_id` バインド必須**: `oauth.decide`（8 桁コード決裁および **DCR クライアント承認/却下**、`target_id` = `request_id` または `client_id`）、`keys.manage`（鍵/MFA 登録・削除）、`stops.release`（緊急停止解除）、`admin.credential.manage`。
  - **同一 `action_scope` で 300 秒再利用可**: `grants.write`、`guardrails.write`、`settings.write`、`features.write`、`mcp_aliases.write`、`manifest.approve`、`files.force_delete`、`nodes.revoke`、`principals.wake`、`screenshots.delete`。
  - **単発スコープの `target_id`（Q8 確定）**: `keys.manage` は新規登録なので `"new"`（`POST /console/v0/auth/webauthn/register/{begin,finish}`・`POST /console/v0/auth/totp/enroll/{begin,finish}`）、`admin.credential.manage` は対象 credential の `{id}`（`DELETE /console/v0/auth/credentials/{id}`・`POST /console/v0/auth/credentials/{id}/disable`）。`GET /console/v0/auth/credentials` はセッションのみで reauth 不要。
  - **`reauth` トークンの束縛**: Cookie セッション時は **`session_id` に束縛**。非 Cookie 端末鍵時は **`(principal_id, key_id)` に束縛**（別端末鍵・別主体での流用不可）＋単発/短命 TTL（既定 300 秒）。CLI 等から利用する場合は TOTP を非エコー入力して `POST /console/v0/auth/reauth` を呼ぶ。
- **MFA 紛失時リカバリ & ロックアウト防止**:
  - **使い捨てリカバリコードは不要**（サーバー SSH 経由のローカル `suzumectl admin recover --principal <id>` で復旧。全既存セッション/RT を強制失効し、監査ログに `recovery_via_cli` を記録）。実行権限は §1 末尾のとおり `suzumemcp` OS ユーザー／root 限定。
  - 最後の Console 資格情報・最後の MFA 要素の削除/停止は `CO_RES402`（409）で拒否。
  - 失敗ロックアウト（`CO_AUT501`）は `(principal_id, IP)` 単位の段階バックオフ（例: 5 回失敗→60 秒、倍増・上限 15 分）で**時間経過による自動解除**を必須とし、DoS による恒久ロックを防ぐ。
- **クライアント別保管**:
  - `console-web`: 同一オリジン配信での `__Host-` プレフィックス付き `HttpOnly; Secure; SameSite=Strict` Cookie＋CSRF/`Origin` 検証（別オリジン時のみ `allowed_origins` 明示）。CSRF/`Origin`/`Sec-Fetch-Site` は Cookie セッション時のみ必須で、非 Cookie 端末鍵認証には不要。
  - **`console-web` の Cookie セッションは sender-constrained ではない（明示的な例外）**: ブラウザの標準 Cookie モデルに依存し、端末鍵を要求する DPoP / RFC 9421（`console-android` / `console-cli`）と同等の「最高水準」要件の対象外であると明記する。緩和策として `__Host-` 付き Cookie、`SameSite=Strict`、`Origin` / `Sec-Fetch-Site` 検証、CSRF トークン、アイドル 12h／最大 24h、`reauth` の単発・`target_id` バインド、セッションへの端末情報（UA ハッシュ＋初回 IP）紐付けと変化時の再認証を必須とする。
  - `console-android` / `console-cli`: OS キーストア＋端末鍵（P-256）。

## 3. ファイル系

### 統一 POSIX 仮想ツリー & `path_mode` & 境界防御

```text
/server/<dir>/<file>              # Server 本体（CAS・仮想フォルダ）
/nodes/<node_id>/...              # 各 Node が公開するマウントポイント群
  ├─ (Windows)     /c/...  /unc/<host>/<share>/...  /vol/<guid>/...
  ├─ (Linux/macOS) /...（許可ルート）
  ├─ (iOS/iPadOS)  /photos/...（画像・動画のみ、ro/rw）  /files/...  /remote/<name>/...（FTP/SFTP）
  └─ (Android)     /media/...  /files/...（Scoped Storage/SAF）  /remote/<name>/...
```

- **マウント宣言（SNP `v0.2.0` `manifest_mount` 準拠）**: `{ mount, path_style: "windows"|"posix"|"virtual_root", case_sensitive, access: "ro"|"rw", allowed_mime?, backend?, max_file_bytes?, supports_if_match?, supports_symlinks? }`。`supports_if_match` は全公式 Node のローカル FS マウントで `true` 必須（非対応バックエンドのみ `false` 可 → `NP_OPS718`）。
- **`path_mode: "posix"`（既定） / `"native"`**: 切替順は `設定 → クライアントプロファイル → 引数`（明示引数最優先）。`"native"` では `node_id` 必須（欠落は `SV_FIL102`）。
- **Fail-Closed 構文拒否（`SV_FIL101`）**:
  - 空文字、NUL（`\x00`）、制御文字、不正 UTF-8。
  - デコード前後での `..` セグメント、二重 URL エンコード（`%2e%2e`, `%2f`, `%5c`）。
  - ドライブレターなし曖昧 Windows パス（`\foo\bar`）、ドライブ相対パス（`C:foo\bar`）。
  - Windows ADS（ドライブ文字以外の `:` を含む `file:stream`, `::$DATA`）。
  - Windows 予約デバイス名（`CON`, `PRN`, `AUX`, `NUL`, `COM1-9`, `LPT1-9`）、末尾ドット・末尾スペース。
  - `\\.\` デバイス名前空間。
- **Windows 特殊パス正規化**: `\\?\C:\...` → `/nodes/<id>/c/...`、UNC / Volume GUID は許可マウント一致時のみ展開。8.3 短縮名・symlink/junction 実パスは Node 側で最終解決（`GetFinalPathNameByHandleW` / `realpath`）してから `grants` / `deny_paths` を再評価。
- **大文字小文字比較**: 現行 `authz.go` の無条件 `strings.ToLower` を廃止し、`case_sensitive` 駆動に変更。
- **`$suzume_ref` 参照渡し**: 許可スキームは `cas:<sha256>` と `node://<node_id>/...` のみ。解決時に呼び出し元の `grants` / `guardrails` / `stops` を再評価。`command_run` 等の文字列展開ツールでは禁止。

### CAS・編集・世代管理・クォータ
- `blobs(sha256 PK, size, ref_count, created_at)` — 実体は `data/blobs/<sha256[:2]>/<sha256>`
- `files(id PK, folder_path, name, blob_sha256, mime_type, line_count, logical_id, version, is_latest, owner_id, created_at, deleted_at)`
- `share_links(id, token_hash, file_id, max_hits=3, hits, max_total_bytes, transferred_bytes, expires_at, revoked_at, created_by, created_at)`
- `storage_max_bytes` は重複排除後 `SUM(blobs.size)`＋未完了アップロード予約分で判定。最新版は自動削除しない（超過は `507` `SV_FIL501` / `NP_DAT605`）。
- `archive` / `extract` / `ffprobe` / 再帰探索 / GC は SQLite 単一接続デッドロック回避のため `tx` 外で実行。

### URL 共有（`/f/{token}`）
- 128–256 bit CSPRNG トークン（DB はハッシュ保存・ログはマスク）。既定 `max_hits = 3`。
- **2 層カウント**: ① `(token_hash, IP, UAハッシュ)` の **30 秒窓＝1 ヒット**（プローブ `0-1` 誤消費抑制）、② **総転送バイト予算（`max_total_bytes = file_size × max_hits`）**。`HEAD`・`304`・`416`・エラー応答は非カウント。
- `X-Forwarded-For` は信頼済みプロキシ CIDR からの接続時のみ採用。原子的更新（`BEGIN IMMEDIATE` または条件付き `UPDATE`）。
- **情報漏えい防止（`404` 統一）**: 外部未認証応答は `SV_SHR301`〜`304`（不存在・期限切れ・失効・上限到達）すべて **`404 Not Found` かつ同一本文**。区分は管理 API・監査ログのみ記録。
- **必須ヘッダー**: HTML/SVG/XML/JS/CSS/バイナリは `Content-Disposition: attachment` 強制（RFC 5987 `filename*=UTF-8''...`＋CRLF 除去）。`Cache-Control: no-store`、`X-Content-Type-Options: nosniff`、`Content-Security-Policy: sandbox`、`Referrer-Policy: no-referrer`、`X-Frame-Options: DENY`、`Cross-Origin-Resource-Policy: same-origin`。
- **`/f/` 機能 OFF 時は Server 側機能無効として `SV_AUT204`（`FEATURE_DISABLED`, `layer: disabled`, HTTP 403）** を返す（`NP_AUT205` は使わない）。

### RO WebDAV（`/dav/`・読み取り専用）
- TLS (HTTPS) 必須。`serve` は既定で `[server] listen = "127.0.0.1:8080"` のループバック平文待ち受け（リバプロ終端前提、`tls_cert`/`tls_key` 指定時は直接 TLS）で、`/dav/` の HTTPS 判定は直接 TLS または `trusted_proxies` からの `X-Forwarded-Proto: https` による。Basic Auth は専用アプリパスワード限定（定数時間比較、OAuth Bearer / Console セッション流用禁止）。`(IP)` と `(username, IP)` の両軸レート制限。
- アプリパスワードは Console API `GET /console/v0/dav/app-passwords`・`POST /console/v0/dav/app-passwords`・`DELETE /console/v0/dav/app-passwords/{id}` で管理し、`tokens` に `audience='dav'`・`scope='dav.read'`・`token_type='static_bearer'`・`label` 付きで保存する（平文パスワードは発行応答に 1 回だけ返し、監査ログに残さない）。
- `OPTIONS` は `DAV: 1`、書込系・`PROPPATCH`/`LOCK`/`UNLOCK` は `405`（`SV_DAV301`、`Allow` 付与）。`PROPFIND Depth: infinity` は `403`。`PROPFIND` ボディ上限 64 KiB・外部エンティティ/DTD 無効化（XXE 対策）。
- 権限フィルタ外パスへの直接アクセスは **`403`（`SV_DAV201`）**。ただし **`detail` に実パス・`deny_paths` ルール・内部 `node_id` を含めず、親 `PROPFIND` 列挙にも一切出さない**。
- **メール添付の例外閲覧ファイルは `/dav/` には非露出**。
- レスポンスに `X-Content-Type-Options: nosniff`・`Content-Security-Policy: sandbox` を付与。

### 安全ガードレール優先順位
`disabled / stops / signs` ＞ `guardrails`（`deny_paths`・`command_rules`） ＞ `grants`（深い階層優先・`deny > approve > allow`） ＞ 既定拒否。
