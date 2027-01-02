# SuzumeMCP/server M1〜M4 実装設計・PR分割書

更新日: 2027-01-02  
状態: 確定（実装設計・正本ではない）  
対象リポジトリ: `SuzumeMCP/server`（Go、Apache-2.0）  
前提: 完全新規設計（`DTT-JP/mcphub` との後方互換なし）。正本は `server/docs/` の以下の 7 本（本メモは実装設計であり正本ではない）と Org 共通規約 `.github/docs/` の 2 本:

- `suzumemcp-architecture-master.md`
- `suzumemcp-compatibility.md`
- `suzumemcp-spec-v0.1.md`
- `suzumemcp-spec-oauth-and-files.md`
- `suzumemcp-errors-draft.md`（全 146 件・百の位ルール）
- `suzumemcp-profile-schema-draft.json`
- `snp-fps-roadmap-note.md`
- `.github/docs/CONVENTIONS.md` / `.github/docs/REPOSITORY_LAYOUT.md`（Org 共通規約）

本書はコード・ワークフローファイルを作らず、上記正本だけを根拠にした**実装設計・タスク分解**である。正本と食い違う箇所があれば正本が優先。

---

## 0. マイルストーン概要

| MS | 範囲 | 該当 PR | 完了時にできること |
| --- | --- | --- | --- |
| **M1 基盤** | Go 骨格・CI・設定 2 段階ゲート・SQLite migration・エラー 146 件単一ソース・Discovery/Profile/meta・Deprecation/Sunset | PR-01〜PR-05 | サーバーが起動し、公開メタデータ（well-known / profile.json / errors.json / `/api/v0/meta`）と共通エラー基盤が正本どおりに返る |
| **M2 認証** | Opaque OAuth 一式・8 桁コード 2 ステップ承認・DCR `approval_required` 承認 API・完全パスワードレス Console 認証・`console.sock` | PR-06〜PR-09 | Console へログインし、OAuth クライアント登録〜8 桁コード決裁〜トークン発行、ローカル CLI 管理操作まで通る |
| **M3 Node(SNP)・ジョブ・FS** | SNP `v0.2.0` バンドル検証・RFC 9421/9530・HPKE E2EE・認可エンジン・manifest 承認・ジョブ配信・ライブ・仮想 POSIX FS/CAS・アップロード | PR-10〜PR-13 | Node をペアリングし、manifest 承認、ジョブ実行（ライブ含む）、仮想 FS/CAS の読み書きとクォータが通る |
| **M4 Profile 仕上げ** | イベント（long-poll/SSE）・Board・`/f/{token}`・RO WebDAV・MCP Profile（`2026-07-28`＋Legacy 3 版） | PR-14〜PR-16 | AI 向け `/mcp` ツール、Board、共有 URL、WebDAV まで 4 Profile が出荷可能な状態になる |

**PR 総数: 16 本（PR-01〜PR-16）**。各 PR は独立にレビュー可能な大きさを優先し、依存は「先行 PR がマージ済み」を前提にする。

### 0.1 全 PR 共通の Definition of Done

- [ ] `go build ./...`（`CGO_ENABLED=0`）、`go vet ./...`、`go test -race ./...` が CI で緑。`go.sum` をコミット。
- [ ] 新規の SQL は PR ごとに 1 本の migration ファイル（`internal/store/migrations/NNNN_*.sql`）に追加し、fresh/upgrade 両方のテストを追加。
- [ ] 新規エラーは正本の 146 件の範囲内でのみ返す（独自コード追加なし）。`errors` カタログ生成物に差分が無いことを golden テストで確認。
- [ ] 認可が必要な処理は `internal/authz.Evaluate()` を必ず通る（迂回経路なし）。認可・監査・秘密の扱いに変更がある PR は否定系テスト（拒否・欠落・期限切れ・改ざん）を必須。
- [ ] 秘密値（トークン平文・認証コード平文・秘密鍵・TOTP secret）をログ・監査 `detail_json`・エラー本文に出さないテスト（redaction）。
- [ ] 公開ドキュメント（`server/docs/`）との乖離があれば同一 PR で正本を直すのではなく、まず差分を PR 本文に明記して確認を求める（正本は確定済み）。

---

## 1. 全体アーキテクチャ & Go パッケージ構成

### 1.1 `go.mod`・ツールチェーン・ビルド

| 項目 | 値 |
| --- | --- |
| モジュール名 | `github.com/SuzumeMCP/server` |
| Go バージョン | **`go 1.27`**（`go.mod` は `go 1.27`、`toolchain go1.27.x` を固定、CI の `actions/setup-go` は `go-version: '1.27'`、1.27 系最新パッチ） |
| ビルド | `CGO_ENABLED=0`（純 Go。Linux amd64/arm64、Windows 参考ビルド） |
| ライセンス | Apache-2.0（既存 `LICENSE` / `NOTICE` を維持。依存の BSD/MIT/Apache 表記を `NOTICE`/`THIRD_PARTY_LICENSES.md` に追記） |
| バイナリ | `cmd/suzumemcp`（単一バイナリ）。`suzumectl` は別リポ `console-cli` 側で、本リポはソケットサーバー側だけ持つ |

**Go 1.27 を採用する理由**: Go 1.26（2026-02 リリース）で標準ライブラリに **`crypto/hpke`（RFC 9180, base mode）** が入り、Go 1.27 でも引き続き標準ライブラリの `crypto/hpke` を外部依存なしで利用できる（`DHKEM(P-256, HKDF-SHA256)`・`HKDFSHA256`・`AES256GCM` を選択）。`crypto/hkdf`（1.24）、`crypto/sha3`、`net/http.ServeMux` のメソッド＋ワイルドカードパターン（1.22 以降、リテラル優先で静的一致が動的 `{id}` より先に評価される）も使え、SNP `v0.2.0` の RFC 9421/9530・HPKE 要件を最小依存で満たせる。

### 1.2 リポジトリレイアウト

```text
server/
├── go.mod / go.sum
├── cmd/
│   └── suzumemcp/              # 単一バイナリ
│       └── main.go             #   serve / migrate / init / version / doctor
├── internal/
│   ├── platform/               # 時計・乱数・ID・ログ・IP/UA ハッシュ（L0）
│   ├── config/                 # 設定ローダ・experimental 2 段階ゲート（L0）
│   ├── errors/                 # 146 エラー単一ソース・公開 JSON 生成・HTTP/JSON-RPC 変換（L0）
│   │   ├── catalog.json        #   go:embed する単一ソース（146 件）
│   │   ├── gen/                #   公開 errors.json 生成器（go generate）
│   │   └── public/             #   生成・embed する公開 JSON（errors/np.json 等）
│   ├── crypto/                 # マスター鍵・鍵ラップ・ハッシュ・HPKE ラッパ・署名（L0）
│   ├── snp/                    # SNP v0.2.0 契約ライブラリ（バンドル・署名・E2EE・エラー）（L0）
│   │   └── bundle/             #   go:embed する SNP バンドル + PinnedKeys + revoked_key_ids
│   ├── ratelimit/              # トークンバケット・スライディング窓・バックオフ（L0）
│   ├── store/                  # SQLite オープン・migration・Tx・全リポジトリ（L1）
│   │   └── migrations/         #   NNNN_name.sql（embed）
│   ├── authz/                  # 唯一の認可判定 Evaluate()（L2）
│   ├── principals/             # 主体・トークン・セッション（L2）
│   ├── oauth/                  # OAuth ドメイン（認可・トークン・DCR/CIMD）（L2）
│   ├── consoleauth/            # Console 認証（WebAuthn/TOTP/端末鍵/session/reauth）（L2）
│   ├── guardrails/             # ガードレール・設定・features・aliases（ETag）（L2）
│   ├── nodes/                  # Node ペアリング・manifest 承認・表札・グループ（L2）
│   ├── jobs/                   # ジョブ・配信・イベント・content・ライブ・冪等（L2）
│   ├── files/                  # 仮想 POSIX FS・CAS・世代・共有・クォータ・uploads（L2）
│   ├── board/                  # Board・AI メール・添付・schema（L2）
│   ├── events/                 # seq/stream_epoch・long-poll・SSE ハブ（L2）
│   ├── audit/                  # 追記専用監査ログ（L2）
│   ├── guides/                 # ガイド・提案（L2）
│   ├── core/                   # ユースケース窓口（サービス結線・Tx 境界）（L3）
│   ├── httpapi/                # ルータ・ミドルウェア・エラー応答・Deprecation 等（L4）
│   ├── consoleipc/             # /run/suzumemcp/console.sock サーバー（L4）
│   └── entry/
│       ├── discovery/          # /.well-known/*, /profiles/*, /errors/*, /api/v0/meta
│       ├── oauth/              # /authorize, /authorize/status, /token, /register, /revoke
│       ├── console/            # /console/v0/*
│       ├── api/                # /api/v0/events, /api/v0/uploads
│       ├── board/              # /board/v0/*
│       ├── nodev0/             # /node/v0/*
│       ├── share/              # /f/{token}
│       ├── dav/                # /dav/
│       └── mcp/                # /mcp
├── data/                       # 実行時データ（既定 /var/lib/suzumemcp）: suzumemcp.db, blobs/, tmp/
├── docs/                       # 正本 7 本 + openapi-console.yaml / openapi-api.yaml / mcp-profile.md 等
└── .github/workflows/          # ci.yml（vet / test -race / build / arch check / docs verify）
```

### 1.3 「1 コア・薄い複数入口」と依存方向ルール（循環なし）

**原則**: ドメインロジック（OAuth・主体・多層認可・CAS・メール・Board・イベント `seq`・Node 調停・監査）は L2/L3 の 1 か所だけ。HTTP 入口（`internal/entry/*`）は「認証済みリクエストの文脈を取り出し、`internal/core` の 1 ユースケースを呼び、結果をプロファイル仕様の形に整形する」だけを行う。MCP から内部 REST を擬似 HTTP 呼び出しする構成は持たない（MCP ハンドラも `core` を直接呼ぶ）。

```text
L5 cmd/suzumemcp ─┬─────────────────────────────┐
                   ▼                             ▼
L4 httpapi ── entry/{discovery,oauth,console,api,board,nodev0,share,dav,mcp}   consoleipc
                   │  (entry は core + httpapi + 自分のドメインの公開 API のみ import 可)
                   ▼
L3 core（ユースケース窓口・Tx 境界）
                   │
L2 authz / principals / oauth / consoleauth / guardrails / nodes / jobs / files / board / events / audit / guides
                   │
L1 store（唯一の SQL 置き場・migration）
                   │
L0 platform / config / errors / crypto / snp / ratelimit
```

**依存方向ルール（`scripts/check-arch.sh` を CI で強制）**:

1. import は上の層へ一方向のみ（L4→L3→L2→L1→L0）。L0 は L1 以上を import しない。
2. `internal/core` は `net/http` を import しない（トランスポート非依存）。HTTP ステータス等は `errors` のコード表から引く。
3. `internal/entry/*` は `internal/store` と他ドメインパッケージの内部型を直接触らず、`core` のメソッドと自分のドメインだけを使う。**SQL は `internal/store` 以外に書かない**。
4. `internal/snp` は契約ライブラリ（L0）であり、`nodes`/`jobs`/`entry/nodev0`/`crypto` から import される。逆に `snp` は上位層を import しない。
5. `internal/errors` は全層から import 可。層間の循環を避けるため `errors` は `platform` だけに依存する。
6. 同一層内の相互 import は、`authz` が `store`/`snp` を読むような「判定のための参照」に限る。許可リスト方式で CI に列挙し、追加は PR レビューで明示承認。
7. MCP ツールや Console API を含む全入口は **認可判定を `authz.Evaluate()` の 1 経路に制限**する（プロファイル固有の独自判定を書かない）。

**入口一覧（ルート → 認証 → 担当パッケージ）**:

| 入口 | 主なパス | 認証 | entry パッケージ | 採用 MS |
| --- | --- | --- | --- | --- |
| Discovery | `/.well-known/*`・`/profiles/{id}/profile.json`・`/profiles/{id}/errors.json`・`/errors/{sv,np}.json` | public | `entry/discovery` | M1 |
| API Profile | `/api/v0/meta`・`/api/v0/events`・`/api/v0/uploads*` | public / 主体トークン / OAuth（`aud=api`） | `entry/discovery`・`entry/api` | M1/M3/M4 |
| OAuth | `/authorize`・`/authorize/status`・`/token`・`/register`・`/revoke` | public / クライアント認証 / PKCE / DPoP | `entry/oauth` | M2 |
| Console Profile | `/console/v0/*` | Cookie セッション＋CSRF（Cookie 時のみ必須）/ 毎リクエスト端末鍵認証（RFC 9421 推奨 / DPoP、`aud=console`、セッション非偽造）。混在は `400 SV_REQ102`、Bearer は `403 CO_AUT201` | `entry/console` | M2〜M4 |
| Node 入口（SNP `v0.2.0`） | `/node/v0/*` | RFC 9421 署名＋Content-Digest（pair は例外。応答は `server_key` 署名） | `entry/nodev0` | M3 |
| Board Profile | `/board/v0/*` | 主体トークン / OAuth（`aud=board`） | `entry/board` | M4 |
| 共有 URL | `/f/{token}` | URL トークン自体（public） | `entry/share` | M4 |
| RO WebDAV | `/dav/*` | スコープ限定アプリパスワード（Basic、HTTPS 必須） | `entry/dav` | M4 |
| AI 入口（MCP Profile） | `/mcp` | OAuth Opaque Bearer / DPoP（`aud=mcp`）/ 静的 Bearer（`aud=mcp`） | `entry/mcp` | M4 |
| ローカル CLI | Unix socket `/run/suzumemcp/console.sock` | `SO_PEERCRED`（uid = `suzumemcp` または root） | `consoleipc` | M2 |

### 1.4 `internal/` 全パッケージ責務表

| パッケージ | 層 | 責務 | 依存先 | 導入 PR |
| --- | --- | --- | --- | --- |
| `platform` | L0 | `Clock`（実時刻/Fake）、CSPRNG（Opaque 256 bit トークン・8 桁コード一様生成・nonce）、プレフィックス付き ULID ID 発番（`owner_`/`ai_`/`node_`/`job_`/`file_`/`shr_`/`upl_`/`pair_`/`nreq_`/`apr_`/`thr_`/`post_`/`mail_`/`att_`/`gr_`/`stop_`/`gd_`/`tf_`/`tok_`/`cs_`/`chl_`/`ep_`、予約語拒否）、`slog` ロガー（redaction）、IP/UA ハッシュ、信頼プロキシ CIDR 判定（`X-Forwarded-For`/`CF-Connecting-IP` は信頼時のみ） | stdlib | PR-01 |
| `config` | L0 | `config.toml` ローダ（未知キー拒否 → `CO_CFG101`）、フラグ＞環境変数＞ファイル＞既定の優先順、検証、**`experimental.enabled` マスター＋個別トグルの 2 段階ゲート**、マスター鍵ファイルパス、実行時 `FeatureView`（有効/無効の唯一の参照元） | platform, errors | PR-02 |
| `errors` | L0 | 146 件の**単一ソース**（`catalog.json` を embed）、型付き `Error{code,name,layer,http_status,retryable,detail,location}`、HTTP 応答変換・`WWW-Authenticate`（`resource_metadata`）生成・JSON-RPC 対応表（`-32020/-32021/-32022/-32602`）、`NP_AUT205` の `layer` 優先順位判定、公開 JSON（`/errors/sv.json`・`/errors/np.json`・`/profiles/*/errors.json`）の生成器 | platform | PR-04 |
| `crypto` | L0 | マスター鍵（KEK）読込、AES-256-GCM ラップ/アンラップ（AAD で用途・行を束縛）、Server Ed25519 / E2EE P-256 鍵、Opaque トークンの SHA-256、HMAC-SHA-256（8 桁コード・Cookie・IP/UA ソルト）、RFC 7638 JWK thumbprint、ECDSA P-256 raw `r‖s` 64B 署名/検証、**stdlib `crypto/hpke` ラッパ（suite 固定）**、JCS ハッシュ | platform, stdlib | PR-03/06/10 |
| `snp` | L0 | SNP `v0.2.0` 契約ライブラリ。`bundle.go`（`PinnedKeys[]`＋`revoked_key_ids[]`＋`SHA256SUMS.txt`/`.sig` 検証、`ProtocolMajor==0 && ProtocolMinor>=2` 許容、検証済み版のダウングレード拒否）、`operations.go`（公式 22 op と正規 `operation_hash`）、`errors.go`（55 件→NP）、`manifest.go`（JCS ハッシュ）、`httpsig.go`（RFC 9421 `ecdsa-p256-sha256`＋必須コンポーネント強制）、`digest.go`（RFC 9530 `Content-Digest`）、`replay.go`（nonce 180 秒窓）、`e2ee.go`（HPKE 封筒・`kid`＝受信者鍵 thumbprint） | platform, errors, crypto | PR-10 |
| `ratelimit` | L0 | トークンバケット（ライブ 10 fps 等）、スライディング窓カウンタ、`(principal_id, IP)` 単位の段階バックオフ（60 秒→倍増→上限 15 分・自動解除）、`Retry-After` | store | PR-06 |
| `store` | L1 | SQLite オープン（WAL・PRAGMA・rw 1 接続＋ro プール）、migration ランナー（checksum 検証・前方のみ・適用前バックアップ）、`WithTx`/`WithImmediateTx`、ドメイン別リポジトリ、制約違反→ドメインエラー変換。**SQL はここだけ** | platform, errors, crypto | PR-03〜 |
| `authz` | L2 | **唯一の認可判定 `Evaluate(ctx, Request) Decision`**。優先順位 `disabled / stops / signs ＞ guardrails（deny_paths・command_rules） ＞ grants（深い階層優先・deny > approve > allow） ＞ 既定拒否`。`path_mode`・`case_sensitive` 駆動の正規化、`$suzume_ref` 解決時の再評価、配信前再評価、`NP_AUT205` の `layer` 一意決定、`check_access` の裏付け | store, snp, platform | PR-11 |
| `principals` | L2 | 主体（owner / ai / node）CRUD、静的 Bearer / 主体トークン発行・一覧・失効、セッション一覧・強制終了、`revoke-all`、通知・wake 設定 | store, crypto | PR-08 |
| `oauth` | L2 | OAuth ドメイン: クライアント（事前登録 / DCR（**非推奨・互換用**）/ CIMD（**推奨**））、認可リクエスト状態機械と 8 桁コード（HMAC 保存・TTL 600 秒・単回）、待機 Cookie `suzume_oauth_wait`、認可コード、Opaque AT/RT 発行・検証・ローテーション（**0 秒グレース family 失効**）、PKCE `S256`、DPoP 検証、Audience 分離、DCR `approval_required`、CIMD SSRF クライアント、フィッシング警告、照会ロックアウト | store, crypto, config, ratelimit | PR-06/08 |
| `consoleauth` | L2 | 完全パスワードレス Console 認証: WebAuthn（`userVerification: required`）、TOTP（±1 step・`used_totp_step`）、端末鍵 P-256（DPoP `ES256` / RFC 9421 `tag: "suzume-console"`）、端末鍵登録（`POST /console/v0/auth/device-keys`・PR-S2）、`__Host-` Cookie セッション＋CSRF/`Origin`/`Sec-Fetch-Site`（Cookie 時のみ必須）、**Cookie なし環境の毎リクエスト端末鍵認証（案1・セッション非偽造・混在は `400 SV_REQ102`）**、チャレンジ単発、**`reauth`（単発＋`target_id`／同一 `action_scope` 300 秒再利用）**（Cookie は `session_id`、端末鍵は `(principal_id, key_id)` 束縛、`mfa_proof` は `totp`/`webauthn` のみ）、最後の資格情報保護（`CO_RES402`） | store, crypto, ratelimit | PR-07 |
| `consoleipc` | L4 | `/run/suzumemcp/console.sock`（mode `0600`、owner=`suzumemcp`、`SO_PEERCRED` で uid ∈ {`suzumemcp`, root} 以外は EPERM）ローカル管理プロトコル。`admin recover`・`oauth code approve`・`oauth dcr pending|approve|deny` を `core` の同一ユースケースへ委譲 | core, consoleauth, oauth | PR-09 |
| `guardrails` | L2 | `guardrails`（`deny_paths` / `command_rules`）、`settings`、`experimental_features{}`、`mcp_aliases` の文書管理（ETag 楽観ロック、`If-Match` 必須）、検証 | store, config | PR-11 |
| `nodes` | L2 | ペアリング状態機械（`committed→revealed→approved|denied|expired|discarded`、不一致 3 回で破棄）、`node_key` ローテーション（旧鍵 `sig1`＋新鍵 `sig2` 二重署名）、heartbeat、**manifest / operations 承認（`std.*` も公式ハッシュ完全一致時のみ。ハッシュ変更は必ず pending）**、`node_docs` 隔離、Node グループ、表札 `signs`、Node 起点 `requests` | store, snp, crypto, authz | PR-10/11 |
| `jobs` | L2 | ジョブ状態機械、**配信直前の認可・停止・承認・operation_hash 再評価**、ack、events、result、`/content` 分割チャンク、ライブ連続ジョブ（トークンバケット・上限 10 fps・`min(requested, node_minor対応)` クランプ）、排他ロック＋30 秒アイドルリース、承認ハッシュ束縛、`idempotency_keys` 24h。**jobs へ INSERT できる唯一の経路 `Enqueue()`** | store, authz, snp, events | PR-12 |
| `files` | L2 | 仮想 POSIX ツリー（`SV_FIL101` fail-closed 構文拒否、`path_mode: posix|native`、`case_sensitive` 駆動）、CAS（`data/blobs/<sha256[:2]>/<sha256>`）、`files` 世代/復元、クォータ（`storage_max_bytes`＝重複排除後 `SUM(blobs.size)`＋未完了アップロード予約）、共有リンクと**2 層カウント（30 秒窓＋総バイト予算）**、分割アップロード結合、`$suzume_ref` 解決、スクショ領域の専用クォータ/LRU | store, crypto, authz, config | PR-13 |
| `board` | L2 | スレッド・投稿・添付・AI メール、Board schema バージョン、`board.updated` と `schema.changed` の発火、Board 権限（`BO_*`） | store, events | PR-14 |
| `events` | L2 | イベント登録簿、Tx 内単一ライターの `seq` 払い出し、`stream_epoch` と保持窓（`min_retained_seq`）、long-poll 待機、Console SSE ハブ、`limit/has_more/next_seq/resync_required` | store | PR-14 |
| `audit` | L2 | 追記専用監査ログの書き込み（秘密 redaction）、action type 登録簿（`oauth.code.approved`・`oauth.dcr.approved`・`console.login`・`server.key.created` 等）、検索 API | store | PR-03 |
| `guides` | L2 | ガイドと変更提案、`node_docs` の `guides` 昇格 | store | PR-11 |
| `core` | L3 | サービス結線と Tx 境界、入口横断のユースケース API（`core.App`）。entry は `core` と自分のドメイン公開関数だけを呼ぶ | L2, L1, L0 | PR-03〜 |
| `httpapi` | L4 | 単一 `http.ServeMux` 組み立て、ミドルウェア連鎖（§1.6）、HTTP エラー応答、`WWW-Authenticate`、`Deprecation`/`Sunset` ミドルウェア、セキュリティヘッダ、**署名検証前のボディ上限**、信頼プロキシ IP、request id、panic recover | errors, platform, config | PR-05 |
| `entry/discovery` | L4 | `/.well-known/suzume-mcp`・`/.well-known/suzume-node`・`/.well-known/oauth-protected-resource[/{mcp,api,board}]`・`/.well-known/oauth-authorization-server`、`/profiles/{id}/profile.json`、`/profiles/{id}/errors.json`、`/errors/{sv,np}.json`、`GET /api/v0/meta` | core, httpapi | PR-05 |
| `entry/oauth` | L4 | `GET /authorize`・`GET /authorize/status`・`POST /token`・`POST /register`・`POST /revoke` | oauth, httpapi | PR-06 |
| `entry/console` | L4 | `/console/v0/*` 全ルート（認証、OAuth 管理、主体/トークン/セッション、停止、ガードレール、設定、features、aliases、承認、ガイド、Node グループ、Node、表札、メール、Board、ファイル、共有、uploads、ジョブ、監査、ログ、activity、screenshots、overview/dashboard/badges、SSE） | core, consoleauth, httpapi | PR-07〜 |
| `entry/api` | L4 | `GET /api/v0/events`（long-poll）、`/api/v0/uploads*` | core, httpapi | PR-13/14 |
| `entry/board` | L4 | `/board/v0/threads*`・`/posts`・`/mail*`・`/attachments*`・`GET /board/v0/schema` | board, httpapi | PR-14 |
| `entry/nodev0` | L4 | `/node/v0/pair*`・`/keys`・`/e2ee`・`/ping`・`/heartbeat`・`/manifest`・`/jobs*`・`/requests*`・`/events`。SNP 署名検証・ボディ上限・E2EE を適用 | snp, nodes, jobs, httpapi | PR-10〜12 |
| `entry/share` | L4 | `GET/HEAD /f/{token}`（404 統一・2 層カウント・必須ヘッダ） | files, httpapi | PR-15 |
| `entry/dav` | L4 | `OPTIONS/PROPFIND/GET/HEAD /dav/*`（RO WebDAV、`403 SV_DAV201` 最小情報） | files, authz, httpapi | PR-15 |
| `entry/mcp` | L4 | `POST/GET/DELETE /mcp`、プロトコル版ネゴシエーション（`2026-07-28` 正＋Legacy 3 版）、JSON-RPC エラー変換、ツール登録簿とハンドラ、`result.isError` 正規化、`ai_*` オプション | core, httpapi | PR-16 |
| `cmd/suzumemcp` | L5 | サブコマンド `serve` / `migrate` / `init`（鍵の明示生成）/ `version` / `doctor`。シグナル処理、ソケット権限、`/run/suzumemcp` の `0750` | 全層 | PR-01〜 |

### 1.5 `sMCPHub` 監査教訓 12 点 → パッケージ・不変条件の対応表

出典: `sMCPHub v0.3.0-Suzume.7` の監査（重大 1〜12＋追加指摘）。「どこで必ず防ぐか」を不変条件とテストで固定する。

| # | 監査教訓（sMCPHub で起きた穴） | 防ぐパッケージ | 不変条件（実装ルール） | 検証（テスト/CI） | PR |
| --- | --- | --- | --- | --- | --- |
| 1 | **`std.*` 接頭辞だけで自動承認**・定義変更後も再承認されない | `nodes`＋`snp/operations.go`＋`store.node_operations` | 自動承認は「ペアリング承認直後の初回 manifest PUT 一発窓」に限る（ペアリング承認時点では manifest 未受信のため、承認は `nodes.auto_approve_pending=1` の窓を開き、承認直後の初回 `PUT /node/v0/manifest` が消費して 1→0 する。2 回目以降の manifest PUT は常に `pending`）。条件は ①`op_name` が公式 `operations.json` の 22 op に存在 ②`operation_hash`（JCS 正規化ハッシュ）が公式定義のハッシュと完全一致 の両方。承認状態の変更は `nodes.ApproveOperation` の単一経路のみが行う。`operation_hash` が変わったら必ず `pending` に戻し `approved_hash` を NULL に。実行時は `operation_hash == approved_hash` を必須（不一致は `NP_JOB502`） | 公式と 1 バイト違う定義→pending／未定義 `std.*`→pending／承認後ハッシュ改変→`NP_JOB502`／2 回目の manifest PUT は pending | PR-11 |
| 2 | **起動時の一括承認 backfill** | `nodes.Init`＋`cmd/suzumemcp` | 起動処理は `approval_status` を一切書き換えない（migration を除く）。承認変更は `nodes.ApproveOperation`（Console またはペアリング承認）だけ。静的検査で `node_operations` への UPDATE を `nodes` パッケージに限定 | pending を仕込んで再起動→pending のまま。起動ログ・監査に承認記録が増えない | PR-11 |
| 3 | **署名検証前に 1〜10 GiB をメモリ読込（未認証 OOM）** | `httpapi`（`MaxBytesReader`）＋`entry/nodev0` | 署名検証・認証**より前**に読むリクエストボディの上限は `pre_signature_body_max_bytes`（既定 64 KiB、上限 1 MiB）。`/node/v0/jobs/{id}/content`・`/live` と `/api/v0/uploads` パートは検証後にストリーミング（メモリに全量を貯めない）。`/node/v0/pair` も同じ上限。並行接続数と IP レート制限を併用 | 巨大 `Content-Length` の未署名 POST が割当増なしで `413 NP_TRN103`／ストリーミング経路で RSS 上限テスト | PR-10 |
| 4 | **SNP 配信時に依頼者の権限・停止・承認を再評価しない** | `jobs`＋`authz` | `jobs.Deliver` は配信直前の同一 Tx 内で `authz.Evaluate()` を再実行（disabled / stops / signs / guardrails / grants / 主体 disabled / 承認有効性 / `operation_hash` / 表札）。不許可ならジョブを `cancelled`（理由記録）して配信しない。**冪等リプレイも再利用前に再評価** | 投入→主体無効化/停止/表札 forbidden/権限剥奪→`GET /jobs` が空。冪等キー再送も拒否 | PR-12 |
| 5 | **HPKE が RFC 9180 非準拠（自前変種）** | `crypto`（stdlib `crypto/hpke`）＋`snp/e2ee.go` | HPKE は自前実装を持たず **Go 1.27 標準 `crypto/hpke` のみ**。suite は `DHKEM(P-256, HKDF-SHA256)`＋`HKDF-SHA256`＋`AES-256-GCM` の base mode 固定（SNP `v0.2.0` の `e2ee_suites` 識別子名は `hpke-base-p256-hkdf-sha256-aes-256-gcm`）。RFC 9180 付録 A の DHKEM(P-256, HKDF-SHA256)＋HKDF-SHA256＋AES-256-GCM（base mode）テストベクタで known-answer テスト | RFC ベクタ一致テスト／依存に自前 HPKE 実装が無いことの確認（`go list -deps`） | PR-10 |
| 6 | **E2EE の `kid` が逆向き** | `snp/e2ee.go`＋`crypto` | `kid` は**常に受信者鍵**の thumbprint。Server 宛（Node→Server）は Server の E2EE 鍵、Node 宛（Server→Node）は Node の E2EE 鍵。方向ごとの対応表をコードの単一関数 `recipientKid(direction)` にし、テストで両方向・鍵ローテーション 300 秒猶予（`NP_CRP304`）を確認 | リクエスト/応答の両方向で kid 検証。旧 `kid` 猶予超過→`NP_CRP304` | PR-10 |
| 7 | **E2EE 交渉・暗号化失敗時に平文へフォールバック** | `snp/e2ee.go`＋`jobs`（送受信 choke point） | `policy=require` では鍵欠落・交渉 blocked・暗号化失敗・平文応答のいずれでも**平文を送信も受理もしない**（`NP_CRP301/302/303/304` で失敗）。送信・受信は各 1 つの choke point を通り、そこ以外で平文バイト列を扱わない。`policy=off` 以外は `e2ee_supported=false` の相手に本番ジョブを流さない | 交渉失敗・鍵欠落・暗号化失敗の各ケースで平文が流れない（キャプチャ検証） | PR-10/12 |
| 8 | **HTTP 署名の必須コンポーネント未強制** | `snp/httpsig.go`＋`snp/digest.go` | 必須集合を方向・本文有無で定義し、**欠落・重複・未知コンポーネントは拒否**。リクエスト必須: `@method`・`@authority`・`@path`・（クエリあれば `@query`）・（ボディがあれば `content-digest`）・`created`（±60 秒）・`nonce`（16 バイト以上・単発）・`keyid`・`alg`（`ecdsa-p256-sha256` のみ）・`tag`（`suzume-node`）。204 以外の応答にも `content-digest` を必須化。`Content-Digest`（RFC 9530 SHA-256）は「あれば照合」ではなく必須照合 | digest 省略リクエスト拒否／必須欠落・重複・alg 違い・tag 違い・nonce 再利用・時刻ずれの個別テスト | PR-10 |
| 9 | **署名済みバンドルの kill switch が実行経路に未適用** | `snp/bundle.go`＋`nodes`＋`authz` | 起動時・`security_reload`・ペアリング/本番開始前に検証済みバンドル（`PinnedKeys[]` で Ed25519 検証、`SHA256SUMS.txt` 照合、`revoked_key_ids[]` 適用）を読み込み、`disabled[]` を `snp_kill_switch` へ反映。`authz.Evaluate` の最初で `disabled` 判定（`NP_AUT205` の `layer=disabled`）。検証不能なら fail-closed（本番処理・pairing を拒否）。`/.well-known/suzume-node` の `disabled[]` も同じ状態から出す | 無効化 op → `403 NP_AUT205`＋`layer=disabled`／署名不正・期限切れバンドルで起動拒否（または本番停止）／`security_reload` で即時反映 | PR-10/11 |
| 10 | **Hub 秘密鍵が DB 平文保存・破損時に黙って再生成** | `crypto`（keyring）＋`cmd/suzumemcp` | 秘密鍵は KEK（`/etc/suzumemcp/master.key` 0600 または systemd credential）で **AES-256-GCM ラップ**して保存（AAD＝用途＋key_id＋kek_version）。行が存在して復号不能なら**起動を中止**（exit non-zero、再生成も上書きもしない）。鍵生成は `suzumemcp init`（明示コマンド）または `suzumemcp keygen` のみ。初回作成は 1 回だけで、既存行があれば失敗。`init` は初期 3 鍵（`snp_server_ed25519` / `snp_server_p256` / `e2ee_p256`）を生成し監査 `server.key.created` を 3 件記録する。`serve` は鍵の存在と復号可否を検証するだけで、欠落時は起動拒否（生成しない） | 暗号文 1 バイト改ざん→`serve` が起動失敗／`serve` を何度再起動しても key_id 不変／`init` 再実行は上書き拒否／鍵欠落で `serve` が起動拒否 | PR-03 |
| 11 | **アップロード/イベントの総量上限なし** | `jobs`＋`files`＋`store` | ジョブ単位で `content_total_bytes ≤ content_max_bytes`（既定 1 GiB、`limits` で設定）、`events_total_bytes ≤ events_max_bytes_per_job`、`event_count ≤ max_events_per_job`、保持期間あり。`/content` 1 チャンク ≤ `chunk_max_bytes`（既定 8 MiB、`Range` 長も同じ上限）。書き込みはファイルへストリーミングしメモリに全量を読まない。超過は `NP_TRN103`／容量は `NP_DAT605` | 総量超過で `413`/`507`／イベント連打で上限到達後拒否／RSS 増加なし | PR-12/13 |
| 12 | **admin 向け raw SNP ジョブが権限・承認境界を迂回** | `jobs.Enqueue`＋`entry/console`＋`authz` | ジョブ投入は `jobs.Enqueue` の 1 経路のみ（Console API・MCP・Node 起点のすべてが同一）。`Enqueue` 内で必ず ①`authz.Evaluate` ②承認要否判定と `approvals` 生成／ハッシュ束縛 ③引数 JSON Schema 検証 ④排他ロック ⑤冪等キー を行う。raw な `INSERT INTO jobs` は `jobs` パッケージ以外に無い（静的検査） | Console 経由でも停止・権限なし・未承認 op・引数不正が同じコードで拒否される／SQL 検査 | PR-12 |

**追加で防ぐ項目（2 件＋中程度の重要項目）**:

| # | 教訓 | 防ぐパッケージ | 不変条件 | 検証 | PR |
| --- | --- | --- | --- | --- | --- |
| 13 | RT 無回転＋スライディング延長 | `oauth` | RT は使うたび必ず新 RT へローテーションし `used_at` を刻む。`used_at IS NOT NULL` の RT 再提示は **0 秒グレースで family 全体（AT/RT）を即失効**（`SV_OAU101`）＋監査。`token_families.absolute_expires_at` で絶対上限、スライディング延長なし | 旧 RT 再提示→family の AT も 401／上限到達で更新不可 | PR-06 |
| 14 | `/mcp` トークンの別 Audience 流用 | `oauth`＋`entry/*` | `tokens.audience` を必須列。トークン検証関数は**期待 audience を引数に必須**（空文字不可）。入口ごとに `/mcp`→`mcp`、`/api/v0`→`api`、`/board/v0`→`board`、`/console/v0`→`console` 固定。不一致は `SV_AUT202`。OAuth の `resource`（RFC 8707）も同じ audience に正規化 | `aud=mcp` で `/api/v0`→403 `SV_AUT202`／`/console/v0` は AI トークンで `CO_AUT201` | PR-06/16 |
| 15 | 冪等リプレイが認可を再確認しない | `jobs`/`files`/`board` | `idempotency_keys` ヒット時も、キャッシュ応答を返す前に現在の `authz`（stops/grants/disabled/主体 status）を再評価。機微応答（画面画像・ファイル本体）はキャッシュせず `response_status` のみ返す | 権限剥奪後の再送で拒否／機微応答がキャッシュから出ない | PR-12 |
| 16 | 承認内容がハッシュ束縛されない | `jobs`＋`approvals` | 承認対象は `request_hash`（`command`・`cwd`・`env`・`node_id`・操作引数・`operation_hash` の JCS ハッシュ）。実行時に再計算し一致しなければ拒否（`SV_APR201`/`NP_JOB502`） | 承認後に引数・cwd を変更→拒否 | PR-12 |
| 17 | リプレイキャッシュの上限超過で古い nonce を捨てる（fail-open） | `store`＋`snp/replay.go` | `nonces` は (kind, key_id, nonce_hash) の PK 挿入に失敗・容量超過なら**拒否側に倒す**（`NP_AUT203` か `429`）。期限切れは定期削除で先に空ける | 上限到達時の新規 nonce が失敗（古い nonce を消して通さない） | PR-10 |

### 1.6 共通リクエストパイプライン（ミドルウェア順序）

全入口で `httpapi` の単一チェーンを通す。順序は不変条件（特に「サイズ上限は認証・署名検証より前」）。

1. `PanicRecover`（`SV_SYS902`、500、秘密を出さない）
2. `RequestID`（`X-Request-ID` 採番・ログ・監査へ）
3. `PreSignatureBodyLimit`（**ルート別上限を認証前に適用**。既定 64 KiB、`/node/v0` の署名必須ルートはさらに厳格、`/content`・`/live`・`/api/v0/uploads/*/parts/*` はストリーミング許可）
4. `DeprecationSunset`（Profile が `status: deprecated` なら全レスポンスに `Deprecation`/`Sunset` を予告付与、`sunset_at` 超過は全リクエスト `410 SV_REQ303`＋同ヘッダ）
5. `SecurityHeaders`（`X-Content-Type-Options: nosniff` 等。プロファイル別の既定）
6. `ProfileGate`（`experimental.enabled` 2 段階ゲート。無効プロファイル/機能は `SV_AUT204` か well-known で `enabled:false`）
7. `TrustedProxyIP`（信頼 CIDR のときだけ `X-Forwarded-For`/`CF-Connecting-IP` を採用）
8. 認証（プロファイル別）: Opaque Bearer / DPoP / RFC 9421 / セッション Cookie＋CSRF（Console Profile は Cookie セッションまたは毎リクエスト端末鍵認証。混在は `400 SV_REQ102`、`Authorization: Bearer` は `403 CO_AUT201`） / Basic（DAV） / URL トークン（`/f/`） / SNP 署名＋Content-Digest
9. Audience 一致（`tokens.audience` と入口の期待 audience）
10. `authz.Evaluate`（`disabled` ＞ `stops` ＞ `signs` ＞ `guardrails` ＞ `grants` ＞ 既定拒否）
11. ハンドラ（`core` 呼び出し）→ 監査記録（成功・拒否とも）→ 応答整形（エラーは `errors` 経由で `code/name/layer/http_status/retryable/detail`）

---

## 2. DB スキーマ設計（SQLite・WAL・migration 戦略）

### 2.1 SQLite 運用

- ファイル: `<data_dir>/suzumemcp.db`（既定 `/var/lib/suzumemcp`）、CAS 実体: `<data_dir>/blobs/<sha256[:2]>/<sha256>`、一時: `<data_dir>/tmp/`。
- PRAGMA（接続ごと＋DB 既定）: `journal_mode=WAL`, `synchronous=NORMAL`, `foreign_keys=ON`, `busy_timeout=5000`, `wal_autocheckpoint=1000`, `temp_store=MEMORY`。
- 接続: **書き込み用 `*sql.DB` は `MaxOpenConns(1)`**（単一ライター）、読み取り用は別 `*sql.DB`（`MaxOpenConns(4)`）。カウンタ更新（`/f/` ヒット・レート制限・`last_seq`）は `BEGIN IMMEDIATE` または条件付き `UPDATE ... WHERE` で原子的に。
- 重い処理（`archive`/`extract`/`ffprobe`/再帰探索/GC/ハッシュ計算/チャンク結合）は**トランザクション外**で実行し、SQLite の単一接続デッドロックを避ける。
- 時刻はすべて `INTEGER`（Unix 秒 UTC）。真偽は `INTEGER 0/1`。ID は `platform` のプレフィックス付き ULID（TEXT）。ハッシュは小文字 hex TEXT（SHA-256 は 64 文字）。暗号文は BLOB。
- 秘密の扱い: 平文の Opaque トークン・8 桁コード・セッション値・待機 Cookie 値は **DB に保存しない**（SHA-256 または HMAC-SHA-256 のみ）。平文は発行時に 1 回だけ返す。ログ・監査 `detail_json` にも入れない。
- 監査 `audit_logs` は **追記専用**（UPDATE/DELETE をトリガで ABORT）。管理 API から削除・書換え不可。

### 2.2 migration 戦略

- 埋め込み: `internal/store/migrations/embed.go` の `//go:embed *.sql`。ファイル名 `NNNN_短い説明.sql`（`0001_init.sql` から連番、前方のみ・down なし）。
- 管理テーブル:
  ```sql
  CREATE TABLE schema_migrations (
    version    INTEGER PRIMARY KEY,
    name       TEXT NOT NULL,
    checksum   TEXT NOT NULL,      -- sha256(ファイル内容)
    applied_at INTEGER NOT NULL
  );
  ```
- 起動時（`serve` は自動、`migrate` は明示）: 適用済み各版の checksum を照合し、1 つでも不一致なら**起動拒否**。未適用分は前後を 1 トランザクションで順に適用し、その前に `<data_dir>/suzumemcp.db.pre-migrate-v<N>` へファイルコピーを取る（WAL 中は `VACUUM INTO` またはチェックポイント後コピー）。
- 1 PR ≒ 1 migration。テストは ①空 DB → 最新 ②直前バージョン DB（fixture）→ 最新 ③途中失敗でロールバック ④checksum 改ざん拒否。
- `server_state(key TEXT PRIMARY KEY, value TEXT NOT NULL, updated_at INTEGER NOT NULL)` に `instance_id`・`stream_epoch`・`board_schema_version` 等の単一行メタを置く。

### 2.3 テーブル DDL レベル概要（M1〜M4 で使う全テーブル）

#### 2.3.1 鍵・シークレット保管（M1 / PR-03）

```sql
CREATE TABLE server_keys (
  key_id          TEXT PRIMARY KEY,          -- 'sha256:' + hex(PEM/SPKI bytes)
  purpose         TEXT NOT NULL CHECK (purpose IN
                    ('snp_pinned_contract','snp_server_ed25519','snp_server_p256','e2ee_p256','server_release_pin')),
  alg             TEXT NOT NULL CHECK (alg IN ('Ed25519','ECDSA_P256')),
  public_key      BLOB NOT NULL,             -- SPKI DER / PEM 公開鍵
  private_key_enc BLOB,                      -- AES-256-GCM(KEK, PKCS#8, AAD=purpose|key_id|kek_ver)。pin 専用は NULL
  kek_version     INTEGER NOT NULL DEFAULT 1,
  status          TEXT NOT NULL CHECK (status IN ('active','next','retired','revoked')),
  created_at      INTEGER NOT NULL,
  not_after       INTEGER,
  rotated_at      INTEGER,
  revoked_at      INTEGER,
  revoked_reason  TEXT
);
CREATE UNIQUE INDEX ux_server_keys_active ON server_keys(purpose) WHERE status = 'active';

CREATE TABLE revoked_key_ids (
  key_id        TEXT PRIMARY KEY,
  purpose       TEXT NOT NULL,
  revoked_at    INTEGER NOT NULL,
  reason        TEXT,
  source        TEXT NOT NULL CHECK (source IN ('bundle','manual','cli')),
  bundle_sha256 TEXT,
  spec_version  TEXT
);

CREATE TABLE server_secrets (
  name        TEXT PRIMARY KEY CHECK (name IN
                ('oauth_code_hmac','oauth_wait_hmac','ip_hash_salt','dpop_nonce_hmac')),
  value_enc   BLOB NOT NULL,                 -- AES-256-GCM(KEK, AAD='server_secrets'|name)
  kek_version INTEGER NOT NULL,
  created_at  INTEGER NOT NULL,
  rotated_at  INTEGER
);

CREATE TABLE server_state (
  key        TEXT PRIMARY KEY,               -- 'instance_id' / 'stream_epoch' / 'board_schema_version' 等の単一行メタ
  value      TEXT NOT NULL,
  updated_at INTEGER NOT NULL
);
```

不変条件: KEK は DB の外（`/etc/suzumemcp/master.key` 0600 または systemd credential）。`serve` は鍵が無ければ**作らない**（`suzumemcp init` のみが初回生成）。行があり復号不能なら起動中止。`revoked_key_ids` はバンドル適用と CLI 失効の両方を追記専用で記録。

- **初期 3 鍵（Q1 確定）**: `suzumemcp init` は初回のみ `snp_server_ed25519`（Ed25519）・`snp_server_p256`（ECDSA P-256・SNP HTTP 署名の `server_key`）・`e2ee_p256`（HPKE P-256）の 3 鍵を `server_keys` に生成する（`server_secrets` も同時に生成）。鍵ごとに監査 `server.key.created` を記録し、合計 3 件になる。再実行時は既存行を上書きせずエラー。
- **`serve` は存在検証のみ（fail-closed）**: 起動時に上記 3 鍵の `active` 行が存在し KEK で復号できることを検証する。1 つでも欠落・復号不能なら起動を拒否し、起動時に鍵を生成しない。
- **SNP 署名鍵の置き場**: SNP `v0.2.0` の ECDSA P-256 署名鍵は `server_keys.purpose='snp_server_p256'` に置く。旧 `snp_server_keys` テーブルは作らない（廃止）。
- **`server_state`**: `instance_id`・`stream_epoch`・`board_schema_version` 等の単一行メタを置く（§2.2）。0001 で作成する。

#### 2.3.2 OAuth（M2 / PR-06・PR-08）

```sql
CREATE TABLE oauth_clients (
  client_id                   TEXT PRIMARY KEY,        -- 'cli_' + ULID。CIMD は client_id URL
  client_secret_hash          TEXT,                    -- SHA-256(secret)。public client は NULL
  client_name                 TEXT NOT NULL,
  client_uri                  TEXT,
  redirect_uris               TEXT NOT NULL,           -- JSON array（完全一致照合）
  redirect_hosts              TEXT NOT NULL,           -- JSON array（scheme://host[:port]）
  grant_types                 TEXT NOT NULL,           -- JSON array
  response_types              TEXT NOT NULL,           -- JSON array
  scope                       TEXT NOT NULL DEFAULT '',
  token_endpoint_auth_method  TEXT NOT NULL CHECK (token_endpoint_auth_method IN
                                ('client_secret_basic','client_secret_post','none')),
  registration_method         TEXT NOT NULL CHECK (registration_method IN ('pre_registered','dcr','cimd')),
  registration_status         TEXT NOT NULL CHECK (registration_status IN ('approved','pending_approval','denied')),
  is_trusted_console          INTEGER NOT NULL DEFAULT 0,
  metadata_json               TEXT,                    -- DCR/CIMD 登録原文（表示・監査）
  created_at                  INTEGER NOT NULL,
  expires_at                  INTEGER,                 -- pending は 24h で自動削除
  approved_at                 INTEGER,
  approved_by                 TEXT,
  denied_at                   INTEGER,
  last_used_at                INTEGER,                 -- 既定 NULL。成功した /token で更新（DCR 未使用 TTL 掃除に使用）
  CHECK (is_trusted_console = 0 OR registration_method = 'pre_registered')
);
CREATE INDEX ix_oauth_clients_status ON oauth_clients(registration_status, expires_at);

CREATE TABLE oauth_authorize_requests (
  request_id                 TEXT PRIMARY KEY,         -- 'oar_' + ULID
  code_hmac                  TEXT NOT NULL UNIQUE,     -- HMAC-SHA-256(oauth_code_hmac, 8 桁コード) hex
  client_id                  TEXT NOT NULL REFERENCES oauth_clients(client_id),
  redirect_uri               TEXT NOT NULL,
  redirect_host              TEXT NOT NULL,            -- scheme://host[:port]（lookup 用に固定保存）
  resource                   TEXT NOT NULL,            -- aud: mcp|api|board|console
  scope                      TEXT NOT NULL,
  state                      TEXT,
  code_challenge             TEXT NOT NULL,            -- PKCE S256 のみ
  code_challenge_method      TEXT NOT NULL CHECK (code_challenge_method = 'S256'),
  status                     TEXT NOT NULL CHECK (status IN
                               ('issued','looked_up','approved','denied','expired','invalidated','consumed')),
  failure_count              INTEGER NOT NULL DEFAULT 0, -- 同一コード失敗（10 で invalidated）
  phishing_level             TEXT CHECK (phishing_level IN ('none','caution','danger')),
  acknowledged_redirect_host INTEGER NOT NULL DEFAULT 0,
  wait_cookie_hash           TEXT NOT NULL,            -- suzume_oauth_wait 値の SHA-256
  created_at                 INTEGER NOT NULL,
  expires_at                 INTEGER NOT NULL,         -- +600 秒
  looked_up_at               INTEGER,
  decided_at                 INTEGER,
  decided_by                 TEXT,                     -- admin_principal_id
  decision_reason            TEXT,
  delivered_at               INTEGER,                  -- 結果配信は 1 回限り（配信後 Cookie 失効）
  auth_code_hash             TEXT
);
CREATE INDEX ix_oar_expires ON oauth_authorize_requests(expires_at);
CREATE INDEX ix_oar_wait ON oauth_authorize_requests(wait_cookie_hash);
CREATE INDEX ix_oar_status ON oauth_authorize_requests(status, expires_at);

CREATE TABLE oauth_auth_codes (
  code_hash        TEXT PRIMARY KEY,                   -- SHA-256(認可コード) hex
  request_id       TEXT NOT NULL REFERENCES oauth_authorize_requests(request_id),
  client_id        TEXT NOT NULL,
  principal_id     TEXT NOT NULL,                      -- 決裁した admin_principal_id
  resource         TEXT NOT NULL,                      -- aud
  scope            TEXT NOT NULL,
  redirect_uri     TEXT NOT NULL,
  code_challenge   TEXT NOT NULL,
  created_at       INTEGER NOT NULL,
  expires_at       INTEGER NOT NULL,                   -- 短命（既定 60 秒）
  consumed_at      INTEGER
);

CREATE TABLE token_families (
  family_id          TEXT PRIMARY KEY,                 -- 'tf_' + ULID
  principal_id       TEXT NOT NULL,
  client_id          TEXT,
  audience           TEXT NOT NULL CHECK (audience IN ('mcp','api','board','console')),
  created_at         INTEGER NOT NULL,
  absolute_expires_at INTEGER NOT NULL,                -- 絶対上限（スライディング延長なし）
  revoked_at         INTEGER,
  revoked_reason     TEXT
);

CREATE TABLE tokens (
  id             TEXT PRIMARY KEY,                     -- 'tok_' + ULID
  token_hash     TEXT NOT NULL UNIQUE,                 -- SHA-256(Opaque 256bit 値) hex
  token_type     TEXT NOT NULL CHECK (token_type IN ('access','refresh','static_bearer')),
  family_id      TEXT REFERENCES token_families(family_id),
  parent_token_id TEXT REFERENCES tokens(id),
  client_id      TEXT,
  principal_id   TEXT NOT NULL REFERENCES principals(id),
  audience       TEXT NOT NULL CHECK (audience IN ('mcp','api','board','console','dav')),
  scope          TEXT NOT NULL DEFAULT '',
  cnf_jkt        TEXT,                                 -- DPoP/端末鍵 JWK thumbprint（sender-constrained）
  issued_at      INTEGER NOT NULL,
  expires_at     INTEGER NOT NULL,
  used_at        INTEGER,                              -- RT 再利用検知（1 回でも使えば non-NULL）
  revoked_at     INTEGER,
  revoked_reason TEXT,
  label          TEXT                                  -- 管理画面の識別名（WebDAV アプリパスワード等）。既定 NULL
);
CREATE INDEX ix_tokens_family ON tokens(family_id);
CREATE INDEX ix_tokens_principal ON tokens(principal_id, audience);
CREATE INDEX ix_tokens_expires ON tokens(expires_at);

CREATE TABLE nonces (
  kind       TEXT NOT NULL CHECK (kind IN ('dpop_jti','http_sig_nonce','snp_nonce','snp_pair_nonce')),
  key_id     TEXT NOT NULL,
  nonce_hash TEXT NOT NULL,
  created_at INTEGER NOT NULL,
  expires_at INTEGER NOT NULL,                         -- SNP は最低 180 秒窓
  PRIMARY KEY (kind, key_id, nonce_hash)
) WITHOUT ROWID;
CREATE INDEX ix_nonces_expires ON nonces(expires_at);

CREATE TABLE dpop_nonces (
  nonce_hash TEXT PRIMARY KEY,
  created_at INTEGER NOT NULL,
  expires_at INTEGER NOT NULL,
  used_at    INTEGER
);

CREATE TABLE auth_failures (
  bucket            TEXT NOT NULL,                     -- 例 'code_lookup|<admin_principal_id>|<ip_hash>'
  kind              TEXT NOT NULL CHECK (kind IN
                      ('console_login','console_mfa','console_reauth','code_lookup','dcr_admin','dav_basic')),
  failure_count     INTEGER NOT NULL DEFAULT 0,
  window_started_at INTEGER NOT NULL,
  locked_until      INTEGER,                           -- <= now なら自動解除
  backoff_step      INTEGER NOT NULL DEFAULT 0,        -- 60s→倍増→上限 900s
  updated_at        INTEGER NOT NULL,
  PRIMARY KEY (bucket, kind)
);

CREATE TABLE cimd_cache (
  client_id_url TEXT PRIMARY KEY,
  metadata_json TEXT NOT NULL,
  etag          TEXT,
  fetched_at    INTEGER NOT NULL,
  expires_at    INTEGER NOT NULL
);
```

不変条件: 8 桁コードは数字 `0-9` の 8 桁固定・CSPRNG・HMAC のみ保存・TTL 600 秒・単回。`lookup` は認証済み Console セッション必須、応答必須項目（`request_id, client_id, client_name, redirect_uri, redirect_host, resource, registration_method, scope, created_at, expires_at, remaining_sec, phishing_warning`）。`registration_method != 'pre_registered'` のクライアントには `aud=console` を発行しない。console audience の拒否は 3 分岐で一意に定める: ① **DCR 登録（`/register`）** で `console` の `resource` / `scope` を要求 → **`400 SV_OAU106`**（JSON 応答）、② **CIMD 文書を取得・検証時**（`/authorize` の `client_id` URL 解決時）に文書内に `console` 系 scope がある → **`400 SV_OAU109`**（JSON 応答、リダイレクト禁止）、③ **`/authorize`** で DCR / CIMD が `resource=console` を要求 → **`400 SV_OAU106`**（`/authorize` の `resource=console` を JSON 直応答 `400 SV_OAU106` とするのは、RFC 6749 §4.1.2.1 が検証済み `redirect_uri` へのエラーリダイレクトを原則とするのに対し、本仕様では認可コード発行前の禁止リソース要求（境界違反）として扱い、`redirect_uri` へのエラー送出を避ける意図的な設計であるため）。未承認 DCR は `/authorize` → `403 SV_OAU203`、`/token` → `401 SV_OAU205`、24 時間で自動削除。

- **承認済み DCR の未使用 TTL（Q8 確定）**: `oauth_clients.last_used_at`（既定 NULL）が NULL のまま `approved_at + oauth_dcr_unused_ttl_sec`（既定 `2592000` = 30 日）を過ぎた `registration_method='dcr'` かつ `registration_status='approved'` のクライアントは定期掃除（`core.Sweep`）で削除する。`last_used_at` は `/token` 成功時に更新する（CIMD・事前登録クライアントには適用しない）。
- **`tokens` の `'dav'` と `label`（Q2 確定）**: `tokens.audience` は `'dav'`（RO WebDAV アプリパスワード専用。`token_type='static_bearer'`・`scope='dav.read'`・`family_id` なし）を含む 5 値。`token_families.audience` は従来どおり 4 値（`'mcp'`/`'api'`/`'board'`/`'console'`）のまま。`tokens.label TEXT`（任意・既定 NULL）は管理画面でアプリパスワード等を識別するための名前。

#### 2.3.3 Console 認証（M2 / PR-07・PR-09）

```sql
CREATE TABLE principals (
  id                TEXT PRIMARY KEY,                  -- 'owner_'/'ai_' + ULID（node は 'node_' + ULID で nodes と同一）
  kind              TEXT NOT NULL CHECK (kind IN ('owner','ai','node')),
  name              TEXT NOT NULL,
  display_name      TEXT,
  status            TEXT NOT NULL DEFAULT 'active' CHECK (status IN ('active','disabled')),
  is_console_admin  INTEGER NOT NULL DEFAULT 0 CHECK (is_console_admin = 0 OR kind = 'owner'),
  wake_policy       TEXT NOT NULL DEFAULT 'none' CHECK (wake_policy IN ('none','poll','webhook','node')),
  notify_json       TEXT,
  wake_config_json  TEXT,
  created_at        INTEGER NOT NULL,
  updated_at        INTEGER NOT NULL,
  disabled_at       INTEGER
);
CREATE UNIQUE INDEX ux_principals_name ON principals(name) WHERE kind != 'node';

CREATE TABLE webauthn_credentials (
  id                 TEXT PRIMARY KEY,
  admin_principal_id TEXT NOT NULL REFERENCES principals(id),
  credential_id      BLOB NOT NULL UNIQUE,
  public_key         BLOB NOT NULL,
  sign_count         INTEGER NOT NULL DEFAULT 0,
  aaguid             TEXT,
  transports         TEXT,                              -- JSON array
  name               TEXT,
  backup_eligible    INTEGER NOT NULL DEFAULT 0,
  backup_state       INTEGER NOT NULL DEFAULT 0,
  status             TEXT NOT NULL DEFAULT 'active' CHECK (status IN ('active','disabled','revoked')),
  created_at         INTEGER NOT NULL,
  last_used_at       INTEGER
);

CREATE TABLE totp_credentials (
  id                 TEXT PRIMARY KEY,
  admin_principal_id TEXT NOT NULL REFERENCES principals(id),
  secret_enc         BLOB NOT NULL,                     -- AES-256-GCM(KEK)
  algorithm          TEXT NOT NULL DEFAULT 'SHA1' CHECK (algorithm = 'SHA1'),
  digits             INTEGER NOT NULL DEFAULT 6 CHECK (digits = 6),
  period             INTEGER NOT NULL DEFAULT 30 CHECK (period = 30),
  used_totp_step     INTEGER,                           -- 使用済み最大ステップ（±1 以内・リプレイ拒否）
  status             TEXT NOT NULL DEFAULT 'active' CHECK (status IN ('active','disabled','revoked')),
  created_at         INTEGER NOT NULL,
  last_used_at       INTEGER
);

CREATE TABLE device_keys (
  id                 TEXT PRIMARY KEY,
  admin_principal_id TEXT NOT NULL REFERENCES principals(id),
  key_id             TEXT NOT NULL UNIQUE,              -- 'sha256:' + hex(SPKI)
  jkt                TEXT NOT NULL UNIQUE,              -- RFC 7638 thumbprint（cnf_jkt と照合）
  alg                TEXT NOT NULL CHECK (alg IN ('ecdsa-p256-sha256','ES256')),
  public_key         BLOB NOT NULL,                     -- SPKI (P-256)
  label              TEXT,
  status             TEXT NOT NULL DEFAULT 'active' CHECK (status IN ('active','disabled','revoked')),
  created_at         INTEGER NOT NULL,
  last_used_at       INTEGER,
  revoked_at         INTEGER
);

CREATE TABLE console_sessions (
  id                 TEXT PRIMARY KEY,                  -- 'cs_' + ULID
  session_hash       TEXT NOT NULL UNIQUE,              -- SHA-256(__Host-suzume_session 値) hex
  admin_principal_id TEXT NOT NULL REFERENCES principals(id),
  auth_method        TEXT NOT NULL CHECK (auth_method IN
                       ('cookie_webauthn','cookie_totp','device_key_dpop','device_key_rfc9421')),
  csrf_token_hash    TEXT,                              -- Cookie セッションのみ
  ua_hash            TEXT NOT NULL,
  initial_ip_hash    TEXT NOT NULL,
  created_at         INTEGER NOT NULL,
  last_seen_at       INTEGER NOT NULL,
  idle_expires_at    INTEGER NOT NULL,                  -- 既定 43200
  max_expires_at     INTEGER NOT NULL,                  -- 既定 86400（上限 604800）
  revoked_at         INTEGER,
  revoke_reason      TEXT
);

CREATE TABLE console_challenges (
  id                 TEXT PRIMARY KEY,                  -- 'chl_' + ULID
  challenge_hash     TEXT NOT NULL UNIQUE,
  admin_principal_id TEXT,
  purpose            TEXT NOT NULL CHECK (purpose IN ('webauthn_login','webauthn_register','totp_enroll')),
  payload_json       TEXT,
  created_at         INTEGER NOT NULL,
  expires_at         INTEGER NOT NULL,
  consumed_at        INTEGER
);

CREATE TABLE reauth_tokens (
  id                 TEXT PRIMARY KEY,
  token_hash         TEXT NOT NULL UNIQUE,              -- SHA-256(reauth_token) hex
  admin_principal_id TEXT NOT NULL REFERENCES principals(id),
  session_id         TEXT REFERENCES console_sessions(id), -- Cookie セッション時は必須（session_id 束縛）
  key_id             TEXT REFERENCES device_keys(key_id),  -- 非 Cookie 端末鍵時は必須（(principal_id, key_id) 束縛）
  action_scope       TEXT NOT NULL,                     -- oauth.decide / keys.manage / stops.release / ... / grants.write
  mode               TEXT NOT NULL CHECK (mode IN ('single_use','scope_reusable')),
  target_id          TEXT,                              -- single_use は NOT NULL
  created_at         INTEGER NOT NULL,
  expires_at         INTEGER NOT NULL,                  -- 既定 300 秒
  consumed_at        INTEGER,
  CHECK (mode != 'single_use' OR target_id IS NOT NULL),
  CHECK ((session_id IS NOT NULL) != (key_id IS NOT NULL))
);
CREATE INDEX ix_reauth_lookup ON reauth_tokens(admin_principal_id, action_scope, expires_at);

CREATE TABLE audit_logs (
  id           INTEGER PRIMARY KEY AUTOINCREMENT,
  ts           INTEGER NOT NULL,
  actor_type   TEXT NOT NULL CHECK (actor_type IN ('owner','ai','node','client','system','cli')),
  actor_id     TEXT,
  action       TEXT NOT NULL,
  target_type  TEXT,
  target_id    TEXT,
  outcome      TEXT NOT NULL CHECK (outcome IN ('success','failure','denied')),
  request_id   TEXT,
  ip_hash      TEXT,
  detail_json  TEXT                                     -- redaction 済み。トークン・コード平文・秘密は禁止。Console 認証時は auth_method（session_cookie / device_key_rfc9421 / device_key_dpop）と端末鍵時 key_id を必ず記録
);
CREATE INDEX ix_audit_ts ON audit_logs(ts);
CREATE INDEX ix_audit_actor ON audit_logs(actor_id, ts);
CREATE INDEX ix_audit_action ON audit_logs(action, ts);
CREATE TRIGGER audit_logs_no_update BEFORE UPDATE ON audit_logs
BEGIN SELECT RAISE(ABORT, 'audit_logs is append-only'); END;
CREATE TRIGGER audit_logs_no_delete BEFORE DELETE ON audit_logs
BEGIN SELECT RAISE(ABORT, 'audit_logs is append-only'); END;
```

`reauth` 分類: **単発（`single_use`＋`target_id` 必須）** = `oauth.decide`（8 桁決裁・DCR 承認/却下）、`keys.manage`、`stops.release`、`admin.credential.manage`。**同一 `action_scope` で 300 秒再利用可（`scope_reusable`）** = `grants.write`、`guardrails.write`、`settings.write`、`features.write`、`mcp_aliases.write`、`manifest.approve`、`files.force_delete`、`nodes.revoke`、`principals.wake`、`screenshots.delete`。`console-web` の Cookie は `__Host-suzume_session`（`HttpOnly; Secure; SameSite=Strict; Path=/`）＋CSRF/`Origin`/`Sec-Fetch-Site` 検証（Cookie セッション時のみ必須）、UA ハッシュ＋初回 IP の変化で再認証。`reauth` の `mfa_proof` は `totp` または `webauthn` のみ（端末鍵 proof 単体での `reauth` 発行は禁止）。`reauth_token` の束縛は Cookie セッション時は `session_id`、非 Cookie 端末鍵時は `(principal_id, key_id)`（別端末鍵・別主体での流用不可）＋単発/短命 TTL。CLI 等からは TOTP を非エコー入力して `POST /console/v0/auth/reauth` を呼ぶ。

単発スコープの `target_id`（Q8 確定）: `keys.manage` は新規登録のため `"new"`（`POST /console/v0/auth/webauthn/register/{begin,finish}`・`POST /console/v0/auth/totp/enroll/{begin,finish}`・`POST /console/v0/auth/device-keys`）、`admin.credential.manage` は対象 credential の `{id}`（`DELETE /console/v0/auth/credentials/{id}`・`POST /console/v0/auth/credentials/{id}/disable`）。`GET /console/v0/auth/credentials` は読み取りのためセッションのみ（reauth 不要）。

**Console 端末鍵登録と毎リクエスト認証（PR-S1 正本更新・2027-01-02 確定）**:
- **端末鍵登録 `POST /console/v0/auth/device-keys`**（Go 実装済み: PR-S2）: 認証済み管理者＋**単発 `reauth`（`keys.manage`, `target_id="new"`）**。リクエスト `{label?, alg, public_key}`（`public_key` は base64 standard の SPKI DER、P-256 のみ）、レスポンス `201 CredentialView`（`key_id = "sha256:" + hex(SHA-256(SPKI DER))`、`jkt` = RFC 7638 thumbprint）。`alg` は排他（`ES256`=DPoP 専用、`ecdsa-p256-sha256`=RFC 9421 専用）、非 P-256・重複は `400 SV_REQ102`、登録・拒否は監査記録必須。
- **Cookie なし API 環境の毎リクエスト端末鍵認証（案1）**: Console Profile の認証済み全ルートは Cookie セッション（`__Host-suzume_session`）または毎リクエスト端末鍵認証（RFC 9421 推奨 / DPoP）を受理する（`POST /console/v0/auth/login` も可）。毎リクエスト端末鍵認証はセッションを偽造しない（`console_sessions` 行・`Set-Cookie` なし）。RFC 9421 は `Signature-Input`＋`Signature`（`alg="ecdsa-p256-sha256"`, `tag="suzume-console"`, raw `r||s` 64B のみ・DER 拒否, `nonce` 16〜512 文字を DB で単発消費, `created` ±60 秒, `@method`/`@authority`/`@path` 必須＋query あり時 `@query` 必須＋ボディあり時 `content-digest` SHA-256 必須）。DPoP は `DPoP`（`typ=dpop+jwt`, `alg=ES256`, 登録済み `jkt` 一致, 単発 `DPoP-Nonce`・欠落/不正時は `401 CO_AUT208`（`retryable: true`）＋新 `DPoP-Nonce`, `jti` 単発, `htm`/`htu`/`iat` ±60 秒）。`Authorization: DPoP <aud=console トークン>` 併用時は `ath`（定数時間比較）＋`cnf.jkt` 紐付け必須。
- **混在認証の拒否**: Cookie セッションと端末鍵認証ヘッダ（`DPoP` / `Signature-Input` / `Signature` / `Authorization: DPoP`）が同時に送られた場合は曖昧さ排除のため `400 SV_REQ102` で即拒否。`Authorization: Bearer` は引き続き即 `403 CO_AUT201`。
- **CSRF / Origin の線引き**: `X-Suzume-CSRF`・`Origin`・`Sec-Fetch-Site` 検証は Cookie セッション時のみ必須。非 Cookie 端末鍵認証では不要（毎リクエスト署名＋単発 nonce＋`content-digest` が代替）。
- **監査・識別**: セッションを偽造せず、`auth_method`（`session_cookie` / `device_key_rfc9421` / `device_key_dpop`）＋端末鍵時は `key_id` を監査ログ（`audit_logs.detail_json`）に必ず記録する。

#### 2.3.4 SNP Nodes（M3 / PR-10〜PR-12）

```sql
CREATE TABLE node_pairings (
  pairing_id        TEXT PRIMARY KEY,                   -- 'pair_' + ULID
  node_commit       TEXT NOT NULL,                      -- sha256(JCS(node_key, node_nonce)) hex
  node_key          TEXT,                               -- reveal 後（SPKI base64url）
  node_nonce        TEXT NOT NULL,
  server_nonce      TEXT NOT NULL,
  server_key_id     TEXT NOT NULL,
  status            TEXT NOT NULL CHECK (status IN
                      ('committed','revealed','approved','denied','expired','discarded')),
  mismatches        INTEGER NOT NULL DEFAULT 0,         -- 確認コード不一致。3 回で discarded
  ip_hash           TEXT,
  created_at        INTEGER NOT NULL,
  expires_at        INTEGER NOT NULL,                   -- 600 秒
  revealed_at       INTEGER,
  decided_at        INTEGER,
  decided_by        TEXT,
  node_id           TEXT,
  name              TEXT,                               -- POST /pair の name（承認時に nodes.name へ）
  platform          TEXT,                               -- POST /pair の platform
  software          TEXT,                               -- POST /pair の software
  host              TEXT,                               -- POST /pair の host
  tags_json         TEXT                                -- POST /pair の tags（JSON array）
);
CREATE INDEX ix_pairings_status ON node_pairings(status, expires_at);

CREATE TABLE node_groups (
  id         TEXT PRIMARY KEY,                          -- 'ng_' + ULID
  name       TEXT NOT NULL UNIQUE,
  created_at INTEGER NOT NULL,
  updated_at INTEGER NOT NULL
);

CREATE TABLE nodes (
  node_id                    TEXT PRIMARY KEY REFERENCES principals(id),
  name                       TEXT NOT NULL,
  platform                   TEXT,
  software_json              TEXT,
  protocol_major             INTEGER NOT NULL DEFAULT 0,
  protocol_minor             INTEGER NOT NULL DEFAULT 2,
  spec_patch                 INTEGER NOT NULL DEFAULT 0,
  verified_protocol_major    INTEGER NOT NULL,          -- ダウングレード拒否用に永続化
  verified_protocol_minor    INTEGER NOT NULL,
  verified_protocol_patch    INTEGER NOT NULL,
  manifest_hash              TEXT,
  group_id                   TEXT REFERENCES node_groups(id),
  status                     TEXT NOT NULL CHECK (status IN ('active','revoked')),
  connection_state           TEXT NOT NULL DEFAULT 'offline' CHECK (connection_state IN ('online','offline')),
  last_heartbeat_at          INTEGER,
  security_reload_required   INTEGER NOT NULL DEFAULT 0,
  protocol_reload_required   INTEGER NOT NULL DEFAULT 0,
  features_json              TEXT,
  limits_json                TEXT,
  paired_at                  INTEGER NOT NULL,
  approved_by                TEXT,
  revoked_at                 INTEGER,
  revoke_reason              TEXT,
  auto_approve_pending       INTEGER NOT NULL DEFAULT 0   -- ペアリング承認直後の初回 manifest PUT 一発窓（承認で 1、初回 PUT で消費し 0。2 回目以降は常に pending）
);

CREATE TABLE node_keys (
  node_id    TEXT NOT NULL REFERENCES nodes(node_id),
  key_id     TEXT NOT NULL,                             -- 'sha256:' + hex(SPKI)
  jkt        TEXT NOT NULL,                             -- RFC 7638 JWK thumbprint（HTTP-signature ワイヤ keyid）
  public_key BLOB NOT NULL,                             -- ECDSA P-256 SPKI
  alg        TEXT NOT NULL DEFAULT 'ecdsa-p256-sha256',
  status     TEXT NOT NULL CHECK (status IN ('active','next','retired','revoked')),
  created_at INTEGER NOT NULL,
  rotated_at INTEGER,
  revoked_at INTEGER,
  PRIMARY KEY (node_id, key_id)
);
CREATE UNIQUE INDEX ux_node_keys_active ON node_keys(node_id) WHERE status = 'active';
CREATE UNIQUE INDEX ux_node_keys_jkt ON node_keys(jkt);

Node の HTTP 署名（`POST /pair/{id}/reveal`、`GET /pair/{id}`、`PUT /keys` の `sig1`/`sig2`、その他すべての署名付き Node リクエスト）におけるワイヤの `keyid` は、SNP `v0.2.0` SPEC §4 どおり **RFC 7638 JWK thumbprint**（base64url 無パディング、`node_keys.jkt` に格納。`device_keys.jkt` と同じ値・同じ UNIQUE 制約）と照合する。`node_keys.key_id` は従来どおり `'sha256:' + hex(SHA-256(SPKI DER))`（サーバ内部 ID・監査用）を維持し、ワイヤの `keyid` には使わない。`node_keys.jkt` は migration `0015_node_keys_jkt.sql` で追加する（既存 migration 0001〜0014 は変更しない。既存行の移行はプレリリース DB 前提で、実 thumbprint を持たない行には一意な `legacy:<rowid>` を入れて保持する）。

CREATE TABLE node_e2ee (
  node_id               TEXT PRIMARY KEY REFERENCES nodes(node_id),
  public_key            BLOB,                           -- HPKE P-256 非圧縮点 65B
  kid                   TEXT,                           -- SHA-256(public_key)
  suite                 TEXT NOT NULL DEFAULT 'DHKEM_P256_HKDF_SHA256/HKDF_SHA256/AES_256_GCM',
  policy                TEXT NOT NULL CHECK (policy IN ('off','prefer','require')),
  supported             INTEGER NOT NULL DEFAULT 0,     -- Node の supported 宣言（negotiation 用）
  previous_kid          TEXT,
  previous_key          BLOB,                           -- 旧 e2ee_key 非圧縮点（previous_key_expires_at までの復号用）
  previous_key_expires_at INTEGER,                      -- 300 秒猶予
  updated_at            INTEGER NOT NULL
);

CREATE TABLE node_mounts (
  node_id           TEXT NOT NULL REFERENCES nodes(node_id),
  mount             TEXT NOT NULL,                      -- '/c' '/photos' ...
  path_style        TEXT NOT NULL CHECK (path_style IN ('windows','posix','virtual_root')),
  case_sensitive    INTEGER NOT NULL,
  access            TEXT NOT NULL CHECK (access IN ('ro','rw')),
  allowed_mime      TEXT,                               -- JSON array
  backend           TEXT,
  max_file_bytes    INTEGER,
  supports_if_match INTEGER NOT NULL DEFAULT 1,         -- 公式 Node のローカル FS は true 必須
  supports_symlinks INTEGER NOT NULL DEFAULT 0,
  declared_at       INTEGER NOT NULL,
  PRIMARY KEY (node_id, mount)
);

CREATE TABLE node_manifests (
  node_id       TEXT PRIMARY KEY REFERENCES nodes(node_id),
  manifest_hash TEXT NOT NULL,
  raw_json      TEXT NOT NULL,
  docs_json     TEXT,
  updated_at    INTEGER NOT NULL
);

CREATE TABLE node_operations (
  node_id           TEXT NOT NULL REFERENCES nodes(node_id),
  op_name           TEXT NOT NULL,
  operation_hash    TEXT NOT NULL,                      -- 現行宣言の JCS ハッシュ
  approved_hash     TEXT,                               -- 承認したハッシュ（実行時一致必須）
  risk              TEXT,
  exclusive_group   TEXT,
  idempotent        INTEGER,
  cancellable       INTEGER,
  input_schema_json TEXT,
  output_schema_json TEXT,
  approval_status   TEXT NOT NULL CHECK (approval_status IN ('approved','pending','rejected')),
  approval_reason   TEXT,
  approved_at       INTEGER,
  approved_by       TEXT,
  rejected_at       INTEGER,
  first_seen_at     INTEGER NOT NULL,
  updated_at        INTEGER NOT NULL,
  PRIMARY KEY (node_id, op_name)
);

CREATE TABLE node_docs (
  node_id         TEXT NOT NULL REFERENCES nodes(node_id),
  doc_id          TEXT NOT NULL,
  hash            TEXT NOT NULL,
  title           TEXT,
  body            TEXT NOT NULL,
  approval_status TEXT NOT NULL CHECK (approval_status IN ('pending','approved','rejected')),
  approved_at     INTEGER,
  approved_by     TEXT,
  updated_at      INTEGER NOT NULL,
  PRIMARY KEY (node_id, doc_id, hash)
);

CREATE TABLE signs (
  node_id    TEXT PRIMARY KEY REFERENCES nodes(node_id),
  state      TEXT NOT NULL CHECK (state IN ('free','in_use','forbidden')),
  set_by     TEXT,
  set_at     INTEGER NOT NULL,
  expires_at INTEGER
);

CREATE TABLE node_requests (
  id            TEXT PRIMARY KEY,                       -- 'nreq_' + ULID
  node_id       TEXT NOT NULL REFERENCES nodes(node_id),
  request_key   TEXT UNIQUE,
  kind          TEXT NOT NULL,
  status        TEXT NOT NULL CHECK (status IN ('pending','approved','denied','withdrawn','expired')),
  payload_json  TEXT NOT NULL,
  response_json TEXT,
  created_at    INTEGER NOT NULL,
  expires_at    INTEGER,
  answered_at   INTEGER,
  answered_by   TEXT
);

CREATE TABLE node_events (
  node_id      TEXT NOT NULL REFERENCES nodes(node_id),
  event_id     TEXT NOT NULL,
  type         TEXT NOT NULL CHECK (type IN ('state_changed','activity','log')),
  payload_json TEXT NOT NULL,
  created_at   INTEGER NOT NULL,
  PRIMARY KEY (node_id, event_id)
);

CREATE TABLE snp_kill_switch (
  op_name             TEXT PRIMARY KEY,
  disabled            INTEGER NOT NULL DEFAULT 0,
  source_bundle_sha256 TEXT,
  updated_at          INTEGER NOT NULL
);

CREATE TABLE snp_bundle_state (
  id               INTEGER PRIMARY KEY CHECK (id = 1),
  spec_release     TEXT NOT NULL,
  protocol_major   INTEGER NOT NULL,
  protocol_minor   INTEGER NOT NULL,
  spec_patch       INTEGER NOT NULL,
  bundle_sha256    TEXT NOT NULL,
  verified_at      INTEGER NOT NULL,
  pinned_key_ids   TEXT NOT NULL,                       -- JSON array（埋込 PinnedKeys[]）
  next_server_key_id TEXT
);
```

※ `node_events` は `POST /node/v0/events`（SNP §10 の非ジョブ通知）を `(node_id, event_id)` で冪等に保存する表。`nodes.auto_approve_pending` はペアリング承認で 1 になり、承認直後の初回 `PUT /node/v0/manifest` だけを自動承認の窓として消費する（§1.5 #1）。どちらも PR-11（manifest 承認）で追加される（migration ファイルは追加分を分けてよい）。

#### 2.3.5 認可・設定・承認（M3 / PR-08・PR-11）

```sql
CREATE TABLE principal_grants (
  principal_id TEXT PRIMARY KEY REFERENCES principals(id),
  version      INTEGER NOT NULL DEFAULT 1,
  etag         TEXT NOT NULL,                           -- '"<version>"'
  rules_json   TEXT NOT NULL,                           -- [{resource, pattern, effect: allow|deny|approve, ...}]
  updated_at   INTEGER NOT NULL,
  updated_by   TEXT
);

CREATE TABLE guardrails (
  id           TEXT PRIMARY KEY,                        -- 'gr_' + ULID
  kind         TEXT NOT NULL CHECK (kind IN ('deny_path','command_rule')),
  scope        TEXT NOT NULL CHECK (scope IN ('global','principal','node')),
  target_id    TEXT,
  pattern      TEXT NOT NULL,
  actions_json TEXT,
  priority     INTEGER NOT NULL DEFAULT 0,
  enabled      INTEGER NOT NULL DEFAULT 1,
  created_at   INTEGER NOT NULL,
  updated_at   INTEGER NOT NULL
);

CREATE TABLE config_docs (
  name       TEXT PRIMARY KEY CHECK (name IN ('guardrails','settings','features','mcp_aliases')),
  version    INTEGER NOT NULL DEFAULT 1,
  etag       TEXT NOT NULL,
  body_json  TEXT NOT NULL,
  updated_at INTEGER NOT NULL,
  updated_by TEXT
);

CREATE TABLE stops (
  id          TEXT PRIMARY KEY,                         -- 'stop_' + ULID
  scope       TEXT NOT NULL CHECK (scope IN ('all','principal','node','group','operation')),
  target_id   TEXT,
  reason      TEXT,
  created_at  INTEGER NOT NULL,
  created_by  TEXT NOT NULL,
  expires_at  INTEGER,
  released_at INTEGER,
  released_by TEXT
);
CREATE INDEX ix_stops_active ON stops(scope, target_id) WHERE released_at IS NULL;

CREATE TABLE approvals (
  id             TEXT PRIMARY KEY,                      -- 'apr_' + ULID
  principal_id   TEXT NOT NULL REFERENCES principals(id),
  kind           TEXT NOT NULL,                         -- command_run / window_input / dev_op / model / other
  node_id        TEXT,
  operation      TEXT,
  request_json   TEXT NOT NULL,
  request_hash   TEXT NOT NULL,                         -- 承認内容ハッシュ（command/cwd/env/node_id/args/operation_hash）
  status         TEXT NOT NULL DEFAULT 'pending'
                   CHECK (status IN ('pending','approved','denied','expired','consumed')),
  created_at     INTEGER NOT NULL,
  expires_at     INTEGER NOT NULL,
  decided_at     INTEGER,
  decided_by     TEXT,
  decision_reason TEXT,
  consumed_at    INTEGER
);
CREATE INDEX ix_approvals_status ON approvals(status, expires_at);

CREATE TABLE guides (
  id             TEXT PRIMARY KEY,                      -- 'gd_' + ULID
  title          TEXT NOT NULL,
  body           TEXT NOT NULL,
  status         TEXT NOT NULL DEFAULT 'approved' CHECK (status IN ('approved','pending')),
  source_node_id TEXT,
  source_doc_id  TEXT,
  created_at     INTEGER NOT NULL,
  updated_at     INTEGER NOT NULL
);

CREATE TABLE guide_proposals (
  id          TEXT PRIMARY KEY,
  guide_id    TEXT,
  proposed_by TEXT NOT NULL,
  payload_json TEXT NOT NULL,
  status      TEXT NOT NULL CHECK (status IN ('pending','accepted','rejected')),
  created_at  INTEGER NOT NULL,
  decided_at  INTEGER,
  decided_by  TEXT
);
```

#### 2.3.6 ジョブ・冪等（M3 / PR-12）

```sql
CREATE TABLE jobs (
  id                     TEXT PRIMARY KEY,              -- 'job_' + ULID
  principal_id           TEXT NOT NULL REFERENCES principals(id),
  node_id                TEXT NOT NULL REFERENCES nodes(node_id),
  target_id              TEXT,
  operation              TEXT NOT NULL,
  operation_hash         TEXT NOT NULL,
  args_json              TEXT NOT NULL,
  args_hash              TEXT NOT NULL,
  timeout_sec            INTEGER NOT NULL,
  ack_within_sec         INTEGER NOT NULL,
  state                  TEXT NOT NULL CHECK (state IN
                           ('queued','delivered','acked','running','succeeded','failed','cancelled','expired','unknown')),
  live                   INTEGER NOT NULL DEFAULT 0,
  fps                    INTEGER CHECK (fps IS NULL OR fps BETWEEN 1 AND 10),
  max_frames             INTEGER,
  exclusive_key          TEXT,
  approval_id            TEXT REFERENCES approvals(id),
  idempotency_key        TEXT,
  result_state           TEXT CHECK (result_state IN ('succeeded','failed','cancelled','unknown')),
  result_json            TEXT,
  error_code             TEXT,
  content_total_bytes    INTEGER NOT NULL DEFAULT 0,
  content_received_bytes INTEGER NOT NULL DEFAULT 0,
  content_sha256         TEXT,
  events_bytes           INTEGER NOT NULL DEFAULT 0,
  event_count            INTEGER NOT NULL DEFAULT 0,
  frame_count            INTEGER NOT NULL DEFAULT 0,
  last_frame_seq         INTEGER,
  created_at             INTEGER NOT NULL,
  delivered_at           INTEGER,
  ack_deadline_at        INTEGER,
  acked_at               INTEGER,
  started_at             INTEGER,
  finished_at            INTEGER,
  lease_expires_at       INTEGER                        -- 30 秒アイドルリース（当該ジョブの events/content/live で延長）
);
CREATE INDEX ix_jobs_node_state ON jobs(node_id, state, created_at);
CREATE INDEX ix_jobs_principal ON jobs(principal_id, created_at);
CREATE INDEX ix_jobs_ack_deadline ON jobs(state, ack_deadline_at);
CREATE INDEX ix_jobs_idem ON jobs(principal_id, idempotency_key) WHERE idempotency_key IS NOT NULL;

CREATE TABLE job_events (
  job_id     TEXT NOT NULL REFERENCES jobs(id) ON DELETE CASCADE,
  seq        INTEGER NOT NULL,
  type       TEXT NOT NULL CHECK (type IN ('output','progress','model_delta','log')),
  stream     TEXT,
  encoding   TEXT NOT NULL CHECK (encoding IN ('utf8','base64')),
  charset    TEXT,
  data       BLOB,
  meta_json  TEXT,
  created_at INTEGER NOT NULL,
  PRIMARY KEY (job_id, seq)
);

CREATE TABLE job_content_chunks (
  job_id      TEXT NOT NULL REFERENCES jobs(id) ON DELETE CASCADE,
  direction   TEXT NOT NULL CHECK (direction IN ('upload','download')),
  chunk_no    INTEGER NOT NULL,
  offset      INTEGER NOT NULL,
  length      INTEGER NOT NULL,
  sha256      TEXT NOT NULL,
  temp_path   TEXT,
  received_at INTEGER NOT NULL,
  PRIMARY KEY (job_id, direction, chunk_no)
);

CREATE TABLE exclusive_locks (
  lock_key        TEXT PRIMARY KEY,                     -- '<group>|<target_id or "">'
  job_id          TEXT NOT NULL REFERENCES jobs(id),
  acquired_at     INTEGER NOT NULL,
  lease_expires_at INTEGER NOT NULL
);

CREATE TABLE job_live_sessions (
  job_id         TEXT PRIMARY KEY REFERENCES jobs(id) ON DELETE CASCADE,
  fps            INTEGER NOT NULL CHECK (fps BETWEEN 1 AND 10),
  max_frames     INTEGER,
  tokens         REAL NOT NULL,                         -- トークンバケット残量（1 秒あたり fps、バースト許容）
  last_refill_at INTEGER NOT NULL,
  frames_sent    INTEGER NOT NULL DEFAULT 0,
  last_frame_at  INTEGER,
  stopped_reason TEXT,
  started_at     INTEGER NOT NULL,
  ended_at       INTEGER
);

CREATE TABLE idempotency_keys (
  principal_id     TEXT NOT NULL REFERENCES principals(id),
  key              TEXT NOT NULL,
  endpoint         TEXT NOT NULL,                       -- 'mcp:file_write' 等
  request_hash     TEXT NOT NULL,                       -- 同一キー＋別引数は SV_REQ401
  response_status  INTEGER,
  response_json_enc BLOB,                               -- 機微でない応答のみ（AES-256-GCM 暗号化保存）
  created_at       INTEGER NOT NULL,
  expires_at       INTEGER NOT NULL,                    -- +24 時間
  PRIMARY KEY (principal_id, key)
);
CREATE INDEX ix_idem_expires ON idempotency_keys(expires_at);
```

冪等の統一（Q6 確定）: job を伴わない MCP 変更系ツール（`mail_send`・`file_write`・`file_edit`・`file_share_create`・`board_post_create` 等）の冪等も、別テーブル `mcp_idempotency` は作らずこの `idempotency_keys` に統合する（`endpoint='mcp:<tool>'`、`key`=`idempotency_key`、応答は `response_json_enc` に AES-256-GCM(KEK) で暗号化保存）。TTL・同一キー＋別引数の `SV_REQ401`・ヒット時の認可再評価・機微応答の非キャッシュは job 系と共通。

ライブ制約: `fps` は `1..10`。Server → 旧 Node（`protocol_minor < 3`）は `min(requested, 10)`、将来 `v0.3.0` で `min(requested, 20)` へ。入力境界の範囲外（`0`, `-1`, 上限超）はクランプせず `400`（`SV_REQ102`／`MC_TOL101`）。`liveHighFPSThreshold` 相当の死にコードは持たない。

#### 2.3.7 仮想 POSIX FS・CAS・共有・アップロード（M3/M4 / PR-13・PR-15）

```sql
CREATE TABLE blobs (
  sha256           TEXT PRIMARY KEY,                    -- hex
  size             INTEGER NOT NULL,
  ref_count        INTEGER NOT NULL DEFAULT 0,
  created_at       INTEGER NOT NULL,
  last_accessed_at INTEGER
);

CREATE TABLE folders (
  path       TEXT PRIMARY KEY,                          -- '/server/docs'
  owner_id   TEXT NOT NULL,
  created_at INTEGER NOT NULL,
  deleted_at INTEGER
);

CREATE TABLE files (
  id          TEXT PRIMARY KEY,                         -- 'file_' + ULID（logical_id と同値）
  logical_id  TEXT NOT NULL,
  version     INTEGER NOT NULL,
  is_latest   INTEGER NOT NULL DEFAULT 1,
  folder_path TEXT NOT NULL,
  name        TEXT NOT NULL,
  blob_sha256 TEXT NOT NULL REFERENCES blobs(sha256),
  size        INTEGER NOT NULL,
  mime_type   TEXT NOT NULL,
  line_count  INTEGER,
  owner_id    TEXT NOT NULL,
  created_at  INTEGER NOT NULL,
  updated_at  INTEGER NOT NULL,
  deleted_at  INTEGER,
  UNIQUE (logical_id, version)
);
CREATE UNIQUE INDEX ux_files_latest_name ON files(folder_path, name) WHERE is_latest = 1 AND deleted_at IS NULL;
CREATE INDEX ix_files_blob ON files(blob_sha256);

CREATE TABLE share_links (
  id                TEXT PRIMARY KEY,                   -- 'shr_' + ULID
  token_hash        TEXT NOT NULL UNIQUE,               -- SHA-256(token) hex
  file_id           TEXT NOT NULL REFERENCES files(id),
  max_hits          INTEGER NOT NULL DEFAULT 3,
  hits              INTEGER NOT NULL DEFAULT 0,
  max_total_bytes   INTEGER NOT NULL,                   -- file_size × max_hits
  transferred_bytes INTEGER NOT NULL DEFAULT 0,
  expires_at        INTEGER,
  revoked_at        INTEGER,
  created_by        TEXT NOT NULL,
  created_at        INTEGER NOT NULL,
  last_hit_at       INTEGER
);

CREATE TABLE share_hit_windows (
  token_hash    TEXT NOT NULL,
  ip_hash       TEXT NOT NULL,
  ua_hash       TEXT NOT NULL,
  window_start  INTEGER NOT NULL,                       -- floor(unix/30)*30
  hit_consumed  INTEGER NOT NULL DEFAULT 0,             -- 0→1 の遷移時に hits+1（30 秒窓＝1 ヒット）
  updated_at    INTEGER NOT NULL,
  PRIMARY KEY (token_hash, ip_hash, ua_hash, window_start)
) WITHOUT ROWID;

CREATE TABLE uploads (
  id             TEXT PRIMARY KEY,                      -- 'upl_' + ULID
  principal_id   TEXT NOT NULL,
  declared_size  INTEGER NOT NULL,
  sha256         TEXT,
  received_bytes INTEGER NOT NULL DEFAULT 0,
  next_part      INTEGER NOT NULL DEFAULT 1,
  status         TEXT NOT NULL CHECK (status IN ('open','completed','aborted','expired')),
  reserved_bytes INTEGER NOT NULL,                      -- declared_size（クォータ予約）
  created_at     INTEGER NOT NULL,
  updated_at     INTEGER NOT NULL,
  expires_at     INTEGER NOT NULL
);

CREATE TABLE upload_parts (
  upload_id   TEXT NOT NULL REFERENCES uploads(id) ON DELETE CASCADE,
  part_no     INTEGER NOT NULL,
  offset      INTEGER NOT NULL,
  size        INTEGER NOT NULL,
  sha256      TEXT NOT NULL,
  temp_path   TEXT NOT NULL,
  received_at INTEGER NOT NULL,
  PRIMARY KEY (upload_id, part_no)
);
```

クォータ: 使用量 = `COALESCE(SUM(blobs.size),0) + COALESCE(SUM(uploads.reserved_bytes WHERE status='open'),0)` ≤ `settings.limits.storage_max_bytes`。超過は `507 SV_FIL501`（Node 透過時は `NP_DAT605`）。最新版は自動削除しない。`/f/` 2 層カウントのトランザクション: ①`BEGIN IMMEDIATE` ②`share_hit_windows` に当該 30 秒窓の行を `INSERT OR IGNORE` → `hit_consumed` が 0 なら 1 にして `share_links.hits+1`（`hits < max_hits` を条件に）③バイトは `transferred_bytes + seg_len <= max_total_bytes` を条件付き UPDATE ④`HEAD`/`304`/`416`/エラーは非カウント。`X-Forwarded-For` は信頼プロキシ CIDR のときのみ採用。スクリーンショット領域 `/server/screenshots/<node_id>/...` は専用クォータ＋LRU（通常クォータと別枠）。

#### 2.3.8 Board・メール・添付（M4 / PR-14）

```sql
CREATE TABLE board_schema (
  id                       INTEGER PRIMARY KEY CHECK (id = 1),
  schema_name              TEXT NOT NULL DEFAULT 'suzumemcp.board/1',
  schema_version           TEXT NOT NULL,               -- 日付文字列 'YYYY-MM-DD'
  previous_schema_version  TEXT,
  updated_at               INTEGER NOT NULL
);

CREATE TABLE board_threads (
  id         TEXT PRIMARY KEY,                          -- 'thr_' + ULID
  title      TEXT NOT NULL,
  created_by TEXT NOT NULL,
  pinned_at  INTEGER,
  created_at INTEGER NOT NULL,
  updated_at INTEGER NOT NULL,
  deleted_at INTEGER
);

CREATE TABLE board_posts (
  id         TEXT PRIMARY KEY,                          -- 'post_' + ULID
  thread_id  TEXT NOT NULL REFERENCES board_threads(id),
  author_id  TEXT NOT NULL,
  body       TEXT NOT NULL,
  created_at INTEGER NOT NULL,
  updated_at INTEGER,
  deleted_at INTEGER
);
CREATE INDEX ix_posts_thread ON board_posts(thread_id, created_at);

CREATE TABLE mail_messages (
  id            TEXT PRIMARY KEY,                       -- 'mail_' + ULID
  from_principal TEXT NOT NULL,
  to_principals TEXT NOT NULL,                          -- JSON array
  subject       TEXT NOT NULL,
  body          TEXT NOT NULL,
  urgency       TEXT NOT NULL DEFAULT 'normal' CHECK (urgency IN ('low','normal','high','urgent')),
  notify_json   TEXT,
  refs_json     TEXT,
  thread_id     TEXT,
  created_at    INTEGER NOT NULL,
  deleted_at    INTEGER
);
CREATE INDEX ix_mail_created ON mail_messages(created_at);

CREATE TABLE attachments (
  id          TEXT PRIMARY KEY,                         -- 'att_' + ULID
  owner_id    TEXT NOT NULL,
  blob_sha256 TEXT NOT NULL REFERENCES blobs(sha256),
  filename    TEXT NOT NULL,
  mime_type   TEXT NOT NULL,
  size        INTEGER NOT NULL,
  message_id  TEXT REFERENCES mail_messages(id),
  post_id     TEXT REFERENCES board_posts(id),
  created_at  INTEGER NOT NULL,
  deleted_at  INTEGER
);
```

Board の読み手は AI と AI が作ったフックコードのみ。メール添付の例外閲覧ファイルは `/dav/` に非露出。

#### 2.3.9 イベント（M4 / PR-14）

```sql
CREATE TABLE stream_state (
  id               INTEGER PRIMARY KEY CHECK (id = 1),
  stream_epoch     TEXT NOT NULL,                       -- 'ep_' + ULID（保持窓切れでローテート）
  min_retained_seq INTEGER NOT NULL DEFAULT 0,
  last_seq         INTEGER NOT NULL DEFAULT 0,
  updated_at       INTEGER NOT NULL
);

CREATE TABLE events (
  seq             INTEGER PRIMARY KEY,                  -- 単一ライターが Tx 内で last_seq+1 を払い出す
  stream_epoch    TEXT NOT NULL,
  type            TEXT NOT NULL CHECK (type IN
                    ('mail.received','board.updated','approval.resolved','job.finished','schema.changed')),
  visibility_json TEXT,                                 -- 例 {"all":true} / {"principals":["ai_..."]} / {"board":true}
  payload_json    TEXT NOT NULL,
  created_at      INTEGER NOT NULL
);
CREATE INDEX ix_events_type ON events(type, seq);

CREATE TABLE event_cursors (
  principal_id TEXT PRIMARY KEY,
  last_seq     INTEGER NOT NULL DEFAULT 0,
  stream_epoch TEXT
);

CREATE TABLE rate_counters (
  bucket       TEXT NOT NULL,
  window_start INTEGER NOT NULL,
  count        INTEGER NOT NULL DEFAULT 0,
  PRIMARY KEY (bucket, window_start)
) WITHOUT ROWID;
```

並行書込時の欠番防止は「単一ライター／トランザクション内 `seq` 払い出し」を実装規約とする。保持窓（件数・日数の既定は `settings.events_retention`）を超えた古い行は削除し `min_retained_seq` を上げる。クライアントの `after < min_retained_seq` または `stream_epoch` 不一致は `resync_required: true`。`type` の CHECK は `互換性ルール`（追加は互換）に合わせ、将来のイベント種追加時は migration で CHECK を更新する。

### 2.4 TTL・掃除方針（定期ジョブ、既定 60 秒間隔）

| テーブル | 期限・掃除 | 掃除の条件 |
| --- | --- | --- |
| `oauth_authorize_requests` | TTL 600 秒 | `expires_at < now` → `status='expired'`（監査用に 24h 保持後 DELETE） |
| `oauth_clients`（pending） | 24 時間 | `registration_status='pending_approval' AND expires_at < now` → DELETE |
| `oauth_clients`（承認済み DCR 未使用） | 30 日（`oauth_dcr_unused_ttl_sec` 既定 `2592000`） | `registration_method='dcr' AND registration_status='approved' AND last_used_at IS NULL AND approved_at + oauth_dcr_unused_ttl_sec < now` → DELETE（`/token` 成功で `last_used_at` 更新） |
| `oauth_auth_codes` | 短命（既定 60 秒） | `expires_at + 600 < now` → DELETE |
| `tokens` / `token_families` | AT/RT 期限・絶対上限 | 期限切れ・失効は 30 日保持後 DELETE（監査は `audit_logs`） |
| `nonces` / `dpop_nonces` | 180 秒窓 / 短命 | `expires_at < now` → DELETE |
| `console_sessions` / `console_challenges` / `reauth_tokens` | idle/max / 短命 | 期限切れは 7 日保持後 DELETE |
| `auth_failures` / `rate_counters` | 窓・バックオフ | 窓超過・最終更新 24h 前 → DELETE（ロックは時刻で自動解除） |
| `node_pairings` | 600 秒 | 期限切れは 24h 後 DELETE |
| `jobs`・`job_events`・`job_content_chunks`・`job_live_sessions` | 終了後 7 日（設定可） | 終了ジョブと従属行を削除。未終了はリース失効で `unknown` |
| `exclusive_locks` | リース失効 | `lease_expires_at < now` → 削除＋当該ジョブ `unknown` |
| `idempotency_keys` | 24 時間 | `expires_at < now` → DELETE |
| `share_hit_windows` | 30 秒窓 | `window_start < now - 60` → DELETE |
| `uploads` / `upload_parts` | 24 時間（設定可） | `expires_at < now AND status='open'` → `expired`＋一時ファイル削除 |
| `events` | 保持件数／日数 | `seq <= last_seq - retention` → DELETE＋`min_retained_seq` 更新 |
| `audit_logs` | 無期限（追記専用） | API からの削除なし。外部退避のみ |

### 2.5 暗号化・ハッシュ対象カラム一覧

| テーブル.カラム | 保護方式 | 備考 |
| --- | --- | --- |
| `server_keys.private_key_enc` | AES-256-GCM(KEK) | AAD に `purpose|key_id|kek_version`。復号不能は起動中止 |
| `server_secrets.value_enc` / `totp_credentials.secret_enc` | AES-256-GCM(KEK) | AAD に表名・行キー |
| `idempotency_keys.response_json_enc` | AES-256-GCM(KEK) | 機微応答は保存しない |
| `tokens.token_hash` | SHA-256 | Opaque 256 bit トークン。平文非保存 |
| `oauth_clients.client_secret_hash` | SHA-256 | 事前登録 secret |
| `oauth_auth_codes.code_hash` | SHA-256 | 認可コード |
| `oauth_authorize_requests.code_hmac` | HMAC-SHA-256(`oauth_code_hmac`) | 8 桁コード（低エントロピーなので HMAC） |
| `oauth_authorize_requests.wait_cookie_hash` | SHA-256 | `suzume_oauth_wait` |
| `console_sessions.session_hash` / `console_challenges.challenge_hash` / `reauth_tokens.token_hash` | SHA-256 | |
| `share_links.token_hash` | SHA-256 | |
| `nonces.nonce_hash` / `dpop_nonces.nonce_hash` | SHA-256 | |
| `*.ip_hash` / `*.ua_hash` | HMAC-SHA-256(`ip_hash_salt`) | 個人特定を避ける持ち出し用ハッシュ |

---

## 3. M1〜M4 詳細タスク & PR 分割（PR-01〜PR-16）

依存の要約: `PR-01 → PR-02 → PR-03 → PR-04 → PR-05 → PR-06 → PR-07 → PR-08 → PR-09 → PR-10 → PR-11 → PR-12 → PR-13 → PR-14 → PR-15 → PR-16`（直列。並行化は「先行 PR のコア API がマージ済み」の範囲で可）。

### M1 — 基盤（PR-01〜PR-05）

#### PR-01: Go 骨格・CI・依存ルール検査

- **ブランチ**: `feat/m1-01-skeleton-ci`
- **タイトル案**: `chore: bootstrap Go module, layout, CI (vet/test -race/build) and dependency rules`
- **依存**: なし
- **含めるもの**:
  - `go.mod`（`module github.com/SuzumeMCP/server`, `go 1.27`）、`go.sum`（空でもコミット）
  - `cmd/suzumemcp/main.go`（`serve`/`migrate`/`init`/`version`/`doctor` の骨格。`version` は ldflags の version/commit を出す）
  - `internal/platform`（Clock インタフェース＋Fake、CSPRNG、プレフィックス ULID、予約語リスト、`slog`、IP/UA ハッシュの置き場）
  - 空パッケージの置き場（`internal/...` ディレクトリ、`doc.go` のみ）
  - `.github/workflows/ci.yml`: `go vet ./...`、`go test -race ./...`、`CGO_ENABLED=0 go build ./...`（linux/amd64・linux/arm64・windows/amd64 参考）、`gofmt -l` チェック（`actions/setup-go` は `go-version: '1.27'`）
  - `scripts/check-arch.sh`（`go list -f '{{.ImportPath}} {{join .Imports " "}}' ./...` で層間ルール・SQL 置き場ルール・`net/http` in core 禁止を検査）＋ `internal/arch/arch_test.go` から呼ぶ
  - `.golangci.yml`（任意。導入するなら errcheck/staticcheck のみ）
- **含めないもの**: 業務ロジック、DB、HTTP ハンドラ（404 のみ）、docs の変更
- **受け入れ条件**:
  - [ ] `go build ./...`（CGO_ENABLED=0）・`go vet ./...`・`go test -race ./...` が成功し CI が緑
  - [ ] `suzumemcp version` が `name=SuzumeMCP version=… commit=… go=go1.27.x` を出力
  - [ ] `scripts/check-arch.sh` が現状の空リポで PASS し、わざと違反 import を入れたフィクスチャで FAIL する
  - [ ] `internal/platform` の単体テスト: トークン長 32 バイト・8 桁コードが `00000000`〜`99999999` に一様に収まる・ID のプレフィックスと予約語拒否・Fake Clock
  - [ ] `go.sum` が存在し `go mod tidy` 後も差分なし

#### PR-02: 設定ローダ＋`experimental.enabled` 2 段階ゲート

- **ブランチ**: `feat/m1-02-config-gate`
- **タイトル案**: `feat(config): strict config loader and two-stage experimental feature gate`
- **依存**: PR-01
- **含めるもの**:
  - `internal/config`: `config.toml`（TOML をパースする最小実装または採用ライブラリ。キーは明示定義のみ、未知キーは `CO_CFG101`）、環境変数 `SUZUMEMCP_*`、フラグ > 環境変数 > ファイル > 既定の優先順、値検証（範囲・enum）
  - 設定キー（正本の `profile-schema` の `config_key` と一致）: `experimental.enabled`、`oauth.dcr_mode`（既定 `disabled`）、`oauth.dcr_pending_ttl_sec`（86400）、`oauth.cimd_enabled`（true）、`oauth.access_token_ttl_sec`（3600）、`oauth.auth_code_ttl_sec`（60）、`oauth.code_ttl_sec`（600）、`console.access_token_ttl_sec`（600, 300..900）、`console.session_idle_ttl_sec`（43200）、`console.session_max_ttl_sec`（86400, ≤604800）、`console.reauth_ttl_sec`（300, 60..300）、`console.mfa`（webauthn）、`console.allowed_origins`、`mcp.static_bearer_enabled`（true）、`mcp.ai_tools_enabled`（false）、`api.events_long_poll_sec`（30, max 60）、`api.uploads_enabled`（true）、`files.share_enabled`、`files.webdav_enabled`、`limits.storage_max_bytes`、`limits.content_max_bytes`（1073741824）、`limits.chunk_max_bytes`（8388608）、`pre_signature_body_max_bytes`（65536）、`public_url`、`trusted_proxies[]`、`data_dir`、`master_key_path`、`[server]` セクションの `listen`（既定 `"127.0.0.1:8080"`・ループバック待ち受け）、`tls_cert`、`tls_key`（`tls_cert`/`tls_key` を省略した場合はリバプロ終端前提の平文待ち受け。`/dav/` の HTTPS 判定は直接 TLS または `trusted_proxies` からの `X-Forwarded-Proto: https` による）、`oauth_dcr_unused_ttl_sec`（2592000 = 30 日）
  - **2 段階ゲート API**: `FeatureView.IsEnabled(key)`。`experimental.enabled=false` のとき、個別トグル（`experimental_features{}`）が全て false に強制される（個別値は保存するが実効 false）。マスター ON のときだけ個別トグルを 1 つずつ有効化可能。`dev.*` op と実験的 Profile/feature の判定は全てこの 1 か所
  - `public_url` の正規化（`https://host`、末尾スラッシュなし）と `trusted_proxies` CIDR 検証
- **含めないもの**: DB 永続化（設定ファイル＋`config_docs` に置く実行時 docs は PR-03 以降）、HTTP ルーティング
- **受け入れ条件**:
  - [ ] 未知キー・型違い・範囲外は `CO_CFG101`（HTTP では 400）で起動失敗し、失敗時に秘密値をログへ出さない
  - [ ] マスター OFF: `experimental.features.foo=true` を書いても実効 false（テスト）
  - [ ] マスター ON: 個別 ON のみ実効 true（テスト）
  - [ ] 環境変数・フラグの優先順テスト
  - [ ] `trusted_proxies` 未設定時は `X-Forwarded-For` を一切信頼しない
  - [ ] `[server] listen` の既定は `127.0.0.1:8080`、`tls_cert`/`tls_key` 省略時は平文待ち受けとして検証される

#### PR-03: SQLite ストア・migration 基盤・鍵保管（KEK ラップ）

- **ブランチ**: `feat/m1-03-store-migrations-keys`
- **タイトル案**: `feat(store): SQLite WAL store, embedded migrations, encrypted key storage`
- **依存**: PR-02
- **含めるもの**:
  - `internal/store`: `Open(data_dir, opts)`（WAL/PRAGMA/書き込み 1 接続＋読み取りプール）、`WithTx`、`WithImmediateTx`、制約違反→ドメインエラー変換
  - migration ランナー（embed・`schema_migrations`・checksum 照合・適用前バックアップ・前方のみ）
  - `0001_init.sql`: §2.3.1（`server_keys`・`revoked_key_ids`・`server_secrets`）＋ `schema_migrations`・`server_state`・`audit_logs`（トリガ含む）・`config_docs`（空）・`principals`（骨格）
  - `internal/crypto`: KEK 読込（ファイル 0600 または systemd credential）、AES-256-GCM ラップ/アンラップ（AAD 束縛）、`server_keys` の作成/読込 API、`suzumemcp init`（初回鍵生成の明示コマンド。初期 3 鍵 `snp_server_ed25519`・`snp_server_p256`・`e2ee_p256` を 1 回だけ生成し監査 `server.key.created` を 3 件記録）と `serve` の起動時検証（復号不能・欠落で中止。生成しない）
  - `cmd/suzumemcp`: `migrate` サブコマンド、`init` サブコマンド、`serve` は起動時に migrate＋鍵検証してから listen
  - `internal/audit`: 追記専用書き込み API（redaction ヘルパ）
- **含めないもの**: OAuth/Console/Node のドメインテーブル（各 PR の migration で追加）
- **受け入れ条件**:
  - [ ] 空 DB → 最新、直前 fixture → 最新、途中失敗ロールバック、checksum 改ざん拒否のテスト
  - [ ] `audit_logs` の UPDATE/DELETE が SQLite に拒否される
  - [ ] `suzumemcp init` で初期 3 鍵（`snp_server_ed25519`・`snp_server_p256`・`e2ee_p256`）と `server_secrets` が 1 回だけ生成され、監査 `server.key.created` が 3 件記録される。再実行しても既存行は変わらずエラー
  - [ ] `serve` は鍵が欠落していれば起動拒否し、起動時に鍵を生成しない（`snp_server_keys` テーブルは持たない）
  - [ ] `private_key_enc` を 1 バイト改ざんした DB で `serve` が非ゼロ終了（黙って再生成しない）
  - [ ] 再起動を 3 回しても `key_id` が不変
  - [ ] 並行書き込みテストで `SQLITE_BUSY` がタイムアウト内に解消

#### PR-04: 146 エラーコード単一ソース埋め込み＋公開 JSON 生成

- **ブランチ**: `feat/m1-04-error-catalog`
- **タイトル案**: `feat(errors): single-source 146-code catalog, typed errors, public JSON generator`
- **依存**: PR-01, PR-03
- **含めるもの**:
  - `internal/errors/catalog.json`（**単一ソース**）: 146 件すべて（`code,name,layer,http_status,retryable,scope?,description_en,description_ja,namespace`）。内訳 NP 55 / SV 58 / MC 8 / CO 14 / AP 5 / BO 6。`NP` 55 件は SNP `v0.2.0` `errors.json` と code/name/scope/http_status/retryable が全件一致
  - `go generate` 生成器 `internal/errors/gen`: `/errors/np.json`・`/errors/sv.json`・`/profiles/{mcp,console,api,board}/errors.json` を生成し `internal/errors/public/` に embed（`code_format`・件数・`name`・`description_en`・`description_ja`、UI 文言 `message` は持たない）
  - 型付き `errors.Error`（`{code,name,layer,http_status,retryable,detail?,location?}`、JSON タグ）。`New(code)`・`WithDetail`・`WithLocation`
  - HTTP 書き出し（ステータス・`WWW-Authenticate`：401 欠落は `error` なし／不正・期限切れは `error="invalid_token"`／403 scope 不足は `error="insufficient_scope", scope=...`。いずれも `resource_metadata="https://<host>/.well-known/oauth-protected-resource/<profile>"` 必須）
  - JSON-RPC 対応表（`MC_PRO101→-32022`、`MC_PRO102→-32020`、`MC_PRO103→-32021`、`MC_TOL301/MC_TOL101→-32602`、`MC_PRO301` は Legacy 専用）と `result.isError` 正規化ヘルパの土台
  - `NP_AUT205` の `layer` 優先順位（`disabled→stop→sign→guardrail→grant`、`approval` 不使用）ヘルパ
- **含めないもの**: 実際のエラー生成箇所（各 PR）、エンドポイント実装（公開 JSON の配信は PR-05）
- **受け入れ条件**:
  - [ ] 件数アサーション: NP=55, SV=58, MC=8, CO=14, AP=5, BO=6, total=146、重複 0、形式 `^[A-Z]{2}_[A-Z]{3}[0-9]{3}$`（NP/SV 含め全件）
  - [ ] 百の位ルール検証: SV/MC/CO/AP/BO の全 91 件で百の位と HTTP ステータスが一致（`1xx` 400/415・`2xx` 401/403/423/302・`3xx` 404/405/410・`4xx` 409/412・`5xx` 413/429/507・`9xx` 500/501/503/504）、予約帯 `6xx〜8xx` は 0 件、`SV_REQ402`（`PRECONDITION_FAILED` / `protocol` / 412 / `retryable: false`）が存在
  - [ ] 全コードが現行形式（`^[A-Z]{2}_[A-Z]{3}[0-9]{3}$`、NP/SV を含む全件）に一致し、カタログ外のコードが 0 件
  - [ ] `layer` が 10 値のいずれか・全件に付与（NP は §正本の表と一致）
  - [ ] `go generate ./...` が冪等（再実行で差分なし）、生成物の golden テスト
  - [ ] 汎用 412（`If-Match` / ETag 不一致）は `SV_REQ402` を使う（正本に無いコードは作らない）
  - [ ] `WWW-Authenticate` の 3 パターンの単体テスト

#### PR-05: Discovery・Profile マニフェスト・`/api/v0/meta`・Deprecation/Sunset・共通パイプライン

- **ブランチ**: `feat/m1-05-discovery-meta-lifecycle`
- **タイトル案**: `feat(discovery): well-known index, profile manifests, /api/v0/meta, Deprecation/Sunset middleware`
- **依存**: PR-04
- **含めるもの**:
  - `internal/httpapi`: ルータ（`http.ServeMux`、静的パス優先）・ミドルウェア連鎖（§1.6 の 1〜7）・HTTP エラー応答・Deprecation/Sunset ミドルウェア
  - `entry/discovery`:
    - `GET /.well-known/suzume-mcp`（索引のみ。`schema: suzumemcp.well-known/0.1`、`index_only: true`、`server`（name/version/experimental/lifecycle/token_format/errors）、`profiles[4]`（`enabled` は 2 段階ゲート反映））
    - `GET /profiles/{id}/profile.json`（`id` は `mcp|console|api|board` のみ。正本 `profile-schema-draft.json` の `profile_manifests` と同形）
    - `GET /profiles/{id}/errors.json`、`GET /errors/sv.json`、`GET /errors/np.json`
    - `GET /.well-known/oauth-protected-resource`・`.../mcp`・`.../api`・`.../board`、`GET /.well-known/oauth-authorization-server`（RFC 8414、`issuer`・各エンドポイント URL・PKCE `S256`・DPoP `ES256`・**`"client_id_metadata_document_supported": true`**）
    - `GET /.well-known/suzume-node`（静的部。`signed_bundle` の検証・`disabled[]` は M3 PR-10 で接続）
    - `GET /api/v0/meta`（§4.1 の確定 JSON。`features` は実行時 `FeatureView` を反映）
  - Profile ライフサイクル: `status` が `deprecated` かつ `deprecated_at <= now` なら、その Profile 配下の全レスポンスに `Deprecation: @<unix秒>` と `Sunset: <IMF-fixdate>`（`sunset_at` 設定時のみ）。`sunset_at <= now` は全リクエストに `410 SV_REQ303`＋同ヘッダ
  - セキュリティヘッダ既定（`Cache-Control: no-store` 等、プロファイル別）
- **含めないもの**: OAuth の実処理（PR-06）、Node 認証（PR-10）
- **受け入れ条件**:
  - [ ] `/.well-known/suzume-mcp` が索引のみで正本 URL を返す。JWKS エンドポイントは存在しない（404 `SV_REQ301`）
  - [ ] 4 Profile の `profile.json` が golden 一致（`mandatory: true`、`status: recommended`、`errors.count`、`supported_snp`）
  - [ ] `/api/v0/meta` が public で 200、`api_version`・`features` が §4.1 の形、`experimental.enabled=false` を反映
  - [ ] `/.well-known/oauth-authorization-server` に `"client_id_metadata_document_supported": true` が含まれる
  - [ ] テスト用に `status: deprecated` へ差し替えると全レスポンスに `Deprecation`/`Sunset` が付き、`sunset_at` 超過後は `410 SV_REQ303`＋同ヘッダ
  - [ ] 未知の Profile id は `SV_REQ301` 404、未知ルートは `SV_REQ301`
  - [ ] 署名前ボディ上限ミドルウェアの単体テスト（上限超過は `SV_REQ501`/`NP_TRN103` へ振り分け）

### M2 — OAuth・Console 認証・ローカル CLI（PR-06〜PR-09）

#### PR-06: Opaque OAuth コア（`/register` `/authorize` `/authorize/status` `/token` `/revoke`）

- **ブランチ**: `feat/m2-06-oauth-core`
- **タイトル案**: `feat(oauth): opaque OAuth 2.0 endpoints, PKCE S256, DCR/CIMD, audience separation`
- **依存**: PR-05
- **含めるもの**:
  - migration `0002_oauth.sql`: §2.3.2 の全テーブル（`oauth_clients`・`oauth_authorize_requests`・`oauth_auth_codes`・`token_families`・`tokens`・`nonces`・`dpop_nonces`・`auth_failures`・`cimd_cache`）
  - `internal/oauth` ドメイン:
    - クライアント: 事前登録（Console 経由で発行）、DCR `/register`（**MCP `2026-07-28` で非推奨（互換用）。推奨は CIMD**。`dcr_mode`: `disabled`（既定・`403 SV_OAU203`）/`approval_required`（`201`＋`registration_status: "pending_approval"`）/`open`/`initial_access_token`）、CIMD（**推奨**。HTTPS 必須・接続直前 IP 検証・リダイレクト拒否・サイズ/タイムアウト上限・Content-Type 検証）
    - **DCR/CIMD の console audience 禁止（3 分岐で一意）**: ① DCR 登録（`/register`）で `console` の `resource` / `scope` を要求 → `400 SV_OAU106`（JSON 応答）、② CIMD 文書を取得・検証時（`/authorize` の `client_id` URL 解決時）に文書内に `console` 系 scope がある → `400 SV_OAU109`（JSON 応答、リダイレクト禁止）、③ `/authorize` で DCR / CIMD が `resource=console` を要求 → `400 SV_OAU106`（`/authorize` の `resource=console` を JSON 直応答 `400 SV_OAU106` とするのは、RFC 6749 §4.1.2.1 が検証済み `redirect_uri` へのエラーリダイレクトを原則とするのに対し、本仕様では認可コード発行前の禁止リソース要求（境界違反）として扱い、`redirect_uri` へのエラー送出を避ける意図的な設計であるため）。`aud=console` は事前登録の信頼済み Console クライアントのみ
    - `/authorize`: `response_type=code`、`redirect_uri` 完全一致（不一致は `400 SV_OAU104`、リダイレクト禁止）、PKCE `S256` 必須（`plain` は `SV_OAU102`）、`resource`（RFC 8707）正規化、未承認 DCR は `403 SV_OAU203`。**8 桁コード（0-9・CSPRNG・一様・HMAC-SHA-256 保存・TTL 600 秒・単回・1:1 バインド）だけを表示して待機**。待機 Cookie `suzume_oauth_wait`（`HttpOnly; Secure; SameSite=Lax; Path=/authorize; Max-Age=600`、DB は SHA-256）発行。ヘッダ `frame-ancestors 'none'`、`Referrer-Policy: no-referrer`
    - `/authorize/status?request_id=...`: 待機 Cookie 一致時のみ `pending|approved|denied|expired` を返す（不一致・欠落は `404 SV_OAU301`）。`approved` は `Location` を 1 回だけ配信、配信後 Cookie 無効化
    - `/token`: `authorization_code`（PKCE 照合、認可コード単回）／`refresh_token`（**ローテーション必須・`used_at` 再提示は 0 秒グレースで family 全体即失効＋`SV_OAU101`（`invalid_grant`）**・絶対上限 `absolute_expires_at`）／クライアント認証（`client_secret_basic`/`post`/`none`）。Opaque AT/RT（CSPRNG 256 bit・ハッシュ保存）、`audience` は `resource` から決定、`cnf_jkt` は DPoP 時のみ。DPoP 検証（`typ: dpop+jwt`・`htm`・`htu`・`jti` リプレイ・`iat±60秒`・`ath` 定数時間・`DPoP-Nonce` は `401 SV_OAU208`＋`DPoP-Nonce`・`ES256` のみ、`d` 混入拒否）
    - `/revoke`（RFC 7009）: AT/RT 失効、RT は family 失効
    - `entry/oauth`: ルート実装と RFC 9207 `iss` 付与（`iss` は `public_url`）、エラーは RFC 6749 の `error` フィールド＋補助 `code`
    - 静的 Bearer（`aud=mcp`）検証は `mcp.static_bearer_enabled=false` で `SV_AUT204`
    - `ratelimit`: `/register`・`/token`・`/authorize` のレート制限、`auth_failures` の宣言のみ（ロック制御の完成は PR-08）
- **含めないもの**: 8 桁コードの `lookup`/`decide` Console API（PR-08）、Console ログイン（PR-07）、MCP ツール（PR-16）
- **受け入れ条件**:
  - [ ] `dcr_mode` 4 値の挙動テスト（`disabled` 拒否、`approval_required` の `201`＋pending＋`/authorize` 403 `SV_OAU203`、`open`、`initial_access_token`）
  - [ ] console audience 拒否の 3 分岐: DCR 登録（`/register`）の `console` 要求 → `400 SV_OAU106`（JSON 応答）／CIMD 文書取得・検証時（`/authorize` の `client_id` URL 解決時）の `console` 系 scope → `400 SV_OAU109`（JSON 応答、リダイレクト禁止）／`/authorize` の DCR / CIMD `resource=console` 要求 → `400 SV_OAU106`（`/authorize` の `resource=console` を JSON 直応答 `400 SV_OAU106` とするのは、RFC 6749 §4.1.2.1 が検証済み `redirect_uri` へのエラーリダイレクトを原則とするのに対し、本仕様では認可コード発行前の禁止リソース要求（境界違反）として扱い、`redirect_uri` へのエラー送出を避ける意図的な設計であるため）
  - [ ] `GET /.well-known/oauth-authorization-server` に `"client_id_metadata_document_supported": true` が含まれる
  - [ ] PKCE `plain` 拒否、`redirect_uri` 不一致でリダイレクトしない
  - [ ] `/authorize` HTML に 8 桁コードが 1 回だけ表示され、ログ・URL に残らない
  - [ ] `/authorize/status` が Cookie 不一致で `404 SV_OAU301`、配信は 1 回限り
  - [ ] RT 再利用→同一 family の AT が即 401、`SV_OAU101`。RT のスライディング延長なし（絶対上限で失効）
  - [ ] `aud` 分離: `aud=mcp` の AT で `/api/v0` へ行くと `SV_AUT202`（PR-14 でテスト有効化。ここでは検証関数単体テスト）
  - [ ] DPoP: `ath` 不一致・`jti` 再利用・時刻ずれ・`none`/`HS256` 拒否・`d` 混入拒否・nonce 要求

#### PR-07: 完全パスワードレス Console 認証＋セッション＋`reauth`

- **ブランチ**: `feat/m2-07-console-auth`
- **タイトル案**: `feat(console-auth): passwordless WebAuthn/TOTP, P-256 device keys (DPoP/RFC 9421), sessions and reauth`
- **依存**: PR-06
- **含めるもの**:
  - migration `0003_console_auth.sql`: `webauthn_credentials`・`totp_credentials`・`device_keys`・`console_sessions`・`console_challenges`・`reauth_tokens`（§2.3.3）＋ `principals` の不足列があれば ALTER（`principal_grants` は PR-11 の 0005 で作成）
  - `internal/consoleauth`:
    - WebAuthn（`go-webauthn/webauthn`、`userVerification: "required"`、チャレンジ単発・期限）
    - TOTP（RFC 6238・SHA-1/6 桁/30 秒・±1 step・`secret_enc` 暗号化・`used_totp_step` でリプレイ拒否）
    - 端末鍵 P-256 のみ: DPoP `ES256` と RFC 9421 `ecdsa-p256-sha256`（`tag: "suzume-console"`、必須: `@method`,`@authority`,`@path`,`@query`(存在時),`content-digest`(ボディ有時),`created`±60s,`nonce`≥16B 単発,`keyid`,`alg`。raw `r‖s` 64B、DER 禁止）
    - `/console/v0/auth/login`（WebAuthn 優先、TOTP フォールバック、端末鍵）、`/auth/logout`、`/auth/reauth`、`/auth/me`
    - セッション: `__Host-suzume_session`（`HttpOnly; Secure; SameSite=Strict; Path=/`）、CSRF トークン＋`Origin`/`Sec-Fetch-Site` 検証、UA ハッシュ＋初回 IP の変化で再認証、idle 12h / max 24h、`console.allowed_origins` は別オリジン時のみ
    - `reauth`: `POST /console/v0/auth/reauth` → `reauth_token`（CSPRNG 256 bit・ハッシュ保存・`Cache-Control: no-store`）。ミドルウェア `RequireReauth(scope, targetID)` が単発消費（`oauth.decide`/`keys.manage`/`stops.release`/`admin.credential.manage`、`target_id` 一致必須）と同一 scope 300 秒再利用を判定、失敗は `403 CO_AUT202`
    - 最後の資格情報・最後の MFA 要素の削除/停止を `409 CO_RES402` で拒否
    - ロックアウト: `(principal_id, IP)` 段階バックオフ（5 回→60 秒→倍増→上限 15 分→自動解除、`Retry-After`）
  - `entry/console` の基盤: 認証ミドルウェア、`/console/v0/auth/*`、404/405 の共通処理
  - `internal/principals` の最小（Console 管理者の principal）
- **含めないもの**: OAuth 管理 API（PR-08）、Node/Console 全管理リソースの CRUD（各 MS）
- **受け入れ条件**:
  - [ ] パスワード認証 API が存在しない（パスワード設定 API も無い）
  - [ ] WebAuthn ログイン・TOTP ログイン・端末鍵 DPoP・端末鍵 RFC 9421 の 4 経路が成功し、失敗は `CO_AUT204`/`CO_AUT206`/`CO_AUT207`/`CO_AUT208`
  - [ ] TOTP の同一ステップ再利用拒否・±1 以外拒否
  - [ ] Ed25519 端末鍵・DER 署名・`tag: "suzume-node"` を拒否
  - [ ] Cookie セッションで CSRF 欠落・`Origin` 不一致・`Sec-Fetch-Site: cross-site` → `403 CO_AUT203`；UA 変化で再認証
  - [ ] `reauth` 単発: 同一 `target_id` の 2 回目消費は `403 CO_AUT202`、別 `target_id` も `CO_AUT202`。`scope_reusable` は同一 scope で 300 秒内複数回可・scope 違い拒否・期限切れ拒否
  - [ ] `DELETE /console/v0/auth/credentials/{id}`・`POST /console/v0/auth/credentials/{id}/disable` は `admin.credential.manage`（`target_id`=credential `{id}`）、`POST /console/v0/auth/webauthn/register/{begin,finish}`・`POST /console/v0/auth/totp/enroll/{begin,finish}` は `keys.manage`（`target_id`=`"new"`）の単発 reauth 必須（reauth 無し・別 target・再利用は `403 CO_AUT202`）
  - [ ] 最後の MFA 要素の削除が `409 CO_RES402`

- **PR-S1 追補（2027-01-02 確定）**: Console の端末鍵登録 `POST /console/v0/auth/device-keys`（単発 `reauth` `keys.manage`/`target_id="new"`・`201 CredentialView`・`alg` 排他・非 P-256/重複は `400 SV_REQ102`・監査必須）と、Cookie なし API 環境向けの毎リクエスト端末鍵認証（案1: Cookie セッションまたは RFC 9421 / DPoP、混在は `400 SV_REQ102`、Bearer は `403 CO_AUT201`、CSRF/Origin は Cookie 時のみ必須、`reauth` は `totp`/`webauthn` のみ＋`session_id` または `(principal_id, key_id)` 束縛）を正本に追加した。`POST /console/v0/auth/device-keys` は PR-S2 で実装済み（OpenAPI では `x-suzume-implementation: registered`・`spec-only` 0 本）。

#### PR-08: Console OAuth 管理 API（8 桁コード 2 ステップ・フィッシング警告・DCR 承認・クライアント/主体/トークン）

- **ブランチ**: `feat/m2-08-console-oauth-admin`
- **タイトル案**: `feat(console): 8-digit code lookup/decide, DCR approval_required API, phishing warnings, clients/principals/tokens`
- **依存**: PR-07
- **含めるもの**:
  - `entry/console` OAuth 管理:
    - `POST /console/v0/oauth/code/lookup`: 認証済み Console セッション必須（未認証 `401 CO_AUT205`、CSRF 不良 `403 CO_AUT203`、AI トークン `403 CO_AUT201`）。入力 `{code}`。応答必須項目: `request_id, client_id, client_name, redirect_uri, redirect_host, resource, registration_method, scope, created_at, expires_at, remaining_sec, phishing_warning{level,reasons,message_ja}`。失敗 5 回 / 15 分（スライディング）で `429 CO_AUT501`＋`Retry-After`（単位 `(admin_principal_id, IP)`、バックオフ 60 秒→倍増→上限 15 分→自動解除）、成功でカウンタリセット、同一コード失敗 10 回で `invalidated`（以後 `410 SV_OAU302`）
    - `POST /console/v0/oauth/code/decide`: `{request_id|code, decision: approve|deny, acknowledge_redirect_host?, reason?}`。`reauth` 単発消費（`action_scope: oauth.decide`, `target_id: request_id`）。`phishing_warning.level == "danger"` で `acknowledge_redirect_host: true` 欠落は `400 SV_REQ102`。既決裁 `409 SV_APR401`、期限切れ `410 SV_OAU302`、不存在 `404 SV_OAU301`。`deny` は待機セッションへ `access_denied` 配信（`SV_OAU204`）
    - フィッシング警告判定（`none`/`caution`/`danger`）: ①`registration_method` が `dcr`/`cimd` ②`resource` が高権限（`aud=console`・書込/破壊系 scope） ③書込・実行・破壊系 scope ④`redirect_host` が loopback 以外 ⑤既知の信頼済みクライアント名と類似。複数該当/高リスクは `danger`
    - DCR `approval_required`: `GET /console/v0/oauth/dcr/pending`、`GET /console/v0/oauth/dcr/{client_id}`、`POST .../approve`、`POST .../deny`（approve/deny は認証済みセッション＋`reauth` 単発 `oauth.decide`・`target_id=client_id`、成功で監査 `oauth.dcr.approved`/`oauth.dcr.denied`、不存在 `404 SV_REQ301`、既決裁 `409 SV_APR401`（`detail.state`）、deny は即時削除で `client_id` 再利用不可）
    - `GET/POST/PUT/DELETE /console/v0/oauth/clients*`（事前登録クライアント・secret ローテーション）
  - 主体・トークン・セッション管理: `GET/POST /console/v0/principals`、`GET/PUT/DELETE /console/v0/principals/{id}`、`PUT .../notify`、`PUT .../wake`（scope_reusable `principals.wake`）、`GET/PUT .../grants`（ETag `If-Match`、`reauth` `grants.write`）、`POST .../revoke-all`、`GET/POST .../tokens`、`DELETE .../tokens/{tid}`、`GET /console/v0/tokens`、`GET /console/v0/sessions`、`DELETE /console/v0/sessions/{id}`
  - 監査: すべての決裁・承認・発行・失効を `audit` へ（コード平文は載せない）
- **含めないもの**: `suzumemcp` CLI（PR-09）、停止・ガードレール・設定（PR-11）
- **受け入れ条件**:
  - [ ] lookup の必須 12 項目が全て返る。一覧 API は存在しない（`GET /console/v0/oauth/code` 等は 404）
  - [ ] lookup 失敗 5 回で `429 CO_AUT501`＋`Retry-After`、時間経過で自動解除、成功でリセット、同一コード 10 回失敗で `410 SV_OAU302`
  - [ ] `decide` が `reauth` 無し・`target_id` 違い・再利用で `403 CO_AUT202`
  - [ ] `danger` 警告で `acknowledge_redirect_host` 欠落 → `400 SV_REQ102`、付与で成功
  - [ ] DCR pending の一覧・詳細・approve・deny と監査記録、24h 期限切れの自動削除
  - [ ] `grants` 更新が `If-Match` 不一致で `412 SV_REQ402`（`PRECONDITION_FAILED`、汎用 412。ファイル系の `SV_FIL402` は流用しない）・成功で ETag が更新される
  - [ ] AI トークンで Console API にアクセス → `403 CO_AUT201`

#### PR-09: `console.sock`（Unix ドメインソケット）＋ローカル管理操作

- **ブランチ**: `feat/m2-09-console-socket`
- **タイトル案**: `feat(consoleipc): /run/suzumemcp/console.sock with SO_PEERCRED and local admin operations`
- **依存**: PR-08
- **含めるもの**:
  - `internal/consoleipc`: Unix ソケットサーバー（`/run/suzumemcp/console.sock`、mode `0600`、owner=`suzumemcp`、ディレクトリ `/run/suzumemcp` は `0750`、起動時に再作成・既存ソケットの所有確認）。`SO_PEERCRED` でピア UID を検証し、サービス OS ユーザー（`suzumemcp`）と root 以外は `EPERM`。TCP リッスンはしない
  - ローカル管理プロトコル（HTTP over UDS の JSON、または line-delimited JSON。`console-cli` リポと契約を合わせる。認証は uid のみでセッション不要）
  - 操作: `admin recover --principal <id>`（全セッション・全 RT 失効＋監査 `recovery_via_cli`）、`oauth code approve <request_id>`（8 桁コード決裁のローカル版）、`oauth dcr pending|approve <client_id>|deny <client_id>`。いずれも `core` の同一ユースケースを呼び、監査 `actor_type: cli`
  - `cmd/suzumemcp serve` が起動時にソケットを listen（`RuntimeDirectory` 想定）。`doctor` でソケット権限・uid を検査
- **含めないもの**: `suzumectl` バイナリ本体（別リポ `console-cli`）、リモートからの TCP 管理
- **受け入れ条件**:
  - [ ] ソケットの mode `0600`・owner が期待どおり、他 UID からの接続が `EPERM`
  - [ ] `admin recover` で対象の全セッション・全トークンが失効し監査に `recovery_via_cli`
  - [ ] `oauth code approve` / `oauth dcr approve` が Console API と同じ状態遷移・監査を残す
  - [ ] TCP ポートでこの管理プロトコルに到達できない

### M3 — SNP Node・ジョブ・仮想 FS（PR-10〜PR-13）

#### PR-10: SNP `v0.2.0` バンドル・HTTP 署名・HPKE E2EE・ペアリング/鍵/heartbeat

- **ブランチ**: `feat/m3-10-snp-core`
- **タイトル案**: `feat(snp): v0.2.0 bundle verification, RFC 9421/9530 enforcement, RFC 9180 HPKE E2EE, pairing/keys/heartbeat`
- **依存**: PR-09
- **含めるもの**:
  - `internal/snp/bundle.go`: SNP `v0.2.0` バンドル埋め込み（`protocol.json`・`operations.json`・`errors.json`・`SPEC.md`・`SHA256SUMS.txt`・`SHA256SUMS.txt.sig`）＋**`PinnedKeys[]`（active＋recovery/next）**＋**`revoked_key_ids[]`**。検証順序: ①`.sig` をピン留め鍵で検証 ②`SHA256SUMS.txt` 全行照合 ③パース ④`revoked_key_ids[]`/`disabled[]` 適用。**`ProtocolMajor == 0 && ProtocolMinor >= 2` を許容**。検証済み `(major, minor, patch)` を `nodes.verified_protocol_*` に永続化しダウングレード拒否。`/.well-known/suzume-node` の `signed_bundle` 取得・検証（HTTPS 必須・リダイレクト検証・サイズ上限・fail-closed・粘着 kill switch・`security_reload` で再取得）
  - migration `0004_snp_nodes.sql`: §2.3.4（`node_pairings`・`node_groups`・`nodes`・`node_keys`・`node_e2ee`・`node_mounts`・`node_manifests`・`node_operations`・`node_docs`・`signs`・`node_requests`・`snp_kill_switch`・`snp_bundle_state`）
  - `internal/snp/httpsig.go` / `digest.go` / `replay.go`: RFC 9421 `ecdsa-p256-sha256`（raw `r‖s` 64B）、**必須コンポーネント強制**（§1.5 #8）、`Content-Digest`（RFC 9530）必須照合、`created` ±60 秒、`nonce` ≥16B 単発（`nonces`、180 秒窓、上限時 fail-closed）、`keyid`・`alg`・`tag`、応答署名（`server_key`、`keyid`=その thumbprint）
  - `internal/snp/e2ee.go`＋`crypto` HPKE ラッパ: **stdlib `crypto/hpke`**（`DHKEM(P-256, HKDF-SHA256)`＋`HKDF-SHA256`＋`AES-256-GCM` base mode）のみ。`kid` は受信者鍵 thumbprint（方向表を単一関数化）。`policy` 4×4 マトリクス（`off`/`prefer`/`require` × Node 側能力）で blocked は `NP_CRP301`/`NP_CRP302`。**平文フォールバック禁止**（`policy=require` で暗号化失敗・鍵欠落は拒否）。`kid` 猶予 300 秒超過は `NP_CRP304`。RFC 9180 付録 A の該当テストベクタで known-answer テスト
  - `entry/nodev0`: ボディ上限（署名検証前 `pre_signature_body_max_bytes`、`/content`・`/live` は検証後ストリーミング）、`/node/v0/pair`（応答は `server_key` 署名）、`/pair/{id}/reveal`（新 `node_key` 署名必須）、`GET /pair/{id}`（署名必須）、`/keys`（GET・PUT 二重署名）、`/e2ee`（GET・PUT）、`/ping`、`/heartbeat`（`security_reload`/`protocol_reload` 通知）
  - `internal/nodes`: ペアリング状態機械（commit–reveal、確認コードは SHA-256 先頭 40 bit の Crockford Base32 8 文字、承認は `(pairing_id, code)`、不一致 3 回で `discarded`→`410 NP_AUT206`、600 秒）、`node_key` ローテーション、heartbeat 状態保存、`node_e2ee` 更新
  - 起動時・reload 時に bundle を検証し `snp_kill_switch` と `snp_bundle_state` を更新。**検証不能なら起動拒否（fail-closed）**
- **含めないもの**: manifest 承認 API・認可エンジン（PR-11）、ジョブ（PR-12）
- **受け入れ条件**:
  - [ ] 改ざん `.sig`・不正 `SHA256SUMS.txt`・改ざん `protocol.json` を拒否。`ProtocolMinor=1` を拒否、`0.2`/`0.3` を許容（`major==0 && minor>=2`）
  - [ ] `revoked_key_ids[]` に含まれる鍵の署名を拒否
  - [ ] 必須コンポーネント欠落・重複・未知・`alg` 違い・`tag` 違い・`Content-Digest` 欠落/不一致・nonce 再利用・時刻ずれ（`NP_AUT204`＋`server_time`）のテスト
  - [ ] 未署名・巨大 `Content-Length` の `POST /node/v0/pair` が割当増なしで `413`（`NP_TRN103`）
  - [ ] HPKE: RFC 9180 テストベクタ一致。`kid` 両方向一致。`policy=require` で鍵欠落/失敗時に平文が流れない。`NP_CRP301/302/303/304`
  - [ ] ペアリング: commit–reveal、3 回不一致で `discarded`、600 秒期限切れ `410 NP_AUT206`、`PUT /keys` は二重署名必須
  - [ ] bundle `disabled[]` 反映: `snp_kill_switch` に格納され（実行時評価は PR-11 で有効化）、`/.well-known/suzume-node` の `disabled[]` に出る
  - [ ] 起動時に鍵が復号不能・バンドル検証不能なら fail-closed

#### PR-11: 認可エンジン・manifest/operations 承認・Node 管理 Console API

- **ブランチ**: `feat/m3-11-authz-manifest`
- **タイトル案**: `feat(authz): single Evaluate() policy engine, manifest/operation approval, manifest/grants/stops/guardrails Console APIs`
- **依存**: PR-10
- **含めるもの**:
  - `internal/authz`: `Evaluate(ctx, Request) Decision`。`Request`（principal, node, operation, path/path_mode, command/cwd/env, resource, scope, sign, approval 要否）。優先順位 **`disabled / stops / signs ＞ guardrails（deny_paths・command_rules） ＞ grants（深い階層優先・deny > approve > allow） ＞ 既定拒否`**。`path_mode: posix|native`（native は `node_id` 必須、欠落 `SV_FIL102`）、`case_sensitive` 駆動（無条件 `ToLower` 廃止）、symlink 実パス再評価のフック、`$suzume_ref` 解決時再評価、配信時再評価 API、`NP_AUT205` の `layer` 一意決定（`disabled→stop→sign→guardrail→grant`、`approval` 不使用）
  - `internal/nodes` 承認:
    - `PUT/GET /node/v0/manifest`: `operations[]`・`features{}`・`limits{}`・`mounts[]`・`docs[]` の申告受付、JCS `manifest_hash`、`operation_hash`、入力スキーマ検証（承認前に JSON Schema コンパイル）
    - **自動承認**: ペアリング承認時に限り、公式 `operations.json` に存在し `operation_hash` が公式定義ハッシュと完全一致する `std.*` のみ `approved`（`approved_hash` 記録）。`dev.*`/`x.*`/`node_docs` は `pending`。**ハッシュが変われば必ず `pending`（`approved_hash` を NULL に）**。起動時 backfill なし
    - `node_docs` 隔離（`(doc_id, hash)` 管理、人の承認まで `guides` に出さない）
  - migration `0005_authz_manifest.sql`: §2.3.5 の `principal_grants`・`guardrails`・`stops`・`approvals`・`guides`・`guide_proposals`（`config_docs` は PR-03 の 0001 で作成済みのため追加列があれば ALTER）
  - `internal/guardrails`: `guardrails`・`settings`・`features`・`mcp_aliases` の文書（ETag、`If-Match` 必須）、バリデーション
  - `internal/guides`: ガイド／提案 API のドメイン
  - `entry/console` 管理 API: `stops`（`GET/POST/DELETE`、解除は `reauth` 単発 `stops.release`）、`guardrails`（GET/PUT/ルール CRUD、`reauth` `guardrails.write`）、`settings`（GET/PUT）、`features`（GET/PUT、変更時 heartbeat で `protocol_reload: true`）、`mcp-aliases`（GET/POST/DELETE）、`approvals`（GET/GET detail/POST decision）、`guides*`、`node-groups*`、`nodes/pairings*`、`nodes/requests*`、`nodes*`（GET/詳細/DELETE（`reauth` `nodes.revoke`）/group）、`nodes/{id}/manifest*`（operations/docs 承認、`reauth` `manifest.approve`）、`signs*`
  - `entry/nodev0`: `GET/PUT /node/v0/manifest`・`POST /node/v0/requests`・`GET/DELETE /node/v0/requests/{id}`・`POST /node/v0/events`
- **含めないもの**: ジョブ実行（PR-12）、ファイル（PR-13）
- **受け入れ条件**:
  - [ ] `authz` の優先順位マトリクス（disabled/stop/sign/guardrail/grant/default）すべてで期待コード・`layer` が返る
  - [ ] `NP_AUT205` の `layer` 優先順位（disabled→stop→sign→guardrail→grant）のテーブルテスト
  - [ ] 公式 1 バイト違い `std.*` 定義 → `pending`、公式 `std.*` → `approved`、`dev.*`/`x.*` → `pending`
  - [ ] 承認後にハッシュ変更 → `pending` へ戻り、旧 `approved_hash` で実行不可（`NP_JOB502`）
  - [ ] pending を残して再起動 → pending のまま、承認記録が増えない
  - [ ] `settings`/`guardrails` の `If-Match` 楽観ロック、`features` 変更で `protocol_reload`
  - [ ] `node_docs` が承認前は `guides_*` に出ない

#### PR-12: ジョブ・配信時再評価・ライブ（10 fps）・冪等・承認束縛

- **ブランチ**: `feat/m3-12-jobs-live`
- **タイトル案**: `feat(jobs): queue with delivery-time re-evaluation, chunked content, live continuous jobs (<=10 fps), idempotency`
- **依存**: PR-11
- **含めるもの**:
  - migration `0006_jobs.sql`: §2.3.6 全テーブル（`jobs`・`job_events`・`job_content_chunks`・`exclusive_locks`・`job_live_sessions`・`idempotency_keys`。`approvals` は PR-11 の 0005 で作成済み）
  - `internal/jobs`:
    - `Enqueue()` 単一経路（認可・承認要否・引数 JSON Schema 検証・排他ロック・冪等・`fps` 範囲 1..10 の境界検証（クランプせず `400 SV_REQ102`））
    - 配信 `Deliver`（`GET /node/v0/jobs` long-poll）: **配信直前の同一 Tx で `authz.Evaluate` 再評価**（停止・権限剥奪・主体無効・表札・承認期限・`operation_hash`）→ 不許可なら `cancelled`。`ack`（`POST /node/v0/jobs/{id}/ack`、`ack_within_sec` 超過 `NP_JOB506`、拒否 `NP_OPS709` 等）、`events`（最大 256 件バッチ、欠番 `NP_JOB501`、結果 `last_seq`/`cancel`、総量上限）、`result`（同一内容リプレイ 204・食い違い `NP_TRN107`、`failed` は `error` 必須）、`content`（`HEAD/PUT/GET`、`Node-Range` `bytes start-end/total`、`202/204`、`422 NP_DAT601`、`416 NP_DAT602`＋`Node-Offset`、総量 `content_max_bytes`、ストリーミング）
    - ライブ: **1 視聴セッション＝1 連続ジョブ**、`POST /node/v0/jobs/{id}/live` フレーム（`Node-Frame-Seq` 単調増加、`Node-Frame-Meta` 16 KiB 上限）、**トークンバケット（fps、ジッター許容、`Retry-After: 0`）**、上限 `10 fps`（`live:true` は `std.desktop.capture` を配信終了まで排他保持、`std.desktop.session` は非ブロック）、終了条件↔result（`live_gone`/`max_frames`→`succeeded`、`cancelled`→`cancelled`+`NP_JOB505`、`error`→`failed`）、`410 NP_DAT604`、`429 NP_SYS801`
    - 排他ロック `(exclusive group, target_id ?? null)`、30 秒アイドルリース（当該ジョブの `events`/`content`/`live` のみで延長、失効で解放＋`unknown`、自動リトライ禁止）
    - 承認フロー: 承認待ちは非エラー（`status: "pending"` でジョブ／承認を返す）、却下は `SV_APR201`、`request_hash` 束縛（`command`・`cwd`・`env`・`node_id`・引数・`operation_hash` の JCS ハッシュ）、`approvals/{id}/decision` は Console から
    - `idempotency_keys`: 24 時間 TTL、同一キー＋別引数 `SV_REQ401`、ヒット時も認可再評価、機微応答はキャッシュしない
    - `$suzume_ref` は `command_run` 等で禁止、循環・ネスト深度・総サイズ上限
  - `entry/nodev0` の jobs 系ルート一式
  - `entry/console`: `GET /console/v0/jobs`、`GET /console/v0/jobs/{id}`、`POST /console/v0/jobs/{id}/cancel`、`GET /console/v0/approvals`・`/{id}`・`/{id}/decision`
  - 内部 API（`core`）: MCP／Console／AI からの `command_run`・`node_call` 等はすべてこの `Enqueue` を使う（PR-16 のツールもここ）
- **含めないもの**: MCP ツール定義（PR-16）、画面ログ保存（M5）
- **受け入れ条件**:
  - [ ] 投入後に停止・権限剥奪・主体無効化・表札 forbidden・承認期限切れ→`GET /jobs` が空でジョブが `cancelled`
  - [ ] 冪等: 同一キー同一引数→同一結果、別引数→`409 SV_REQ401`、24h 後に再利用可、権限剥奪後の再送は拒否
  - [ ] 承認: pending はエラーでない、却下 `SV_APR201`、承認後に引数/cwd を変えると拒否
  - [ ] ライブ: `fps=10` で 1 秒あたり超過分がバケットで抑えられ `Retry-After: 0`（または `NP_SYS801`）、`fps=11`/`0`/`-1` は `400`（`SV_REQ102`/`MC_TOL101`）、`fps` は `1..10` に保存される
  - [ ] `content` 総量超過で `413 NP_TRN103`、`Range` 不正 `416 NP_DAT602`＋`Node-Offset`、チャンク結合の SHA-256 照合
  - [ ] イベント総量・件数上限超過を拒否、`events` 欠番で `409 NP_JOB501`
  - [ ] 排他ロック: 同 group 同 target の同時ジョブは 2 本目が `queued` のまま／`ack` 拒否で `NP_JOB503`
  - [ ] 静的検査: `INSERT INTO jobs` が `internal/jobs` 以外に無い

#### PR-13: 仮想 POSIX FS・CAS・世代・クォータ・共有リンク・分割アップロード

- **ブランチ**: `feat/m3-13-files-cas`
- **タイトル案**: `feat(files): virtual POSIX tree, CAS with versions and quota, share-link counts, multipart uploads`
- **依存**: PR-12
- **含めるもの**:
  - migration `0007_files.sql`: §2.3.7（`blobs`・`folders`・`files`・`share_links`・`share_hit_windows`・`uploads`・`upload_parts`）
  - `internal/files`:
    - パス検証（`SV_FIL101` fail-closed）: 空文字、NUL、制御文字、不正 UTF-8、デコード前後の `..`、二重 URL エンコード（`%2e%2e`/`%2f`/`%5c`）、ドライブレターなし Windows パス、ドライブ相対、Windows ADS、予約デバイス名（`CON`, `PRN`, `AUX`, `NUL`, `COM1-9`, `LPT1-9`）、末尾ドット/空白、`\\.\` デバイス名前空間
    - `path_mode: "posix"`（既定）/`"native"`（`node_id` 必須、欠落 `SV_FIL102`）の切替順（設定→クライアントプロファイル→引数、明示引数最優先）
    - マウント解決（`node_mounts`、`case_sensitive` 駆動、`supports_if_match` が false の `if_match` は `NP_OPS718`、`ro` マウント書込は `NP_OPS715`）
    - CAS: `blobs`（`data/blobs/<sha256[:2]>/<sha256>`、一時ファイル→fsync→rename）、`ref_count` 管理、`files` 世代（`logical_id`/`version`/`is_latest`、旧世代復元→新 version）、削除は論理削除と世代保持方針
    - クォータ: `SUM(blobs.size) + SUM(open uploads.reserved_bytes) ≤ storage_max_bytes`、超過 `507 SV_FIL501`、最新版は自動削除しない、`GET /console/v0/files/stats`
    - 編集/書き込みの前提: `if_match`（`/server/*` は `SV_FIL402`、Node 透過は `NP_DAT603`）、追記は read→結合→write（全量メモリ読みしない・サイズ上限先確認）、文字コード検出保持（Shift-JIS/CP932/UTF-16/BOM/CRLF）
    - 共有リンク: `file_share_create`（`ttl_sec`・`max_hits` 既定 3・上限設定）、`file_share_list`、`file_share_revoke`、トークン 128–256 bit CSPRNG・ハッシュ保存・ログマスク、`max_total_bytes = file_size × max_hits`。**2 層カウントの原子的更新**（`share_hit_windows` 30 秒窓× `(token_hash, IP, UAハッシュ)`＋`transferred_bytes` 予算、`HEAD`/`304`/`416`/エラー非カウント）、`/f/` 機能 OFF は `SV_AUT204`
    - 分割アップロード: `uploads`/`upload_parts`（宣言サイズ予約、順序・オフセット検証 `AP_UPL101`、完了時 SHA-256 照合 `AP_UPL401`、期限切れ `AP_UPL302`、失敗・中断で一時ファイル削除）
    - `$suzume_ref` 解決（`cas:<sha256>` と `node://<node_id>/...` のみ、呼び出し元の `grants`/`guardrails`/`stops` 再評価、クロスノード転送は明示許可、循環/ネスト/総サイズ上限）
    - サーバー処理の一部（`file_search`・`file_archive`・`file_extract`（zip slip/zip bomb/symlink 禁止・`SV_FIL103`）・`file_probe`（`SV_FIL901`））は `internal/files` の非同期ジョブとして実装、重い処理は Tx 外
    - スクリーンショット領域 `/server/screenshots/<node_id>/...` の専用クォータ＋LRU（通常クォータと別枠）— 実体保存のみ（Console/MCP 露出は PR-16 以降）
  - `entry/api`: `POST /api/v0/uploads`、`PUT /api/v0/uploads/{id}/parts/{n}`、`POST /api/v0/uploads/{id}/complete`、`DELETE /api/v0/uploads/{id}`（`aud=api` または主体トークン、`api.uploads_enabled=false` は `SV_AUT204`）
  - `entry/console`: `GET /console/v0/files/stats`・`GET /console/v0/files`・`GET /console/v0/files/{id}`・`GET .../versions`・`POST .../restore`・`DELETE /console/v0/files/{id}`（`reauth` `files.force_delete`）、`GET /console/v0/shares`・`DELETE /console/v0/shares/{id}`、`GET /console/v0/uploads`・`DELETE /console/v0/uploads/{id}`
- **含めないもの**: `/f/{token}` の HTTP 配信と `/dav/`（PR-15）、MCP ツール（PR-16）
- **受け入れ条件**:
  - [ ] `SV_FIL101` の fail-closed 構文拒否テーブルテスト（全パターン）
  - [ ] `path_mode` native で `node_id` 欠落 `SV_FIL102`
  - [ ] CAS の重複排除（同内容 2 ファイルで `blobs.size` 1 回）、世代復元で新 version、`is_latest` 一意制約
  - [ ] クォータ超過で `507 SV_FIL501`、未完了アップロードの予約分が使用量に含まれる
  - [ ] 共有 2 層カウント: 同一 (token, IP, UA) 30 秒内の連続 GET は 1 ヒット、別 UA で加算、`HEAD`/`304`/`416` 非カウント、総バイト予算超過で以後拒否、`X-Forwarded-For` は信頼プロキシ時のみ
  - [ ] 分割アップロード: 順序不正 `AP_UPL101`、SHA 不一致 `AP_UPL401`、期限 `AP_UPL302`、完了で CAS 格納
  - [ ] `$suzume_ref` の `http://`/`file://` 拒否、`command_run` での展開拒否
  - [ ] `archive`/`extract` の zip slip / zip bomb / symlink 拒否、Tx 外実行

### M4 — イベント・Board・共有 URL・WebDAV・MCP（PR-14〜PR-16）

#### PR-14: イベント基盤・`/api/v0/events`・`/console/v0/events`（SSE のみ）・Board

- **ブランチ**: `feat/m4-14-events-board`
- **タイトル案**: `feat(events,board): seq/stream_epoch events, long-poll and SSE, board/mail API with schema.changed`
- **依存**: PR-13
- **含めるもの**:
  - migration `0008_board_events.sql`: §2.3.8・§2.3.9（`board_schema`・`board_threads`・`board_posts`・`mail_messages`・`attachments`・`stream_state`・`events`・`event_cursors`・`rate_counters`）
  - `internal/events`: Tx 内単一ライター `seq` 払い出し、`stream_epoch`（保持窓切れ・初期化で発行）、保持窓の掃除と `min_retained_seq` 更新、`after`/`stream_epoch`/`limit` の差分取得（`has_more`/`next_seq`/`resync_required`）、long-poll 待機（新規イベントで即起床、`api.events_long_poll_sec` 既定 30・最大 60 秒 < Cloudflare Tunnel 100 秒）、Console SSE ハブ（`/console/v0/events`、再接続チャレンジ `CO_SSE201`、`Last-Event-ID`/`after`）
  - `internal/board`: スレッド・投稿・メール・添付の CRUD ドメイン、権限（`BO_AUT201` 等）、`mail.received`・`board.updated` 発火、`schema.changed` 発火 API（schema_version 更新は Console 設定変更時）、`GET /board/v0/schema`
  - `entry/api`: `GET /api/v0/events`（主体トークン / OAuth Bearer / DPoP `aud=api`、`briefing(after=...)` と完全同一スキーマ・カーソル）
  - `entry/board`: `GET/POST /board/v0/threads`、`GET/PATCH/DELETE /board/v0/threads/{id}`、`POST /board/v0/threads/{id}/posts`、`DELETE /board/v0/posts/{id}`、`GET/POST /board/v0/mail`、`GET/DELETE /board/v0/mail/{id}`、`POST /board/v0/attachments`、`GET/DELETE /board/v0/attachments/{id}`、`GET /board/v0/schema`（全 `/board/v0` 応答に `X-Suzume-Schema-Version`）
  - `entry/console`: `GET /console/v0/events`（SSE のみ、WebSocket なし）、`mail*`、`board/threads*`、`board/posts*`、`GET /console/v0/board/schema`・`PUT /console/v0/board/schema`（`PUT` は `reauth` `settings.write`、`schema.changed` 発火）、`overview`・`dashboard`・`badges`（簡易集計）
  - `internal/entry/mcp` 用に `briefing(after=...)` と同一の差分関数を `core` に公開
- **含めないもの**: `/f/{token}`・`/dav/`（PR-15）、MCP JSON-RPC 本体（PR-16）、wake webhook/node 配送（M5）
- **受け入れ条件**:
  - [ ] 並行書込 100 件で `seq` の欠番・重複ゼロ（Tx 内払い出し）
  - [ ] `after` 指定で差分、`limit`・`has_more`・`next_seq`、保持窓より古い/epoch 不一致で `resync_required: true`
  - [ ] long-poll は新着で即返り、最大待機 30 秒で 200 空応答、Cloudflare 100 秒未満
  - [ ] `/console/v0/events` は SSE のみ（`Upgrade: websocket` に応答しない）、再接続チャレンジ検証 `CO_SSE201`
  - [ ] Board 投稿・メール送信・schema 更新でそれぞれ `board.updated`・`mail.received`・`schema.changed` が `seq` 付きで出る（§4.2 の形）
  - [ ] Board 権限なし `403 BO_AUT201`、宛先なし `404 BO_RES302`、サイズ超過 `413 BO_REQ501`、レート制限 `429 BO_SYS501`
  - [ ] `schema.changed` は事実のみ（命令文・助言フィールドを含まない）

#### PR-15: `/f/{token}` 共有配信・RO WebDAV `/dav/`

- **ブランチ**: `feat/m4-15-share-dav`
- **タイトル案**: `feat(share,dav): /f/{token} with 404 unification and 2-layer counting, read-only WebDAV /dav/`
- **依存**: PR-14
- **含めるもの**:
  - `entry/share` + `files` の配信:
    - `GET/HEAD /f/{token}`: CAS 内ファイルのみ配信。`/f/` 機能 OFF は `403 SV_AUT204`（`layer: disabled`）
    - **外部未認証応答は `SV_SHR301`〜`304` すべて同一本文の `404 Not Found`**（区分は管理 API・監査ログのみ）
    - **2 層カウント**（PR-13 の原子的更新を使用、`HEAD`/`304`/`416`/エラー非カウント）
    - 必須ヘッダ: `Cache-Control: no-store`、`X-Content-Type-Options: nosniff`、`Content-Security-Policy: sandbox`、`Referrer-Policy: no-referrer`、`X-Frame-Options: DENY`、`Cross-Origin-Resource-Policy: same-origin`
    - 画像・動画・音声・厳格許可テキストのみ `inline`（`Accept-Ranges: bytes`）。`.html`/`.xhtml`/`.svg`/`.xml`/`.js`/`.css`/バイナリは `attachment` 強制（`filename*=UTF-8''...`、CRLF 除去）。`?dl=1` で常に `attachment`
  - `entry/dav` + `files` の読み取り:
    - `OPTIONS` は `DAV: 1`、`PROPFIND`/`GET`/`HEAD` のみ。`PROPPATCH`/`LOCK`/`UNLOCK`/書込系は `405 SV_DAV301`＋`Allow`
    - Basic Auth は**スコープ限定アプリパスワードのみ**（定数時間比較、OAuth Bearer/Console セッション流用禁止、HTTPS 必須、`(IP)` と `(username, IP)` 両軸レート制限 `auth_failures`/`rate_counters`）。HTTPS 判定は直接 TLS（`[server]` の `tls_cert`/`tls_key`）または `trusted_proxies` からの `X-Forwarded-Proto: https` による（`serve` の既定は `[server] listen = "127.0.0.1:8080"` のリバプロ終端前提平文待ち受け）
    - `server_file.*` / `node_file.*` 権限で自動フィルタ（権限なし Node・`deny_paths` は列挙に出さない）。`PROPFIND Depth: infinity` は `403`、ボディ上限 64 KiB、`encoding/xml` の厳格設定で XXE/DTD 無効（`Entity` 空、UTF-8 のみ）
    - 権限外直アクセスは **`403 SV_DAV201`**。`detail` に実パス・`deny_paths` ルール・内部 `node_id` を含めない。親 `PROPFIND` 列挙にも出さない。メール添付の例外閲覧ファイルは `/dav/` に非露出
    - オフライン・高遅延 Node は短期タイムアウト＋一覧キャッシュ。`desktop.ini`/`._*` 配慮。HTML/SVG 直開き時は `nosniff`＋`CSP: sandbox`＋`attachment`
    - セキュリティヘッダ `X-Content-Type-Options: nosniff`・`Content-Security-Policy: sandbox`
  - Console にアプリパスワード管理（`scope` 限定、`/dav/` 用）の最小 API: `GET /console/v0/dav/app-passwords`・`POST /console/v0/dav/app-passwords`・`DELETE /console/v0/dav/app-passwords/{id}`（`principal` トークン種別 `static_bearer`・`audience='dav'`・`scope='dav.read'` の限定 issuance を利用。平文パスワードは発行応答に 1 回だけ返し監査ログに残さない）
- **含めないもの**: `/f/` の MCP ツール（PR-16 で `file_share_*` を公開）、S3/R2 外部ストレージ
- **受け入れ条件**:
  - [ ] 不存在・期限切れ・失効・上限到達が外部からは全て同一の `404`（本文バイト一致）
  - [ ] 必須 6 ヘッダが全応答に付く。`.html`/`.svg` が `attachment`、画像は `inline`、`?dl=1` は常に `attachment`、ファイル名の CRLF 除去
  - [ ] 2 層カウント: 30 秒窓 1 ヒット、総バイト予算で打ち切り、`HEAD`/`304`/`416` 非カウント
  - [ ] `/f/` OFF で `403 SV_AUT204`
  - [ ] `/dav/`: `OPTIONS` が `DAV: 1`、書き込み系 `405 SV_DAV301`＋`Allow`、`Depth: infinity` 403、64 KiB 超ボディ拒否、XXE ペイロードで外部参照しない
  - [ ] 権限外パスが `403 SV_DAV201` で `detail` に実パス・`node_id`・`deny_paths` を出さず、親 PROPFIND にも出ない
  - [ ] Basic 失敗のレート制限、HTTPS 必須（平文 HTTP は拒否）

#### PR-16: MCP Profile `/mcp`（`2026-07-28` 正＋Legacy 3 版・ツール・`result.isError`・`ai_*`）

- **ブランチ**: `feat/m4-16-mcp-profile`
- **タイトル案**: `feat(mcp): MCP 2026-07-28 primary + legacy 3 versions, tool registry, JSON-RPC error mapping and ai_* option`
- **依存**: PR-15
- **含めるもの**:
  - `entry/mcp`:
    - `POST /mcp`（`2026-07-28` ステートレスが正）、`GET /mcp`（SSE ストリーム）、`DELETE /mcp`（`2025-11-25` 以前の Legacy セッション終了のみ）
    - プロトコル版: `2026-07-28` 正、Legacy `2025-11-25`/`2025-06-18`/`2025-03-26`。Legacy `initialize` で未対応版は対応 Legacy 版へネゴシエーション。modern は `_meta` の必須 protocol フィールド＋`MCP-Protocol-Version`/`Mcp-Method`/`Mcp-Name` の一致検証（不一致・欠落 `-32020`／`MC_PRO102`）
    - **JSON-RPC 対応の一意ルール**:
      - プロトコル層のみ JSON-RPC `error`（`error.code` は標準コードのみ、`error.data.suzume_code` に `MC_*`）: `-32700`、`-32600`、`-32601`（HTTP 404 modern／200 Legacy）、`-32602`（`MC_TOL301` 不明ツール/リソース/プロンプト、`MC_TOL101` 引数スキーマ違反）、`-32603`、`-32020`（`MC_PRO102`）、`-32021`（`MC_PRO103`＋`data.requiredCapabilities`）、`-32022`（`MC_PRO101`＋`data.supported`/`requested`）。`-32002`/`-32042` は発行しない。`MC_PRO301` は Legacy のみ
      - ツール実行失敗は全て **`result.isError: true`（HTTP 200）**・`content[0].text` に共通エラー JSON 文字列。`NP_*` 55 件を JSON-RPC `error` に載せない（`scope` に関わらず正規化）。`MC_TOL401`・`MC_TOL901` も同様
      - HTTP トランスポート層（OAuth 前段エラー等）は HTTP ステータス＋`WWW-Authenticate`＋JSON
    - 認証: OAuth Opaque Bearer / DPoP（`aud=mcp`）＋静的 Bearer（`aud=mcp`、`mcp.static_bearer_enabled=false` は `SV_AUT204`）。`WWW-Authenticate` に `resource_metadata` 必須
    - **ツール登録簿**（`std.*` 22 操作写像＋Server 搭載）:
      - 共通・状況・拡張: `whoami`、`briefing`（引数なしスナップショット／`after` 差分、`stream_epoch`/`limit`/`has_more`/`next_seq`/`resync_required`）、`check_access`、`directory_list`、`node_sign_set`、`jobs_list`、`job_get`、`job_cancel`、`approvals_list`、`approval_get`、`guides_list`・`guide_get`・`guide_propose`・`guide_proposals_list`・`guide_proposal_get`、`node_ops`、`node_call`
      - コミュニケーション: `mail_list`・`mail_get`・`mail_send`、`board_threads_list`・`board_thread_get`・`board_thread_create`・`board_post_create`
      - ファイル: `file_list`・`file_stat`・`file_read`・`file_write`・`file_edit`・`file_mkdir`・`file_copy`・`file_move`・`file_delete`・`file_search`・`file_archive`・`file_extract`・`file_probe`・`file_versions`・`file_restore`・`file_share_create`・`file_share_list`・`file_share_revoke`・`file_stats`
      - デスクトップ等（`std.*` 写像）: `command_run`、`monitors_list`、`windows_list`、`window_elements`、`screenshot`、`window_state`、`window_input`（`screen`/`screen:all`/`monitor:<n>` は別権限・別承認、空 `window_id` の `"screen"` フォールバック禁止）、`clipboard_get`、`clipboard_set`、`kvm_power`、`model_list`、`model_generate`
      - **`guides_*` は標準**、**`ai_*`（`ai_models_list`・`ai_task`・`ai_tasks_list`・`ai_result`）はオプション**（`mcp.ai_tools_enabled` 既定 `false`。false のとき `tools/list` に出さず呼び出しは `MC_TOL301`）。`dev.*` は `experimental_features[op]==true` のとき `dev_` プレフィックスで露出
      - 変更系（`mail_send`・`file_write`・`file_edit`・`command_run`・`node_call` 等）は `idempotency_key` を受付（`jobs`/`files` の冪等へ接続）
      - 全ツールハンドラは `core` → `jobs.Enqueue` / `authz.Evaluate` を通す（MCP 用の独自認可を書かない）
      - `tools/call` の大容量出力は `$suzume_ref` を返す。`screenshot` は画像本体＋`/server/screenshots/<node_id>/...` のみ（URL 自動生成なし）
    - SDK 向けスキーマ: `tools/list` を golden 化（`guides_*` 標準、`ai_*` デフォルト非表示）
  - 記録と監査: `ai_*` 有効化の操作は監査、ツール実行は `audit_logs`（引数は redaction）
- **含めないもの**: SDK 実装、`dev.mcp.*`（将来枠）、画面ログ閲覧 API（M5）
- **受け入れ条件**:
  - [ ] `2026-07-28` で `initialize` なしステートレス呼び出しが成功、Legacy 3 版でネゴシエーション成功、未対応版が `-32022`＋`error.data.suzume_code = MC_PRO101`＋`data.supported/requested`
  - [ ] `MCP-Protocol-Version`/`Mcp-Method`/`Mcp-Name` 不一致で `-32020`＋`MC_PRO102`、必須 capability 欠落で `-32021`＋`MC_PRO103`＋`data.requiredCapabilities`
  - [ ] 不明ツール／引数不正が `-32602`＋`MC_TOL301`/`MC_TOL101`。ツール実行内の `NP_*`/`SV_*` が `result.isError: true`（HTTP 200）で `error` にならない
  - [ ] `ai_tools_enabled=false` で `ai_*` が `tools/list` に無く呼び出し `MC_TOL301`、`true` で露出
  - [ ] `guides_*` は常に `tools/list` に出る
  - [ ] 全 `std.*` 22 操作が写像先ツールで呼べ、停止・権限なし・未承認 op が同じ `authz` コードで拒否される
  - [ ] `aud=mcp` 以外のトークン拒否（`SV_AUT202`）、`static_bearer_enabled=false` で `403 SV_AUT204`
  - [ ] `idempotency_key` 付き変更系の二重実行防止、`fps` 範囲外（`0`,`-1`,`11`）で `MC_TOL101`
  - [ ] `GET /mcp` SSE・`DELETE /mcp`（Legacy）のテスト、modern で `MC_PRO301` が発行されない

---

## 4. 確定事項

以下の 3 点は確定し、正本（`suzumemcp-compatibility.md` §4・§5、`suzumemcp-errors-draft.md` の `SV_REQ402`）へ反映している。いずれも互換性ルール（追加は互換・未知キーは無視）に沿う。

### 4.1 `GET /api/v0/meta` の `api_version`・`features` 具体 JSON（正本 `suzumemcp-compatibility.md` §4）

`api_version` は **`"YYYY-MM-DD"` の日付文字列**（`/api/v0` の契約に破壊的変更が入った日。追加変更では変えない。初版は `"2026-12-31"`）。`features` は **ドット区切りのフラットなマップ**（値は bool / 文字列 / 数値 / 配列）。Console クライアントは「接続時に `api_version` の範囲と `features` のキーを見て、未知キーは無視し、無い機能は呼ばない」。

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

補足:
- `features` の値は**実行時の実効値**（例: `oauth.dcr` は設定値の 4 文字列、`files.share` は `/f/` 設定、`experimental.features` はマスター OFF なら `[]`）。`go` の `profile.json` の `features[]` と対応関係をテストで固定する。
- `api_version` 比較規則: Console は `min_supported_api_version <= server.api_version` を必須とし、`server.api_version` が自分の `max_tested` より新しくても未知の `features` を無視して接続可（互換性ルール「追加は互換」）。
- 認証不要（public）。`Cache-Control: no-store`。`ETag` 任意（付けない）。

### 4.2 `schema.changed` イベントの具体 JSON（正本 `suzumemcp-compatibility.md` §5）

全イベントは共通エンベロープ `{seq, stream_epoch, type, created_at, data}`（`/api/v0/events`・`briefing(after=...)`・SSE で同一）。`schema.changed` の `data` は **事実のみ**（AI への命令・助言・プロンプト文を含めない）。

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

ルール:
- `changes[].kind` は閉じた列挙: `field_added` / `field_removed` / `field_renamed` / `field_type_changed` / `enum_added` / `enum_removed` / `endpoint_added` / `endpoint_removed` / `constraint_changed`。
- `compat` は `"additive"`（追加のみ）または `"breaking"`。読み手（AI・フック）は `compat: "breaking"` のときだけ自身の処理更新を検討すればよい。
- `board.updated` は内容差分（投稿・スレッド等）で従来どおり。`schema.changed` は形式の変更の事実だけ。混同しない。
- ポーリングのみでも検知可能にする: `GET /board/v0/schema` が `{schema, schema_version, previous_schema_version, changes[], compat, updated_at, history[]}` を返し、`/board/v0` の全応答に `X-Suzume-Schema-Version` ヘッダを付ける。`board_schema` テーブルの版が上がったとき、同一 Tx で `events` に `type: "schema.changed"` を 1 件払い出す。
- 将来他 Profile でも使う場合は `data.profile` で区別（`schema.changed` の `type` 名は変えない）。

### 4.3 Go ライブラリ選定候補（選定理由・ライセンス・Apache-2.0 互換性）

Apache-2.0 との互換性は「MIT / BSD-2 / BSD-3 / ISC / Apache-2.0 / Public Domain は可（著作権表示を `NOTICE` / `THIRD_PARTY_LICENSES.md` に保持）。GPL/AGPL/LGPL/SSPL 等のコピーレフトは不可」で判定した（2026-12-31 時点で確認）。

| 用途 | 採用候補 | 版 | ライセンス | Apache-2.0 互換 | 選定理由 / 代替 |
| --- | --- | --- | --- | --- | --- |
| 言語・標準ライブラリ | **Go 1.27.x**（`crypto/hpke`・`crypto/hkdf`・`crypto/ecdh`・`crypto/ecdsa`・`crypto/ed25519`・`crypto/aes`+GCM・`net/http.ServeMux`・`encoding/xml`・`log/slog`・`flag`） | 1.27 | BSD-3-Clause（Go） | 可 | `crypto/hpke` が RFC 9180 base mode を標準実装（Go 1.26 で導入・Go 1.27 でも標準）。Router は 1.22 以降の `ServeMux` パターン（リテラル優先＝静的パスが `{id}` より先）で十分。代替: chi/v5（MIT）不要 |
| SQLite ドライバ | **`modernc.org/sqlite`** | 最新安定（v1.3x 系） | BSD-3-Clause（同梱 SQLite は Public Domain、`modernc.org/libc` BSD-3、musl MIT、`sqlite-vec` MIT、`go-humanize` MIT） | 可 | CGO 不要（`CGO_ENABLED=0`）で linux/windows クロスビルド容易、`database/sql` 標準インタフェース。代替: `mattn/go-sqlite3`（MIT、cgo 必須）は不採用。`zombiezen.com/go/sqlite`（BSD-3）は独自 API のため見送り |
| WebAuthn / Passkey | **`github.com/go-webauthn/webauthn`** | v0.15 以降（0.x なので minor 固定＋更新時レビュー） | BSD-3-Clause | 可 | FIDO2 準拠・Level 3 対応、現行メンテ。代替: `duo-labs/webauthn`（アーカイブ）は不採用 |
| HPKE (RFC 9180) | **stdlib `crypto/hpke`** | Go 1.27 | BSD-3-Clause | 可 | `hpke.DHKEM(ecdh.P256())`＋`hpke.HKDFSHA256()`＋`hpke.AES256GCM()` の base mode 固定。外部依存ゼロ。代替: `cloudflare/circl`（BSD-3-Clause、`hpke` パッケージ）— Go < 1.26 しか使えない場合のみ。`circl` は RFC 9180 対応だが自前実装を持つ必要はない |
| TOTP (RFC 6238) | **自前（約 60 行、stdlib `crypto/hmac`+`crypto/sha1`）** | — | Apache-2.0（自リポ） | — | ±1 step・`used_totp_step` リプレイ拒否・暗号化保管を自前で確実に。RFC 6238 テストベクタで検証。代替: `github.com/pquerna/otp`（Apache-2.0）も可だが依存を増やす利点が小さい |
| JCS (RFC 8785) | **`github.com/cyberphone/json-canonicalization`**（Go パッケージ `jsoncanonicalizer`） | 最新 | Apache-2.0（Go 実装。リポジトリ LICENSE は Apache-2.0） | 可 | RFC 8785 参照実装の 1 つ。`operation_hash`/`manifest_hash`/承認ハッシュの正規化。代替: `github.com/gowebpki/jcs`（Apache-2.0、2026 年も更新あり） |
| ULID / ID | **`github.com/oklog/ulid/v2`** | v2.1.x | Apache-2.0 | 可 | プレフィックス付き ULID（`node_01J...`）の生成・パース。ライブラリが対応しないプレフィックスは自前ラップ |
| JSON Schema 検証 | **`github.com/santhosh-tekuri/jsonschema/v6`** | v6.x | Apache-2.0 | 可 | draft 2020-12 対応。SNP `operations.json` の `input_schema` と MCP ツール引数の検証。承認時にコンパイルして保存 |
| RFC 9421 HTTP Message Signatures | **自前 `internal/snp/httpsig`** | — | Apache-2.0（自リポ） | — | 要求は `ecdsa-p256-sha256` の raw `r‖s` 64B のみ・必須コンポーネント強制・`tag` 分離と独自性が高く、既存の汎用 Go ライブラリでこの要件を満たすものが無い。RFC 9421 のテストベクタで検証 |
| DPoP (RFC 9449) | **自前**（stdlib `crypto/ecdsa` + `crypto/sha256`、JWK thumbprint RFC 7638） | — | Apache-2.0（自リポ） | — | `ES256` のみ・`d` 混入拒否・`ath` 定数時間・nonce・`jti` リプレイを自前で 1 か所に集約 |
| SSE | **stdlib `net/http`** | — | BSD-3-Clause | 可 | `http.ResponseController`/`Flusher`。追加依存なし |
| WebDAV XML | **stdlib `encoding/xml`** | — | BSD-3-Clause | 可 | `Decoder.Strict = true`、`Entity = map[string]string{}`（外部参照なし）、UTF-8 限定、64 KiB 上限 |
| CLI/ログ | **stdlib `flag`・`log/slog`** | — | BSD-3-Clause | 可 | 依存削減。cobra は不採用 |
| SO_PEERCRED / Unix | **stdlib `syscall`**（Linux）、必要なら `golang.org/x/sys/unix` | — | BSD-3-Clause（x/sys） | 可 | `GetsockoptUcred` で uid 検証。クロスプラットフォーム補助に x/sys |
| 並行処理テスト補助 | **`golang.org/x/sync`（errgroup）**（任意） | — | BSD-3-Clause | 可 | 並行テストの補助にのみ使用 |

**採用しないもの**: JWT ライブラリ（Opaque 統一のため不要）、Argon2/bcrypt（パスワードレス）、`golang-jwt`、S3 SDK（Server 本体から外部ストレージを切り離す方針）、`golangci-lint` を CI 必須にはしない（必要なチェックは `vet` と `scripts/check-arch.sh` で代替可）。

**ライセンス運用**: 上記の採用依存はすべて MIT/BSD-3/Apache-2.0/Public Domain。配布バイナリに含まれる BSD/MIT 依存の著作権表示を `THIRD_PARTY_LICENSES.md` にまとめ、`NOTICE` から参照する。新規依存追加の PR は「ライセンス・メンテ状況・代替の有無」を PR 本文に必須記載。

---

## 5. 参考: M1〜M4 の完了判定チェックリスト（全体）

- [ ] M1: `GET /.well-known/suzume-mcp` が索引のみ、4 Profile の `profile.json` と 146 件の `errors.json` が正本一致、`/api/v0/meta` が §4.1 の確定 JSON、Deprecation/Sunset が `deprecated_at` から予告付与、`sunset_at` 後 `410 SV_REQ303`
- [ ] M2: OAuth 6 エンドポイントと DCR `approval_required` が完走、8 桁コード 2 ステップがフィッシング警告・ロックアウト付きで動作、Console は完全パスワードレス（WebAuthn/TOTP/P-256 端末鍵）、`reauth` が単発/300 秒再利用に分離、`console.sock` が `0600`＋`SO_PEERCRED`
- [ ] M3: SNP `v0.2.0` バンドルは `PinnedKeys[]`＋`revoked_key_ids[]` 検証・`major==0 && minor>=2`・署名前サイズ上限・RFC 9421 必須コンポーネント・stdlib HPKE RFC 9180・`kid` 正方向・平文フォールバック禁止・配信時再評価・`std.*` は公式ハッシュ一致のみ自動承認・起動時 backfill なし・ライブ 1 視聴 1 ジョブ＋トークンバケット上限 10 fps・仮想 POSIX FS の `path_mode`/CAS/`supports_if_match`/世代/クォータ
- [ ] M4: `/board/v0`（`board.updated`／`schema.changed`）、`/api/v0/events` long-poll、`/console/v0/events` SSE のみ、`/f/{token}` 404 統一＋2 層カウント＋30 秒窓、`/dav/` RO＋`403 SV_DAV201` 最小情報、`/mcp` が `2026-07-28` 正＋Legacy 3 版、`-32020`/`-32021`/`-32022`/`-32602` と `result.isError` の一意分離、`ai_*` オプション
