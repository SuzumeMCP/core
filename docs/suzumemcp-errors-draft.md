# SuzumeMCP エラーコード体系（2 文字名前空間＋3 文字カテゴリ＋百の位ルール・146 件）

更新日: 2026-12-31  
状態: 確定仕様

## 名前空間一覧（全 6 系統・衝突ゼロ・合計 146 件）

| プレフィックス | 由来 | 管理場所（公開 URL） | `code_format` | 件数 | 例 |
| --- | --- | --- | --- | ---: | --- |
| **`NP`** | Suzume Node Protocol (`v0.2.0`) | `errors/np.json`（`/errors/np.json`、SNP `errors.json` 55 件から自動取込・非破壊 minor のみ自動追従） | `^NP_[A-Z]{3}[0-9]{3}$` | 55 | `NP_AUT205`, `NP_OPS718`, `NP_JOB503` |
| **`SV`** | SuzumeMCP Server 共通コア | `errors/sv.json`（`/errors/sv.json`） | `^SV_[A-Z]{3}[0-9]{3}$` | 58 | `SV_REQ402`, `SV_OAU201`, `SV_OAU208`, `SV_AUT204` |
| **`MC`** | MCP Profile (`/mcp`) | `profiles/mcp/errors.json`（`/profiles/mcp/errors.json`） | `^[A-Z]{2}_[A-Z]{3}[0-9]{3}$` | 8 | `MC_PRO101`, `MC_TOL901`, `MC_PRO103` |
| **`CO`** | Console Profile (`/console/v0`) | `profiles/console/errors.json`（`/profiles/console/errors.json`） | `^[A-Z]{2}_[A-Z]{3}[0-9]{3}$` | 14 | `CO_AUT201`, `CO_AUT206`, `CO_AUT208` |
| **`AP`** | API Profile (`/api/v0`) | `profiles/api/errors.json`（`/profiles/api/errors.json`） | `^[A-Z]{2}_[A-Z]{3}[0-9]{3}$` | 5 | `AP_UPL301`, `AP_UPL401` |
| **`BO`** | Board Profile (`/board/v0`・標準) | `profiles/board/errors.json`（`/profiles/board/errors.json`） | `^[A-Z]{2}_[A-Z]{3}[0-9]{3}$` | 6 | `BO_RES301`, `BO_RES303` |

## 番号ルール（百の位ルール）

`SV` / `MC` / `CO` / `AP` / `BO` の全 91 件は、コード末尾 3 桁の**百の位でエラーの種類**を表す。`NP` 55 件は SNP `v0.2.0` の契約で固定のため、このルールの対象外（SNP の番号をそのまま透過する）。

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

- 例: `SV_REQ402` ＝「Server 共通コア・リクエスト検証・競合/前提条件（4xx）」、`BO_SYS501` ＝「Board・システム・制限（5xx）」。
- `6xx`〜`8xx` は予約帯であり、現行 146 件に該当コードは無い。新規コードは必ず百の位ルールに従って採番する。

## 共通ルール
- **応答 JSON**: `{ "code", "name", "layer", "http_status", "retryable", "detail"?, "location"? }`
  - `code` / `name` / `retryable` は SNP `error_object` の必須 3 項目を維持し、`layer` / `http_status` を Server 拡張として追加する。
  - `name` は必須（`^[A-Z0-9_]+$`）。`NP_` ラップは SNP の `name` をそのまま透過する。
  - `location` は object `{ "file"?, "line"?, "column"?, "field"? }` または省略。
  - `http_status` は HTTP トランスポートで応答するときのステータス。JSON-RPC の `result.isError` 内に入る場合は参考値。
- **`layer`（10 値）**: `disabled` / `stop` / `grant` / `guardrail` / `sign` / `approval` / `rate_limit` / `quota_node` / `quota_server` / `protocol`。
- **カタログの中身**: 各 `errors.json` は `name`・`description_en`・`description_ja`・`code_format` を持ち、UI 向け文言（i18n message）は持たない。
- **OAuth 標準互換**: 実エンドポイントはルート直下の `/authorize`・`/token`・`/register`・`/revoke`。応答は RFC 6749 の標準 `error` フィールドを維持し、補助で `code: "SV_OAU..."` を添える。console audience の拒否は 3 分岐で一意に定める: ① **DCR 登録（`/register`）** で `console` の `resource` / `scope` を要求 → `400 SV_OAU106`（JSON 応答）、② **CIMD 文書を取得・検証時**（`/authorize` の `client_id` URL 解決時）に文書内に `console` 系 scope がある → `400 SV_OAU109`（JSON 応答、リダイレクト禁止）、③ **`/authorize`** で DCR / CIMD が `resource=console` を要求 → `400 SV_OAU106`（JSON 応答）。**MCP `2026-07-28` では DCR は非推奨（互換用）・CIMD を推奨**。
- **Bearer エラー（RFC 6750）**: `resource_metadata` は 401・403 のいずれの `WWW-Authenticate` にも必ず付与する（`<profile>` は `mcp` / `api` / `board`）。
  - トークン欠落時（401）: `WWW-Authenticate: Bearer resource_metadata="https://<host>/.well-known/oauth-protected-resource/<profile>"`（`error` パラメータなし）。
  - トークン不正・期限切れ時（401・`SV_OAU202`）: `WWW-Authenticate: Bearer error="invalid_token", resource_metadata="https://<host>/.well-known/oauth-protected-resource/<profile>"`。
  - スコープ不足時（403）: `WWW-Authenticate: Bearer error="insufficient_scope", scope="...", resource_metadata="https://<host>/.well-known/oauth-protected-resource/<profile>"`。
- **DPoP / RFC 9421 エラーの役割分担（重複回避）**:
  - **`CO_AUT206` / `CO_AUT207` / `CO_AUT208`**: **Console Profile（`/console/v0`）専用**。
  - **`SV_OAU206` / `SV_OAU207` / `SV_OAU208`**: **共通 OAuth（`/token`）および非 Console 保護リソース（`/mcp`, `/api/v0`, `/board/v0`）用**。
  - Node 側 `/node/v0` は SNP `NP_AUT201` / `NP_AUT203` / `NP_AUT204` を使用し非重複。
- **承認待ちは非エラー**: `approval` 待ちは `status: "pending"` で返す（拒否時のみ `SV_APR201` + `layer: "approval"`）。
- **`Deprecation` / `Sunset` ヘッダ（RFC 9745 / RFC 8594）**:
  - **予告付与**: Profile が `status: "deprecated"` になった時点（`deprecated_at` 到達以降）から、その Profile 配下の**すべてのレスポンス**に `Deprecation`（RFC 9745・Structured Field Date `@<unix秒>`）と `Sunset`（RFC 8594・HTTP-date IMF-fixdate、`sunset_at` 設定時のみ）を付与する。`sunset_at` 到達を待たずに予告するのが原則。
  - **`sunset_at` 到達後**: すべてのリクエストへ `410`（`SV_REQ303`）＋同じ `Deprecation` / `Sunset` ヘッダを付与。
- **欠番**: なし（「クライアント側 `iss` 不一致」は Server から返さないためカタログに含めず、下記「クライアント実装要件」に記載する）。

---

## `NP` — Node Protocol 由来（自動ラップ・55 件）

SNP `v0.2.0` の `errors.json` 全 55 件に **`NP_`** を機械付与して透過する。配信は `/errors/np.json`。

### SNP `scope` と返却面の対応（`/mcp` 面は一意に `result.isError` へ正規化）

| SNP `scope` | 件数 | SNP 面（`/node/v0`）での返却形態 | `/mcp` での載せ方 |
| --- | ---: | --- | --- |
| `http` | 17 | HTTP エラー応答（JSON）・SNP `http_status` をそのまま使用 | **`result.isError: true`**（HTTP 200）・`content[].text` に `NP_...` 共通エラー JSON |
| `both` | 17 | HTTP または JSON-RPC | **`result.isError: true`**（HTTP 200）・同上 |
| `result` | 21 | 既定はジョブ結果内（Node の `result.error`、HTTP 200。`OPS708` は 200） | **`result.isError: true`**（HTTP 200）・同上 |

- **一意ルール**: `NP_*` を JSON-RPC `error`（`-32xxx`）へ載せることはない。`scope: http|both` はあくまで Node と Server 間（`/node/v0`）での返却形態であり、Server が MCP ツール実行の失敗として AI に返すときは、発生源・scope を問わずすべて `result.isError: true` の `content[].text`（共通エラー JSON 文字列）へ正規化する（下記「MCP 標準エラーとの対応規則」参照）。
- Server が `/node/v0` を直接中継する文脈（`/console/v0` の Node 操作など）では、SNP のエラー JSON をそのまま HTTP ステータス付きで返してよい。その場合も `NP_` ラッパーと `layer` を付与する。

### `layer` の全体像（10 値・全 55 件を漏れなく分類）

| `layer` | 該当 `NP` コード |
| --- | --- |
| `disabled` | `NP_AUT205`（`disabled[]` キルスイッチ時のみ。下記判定規則） |
| `stop` | `NP_AUT207`、`NP_AUT205`（操作単位の緊急停止時のみ） |
| `grant` | `NP_AUT205`（権限不足・未ペアリング・既定拒否時のみ） |
| `guardrail` | `NP_OPS701`・`NP_OPS702`・`NP_OPS711`・`NP_OPS715`、`NP_AUT205`（ガードレール拒否時のみ） |
| `sign` | `NP_JOB503`、`NP_AUT205`（表札 `forbidden` 時のみ） |
| `approval` | `NP_JOB502`（未承認・改変された操作定義のハッシュ不一致） |
| `rate_limit` | `NP_SYS801` |
| `quota_node` | `NP_SYS802` |
| `quota_server` | `NP_DAT605` |
| `protocol` | 上記以外の 43 件（`TRN*`・`AUT201`〜`204`・`AUT206`・`CRP*`・`ENC*`・`JOB501`/`504`/`505`/`506`・`DAT601`〜`604`/`606`・`OPS703`〜`710`・`OPS712`〜`714`・`OPS716`〜`719`・`SYS803`/`804`） |

### `NP_AUT205`（`FORBIDDEN`）の `layer` 判定規則（一意・優先順位順）

`NP_AUT205` は SNP 上 1 コードで複数原因を表すため、Server / Node は拒否時に**次の優先順位で最初に該当した原因**を `layer` として記録する（Common エラー JSON の `layer` に反映。`detail.reason_code` を補助に付けてよい）。

1. **`disabled`** — 操作・機能が SNP `disabled[]` セキュリティキルスイッチで無効（既定拒否を含む）。
2. **`stop`** — 緊急停止ルール（`stops`）により当該操作が停止中。ただし Node 全体の停止は `NP_AUT207` を優先し、`NP_AUT205` にはしない。
3. **`sign`** — 表札（`node_sign_set`）が `forbidden`。
4. **`guardrail`** — `deny_paths` / `command_rules` 等のガードレール拒否。
5. **`grant`** — 権限不足（`grants` なし）・未ペアリング・ペアリング受付停止（`pairing: closed`）・未承認操作（`dev.*` / `x.*` の承認前）・その他既定拒否。

- **`approval` は `NP_AUT205` に割り当てない**: 承認待ちはエラーにせず `status: "pending"`、却下は `SV_APR201`（`layer: "approval"`）で返す。
- **Server 側機能無効は `NP_AUT205` を使わない**: `/f/{token}` 共有 OFF・`api.uploads_enabled=false` 等の Server 機能フラグ/キルスイッチによる無効化は **`SV_AUT204`（`FEATURE_DISABLED`, `layer: disabled`, HTTP 403）** を返す。

### `NP` 全 55 件 一覧（`name` / `scope` / HTTP / `retryable` / `layer`）

| Code | `name` | SNP `scope` | HTTP | `retryable` | `layer` | 意味（要約） |
| --- | --- | :---: | ---: | :---: | --- | --- |
| `NP_TRN101` | `INVALID_REQUEST` | both | 400 | false | protocol | JSON 構文・必須フィールド欠落・ヘッダー構文違反、入力待機合計 60 秒超 |
| `NP_TRN102` | `REQUEST_TIMEOUT` | http | 408 | true | protocol | アップロード/チャンクが Server 受信タイムアウト内に完了しない |
| `NP_TRN103` | `PAYLOAD_TOO_LARGE` | both | 413 | false | protocol | ペアリング本文・JSON・平文チャンク・ライブフレーム・ジョブ結果の上限超過 |
| `NP_TRN104` | `UNSUPPORTED_MEDIA_TYPE` | http | 415 | false | protocol | 想定外のメディア型（`/live` に画像以外、E2EE 時の非暗号本文など） |
| `NP_TRN105` | `UNSUPPORTED_VERSION` | http | 426 | false | protocol | Node-Protocol 版・URL パス非対応（`supported_versions[]` 付与） |
| `NP_TRN106` | `NOT_FOUND` | both | 404 | false | protocol | 不明な `pairing_id` / `job_id` / `request_id` / `target_id` / パス |
| `NP_TRN107` | `CONFLICT` | both | 409 | false | protocol | 同一 `job_id` への別内容 result・登録済み鍵の重複・同一 `request_key` への別内容 |
| `NP_AUT201` | `UNAUTHORIZED` | http | 401 | false | protocol | 必須署名なし・`keyid` が承認済み `node_id` と不一致・Node 失効 |
| `NP_AUT202` | `SIGNATURE_INVALID` | http | 401 | false | protocol | RFC 9421 `ecdsa-p256-sha256` 検証失敗・`@authority` 不一致・Content-Digest 不一致 |
| `NP_AUT203` | `SIGNATURE_REPLAY` | http | 401 | false | protocol | リプレイ監視ウィンドウ（最低 180 秒）内の nonce 再利用 |
| `NP_AUT204` | `CLOCK_SKEW` | http | 401 | true | protocol | 時刻ずれ（`server_time` 付与、Node はメモリ内補正で 1 回再試行可） |
| `NP_AUT205` | `FORBIDDEN` | both | 403 | false | disabled / stop / sign / guardrail / grant（上記優先順位で一意に決定） | ペアリング受付停止・未承認操作・`disabled[]` 無効化・表札 forbidden・権限/ガードレール拒否 |
| `NP_AUT206` | `PAIRING_EXPIRED` | http | 410 | false | protocol | 期限切れ・不一致破棄・確認コード 3 回不一致で破棄済みの `pairing_id` へのアクセス |
| `NP_AUT207` | `NODE_STOPPED` | both | 403 | false | stop | Node 側・Server 側いずれかの停止中（新規ジョブ拒否・実行中ジョブの停止報告） |
| `NP_CRP301` | `E2EE_REQUIRED` | http | 403 | false | protocol | 本番で平文アクセス・E2EE スイートが `disabled[]`・`policy=require` に対する平文 |
| `NP_CRP302` | `E2EE_UNSUPPORTED` | http | 501 | false | protocol | `policy=require` の相手が `supported=false`（交渉ブロック） |
| `NP_CRP303` | `E2EE_DECRYPT_FAILED` | http | 400 | false | protocol | 暗号文が 81 バイト未満・AAD 不一致・本文破損 |
| `NP_CRP304` | `E2EE_KEY_MISMATCH` | http | 409 | true | protocol | 鍵交換中に古い `kid` を使用（猶予期間 300 秒超過） |
| `NP_ENC401` | `UNSUPPORTED_CHARSET` | both | 415 | false | protocol | 明示的な文字コード変換で未対応 charset を指定（生バイト透過では発生しない） |
| `NP_ENC402` | `INVALID_ENCODING` | both | 422 | false | protocol | 厳密な文字コード変換を明示要求したが変換不能（`encoding=base64` 推奨） |
| `NP_JOB501` | `SEQUENCE_GAP` | http | 409 | true | protocol | イベント/結果の seq 欠番（`last_seq` 付与、欠落分を再送） |
| `NP_JOB502` | `OPERATION_HASH_MISMATCH` | both | 409 | false | approval | `operation_hash` が宣言 manifest と不一致（未承認・改変された操作定義） |
| `NP_JOB503` | `RESOURCE_BUSY` | both | 409 | true | sign | 排他ロックグループ（例: `std.desktop.session`）のロック競合 |
| `NP_JOB504` | `JOB_TIMEOUT` | result | 408 | true | protocol | ジョブ実行が `timeout_sec` を超過（プロセスツリー終了・ロック解放） |
| `NP_JOB505` | `JOB_CANCELLED` | both | 409 | false | protocol | Server・ユーザー要求によりジョブがキャンセルされた |
| `NP_JOB506` | `JOB_EXPIRED` | http | 409 | false | protocol | ack 期限（`ack_within_sec`）経過後（再配布可能、実行禁止） |
| `NP_DAT601` | `DIGEST_MISMATCH` | both | 422 | true | protocol | 転送データのダイジェスト不一致（オフセット 0 から再転送） |
| `NP_DAT602` | `RANGE_NOT_SATISFIABLE` | http | 416 | true | protocol | 要求 Range を満たせない（`Node-Offset` 付与、その位置から再開可） |
| `NP_DAT603` | `PRECONDITION_FAILED` | both | 412 | false | protocol | `std.fs.write` の `if_match` と既存ファイルの SHA-256 不一致（または対象不在） |
| `NP_DAT604` | `LIVE_GONE` | http | 410 | false | protocol | ライブ配信の終了（Node は送信停止） |
| `NP_DAT605` | `INSUFFICIENT_STORAGE` | http | 507 | false | quota_server | 受け入れ先の容量不足（Server 総容量上限 `limits.storage_max_bytes` 超過時） |
| `NP_DAT606` | `IO_ERROR` | result | 500 | true | protocol | 下位 I/O 失敗（ディスク満杯・broken pipe・読み書きエラー） |
| `NP_OPS701` | `PATH_MISMATCH` | result | 400 | false | guardrail | symlink/junction 脱出拒否・曖昧/相対ネイティブパス拒否・親配下への move |
| `NP_OPS702` | `SYMLINK_FORBIDDEN` | result | 403 | false | guardrail | symlink 経由の操作が禁止されている |
| `NP_OPS703` | `STALE_CAPTURE` | result | 409 | true | protocol | `capture_id` の期限切れ・幾何/対象変化（最新キャプチャを取り直す） |
| `NP_OPS704` | `TARGET_OBSCURED` | result | 409 | true | protocol | 対象座標が他ウィンドウに隠れている |
| `NP_OPS705` | `OUT_OF_BOUNDS` | result | 400 | false | protocol | 入力座標が対象範囲外 |
| `NP_OPS706` | `SECURE_DESKTOP` | result | 403 | false | protocol | OS の保護デスクトップ表示中はキャプチャ・入力不可 |
| `NP_OPS707` | `ELEVATION_FAILED` | result | 403 | false | protocol | 通常権限で失敗（Node は勝手に管理者昇格しない） |
| `NP_OPS708` | `COMMAND_FAILED` | result | 200 | false | protocol | `std.shell.exec` が非ゼロ終了（`exit_code` を併記） |
| `NP_OPS709` | `UNSUPPORTED_OPERATION` | both | 501 | false | protocol | manifest に無い操作・OS/ハードウェア非対応の操作 |
| `NP_OPS710` | `DIR_NOT_EMPTY` | result | 409 | false | protocol | 空でないディレクトリへの非再帰 `std.fs.delete` |
| `NP_OPS711` | `ROOT_DELETE_FORBIDDEN` | result | 403 | false | guardrail | ドライブルート・マウントルート・UNC 共有ルート・ボリュームルートの削除拒否 |
| `NP_OPS712` | `ELEMENT_AMBIGUOUS` | result | 409 | true | protocol | `element_id` が複数要素に一致、または一致要素が無効 |
| `NP_OPS713` | `IMAGE_LIMIT_EXCEEDED` | result | 413 | false | protocol | スクリーンショットの解像度・総画素数上限（16384x16384・64M 画素）超過 |
| `NP_OPS714` | `ALREADY_EXISTS` | result | 409 | false | protocol | 対象が既に存在（`create_only` 等） |
| `NP_OPS715` | `OS_ACCESS_DENIED` | result | 403 | false | guardrail | OS のアクセス拒否（ACL/共有違反/読取専用/使用中）・`ro` マウントへの書込 |
| `NP_OPS716` | `TARGET_NOT_FOUND` | result | 404 | false | protocol | 対象ファイル・ディレクトリ・ウィンドウ・モニタ・要素が存在しない |
| `NP_OPS717` | `COMMAND_LAUNCH_FAILED` | result | 500 | false | protocol | `std.shell.exec` がプロセスを起動できない（`cwd` 不在含む） |
| `NP_OPS718` | `UNSUPPORTED_PARAMETER` | result | 400 | false | protocol | スキーマ上は有効だがこの Node/OS では未対応（例: `supports_if_match:false` での `if_match`） |
| `NP_OPS719` | `ENCODE_TOO_LARGE` | result | 413 | false | protocol | エンコード後出力が `max_bytes` 予算・`max_file_bytes` を超過 |
| `NP_SYS801` | `RATE_LIMITED` | both | 429 | true | rate_limit | レート制限超過（`Retry-After` 付与。ペアリング系・`/live` 過剰フレーム等） |
| `NP_SYS802` | `QUOTA_EXCEEDED` | result | 429 | false | quota_node | Node 固有クォータ・予算超過（AI 推論課金・API クレジット・ハードウェア制限） |
| `NP_SYS803` | `INTERNAL_ERROR` | both | 500 | true | protocol | Node/Server 内部エラー（指数バックオフで再試行） |
| `NP_SYS804` | `UNAVAILABLE` | both | 503 | true | protocol | Server またはブリッジ配下の子機器がオフライン・再起動中 |

- 件数: 55（`TRN` 7・`AUT` 7・`CRP` 4・`ENC` 2・`JOB` 6・`DAT` 6・`OPS` 19・`SYS` 4）。全件に上表のとおり `layer` を確定済み（欠落 0）。

---

## `SV` — Server 共通コア（58 件）

### `SV_REQ`（共通リクエスト検証・プロトコル・9 件）
| Code | `name` | `layer` | HTTP | `retryable` | 意味 |
| --- | --- | --- | ---: | :---: | --- |
| `SV_REQ101` | `BAD_REQUEST` | protocol | 400 | false | 必須パラメータ欠落 / JSON 構文不正 |
| `SV_REQ102` | `INVALID_PARAMETER` | protocol | 400 | false | パラメータ型・範囲・形式不正（例: `fps` 範囲外 `1..10`、`acknowledge_redirect_host` 欠落） |
| `SV_REQ103` | `UNSUPPORTED_MEDIA_TYPE` | protocol | 415 | false | 非対応 Content-Type |
| `SV_REQ301` | `NOT_FOUND` | protocol | 404 | false | 未定義ルート / リソース不存在（未提供の Profile を含む） |
| `SV_REQ302` | `METHOD_NOT_ALLOWED` | protocol | 405 | false | メソッド不許可（`Allow` ヘッダ付与） |
| `SV_REQ303` | `PROFILE_SUNSET` | protocol | 410 | false | `sunset_at` 到達済み Profile へのアクセス（`Sunset` / `Deprecation` ヘッダ付与。`status: "deprecated"` 時点から同ヘッダを予告付与） |
| `SV_REQ401` | `IDEMPOTENCY_CONFLICT` | protocol | 409 | false | `idempotency_key` 衝突（同一キー＋別引数、24h 保持内） |
| `SV_REQ402` | `PRECONDITION_FAILED` | protocol | 412 | false | 前提条件・楽観ロックの不一致（`If-Match` / ETag 不一致等の汎用 412。ファイル系の `SV_FIL402` とは用途別） |
| `SV_REQ501` | `PAYLOAD_TOO_LARGE` | protocol | 413 | false | リクエストボディ上限超過 |

### `SV_OAU`（内蔵 OAuth・非 Console 認証・19 件）
| Code | `name` | `layer` | HTTP | `retryable` | 意味 |
| --- | --- | --- | ---: | :---: | --- |
| `SV_OAU101` | `REFRESH_TOKEN_REUSE_OR_INVALID` | protocol | 400 | false | リフレッシュトークン不正 / 再利用検知（0 秒グレース・ファミリー全失効。`/token` は `invalid_grant`） |
| `SV_OAU102` | `PKCE_INVALID` | protocol | 400 | false | PKCE `S256` 欠落または不一致（`plain` 拒否。`/token` は `invalid_grant`） |
| `SV_OAU103` | `CIMD_FETCH_FAILED` | protocol | 400 | false | CIMD 取得失敗 / SSRF 保護による遮断 |
| `SV_OAU104` | `INVALID_REDIRECT_URI` | protocol | 400 | false | `redirect_uri` 不一致（リダイレクト禁止で JSON `400`） |
| `SV_OAU105` | `UNSUPPORTED_RESPONSE_TYPE` | protocol | 400 | false | `response_type` 非対応（JSON 時 `400` / `redirect_uri` 検証済みリダイレクト時 `302`） |
| `SV_OAU106` | `INVALID_SCOPE` | protocol | 400 | false | `scope` 不正（JSON 時 `400` / redirect 時 `302`）。DCR 登録（`/register`）で `console` の `resource` / `scope` を要求した場合（`400`、JSON 応答）、および `/authorize` で DCR / CIMD が `resource=console` を要求した場合（`400`、JSON 応答）もここで拒否（CIMD 文書取得・検証時の `console` 系 scope は `400 SV_OAU109`）。`/authorize` の `resource=console` を JSON 直応答（`400 SV_OAU106`）とするのは、RFC 6749 §4.1.2.1 が検証済み `redirect_uri` へのエラーリダイレクトを原則とするのに対し、本仕様では認可コード発行前の禁止リソース要求（境界違反）として扱い `redirect_uri` へのエラー送出を避ける意図的な設計である |
| `SV_OAU107` | `UNSUPPORTED_GRANT_TYPE` | protocol | 400 | false | `grant_type` 非対応（`/token`） |
| `SV_OAU108` | `DCR_INVALID_REDIRECT_URI` | protocol | 400 | false | DCR の `redirect_uri` 不正（`/register`） |
| `SV_OAU109` | `DCR_INVALID_CLIENT_METADATA` | protocol | 400 | false | DCR クライアントメタデータ不正（`/register`）。CIMD 文書を取得・検証時（`/authorize` の `client_id` URL 解決時）に文書内へ `console` 系 scope がある場合も `400`（JSON 応答、リダイレクト禁止） |
| `SV_OAU201` | `MISSING_OR_INVALID_CREDENTIALS` | protocol | 401 | false | 認証資格情報欠落 / 形式不正（欠落時は `WWW-Authenticate` に `error` なし・`resource_metadata` あり、形式不正・IAT 不一致時は `error="invalid_token"`） |
| `SV_OAU202` | `INVALID_OR_EXPIRED_TOKEN` | protocol | 401 | false | アクセストークン期限切れ / 失効済み（`WWW-Authenticate: Bearer error="invalid_token", resource_metadata="https://<host>/.well-known/oauth-protected-resource/<profile>"`） |
| `SV_OAU203` | `DCR_DENIED` | protocol | 403 | false | DCR ポリシー拒否（`dcr_mode` が `disabled`、または `approval_required` で未承認のクライアントによる `/authorize`。IAT 無効は `401 SV_OAU201` / `SV_OAU202` に分離） |
| `SV_OAU204` | `AUTH_ACCESS_DENIED` | protocol | 302 | false | 8 桁承認がオーナーにより拒否（JSON 非返却。`/authorize` では RFC 6749 §4.1.2.1 どおり `Location: <redirect_uri>?error=access_denied` リダイレクト専用） |
| `SV_OAU205` | `INVALID_CLIENT` | protocol | 401 | false | 事前登録 `client_id` / `client_secret` 不正・未承認 DCR クライアントの `/token`（`invalid_client`） |
| `SV_OAU206` | `INVALID_DPOP_PROOF` | protocol | 401 | false | DPoP（RFC 9449）証明不正（`/token`・非 Console 保護リソース。Console 面は `CO_AUT206`） |
| `SV_OAU207` | `INVALID_HTTP_SIGNATURE` | protocol | 401 | false | RFC 9421 端末鍵署名検証失敗（非 Console 保護リソース。Console 面は `CO_AUT207`、Node 面は `NP_AUT201/203/204`） |
| `SV_OAU208` | `USE_DPOP_NONCE` | protocol | 401 | true | DPoP-Nonce 必須 / 期限切れ（`DPoP-Nonce` 付与で再試行可。Console 面は `CO_AUT208`） |
| `SV_OAU301` | `AUTH_CODE_NOT_FOUND` | protocol | 404 | false | 8 桁承認コード / 認可コードが存在しない（照会時 `404`、`/token` は `400 invalid_grant`） |
| `SV_OAU302` | `AUTH_CODE_EXPIRED` | protocol | 410 | false | 8 桁承認コード / 認可コードが期限切れ（照会時 `410`、`/token` は `400 invalid_grant`） |

#### OAuth エラー対応表（RFC 6749 / 6750 / 7591 / 9449 ↔ `SV_OAU`）

| Code | RFC 標準 `error` 値 | HTTP | 返却形態 |
| --- | --- | ---: | --- |
| `SV_OAU101` | `invalid_grant` | 400 | JSON（`/token`） |
| `SV_OAU102` | `invalid_grant` | 400 | JSON（`/token`） |
| `SV_OAU103` | `invalid_client` | 400 | JSON（`/authorize`・`/register`） |
| `SV_OAU104` | `invalid_request` | 400 | JSON（リダイレクト禁止） |
| `SV_OAU105` | `unsupported_response_type` | 400（JSON）／302（redirect） | redirect（`redirect_uri` 検証済み時）／JSON |
| `SV_OAU106` | `invalid_scope` | 400（JSON）／302（redirect） | redirect／JSON（`/authorize` の `resource=console` は認可コード発行前の禁止リソース要求（境界違反）として RFC 6749 §4.1.2.1 の `redirect_uri` リダイレクト原則によらず意図的に JSON 直応答 `400 SV_OAU106`） |
| `SV_OAU107` | `unsupported_grant_type` | 400 | JSON（`/token`） |
| `SV_OAU108` | `invalid_redirect_uri` | 400 | JSON（`/register`） |
| `SV_OAU109` | `invalid_client_metadata` | 400 | JSON（`/register`・CIMD 文書取得・検証時） |
| `SV_OAU201` | なし（欠落時）/ `invalid_token`（形式不正・IAT 不一致） | 401 | JSON（`WWW-Authenticate: Bearer resource_metadata="..."` または `Bearer error="invalid_token", resource_metadata="..."`） |
| `SV_OAU202` | `invalid_token` | 401 | JSON（`WWW-Authenticate: Bearer error="invalid_token", resource_metadata="https://<host>/.well-known/oauth-protected-resource/<profile>"`） |
| `SV_OAU203` | `access_denied` | 403 | JSON（`/register`・`/authorize`） |
| `SV_OAU204` | `access_denied` | 302 | redirect 専用（`redirect_uri?error=access_denied&state=...`） |
| `SV_OAU205` | `invalid_client` | 401 | JSON（`/token`） |
| `SV_OAU206` | `invalid_dpop_proof` | 401 | JSON（`WWW-Authenticate: DPoP error=\"invalid_dpop_proof\"`） |
| `SV_OAU207` | `invalid_token` | 401 | JSON |
| `SV_OAU208` | `use_dpop_nonce` | 401 | JSON（`DPoP-Nonce` ヘッダ付与・`retryable: true`） |
| `SV_OAU301` | `invalid_grant`（`/token`） | 404（照会）／400（`/token`） | JSON |
| `SV_OAU302` | `invalid_grant`（`/token`） | 410（照会）／400（`/token`） | JSON |

#### クライアント実装要件（Server カタログ外）
- **RFC 9207 `iss` 不一致**: 認可応答の `iss` が期待する Authorization Server の `issuer` と一致しない場合は、クライアント側で認可フローを中止する（Server からは返さないため `/errors/sv.json` から除外）。

### `SV_AUT`（認可・スコープ・Audience・4 件）
| Code | `name` | `layer` | HTTP | `retryable` | 意味 |
| --- | --- | --- | ---: | :---: | --- |
| `SV_AUT201` | `INSUFFICIENT_SCOPE` | grant | 403 | false | 必要スコープ / 権限不足（`WWW-Authenticate: Bearer error="insufficient_scope", scope="...", resource_metadata="..."` 付与） |
| `SV_AUT202` | `AUDIENCE_MISMATCH` | grant | 403 | false | Audience 不一致（例: `aud=mcp` で `/api/v0`・`/dav/` を呼び出し） |
| `SV_AUT203` | `PRINCIPAL_DISABLED` | disabled | 403 | false | 主体（クライアント / トークン）が無効化・停止中 |
| `SV_AUT204` | `FEATURE_DISABLED` | disabled | 403 | false | Server 側の機能フラグ／キルスイッチで機能が無効（例: `/f/{token}` 共有 OFF・`api.uploads_enabled=false`・`mcp.static_bearer_enabled=false`） |

### `SV_APR`（承認フロー・4 件）
| Code | `name` | `layer` | HTTP | `retryable` | 意味 |
| --- | --- | --- | ---: | :---: | --- |
| `SV_APR201` | `APPROVAL_DENIED` | approval | 403 | false | オーナーにより操作が却下された |
| `SV_APR301` | `APPROVAL_NOT_FOUND` | approval | 404 | false | 承認 ID が存在しない |
| `SV_APR302` | `APPROVAL_EXPIRED` | approval | 410 | false | 承認リクエストが期限切れになった |
| `SV_APR401` | `APPROVAL_ALREADY_DECIDED` | approval | 409 | false | 既に承認 / 却下済み（二重決裁） |

### `SV_GRD`（安全ガードレール・3 件）
| Code | `name` | `layer` | HTTP | `retryable` | 意味 |
| --- | --- | --- | ---: | :---: | --- |
| `SV_GRD201` | `DENY_PATH_BLOCKED` | guardrail | 403 | false | `guardrails.deny_paths` により拒否 |
| `SV_GRD202` | `COMMAND_RULE_BLOCKED` | guardrail | 403 | false | `guardrails.command_rules` により拒否 |
| `SV_GRD203` | `EMERGENCY_STOP_ACTIVE` | stop | 423 | false | 緊急停止（kill-switch / `stops`）発動中 |

### `SV_FIL`（CAS・仮想 POSIX・編集・アーカイブ・10 件）
| Code | `name` | `layer` | HTTP | `retryable` | 意味 |
| --- | --- | --- | ---: | :---: | --- |
| `SV_FIL101` | `INVALID_PATH` | protocol | 400 | false | 不正な仮想パス / パストラバーサル / 曖昧 Windows パス / ADS / 予約デバイス名 / 末尾ドット・空白 |
| `SV_FIL102` | `INVALID_PATH_MODE` | protocol | 400 | false | `path_mode` 非対応または無効値（`"native"` で `node_id` 欠落含む） |
| `SV_FIL103` | `ARCHIVE_REJECTED` | protocol | 400 | false | アーカイブ展開拒否（Zip Bomb / Zip Slip / symlink・特殊ファイル検知） |
| `SV_FIL104` | `MIME_NOT_ALLOWED` | protocol | 415 | false | 非許可 MIME タイプ（マウント `allowed_mime` 制限） |
| `SV_FIL301` | `FILE_NOT_FOUND` | protocol | 404 | false | ファイル / フォルダが存在しない |
| `SV_FIL302` | `VERSION_NOT_FOUND` | protocol | 404 | false | 指定バージョン（世代）が存在しない |
| `SV_FIL401` | `FILE_CONFLICT` | protocol | 409 | false | パス重複 / 既存ファイルとの衝突 |
| `SV_FIL402` | `IF_MATCH_FAILED` | protocol | 412 | false | CAS `if_match` 不一致（`/server/*` は `SV_FIL402`、`/nodes/*` 透過時は `NP_DAT603`、いずれも HTTP `412`） |
| `SV_FIL501` | `STORAGE_QUOTA_EXCEEDED` | quota_server | 507 | false | `storage_max_bytes` 容量超過（最新版は自動削除しない。Node 透過時は `NP_DAT605`） |
| `SV_FIL901` | `PROBE_UNAVAILABLE` | protocol | 501 | false | `file_probe` 利用不可（ホスト任意利用の `ffprobe` 未導入または非対応形式） |

### `SV_SHR`（URL 共有 `/f/{token}`・4 件 ※外部 HTTP はすべて `404` 統一）
| Code | `name` | `layer` | HTTP（外部） | `retryable` | 意味 |
| --- | --- | --- | ---: | :---: | --- |
| `SV_SHR301` | `SHARE_NOT_FOUND` | protocol | 404 | false | 共有トークンが存在しない（または `/f/` 機能 OFF 時は別コード `SV_AUT204`） |
| `SV_SHR302` | `SHARE_EXPIRED` | protocol | 404 | false | 共有リンク期限切れ（情報漏えい防止のため外部応答は `SV_SHR301` と同一本文 `404`。管理 API・監査ログでのみ区別） |
| `SV_SHR303` | `SHARE_REVOKED` | protocol | 404 | false | 共有リンク失効済み（外部応答は同一本文 `404`。管理 API・監査ログでのみ区別） |
| `SV_SHR304` | `SHARE_HITS_EXCEEDED` | protocol | 404 | false | 共有リンク `max_hits` / 総バイト予算到達（外部応答は同一本文 `404`。管理 API・監査ログでのみ区別） |

### `SV_DAV`（RO WebDAV・2 件）
| Code | `name` | `layer` | HTTP | `retryable` | 意味 |
| --- | --- | --- | ---: | :---: | --- |
| `SV_DAV201` | `WEBDAV_ACCESS_DENIED` | grant | 403 | false | 主体の権限フィルタ外パスへの直接アクセス（`detail` に実パス・`deny_paths` ルール・内部 `node_id` を含めない。親 `PROPFIND` 列挙には非露出） |
| `SV_DAV301` | `WEBDAV_WRITE_NOT_ALLOWED` | protocol | 405 | false | RO WebDAV に対する書き込み系・`PROPPATCH`/`LOCK`/`UNLOCK` 拒否（`Allow` 付与） |

### `SV_SYS`（共通システム・レート制限・3 件）
| Code | `name` | `layer` | HTTP | `retryable` | 意味 |
| --- | --- | --- | ---: | :---: | --- |
| `SV_SYS501` | `RATE_LIMITED` | rate_limit | 429 | true | レート制限超過（`Retry-After` 付与） |
| `SV_SYS901` | `SERVICE_UNAVAILABLE` | protocol | 503 | true | 一時的に利用不可（DB ロック・起動中・メンテ） |
| `SV_SYS902` | `INTERNAL_ERROR` | protocol | 500 | false | Server 内部エラー（非冪等操作の二重実行防止のため既定 `false`。`idempotency_key` 付きの場合のみ再試行可） |

---

## `MC` — MCP Profile 固有（`/mcp`・8 件）

| Code | `name` | `layer` | HTTP | `retryable` | 意味 |
| --- | --- | --- | ---: | :---: | --- |
| `MC_PRO101` | `UNSUPPORTED_MCP_VERSION` | protocol | 400 | false | 非対応 MCP プロトコルバージョン（対応: `2026-07-28` 正、Legacy `2025-11-25`, `2025-06-18`, `2025-03-26`）。JSON-RPC `-32022` + `data.supported`/`data.requested` |
| `MC_PRO102` | `MCP_HEADER_MISMATCH` | protocol | 400 | false | 必須 MCP ヘッダー（`MCP-Protocol-Version` / `Mcp-Method` / `Mcp-Name`）と本文の不一致・欠落・不正。JSON-RPC `-32020` |
| `MC_PRO103` | `MCP_MISSING_CLIENT_CAPABILITY` | protocol | 400 | false | 要求処理に必要なクライアント capability が未宣言。JSON-RPC `-32021` + `data.requiredCapabilities` |
| `MC_PRO301` | `MCP_SESSION_NOT_FOUND` | protocol | 404 | false | MCP セッションが存在しない / 失効済み（**Legacy 互換モード専用**。`2026-07-28` ステートレスでは発行しない） |
| `MC_TOL101` | `MCP_INVALID_ARGUMENTS` | protocol | 400 | false | ツール引数スキーマ検証エラー（例: `fps` 範囲外 `1..10`）。JSON-RPC `-32602` |
| `MC_TOL301` | `MCP_TARGET_NOT_FOUND` | protocol | 404 | false | 指定ツール / リソース / プロンプトが存在しない。JSON-RPC `-32602`（現行 `mcp.go` 整合） |
| `MC_TOL401` | `MCP_PRECONDITION_FAILED` | protocol | 409 | false | 必須事前条件不足（例: 画面操作時の `capture_id` 欠落・期限切れ）。`result.isError: true` |
| `MC_TOL901` | `MCP_TOOL_TIMEOUT` | protocol | 504 | true | ツール実行待ちタイムアウト。`result.isError: true` |

### MCP（JSON-RPC 2.0 / MCP `2026-07-28`）標準エラーとの対応規則（一意ルール）

1. **プロトコル層エラー ＝ JSON-RPC `error`**
   - JSON-RPC メッセージ・ヘッダー・バージョン・capability・メソッド・引数スキーマの検証段階でのみ `error` を返す。`error.code` は下表の標準コードだけを使い、`error.data` に `{ "suzume_code": "MC_...", ...共通エラー JSON }` を載せる。
   - MCP `2026-07-28` は `-32020`〜`-32099` を仕様専用に予約しているため、Suzume 独自コードを `error.code` の数値へ割り当てない。
2. **ツール実行の失敗 ＝ `result.isError: true`**（HTTP 200、`content[0].text` に共通エラー JSON 文字列）
   - `tools/call` の実行段階で起きたすべてのエラー（`NP_*` 55 件・`SV_*`・`MC_TOL401`・`MC_TOL901`）をここに載せる。発生源が Node でも Server でも同じ扱い。SNP `scope`（http / both / result）は `/node/v0` 面の分類であり、`/mcp` 面では全件 `result.isError: true` に正規化する。
   - **`NP_*` を JSON-RPC `error` へ載せることはない**（上表 `scope` 解説の一意ルール）。
3. **HTTP トランスポート層 ＝ HTTP ステータス ＋ `WWW-Authenticate` ＋ JSON 本文**
   - `/mcp` の JSON-RPC 処理に入る前のエラー（`SV_OAU*`・`SV_AUT*`・`SV_SYS501`・`SV_REQ501` 等）はこちら。JSON-RPC の `error` 形式にはしない。

| JSON-RPC `code` | 名称（MCP `2026-07-28`） | HTTP | `error.data.suzume_code` | 発生条件 |
| ---: | --- | ---: | --- | --- |
| `-32700` | ParseError | 400 | なし | JSON 構文不正 |
| `-32600` | InvalidRequest | 400 | なし | JSON-RPC 構造不正（`jsonrpc != "2.0"`・`method` 欠落・`id` 不正など） |
| `-32601` | MethodNotFound | 404（modern）／200（Legacy 互換） | なし | 未定義メソッド |
| `-32602` | InvalidParams | 200（現行 `mcp.go` 整合）／400（`_meta` の必須 protocol フィールド欠落） | `MC_TOL301`（不明ツール / リソース / プロンプト）、`MC_TOL101`（引数スキーマ違反） | ツール名不明・引数不正 |
| `-32603` | InternalError | 500 | なし | JSON-RPC 層の内部エラー |
| `-32020` | HeaderMismatch | 400 | `MC_PRO102` | `MCP-Protocol-Version`・`Mcp-Method`・`Mcp-Name` が本文と不一致・欠落・不正 |
| `-32021` | MissingRequiredClientCapability | 400 | `MC_PRO103`（`data.requiredCapabilities` を併記） | 処理に必要な capability が `clientCapabilities` に無い |
| `-32022` | UnsupportedProtocolVersion | 400 | `MC_PRO101`（`data.supported` / `data.requested` を併記） | 未対応プロトコルバージョン（modern の `_meta` または `MCP-Protocol-Version`） |
| `-32002` | （旧 ResourceNotFound・`2025-11-25` 以前のみ） | — | 発行しない | 予約のみ。新実装は `-32602` を使い、クライアントは旧 `-32002` も受理する |
| `-32042` | （旧 UrlElicitationRequired・`2025-11-25` のみ） | — | 発行しない | 予約のみ（入力要求は `2026-07-28` の `resultType: "input_required"` で扱う） |

- **`MC_PRO101` は `-32022`**（HTTP 400、`data: { suzume_code: "MC_PRO101", supported: [...], requested: "<version>" }`）。Legacy `initialize` で未対応版が来た場合はエラーにせず、対応する Legacy 版（`2025-11-25` / `2025-06-18` / `2025-03-26` のいずれか）へネゴシエーションして `protocolVersion` を返す。
- **`MC_PRO301` は Legacy 互換モード専用**（`2025-11-25` 以前のステートフルセッション向け。`2026-07-28` はステートレスなのでセッション失効は存在しない）。
- **`MC_TOL301` は `-32602`**（現行 `mcp.go` の不明ツール応答と整合）。未定義メソッド専用の標準コードは不明ツール / ターゲットに使わない。
- **`MC_TOL101` は `-32602`**。`MC_TOL401` / `MC_TOL901` / すべての `NP_*` / `SV_*` は `result.isError: true`。

---

## `CO` — Console Profile 固有（`/console/v0`・14 件）

| Code | `name` | `layer` | HTTP | `retryable` | 意味 |
| --- | --- | --- | ---: | :---: | --- |
| `CO_AUT201` | `CONSOLE_CLIENT_FORBIDDEN` | grant | 403 | false | 信頼済み Console クライアント以外からのアクセス（DCR / CIMD クライアントを含む） |
| `CO_AUT202` | `REAUTH_REQUIRED` | protocol | 403 | false | `reauth` 必須操作に対して `X-Suzume-Reauth` が未実施 / `action_scope` 不一致 / 期限切れ / 消費済み / `target_id` 不一致 |
| `CO_AUT203` | `CSRF_OR_ORIGIN_INVALID` | protocol | 403 | false | CSRF トークン / `Origin`・`Sec-Fetch-Site` 検証失敗 |
| `CO_AUT204` | `MFA_FAILED` | protocol | 401 | false | MFA 検証失敗（WebAuthn / Passkey / TOTP、詳細は非露出） |
| `CO_AUT205` | `CONSOLE_SESSION_EXPIRED` | protocol | 401 | false | 管理者セッション期限切れ / 失効済み（再ログイン必要。`/oauth/code/lookup` でも返る） |
| `CO_AUT206` | `CONSOLE_INVALID_DPOP_PROOF` | protocol | 401 | false | Console Profile（`/console/v0`）での DPoP（RFC 9449）証明不正 |
| `CO_AUT207` | `CONSOLE_INVALID_HTTP_SIGNATURE` | protocol | 401 | false | Console Profile（`/console/v0`）での RFC 9421 端末鍵署名（ECDSA P-256）検証失敗 |
| `CO_AUT208` | `CONSOLE_USE_DPOP_NONCE` | protocol | 401 | true | Console Profile（`/console/v0`）での DPoP-Nonce 必須 / 期限切れ（`DPoP-Nonce` 付与・再試行可） |
| `CO_AUT501` | `CONSOLE_RATE_LIMITED` | protocol | 429 | true | ログイン・MFA・`reauth`・8 桁コード照会・DCR 承認 API の失敗回数上限（段階バックオフ、上限 15 分、`Retry-After` 付与） |
| `CO_CFG101` | `INVALID_CONFIG` | protocol | 400 | false | 設定値バリデーションエラー（未知キー含む） |
| `CO_RES301` | `CONSOLE_RESOURCE_NOT_FOUND` | protocol | 404 | false | 対象ノード / クライアント / ルール / トークンが存在しない |
| `CO_RES401` | `PAIRING_STATE_CONFLICT` | protocol | 409 | false | ペアリング未確認または既に承認済み |
| `CO_RES402` | `LAST_ADMIN_PROTECTED` | protocol | 409 | false | 最後の Console 資格情報または最後の MFA 要素の削除・停止を拒否（ロックアウト防止） |
| `CO_SSE201` | `SSE_CHALLENGE_INVALID` | protocol | 401 | false | SSE 再接続チャレンジ不一致 / 期限切れ |

---

## `AP` — API Profile 固有（`/api/v0`・5 件）

| Code | `name` | `layer` | HTTP | `retryable` | 意味 |
| --- | --- | --- | ---: | :---: | --- |
| `AP_UPL101` | `UPLOAD_INVALID_CHUNK` | protocol | 400 | false | チャンク順序 / オフセット / サイズ不正 |
| `AP_UPL301` | `UPLOAD_NOT_FOUND` | protocol | 404 | false | アップロードセッションが存在しない |
| `AP_UPL302` | `UPLOAD_EXPIRED` | protocol | 410 | false | アップロードセッション期限切れ（ロングポーリングの正常タイムアウトは `200` 空応答） |
| `AP_UPL401` | `UPLOAD_CHECKSUM_MISMATCH` | protocol | 409 | false | 最終 SHA-256 検証不一致（分割アップロード完了時） |
| `AP_REQ101` | `INVALID_PAGINATION` | protocol | 400 | false | `cursor` / `limit` ページネーション指定不正 |

---

## `BO` — Board Profile 固有（`/board/v0`・6 件）

| Code | `name` | `layer` | HTTP | `retryable` | 意味 |
| --- | --- | --- | ---: | :---: | --- |
| `BO_RES301` | `BOARD_RESOURCE_NOT_FOUND` | protocol | 404 | false | Board / スレッド / メッセージが存在しない |
| `BO_RES302` | `RECIPIENT_NOT_FOUND` | protocol | 404 | false | 宛先主体が見つからない / 受信不可 |
| `BO_RES303` | `ATTACHMENT_NOT_FOUND` | protocol | 404 | false | 添付ファイル参照切れ（削除済みまたは失効） |
| `BO_REQ501` | `BOARD_PAYLOAD_TOO_LARGE` | protocol | 413 | false | メッセージ本文 / 添付上限超過 |
| `BO_AUT201` | `BOARD_ACCESS_DENIED` | grant | 403 | false | 閲覧・投稿・添付アクセス権限なし |
| `BO_SYS501` | `BOARD_RATE_LIMITED` | rate_limit | 429 | true | 投稿 / 送信レート制限超過 |

---

## 件数サマリー（機械集計用）

| 名前空間 | 件数 |
| --- | ---: |
| `NP` | 55 |
| `SV` | 58 |
| `MC` | 8 |
| `CO` | 14 |
| `AP` | 5 |
| `BO` | 6 |
| **合計** | **146** |

- `SV` の内訳: REQ 9・OAU 19・AUT 4・APR 4・GRD 3・FIL 10・SHR 4・DAV 2・SYS 3（計 58）。
- `NP` の内訳: SNP `v0.2.0` `errors.json` 55 件（`scope`: http 17・both 17・result 21）。全件 `layer` 確定済み。
- `MC` の内訳: `MC_PRO101`〜`MC_PRO103`・`MC_PRO301`（4） / `MC_TOL101`・`MC_TOL301`・`MC_TOL401`・`MC_TOL901`（4）（計 8）。
- `CO` の内訳: `CO_AUT201`〜`CO_AUT208`・`CO_AUT501` / `CO_CFG101` / `CO_RES301`・`CO_RES401`・`CO_RES402` / `CO_SSE201`（計 14）。
- 件数内訳の合計: 55 + 58 + 8 + 14 + 5 + 6 = **146**（重複 0）。
