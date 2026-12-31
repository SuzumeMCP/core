<p align="center">
  <img src="https://raw.githubusercontent.com/SuzumeMCP/.github/main/assets/suzumemcp-banner.png" width="100%" alt="SuzumeMCP" />
</p>

# server

<p align="center"><b>💎 server — SuzumeMCP Server：Go 製エンジン、4 Profile、正本仕様</b></p>

<p align="center">
  <a href="https://suzumemcp.dttjp.com">🌐 公式サイト</a> ・
  <a href="https://github.com/SuzumeMCP">♡ GitHub Organization</a> ・
  <a href="https://github.com/SuzumeMCP/suzumemcp/releases">🎁 Releases</a> ・
  <a href="https://github.com/SuzumeMCP/nodes">🧩 Nodes</a> ・
  <a href="https://github.com/SuzumeMCP/consoles">🖥️ Consoles</a>
</p>

<p align="center">
  <a href="README.md">English</a> ・ <b>日本語</b>
</p>

> 💎 **server** は **SuzumeMCP Server** のリポジトリです。MCP 接続を受け付け、外向き接続だけで動く Suzume Node Protocol（`v0.2.0`）で Node を調停し、4 つの標準 Profile を提供する Go 製エンジンの実装と、設計・OAuth・API・エラーカタログ・Profile の正本仕様を [`docs/`](docs/) に置いています。

## ✨ server が担うもの

- 🧠 **1 つのエンジン・薄い複数入口** — ドメインロジック（OAuth・主体・多層ガードレール・CAS・Mail・Board・イベント `seq`・Node 調停・監査ログ）は Server エンジンに 1 か所だけ置き、`/mcp`・`/node/v0`・`/console/v0`・`/api/v0`・`/f`・`/dav` はその上の薄いアダプタです。
- 🪪 **OAuth 2.0＆Opaque トークン** — Access / Refresh Token はすべて Opaque（CSPRNG 256 bit・DB にはハッシュのみ保存）。RFC 8707 `resource` による Audience 分離を強制し、Refresh Token の再利用検知時はトークンファミリー全体を即時失効します。
- 🔐 **完全パスワードレスの管理者認証** — WebAuthn / Passkey 優先、TOTP フォールバック、端末鍵 ECDSA P-256（DPoP `ES256` ／ RFC 9421 `tag: "suzume-console"`）。重要操作には `target_id` に紐づく単発消費の `reauth` が必須です。
- 🧩 **4 つの標準 Profile** — MCP・Console・API・Board。それぞれ `/.well-known/suzume-mcp` と `/profiles/{id}/` 配下にマニフェストとエラーカタログを持ちます。
- ⚠️ **統一エラーカタログ** — 6 名前空間・全 146 件（`NP` 55・`SV` 58・`MC` 8・`CO` 14・`AP` 5・`BO` 6）を `XX_XXX000` 形式で体系化しています。
- 🛟 **多層ガードレール** — 評価順は `disabled` / `stops` / `signs` ＞ `guardrails` ＞ `grants` ＞ 既定拒否。緊急停止とキルスイッチは即時に適用されます。

## 🧭 Profile 一覧

| Profile | ベースパス | 役割 | 認証 |
| :--- | :--- | :--- | :--- |
| **MCP Profile** | `/mcp` | AI 向け JSON-RPC 2.0（`2026-07-28` 正・ステートレス、`2025-11-25` / `2025-06-18` / `2025-03-26` 互換） | OAuth 2.0 Opaque Bearer / DPoP（`aud=mcp`）＋静的 Bearer |
| **Console Profile** | `/console/v0` | console-web / console-cli（＋将来のネイティブアプリ）向け Console API＋SSE。Console クライアントは接続時に `GET /api/v0/meta` で `api_version`・`features` を確認 | パスワードレスな Console セッション（`session_cookie_csrf`, `device_key_dpop`, `device_key_rfc9421`） |
| **API Profile** | `/api/v0` | 最小 HTTP API（`meta`・`events` long-poll・分割アップロード） | Opaque 主体トークン / OAuth Bearer / DPoP（`aud=api`） |
| **Board Profile** | `/board/v0` | 掲示板・AI メール・添付の CRUD | Opaque 主体トークン / OAuth Bearer / DPoP（`aud=board`） |

## 📚 ドキュメント（`docs/`）

| ファイル | 内容 |
| :--- | :--- |
| [`docs/suzumemcp-architecture-master.md`](docs/suzumemcp-architecture-master.md) | 親文書：Profile・認証・エラー名前空間・署名運用・確定事項 |
| [`docs/suzumemcp-spec-oauth-and-files.md`](docs/suzumemcp-spec-oauth-and-files.md) | OAuth・完全パスワードレス Console 認証・`reauth`・POSIX ファイルシステム |
| [`docs/suzumemcp-spec-v0.1.md`](docs/suzumemcp-spec-v0.1.md) | 機能一覧・エンドポイント一覧・MCP ツール・`std.*` 22 操作写像 |
| [`docs/suzumemcp-errors-draft.md`](docs/suzumemcp-errors-draft.md) | エラーコード体系：全 146 件の name・layer・HTTP ステータス・再試行可否 |
| [`docs/suzumemcp-profile-schema-draft.json`](docs/suzumemcp-profile-schema-draft.json) | `/.well-known/suzume-mcp` 索引と 4 Profile の `profile.json` サンプル |
| [`docs/snp-fps-roadmap-note.md`](docs/snp-fps-roadmap-note.md) | Suzume Node Protocol のリモート FPS 方針メモ（現行上限 10 fps・minor `v0.3.0` で 20 fps） |
| [`docs/suzumemcp-compatibility.md`](docs/suzumemcp-compatibility.md) | 互換性ルール・プロトコル別方針（MCP / SNP / Board / Console）・`GET /api/v0/meta` の確認・イベントとフック |
| [`docs/suzumemcp-server-implementation-plan.md`](docs/suzumemcp-server-implementation-plan.md) | M1〜M4 の実装設計・PR 分割（PR-01〜PR-16）：Go パッケージ構成・SQLite スキーマ・受け入れ条件 |
| [`docs/structured/`](docs/structured/) | `docs/` から生成した機械可読 JSON（全 146 件のエラーコード・Profile マニフェスト・`meta` / `schema.changed` 例・イベント・上限と TTL）と生成スクリプト `build_structured.py` |

## 🎁 リリース

- SuzumeMCP の統合 **Stable** / **PreRelease**（Server と全コンポーネントの整合が取れたビルド）は [`SuzumeMCP/suzumemcp` の Releases](https://github.com/SuzumeMCP/suzumemcp/releases) から公開されます。
- コンポーネント単体のビルドは、このリポジトリの Releases から公開されます。

## 🔗 関連リポジトリ

- 📡 プロトコル: [`SuzumeMCP/suzume-node-protocol`](https://github.com/SuzumeMCP/suzume-node-protocol) — Suzume Node Protocol `v0.2.0`
- 🖥️ コンソール: [`SuzumeMCP/consoles`](https://github.com/SuzumeMCP/consoles) ・ [`console-web`](https://github.com/SuzumeMCP/console-web) ・ [`console-cli`](https://github.com/SuzumeMCP/console-cli)
- 🧩 Nodes: [`SuzumeMCP/nodes`](https://github.com/SuzumeMCP/nodes)
- 🏠 統括: [`SuzumeMCP/suzumemcp`](https://github.com/SuzumeMCP/suzumemcp)
---

## 🐦 SuzumeMCP について

**SuzumeMCP** は、*MCP を、どの端末からでも。* を掲げるオープンソース・セルフホストの MCP（Model Context Protocol）エコシステムです。1 つの **Server**、外向き接続だけで動く **Suzume Node Protocol**（`v0.2.0`）、管理用の **コンソール**、あらゆる端末やサービスを安全に Server へつなぐ **Nodes** で構成されます。

### 🏠 リポジトリ

| リポジトリ | 役割 |
| :--- | :--- |
| [`SuzumeMCP/.github`](https://github.com/SuzumeMCP/.github) | Organization プロフィールと全リポジトリ共通のコミュニティファイル（Issue / PR テンプレート・セキュリティポリシー・コントリビューションガイド） |
| [`SuzumeMCP/server`](https://github.com/SuzumeMCP/server) | SuzumeMCP Server — Go 製エンジン、4 Profile（MCP / Console / API / Board）、`docs/` の正本仕様 |
| [`SuzumeMCP/suzume-node-protocol`](https://github.com/SuzumeMCP/suzume-node-protocol) | Suzume Node Protocol 公式仕様書・機械可読スキーマバンドル（`v0.2.0`） |
| [`SuzumeMCP/nodes`](https://github.com/SuzumeMCP/nodes) | 公式＆コミュニティ Nodes のカタログレジストリ（`registry.json`） |
| [`SuzumeMCP/consoles`](https://github.com/SuzumeMCP/consoles) | 管理コンソールのカタログ — `console-web` と `console-cli` をまとめて紹介 |
| [`SuzumeMCP/console-web`](https://github.com/SuzumeMCP/console-web) | 管理者 WebUI / PWA（Console Profile） |
| [`SuzumeMCP/console-cli`](https://github.com/SuzumeMCP/console-cli) | `suzumectl` — GUI 依存ゼロの管理者 CLI、クロスコンパイルで全 OS 対応 |
| [`SuzumeMCP/suzumemcp`](https://github.com/SuzumeMCP/suzumemcp) | 総合案内・リリース／配布アーキテクチャ・統合 Stable / PreRelease リリースの umbrella リポジトリ |
| [`SuzumeMCP/suzumemcp.github.io`](https://github.com/SuzumeMCP/suzumemcp.github.io) | ランディングページ・ドキュメントサイト・自動更新 JSON（`/update/stable.json`, `/update/prerelease.json`） |
| [`SuzumeMCP/apt`](https://github.com/SuzumeMCP/apt) | Debian / Ubuntu 向け APT リポジトリのメタデータ＆公開鍵（`/apt/`） |
| [`SuzumeMCP/rpm`](https://github.com/SuzumeMCP/rpm) | Fedora / RHEL 向け DNF/RPM リポジトリのメタデータ＆公開鍵（`/rpm/`） |

### 🌐 配信・ドキュメント

- 公式サイト: <https://suzumemcp.dttjp.com> ・ Organization: <https://github.com/SuzumeMCP>
- Releases: <https://github.com/SuzumeMCP/suzumemcp/releases>
- 自動更新 JSON: `https://suzumemcp.dttjp.com/update/stable.json` / `https://suzumemcp.dttjp.com/update/prerelease.json`
- パッケージリポジトリ: `https://suzumemcp.dttjp.com/apt/`（APT）・`https://suzumemcp.dttjp.com/rpm/`（DNF/RPM）
- 共通規約: [`REPOSITORY_LAYOUT.md`](https://github.com/SuzumeMCP/.github/blob/main/docs/REPOSITORY_LAYOUT.md) ・ [`CONVENTIONS.md`](https://github.com/SuzumeMCP/.github/blob/main/docs/CONVENTIONS.md)

### 🤝 コントリビューション

- [コントリビューションガイド](https://github.com/SuzumeMCP/.github/blob/main/CONTRIBUTING.md)（Apache License 2.0 ＋ DCO 署名）
- [サポート](https://github.com/SuzumeMCP/.github/blob/main/SUPPORT.md) ・ [セキュリティポリシー](https://github.com/SuzumeMCP/.github/blob/main/SECURITY.md) ・ [行動規範](https://github.com/SuzumeMCP/.github/blob/main/CODE_OF_CONDUCT.md)

## 🐤 セルフホスト専用

SuzumeMCP は **セルフホストのソフトウェア** です。SuzumeMCP に **公式のクラウド版・ホスト版・マネージド SaaS 版はありません**。SuzumeMCP Organization は、SuzumeMCP の名前を使う第三者のホスティングサービスを運営しておらず、推奨もしていません。

- ✅ 自前のサーバーでの運用、改修、自社製品への組み込み、自社の顧客や従業員への提供は、Apache License 2.0 の下で歓迎します（良識ある企業の利用も歓迎）。
- ⚠️ SuzumeMCP を使ったサービスを運用する場合でも、SuzumeMCP 公式のサービスであるかのように表示したり、公式の推奨・提携・関連があると示唆したりしないでください。
- 🚫 **Apache License 2.0 第6条** に基づき、事前の書面による許可なく、「SuzumeMCP」の名称・ワードマーク・ロゴを、ホスティングサービスの名称・ドメイン・ブランディングや、公式の推奨・提携の宣伝に使用することはできません。詳しくは [TRADEMARK.md](https://github.com/SuzumeMCP/.github/blob/main/TRADEMARK.md) と [NOTICE](NOTICE) を見てね。

## 📜 ライセンス

**Apache License 2.0** — Copyright 2026 SuzumeMCP Contributors。詳しくは [LICENSE](LICENSE) と [NOTICE](NOTICE) を見てね。
