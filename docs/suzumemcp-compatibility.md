# SuzumeMCP 互換性ルール・プロトコル方針（確定版）

更新日: 2026-12-31

## 1. 対象と正本

| 対象 | 正本の置き場所 |
| --- | --- |
| Suzume Node Protocol（SNP） | `SuzumeMCP/suzume-node-protocol`（`SPEC.md` / `protocol.json` / `operations.json` / `errors.json`） |
| Server API・設計・エラー・Profile 仕様 | `SuzumeMCP/server` の `server/docs/`（この文書を含む） |
| Org 共通規約（鍵運用・命名・リポジトリ構成） | `SuzumeMCP/.github` の `.github/docs/`（`CONVENTIONS.md` / `REPOSITORY_LAYOUT.md`） |
| `suzumemcp` | 総合案内と統合リリース（Stable / PreRelease）の窓口のみ |
| Console API の定義（`openapi-console.yaml`・SSE イベント定義） | `server` に置く（専用リポジトリは作らない） |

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

## 4. Server の版・機能の返却と Console の確認

- Server は `GET /api/v0/meta` で `version`（Server バージョン）に加え、`api_version`（API 版）と `features`（有効な機能の一覧）を返す。
- Console クライアント（console-web / console-cli / 将来のネイティブアプリ）は**接続時に `GET /api/v0/meta` を確認**し、`api_version` と `features` から自分の対応範囲を判断する（対応外の機能は呼び出さない）。
- `api_version`・`features` のキー名・型の最終確定は実装時に行い、確定後はこの文書と `suzumemcp-spec-v0.1.md` を更新する。

## 5. イベント・フック

- **フックは `/api/v0/events` を読む**。`/api/v0` は `events` と分割アップロードのために残す（`/mcp` と二重持ちしない）。
- **Board の更新通知**: `schema.changed` イベント（事実のみ・AI への命令は書かない）＋ポーリング確認のみでも可。既存の `board.updated` との役割分担は、`board.updated` が投稿・スレッドなど Board 内容の更新、`schema.changed` が形式（スキーマ）の変更の通知。
- **Console のイベント配信**: 必要になるまで SSE のみ（`/console/v0/events`）。WebSocket は必要になった時点で検討する。

## 6. 未確定（実装時に確定）

- `/api/v0/meta` の `api_version`・`features` のキー名・型。
- `schema.changed` イベントの詳細（`seq` / `stream_epoch` の載せ方など項目仕様）。
