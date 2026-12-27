# core

**SuzumeMCP のコアエンジン・共通プロトコル実装** リポジトリです。

- 予定言語: **Go**
- 位置づけ: MCP（Model Context Protocol）の中核ロジックと、各クライアント・プラグインが共有するプロトコル実装
- 現状: 初期構築済み（実装はこれから）

## リポジトリ名について

リポジトリ名は言語非依存の `core` としています（言語名を含めない）。言語移行時は隣に `core-<新言語>` を立て、切替日に旧リポジトリを `core-<旧言語>` へリネーム＆Archive する運用です。

## リリース

- **Alpha / Nightly（実験ビルド）**: このリポジトリの Releases（例: `v1.1.0-alpha.1`）。手動ダウンロードのみで、自動更新やパッケージリポジトリ（APT / DNF / AUR）には流しません
- **PreRelease / Stable（統合リリース）**: [`SuzumeMCP/suzumemcp`](https://github.com/SuzumeMCP/suzumemcp/releases) から公開します

## 関連リンク

- 総括・仕様: <https://github.com/SuzumeMCP/suzumemcp>
- アーキテクチャ確定仕様: <https://github.com/SuzumeMCP/suzumemcp/blob/main/docs/architecture.md>
- API の Single Source of Truth: <https://github.com/SuzumeMCP/suzumemcp/tree/main/api>
- WebUI クライアント: <https://github.com/SuzumeMCP/web>
- プラグインレジストリ: <https://github.com/SuzumeMCP/plugins>
- 公式サイト: <https://suzumemcp.dttjp.com>

## コントリビューション

- [コントリビューションガイド](https://github.com/SuzumeMCP/.github/blob/main/CONTRIBUTING.md)
- [サポート](https://github.com/SuzumeMCP/.github/blob/main/SUPPORT.md)
- [セキュリティポリシー](https://github.com/SuzumeMCP/.github/blob/main/SECURITY.md)（脆弱性は Issue ではなく非公開で報告）
- [行動規範](https://github.com/SuzumeMCP/.github/blob/main/CODE_OF_CONDUCT.md)

## ライセンス

MIT — Copyright (c) 2026 SuzumeMCP Contributors
