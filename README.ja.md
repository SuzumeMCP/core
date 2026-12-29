<p align="center">
  <img src="https://raw.githubusercontent.com/SuzumeMCP/.github/main/assets/suzumemcp-banner.png" width="100%" alt="SuzumeMCP" />
</p>

<h1 align="center">SuzumeMCP</h1>
<p align="center"><b>💎 core — コアエンジン・共通プロトコル実装（予定: Go）</b></p>

<p align="center">
  <a href="https://suzumemcp.dttjp.com">🌐 公式サイト</a> ・
  <a href="https://github.com/SuzumeMCP">♡ GitHub Organization</a> ・
  <a href="https://github.com/SuzumeMCP/suzumemcp/releases">🎁 Releases</a> ・
  <a href="https://github.com/SuzumeMCP/plugins">🧸 Plugins</a>
</p>

<p align="center">
  <a href="README.md">English</a> ・ <b>日本語</b>
</p>

> 💎 **SuzumeMCP のコアエンジン・共通プロトコル実装** リポジトリです。
>
> ✨ *MCP を、どの端末からでも。*

> 🚧 **SuzumeMCP はセルフホスト専用です。** 公式のクラウド版・ホスト版・SaaS 版は存在しません。下の「セルフホスト専用」の節と [NOTICE](NOTICE) の商標条項を見てね。

## ✨ core について

- 🐤 予定言語: **Go**
- 🧩 位置づけ: MCP（Model Context Protocol）の中核ロジックと、各クライアント・プラグインが共有するプロトコル実装
- 🚧 現状: 初期構築済み（実装はこれから）

## 🏷️ リポジトリ名について

リポジトリ名は言語非依存の `core` としています（言語名を含めない）。言語移行時は隣に `core-<新言語>` を立て、切替日に旧リポジトリを `core-<旧言語>` へリネーム＆Archive する運用です。

## 🎁 リリース

- 🧪 **Alpha / Nightly（実験ビルド）**: このリポジトリの Releases（例: `v1.1.0-alpha.1`）。手動ダウンロードのみで、自動更新やパッケージリポジトリ（APT / DNF / AUR）には流しません
- 🚀 **PreRelease / Stable（統合リリース）**: [`SuzumeMCP/suzumemcp`](https://github.com/SuzumeMCP/suzumemcp/releases) から公開します

## 🔗 関連リンク

- 🏠 総括・仕様: <https://github.com/SuzumeMCP/suzumemcp>
- 📚 アーキテクチャ確定仕様: <https://github.com/SuzumeMCP/suzumemcp/blob/main/docs/architecture.md>
- 🗂️ API の Single Source of Truth: <https://github.com/SuzumeMCP/suzumemcp/tree/main/api>
- 🫧 WebUI クライアント: <https://github.com/SuzumeMCP/web>
- 🧸 プラグインレジストリ: <https://github.com/SuzumeMCP/plugins>
- 🌐 公式サイト: <https://suzumemcp.dttjp.com>

## 🐤 セルフホスト専用

SuzumeMCP は **セルフホストのソフトウェア** です。SuzumeMCP に **公式のクラウド版・ホスト版・マネージド SaaS 版はありません**。SuzumeMCP Organization は、SuzumeMCP の名前を使う第三者のホスティングサービスを運営しておらず、推奨もしていません。

- ✅ 自前のサーバーでの運用、改修、自社製品への組み込み、自社の顧客や従業員への提供は、Apache License 2.0 の下で歓迎します（良識ある企業の利用も歓迎）。
- ⚠️ SuzumeMCP を使ったサービスを運用する場合でも、SuzumeMCP 公式のサービスであるかのように表示したり、公式の推奨・提携・関連があると示唆したりしないでください。
- 🚫 **Apache License 2.0 第6条** に基づき、事前の書面による許可なく、「SuzumeMCP」の名称・ワードマーク・ロゴを、ホスティングサービスの名称・ドメイン・ブランディングや、公式の推奨・提携の宣伝に使用することはできません。詳しくは [NOTICE](NOTICE) を見てね。

## 🤝 コントリビューション

- [コントリビューションガイド](https://github.com/SuzumeMCP/.github/blob/main/CONTRIBUTING.md)
- [サポート](https://github.com/SuzumeMCP/.github/blob/main/SUPPORT.md)
- [セキュリティポリシー](https://github.com/SuzumeMCP/.github/blob/main/SECURITY.md)（脆弱性は Issue ではなく非公開で報告）
- [行動規範](https://github.com/SuzumeMCP/.github/blob/main/CODE_OF_CONDUCT.md)

## 📜 ライセンス

**Apache License 2.0** — Copyright 2026 SuzumeMCP Contributors。詳しくは [LICENSE](LICENSE) と [NOTICE](NOTICE) を見てね。
