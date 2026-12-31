# リモート配信 FPS 方針メモ（公的ロードマップ）

更新日: 2026-12-31  
状態: 確定（公的方針）  
対象契約: `SuzumeMCP/suzume-node-protocol` `v0.2.0`（現行・無変更）  
配置先想定:
- `server/docs/snp-fps-roadmap-note.md`（運用方針の正本）
- `suzume-node-protocol` の Issue / Roadmap に同内容を転記（`v0.2.0` タグ自体は書き換えない）

---

## 1. 確定方針

1. **当面の上限は `10 fps`**（SNP `v0.2.0` の `operations.json`: `live_options.fps` `1..10`, 既定 `5`、`protocol.json`: `default_limits.live_rate_limit_per_sec: 10` をそのまま維持）。
2. **将来の SNP minor 更新（`v0.3.0` 予定）で上限を `20 fps` まで引き上げる**。
3. **`20 fps` を超える引き上げは行わない**（CPU / エンコード / 帯域負荷が高いため）。

## 2. 現行先行テストベッド（`sMCPHub`）との差異の扱い

- `sMCPHub`（`DTT-JP/mcphub` `v0.3.0-Suzume.7`, `smcp.dttjp.com`）および `DTT-JP/mcphub-webui`（PR #30 / #31）は、暫定的に最大 `60 fps` を許容している（**SNP `v0.2.0` 契約からの既知の暫定逸脱**）。
- `sMCPHub` のテストベッドはそのまま維持し、**SuzumeMCP 本実装（`server` / `node-windows` / `console-web`）から `10 fps` 上限に落とす**。
- 将来 WebUI 等がローカル保存値（`30` / `60`）を復元する場合は、サーバーが返す上限値にクランプして `400` ループを防ぐ。

## 3. 将来 SNP `v0.3.0`（20 fps 化）時の変更・互換チェックリスト

### 契約側（`suzume-node-protocol`）
- `protocol.json`: `protocol_minor: 3`, `spec_patch: 0`, `spec_release: "v0.3.0"`, `default_limits.live_rate_limit_per_sec` 見直し（負荷抑えなら `10` 据え置き〜`20`）
- `operations.json`: `protocol_version: "0.3"`, `std.desktop.screenshot` の `live_options.fps.maximum: 10 → 20`
- `errors.json`: `protocol_version: "0.3"`（コード追加なし）
- `SPEC.md` / `SPEC.ja.md`: `1..10 → 1..20` と混在時互換ルール追記
- `SHA256SUMS.txt` と Ed25519 `.sig` 再生成（オフライン契約鍵で手動署名）

### 混在環境での安全ルール
- **Server → 旧 Node（`protocol_minor < 3`）**: `min(requested, 10)` にクランプして投入（旧 Node の `TRN101` 失敗防止）。
- **Node 側**: `min(live_options.fps, live_rate_limit_per_sec, 上限)` にクランプ。
- **REST / MCP 入力境界**: 範囲外（`0`, `-1`, 上限超過）はクランプせず **`400`（`SV_REQ102` / `MC_TOL101`）** で拒否。

### 事前確認しておく既存コードの注意点（`sMCPHub` からの移植時）
- `internal/snp/bundle.go`: `VerifyBundleBytes()` の `b.ProtocolMinor != 2` 固定は、将来の `v0.3.0` で停止するため **`b.ProtocolMajor == 0 && b.ProtocolMinor >= 2`** に変更しておく。
- `internal/hub/live_screen.go`: `liveHighFPSThreshold = 30`（30 fps 以上で JPEG 品質を 55 に落とす閾値）は上限 10 / 20 fps では死にコードになるため、本実装では撤去するか `15`（20 fps 時のみ有効）へ再設計する。
