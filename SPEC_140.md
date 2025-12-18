Stage140 Specification

Stage140: SPHINCS+ Signature Engine Boundary (Pluggable Design)
MIT License © 2025 Motohiro Suzuki

1. 目的（Purpose）

Stage140 の目的は、SPHINCS+ を Python で“無理に完全実装すること”ではない。

本段階の狙いは以下である：

署名方式を プロトコルから分離する

署名サイズ・計算量が極端に大きくなっても
QSP プロトコル全体が壊れないことを証明する

Stage139 で確立した
ERRORフレーム＋例外正規化が、署名方式に依存せず成立することを確認する

👉 「SPHINCS+ を載せられる構造」そのものを完成させる段階

2. スコープ（Scope）
In Scope（この段階で行うこと）

署名処理を Signature Engine として抽象化

HMAC署名（既存）を Baseline Engine として維持

SPHINCS+ を想定した Pluggable Engine（stub / boundary） を導入

巨大署名・検証失敗・遅延があっても

プロトコルが壊れない

エラーが正規化される
ことを確認

Out of Scope（この段階ではやらない）

SPHINCS+ の完全Python実装

高速化・実運用性能の最適化

実鍵管理・実KMS連携

QUIC/TLSとの性能比較（次段階）

3. 設計方針（Design Principles）
3.1 署名エンジン分離

署名方式は以下の 共通インターフェース を持つ：

sign(msg: bytes) -> bytes
verify(msg: bytes, sig: bytes) -> bool
name -> str
max_sig_size -> int


プロトコル本体は：

署名方式の中身を一切知らない

署名サイズ・計算量を仮定しない

3.2 エンジン種別
HMACSignatureEngine（既存）

Stage139までの実装

比較用・ベースライン

SPHINCSPlusSignatureEngine（Stage140）

Pythonネイティブ完全実装は行わない

以下のいずれかを許容：

ダミー巨大署名生成（サイズ境界テスト）

外部C実装を想定したラッパ構造

verify失敗・例外発生は必ず正規化

4. エラーハンドリング（Error Semantics）

Stage139 の失敗モデルを そのまま継承する。

署名関連エラーの扱い
状況	挙動
verify == False	ERROR frame → CLOSE
署名サイズ超過	ERROR frame (SIG_TOO_LARGE)
署名例外	ERROR frame (SIG_ENGINE_ERROR)
未対応署名	ERROR frame (UNSUPPORTED_SIGNATURE)

※ Python例外をそのまま外に出さないことが必須。

5. 期待される動作（Expected Behavior）
正常系

HMACエンジン使用時は Stage139 と同一挙動

SPHINCS+エンジン使用時でも

HANDSHAKE が成立すれば通信継続

TEXT/REKEY/CLOSE が仕様通り動作

異常系

巨大署名・検証失敗・例外発生時でも

サーバはクラッシュしない

セッションは安全に終了

ログに意味のある理由が残る

6. テスト計画（Tests）
必須テスト

正常通信（HMAC / SPHINCS+ stub）

署名検証失敗テスト

巨大署名フレーム投入

fuzz 混在テスト

ベンチ（性能測定ではなく安定性確認）

成功条件

server crash = 0

失敗は必ず ERROR or CLOSE に収束

Stage139 と同一の失敗モデルを維持

7. Stage140 完了条件（Exit Criteria）

Stage140 は以下を満たした時に完了とする：

署名方式を差し替えてもプロトコルが壊れない

SPHINCS+ を想定した巨大署名でも transport が破綻しない

ERRORフレームと例外正規化が完全に機能する

次段階（QUIC/TLS比較 or 本番C実装差し替え）に進める

8. 意義（Why Stage140 Matters）

Stage140 は、

「ポスト量子署名を“安全に扱えるプロトコルかどうか”を決定づける段階

であり、暗号方式の優劣以前に
設計の完成度を示すマイルストーンである。

License

MIT License © 2025 Motohiro Suzuki