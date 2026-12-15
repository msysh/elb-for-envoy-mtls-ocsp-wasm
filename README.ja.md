# ELB for Envoy: mTLS と Wasm フィルターによる OCSP チェック

[English](README.md)

Envoy はクライアント証明書のチェーン（`trusted_ca`）と静的な CRL で検証できますが、OCSP Responder に
クライアント証明書の失効を問い合わせる機能はありません。このリポジトリでは、その確認を proxy-wasm の
HTTP フィルター（Rust）として実装し、[Elastic Load Balancing for Envoy](https://docs.aws.amazon.com/ja_jp/elasticloadbalancing/latest/elbproxy/) 上で動かします。

```
client ──mTLS──▶ ELB for Envoy
                  ├─ TLS : trusted_ca (/etc/envoy/ca.crt) でクライアント証明書のチェーンを検証
                  ├─ HTTP connection manager : 証明書を x-forwarded-client-cert に設定 (SANITIZE_SET)
                  ├─ Wasm simple     : リクエスト / レスポンスをログに出すだけ (雛形)
                  ├─ Wasm ocsp_check : OCSP リクエスト ──HTTP──▶ OCSP Responder (例: AWS Private CA)
                  │                    署名・CertID・有効期間を検証
                  │                    good なら通過、それ以外は 403
                  └─ router (direct_response 200)
```

仕組みと、TLS ハンドシェイク中に OCSP を確認する一般的な方法との違いは [docs/ocsp.ja.md](docs/ocsp.ja.md) を参照してください。

## 構成

| パス | 内容 |
|---|---|
| `envoy/config.yaml` | Envoy の bootstrap 設定（テンプレート） |
| `envoy/config-archive/` | configuration archive の中身（プロキシの `/` に展開される） |
| `wasm/ocsp-check/` | OCSP チェックのフィルター。`src/ocsp.rs` は proxy-wasm に依存しない判定ロジックと単体テスト |
| `wasm/simple/` | ログを出すだけの最小構成の雛形 |
| `build.sh` | 2 つのフィルターをビルドし、`envoy/config-archive.zip` を作る |

## 前提

次のものを用意してください（このリポジトリは AWS リソースを作りません）。

- ELB for Envoy のプロキシ（Envoy 1.40）。サブネットから OCSP Responder に外向きの HTTP（80）で届くこと
- プロキシに関連付けた ACM 証明書（サーバー証明書）
- クライアント証明書を発行し、OCSP Responder を持つ CA（例: OCSP を有効にした AWS Private CA）
  - OCSP 応答の署名は ECDSA（P-256 / P-384、SHA-256 / SHA-384）であること。署名者は CA 自身か、CA が発行した委任 Responder 証明書
- Rust（rustup）と `wasm32-wasip1` ターゲット、`zip`

```bash
rustup target add wasm32-wasip1
```

## 使い方

### 1. CA 証明書を置く

クライアント証明書を発行する CA の証明書（PEM 形式）を `envoy/config-archive/etc/envoy/ca.crt` として保存します（`ca.crt.example` を参照）。
同じファイルがビルド時に `ocsp_check.wasm` に埋め込まれ、Envoy の `trusted_ca` としても使われます。
差し替えたら再ビルドしてください。

### 2. `envoy/config.yaml` を書き換える

- `arn:aws:acm:<region>:<account-id>:certificate/<xxxxx>`: プロキシに関連付けた ACM 証明書（サーバー証明書）の ARN（`<region>`、`<account-id>`、証明書 ID の `<xxxxx>` を置き換える）
- `ocsp.acm-pca.<region>.amazonaws.com`（`authority` と cluster `ocsp_responder` の 2 か所）: OCSP Responder のホスト名

### 3. ビルドする

```bash
./build.sh
```

```
envoy/config-archive.zip
└── etc/envoy/
    ├── ca.crt
    └── wasm/
        ├── ocsp_check.wasm
        └── simple.wasm
```

### 4. プロキシに反映する

```bash
PROXY_ARN="arn:aws:elasticloadbalancing:<region>:<account-id>:proxy/<proxy-name>:<xxxxx>"

aws elb-proxy update-proxy-configuration \
  --proxy-identifier ${PROXY_ARN} \
  --configuration-file configurationBytes@=fileb://$(pwd)/envoy/config.yaml \
  --configuration-archive configurationBytes@=fileb://$(pwd)/envoy/config-archive.zip
```

Wasm は Envoy の起動時に読み込まれます。archive だけの更新では Envoy は再起動しないので、Wasm を更新するときは設定ファイルも一緒に送ってください。

フィルターのログ（`info`）を CloudWatch Logs（`/aws/elb-proxy/<proxy-name>`）で見るには、プロキシ属性 `envoy.log_level=info` を設定します。

### 5. 確認する

`good.crt` / `revoked.crt` は、CA が発行したクライアント証明書（有効なもの / 失効させたもの）です。

```bash
DOMAIN="<your-domain>"                                       # サーバー証明書のドメイン名
PROXY_DNS="<proxy-name>-<xxxxx>.elb-proxy.<region>.on.aws"   # プロキシの DNS 名

curl --connect-to ${DOMAIN}:443:${PROXY_DNS}:443 \
  --cert good.crt --key good.key \
  https://${DOMAIN}/                                   # 200 Your proxy is running

curl --connect-to ${DOMAIN}:443:${PROXY_DNS}:443 \
  --cert revoked.crt --key revoked.key \
  https://${DOMAIN}/                                   # 403 client certificate rejected

curl --connect-to ${DOMAIN}:443:${PROXY_DNS}:443 \
  https://${DOMAIN}/                                   # TLS alert: certificate required
```

ログの例です。

```
wasm log simple: simple: #2 request /
wasm log ocsp_check: ocsp_check: allow in 20.323 ms
wasm log ocsp_check: ocsp_check: deny: certStatus=Revoked in 18.914 ms
```

## 制限事項

- 失効した証明書は HTTP 403 で拒否します。TLS 接続そのものは確立します
- HTTP リクエストごとに OCSP を問い合わせます（キャッシュなし）
- OCSP Responder は設定で固定です（証明書の AIA 拡張は使いません）
- HTTP の通信だけが対象です（HTTP フィルターのため）
- Wasm フィルターは Envoy の experimental な機能です

## テスト

```bash
cd wasm/ocsp-check && cargo test
```

`wasm/ocsp-check/testdata/` のテストデータは、`testdata/gen.sh` でダミーの CA から作っています（OpenSSL 3 が必要）。

## ライセンス

[Apache License 2.0](LICENSE)
