# OCSP チェックの仕組み

[English](ocsp.md)

## 流れ

```mermaid
sequenceDiagram
    autonumber
    participant C as クライアント
    participant E as Envoy<br/>(TLS / HTTP connection manager)
    participant W as Wasm フィルタ<br/>(ocsp_check)
    participant O as OCSP レスポンダ
    participant R as router

    C->>E: mTLS ハンドシェイク
    E->>E: trusted_ca でチェーンを検証<br/>(失効は見ない)
    C->>E: HTTP リクエスト
    E->>E: x-forwarded-client-cert を設定 (SANITIZE_SET)
    E->>W: リクエストヘッダー
    W->>W: XFCC から証明書を取り出し<br/>埋め込み CA で CertID を作成
    W->>O: OCSP リクエスト (dispatch_http_call)
    Note over W: リクエストを一時停止
    O-->>W: OCSP レスポンス
    W->>W: 署名・CertID・thisUpdate / nextUpdate を検証
    alt certStatus = good
        W->>R: リクエストを再開
        R-->>C: 200
    else revoked / unknown / エラー / タイムアウト
        W-->>C: 403 client certificate rejected
    end
```

### TLS ハンドシェイク中に OCSP を確認する方法との違い

```mermaid
sequenceDiagram
    autonumber
    participant C as クライアント
    participant S as TLS サーバー
    participant K as OCSP 応答キャッシュ
    participant O as OCSP レスポンダ<br/>(証明書の AIA に記載)

    C->>S: ClientHello
    S-->>C: ServerHello / Certificate / CertificateRequest
    C->>S: Certificate / CertificateVerify
    S->>S: チェーンを検証
    S->>K: キャッシュはあるか
    alt キャッシュあり (nextUpdate まで)
        K-->>S: キャッシュ済みの応答
    else キャッシュなし
        S->>O: OCSP リクエスト
        O-->>S: OCSP レスポンス
        S->>K: nextUpdate まで保存
    end
    alt good
        S-->>C: Finished の後に HTTP
    else revoked
        S-->>C: TLS alert 44 certificate_revoked
    end
```

| | ハンドシェイク中に確認 | このリポジトリ |
|---|---|---|
| 確認するタイミング | TLS 接続ごとに 1 回 | HTTP リクエストごと |
| 失効していたとき | TLS alert を返して接続を切る | HTTP 403 を返す。接続は残る |
| OCSP の問い合わせ先 | 証明書の AIA に書かれた URL | 設定で固定 |
| キャッシュ | nextUpdate まで | なし |
| HTTP 以外のプロトコル | 確認できる | 確認できない |
| 証明書の受け渡し | TLS 層 | `x-forwarded-client-cert` ヘッダー |

## 各設定が必要な理由

- **`x-forwarded-client-cert`（XFCC）**: Wasm は `get_property` で TLS の情報を一部読めます（Subject、SAN、
  SHA-256 のハッシュ）が、証明書本体は読めません。OCSP の問い合わせにはシリアル番号と発行元の情報が要るので、
  Envoy に XFCC で PEM を渡させます。
  - `forward_client_cert_details: SANITIZE_SET`: クライアントが自分で付けた XFCC は捨てます。
  - `set_current_client_cert_details.cert: true`: URL エンコードした PEM（`Cert=`）を入れます。
- **CA の埋め込み**: CertID は発行元の名前と公開鍵のハッシュから作り、応答の署名は CA（または CA が発行した
  委任 Responder 証明書）で検証します。Wasm は実行時にファイルを読めないため、`trusted_ca` と同じファイルを
  `include_bytes!` でビルド時に埋め込みます。
- **cluster `ocsp_responder`**: Wasm はソケットを開けません。`dispatch_http_call` は cluster 名を指定して
  Envoy に送信を頼む関数で、名前解決と接続は Envoy が行います。
- **`authority`**: `dispatch_http_call` では `:authority` が必須で、cluster の定義から自動では補われません。
  CloudFront などの CDN は Host ヘッダーで振り分け先を決めます。
- **`dns_lookup_family: V4_ONLY`**: IPv6 で外に出られないサブネットに備えた予防です（既定の `AUTO` は AAAA を優先します）。

## プラグイン設定

```json
{
  "cluster": "ocsp_responder",
  "authority": "ocsp.acm-pca.<region>.amazonaws.com",
  "user_agent": "envoy-ocsp-check/0.1",
  "timeout_ms": 2000
}
```

`user_agent` と `timeout_ms` は省略できます。JSON が不正な場合、`on_configure` が false を返し、プラグインは起動しません。

## fail closed

`good` 以外はすべて 403 です。

| ケース | 該当する処理 |
|---|---|
| `revoked` / `unknown` | `evaluate` |
| Responder が 200 以外を返した | `on_http_call_response` |
| タイムアウト・接続失敗 | `:status` がなく、200 以外として扱う |
| 解析失敗・署名不正・CertID の不一致・thisUpdate / nextUpdate の範囲外 | `evaluate` |
| XFCC がない、証明書を解析できない | `start` |
| `dispatch_http_call` の失敗 | `start` |

理由は `ocsp_check: deny: <理由> in <ms> ms` としてログに出ます。

## AWS Private CA での注意点

- AWS Private CA で証明書を失効させてから、OCSP の応答に反映されるまで最大 60 分かかることがあります。
  参考: [プライベート証明書を取り消す](https://docs.aws.amazon.com/ja_jp/privateca/latest/userguide/PcaRevokeCert.html)
- OCSP のエンドポイントの前に独自の CloudFront（カスタム OCSP ドメイン）を置いて AWS WAF を付けると、
  `AWSManagedRulesCommonRuleSet`（`NoUserAgent_HEADER`）が User-Agent のないリクエストを拒否します。フィルターが `user_agent` を送るのはこのためです。
- カスタム OCSP ドメインと同じドメインのプライベートホストゾーンがプロキシの VPC にあると、名前が解決できず `dispatch_http_call` が失敗することがあります。
- 短期証明書モードでは、クライアント証明書の有効期間は最大 7 日です。
