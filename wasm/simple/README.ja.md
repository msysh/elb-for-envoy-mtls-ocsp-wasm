# simple: 何もしない Wasm フィルター

[English](README.md)

proxy-wasm（Rust）の最小構成の雛形です。リクエストとレスポンスをそのまま通し、info レベルで `simple: ...` をログに出します。

## ビルド

```bash
rustup target add wasm32-wasip1
cargo build --release --target wasm32-wasip1
# -> target/wasm32-wasip1/release/simple.wasm
```

`../../build.sh` を実行すると、ビルドして `envoy/config-archive/etc/envoy/wasm/simple.wasm` にコピーします。

## Envoy の設定

`http_filters` の router の前に追加します（`envoy/config.yaml` を参照）。

```yaml
- name: envoy.filters.http.wasm
  typed_config:
    "@type": type.googleapis.com/envoy.extensions.filters.http.wasm.v3.Wasm
    config:
      name: simple
      # 任意: on_configure に渡される (get_plugin_configuration)
      configuration:
        "@type": type.googleapis.com/google.protobuf.StringValue
        value: "{}"
      vm_config:
        runtime: envoy.wasm.runtime.v8    # ELB for Envoy は V8 のみ
        code:
          local:
            filename: /etc/envoy/wasm/simple.wasm
```

ログは CloudWatch Logs（`/aws/elb-proxy/<proxy-name>`）に `wasm log simple: simple: ...` として出ます。
見るにはプロキシ属性 `envoy.log_level=info` を設定してください。

## 構造

- `Root`（`RootContext`）: プラグインごとに 1 つ。プラグイン設定を読み、リクエストごとに HTTP コンテキストを作ります。
- `Filter`（`HttpContext`）: リクエストごとに 1 つ。`on_http_request_headers` / `on_http_response_headers` で `Action::Continue` を返します。
- `proxy_wasm::main!` が Root を登録します。これがないとビルドは通っても動きません。
