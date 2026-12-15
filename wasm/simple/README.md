# simple: a Wasm filter that does nothing

[日本語](README.ja.md)

A minimal proxy-wasm (Rust) template. It passes requests and responses through unchanged and logs
`simple: ...` at info level.

## Build

```bash
rustup target add wasm32-wasip1
cargo build --release --target wasm32-wasip1
# -> target/wasm32-wasip1/release/simple.wasm
```

`../../build.sh` builds it and copies it to `envoy/config-archive/etc/envoy/wasm/simple.wasm`.

## Envoy configuration

Add it before the router in `http_filters` (see `envoy/config.yaml`):

```yaml
- name: envoy.filters.http.wasm
  typed_config:
    "@type": type.googleapis.com/envoy.extensions.filters.http.wasm.v3.Wasm
    config:
      name: simple
      # optional: passed to on_configure (get_plugin_configuration)
      configuration:
        "@type": type.googleapis.com/google.protobuf.StringValue
        value: "{}"
      vm_config:
        runtime: envoy.wasm.runtime.v8    # ELB for Envoy supports V8 only
        code:
          local:
            filename: /etc/envoy/wasm/simple.wasm
```

Logs appear in CloudWatch Logs (`/aws/elb-proxy/<proxy-name>`) as `wasm log simple: simple: ...`.
Set the proxy attribute `envoy.log_level=info` to see them.

## Structure

- `Root` (`RootContext`): one per plugin. Reads the plugin configuration and creates an HTTP context per request.
- `Filter` (`HttpContext`): one per request. `on_http_request_headers` / `on_http_response_headers` return `Action::Continue`.
- `proxy_wasm::main!` registers the root context. Without it the module builds but never runs.
