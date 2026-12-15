# ELB for Envoy: mTLS + OCSP check with a Wasm filter

[日本語](README.ja.md)

Envoy can verify a client certificate chain (`trusted_ca`) and a static CRL, but it cannot check client
certificate revocation against an OCSP responder. This repository adds that check as a proxy-wasm HTTP filter
(Rust) and runs it on [Elastic Load Balancing for Envoy](https://docs.aws.amazon.com/elasticloadbalancing/latest/elbproxy/).

```
client ──mTLS──▶ ELB for Envoy
                  ├─ TLS : verify the client certificate chain with trusted_ca (/etc/envoy/ca.crt)
                  ├─ HTTP connection manager : put the certificate into x-forwarded-client-cert (SANITIZE_SET)
                  ├─ Wasm simple     : logs request / response (template, does nothing)
                  ├─ Wasm ocsp_check : OCSP request ──HTTP──▶ OCSP responder (e.g. AWS Private CA)
                  │                    verify signature / CertID / validity
                  │                    good → continue, anything else → 403
                  └─ router (direct_response 200)
```

See [docs/ocsp.md](docs/ocsp.md) for how it works and the comparison with handshake-time OCSP checking.

## Contents

| Path | Description |
|---|---|
| `envoy/config.yaml` | Envoy bootstrap configuration (template) |
| `envoy/config-archive/` | Contents of the configuration archive (extracted to `/` on the proxy) |
| `wasm/ocsp-check/` | OCSP check filter. `src/ocsp.rs` is the proxy-wasm-independent logic with unit tests |
| `wasm/simple/` | Minimal filter template that only logs |
| `build.sh` | Builds both filters and creates `envoy/config-archive.zip` |

## Prerequisites

You need the following (this repository does not create AWS resources):

- An ELB for Envoy proxy (Envoy 1.40) whose subnets can reach the OCSP responder (outbound HTTP/80)
- An ACM certificate associated with the proxy (server certificate)
- A CA that issues client certificates and runs an OCSP responder, e.g. AWS Private CA with OCSP enabled
  - The OCSP response must be signed with ECDSA (P-256 / P-384, SHA-256 / SHA-384), either by the CA itself or by a delegated responder certificate issued by the CA
- Rust (rustup) with the `wasm32-wasip1` target, and `zip`

```bash
rustup target add wasm32-wasip1
```

## Usage

### 1. Put the CA certificate

Save the certificate of the CA that issues the client certificates (PEM) as `envoy/config-archive/etc/envoy/ca.crt` (see `ca.crt.example`).
The same file is embedded into `ocsp_check.wasm` at build time and used by Envoy as `trusted_ca`,
so rebuild after changing it.

### 2. Edit `envoy/config.yaml`

- `arn:aws:acm:<region>:<account-id>:certificate/<xxxxx>`: the ARN of the ACM certificate (server certificate) associated with the proxy (replace `<region>`, `<account-id>` and the certificate ID `<xxxxx>`)
- `ocsp.acm-pca.<region>.amazonaws.com` (2 places: `authority` and the `ocsp_responder` cluster): your OCSP responder host

### 3. Build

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

### 4. Apply to the proxy

```bash
PROXY_ARN="arn:aws:elasticloadbalancing:<region>:<account-id>:proxy/<proxy-name>:<xxxxx>"

aws elb-proxy update-proxy-configuration \
  --proxy-identifier ${PROXY_ARN} \
  --configuration-file configurationBytes@=fileb://$(pwd)/envoy/config.yaml \
  --configuration-archive configurationBytes@=fileb://$(pwd)/envoy/config-archive.zip
```

Wasm modules are loaded when Envoy starts, so send the configuration file together with the archive
when you update the Wasm (an archive-only update does not restart Envoy).

To see the filter logs (`info`) in CloudWatch Logs (`/aws/elb-proxy/<proxy-name>`), set the proxy attribute
`envoy.log_level=info`.

### 5. Check

`good.crt` / `revoked.crt` are client certificates issued by the CA (valid / revoked).

```bash
DOMAIN="<your-domain>"                                       # domain name of the server certificate
PROXY_DNS="<proxy-name>-<xxxxx>.elb-proxy.<region>.on.aws"   # DNS name of the proxy

curl --connect-to ${DOMAIN}:443:${PROXY_DNS}:443 \
  --cert good.crt --key good.key \
  https://${DOMAIN}/                                   # 200 Your proxy is running

curl --connect-to ${DOMAIN}:443:${PROXY_DNS}:443 \
  --cert revoked.crt --key revoked.key \
  https://${DOMAIN}/                                   # 403 client certificate rejected

curl --connect-to ${DOMAIN}:443:${PROXY_DNS}:443 \
  https://${DOMAIN}/                                   # TLS alert: certificate required
```

Logs:

```
wasm log simple: simple: #2 request /
wasm log ocsp_check: ocsp_check: allow in 20.323 ms
wasm log ocsp_check: ocsp_check: deny: certStatus=Revoked in 18.914 ms
```

## Limitations

- Revoked certificates are rejected with HTTP 403; the TLS connection itself is established
- One OCSP request per HTTP request (no cache)
- The OCSP responder is fixed in the configuration (the AIA extension of the certificate is not used)
- Only HTTP traffic is checked (it is an HTTP filter)
- The Wasm filter is an experimental feature of Envoy

## Tests

```bash
cd wasm/ocsp-check && cargo test
```

The test data in `wasm/ocsp-check/testdata/` is generated with a dummy CA by `testdata/gen.sh` (OpenSSL 3 is required).

## License

[Apache License 2.0](LICENSE)
