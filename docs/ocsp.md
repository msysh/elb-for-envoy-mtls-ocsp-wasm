# How the OCSP check works

[日本語](ocsp.ja.md)

## Flow

```mermaid
sequenceDiagram
    autonumber
    participant C as Client
    participant E as Envoy<br/>(TLS / HTTP connection manager)
    participant W as Wasm filter<br/>(ocsp_check)
    participant O as OCSP responder
    participant R as router

    C->>E: mTLS handshake
    E->>E: Verify the chain with trusted_ca<br/>(revocation is not checked)
    C->>E: HTTP request
    E->>E: Set x-forwarded-client-cert (SANITIZE_SET)
    E->>W: Request headers
    W->>W: Decode the certificate from XFCC<br/>Build CertID with the embedded CA
    W->>O: OCSP request (dispatch_http_call)
    Note over W: Request paused
    O-->>W: OCSP response
    W->>W: Verify signature, CertID, thisUpdate / nextUpdate
    alt certStatus = good
        W->>R: Resume the request
        R-->>C: 200
    else revoked / unknown / error / timeout
        W-->>C: 403 client certificate rejected
    end
```

### Compared with checking OCSP during the TLS handshake

```mermaid
sequenceDiagram
    autonumber
    participant C as Client
    participant S as TLS server
    participant K as OCSP cache
    participant O as OCSP responder<br/>(from the certificate's AIA)

    C->>S: ClientHello
    S-->>C: ServerHello / Certificate / CertificateRequest
    C->>S: Certificate / CertificateVerify
    S->>S: Verify the chain
    S->>K: Cached response?
    alt cached (until nextUpdate)
        K-->>S: Cached response
    else not cached
        S->>O: OCSP request
        O-->>S: OCSP response
        S->>K: Store until nextUpdate
    end
    alt good
        S-->>C: Finished, then HTTP
    else revoked
        S-->>C: TLS alert 44 certificate_revoked
    end
```

| | Handshake-time check | This repository |
|---|---|---|
| When | Once per TLS connection | Every HTTP request |
| Revoked | TLS alert, connection closed | HTTP 403, connection kept |
| OCSP responder | URL in the certificate's AIA | Fixed in the configuration |
| Cache | Until nextUpdate | None |
| Non-HTTP protocols | Checked | Not checked |
| Certificate source | TLS layer | `x-forwarded-client-cert` header |

## Why each piece is needed

- **`x-forwarded-client-cert` (XFCC)**: Wasm can read some TLS attributes with `get_property`
  (subject, SANs, SHA-256 digest), but not the certificate itself. The OCSP request needs the serial number
  and the issuer, so Envoy passes the PEM through XFCC.
  - `forward_client_cert_details: SANITIZE_SET` drops any XFCC header sent by the client.
  - `set_current_client_cert_details.cert: true` adds the URL-encoded PEM (`Cert=`).
- **Embedded CA**: the CertID is built from the issuer name and key hashes, and the response signature is
  verified against the CA (or a delegated responder certificate issued by the CA). Wasm cannot read files at
  runtime, so the CA certificate is embedded with `include_bytes!` from the same file used for `trusted_ca`.
- **Cluster `ocsp_responder`**: Wasm cannot open sockets. `dispatch_http_call` asks Envoy to send the request
  to a cluster, and Envoy does DNS resolution and the connection.
- **`authority`**: `dispatch_http_call` requires `:authority`, and Envoy does not fill it in from the cluster.
  CDNs such as CloudFront route by the Host header.
- **`dns_lookup_family: V4_ONLY`**: a precaution for subnets without IPv6 egress (the default `AUTO` prefers AAAA).

## Plugin configuration

```json
{
  "cluster": "ocsp_responder",
  "authority": "ocsp.acm-pca.<region>.amazonaws.com",
  "user_agent": "envoy-ocsp-check/0.1",
  "timeout_ms": 2000
}
```

`user_agent` and `timeout_ms` are optional. If the JSON is invalid, `on_configure` returns false and the plugin does not start.

## Fail closed

Everything except `good` returns 403:

| Case | Where |
|---|---|
| `revoked` / `unknown` | `evaluate` |
| Responder returned non-200 | `on_http_call_response` |
| Timeout / connection failure | no `:status`, treated as non-200 |
| Parse error, bad signature, CertID mismatch, outside thisUpdate / nextUpdate | `evaluate` |
| No XFCC header, certificate cannot be decoded | `start` |
| `dispatch_http_call` failed | `start` |

The reason is logged as `ocsp_check: deny: <reason> in <ms> ms`.

## Notes on AWS Private CA

- When you revoke a certificate in AWS Private CA, OCSP responses may take up to 60 minutes to reflect the new status.
  See [Revoke a private certificate](https://docs.aws.amazon.com/privateca/latest/userguide/PcaRevokeCert.html).
- If you put your own CloudFront in front of the OCSP endpoint (custom OCSP domain) and attach AWS WAF,
  `AWSManagedRulesCommonRuleSet` (`NoUserAgent_HEADER`) blocks requests without a User-Agent. This is why the filter sends `user_agent`.
- If the proxy's VPC has a private hosted zone for the same domain as your custom OCSP domain, the name may not resolve
  and `dispatch_http_call` fails.
- With short-lived certificate mode, client certificates are valid for at most 7 days.
