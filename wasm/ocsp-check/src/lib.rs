//! クライアント証明書を OCSP で検証する Envoy HTTP フィルター (proxy-wasm)
//!
//! - クライアント証明書は Envoy が付与する `x-forwarded-client-cert` (Cert=...) から取得
//! - OCSP responder への問い合わせ先などはプラグイン設定 (JSON) で指定する
//! - `good` 以外 (revoked / unknown / 通信・解析・署名検証の失敗) はすべて 403 (fail closed)

pub mod ocsp;

#[cfg(target_arch = "wasm32")]
mod filter {
    use crate::ocsp::{self, Status};
    use der::DecodePem;
    use proxy_wasm::traits::{Context, HttpContext, RootContext};
    use proxy_wasm::types::{Action, ContextType, LogLevel};
    use serde::Deserialize;
    use std::rc::Rc;
    use std::time::{Duration, SystemTime, UNIX_EPOCH};
    use x509_cert::Certificate;
    use x509_ocsp::CertId;

    /// 信頼する CA。ビルド時に埋め込む (Envoy の trusted_ca と同じファイル)
    const CA_PEM: &[u8] = include_bytes!("../../../envoy/config-archive/etc/envoy/ca.crt");

    /// プラグイン設定 (config.yaml の `configuration`)
    #[derive(Deserialize)]
    struct Config {
        /// dispatch_http_call の送り先 cluster 名
        cluster: String,
        /// OCSP リクエストの Host ヘッダー
        authority: String,
        /// OCSP リクエストの User-Agent (WAF が User-Agent なしを拒否するため)
        #[serde(default = "default_user_agent")]
        user_agent: String,
        #[serde(default = "default_timeout_ms")]
        timeout_ms: u64,
    }

    fn default_user_agent() -> String {
        "envoy-ocsp-check/0.1".into()
    }
    fn default_timeout_ms() -> u64 {
        2000
    }

    proxy_wasm::main! {{
        proxy_wasm::set_log_level(LogLevel::Info);
        proxy_wasm::set_root_context(|_| -> Box<dyn RootContext> {
            Box::new(Root {
                ca: Rc::new(Certificate::from_pem(CA_PEM).expect("埋め込み CA が不正")),
                config: None,
            })
        });
    }}

    struct Root {
        ca: Rc<Certificate>,
        config: Option<Rc<Config>>,
    }

    impl Context for Root {}
    impl RootContext for Root {
        fn on_configure(&mut self, _: usize) -> bool {
            let raw = self.get_plugin_configuration().unwrap_or_default();
            match serde_json::from_slice::<Config>(&raw) {
                Ok(c) => {
                    log::info!("ocsp_check: cluster={} authority={}", c.cluster, c.authority);
                    self.config = Some(Rc::new(c));
                    true
                }
                Err(e) => {
                    // 設定不正ならプラグインを起動させない (fail closed)
                    log::error!("ocsp_check: invalid configuration: {e}");
                    false
                }
            }
        }
        fn get_type(&self) -> Option<ContextType> {
            Some(ContextType::HttpContext)
        }
        fn create_http_context(&self, _: u32) -> Option<Box<dyn HttpContext>> {
            Some(Box::new(Filter { ca: self.ca.clone(), config: self.config.clone(), cert_id: None, started: None }))
        }
    }

    struct Filter {
        ca: Rc<Certificate>,
        config: Option<Rc<Config>>,
        cert_id: Option<CertId>,
        /// フィルターに入った時刻 (処理時間の計測用)
        started: Option<SystemTime>,
    }

    impl Filter {
        /// フィルターに入ってからの経過時間 (ms)
        fn elapsed_ms(&self) -> f64 {
            self.started
                .and_then(|t| self.get_current_time().duration_since(t).ok())
                .map(|d| d.as_secs_f64() * 1000.0)
                .unwrap_or(0.0)
        }

        fn allow(&self) {
            log::info!("ocsp_check: allow in {:.3} ms", self.elapsed_ms());
            self.resume_http_request();
        }

        fn deny(&self, reason: &str) -> Action {
            log::warn!("ocsp_check: deny: {reason} in {:.3} ms", self.elapsed_ms());
            self.send_http_response(403, vec![("content-type", "text/plain")], Some(b"client certificate rejected\n"));
            Action::Pause
        }

        fn start(&mut self) -> Result<(), String> {
            let cfg = self.config.clone().ok_or("設定がない")?;
            let xfcc = self
                .get_http_request_header("x-forwarded-client-cert")
                .ok_or("x-forwarded-client-cert がない")?;
            let cert = ocsp::cert_from_xfcc(&xfcc)?;
            let id = ocsp::cert_id(&self.ca, &cert)?;
            let body = ocsp::build_request(&id)?;
            self.dispatch_http_call(
                &cfg.cluster,
                vec![
                    (":method", "POST"),
                    (":path", "/"),
                    (":authority", &cfg.authority),
                    ("user-agent", &cfg.user_agent),
                    ("content-type", "application/ocsp-request"),
                ],
                Some(&body),
                vec![],
                Duration::from_millis(cfg.timeout_ms),
            )
            .map_err(|e| format!("dispatch_http_call 失敗: {e:?}"))?;
            self.cert_id = Some(id);
            Ok(())
        }
    }

    impl HttpContext for Filter {
        fn on_http_request_headers(&mut self, _: usize, _: bool) -> Action {
            self.started = Some(self.get_current_time());
            match self.start() {
                Ok(()) => Action::Pause, // OCSP 応答を待つ
                Err(e) => self.deny(&e),
            }
        }
    }

    impl Context for Filter {
        fn on_http_call_response(&mut self, _: u32, _: usize, body_size: usize, _: usize) {
            let status = self.get_http_call_response_header(":status").unwrap_or_default();
            if status != "200" {
                self.deny(&format!("OCSP responder status={status}"));
                return;
            }
            let body = self.get_http_call_response_body(0, body_size).unwrap_or_default();
            let now = self
                .get_current_time()
                .duration_since(UNIX_EPOCH)
                .map(|d| d.as_secs())
                .unwrap_or(0);
            let id = match &self.cert_id {
                Some(id) => id,
                None => {
                    self.deny("CertID がない");
                    return;
                }
            };
            match ocsp::evaluate(&body, &self.ca, id, now) {
                Ok(Status::Good) => self.allow(),
                Ok(s) => {
                    self.deny(&format!("certStatus={s:?}"));
                }
                Err(e) => {
                    self.deny(&e);
                }
            }
        }
    }
}
