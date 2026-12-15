//! リクエスト / レスポンスをそのまま通し、各コールバックで info ログを出すだけ。

use proxy_wasm::traits::{Context, HttpContext, RootContext};
use proxy_wasm::types::{Action, ContextType, LogLevel};

proxy_wasm::main! {{
    proxy_wasm::set_log_level(LogLevel::Info);
    proxy_wasm::set_root_context(|_| -> Box<dyn RootContext> { Box::new(Root) });
}}

/// プラグイン (VM) 単位のコンテキスト。設定の読み込みや HTTP コンテキストの生成を行う
struct Root;

impl Context for Root {}

impl RootContext for Root {
    /// config.yaml の `configuration` が渡される。不正なら false を返すと起動しない
    fn on_configure(&mut self, _plugin_configuration_size: usize) -> bool {
        let config = self.get_plugin_configuration().unwrap_or_default();
        log::info!("simple: on_configure ({} bytes)", config.len());
        true
    }

    fn get_type(&self) -> Option<ContextType> {
        Some(ContextType::HttpContext)
    }

    /// リクエスト (ストリーム) ごとに呼ばれる
    fn create_http_context(&self, context_id: u32) -> Option<Box<dyn HttpContext>> {
        Some(Box::new(Filter { context_id }))
    }
}

/// リクエスト単位のコンテキスト
struct Filter {
    context_id: u32,
}

impl Context for Filter {}

impl HttpContext for Filter {
    fn on_http_request_headers(&mut self, _num_headers: usize, _end_of_stream: bool) -> Action {
        let path = self.get_http_request_header(":path").unwrap_or_default();
        log::info!("simple: #{} request {}", self.context_id, path);
        Action::Continue
    }

    fn on_http_response_headers(&mut self, _num_headers: usize, _end_of_stream: bool) -> Action {
        let status = self.get_http_response_header(":status").unwrap_or_default();
        log::info!("simple: #{} response {}", self.context_id, status);
        Action::Continue
    }
}
