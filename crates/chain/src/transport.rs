//! HTTP, behind a trait so that tests and other clients can stand in.

use crate::ChainError;

/// An HTTP answer.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Response {
    /// Status code.
    pub status: u16,
    /// Body, as text.
    pub body: String,
}

/// Blocking HTTP.
pub trait Transport {
    /// GET `url`.
    fn get(&self, url: &str) -> Result<Response, ChainError>;
    /// POST `body` to `url`, with extra headers.
    fn post(&self, url: &str, body: &str, headers: &[(&str, &str)])
        -> Result<Response, ChainError>;
}

/// The default transport: `ureq` with rustls.
#[cfg(feature = "http")]
pub struct HttpTransport {
    agent: ureq::Agent,
}

/// Largest answer accepted. The biggest transaction fits in 8 MB of hex.
#[cfg(feature = "http")]
const MAX_BODY: u64 = 16 << 20;

#[cfg(feature = "http")]
impl HttpTransport {
    /// A client with a 30-second timeout that follows no redirects, so that
    /// credentials go nowhere but the address given.
    pub fn new() -> Self {
        let agent = ureq::Agent::config_builder()
            .timeout_global(Some(std::time::Duration::from_secs(30)))
            .http_status_as_error(false)
            .max_redirects(0)
            .user_agent("silent-receipts")
            .build()
            .into();
        HttpTransport { agent }
    }

    fn finish(
        result: Result<ureq::http::Response<ureq::Body>, ureq::Error>,
    ) -> Result<Response, ChainError> {
        let mut response = result.map_err(|e| ChainError::Transport(e.to_string()))?;
        let status = response.status().as_u16();
        let body = response
            .body_mut()
            .with_config()
            .limit(MAX_BODY)
            .read_to_string()
            .map_err(|e| ChainError::Transport(e.to_string()))?;
        Ok(Response { status, body })
    }
}

#[cfg(feature = "http")]
impl Default for HttpTransport {
    fn default() -> Self {
        Self::new()
    }
}

#[cfg(feature = "http")]
impl Transport for HttpTransport {
    fn get(&self, url: &str) -> Result<Response, ChainError> {
        Self::finish(self.agent.get(url).call())
    }

    fn post(
        &self,
        url: &str,
        body: &str,
        headers: &[(&str, &str)],
    ) -> Result<Response, ChainError> {
        let mut request = self.agent.post(url);
        for (name, value) in headers {
            request = request.header(*name, *value);
        }
        Self::finish(request.send(body))
    }
}
