//! Bounded client for the Canadian Centre for Cyber Security advisory feed.
use reqwest::{header, redirect::Policy, Client};
use stovecoil_core::{parse_cyber_centre_feed, CyberCentreAdvisory, CyberCentreFeedError};

const CYBER_CENTRE_FEED_ENDPOINT: &str =
    "https://www.cyber.gc.ca/api/cccs/rss/v1/get?feed=alerts_advisories&lang=en";
const MAX_FEED_BYTES: usize = 16 * 1024 * 1024;

/// Read-only client for the official Canadian Cyber Centre alerts/advisories feed.
///
/// It contacts one fixed government endpoint, does not follow redirects, does not
/// inherit proxy settings and never follows advisory links or downloads attachments.
pub struct CyberCentreFeedClient {
    client: Client,
}

impl CyberCentreFeedClient {
    /// Construct a client with bounded request time and strict transport defaults.
    pub fn new() -> Result<Self, CyberCentreClientError> {
        let client = Client::builder()
            .no_proxy()
            .redirect(Policy::none())
            .timeout(std::time::Duration::from_secs(20))
            .user_agent("Stovecoil-Cyber-Centre-Intelligence/0.1")
            .default_headers({
                let mut headers = header::HeaderMap::new();
                headers.insert(
                    header::ACCEPT,
                    header::HeaderValue::from_static("application/atom+xml, application/rss+xml, application/xml"),
                );
                headers
            })
            .build()
            .map_err(|error| CyberCentreClientError::Transport(error.to_string()))?;
        Ok(Self { client })
    }

    /// Fetch and normalize the official English alerts-and-advisories feed.
    pub async fn fetch_advisories(&self) -> Result<Vec<CyberCentreAdvisory>, CyberCentreClientError> {
        let response = self
            .client
            .get(CYBER_CENTRE_FEED_ENDPOINT)
            .send()
            .await
            .map_err(|error| CyberCentreClientError::Transport(error.to_string()))?;
        if !response.status().is_success() {
            return Err(CyberCentreClientError::HttpStatus(response.status().as_u16()));
        }
        if response.content_length().is_some_and(|length| length > MAX_FEED_BYTES as u64) {
            return Err(CyberCentreClientError::ResponseTooLarge);
        }
        let mut response = response;
        let mut body = Vec::with_capacity(
            response.content_length().unwrap_or(0).min(MAX_FEED_BYTES as u64) as usize,
        );
        while let Some(chunk) = response
            .chunk()
            .await
            .map_err(|error| CyberCentreClientError::Transport(error.to_string()))?
        {
            if body.len().saturating_add(chunk.len()) > MAX_FEED_BYTES {
                return Err(CyberCentreClientError::ResponseTooLarge);
            }
            body.extend_from_slice(&chunk);
        }
        let feed = std::str::from_utf8(&body)
            .map_err(|_| CyberCentreClientError::InvalidUtf8)?;
        parse_cyber_centre_feed(feed).map_err(CyberCentreClientError::Feed)
    }
}

/// Errors from the official Cyber Centre feed transport.
#[derive(Debug)]
pub enum CyberCentreClientError {
    /// Remote server returned a non-success status.
    HttpStatus(u16),
    /// Feed response exceeded the configured byte ceiling.
    ResponseTooLarge,
    /// Feed was not valid UTF-8.
    InvalidUtf8,
    /// HTTP transport failed.
    Transport(String),
    /// Feed parsing or validation failed.
    Feed(CyberCentreFeedError),
}

impl std::fmt::Display for CyberCentreClientError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{self:?}")
    }
}

impl std::error::Error for CyberCentreClientError {}
