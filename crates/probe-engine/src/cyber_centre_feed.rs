//! Bounded client for the Canadian Centre for Cyber Security advisory feed.
use reqwest::{header, redirect::Policy, Client};
use stovecoil_core::{
    parse_cyber_centre_feed, CyberCentreAdvisory, CyberCentreFeedError, FeedSyncCheckpoint,
};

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

/// Result of a conditional Cyber Centre feed request.
#[derive(Debug)]
pub enum CyberCentreFetchResult {
    /// The server confirmed that the cached snapshot is still current.
    NotModified,
    /// A new complete feed snapshot and its response validators.
    Modified {
        advisories: Vec<CyberCentreAdvisory>,
        checkpoint: FeedSyncCheckpoint,
    },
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
        match self.fetch_advisories_conditional(None, "unspecified".to_owned()).await? {
            CyberCentreFetchResult::Modified { advisories, .. } => Ok(advisories),
            CyberCentreFetchResult::NotModified => Err(CyberCentreClientError::NotModifiedWithoutCheckpoint),
        }
    }

    /// Fetch the feed using validators from the last successfully reconciled snapshot.
    ///
    /// A 304 response returns `NotModified` and deliberately carries no replacement
    /// checkpoint: callers must preserve their existing index and checkpoint unchanged.
    /// A 200 response returns a fully parsed snapshot and a checkpoint candidate; callers
    /// should commit both atomically only after successful reconciliation and persistence.
    pub async fn fetch_advisories_conditional(
        &self,
        previous: Option<&FeedSyncCheckpoint>,
        fetched_at: String,
    ) -> Result<CyberCentreFetchResult, CyberCentreClientError> {
        let mut request = self.client.get(CYBER_CENTRE_FEED_ENDPOINT);
        if let Some(checkpoint) = previous {
            if let Some(etag) = checkpoint.etag.as_deref() {
                let value = header::HeaderValue::from_str(etag)
                    .map_err(|_| CyberCentreClientError::InvalidValidator)?;
                request = request.header(header::IF_NONE_MATCH, value);
            }
            if let Some(last_modified) = checkpoint.last_modified.as_deref() {
                let value = header::HeaderValue::from_str(last_modified)
                    .map_err(|_| CyberCentreClientError::InvalidValidator)?;
                request = request.header(header::IF_MODIFIED_SINCE, value);
            }
        }

        let response = request.send().await
            .map_err(|error| CyberCentreClientError::Transport(error.to_string()))?;
        if response.status() == reqwest::StatusCode::NOT_MODIFIED {
            return if previous.is_some() {
                Ok(CyberCentreFetchResult::NotModified)
            } else {
                Err(CyberCentreClientError::NotModifiedWithoutCheckpoint)
            };
        }
        if !response.status().is_success() {
            return Err(CyberCentreClientError::HttpStatus(response.status().as_u16()));
        }
        if response.content_length().is_some_and(|length| length > MAX_FEED_BYTES as u64) {
            return Err(CyberCentreClientError::ResponseTooLarge);
        }

        let etag = bounded_response_header(&response, header::ETAG, 1024)?;
        let last_modified = bounded_response_header(&response, header::LAST_MODIFIED, 256)?;
        let mut response = response;
        let mut body = Vec::with_capacity(
            response.content_length().unwrap_or(0).min(MAX_FEED_BYTES as u64) as usize,
        );
        while let Some(chunk) = response.chunk().await
            .map_err(|error| CyberCentreClientError::Transport(error.to_string()))?
        {
            if body.len().saturating_add(chunk.len()) > MAX_FEED_BYTES {
                return Err(CyberCentreClientError::ResponseTooLarge);
            }
            body.extend_from_slice(&chunk);
        }
        let feed = std::str::from_utf8(&body).map_err(|_| CyberCentreClientError::InvalidUtf8)?;
        let advisories = parse_cyber_centre_feed(feed).map_err(CyberCentreClientError::Feed)?;
        if fetched_at.trim().is_empty() || fetched_at.len() > 128 {
            return Err(CyberCentreClientError::InvalidFetchedAt);
        }
        Ok(CyberCentreFetchResult::Modified {
            advisories,
            checkpoint: FeedSyncCheckpoint { etag, last_modified, fetched_at },
        })
    }
}

fn bounded_response_header(
    response: &reqwest::Response,
    name: header::HeaderName,
    max_len: usize,
) -> Result<Option<String>, CyberCentreClientError> {
    let Some(value) = response.headers().get(name) else { return Ok(None) };
    let value = value.to_str().map_err(|_| CyberCentreClientError::InvalidValidator)?;
    if value.len() > max_len {
        return Err(CyberCentreClientError::InvalidValidator);
    }
    Ok(Some(value.to_owned()))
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
    /// HTTP validator was malformed or exceeded its bound.
    InvalidValidator,
    /// A 304 response arrived without a prior checkpoint to validate.
    NotModifiedWithoutCheckpoint,
    /// Caller-supplied successful-fetch timestamp was empty or oversized.
    InvalidFetchedAt,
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
