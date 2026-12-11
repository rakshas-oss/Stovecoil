//! Bounded HTTP(S) transport primitives for explicitly authorized probes.
use std::{net::{IpAddr, SocketAddr}, time::{SystemTime, UNIX_EPOCH}};
use reqwest::{redirect::Policy, Client, StatusCode};
use stovecoil_core::{
    validate_live_probe, validate_resolved_addresses, LiveProbeRequest,
    NetworkAuthorization, NetworkPolicyError, ProbeMethod,
};

fn unix_time_ms() -> Result<u64, LiveTransportError> {
    let millis = SystemTime::now().duration_since(UNIX_EPOCH)
        .map_err(|_| LiveTransportError::ClockUnavailable)?.as_millis();
    u64::try_from(millis).map_err(|_| LiveTransportError::ClockUnavailable)
}

/// Metadata captured from one completed live HTTP request.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct LiveProbeEvidence {
    /// Assessment job identifier.
    pub job_id: String,
    /// Authorization audit identifier.
    pub audit_id: String,
    /// Canonical URL requested.
    pub url: String,
    /// HTTP method used.
    pub method: ProbeMethod,
    /// HTTP response status.
    pub status: u16,
    /// Content type, when supplied by the server.
    pub content_type: Option<String>,
    /// Server identification header, when supplied.
    pub server: Option<String>,
    /// Number of response body bytes consumed (zero for HEAD).
    pub body_bytes_read: u64,
    /// Whether the body exceeded the configured read ceiling.
    pub body_truncated: bool,
    /// IP addresses explicitly pinned for this connection.
    pub pinned_addresses: Vec<IpAddr>,
    /// Unix timestamp in milliseconds immediately before the HTTP request is sent.
    pub started_at_unix_ms: u64,
    /// Unix timestamp in milliseconds after the bounded response has been consumed.
    pub completed_at_unix_ms: u64,
}

/// Errors from policy validation or the bounded HTTP transport.
#[derive(Debug)]
pub enum LiveTransportError {
    /// The request or authorization was rejected.
    Policy(NetworkPolicyError),
    /// The system clock is before the Unix epoch.
    ClockUnavailable,
    /// The URL has no usable TCP port.
    MissingPort,
    /// The HTTP client could not be configured.
    Client(String),
    /// The request failed, timed out, or TLS verification failed.
    Request(String),
    /// The server returned a redirect; redirects are not followed in this tier.
    RedirectRejected(StatusCode),
}
impl std::fmt::Display for LiveTransportError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Policy(error) => write!(f, "authorization rejected: {error}"),
            Self::ClockUnavailable => write!(f, "system clock unavailable"),
            Self::MissingPort => write!(f, "URL has no usable port"),
            Self::Client(error) => write!(f, "HTTP client configuration failed: {error}"),
            Self::Request(error) => write!(f, "HTTP request failed: {error}"),
            Self::RedirectRejected(status) => write!(f, "redirect rejected: HTTP {status}"),
        }
    }
}
impl std::error::Error for LiveTransportError {}

/// Execute one authorized HEAD or bounded GET request against operator-pinned addresses.
///
/// The original URL hostname remains the TLS identity and HTTP authority. DNS is
/// overridden with the supplied, validated socket addresses; system proxies are
/// disabled so they cannot bypass the pinned destination. Redirects are never
/// followed automatically. Dropping this future cancels the in-flight request.
pub async fn execute_live_probe(
    request: &LiveProbeRequest,
    authorization: &NetworkAuthorization,
    pinned_addresses: &[IpAddr],
) -> Result<LiveProbeEvidence, LiveTransportError> {
    let now = SystemTime::now().duration_since(UNIX_EPOCH)
        .map_err(|_| LiveTransportError::ClockUnavailable)?.as_secs();
    let url = validate_live_probe(request, authorization, now)
        .map_err(LiveTransportError::Policy)?;
    validate_resolved_addresses(authorization, pinned_addresses)
        .map_err(LiveTransportError::Policy)?;
    let host = url.host_str().ok_or(LiveTransportError::MissingPort)?;
    let port = url.port_or_known_default().ok_or(LiveTransportError::MissingPort)?;
    let socket_addresses: Vec<SocketAddr> = pinned_addresses.iter()
        .copied().map(|ip| SocketAddr::new(ip, port)).collect();

    let client = Client::builder()
        .no_proxy()
        .redirect(Policy::none())
        .timeout(std::time::Duration::from_millis(u64::from(authorization.timeout_ms)))
        .resolve_to_addrs(host, &socket_addresses)
        .build()
        .map_err(|error| LiveTransportError::Client(error.to_string()))?;

    let method = match request.method {
        ProbeMethod::Head => reqwest::Method::HEAD,
        ProbeMethod::Get => reqwest::Method::GET,
    };
    let started_at_unix_ms = unix_time_ms()?;
    let mut response = client.request(method, url.clone()).send().await
        .map_err(|error| LiveTransportError::Request(error.to_string()))?;
    let status = response.status();
    if status.is_redirection() {
        return Err(LiveTransportError::RedirectRejected(status));
    }

    let content_type = response.headers().get(reqwest::header::CONTENT_TYPE)
        .and_then(|value| value.to_str().ok()).map(str::to_owned);
    let server = response.headers().get(reqwest::header::SERVER)
        .and_then(|value| value.to_str().ok()).map(str::to_owned);

    let mut body_bytes_read = 0_u64;
    let mut body_truncated = false;
    if request.method == ProbeMethod::Get {
        let ceiling = u64::from(authorization.max_response_bytes);
        let declared_too_large = response.content_length().is_some_and(|length| length > ceiling);
        while body_bytes_read < ceiling {
            let Some(chunk) = response.chunk().await
                .map_err(|error| LiveTransportError::Request(error.to_string()))? else { break };
            let remaining = ceiling - body_bytes_read;
            if chunk.len() as u64 > remaining {
                body_bytes_read += remaining;
                body_truncated = true;
                break;
            }
            body_bytes_read += chunk.len() as u64;
        }
        if body_bytes_read == ceiling && !body_truncated {
            if declared_too_large {
                body_truncated = true;
            } else if let Some(chunk) = response.chunk().await
                .map_err(|error| LiveTransportError::Request(error.to_string()))? {
                body_truncated = !chunk.is_empty();
            }
        }
    }

    let completed_at_unix_ms = unix_time_ms()?;
    Ok(LiveProbeEvidence {
        job_id: request.job_id.clone(),
        audit_id: authorization.audit_id.clone(),
        url: url.to_string(),
        method: request.method,
        status: status.as_u16(),
        content_type,
        server,
        body_bytes_read,
        body_truncated,
        pinned_addresses: pinned_addresses.to_vec(),
        started_at_unix_ms,
        completed_at_unix_ms,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn transport_error_types_are_sendable() {
        fn assert_send<T: Send>() {}
        assert_send::<LiveTransportError>();
    }
}
