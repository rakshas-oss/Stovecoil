//! Explicit allowlist and resource policy for low-impact live HTTP probing.
use std::net::IpAddr;
use serde::{Deserialize, Serialize};
use url::Url;

/// Only safe, body-less discovery methods are supported by the first live probe tier.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "UPPERCASE")]
pub enum ProbeMethod {
    /// Retrieve response metadata without a response body.
    Head,
    /// Retrieve a bounded response body for protocol/configuration inspection.
    Get,
}

/// Exact target and execution authorization for one live assessment.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct NetworkAuthorization {
    /// Operator or tenant identity.
    pub principal: String,
    /// Exact approved URL authorities, including explicit non-default ports.
    pub allowed_authorities: Vec<String>,
    /// Exact approved URL paths. Wildcards are deliberately unsupported.
    pub allowed_paths: Vec<String>,
    /// IP addresses approved by the operator for this authority.
    pub approved_addresses: Vec<String>,
    /// Permitted HTTP methods.
    pub permitted_methods: Vec<ProbeMethod>,
    /// Unix expiry time in seconds.
    pub expires_at_unix: u64,
    /// Audit correlation identifier.
    pub audit_id: String,
    /// Maximum total requests for this assessment.
    pub max_requests: u32,
    /// Maximum concurrent requests.
    pub max_concurrency: u16,
    /// Maximum aggregate request rate.
    pub requests_per_second: u16,
    /// Per-request timeout in milliseconds.
    pub timeout_ms: u32,
    /// Maximum response bytes read by the probe engine.
    pub max_response_bytes: u32,
    /// Maximum redirects; each redirect must be re-authorized.
    pub max_redirects: u8,
}

/// A proposed live HTTP probe. It contains no request body or arbitrary headers.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct LiveProbeRequest {
    /// Stable job identifier.
    pub job_id: String,
    /// Approved HTTP(S) URL.
    pub url: String,
    /// Safe request method.
    pub method: ProbeMethod,
}

/// Validate the request and authorization before any DNS lookup or socket operation.
pub fn validate_live_probe(
    request: &LiveProbeRequest,
    authorization: &NetworkAuthorization,
    now_unix: u64,
) -> Result<Url, NetworkPolicyError> {
    if request.job_id.is_empty() || authorization.principal.is_empty() || authorization.audit_id.is_empty() {
        return Err(NetworkPolicyError::MissingIdentity);
    }
    if authorization.expires_at_unix <= now_unix {
        return Err(NetworkPolicyError::AuthorizationExpired);
    }
    if authorization.max_requests == 0 || authorization.max_requests > 1_000
        || authorization.max_concurrency == 0 || authorization.max_concurrency > 16
        || authorization.requests_per_second == 0 || authorization.requests_per_second > 10
        || authorization.timeout_ms == 0 || authorization.timeout_ms > 10_000
        || authorization.max_response_bytes == 0 || authorization.max_response_bytes > 1_048_576
        || authorization.max_redirects > 3 {
        return Err(NetworkPolicyError::InvalidLimits);
    }
    if !authorization.permitted_methods.contains(&request.method) {
        return Err(NetworkPolicyError::MethodNotAuthorized);
    }
    let parsed = Url::parse(&request.url).map_err(|_| NetworkPolicyError::InvalidUrl)?;
    if !matches!(parsed.scheme(), "http" | "https")
        || parsed.host_str().is_none()
        || !parsed.username().is_empty()
        || parsed.password().is_some()
        || parsed.fragment().is_some() {
        return Err(NetworkPolicyError::InvalidUrl);
    }
    let authority = match parsed.port() {
        Some(port) => format!("{}:{port}", parsed.host_str().unwrap_or_default()),
        None => parsed.host_str().unwrap_or_default().to_ascii_lowercase(),
    }.to_ascii_lowercase();
    if !authorization.allowed_authorities.iter().any(|item| item.to_ascii_lowercase() == authority) {
        return Err(NetworkPolicyError::AuthorityNotAuthorized);
    }
    if !authorization.allowed_paths.iter().any(|path| path == parsed.path()) {
        return Err(NetworkPolicyError::PathNotAuthorized);
    }
    Ok(parsed)
}

/// Reject DNS results unless every resolved address is explicitly approved.
/// Connect to a validated address directly; do not resolve the hostname again at connect time.
pub fn validate_resolved_addresses(
    authorization: &NetworkAuthorization,
    resolved: &[IpAddr],
) -> Result<(), NetworkPolicyError> {
    if resolved.is_empty() {
        return Err(NetworkPolicyError::NoResolvedAddresses);
    }
    let approved: Result<Vec<IpAddr>, _> = authorization.approved_addresses.iter()
        .map(|value| value.parse()).collect();
    let approved = approved.map_err(|_| NetworkPolicyError::InvalidApprovedAddress)?;
    if resolved.iter().any(|address| !approved.contains(address)) {
        return Err(NetworkPolicyError::ResolvedAddressNotAuthorized);
    }
    Ok(())
}

/// Live-network policy failures.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum NetworkPolicyError {
    /// Required identity is missing.
    MissingIdentity,
    /// Authorization has expired.
    AuthorizationExpired,
    /// Resource ceilings are invalid or excessive.
    InvalidLimits,
    /// URL is malformed or uses an unsupported scheme or URL feature.
    InvalidUrl,
    /// URL authority is not explicitly authorized.
    AuthorityNotAuthorized,
    /// URL path is not explicitly authorized.
    PathNotAuthorized,
    /// HTTP method is not authorized.
    MethodNotAuthorized,
    /// DNS returned no addresses.
    NoResolvedAddresses,
    /// An operator-approved address is malformed.
    InvalidApprovedAddress,
    /// DNS returned an address outside the approved pinned set.
    ResolvedAddressNotAuthorized,
}
impl std::fmt::Display for NetworkPolicyError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result { write!(f, "{self:?}") }
}
impl std::error::Error for NetworkPolicyError {}

#[cfg(test)]
mod tests {
    use super::*;
    fn auth() -> NetworkAuthorization {
        NetworkAuthorization {
            principal: "operator:lab".into(),
            allowed_authorities: vec!["lab.example.test".into()],
            allowed_paths: vec!["/".into(), "/health".into()],
            approved_addresses: vec!["192.0.2.10".into()],
            permitted_methods: vec![ProbeMethod::Head, ProbeMethod::Get],
            expires_at_unix: 2_000,
            audit_id: "audit-123".into(),
            max_requests: 20,
            max_concurrency: 2,
            requests_per_second: 2,
            timeout_ms: 2_000,
            max_response_bytes: 32_768,
            max_redirects: 0,
        }
    }
    #[test]
    fn permits_only_exact_authorized_http_target() {
        let request = LiveProbeRequest { job_id: "job-1".into(), url: "https://lab.example.test/health".into(), method: ProbeMethod::Head };
        assert!(validate_live_probe(&request, &auth(), 1_000).is_ok());
        let denied = LiveProbeRequest { url: "https://other.example.test/health".into(), ..request };
        assert_eq!(validate_live_probe(&denied, &auth(), 1_000).err(), Some(NetworkPolicyError::AuthorityNotAuthorized));
    }
    #[test]
    fn rejects_expired_authorization_and_unapproved_paths() {
        let request = LiveProbeRequest { job_id: "job-1".into(), url: "https://lab.example.test/admin".into(), method: ProbeMethod::Get };
        assert_eq!(validate_live_probe(&request, &auth(), 2_000).err(), Some(NetworkPolicyError::AuthorizationExpired));
        assert_eq!(validate_live_probe(&request, &auth(), 1_000).err(), Some(NetworkPolicyError::PathNotAuthorized));
    }
    #[test]
    fn rejects_credentials_and_unapproved_dns_answers() {
        let request = LiveProbeRequest { job_id: "job-1".into(), url: "https://user:pass@lab.example.test/".into(), method: ProbeMethod::Head };
        assert_eq!(validate_live_probe(&request, &auth(), 1_000).err(), Some(NetworkPolicyError::InvalidUrl));
        assert_eq!(validate_resolved_addresses(&auth(), &["192.0.2.11".parse().unwrap()]), Err(NetworkPolicyError::ResolvedAddressNotAuthorized));
    }
    #[test]
    fn rejects_excessive_limits() {
        let mut policy = auth();
        policy.max_requests = 1_001;
        let request = LiveProbeRequest { job_id: "job-1".into(), url: "https://lab.example.test/".into(), method: ProbeMethod::Head };
        assert_eq!(validate_live_probe(&request, &policy, 1_000).err(), Some(NetworkPolicyError::InvalidLimits));
    }
}
