//! Validated, serializable receipts for completed live HTTP probes.
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::net::IpAddr;
use stovecoil_core::{
    validate_live_probe, validate_resolved_addresses, LiveProbeRequest, NetworkAuthorization,
    ProbeMethod,
};
use crate::LiveProbeEvidence;

/// Versioned record of one completed, authorized live probe.
///
/// The address list is explicitly the operator-pinned candidate set. It is not
/// evidence of the actual peer socket address. Receipts are validation records,
/// not digital signatures or proof that the remote service produced truthful data.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct LiveAssessmentReceipt {
    /// Receipt schema version.
    pub schema_version: u16,
    /// Stable assessment identifier supplied by the orchestrator.
    pub assessment_id: String,
    /// SHA-256 fingerprint of the exact serialized authorization snapshot.
    pub authorization_sha256: String,
    /// Operator or tenant identity from the authorization.
    pub principal: String,
    /// Authorization audit identifier.
    pub audit_id: String,
    /// Probe job identifier.
    pub job_id: String,
    /// Canonical requested URL.
    pub requested_url: String,
    /// HTTP method used.
    pub method: ProbeMethod,
    /// HTTP response status.
    pub status: u16,
    /// Response content type, when present.
    pub content_type: Option<String>,
    /// Server header, when present.
    pub server: Option<String>,
    /// Number of response bytes consumed.
    pub body_bytes_read: u64,
    /// Whether the configured response ceiling truncated the read.
    pub body_truncated: bool,
    /// Operator-pinned candidate addresses; not the observed peer address.
    pub pinned_candidate_addresses: Vec<IpAddr>,
    /// Unix request-start timestamp in milliseconds.
    pub started_at_unix_ms: u64,
    /// Unix completion timestamp in milliseconds.
    pub completed_at_unix_ms: u64,
}

/// Receipt construction or validation failed.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum ReceiptValidationError {
    /// Assessment or job identity is empty or too long.
    InvalidIdentity,
    /// Receipt schema version is unsupported.
    UnsupportedSchema,
    /// The receipt does not match the supplied authorization snapshot.
    AuthorizationMismatch,
    /// The recorded request or response violates the authorization or evidence bounds.
    InvalidEvidence,
    /// Authorization could not be fingerprinted.
    AuthorizationEncoding,
}
impl std::fmt::Display for ReceiptValidationError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{self:?}")
    }
}
impl std::error::Error for ReceiptValidationError {}

fn authorization_fingerprint(
    authorization: &NetworkAuthorization,
) -> Result<String, ReceiptValidationError> {
    let encoded = serde_json::to_vec(authorization)
        .map_err(|_| ReceiptValidationError::AuthorizationEncoding)?;
    let digest = Sha256::digest(encoded);
    Ok(digest.iter().map(|byte| format!("{byte:02x}")).collect())
}

impl LiveAssessmentReceipt {
    /// Create a receipt from completed transport evidence and its authorization.
    pub fn from_evidence(
        assessment_id: impl Into<String>,
        authorization: &NetworkAuthorization,
        evidence: &LiveProbeEvidence,
    ) -> Result<Self, ReceiptValidationError> {
        let assessment_id = assessment_id.into();
        if assessment_id.is_empty() || assessment_id.len() > 256
            || evidence.job_id.is_empty() || evidence.job_id.len() > 256 {
            return Err(ReceiptValidationError::InvalidIdentity);
        }
        let receipt = Self {
            schema_version: 1,
            assessment_id,
            authorization_sha256: authorization_fingerprint(authorization)?,
            principal: authorization.principal.clone(),
            audit_id: evidence.audit_id.clone(),
            job_id: evidence.job_id.clone(),
            requested_url: evidence.url.clone(),
            method: evidence.method,
            status: evidence.status,
            content_type: evidence.content_type.clone(),
            server: evidence.server.clone(),
            body_bytes_read: evidence.body_bytes_read,
            body_truncated: evidence.body_truncated,
            pinned_candidate_addresses: evidence.pinned_addresses.clone(),
            started_at_unix_ms: evidence.started_at_unix_ms,
            completed_at_unix_ms: evidence.completed_at_unix_ms,
        };
        receipt.validate_against(authorization)?;
        Ok(receipt)
    }

    /// Validate the receipt's structure and bind it to the exact authorization snapshot.
    pub fn validate_against(
        &self,
        authorization: &NetworkAuthorization,
    ) -> Result<(), ReceiptValidationError> {
        if self.schema_version != 1 {
            return Err(ReceiptValidationError::UnsupportedSchema);
        }
        if self.assessment_id.is_empty() || self.assessment_id.len() > 256
            || self.job_id.is_empty() || self.job_id.len() > 256
            || self.principal.is_empty() || self.audit_id.is_empty() {
            return Err(ReceiptValidationError::InvalidIdentity);
        }
        if self.authorization_sha256 != authorization_fingerprint(authorization)?
            || self.principal != authorization.principal
            || self.audit_id != authorization.audit_id {
            return Err(ReceiptValidationError::AuthorizationMismatch);
        }
        if self.started_at_unix_ms == 0
            || self.completed_at_unix_ms < self.started_at_unix_ms
            || !(100..=599).contains(&self.status)
            || self.body_bytes_read > u64::from(authorization.max_response_bytes)
            || (self.method == ProbeMethod::Head && (self.body_bytes_read != 0 || self.body_truncated))
            || (self.body_bytes_read < u64::from(authorization.max_response_bytes) && self.body_truncated) {
            return Err(ReceiptValidationError::InvalidEvidence);
        }
        let request = LiveProbeRequest {
            job_id: self.job_id.clone(),
            url: self.requested_url.clone(),
            method: self.method,
        };
        let started_at_seconds = self.started_at_unix_ms / 1_000;
        let parsed = validate_live_probe(&request, authorization, started_at_seconds)
            .map_err(|_| ReceiptValidationError::InvalidEvidence)?;
        if parsed.to_string() != self.requested_url
            || !authorization.permitted_methods.contains(&self.method) {
            return Err(ReceiptValidationError::InvalidEvidence);
        }
        validate_resolved_addresses(authorization, &self.pinned_candidate_addresses)
            .map_err(|_| ReceiptValidationError::InvalidEvidence)?;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn authorization_fingerprint_is_stable_and_policy_sensitive() {
        let mut policy = NetworkAuthorization {
            principal: "operator:test".into(),
            allowed_authorities: vec!["example.test".into()],
            allowed_paths: vec!["/".into()],
            approved_addresses: vec!["192.0.2.1".into()],
            permitted_methods: vec![ProbeMethod::Head],
            expires_at_unix: u64::MAX,
            audit_id: "audit-1".into(),
            max_requests: 1,
            max_concurrency: 1,
            requests_per_second: 1,
            timeout_ms: 1_000,
            max_response_bytes: 1_024,
            max_redirects: 0,
        };
        let first = authorization_fingerprint(&policy).unwrap();
        assert_eq!(first, authorization_fingerprint(&policy).unwrap());
        policy.allowed_paths.push("/health".into());
        assert_ne!(first, authorization_fingerprint(&policy).unwrap());
    }
}
