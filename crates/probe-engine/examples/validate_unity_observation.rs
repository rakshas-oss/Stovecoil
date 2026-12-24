//! Offline intake for operator-provided Unity capability evidence.
use probe_engine::{PlatformCapabilityObservation, MAX_PLATFORM_CAPABILITY_BYTES};
use std::io::Read;

fn validate(input: impl Read) -> Result<PlatformCapabilityObservation, Box<dyn std::error::Error>> {
    let mut bytes = Vec::new();
    input
        .take((MAX_PLATFORM_CAPABILITY_BYTES + 1) as u64)
        .read_to_end(&mut bytes)?;
    if bytes.len() > MAX_PLATFORM_CAPABILITY_BYTES {
        return Err("observation exceeds byte limit".into());
    }
    let report: PlatformCapabilityObservation = serde_json::from_slice(&bytes)?;
    report.validate()?;
    Ok(report)
}

fn main() -> Result<(), Box<dyn std::error::Error>> {
    validate(std::io::stdin().lock())?;
    println!("Valid platform observation (unverified evidence)");
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    const UNITY: &str = r#"{"schema_version":1,"node_id":"unity-test","adapter_id":"stovecoil.platform.unity","adapter_version":"0.1.0","snapshot_id":"abc123","observed_at_unix_ms":1800000000000,"platform":{"os":"linux","architecture":"x86_64","abi":"gnu"},"capabilities":[{"capability_id":"unity.compute_shaders","class":"accelerator","support":"unknown","stability":"volatile","evidence_state":"unknown","evidence_ref":"UnityEngine.SystemInfo.supportsComputeShaders","detail":"No active graphics device"}]}"#;

    #[test]
    fn validates_unity_evidence_without_promoting_it() {
        let report = validate(UNITY.as_bytes()).unwrap();
        assert_eq!(report.capabilities.len(), 1);
        assert_eq!(
            report.capabilities[0].evidence_state,
            probe_engine::CapabilityEvidenceState::Unknown
        );
    }

    #[test]
    fn rejects_oversized_or_invalid_input() {
        assert!(validate(&vec![b' '; MAX_PLATFORM_CAPABILITY_BYTES + 1][..]).is_err());
        assert!(validate(b"{}".as_slice()).is_err());
    }
}
