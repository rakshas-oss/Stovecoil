# Security model and invariants

## Trust boundaries

- Operator and signed assessment policy: trusted inputs, still validated.
- Target systems: untrusted and potentially hostile.
- Probe modules: untrusted code; future modules must execute inside supervised isolation.
- Overhauled and YuKKi-OS adapters: authenticated, versioned service boundaries.
- Evidence: untrusted observations until independently reproduced.

## Mandatory invariants

1. Explicit authorization and finite target scope for every assessment.
2. No implicit target discovery outside the approved scope.
3. Default-deny execution; simulation-only until live mode receives a separate design review.
4. Hard limits on concurrency, duration, memory, output size and queued work.
5. Cancellation and teardown must be reliable and observable.
6. Every test and result carries provenance and a stable version.
7. No credential harvesting, persistence, stealth, destructive actions, or autonomous retaliation.
8. No automatic remediation against production targets without a separate approved workflow.
9. Adaptive logic cannot alter authorization or safety policy.
10. Fail closed when policy, identity, telemetry, or worker health is unavailable.

## Threats to test

- Malformed protocol responses and parser edge cases in synthetic fixtures.
- Probe floods and queue exhaustion.
- Worker crash, timeout, cancellation and teardown races.
- Forged or replayed worker messages.
- Evidence tampering and provenance loss.
- Cross-assessment data leakage.
- Adapter ABI/version mismatch.
