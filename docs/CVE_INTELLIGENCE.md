# CVE intelligence, asset correlation and assessment proposals

## Intelligence sources

Stovecoil ingests NVD CVE API 2.0 records and enriches them from a bounded CISA Known Exploited Vulnerabilities (KEV) catalog snapshot. Normalized records retain source provenance, CVSS data, publication/modification timestamps, CPE criteria, version-bound metadata and advisory references.

The feed client contacts only fixed official NVD and CISA endpoints, disables redirects and proxy inheritance, applies a finite timeout, and rejects oversized response bodies. Advisory reference URLs and free-text fields are stored as untrusted data and are never fetched or interpreted as instructions.

## Asset inventory and matching

The inventory is operator-maintained. Each entry has a stable asset ID, a separately managed assessment target ID, an installed CPE 2.3 string and an operator-assigned criticality score. Inventory membership is not network authorization.

The matcher is deliberately conservative:
- It only considers NVD CPE entries explicitly marked `vulnerable: true`.
- It requires a parseable CPE 2.3 formatted string and exact vendor/product identity.
- Exact CPE component and version matches can produce `Affected`.
- A definite vendor/product or exact-version mismatch produces `NotAffected`.
- Wildcard product identity, wildcard versions, version-bound constraints, escaped CPE bindings and malformed CPE strings remain `Indeterminate`.
- NVD versionStart/versionEnd constraints are retained in the normalized record, but are not ordered using generic string or semantic-version comparisons. A future comparator must implement the relevant CPE/NVD version semantics before classifying those ranges.

`NotAffected` means only that the supplied inventory CPE does not match the represented vulnerable criteria under this conservative matcher; it is not a universal guarantee that the asset is safe. `Affected` is a correlation signal, not proof of exploitability.

## Triage and proposed probes

Candidates are ranked using KEV membership, CVSS score and operator-supplied asset criticality. The score is a triage priority, not a probability or exploitability estimate.

A proposal may include catalogue tests only for exact `Affected` matches. `Indeterminate` matches remain visible for operator review and do not generate probes. The resulting plan is data only: it contains no authorization token, does not resolve DNS, open sockets, schedule jobs or execute tests. Before any live request, an operator must separately approve the proposal and provide a valid, unexpired NetworkAuthorization with exact authority/path/method scope and pinned approved addresses. The live transport must enforce its own aggregate admission, rate, concurrency and cancellation controls before production use.

## Trust boundaries and non-goals

CVE or KEV intelligence never grants target authorization, expands target scope or launches a probe. CVSS/KEV influence prioritization only. Artifact trust, runtime capability, broker discovery and scheduler placement are also independent of assessment authorization.

This layer does not run exploit payloads, brute-force credentials, modify target state, persist, evade detection or autonomously expand scope. It does not route data through YuKKi-OS crawlers or the Chaos Crawler. It does not modify Overhauled, YuKKi-OS, WSM1 or YKSW contracts.

## Implementation status

Implemented: bounded NVD single-CVE retrieval, NVD normalization, CISA KEV snapshot enrichment, source provenance, CPE match metadata preservation, conservative exact-CPE asset correlation, KEV/CVSS/criticality triage, and approval-required proposal generation.

Not implemented: full CPE 2.3 matching semantics, NVD version-range comparison, incremental feed synchronization/checkpointing, EPSS ingestion, durable inventory/intelligence storage, signed approval manifests, operator approval UI, aggregate live-probe admission/rate/concurrency scheduling, explicit coordinated cancellation/reaping, and production scheduler integration.
