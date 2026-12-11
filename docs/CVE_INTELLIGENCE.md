# CVE intelligence, asset correlation and assessment proposals

## Intelligence sources

Stovecoil ingests NVD CVE API 2.0 records and enriches them from a bounded CISA Known Exploited Vulnerabilities (KEV) catalog snapshot. Normalized records retain source provenance, CVSS data, publication/modification timestamps, CPE criteria, version-bound metadata and advisory references.

The feed client contacts only fixed official NVD and CISA endpoints, disables redirects and proxy inheritance, applies a finite timeout, rejects oversized response bodies, and serializes NVD requests with a six-second minimum interval per client to respect unauthenticated API pacing. Advisory reference URLs and free-text fields are stored as untrusted data and are never fetched or interpreted as instructions.

## Asset inventory and matching

The inventory is operator-maintained. Each entry has a stable asset ID, a separately managed assessment target ID, an installed CPE 2.3 string and an operator-assigned criticality score. Inventory membership is not network authorization.

The matcher is deliberately conservative:
- It only considers NVD CPE entries explicitly marked `vulnerable: true`.
- It preserves each NVD `matchCriteriaId` and resolves it through the official NVD CPE Match Criteria API.
- NVD's response supplies the concrete CPE dictionary names currently associated with each match criterion, including criteria that express version ranges. Stovecoil does not invent a local semantic-version ordering for those ranges.
- The response is accepted only when the returned page is complete (at most 500 criteria for this initial implementation), the criterion ID and criteria string agree with the CVE record, and the NVD status is Active.
- Asset CPEs are parsed with bounded CPE 2.3 formatted-string handling and compared source-to-target against the returned dictionary names. Matching supports ANY/NA and the permitted leading/trailing `*` and `?` pattern semantics; escaped delimiters remain component data. `Affected` requires every component to match.
- A resolved dictionary match produces `Affected`. If no dictionary entry matches, the original criterion is checked: only a definite component-level disjoint result produces `NotAffected`; wildcard/range or dictionary-gap ambiguity stays `Indeterminate`.
- Missing IDs, inactive criteria, empty match sets, malformed CPEs, wildcard inventory identifiers and incomplete/paginated responses remain `Indeterminate`.

This delegates range expansion to NVD's maintained match-criteria data rather than applying a generic version comparator. The returned dictionary is a time-specific snapshot; callers should refresh it as NVD updates the criteria. The implementation currently fetches one page only and fails closed when more than 500 criteria are reported.

`NotAffected` means only that the asset's explicit CPE components are definitely disjoint from the supplied NVD criterion; it is not a universal guarantee that the asset is safe. An asset version missing from NVD's dictionary is not treated as unaffected. `Affected` is a correlation signal, not proof of exploitability.
## Triage and proposed probes

Candidates are ranked using KEV membership, CVSS score and operator-supplied asset criticality. The score is a triage priority, not a probability or exploitability estimate.

A proposal may include catalogue tests only for exact `Affected` matches. `Indeterminate` matches remain visible for operator review and do not generate probes. The resulting plan is data only: it contains no authorization token, does not resolve DNS, open sockets, schedule jobs or execute tests. Before any live request, an operator must separately approve the proposal and provide a valid, unexpired NetworkAuthorization with exact authority/path/method scope and pinned approved addresses. The live transport must enforce its own aggregate admission, rate, concurrency and cancellation controls before production use.

## Trust boundaries and non-goals

CVE or KEV intelligence never grants target authorization, expands target scope or launches a probe. CVSS/KEV influence prioritization only. Artifact trust, runtime capability, broker discovery and scheduler placement are also independent of assessment authorization.

This layer does not run exploit payloads, brute-force credentials, modify target state, persist, evade detection or autonomously expand scope. It does not route data through YuKKi-OS crawlers or the Chaos Crawler. It does not modify Overhauled, YuKKi-OS, WSM1 or YKSW contracts.

## Implementation status

Implemented: bounded NVD single-CVE retrieval, NVD normalization, CISA KEV snapshot enrichment, source provenance, bounded NVD CPE Match Criteria resolution, exact dictionary-CPE asset correlation, KEV/CVSS/criticality triage, and approval-required proposal generation.

Not implemented: exhaustive NISTIR 7696 conformance vectors and fuzzing for the local CPE matcher, automatic pagination and caching of NVD match criteria, incremental feed synchronization/checkpointing, EPSS ingestion, durable inventory/intelligence storage, signed approval manifests, operator approval UI, aggregate live-probe admission/rate/concurrency scheduling, explicit coordinated cancellation/reaping, and production scheduler integration.
