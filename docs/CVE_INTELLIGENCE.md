# CVE intelligence ingestion and validation workflow

## Sources

Stovecoil's first intelligence adapters use:
- NVD CVE API 2.0 for canonical CVE records, descriptions, CVSS metrics, publication/modification timestamps, affected CPE criteria and references.
- CISA Known Exploited Vulnerabilities (KEV) catalog for known-exploitation status, required action and due date.

The NVD API is the preferred current interface and supports CVE lookup and incremental modification queries. The first implementation exposes single-CVE lookup; incremental synchronization, durable checkpoints and feed scheduling are later work. CISA KEV is downloaded as one bounded catalog snapshot and reused to enrich multiple records rather than fetched once per CVE.

## Trust and provenance

Imported records retain their source labels and timestamps. CVE descriptions, affected-product criteria, reference URLs and required-action text are untrusted advisory data. Reference URLs are stored, not automatically opened or crawled. The feed client contacts only fixed official NVD and CISA endpoints, disables redirects and proxy inheritance, applies a finite timeout, and rejects oversized response bodies.

A CVE record is not an authorization grant. CISA KEV membership raises prioritization; it does not expand target scope or justify a probe. CVSS is severity context, not a direct measure of whether an operator's asset is vulnerable.

## Intended workflow

1. Ingest and normalize NVD/CISA intelligence.
2. Match affected CPE/version constraints against an operator-maintained asset inventory. Unknown or ambiguous versions remain unresolved rather than being guessed.
3. Rank candidate findings using source freshness, KEV status, severity and asset criticality.
4. Generate a proposed test plan from the reviewed Stovecoil test catalogue.
5. Require explicit operator approval and a live authorization manifest for every target and test.
6. Execute only low-impact checks already permitted by that manifest.
7. Record evidence, source versions, probe policy and confidence. A banner/version match is an indication, not proof of exploitability.

## Non-goals

This layer does not run exploit payloads, brute force credentials, modify target state, persist, evade detection or autonomously expand target scope. It does not route data through any YuKKi-OS crawler or Chaos Crawler. It does not treat an advisory's external references as trusted instructions.

## Current implementation boundary

Implemented: bounded NVD single-CVE retrieval, NVD JSON normalization, CISA KEV snapshot retrieval and matching-record enrichment, source provenance, CVSS fields, affected CPE criteria and advisory references.

Not yet implemented: incremental feed synchronization/checkpointing, EPSS ingestion, durable intelligence storage, CPE/version inventory matching, automatic test-plan generation, operator approval UI, and scheduler integration. These remain separate milestones.
