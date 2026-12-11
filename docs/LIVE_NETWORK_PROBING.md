# Live network probing: authorization contract

Live probing is a primary Stovecoil capability. The first live tier is intentionally low-impact HTTP/HTTPS discovery and configuration inspection. Synthetic fixtures remain the deterministic test backend; they are not a substitute for the live product path.

## Authorization model

Every request is checked against an operator-issued authorization containing exact URL authorities (host and port), exact approved paths, permitted methods (HEAD and GET in the first tier), operator-approved IP addresses for DNS pinning, expiry and audit identity, and finite request-count, concurrency, rate, timeout, response-size and redirect ceilings. Wildcards are unsupported.

Initial hard ceilings in the policy model are 1,000 requests per assessment, 16 concurrent requests, 10 requests/second, 10 seconds per request, 1 MiB response data and at most three redirects. Operators should use lower limits by default. Every redirect is a new target and must pass full authorization and DNS checks; transport clients must not auto-follow redirects without revalidation.

## DNS and connection safety

Resolve the approved hostname, reject empty or malformed results, and require every returned address to be in the operator-approved pinned address set. Connect directly to a validated address without performing a second unconstrained resolution. Revalidate on each new connection. This prevents a hostname allowlist from silently becoming permission to reach arbitrary private, loopback, link-local or metadata-service addresses.

## First-tier probe behavior

The first live backend is limited to body-less HEAD and bounded GET requests to explicitly listed paths. No request body, arbitrary headers, credentials, shell execution, exploit payloads, brute force, or state-changing methods are part of this tier. Response bodies are read only up to the authorization ceiling. Rate limits, concurrency and aggregate request budgets must be enforced by the transport scheduler, not merely recorded in a manifest.

## Execution and audit

Record the authorization/audit ID, exact requested URL, resolved and connected IP, method, timestamps, response status and selected headers, byte count, redirect chain, policy decision and terminal status. Redact secrets and avoid storing full response bodies by default. Cancellation must stop admission, abort in-flight work and release capacity; do not claim stronger semantics until backend tests prove them.

## Integration boundaries

Stovecoil owns authorization and probe selection. YuKKi-OS may later schedule bounded jobs and supervise worker lifecycle. Overhauled may provide native parsing/acceleration where existing APIs fit. Do not route crawler traffic or Chaos Crawler through this assessment path, and do not alter WSM1 or YKSW to carry Stovecoil authorization.

## Transport implementation status

The probe engine now exposes an asynchronous single-request HTTP transport primitive. It accepts only the authorized HEAD/GET request model, validates the supplied pinned IP set, disables environment/system proxies, overrides DNS resolution with the pinned socket addresses, retains the original hostname for HTTP authority and TLS certificate verification, disables automatic redirects, applies the per-request timeout, and drains GET response data only up to the configured byte ceiling. It records response status, selected metadata, byte count, audit ID and the pinned candidate addresses; it does not retain response bodies or claim knowledge of the peer socket address.

This is not yet a complete assessment scheduler. Aggregate request-count, concurrency and requests-per-second budgets are still policy fields and must be enforced by the forthcoming per-assessment admission/rate scheduler. Cancellation currently follows async-future drop semantics; explicit job cancellation, in-flight task coordination and capacity accounting remain to be implemented and tested. Redirects are rejected rather than followed. The live transport must not be presented as production-ready until those controls and local integration tests are complete.
