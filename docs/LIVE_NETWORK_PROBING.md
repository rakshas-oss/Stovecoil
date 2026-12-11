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
