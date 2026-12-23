# Architecture foundation

The pnpm workspace separates the Next.js web app, Express API, background worker, shared validation/types, and scan-check contracts. MongoDB records are owner-scoped; user-owned collections index `ownerId`, with extra compound indexes for common status and history lookups.

The API stores only SHA-256 digests of opaque session tokens. Passwords use Argon2id. Browser sessions use an `httpOnly`, `SameSite=Strict` cookie and mutating requests require a double-submit CSRF token. Production must set `COOKIE_SECURE=true` and serve the API and web app over HTTPS.

Phase 2 adds a BullMQ worker and basic public scan. The worker uses a dedicated outbound HTTP client that resolves every host, rejects any private/reserved answer, pins TCP to a validated address, validates every redirect again, limits redirects/body size, and applies a request timeout. Local targets are allowed only when both `NODE_ENV=test` and `ALLOW_LOCAL_SCAN_TARGETS=true`; the app refuses that flag in production.

Ownership challenges use a short-lived random token whose SHA-256 digest is stored in MongoDB. Proof is checked against an exact DNS TXT value, exact `.well-known` file body, or matching HTML meta tag. Public scans remain passive and only issue GET requests. The initial scan checks availability and, for HTML, presence of a non-empty title.

Stored scan page URLs and issue evidence omit query strings and fragments so query parameters are not copied into long-lived scan data.

The worker checks a database cancellation flag during network work and aborts outbound work when set. Stuck queued/running records are reconciled against BullMQ on a timer. Playwright page requests pass through the pinned safe HTTP client. Lighthouse launches a separate Chromium process behind a local egress proxy: HTTP GET requests use the safe client, and TLS tunnels are opened only to DNS-validated, pinned addresses. The proxy limits connection count, total transferred bytes and per-tunnel bytes. Production deployments should also enforce worker egress rules at the host or network layer. Axe runs inside the already-routed Playwright context and does not make network requests.
