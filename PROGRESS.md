# Progress

## Phase 1 — Foundation

- [x] pnpm TypeScript monorepo layout
- [x] Shared request validation and check contracts
- [x] Mongoose models and ownership/status indexes
- [x] Express API with signup, login, logout, current-user and owner-scoped projects
- [x] Argon2id password hashing, opaque hashed sessions and CSRF protection
- [x] Minimal Bug Meter web shell and auth pages
- [x] Local MongoDB and Redis Compose services
- [x] Lint, typecheck and tests
- [x] Production build

Phase 1 verification: lint and typecheck passed; 3 shared-schema tests passed; production build passed. API, worker, and check packages currently have no standalone test files. Email verification/reset, distributed rate limits, and active authentication flows remain for subsequent implementation.

## Phase 2 — Projects, verification, SSRF protection, queue, basic public scan

- [x] Ownership verification challenges for DNS TXT, `.well-known` files and meta tags
- [x] Server-side safe URL checks, DNS answer filtering and request pinning
- [x] Redirect hop validation, bounded response bytes and request timeout
- [x] Owner-scoped scan creation, status, progress stream and cancellation request
- [x] BullMQ queue with retries, rate limiting, shutdown handling and stale scan recovery
- [x] Basic read-only scan checks for HTTP response and HTML title
- [x] Dashboard project creation, DNS ownership flow and scan progress page
- [x] Network security tests for URL policy, blocked ranges, DNS answer poisoning, pinned requests and output limits
- [x] Lint, typecheck, tests and build

Phase 2 verification: lint and typecheck passed; 7 shared/network tests passed; production build passed; `docker compose config` passed. End-to-end API/worker integration requires MongoDB and Redis runtime services and was not exercised in this turn.

## Phase 3 â€” Screenshots, crawling, console/network and UI checks

- [x] Playwright browser with all HTTP requests routed through pinned safe GET transport
- [x] Same-domain bounded crawl with robots.txt restrictions and bounded link checks
- [x] Viewport and full-page screenshots at 390, 768, 1280 and 1440 px
- [x] Private screenshot object storage and per-issue screenshot highlight overlays
- [x] Console errors/warnings, request failures and HTTP errors recorded with redaction
- [x] UI checks for overflow, missing viewport metadata, clipping, text overflow, duplicate IDs, small targets, broken/distorted images, sticky overlap and interactive overlap
- [x] Browser fixture integration test, including robots restrictions, no-POST enforcement and layout detection
- [x] Scan-wide request/response-byte limits, screenshot-byte cap and worker deadline
- [x] Final typecheck, package builds, browser/shared/network tests and web production build

Phase 3 verification: TypeScript checks passed across apps and packages; package builds and the Next.js production build passed; shared, network and browser-scan tests passed (9 total). Full scan execution against MongoDB/Redis/MinIO services has not been run. `pnpm` was not available in this shell, so installed TypeScript/Vitest/Next binaries were invoked directly.

## Phase 4 — Lighthouse and axe

- [x] Axe WCAG 2.2 A/AA checks at mobile and desktop viewports with issues saved by rule, selector and viewport
- [x] Lighthouse mobile and desktop lab performance score and metric mapping, with lab metrics labelled
- [x] Lighthouse Chromium traffic routed through DNS validation, pinned TLS destinations and bounded local egress proxy
- [x] Axe/browser and proxy tests, workspace lint/typecheck/tests/build
- [x] Verify a real Lighthouse mobile and desktop run

Phase 4 verification: axe found the fixture's missing `lang` attribute, proxy destination-policy tests passed, and Lighthouse score mapping tests passed. The user ran the opt-in real Lighthouse smoke test and reported both mobile and desktop audits passed (5 tests across 2 files). Workspace lint, typecheck, full tests and production builds passed. Runtime Lighthouse can still return `not_verified` if a future run exceeds its configured deadline.

## Phase 5 — Security checks and scoring

- [x] Passive HTTPS, response-header, cookie-flag, server-version, mixed-content, source-map-reference and frontend credential-pattern checks with masked evidence
- [x] Ownership-gated, bounded GET probes for exposed environment, repository and backup files; response body signatures confirm exposure
- [x] API and worker re-check ownership before active probes; quick scans reject active mode; recovery preserves scan type and passive mode
- [x] Versioned weighted category and overall scores, coverage threshold, partial/no-score labels, status counts and high/critical security caps
- [x] Scan API, event stream, dashboard and scan detail page expose scoring results
- [x] Scoring and browser security fixture tests
- [x] Lint, typecheck, tests and production build

Phase 5 verification: workspace lint and typecheck passed; all workspace tests passed (17 passed, 1 opt-in Lighthouse test skipped); production builds passed. Browser fixtures confirmed header checks, masked same-origin JS credential detection, passive active-check status, and ownership-authorized file exposure based on response content. Full workspace scan execution against MongoDB/Redis/object storage was not run in this turn.

## Phase 6 — Results, issue detail, PDF, comparison and sharing

- [x] Results summary with score state, six category cards, top fixes, issue search and category/severity filters
- [x] Owner-scoped issue detail with evidence, selector/viewport geometry, related private screenshots and copyable fix prompt
- [x] Owner-authenticated screenshot retrieval and downloadable multi-page PDF reports
- [x] Same-project scan comparison with added, fixed and remaining issues; incompatible scoring versions and scan modes are labelled
- [x] Random, hash-stored, expiring share links with revocation, audit logs and public evidence redaction
- [x] Scan history selection, passive re-run action, README and architecture decisions updated
- [x] Lint, typecheck, tests and production build

Phase 6 verification: workspace lint and typecheck passed; 20 tests passed and one opt-in Lighthouse test was skipped; production builds passed. PDF output, fingerprint diffing and public evidence redaction have unit coverage. Live API/database/object-storage flows still need an environment with MongoDB, Redis and S3-compatible storage.

## Phase 7 — Logged-in authorization checks

- [x] AES-256-GCM credential encryption with an external 32-byte key; owner-scoped save/list/delete routes never return secret values
- [x] Verified-domain login recipe UI for selectors, account A/B protected paths, admin paths and optional logout path
- [x] Logged-in scan dispatch and worker decryption with credentials held only for the active scan
- [x] Browser fixture coverage for anonymous protection, own-account access, cross-account denial, admin denial/access, cookie flags and logout invalidation
- [x] Browser request policy limits each account to one mapped login POST and otherwise allows mapped GET traffic only
- [x] Explicitly report business-write checks as not verified until a staging cleanup recipe exists
- [x] Workspace lint, typecheck, tests and production build

Phase 7 verification: workspace lint and typecheck passed; 22 tests passed and one opt-in Lighthouse test was skipped; production builds passed. The logged-in browser fixture confirmed protected-route access, account isolation, admin denial/access, cookie inspection and logout invalidation. API/database/worker end-to-end operation still needs MongoDB, Redis and MinIO runtime services; business-write cases have not been sent.

## Phase 8 — GitHub and ZIP code scans

- [x] Bounded ZIP preflight rejects traversal, symlinks, duplicate paths, zip bombs, excessive entries and oversized sources
- [x] Static source scanner uses TypeScript AST checks plus masked secret-pattern and repository configuration checks; findings include file, line, severity, confidence and fix
- [x] Owner-scoped ZIP upload and public GitHub repository queueing with an explicit authorization checkbox
- [x] Worker analyzes source without executing it and deletes uploaded ZIP objects after processing
- [x] Code-scan route, project selector, progress/results integration and scan audit records
- [x] Workspace lint, typecheck, tests and production build

Phase 8 verification: workspace lint and typecheck passed; 25 tests passed and one opt-in Lighthouse test was skipped; production builds passed. ZIP fixture tests confirmed AST findings, secret masking, and rejection of traversal paths, oversized sources and suspicious compression ratios. Private GitHub App installation flow is not configured; private repositories can use ZIP upload. MongoDB, Redis and MinIO integration remains unexercised without the runtime services.

## Phase 9 — Plans, limits and admin

- [x] Free, Pro and Agency limits are defined once in shared configuration and shown on the pricing and dashboard pages
- [x] Owner project caps and atomic monthly scan/concurrency reservations are enforced by the API; worker releases active slots on terminal states
- [x] Plan usage endpoint, per-scan page limits and recovery-safe scan quota metadata
- [x] Server-side admin authorization, user/usage and scan/failure views, audited manual plan assignment
- [x] One-time Argon2id first-admin CLI command; signup still cannot set the admin role
- [x] Workspace lint, typecheck, tests and production build

Phase 9 verification: workspace lint, typecheck and production build passed; 26 tests passed and one opt-in Lighthouse test was skipped. Shared plan-boundary tests passed. Database-backed quota races and admin flows still need MongoDB/Redis runtime integration; those services were not available in this run.

## Phase 10 — Desktop and mobile QA

- [x] Run desktop and mobile Lighthouse audits on pricing: accessibility, best practices and SEO scored 100; the agentic browsing audit also scored 100
- [x] Check primary routes at 375, 768 and 1440 px; no horizontal overflow found
- [x] Exercise signup, login, project creation, admin denial, admin plan assignment and project testing settings against isolated local QA data
- [x] Hide admin data after authorization failure; show the assigned Pro plan in the admin user list
- [x] Fix Node 26 Mongoose ESM interop, stale subscription indexes, worker dotenv dependency, scan-page schema mismatch, pinned DNS callback compatibility and browser layout evaluation found during integration QA
- [x] Merge duplicate subscription rows and create a uniquely named owner index with a documented one-time migration command
- [x] Verify 20 concurrent reservations enforce the Pro limit of 3 active scans, and 20 requests at 98/100 usage allow exactly 2 more
- [x] Start pinned SeaweedFS S3-compatible local storage, complete a read-only fixture scan, save 8 screenshots and retrieve screenshot evidence
- [x] Upload and analyze an authorized QA ZIP through private object storage
- [x] Run workspace lint, typecheck, tests and production build

Phase 10 verification: workspace typecheck, lint and production build passed; 27 tests passed and one opt-in Lighthouse test was skipped. Browser route and responsive checks passed; the pricing Lighthouse audits scored 100 for accessibility, best practices and SEO on desktop and mobile. Runtime signup, project creation, admin authorization, plan assignment, quota races, a read-only local fixture scan and a ZIP code scan worked against isolated local QA data and S3 storage. The fixture scan was partial because Lighthouse timed out and ownership-gated active checks were correctly not run. Private GitHub App access and business-write checks remain unverified because no authorized private repository or disposable staging site with cleanup steps was provided. No committed visual baseline exists, so visual regression comparison is inconclusive.
