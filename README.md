# Bug Meter

Bug Meter is a website quality and security review service. The repository contains a Next.js web app, Express API, MongoDB models, shared validation, scan worker and browser-based public site checks.

## Requirements

- Node.js 22.19 or newer
- pnpm 10
- Docker Compose

## Setup

1. Copy `.env.example` to `.env`.
2. Start local dependencies with `docker compose up -d`.
3. Install dependencies using `pnpm install`.
4. Run the API with `pnpm --filter @bug-meter/api dev`.
5. Run the web app with `pnpm --filter @bug-meter/web dev`.
6. Run the worker with `pnpm --filter @bug-meter/worker dev`.

On Windows, if `pnpm` is not on `PATH`, run workspace commands through the pinned version with `npx.cmd --yes pnpm@10.13.1 <arguments>`.

Create the first administrator once, after the API dependencies are running: set `ADMIN_EMAIL` and `ADMIN_PASSWORD` in the current shell (do not save the password in `.env` or source control), then run `pnpm --filter @bug-meter/api admin:create`. The command uses Argon2id, promotes or creates that account, and refuses to run after an administrator exists. Sign in through the normal `/login` page and open `/admin`.

The API and worker require `MONGODB_URI` and `REDIS_URL`. `WEB_ORIGIN` must exactly match the browser origin. Set `COOKIE_SECURE=true` in HTTPS deployments. `ALLOW_LOCAL_SCAN_TARGETS` is refused in production and only honored with `NODE_ENV=test` for local fixtures. To enable logged-in testing, set `CREDENTIAL_ENCRYPTION_KEY` in both API and worker environments to the same base64-encoded 32-byte key (generate one with `openssl rand -base64 32`). Keep the key outside MongoDB and back it up securely; saved test credentials cannot be decrypted without it.

Free, Pro and Agency plans have server-enforced limits for project count, scans per rolling 30-day period, pages per public scan and active scan slots. The API atomically reserves scan quota and concurrency before queueing work and releases active slots when a scan completes, fails or is cancelled. There is no payment gateway in v1; administrators assign plans on `/admin`, and changes are audited. The starter limits are defined in `packages/shared/src/index.ts`.

Before deploying the unique subscription-owner index to an existing database, stop API and worker instances and run `pnpm --filter @bug-meter/api db:migrate-subscriptions`. It merges duplicate subscription rows per owner, preserves the latest plan, combines usage for the same billing period, and then creates the unique index.

## Checks

- `pnpm lint`
- `pnpm typecheck`
- `pnpm test`
- `pnpm build`

The worker uses Playwright Chromium to crawl public pages, check layouts at four widths, run axe WCAG 2.2 A/AA checks, and save viewport and full-page screenshots to private S3-compatible storage. Lighthouse is configured to run mobile and desktop lab performance audits; if its browser runtime cannot complete, those checks are reported as not verified. Install Chromium with `pnpm --filter @bug-meter/browser-scan exec playwright install chromium`. Configure the `S3_*` settings for both API and worker; ZIP source uploads require private S3-compatible storage. Crawls follow same-origin `robots.txt` rules, make GET requests only, and have page, request, response-byte, screenshot-byte, and wall-clock limits. Browser HTTP requests use DNS-pinned safe transport. Lighthouse traffic goes through a local proxy that validates destinations, pins TLS tunnels to checked addresses, and caps connections and bytes. Configure host-level egress filtering when deploying the worker. Accessibility automation covers only some WCAG requirements; manual review is still needed. Logged-in checks require verified ownership, a configured login recipe, and two test accounts; the runner allows one login POST per account, then mapped GET requests (and an optional mapped logout GET). Order, coupon, upload, and other business-write tests remain unverified because a staging fixture with cleanup instructions is not configured. Code scans accept ZIP archives up to 8 MB or public GitHub repositories; private repositories can be uploaded as ZIPs. Code is analyzed as text and is never executed. Archives reject traversal paths, symlinks, excessive file counts, oversized entries, and suspicious compression ratios; uploaded source is deleted after worker analysis. Static analysis covers secret patterns and selected JavaScript/TypeScript AST patterns; unsupported language/framework properties remain not verified. End-to-end API and worker operation requires MongoDB, Redis, S3-compatible storage, and Chromium. The local Compose stack pins the SeaweedFS MinIO-compatibility image as its S3 provider at http://localhost:9000.

Completed scans have score summaries, issue filters and detail pages, authenticated screenshot evidence, PDF downloads, scan comparison, and revocable share links that expire after seven days. The API needs the same `S3_*` connection settings as the worker to serve private screenshot evidence. Shared reports omit evidence, selectors, screenshots, and element geometry. Scan comparison groups issue fingerprints as added, fixed, or remaining and warns when scan type, passive/active mode, or scoring version differs.
