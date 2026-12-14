# Assurance Gate

Assurance Gate is a local-first GitHub App integration scaffold for policy checks and audit receipts on AI-authored code changes. The dashboard and service use Node.js built-ins only.

New here? Read the [user guide](docs/USER_GUIDE.md) for setup, daily use, reading results and troubleshooting.

## Run locally

Use Node.js 22 or newer:

```sh
npm start
```

Open [http://127.0.0.1:8000](http://127.0.0.1:8000). The dashboard API is bound to loopback. The GitHub webhook receiver listens separately on `127.0.0.1:8001` and accepts only `POST /webhooks/github`.

Run the automated tests with:

```sh
npm test
```

## Connect a GitHub App

1. Create a GitHub App in the organization or account that owns the repositories.
2. Grant only these repository permissions:
   - **Metadata:** read-only
   - **Contents:** read-only
   - **Pull requests:** read-only
   - **Checks:** read and write
3. Subscribe the App to **Pull request** and **Pull request review** webhook events.
4. Set the webhook URL to a public HTTPS endpoint that forwards only to the webhook listener on port `3001`, with a strong webhook secret. Keep the dashboard/API on port `3000` private to the local machine. Do not expose the private API through a general-purpose tunnel or reverse proxy.
5. Install the App on the repositories you want to monitor. Find the installation ID in the installation URL.
6. Configure the environment variables shown in `.env.example`. The server does not load `.env` files; use your shell, a local secrets manager, or service environment. Keep the App private key outside this repository and set `GITHUB_APP_PRIVATE_KEY_PATH` to its path. Generate a separate, random `ASSURANCE_GATE_AUDIT_SECRET` of at least 32 bytes. Never put secrets in frontend code or commit them.
7. Restart `npm start`, open **Integrations**, add an App-accessible repository, and choose its policy.
8. In that repository's branch protection/ruleset settings, require the check **Assurance Gate / policy**. The App publishes the check but does not change repository branch-protection settings for you.

`GITHUB_WEBHOOK_URL` in the environment controls the setup URL displayed by the dashboard. The App's configured webhook URL must point to the public HTTPS endpoint, not the local default.

### Package approval

Set `ASSURANCE_GATE_APPROVED_PACKAGES` to a comma-separated allow-list, for example:

```text
npm:lodash,pip:requests
```

New or changed npm and `requirements.txt` package names fail unless they are on this list. npm lockfiles are compared between the PR base and head. npm tarballs are only accepted from `registry.npmjs.org` by default; configure additional trusted npm hosts with `ASSURANCE_GATE_APPROVED_REGISTRIES`. Direct URL requirements and dependency changes in unsupported manifest formats fail for manual review. This is an allow-list gate, not a package-signature or registry-attestation verifier.

## What the policy check evaluates

- Added PR diff lines for known credential patterns. Secret values are not copied into reports.
- Changed source files whose diffs GitHub omits, which fail closed because those files could not be inspected.
- New or changed npm and `requirements.txt` dependencies against the configured allow-list.
- Unsupported dependency manifest changes, which require manual review.
- Test diffs that add `.skip`/`.only` modifiers or remove common assertions.
- A non-author GitHub review approval, using the latest submitted review state per reviewer.

Checks are triggered by PR open, update, reopen, ready-for-review, review-request, and review submission/dismissal events. Each run publishes the required GitHub Check Run and stores an HMAC-SHA256-signed receipt in `data/store.json`. Receipt exports include the signature and verification status. Keep the audit secret stable and back up the data store securely; changing the secret makes existing receipts unverifiable.

## Security and production boundary

This scaffold intentionally binds the dashboard and API to localhost and stores integration records in a local JSON file. The webhook listener is isolated on a separate port, verifies GitHub's HMAC signature, and exposes no dashboard routes. A public deployment still needs user authentication/authorization, managed durable storage, key rotation, backups, monitoring, and an appropriately locked-down webhook ingress. Do not treat this local service or its pattern-based policy checks as a complete production compliance control or as a substitute for a dedicated secret scanner, dependency-provenance service, or enterprise audit store.
