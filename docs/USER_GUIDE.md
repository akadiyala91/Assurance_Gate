# Assurance Gate user guide

## 1. What it is

Assurance Gate is a small Node.js service that runs as a GitHub App. When a pull request is opened or updated in a repository you have registered, it reads the pull request's diff and reviews, runs five policy rules, publishes the result as a GitHub check named **Assurance Gate / policy**, and stores a signed audit receipt locally. It has no dependencies and runs on your machine; GitHub reaches it through a smee.io relay.

The five rules:

| Rule | What it checks |
|---|---|
| **Diff coverage** | Every changed source file has a text diff GitHub can show. Files GitHub omits a diff for (for example very large changes) fail, because they cannot be inspected. |
| **Secret detection** | Added lines are scanned for known credential patterns: AWS access key IDs (`AKIA…`), GitHub tokens (`ghp_`, `gho_`, `ghu_`, `ghs_`, `ghr_`, `github_pat_`), private key headers (`-----BEGIN … PRIVATE KEY-----`), and lines that start with a name containing `SECRET`, `TOKEN`, `PASSWORD` or `API_KEY` followed by `=` or `:` and a quoted value of 8 or more characters (for example `API_KEY = "…"` in an env or YAML file; `const API_KEY = "…"` is not matched). The value itself is never copied into a report. |
| **Package provenance** | New or changed dependencies in `package.json`, `package-lock.json`, `npm-shrinkwrap.json` and `requirements*.txt` must be on your package allow-list, and npm packages fetched from a URL must come from an approved registry. Changes to other dependency formats (for example `pyproject.toml`, `go.mod`, `Cargo.toml`, `pom.xml`, `Gemfile`) are flagged for manual review. |
| **Test integrity** | In test files, flags added skip/only markers (`it.skip(`, `test.only(`, `describe.skip(`, `{ skip: true }`, `{ only: true }`, `xit(`, `xdescribe(`, `xtest(`, `fit(`, `fdescribe(`) and removed assertions (`assert(`, `assert.equal(` and other `assert.*`, `expect(`, `assertThat(`). |
| **Human approval** | The pull request has an approving review from someone other than its author (the latest review from each reviewer counts). |

A file counts as a test file if it is under a `test/`, `tests/` or `__tests__/` folder, or is named like `*.test.*` or `*.spec.*`.

## 2. Prerequisites

- **Node.js 22 or newer.** There is nothing to install: the project has no dependencies.
- **A GitHub App installed on the repository**, with repository permissions Metadata: read, Contents: read, Pull requests: read, Checks: read and write, subscribed to the **Pull request** and **Pull request review** events. You need its App ID, its private key file (`.pem`), its installation ID and its webhook secret. See "Connect a GitHub App" in the [README](../README.md) for how to create it.
- **A smee.io channel** (`<your-smee-url>`), set as the App's webhook URL, so GitHub events reach the service on your machine.

## 3. Setup

### Environment variables

The service reads its settings from environment variables; it does not load `.env` files itself. `.env.example` lists them:

| Variable | Required | What it does |
|---|---|---|
| `PORT` | No (default `8000`) | Port for the dashboard and API, bound to `127.0.0.1`. |
| `WEBHOOK_PORT` | No (default `8001`) | Port for the webhook receiver (`POST /webhooks/github`), bound to `127.0.0.1`. |
| `GITHUB_APP_ID` | **Yes** | The App's numeric ID. |
| `GITHUB_APP_SLUG` | No | The App's URL name; used only to show the App's install link in `/api/status`. |
| `GITHUB_APP_PRIVATE_KEY_PATH` | **Yes** (or `GITHUB_APP_PRIVATE_KEY`) | Path to the App's private key file. It must be a valid PEM private key. |
| `GITHUB_APP_INSTALLATION_ID` | **Yes** | The numeric ID of the App's installation. Events from any other installation are ignored. |
| `GITHUB_WEBHOOK_SECRET` | **Yes** | The App's webhook secret, at least 32 characters. Used to verify every incoming event. |
| `GITHUB_WEBHOOK_URL` | **Yes** | The public HTTPS URL GitHub sends events to (`<your-smee-url>`). Must be `https`, without a username or password, and not `localhost`. It must match the webhook URL set in the App. |
| `ASSURANCE_GATE_AUDIT_SECRET` | **Yes** | Secret used to sign receipts, at least 32 bytes. Keep it stable: changing it makes existing receipts fail verification. |
| `ASSURANCE_GATE_APPROVED_PACKAGES` | No (but see section 8) | Comma-separated package allow-list. If empty, every new or changed dependency fails Package provenance. |
| `ASSURANCE_GATE_APPROVED_REGISTRIES` | No | Extra trusted npm registry hosts, comma-separated. `registry.npmjs.org` is always trusted. |

Two more variables are read by the code but not listed in `.env.example`:

- `GITHUB_APP_PRIVATE_KEY`: the private key itself instead of a path (`\n` sequences are turned into newlines).
- `ASSURANCE_GATE_DATA_DIR`: where `store.json` (registered repositories, receipts and processed delivery IDs) is kept. Default: `data/` in the project folder, which `.gitignore` excludes.

### Load the settings

Keep your settings file and private key outside the repository. Load the settings into the shell that runs the service:

```sh
set -a
source <path-to-your-settings-file>
set +a
```

`set -a` exports every variable the file defines. Never commit the settings file or paste its values anywhere.

### Start the smee relay

In one terminal, after loading the settings:

```sh
npx smee-client --url "$GITHUB_WEBHOOK_URL" --target http://127.0.0.1:8001/webhooks/github
```

It prints `Forwarding <your-smee-url> to http://127.0.0.1:8001/webhooks/github`, then one line per event with the service's HTTP response code.

### Start the service

In a second terminal, from the project folder, after loading the settings:

```sh
npm start
```

It prints:

```text
Assurance Gate dashboard: http://127.0.0.1:8000
GitHub webhook receiver: http://127.0.0.1:8001/webhooks/github
```

### Check the configuration

```sh
curl -s http://127.0.0.1:8000/api/status
```

`"configured": true` and `"missing": []` mean every required setting is present and valid. Otherwise `missing` names each problem, for example `GITHUB_WEBHOOK_SECRET (at least 32 characters)`. The response also includes `webhookUrl`, which is your smee URL: avoid pasting it into shared places.

The API only answers requests made from the same machine (`localhost` / `127.0.0.1`).

### Register a repository

The App can only check repositories you register. First list the repositories the installation can see:

```sh
curl -s http://127.0.0.1:8000/api/github/repositories
```

Each entry has `id`, `fullName`, `defaultBranch` and `private`. Register one by its `id`:

```sh
curl -s -X POST http://127.0.0.1:8000/api/repositories \
  -H "Content-Type: application/json" \
  -d '{"repositoryId": 123456789, "policy": "Healthcare Secure SDLC"}'
```

- `repositoryId`: the numeric `id` from the list above.
- `policy`: either `"Healthcare Secure SDLC"` or `"Third-party Dependency Review"`. The name is stored with the repository and copied into every receipt; it does not change which rules run (all five always run).

Responses: `201` with the stored record; `400` for an invalid ID or policy; `403` if the installation cannot see the repository; `409` if it is already registered; `503` if the service is not configured.

You can also register repositories from the dashboard at `http://127.0.0.1:8000` (**Integrations**, then **GitHub App connection**).

Other repository calls:

```sh
curl -s http://127.0.0.1:8000/api/repositories             # list registered repositories
curl -s -X DELETE http://127.0.0.1:8000/api/repositories/123456789   # stop monitoring one
```

## 4. Daily use

1. Work on a branch and open a pull request against the repository's default branch.
2. GitHub sends the event through the smee relay; the service creates the check **Assurance Gate / policy** (shown as in progress), evaluates the pull request, and completes the check.
3. The check runs again when the pull request is updated, reopened, edited, marked ready for review or gets a review request, and when a review is submitted, edited or dismissed. It does not run on closed or merged pull requests.

What the check shows:

- **Title:** `Assurance Gate policy passed` or `Assurance Gate policy failed`.
- **Summary:** how many rules passed, for example `4/5 policy checks passed.`
- **Details:** one section per rule with `success` or `failure`, a one-line summary, and each finding as `file: message`.
- **Conclusion:** `success` only if all five rules pass.

**Annotations.** Each finding that belongs to a file is also shown as an annotation in the pull request's "Files changed" view:

- Findings on an added line point at that line's number in the new version of the file.
- A removed assertion points at the line just before where it was removed.
- File-level findings (Diff coverage, Package provenance) point at line 1.
- Human approval has no file, so it has no annotation.
- At most 50 annotations are published per check.

To make the check block merging, require **Assurance Gate / policy** in the repository's branch protection or ruleset. The service does not change those settings itself.

## 5. Reading results

Each rule's exact messages, and how to fix a failure:

### Diff coverage

- Fails with: `One or more changed source files have no reviewable diff.`
- Finding: `<file>: GitHub did not provide a text diff; policy evaluation cannot verify this file.`
- Fix: split the change into smaller commits or pull requests so GitHub can show a diff for each source file.

### Secret detection

- Fails with: `Potential credentials were found in added lines.`
- Finding: `<file>: A possible credential was detected in an added line. Secret values are not included in this report.`
- Fix: remove the value from the change and load it from the environment or a secrets manager instead. If a real credential was pushed, revoke and rotate it: removing it from the branch does not remove it from Git history.

### Package provenance

- Fails with: `Dependency changes need approval or manual review.`
- Findings:
  - `<file>: New or changed npm package "<name>" is not on the approved package list.` (or `pip package`)
    Fix: if the package is acceptable, add it to `ASSURANCE_GATE_APPROVED_PACKAGES` (section 8), restart the service and update the pull request; otherwise remove the dependency.
  - `<file>: This dependency format is not automatically verified; review it before merging.`
    Appears for unsupported manifest formats, `requirements.txt` lines that are URLs or options (lines starting with `-`, or `name @ https://…`), and npm packages fetched from a host that is not an approved registry. Fix: have a person review the change; to trust another npm host, add it to `ASSURANCE_GATE_APPROVED_REGISTRIES`.

### Test integrity

- Fails with: `Potentially weakened tests were detected.`
- Findings:
  - `<file>: A test was changed to use a skip/only modifier.` Fix: remove the skip/only marker, or fix the test instead of skipping it.
  - `<file>: An assertion was removed from a test.` Fix: restore the assertion, or replace it with an equivalent one in the same change.

### Human approval

- Fails with: `A non-author review approval is required.`
- Finding: `No non-author GitHub review approval is present.`
- Fix: ask someone **other than the pull request's author** to review and approve. The author's own approval never counts, and if a reviewer's latest review is not an approval (for example dismissed or "changes requested"), their earlier approval no longer counts.

### Evaluation service

If the service cannot finish evaluating (for example a GitHub API error, a dependency manifest that cannot be parsed, or 3,000 or more changed files), the check fails with a single rule **Evaluation service**: `Assurance Gate could not complete policy evaluation. Check the service logs and retry the pull request check.` Check the service's terminal output, fix the cause, then push a new commit to the pull request. Redelivering the same event does not help here: the failed evaluation was recorded with its receipt, so a redelivery is ignored.

## 6. Receipts and audit

Every evaluation stores a receipt in `store.json` (see `ASSURANCE_GATE_DATA_DIR`), signed with HMAC-SHA256 using `ASSURANCE_GATE_AUDIT_SECRET`. Up to 5,000 receipts are kept, newest first.

List them (up to 500, newest first), optionally for one repository:

```sh
curl -s http://127.0.0.1:8000/api/receipts
curl -s "http://127.0.0.1:8000/api/receipts?repository=<owner>/<repo>"
```

Recent receipts are also shown on the dashboard under **Recent GitHub audit reports**.

Each receipt contains: `id`, `deliveryId`, `recordedAt`, `repository`, `repositoryId`, `pullRequest` (`number`, `title`, `url`, `author`), `commitSha`, `policy`, `conclusion`, `checkRunId`, `checks`, `findings` and `signature` (`hmac-sha256:<hex>`).

**`signatureValid`** is added by the API when listing: `true` means the stored receipt still matches its signature under the current audit secret, so it has not been modified since it was written. `false` means it was changed, or the audit secret is different from the one it was signed with.

To verify one receipt yourself, from the project folder with the settings loaded:

```sh
node -e 'const { isReceiptSignatureValid } = require("./server"); const store = require("./data/store.json"); const receipt = store.receipts.find(item => item.id === process.argv[1]); console.log(receipt ? isReceiptSignatureValid(receipt, process.env.ASSURANCE_GATE_AUDIT_SECRET) : "receipt not found");' <receipt-id>
```

It prints `true` or `false` and never prints the secret. (Loading `server.js` this way does not start the service.) If you set `ASSURANCE_GATE_DATA_DIR`, change `./data/store.json` to that folder.

## 7. Using it with AI coding agents

Paste this into the instructions of any AI coding agent that works on a repository checked by Assurance Gate:

```text
This repository is checked by Assurance Gate. Follow these rules:
- Always work on a new branch. Never commit or push to main, and never merge
  a pull request yourself.
- Never add, upgrade or replace a dependency without asking me first.
- Never add credentials, tokens, keys or secret values to the code, tests or
  config. Use environment variables and placeholders.
- Never skip, focus or delete tests (.skip, .only, xit, fit, { skip: true })
  and never remove assertions to make tests pass. Fix the code instead.
- After opening a pull request, wait for the "Assurance Gate / policy" check
  and report its conclusion, its summary (for example "4/5 policy checks
  passed.") and every finding with its file and line. Do this before asking
  me to merge.
- If a finding looks like a false positive, say so and explain why, but do
  not change the code just to silence it without asking me.
```

## 8. Configuration

### Package allow-list

`ASSURANCE_GATE_APPROVED_PACKAGES` is a comma-separated list of `<ecosystem>:<name>` entries, where the ecosystem is `npm` or `pip`. Matching ignores case.

```sh
ASSURANCE_GATE_APPROVED_PACKAGES=npm:lodash,npm:@scope/lib,pip:requests
```

- Any added package, or any change to an existing package's version or source, must be on the list. Removing a package is always allowed.
- For npm lockfiles, every changed package in the lockfile counts, including indirect dependencies.
- Restart the service after changing the list.

### Registry allow-list

`ASSURANCE_GATE_APPROVED_REGISTRIES` is a comma-separated list of extra host names trusted for npm packages that are fetched from a URL (for example the `resolved` field in `package-lock.json`, or a URL version in `package.json`). `registry.npmjs.org` is always trusted.

```sh
ASSURANCE_GATE_APPROVED_REGISTRIES=registry.npmjs.org,npm.internal.example.com
```

A package fetched from any other host is reported as needing manual review. A registry on this list does not approve a package by itself: the package must also be on the package allow-list.

## 9. Troubleshooting

### No check appears on a pull request

Work through these in order:

1. **Is the service running?** `curl -s http://127.0.0.1:8000/api/status` should answer with `"configured": true`.
2. **Is the relay running?** Its terminal should show `Forwarding <your-smee-url> to http://127.0.0.1:8001/webhooks/github`. Opening a pull request should add a line ending in `202`. No line at all means no event reached the relay.
3. **Does the App's webhook URL match?** In the GitHub App's settings, the **Webhook URL** must be exactly the same smee URL as `GITHUB_WEBHOOK_URL`. If they differ, GitHub delivers events to a channel nobody is listening to, and its delivery log still shows them as successful.
4. **Is the repository registered?** `curl -s http://127.0.0.1:8000/api/repositories`. Events for unregistered repositories are accepted but ignored.
5. **Is it the right installation?** Events from an installation other than `GITHUB_APP_INSTALLATION_ID` are ignored.

After fixing the cause, **redeliver** the event: in the GitHub App's settings open **Advanced**, find the delivery under **Recent Deliveries**, and choose **Redeliver**. Or push a new commit to the pull request. Redelivery works for events the service never received or ignored (service or relay down, URL mismatch, repository not yet registered). An event that already produced a receipt, including an Evaluation service failure, is ignored if redelivered: push a new commit instead.

### "Invalid GitHub webhook signature"

The service answers `401` with `{"error":"Invalid GitHub webhook signature."}` when an event's signature does not match `GITHUB_WEBHOOK_SECRET`. It does not write this to its own output: look for lines ending in `- 401` in the smee relay's output.

Cause: the webhook secret set in the GitHub App differs from `GITHUB_WEBHOOK_SECRET`. Fix: set the same value in both places, restart the service, and redeliver the event.

A `503` response means the service is running but not fully configured; check `/api/status`.

### A false positive

1. Note the rule, the file and line from the annotation, and the exact message.
2. Confirm it really is a false positive. For example, Test integrity checks the raw line when it cannot be sure what is a string or comment (see section 10), so text like `.skip(` in a string after a regular expression can be flagged.
3. Report it to whoever maintains your Assurance Gate installation, with a minimal example of the code that triggered it. Never include real secret values in the report.

The check is only blocking if your branch protection requires it; a person with merge rights decides whether to merge with a known false positive.

## 10. Limitations

- **Pull requests only.** It evaluates pull request and pull request review events. Commits pushed directly to a branch, including the default branch, are never checked.
- **Runs locally.** The service, its data and its receipts live on one machine, and it only works while the service and the smee relay are running. Deploying it for a team needs authentication, durable storage, backups and monitoring that this version does not include.
- **Human approval always fails for a solo contributor.** GitHub does not let authors approve their own pull requests, and the rule ignores the author's reviews, so a one-person repository never passes this rule.
- **Pattern-based rules.** Secret detection only knows the patterns listed in section 1; it is not a full secret scanner.
- **Test integrity edge cases.** It does not detect `.skip.each(` / `.only.each(` or quoted option keys such as `{ "skip": true }`. When a test-file change contains a regular expression or a division, the rest of that diff section is checked as raw text, which can flag `.skip(` text inside strings (it errs on the side of flagging).
- **Policy names are labels.** The policy chosen when registering a repository is recorded in receipts but does not change which rules run.
