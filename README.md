# Assurance Gate (ag-test: clean change, rerun)

A dependency-free browser MVP for the Guard module of Broadrange AI Assurance. It demonstrates a policy control center for AI-authored code changes, with enforcement points for a developer's agent, the merge pipeline, and a runtime AI gateway.

## Run locally

Open `index.html` in a browser, or serve this directory with any static file server:

```sh
python3 -m http.server 8000
```

Then open `http://localhost:8000`.

## Included in this demo

- Overview of the three policy enforcement points and sample workspace health metrics.
- Policy library and a policy builder with controls for secrets, package provenance, human review, and test integrity.
- Searchable change receipts with outcome filters and JSON/CSV evidence export.
- Integration setup screens for managed agent hooks, required CI checks, and Broadrange AI Gateway.
- Responsive layouts for desktop and mobile.

## Demonstration boundary

This is a front-end demonstration with illustrative, in-memory workspace data. It does not install agent hooks, run CI policy checks, connect to a gateway, persist newly created policies, or cryptographically sign or immutably store receipts. Exported evidence explicitly identifies itself as demonstration data and does not claim cryptographic signature verification. Production enforcement requires authenticated service integrations, a policy compiler, identity and approval verification, a signing service, and durable audit storage.

Test fixture (fake, not a real credential): AKIAZZZZFAKETEST0000
