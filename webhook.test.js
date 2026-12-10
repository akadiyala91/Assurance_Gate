const test = require("node:test");
const assert = require("node:assert/strict");
const crypto = require("node:crypto");
const fs = require("node:fs");
const os = require("node:os");
const path = require("node:path");
const { Readable } = require("node:stream");

// Isolated, throwaway configuration: must be set before server.js is loaded.
const dataDir = fs.mkdtempSync(path.join(os.tmpdir(), "assurance-gate-test-"));
const webhookSecret = "w".repeat(32);
process.env.ASSURANCE_GATE_DATA_DIR = dataDir;
process.env.GITHUB_APP_ID = "12345";
process.env.GITHUB_APP_INSTALLATION_ID = "67890";
process.env.GITHUB_APP_PRIVATE_KEY = crypto.generateKeyPairSync("rsa", { modulusLength: 2048 })
  .privateKey.export({ type: "pkcs8", format: "pem" });
delete process.env.GITHUB_APP_PRIVATE_KEY_PATH;
process.env.GITHUB_WEBHOOK_SECRET = webhookSecret;
process.env.GITHUB_WEBHOOK_URL = "https://relay.example.com/channel";
process.env.ASSURANCE_GATE_AUDIT_SECRET = "a".repeat(32);

const { createWebhookHandler } = require("./server");

const storeFile = path.join(dataDir, "store.json");
const repository = { id: 1, fullName: "owner/repo", policy: "Healthcare Secure SDLC" };
const payload = { action: "opened", repository: { id: 1 }, installation: { id: 67890 }, pull_request: { number: 7 } };

function resetStore() {
  fs.writeFileSync(storeFile, JSON.stringify({ repositories: [repository], receipts: [], deliveries: [] }));
}

function readDeliveries() {
  return JSON.parse(fs.readFileSync(storeFile, "utf8")).deliveries;
}

async function deliver(handler, deliveryId) {
  const body = Buffer.from(JSON.stringify(payload));
  const request = Readable.from([body]);
  request.method = "POST";
  request.url = "/webhooks/github";
  request.headers = {
    "x-github-delivery": deliveryId,
    "x-github-event": "pull_request",
    "x-hub-signature-256": `sha256=${crypto.createHmac("sha256", webhookSecret).update(body).digest("hex")}`
  };
  const response = { status: null, body: null, writeHead(status) { this.status = status; }, end(text) { this.body = JSON.parse(text); } };
  await handler(request, response);
  return response;
}

test.after(() => fs.rmSync(dataDir, { recursive: true, force: true }));

test("does not record a delivery whose processing or receipt save failed, so a redelivery is processed", async () => {
  resetStore();
  let calls = 0;
  const handler = createWebhookHandler(async () => {
    calls += 1;
    if (calls === 1) throw new Error("simulated receipt save failure");
  });
  const originalError = console.error;
  console.error = () => {};
  try {
    const first = await deliver(handler, "delivery-fails-once");
    assert.equal(first.status, 202);
    assert.deepEqual(readDeliveries(), []);

    const retry = await deliver(handler, "delivery-fails-once");
    assert.equal(retry.body.duplicate, undefined);
    assert.equal(calls, 2);
    assert.deepEqual(readDeliveries(), ["delivery-fails-once"]);
  } finally {
    console.error = originalError;
  }
});

test("records a delivery only after processing completes, then ignores redeliveries", async () => {
  resetStore();
  let calls = 0;
  let deliveriesSeenDuringProcessing;
  const handler = createWebhookHandler(async () => {
    calls += 1;
    deliveriesSeenDuringProcessing = readDeliveries();
  });

  await deliver(handler, "delivery-ok");
  assert.deepEqual(deliveriesSeenDuringProcessing, []);
  assert.deepEqual(readDeliveries(), ["delivery-ok"]);

  const again = await deliver(handler, "delivery-ok");
  assert.equal(again.body.duplicate, true);
  assert.equal(calls, 1);
});

test("does not process the same delivery twice while it is still in flight", async () => {
  resetStore();
  let calls = 0;
  let release;
  const handler = createWebhookHandler(() => {
    calls += 1;
    return new Promise(resolve => { release = resolve; });
  });

  const first = deliver(handler, "delivery-slow");
  await new Promise(resolve => setImmediate(resolve));
  await new Promise(resolve => setImmediate(resolve));
  const second = await deliver(handler, "delivery-slow");
  assert.equal(second.body.duplicate, true);
  release();
  await first;
  assert.equal(calls, 1);
  assert.deepEqual(readDeliveries(), ["delivery-slow"]);
});
