const test = require("node:test");
const assert = require("node:assert/strict");
const crypto = require("node:crypto");
const {
  checkOutput,
  createAppJwt,
  isReceiptSignatureValid,
  signReceipt,
  webhookSignatureMatches
} = require("./server");

test("creates a signed GitHub App JWT with a short expiration", () => {
  const { privateKey, publicKey } = crypto.generateKeyPairSync("rsa", { modulusLength: 2048 });
  const token = createAppJwt({ appId: "12345", privateKey: privateKey.export({ type: "pkcs8", format: "pem" }) });
  const [headerPart, payloadPart, signaturePart] = token.split(".");
  const header = JSON.parse(Buffer.from(headerPart, "base64url").toString("utf8"));
  const payload = JSON.parse(Buffer.from(payloadPart, "base64url").toString("utf8"));
  const verifier = crypto.createVerify("RSA-SHA256");
  verifier.update(`${headerPart}.${payloadPart}`);

  assert.equal(header.alg, "RS256");
  assert.equal(payload.iss, "12345");
  assert.ok(payload.exp - payload.iat <= 600);
  assert.equal(verifier.verify(publicKey, signaturePart, "base64url"), true);
});

test("validates GitHub webhook HMAC signatures and rejects tampering", () => {
  const secret = "a".repeat(32);
  const body = Buffer.from('{"action":"opened"}');
  const signature = `sha256=${crypto.createHmac("sha256", secret).update(body).digest("hex")}`;

  assert.equal(webhookSignatureMatches(body, signature, secret), true);
  assert.equal(webhookSignatureMatches(Buffer.from('{"action":"closed"}'), signature, secret), false);
  assert.equal(webhookSignatureMatches(body, "sha256=bad", secret), false);
});

test("signs receipts and detects modifications", () => {
  const secret = "b".repeat(32);
  const receipt = signReceipt({ id: "receipt-1", conclusion: "success" }, secret);

  assert.equal(isReceiptSignatureValid(receipt, secret), true);
  assert.equal(isReceiptSignatureValid({ ...receipt, conclusion: "failure" }, secret), false);
});

test("check-run annotations use each finding's line number", () => {
  const output = checkOutput({
    conclusion: "failure",
    checks: [],
    findings: [
      { rule: "secret_detection", file: "src/app.js", line: 27, detail: "A possible credential was detected in an added line." },
      { rule: "package_provenance", file: "package.json", detail: "Package is not approved." },
      { rule: "human_approval", file: null, detail: "No approval." }
    ]
  });
  assert.deepEqual(output.annotations.map(item => [item.path, item.start_line, item.end_line]), [
    ["src/app.js", 27, 27],
    ["package.json", 1, 1]
  ]);
});
