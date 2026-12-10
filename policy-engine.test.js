const test = require("node:test");
const assert = require("node:assert/strict");
const { evaluatePolicy, packageNamesFromManifest } = require("./policy-engine");

const approvedReview = { user: { login: "reviewer" }, state: "APPROVED", submitted_at: "2026-01-01T10:00:00Z" };
const baseInput = {
  files: [{ filename: "src/app.js", patch: "@@ -1 +1 @@\n-old()\n+new()" }],
  reviews: [approvedReview],
  author: "author",
  packageChanges: { added: [], unsupported: [] },
  approvedPackages: new Set()
};

test("passes clean changes with a non-author approval", () => {
  assert.equal(evaluatePolicy(baseInput).conclusion, "success");
});

test("blocks a known credential without including its value in findings", () => {
  const secret = "AKIA" + "Z".repeat(16);
  const result = evaluatePolicy({ ...baseInput, files: [{ filename: "src/app.js", patch: `+const value = "${secret}"` }] });
  assert.equal(result.conclusion, "failure");
  assert.equal(result.findings.some(item => item.rule === "secret_detection"), true);
  assert.equal(JSON.stringify(result).includes(secret), false);
});

test("requires a non-author approval and respects a later dismissal", () => {
  assert.equal(evaluatePolicy({ ...baseInput, reviews: [] }).conclusion, "failure");
  const dismissed = [
    approvedReview,
    { ...approvedReview, state: "DISMISSED", submitted_at: "2026-01-01T11:00:00Z" }
  ];
  assert.equal(evaluatePolicy({ ...baseInput, reviews: dismissed }).conclusion, "failure");
});

test("blocks skipped tests and unapproved dependency changes", () => {
  const result = evaluatePolicy({
    ...baseInput,
    files: [{ filename: "src/example.test.js", patch: "+it.skip('works', () => {})" }],
    packageChanges: { added: [{ ecosystem: "npm", name: "untrusted-package", file: "package.json" }], unsupported: [] }
  });
  assert.equal(result.conclusion, "failure");
  assert.equal(result.findings.some(item => item.rule === "test_integrity"), true);
  assert.equal(result.findings.some(item => item.rule === "package_provenance"), true);
});

test("parses supported dependency manifests", () => {
  assert.deepEqual(packageNamesFromManifest("package.json", JSON.stringify({ dependencies: { lodash: "^4.0.0" } })), [
    { ecosystem: "npm", name: "lodash", version: "^4.0.0", source: null }
  ]);
  assert.deepEqual(packageNamesFromManifest("requirements.txt", "requests==2.32.0\n# note\n"), [
    { ecosystem: "pip", name: "requests", version: "2.32.0" }
  ]);
});

test("requires manual review for direct URL requirements and identifies npm lockfile packages", () => {
  assert.throws(() => packageNamesFromManifest("requirements.txt", "sample @ git+https://example.com/sample.git\n"), /Direct URL and directive/);
  assert.deepEqual(packageNamesFromManifest("package-lock.json", JSON.stringify({
    packages: {
      "": { name: "app" },
      "node_modules/@scope/lib": { version: "1.2.3", resolved: "https://registry.npmjs.org/@scope/lib/-/lib.tgz", integrity: "sha512-test" }
    }
  })), [
    { ecosystem: "npm", name: "@scope/lib", version: "1.2.3", source: "https://registry.npmjs.org/@scope/lib/-/lib.tgz", integrity: "sha512-test" }
  ]);
});
