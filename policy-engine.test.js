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

test("flags removed assert.* calls as weakened tests", () => {
  for (const removed of ["assert.equal(value, 1);", "assert.deepStrictEqual(actual, expected);", "t.assert.ok(value);"]) {
    const result = evaluatePolicy({
      ...baseInput,
      files: [{ filename: "src/example.test.js", patch: `@@ -1,3 +1,2 @@\n test("works", () => {\n-  ${removed}\n });` }]
    });
    assert.equal(result.findings.some(item => item.rule === "test_integrity"), true, `removed line: ${removed}`);
  }
});

test("records the new-file line number of each finding", () => {
  const fakeKey = "AKIA" + "Z".repeat(16);
  const result = evaluatePolicy({
    ...baseInput,
    files: [
      { filename: "src/app.js", patch: `@@ -10,3 +10,4 @@\n const a = 1;\n-const b = 2;\n+const b = 3;\n+const key = "${fakeKey}";\n const c = 4;` },
      { filename: "src/example.test.js", patch: "@@ -5,2 +5,2 @@\n describe(\"suite\", () => {\n-  it(\"works\", () => {});\n+  it.skip(\"works\", () => {});" },
      { filename: "src/other.test.js", patch: "@@ -20,3 +20,2 @@\n test(\"works\", () => {\n-  assert.equal(1, 1);\n });" }
    ]
  });
  const lineOf = (rule, file) => result.findings.find(item => item.rule === rule && item.file === file)?.line;
  assert.equal(lineOf("secret_detection", "src/app.js"), 12);
  assert.equal(lineOf("test_integrity", "src/example.test.js"), 6);
  assert.equal(lineOf("test_integrity", "src/other.test.js"), 20);
  assert.equal(JSON.stringify(result).includes(fakeKey), false);
});

function testIntegrityFindings(addedLines) {
  const patch = `@@ -1,1 +1,${addedLines.length + 1} @@\n const test = require("node:test");\n${addedLines.map(line => `+${line}`).join("\n")}`;
  const result = evaluatePolicy({ ...baseInput, files: [{ filename: "src/example.test.js", patch }] });
  return result.findings.filter(item => item.rule === "test_integrity");
}

test("does not flag skip/only text inside strings, comments or a skip: false option", () => {
  const cases = [
    [`const patch = "+it.skip('works', () => {})";`],
    [`const other = 'test.only("works")';`],
    ["const template = `describe.skip(${name})`;"],
    [`const escaped = "say \\"it.skip(\\" here";`],
    [`// it.skip("flaky", () => {});`],
    [`/* test.only("works") */ const value = 1;`],
    ["/**", ` * Example: it.skip("works", () => {});`, " */"],
    [`test("works", { skip: false }, () => {});`]
  ];
  for (const lines of cases) {
    assert.deepEqual(testIntegrityFindings(lines), [], `should not flag: ${lines.join(" / ")}`);
  }
});

test("still flags real skip/only calls, skip/only options and xit/xdescribe", () => {
  const cases = [
    [`it.skip("works", () => {});`],
    [`test.only("works", () => {});`],
    [`describe.skip("suite", () => {});`],
    [`test("works", { skip: true }, () => {});`],
    [`test("works", { only: true }, () => {});`],
    [`test("works", { skip: "flaky on CI" }, () => {});`],
    [`test("works", {`, `  skip: "flaky on CI"`, `}, () => {});`],
    [`xit("works", () => {});`],
    [`xdescribe("suite", () => {});`],
    [`fit("works", () => {});`],
    [`fdescribe("suite", () => {});`],
    [`it.skip("works", () => {}); // see "ticket 12"`],
    [`const label = "it.skip("; test.only(label, () => {});`]
  ];
  for (const lines of cases) {
    assert.equal(testIntegrityFindings(lines).length > 0, true, `should flag: ${lines.join(" / ")}`);
  }
});

test("fails closed when a regex literal, open template or open comment could hide a real skip", () => {
  // Added lines start at new-file line 2 (line 1 is a context line).
  const cases = [
    { name: "regex with a backtick, skip on the same line", lines: ["const re = /`/; it.skip(\"works\", () => {});"], skipLines: [2] },
    { name: "regex with a backtick, skip on a later line", lines: ["const re = /`/;", "it.skip(\"works\", () => {});"], skipLines: [3] },
    { name: "regex with a backtick, skip on a later line, backtick closed after it", lines: ["const re = /`/;", "it.skip(\"works\", () => {});", "const close = \"`\";"], skipLines: [3] },
    { name: "regex with a double quote, skip on the same line", lines: ["const re = /\"/; it.skip(\"works\", () => {});"], skipLines: [2] },
    { name: "regex with a double quote, skip on a later line", lines: ["const re = /\"/;", "it.skip(\"works\", () => {});"], skipLines: [3] },
    { name: "regex with a double quote, quotes rebalanced by a trailing comment", lines: ["const re = /\"/; it.skip('works', () => {}); // \""], skipLines: [2] },
    { name: "regex with a single quote, skip on the same line", lines: ["const re = /'/; test.only(\"works\", () => {});"], skipLines: [2] },
    { name: "regex with a quote, skip two lines later", lines: ["const re = /'/;", "const value = 1;", "describe.skip(\"suite\", () => {});"], skipLines: [4] },
    { name: "template ${...} with a backtick inside", lines: ["const a = `${\"`\"}`;", "it.skip(\"works\", () => {});", "const b = `${\"`\"}`;"], skipLines: [3] },
    { name: "template left open at the end of the hunk", lines: ["const text = `", "it.skip(\"works\", () => {});"], skipLines: [3] },
    { name: "block comment left open at the end of the hunk", lines: ["/*", "it.skip(\"works\", () => {});"], skipLines: [3] },
    { name: "hunk starts inside a template opened above it", lines: ["`;", "it.skip(\"works\", () => {});", "const reopen = `"], skipLines: [3] },
    { name: "hunk starts inside a block comment opened above it", lines: ["end of comment */", "it.skip(\"works\", () => {});"], skipLines: [3] }
  ];
  for (const { name, lines, skipLines } of cases) {
    const flagged = testIntegrityFindings(lines).map(item => item.line);
    for (const line of skipLines) {
      assert.equal(flagged.includes(line), true, `${name}: line ${line} not flagged (flagged: ${JSON.stringify(flagged)})`);
    }
  }
});
