const test = require("node:test");
const assert = require("node:assert/strict");

test.skip("ag-test: skipped example test", () => {
  assert.equal(1 + 1, 2);
});
