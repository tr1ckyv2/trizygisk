#!/usr/bin/env node
// SPDX-License-Identifier: GPL-2.0-only
// Tests for WebUI kernel release -> KMI matching (no browser needed).
"use strict";

const assert = require("assert");
const path = require("path");

const appPath = process.argv[2] ||
  path.join(__dirname, "..", "kernelsu", "webroot", "app.js");
const app = require(appPath);
const expected = ["android16-6.12"];

// Stock GKI release.
assert.strictEqual(
  app.deriveKmi("6.12.97-android16-7-g68cbc68b62af-ab17208047-4k"),
  "android16-6.12"
);
// Custom kernel release with the same KMI.
const custom = "6.12.97-android16-7-g49288a0ab172-dirty-4k";
assert.strictEqual(app.deriveKmi(custom), "android16-6.12");
assert.strictEqual(app.releaseMatchesKmi(custom, expected), true);
assert.strictEqual(
  app.releaseMatchesKmi("6.12.97-android16-7-g68cbc68b62af-ab17208047-4k", expected),
  true
);

// Different KMI values are rejected.
assert.strictEqual(
  app.releaseMatchesKmi("6.12.97-android15-7-gdeadbeef0000-dirty-4k", expected),
  false
);
assert.strictEqual(
  app.releaseMatchesKmi("6.6.50-android15-8-test", expected),
  false
);

// Unparseable releases do not match.
assert.strictEqual(app.deriveKmi("6.12.97-custom"), "");
assert.strictEqual(app.deriveKmi(""), "");
assert.strictEqual(app.releaseMatchesKmi("6.12.97-custom", expected), false);

// Extra spaces are ignored.
assert.strictEqual(app.deriveKmi(" 6.12.97-android16-7-test "), "android16-6.12");

console.log("PASS: WebUI derives KMI and accepts same-KMI custom releases");
