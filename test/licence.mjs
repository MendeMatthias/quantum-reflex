// The licence of this repository: Apache-2.0, with its NOTICE.
//
// This project moved from MIT to Apache-2.0 on the owner's decision of
// 6 December 2026 (one licence for everything qID). This check keeps the
// pieces in step: the licence text, NOTICE, package.json, and no file of our
// own that still says MIT.
//
// Run: bun test/licence.mjs
//
// SPDX-License-Identifier: Apache-2.0

import { createHash } from "node:crypto";
import { readFileSync, readdirSync, statSync } from "node:fs";
import { fileURLToPath } from "node:url";
import { dirname, join, relative, sep } from "node:path";

const here = dirname(fileURLToPath(import.meta.url));
const root = join(here, "..");

const PRODUCT = "Quantum Reflex";

// The standard Apache-2.0 text, the same bytes as in qID core, qID Login and qid.dev.
const APACHE_2_0_SHA256 = "cfc7749b96f63bd31c3c42b5c471bf756814053e847c10f3eb003417bc523d30";

// Files published under MIT and never edited here; NOTICE names each of them.
// The first is the frozen qID Sign-In v1 verifier: it is pinned by hash, so
// its header cannot change and it stays MIT, upstream as well. The second is an
// earlier copy of the reference signer, which keeps MIT until it is re-copied
// from an Apache-2.0 version. (The rest of vendor/qid-connect-server/ and
// tools/signer/ were on this list until they were re-copied from the
// Apache-2.0 qID Connect at 1.7.2.)
const KEEPS_ITS_LICENCE = [
  "vendor/qid-connect-server/src/verifier/btx-ownership-verify.js",
  "test/lib/btx-sign-ownership.mjs"
];

// Copies that are under Apache-2.0 like the rest, which NOTICE still names.
const NOTICE_ALSO_NAMES = ["vendor/qid-connect-server/", "tools/signer/btx-sign-ownership.mjs"];

// Lines that speak about something else than this repository's own code.
const ALLOWED_LINES = [];

// Read as text with LF line endings, so a Windows checkout does not change the result.
const text = (rel) => readFileSync(join(root, rel), "utf8").replace(/\r\n/g, "\n");

let failed = 0;
let passed = 0;
const check = (name, ok, detail) => {
  console.log(`  ${ok ? "✓" : "✗"} ${name}${detail ? ` (${detail})` : ""}`);
  if (ok) passed++;
  else failed++;
};

console.log("\nlicence");

const digest = createHash("sha256").update(text("LICENSE")).digest("hex");
check("LICENSE is the standard Apache-2.0 text", digest === APACHE_2_0_SHA256, digest.slice(0, 12));

const notice = text("NOTICE");
check("NOTICE starts with the product name", notice.split("\n")[0] === PRODUCT, notice.split("\n")[0]);
check("NOTICE has a copyright line", /^Copyright \d{4} \S/m.test(notice));
check(
  "NOTICE names the licence",
  notice.includes("Licensed under the Apache License, Version 2.0. See the file LICENSE.")
);
for (const rel of [...NOTICE_ALSO_NAMES, ...KEEPS_ITS_LICENCE]) {
  check(`NOTICE names ${rel}`, notice.replace(/\s+/g, " ").includes(rel.replace(/\/$/, "")));
}

const manifest = JSON.parse(text("package.json"));
check('package.json says "license": "Apache-2.0"', manifest.license === "Apache-2.0", manifest.license);

const SKIP_DIRS = new Set(["node_modules", ".git", "data", "dist"]);
const TEXT_FILE = /(\.(js|mjs|cjs|jsx|ts|tsx|json|md|html|css|sh|yml|yaml|txt|toml|example|service)|Dockerfile|Caddyfile)$/;
const kept = (rel) =>
  rel === "NOTICE" ||
  rel === "test/licence.mjs" ||
  KEEPS_ITS_LICENCE.some((k) => (k.endsWith("/") ? rel.startsWith(k) : rel === k));

function walk(dir, out = []) {
  for (const name of readdirSync(dir)) {
    if (SKIP_DIRS.has(name)) continue;
    const full = join(dir, name);
    if (statSync(full).isDirectory()) walk(full, out);
    else out.push(relative(root, full).split(sep).join("/"));
  }
  return out;
}

const SAYS_MIT = [
  /SPDX-License-Identifier:\s*MIT\b/,
  /"license"\s*:\s*"MIT"/,
  /^license:\s*MIT\s*$/,
  /\b(is|are|written) MIT\b/,
  /\bMIT[- ]licensed\b/,
  /\bunder the MIT\b/,
  /\bMIT terms\b/,
  /(^|>|\s)MIT\. /,
  /\bfree and MIT\b/,
];

const found = [];
let scanned = 0;
for (const rel of walk(root)) {
  if (!TEXT_FILE.test(rel) || kept(rel)) continue;
  scanned++;
  for (const line of text(rel).split("\n")) {
    if (ALLOWED_LINES.some((a) => a.file === rel && line.includes(a.line))) continue;
    for (const pattern of SAYS_MIT) {
      if (pattern.test(line)) {
        found.push(`${rel}: ${line.trim().slice(0, 80)}`);
        break;
      }
    }
  }
}
check(`no file of our own still says MIT (${scanned} files read)`, found.length === 0, found.join(" | "));

console.log(`\n${passed} passed, ${failed} failed`);
process.exit(failed ? 1 : 0);
