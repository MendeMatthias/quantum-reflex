// The vendored @qid/connect-server must stay the bytes that were copied from
// upstream: a consumer copy, not a fork.
//
// Every vendored file is pinned by its sha256 in test/vendor-pin.sha256, so an
// edit, an added file or a removed file fails here. The frozen qID Sign-In v1
// verifier and its test vectors are pinned twice: in that manifest and by the
// constants below, which are the values of
// vendor/qid-connect-server/src/verifier/VERIFIER-PIN.md and never change.
//
// Run:                bun test/vendor-pin.mjs
// After a re-copy:    bun test/vendor-pin.mjs --write   (see VENDORED.md)
//
// SPDX-License-Identifier: Apache-2.0

import { createHash } from "node:crypto";
import { readFileSync, readdirSync, statSync, writeFileSync } from "node:fs";
import { fileURLToPath } from "node:url";
import { dirname, join, relative, sep } from "node:path";

const here = dirname(fileURLToPath(import.meta.url));
const root = join(here, "..");
const VENDOR = "vendor/qid-connect-server";
const SIGNER = "tools/signer/btx-sign-ownership.mjs";
const MANIFEST = "test/vendor-pin.sha256";

// Frozen: the qID Sign-In v1 reference verifier and its test vectors.
const FROZEN = {
  [`${VENDOR}/src/verifier/btx-ownership-verify.js`]:
    "0eeeec62383b63013283de52338cd6915e2fab638fc8988ad99640166b3a23b0",
  [`${VENDOR}/test-vectors/vectors.json`]:
    "a7d8d6bf5322d09f6f3f06d2a876285c9fdfd48ca8ad4377ab47f4a61b70be38",
};

const bytes = (rel) => readFileSync(join(root, rel));
const utf8 = (rel) => readFileSync(join(root, rel), "utf8");
const sha256 = (rel) => createHash("sha256").update(bytes(rel)).digest("hex");

function walk(dir, out = []) {
  for (const name of readdirSync(dir).sort()) {
    const full = join(dir, name);
    if (statSync(full).isDirectory()) walk(full, out);
    else out.push(relative(root, full).split(sep).join("/"));
  }
  return out;
}

// What is pinned: every file of the vendored package except the note that
// describes the copy (VENDORED.md is ours, not upstream's), plus the reference
// signer the vendored tests import.
const pinnedFiles = () =>
  [...walk(join(root, VENDOR)).filter((f) => f !== `${VENDOR}/VENDORED.md`), SIGNER].sort();

if (process.argv.includes("--write")) {
  const lines = pinnedFiles().map((f) => `${sha256(f)}  ${f}`);
  writeFileSync(join(root, MANIFEST), lines.join("\n") + "\n");
  console.log(`wrote ${MANIFEST} (${lines.length} files)`);
  process.exit(0);
}

let failed = 0;
let passed = 0;
const check = (name, ok, detail) => {
  console.log(`  ${ok ? "✓" : "✗"} ${name}${detail ? ` (${detail})` : ""}`);
  if (ok) passed++;
  else failed++;
};

console.log("\nvendor pin");

// 1. Version: package.json and VENDORED.md say the same, and VENDORED.md names the upstream commit.
const vendored = JSON.parse(utf8(`${VENDOR}/package.json`)).version;
const note = utf8(`${VENDOR}/VENDORED.md`);
const noted = note.match(/@qid\/connect-server\s+v(\d+\.\d+\.\d+)/)?.[1];
const commit = note.match(/upstream commit\s+([0-9a-f]{40})\b/)?.[1];
check("VENDORED.md names the vendored version", noted === vendored, `note ${noted}, vendored ${vendored}`);
check("VENDORED.md names the upstream commit (40 hex)", Boolean(commit), commit?.slice(0, 7));

// 2. Bytes: every vendored file has the sha256 recorded at the last re-copy.
const manifest = new Map(
  utf8(MANIFEST)
    .split("\n")
    .filter(Boolean)
    .map((line) => {
      const [hash, ...rest] = line.split(/\s+/);
      return [rest.join(" "), hash];
    })
);
const present = pinnedFiles();
const changed = present.filter((f) => manifest.has(f) && manifest.get(f) !== sha256(f));
const unlisted = present.filter((f) => !manifest.has(f));
const missing = [...manifest.keys()].filter((f) => !present.includes(f));

check(`${MANIFEST} lists files`, manifest.size > 0, `${manifest.size} files`);
check("no vendored file was edited", changed.length === 0, changed.join(", "));
check("no file was added to the vendored copy", unlisted.length === 0, unlisted.join(", "));
check("no vendored file was removed", missing.length === 0, missing.join(", "));

// 3. Frozen: the v1 verifier and its vectors, by constants that no re-copy may change.
const pinNote = utf8(`${VENDOR}/src/verifier/VERIFIER-PIN.md`);
for (const [rel, want] of Object.entries(FROZEN)) {
  const got = sha256(rel);
  const short = rel.slice(VENDOR.length + 1);
  check(`frozen ${short} has its pinned sha256`, got === want, got.slice(0, 12));
  check(`manifest and VERIFIER-PIN.md agree on ${short}`, manifest.get(rel) === want && pinNote.includes(want));
}

console.log(`\n${passed} passed, ${failed} failed`);
process.exit(failed ? 1 : 0);
