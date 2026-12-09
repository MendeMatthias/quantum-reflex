// How test/fixtures/connect-1.7.0.json was made. It ran ONCE, on 2026-12-09, at quantum-reflex
// ca2c486, against the vendored qID Connect server 1.7.0, before that copy was replaced. The file
// it wrote is fixed: never make it again. This script refuses to run against any other vendored
// version and refuses to overwrite the file. It is kept so the file can be traced.
//
// It records what players who signed in under 1.7.0 left behind, built the way server.mjs builds
// the server (one SQLite database, SqliteNonceStore and SqliteAccounts with their default tables):
//   - accepted:   a finished same-device sign-in: the account row and the session token.
//   - confirming: a QR sign-in under way: the phone sent its proof, the browser polled once and was
//                 shown the address, and the player has not confirmed it yet.
//   - open:       a sign-in under way: a challenge issued, its proof signed and not yet sent.
// test/connect-upgrade.mjs proves the vendored version of today still accepts all of it.
//
// The wallet seeds and the session secret are fixed test values. They belong to nobody.
//
// SPDX-License-Identifier: Apache-2.0

import { Database } from "bun:sqlite";
import { createHash } from "node:crypto";
import { existsSync, readFileSync, writeFileSync } from "node:fs";
import { join } from "node:path";
import { buildProof } from "../../tools/signer/btx-sign-ownership.mjs";
import { createQidConnect, SqliteAccounts, SqliteNonceStore } from "../../vendor/qid-connect-server/src/index.js";

const ROOT = new URL("../..", import.meta.url).pathname;
const OUT = join(ROOT, "test/fixtures/connect-1.7.0.json");
const vendored = JSON.parse(readFileSync(join(ROOT, "vendor/qid-connect-server/package.json"), "utf8")).version;
if (vendored !== "1.7.0") {
  console.error(`This script made a fixture with the qID Connect server 1.7.0. The vendored copy is ${vendored}. It does not run again.`);
  process.exit(1);
}
if (existsSync(OUT)) {
  console.error("test/fixtures/connect-1.7.0.json exists. It is a fixed file and is never made again.");
  process.exit(1);
}

const MADE_AT = Date.UTC(2026, 11, 9, 12, 0, 0);
const ORIGIN = "https://quantum-reflex.example";
const SECRET = "fixture-secret-fixture-secret-fixture-32c";
const seedHex = (label) => createHash("sha256").update(`quantum-reflex fixture wallet ${label}`).digest("hex");
const wallet = (hex) => Uint8Array.from(Buffer.from(hex, "hex"));
const seeds = [seedHex("0"), seedHex("1"), seedHex("2")];

const db = new Database(":memory:");
const qid = createQidConnect({ origin: ORIGIN, sessionSecret: SECRET, nonceStore: new SqliteNonceStore(db), accounts: new SqliteAccounts(db) });

// 1. A finished same-device sign-in (POST /qid/challenge, POST /qid/verify).
const issued = await qid.challenge(MADE_AT);
const proof = buildProof(wallet(seeds[0]), issued.challenge);
const verified = await qid.verify(proof, { now: MADE_AT + 1000 });
if (!verified.ok) throw new Error(`1.7.0 refused the proof: ${verified.reason}`);

// 2. A QR sign-in at the confirm stage (challenge, POST /qid/proof from the phone, one GET /qid/poll).
const qrAt = MADE_AT + 30_000;
const qr = await qid.challenge(qrAt);
const qrProof = buildProof(wallet(seeds[1]), qr.challenge);
const submitted = await qid.submitProof(qrProof, { now: qrAt + 1000 });
if (!submitted.ok) throw new Error(`1.7.0 refused the QR proof: ${submitted.reason}`);
const firstPoll = await qid.poll(qr.challenge.nonce, qr.pollSecret, { now: qrAt + 2000 });
if (firstPoll.status !== "confirm") throw new Error(`1.7.0 poll said ${firstPoll.status}, not confirm`);

// 3. A sign-in that was still open when the server was replaced: challenge issued, proof not yet sent.
const openAt = MADE_AT + 60_000;
const open = await qid.challenge(openAt);
const openProof = buildProof(wallet(seeds[2]), open.challenge);

const tables = db.query("SELECT name FROM sqlite_master WHERE type = 'table' ORDER BY name").all().map((r) => r.name);
const fixture = {
  about: "Made once by test/fixtures/make-connect-1.7.0.mjs with the vendored qID Connect server 1.7.0 at quantum-reflex ca2c486. A fixed file: never make it again. Test wallets and a test secret only.",
  madeWith: { qidConnectServer: vendored, quantumReflexCommit: "ca2c486" },
  madeAt: MADE_AT,
  origin: ORIGIN,
  sessionSecret: SECRET,
  walletSeeds: seeds,
  accepted: { challenge: issued.challenge, proof, at: MADE_AT + 1000, address: verified.address, account: verified.account, token: verified.token },
  confirming: { at: qrAt, issued: qr, proof: qrProof, address: submitted.address, firstPoll: { at: qrAt + 2000, result: firstPoll } },
  open: { at: openAt, issued: open, proof: openProof },
  database: Object.fromEntries(tables.map((name) => [name, {
    sql: db.query("SELECT sql FROM sqlite_master WHERE name = ?").get(name).sql,
    rows: db.query(`SELECT * FROM ${name} ORDER BY 1`).all(),
  }])),
};
writeFileSync(OUT, JSON.stringify(fixture, null, 2) + "\n");
console.log(`wrote ${OUT}: accounts ${verified.address}, confirming ${submitted.address}; tables ${tables.join(", ")}`);
