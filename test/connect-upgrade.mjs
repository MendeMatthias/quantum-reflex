// Existing players keep what they have when the vendored qID Connect server is replaced.
//
// test/fixtures/connect-1.7.0.json was made ONCE by the vendored 1.7.0 server, before it was
// replaced (see test/fixtures/make-connect-1.7.0.mjs). It is a fixed file, pinned here by its
// sha256. This test loads its database into the vendored version of today, built the way
// server.mjs builds it, and checks that:
//   - the tables 1.7.0 made are used as they are, rows and schema unchanged;
//   - a session token 1.7.0 issued is still a session for the same address, and still ends;
//   - a QR sign-in 1.7.0 left at the confirm stage can still be confirmed;
//   - a sign-in 1.7.0 left open (proof signed, not sent) can still be finished;
//   - a proof 1.7.0 already accepted is still refused a second time;
//   - a returning wallet lands in the account 1.7.0 made, first date kept.
//
// Run: bun test/connect-upgrade.mjs
//
// SPDX-License-Identifier: Apache-2.0

import { Database } from "bun:sqlite";
import { createHash } from "node:crypto";
import { readFileSync } from "node:fs";
import { join } from "node:path";
import { buildProof } from "../tools/signer/btx-sign-ownership.mjs";
import { createQidConnect, SqliteAccounts, SqliteNonceStore } from "../vendor/qid-connect-server/src/index.js";

const ROOT = new URL("..", import.meta.url).pathname;
const FIXTURE = "test/fixtures/connect-1.7.0.json";
const FIXTURE_SHA256 = "5cd4f075c0d750a045547cad7a1f1d5e09284b523e80fcf6f7e7fd2b315b9d51";
const SECOND = 1000;
const DAY = 24 * 60 * 60 * SECOND;

let passed = 0;
let failed = 0;
const ok = (cond, label) => {
  console.log(`  ${cond ? "✓" : "✗"} ${label}`);
  if (cond) passed++;
  else failed++;
};
const eq = (got, want, label) => {
  const same = JSON.stringify(got) === JSON.stringify(want);
  ok(same, same ? label : `${label} (got ${JSON.stringify(got)}, want ${JSON.stringify(want)})`);
};

const raw = readFileSync(join(ROOT, FIXTURE));
const old = JSON.parse(raw.toString("utf8"));
const vendored = JSON.parse(readFileSync(join(ROOT, "vendor/qid-connect-server/package.json"), "utf8")).version;
const wallet = (hex) => Uint8Array.from(Buffer.from(hex, "hex"));

console.log("\nqID Connect upgrade: what the 1.7.0 server left behind");

eq(createHash("sha256").update(raw).digest("hex"), FIXTURE_SHA256, `${FIXTURE} is the fixed file`);
eq(old.madeWith.qidConnectServer, "1.7.0", "the fixture was made by the 1.7.0 server");
ok(vendored !== old.madeWith.qidConnectServer, `the server vendored here is another version (${vendored})`);

// Restore the database exactly as 1.7.0 left it.
const db = new Database(":memory:");
for (const [name, table] of Object.entries(old.database)) {
  db.exec(table.sql);
  for (const row of table.rows) {
    const cols = Object.keys(row);
    db.query(`INSERT INTO ${name} (${cols.join(", ")}) VALUES (${cols.map(() => "?").join(", ")})`).run(...cols.map((c) => row[c]));
  }
}

// Built the way server.mjs builds it.
const qid = createQidConnect({
  origin: old.origin,
  sessionSecret: old.sessionSecret,
  nonceStore: new SqliteNonceStore(db),
  accounts: new SqliteAccounts(db),
});

const schema = Object.fromEntries(
  db.query("SELECT name, sql FROM sqlite_master WHERE type = 'table' ORDER BY name").all().map((r) => [r.name, r.sql])
);
eq(Object.keys(schema), Object.keys(old.database), "the new server uses the same tables, and adds none");
for (const [name, table] of Object.entries(old.database)) {
  eq(schema[name], table.sql, `${name}: schema unchanged`);
  eq(db.query(`SELECT * FROM ${name} ORDER BY 1`).all(), table.rows, `${name}: rows unchanged by opening the database`);
}

// 1. The finished sign-in: account row and session token.
const a = old.accepted;
const now = old.open.at + 60 * SECOND;
const session = await qid.session(a.token, { now });
eq(session?.address, a.address, "a session token the 1.7.0 server issued is still a session, for the same address");
eq(session?.account?.createdAt, a.account.createdAt, "with the account's first date");
eq(await qid.session(a.token, { now: a.at + 31 * DAY }), null, "and it still ends after its 30 days");
const replay = await qid.verify(a.proof, { now });
ok(replay.ok === false, `a proof the 1.7.0 server already accepted is refused again (${replay.reason})`);

// 2. The QR sign-in at the confirm stage: the player confirms the address after the upgrade.
const c = old.confirming;
const confirmAt = c.firstPoll.at + 60 * SECOND;
const again = await qid.poll(c.issued.challenge.nonce, c.issued.pollSecret, { now: confirmAt });
eq(again, { status: "confirm", address: c.address }, "a QR sign-in left at the confirm stage still shows the same address");
const confirmed = await qid.poll(c.issued.challenge.nonce, c.issued.pollSecret, { now: confirmAt, confirm: true });
eq(confirmed.status, "done", "and confirming it finishes the sign-in");
eq(confirmed.address, c.address, "for the address the phone proved");
eq((await qid.session(confirmed.token, { now: confirmAt }))?.address, c.address, "with a session token that resolves to it");
eq(
  (await qid.poll(c.issued.challenge.nonce, "wrong-secret", { now: confirmAt, confirm: true })).status,
  "expired",
  "a browser without the poll secret still gets nothing"
);

// 3. The open sign-in: the proof signed under 1.7.0 is sent after the upgrade.
const o = old.open;
const finished = await qid.verify(o.proof, { now: o.at + 30 * SECOND });
ok(finished.ok === true, `a sign-in left open by the 1.7.0 server can still be finished${finished.ok ? "" : ` (${finished.reason})`}`);
eq((await qid.session(finished.token, { now: o.at + 30 * SECOND }))?.address, finished.address, "and its session token resolves to the same address");

// 4. A returning player: a new sign-in by the first wallet lands in the account 1.7.0 made.
const later = old.open.at + 2 * DAY;
const issued = await qid.challenge(later);
const back = await qid.verify(buildProof(wallet(old.walletSeeds[0]), issued.challenge), { now: later + SECOND });
ok(back.ok === true, "a wallet that signed in under 1.7.0 signs in again");
eq(back.address, a.address, "with the same address");
eq(back.account?.createdAt, a.account.createdAt, "into the same account, first date kept");

console.log(`\n${passed} passed, ${failed} failed`);
process.exit(failed ? 1 : 0);
