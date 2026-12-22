// Regression tests for the pre-audit hardening items: one strict base64url
// decoder, non-object bodies, the body cap on a pre-parsed Express body, the
// poll secret header, constant-time poll-secret comparison in every store, and
// the session secret sanity floor. The fuzz reproducers for the first two live
// in fuzz.test.js.
//
// SPDX-License-Identifier: Apache-2.0

import { describe, test, expect } from "bun:test";
import { Readable } from "node:stream";
import { Database } from "bun:sqlite";
import { createQidConnect } from "../src/core.js";
import { qidMiddleware } from "../src/middleware.js";
import { qidNextHandlers } from "../src/next.js";
import { decodeBase64urlStrict, signSession, verifySessionToken } from "../src/session.js";
import { IssuedNonceStore, secretsEqual } from "../src/stores.js";
import { SqliteNonceStore } from "../src/sqlite.js";
import * as pkg from "../src/index.js";
import { buildProof } from "../../../tools/signer/btx-sign-ownership.mjs";
import { rng } from "./fuzz-util.js";

const ORIGIN = "https://demo.qid.example";
const SECRET = "pre-audit-test-secret-0123456789abcdefgh";
const MAX = 64 * 1024;

async function expressCall(handler, { method = "POST", path = "/verify", chunks = [], headers = {}, body, consumed = false } = {}) {
  const req = Object.assign(Readable.from(chunks.map((c) => Buffer.from(c))), { method, url: path, headers });
  if (body !== undefined) req.body = body;
  if (consumed) for await (const _ of req); // what a body parser leaves behind
  let status = 200, text = "";
  const hdrs = {};
  const res = {
    set statusCode(v) { status = v; },
    get statusCode() { return status; },
    setHeader(k, v) { hdrs[k.toLowerCase()] = v; },
    getHeader(k) { return hdrs[k.toLowerCase()]; },
    end(d) { text = d ?? ""; },
  };
  return Promise.resolve(handler(req, res, undefined)).then(() => ({
    status,
    body: text ? JSON.parse(text) : null,
    headers: hdrs,
  }));
}

// ---------------------------------------------------------------------------
describe("item 1: strict base64url decoder", () => {
  test("round-trips every canonical encoding", () => {
    const r = rng("b64-roundtrip");
    for (let i = 0; i < 3000; i++) {
      const bytes = Buffer.from(Array.from({ length: r.int(70) }, () => r.int(256)));
      const enc = bytes.toString("base64url");
      const dec = decodeBase64urlStrict(enc);
      expect(dec && dec.equals(bytes)).toBe(true);
    }
  });

  test("accepts a string if and only if it is the canonical spelling of its bytes", () => {
    const r = rng("b64-canonical");
    const POOL = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_=+/ \n.\u0000";
    for (let i = 0; i < 20000; i++) {
      let s = "";
      const n = r.int(12);
      for (let k = 0; k < n; k++) s += POOL[r.int(r.int(4) === 0 ? POOL.length : 64)];
      const canonical = /^[A-Za-z0-9_-]*$/.test(s) && Buffer.from(s, "base64url").toString("base64url") === s;
      expect({ s, ok: decodeBase64urlStrict(s) !== null }).toEqual({ s, ok: canonical });
    }
  });

  test("refuses padding, standard-alphabet characters, whitespace, NUL, an impossible length and non-strings", () => {
    for (const s of ["AA==", "AAA=", "A", "AAAAA", "+/8", "a b", "ab\n", "ab\u0000", "AB", "AAB", null, undefined, 5, {}, []]) {
      expect(decodeBase64urlStrict(s)).toBeNull();
    }
    expect(decodeBase64urlStrict("")).toEqual(Buffer.alloc(0));
    expect(decodeBase64urlStrict("AA")).toEqual(Buffer.from([0]));
    expect(decodeBase64urlStrict("-_8")).toEqual(Buffer.from([0xfb, 0xff]));
  });

  test("a re-spelled header or payload segment is refused too", () => {
    const now = 1_800_000_000_000;
    const t = signSession({ address: "btx1zexample", secret: SECRET, maxAgeMs: 3600_000, now });
    const [h, p, s] = t.split(".");
    expect(verifySessionToken(t, { secret: SECRET, now })?.address).toBe("btx1zexample");
    expect(verifySessionToken(`${h}=.${p}.${s}`, { secret: SECRET, now })).toBeNull();
    expect(verifySessionToken(`${h}.${p} .${s}`, { secret: SECRET, now })).toBeNull();
  });
});

// ---------------------------------------------------------------------------
describe("item 6: the 64 KB cap holds on a body a parser already read (express)", () => {
  const qid = createQidConnect({ origin: ORIGIN, sessionSecret: SECRET });
  const mw = qidMiddleware(qid);
  const sized = (n) => ({ x: "a".repeat(Math.max(0, n - 8)) }); // JSON.stringify -> n bytes

  test("parsed objects at and around the cap", async () => {
    expect(JSON.stringify(sized(MAX)).length).toBe(MAX);
    for (const path of ["/verify", "/proof"]) {
      expect((await expressCall(mw, { path, body: sized(MAX) })).status).toBe(401);
      const over = await expressCall(mw, { path, body: sized(MAX + 1) });
      expect([over.status, over.body.reason]).toEqual([400, "bad_request_body"]);
      const huge = await expressCall(mw, { path, body: { proof: { blob: "b".repeat(5 * MAX) } } });
      expect([huge.status, huge.body.reason]).toEqual([400, "bad_request_body"]);
    }
  });

  test("Buffer and string bodies (express.raw / express.text) are measured in bytes, then parsed", async () => {
    const ok = JSON.stringify(sized(1000));
    const big = JSON.stringify(sized(MAX + 1));
    expect((await expressCall(mw, { body: Buffer.from(ok) })).status).toBe(401);
    expect((await expressCall(mw, { body: ok })).status).toBe(401);
    expect((await expressCall(mw, { body: Buffer.from(big) })).status).toBe(400);
    expect((await expressCall(mw, { body: big })).status).toBe(400);
    // multi-byte characters count as bytes, not UTF-16 units
    const wide = JSON.stringify({ x: "é".repeat(MAX / 2) });
    expect(wide.length).toBeLessThan(MAX);
    expect((await expressCall(mw, { body: wide })).status).toBe(400);
    expect((await expressCall(mw, { body: "not json" })).status).toBe(400);
    expect((await expressCall(mw, { body: "" })).status).toBe(401); // empty -> {} -> verify refuses
  });

  test("a declared Content-Length above the cap is refused without reading", async () => {
    const r = await expressCall(mw, { headers: { "content-length": String(MAX + 1) }, chunks: ["{}"] });
    expect([r.status, r.body.reason]).toEqual([400, "bad_request_body"]);
    const r2 = await expressCall(mw, { headers: { "content-length": String(MAX + 1) }, body: {} });
    expect(r2.status).toBe(400);
  });

  test("an unserializable pre-parsed body is a 400, not a 500", async () => {
    const circular = {};
    circular.self = circular;
    expect((await expressCall(mw, { body: circular })).status).toBe(400);
    expect((await expressCall(mw, { body: { n: 10n } })).status).toBe(400);
  });

  // express.json({ strict: false }) hands over null, numbers and booleans. The
  // stream is already read by then, so falling through to it looked like an
  // empty body and answered 401 instead of the 400 every other path gives.
  test("a primitive or null that a parser already read is a 400, like the same body unparsed", async () => {
    for (const body of [null, 0, 5, true, false]) {
      for (const path of ["/verify", "/proof"]) {
        const r = await expressCall(mw, { path, body, consumed: true });
        expect({ body, path, status: r.status, reason: r.body.reason }).toEqual({ body, path, status: 400, reason: "bad_request_body" });
      }
    }
  });

  test("a null req.body that no parser set still reads the stream", async () => {
    const r = await expressCall(mw, { body: null, chunks: ["{}"] });
    expect([r.status, r.body.reason]).toEqual([401, "nonce_unknown"]);
  });

  test("/challenge still treats an oversize body as a plain challenge fetch", async () => {
    const r = await expressCall(mw, { path: "/challenge", body: sized(MAX + 1) });
    expect(r.status).toBe(200);
    expect(typeof r.body.pollSecret).toBe("string");
  });
});

// ---------------------------------------------------------------------------
describe("item 5: poll secret in a header, query kept for compatibility", () => {
  const seed = new Uint8Array(32).map((_, i) => (i * 11 + 5) & 0xff);

  async function landedProof(qid) {
    const ch = await qid.challenge();
    const sub = await qid.submitProof(buildProof(seed, ch.challenge));
    expect(sub.ok).toBe(true);
    return ch;
  }

  test("both adapters advertise the header name on POST /challenge", async () => {
    const qid = createQidConnect({ origin: ORIGIN, sessionSecret: SECRET, apiPath: "/api/qid" });
    const e = await expressCall(qidMiddleware(qid), { path: "/challenge" });
    expect([e.status, e.body.pollSecretHeader]).toEqual([200, "x-qid-poll-secret"]);
    const n = await qidNextHandlers(qid).POST(new Request(`${ORIGIN}/api/qid/challenge`, { method: "POST" }));
    expect((await n.json()).pollSecretHeader).toBe("x-qid-poll-secret");
  });

  // The adapters read the header; the core does not. An app with its own routes
  // around the core returns challenge() as it is and reads ?secret= in its own
  // /poll. If the core advertised the header, a current widget would send only
  // the header there, and QR sign-in would answer "expired" for ever.
  test("the core does not advertise a header that only the adapters read", async () => {
    const qid = createQidConnect({ origin: ORIGIN, sessionSecret: SECRET });
    expect(await qid.challenge()).not.toHaveProperty("pollSecretHeader");
  });

  // The next two make three real ML-DSA signatures each: 2 to 6 s on a busy CI
  // machine, too close to the default limit of 5 s. 60 s is what "npm test" uses;
  // a limit set here also replaces that one, so it must not be lower.
  test("express: header works, query still works, header wins, wrong secret anywhere is refused", async () => {
    const qid = createQidConnect({ origin: ORIGIN, sessionSecret: SECRET });
    const mw = qidMiddleware(qid);
    const get = (url, headers = {}) => expressCall(mw, { method: "GET", path: url, headers });

    const a = await landedProof(qid);
    const n = a.challenge.nonce;
    expect((await get(`/poll?nonce=${n}`, { "x-qid-poll-secret": a.pollSecret })).body.status).toBe("confirm");
    const done = await get(`/poll?nonce=${n}&confirm=1`, { "x-qid-poll-secret": a.pollSecret });
    expect(done.body.status).toBe("done");
    expect(String(done.headers["set-cookie"])).toContain("qid_session=");

    const b = await landedProof(qid);
    expect((await get(`/poll?nonce=${b.challenge.nonce}&secret=${b.pollSecret}`)).body.status).toBe("confirm");

    const c = await landedProof(qid);
    const cn = c.challenge.nonce;
    // the header wins over the query in both directions
    expect((await get(`/poll?nonce=${cn}&secret=${c.pollSecret}`, { "x-qid-poll-secret": "f".repeat(32) })).body.status).toBe("expired");
    expect((await get(`/poll?nonce=${cn}&secret=${"f".repeat(32)}`, { "x-qid-poll-secret": c.pollSecret })).body.status).toBe("confirm");
    // No secret arrived at all: said in so many words, so the widget can tell a
    // header that got lost on the way from a request that expired. The answer is
    // the same for a nonce that never existed, so it says nothing about the nonce.
    for (const url of [`/poll?nonce=${cn}`, `/poll?nonce=${cn}&secret=`, "/poll?nonce=never-issued", "/poll"]) {
      const r = await get(url);
      expect([r.status, r.body]).toEqual([200, { status: "secret_missing" }]);
    }
  }, 60_000);

  test("next.js: the same contract", async () => {
    const qid = createQidConnect({ origin: ORIGIN, sessionSecret: SECRET, apiPath: "/api/qid" });
    const { GET } = qidNextHandlers(qid);
    const get = async (qs, headers = {}) => {
      const res = await GET(new Request(`${ORIGIN}/api/qid/poll?${qs}`, { headers }));
      return { status: res.status, body: await res.json(), cookie: res.headers.get("set-cookie") };
    };

    const a = await landedProof(qid);
    const n = a.challenge.nonce;
    expect((await get(`nonce=${n}`, { "X-Qid-Poll-Secret": a.pollSecret })).body.status).toBe("confirm");
    const done = await get(`nonce=${n}&confirm=1`, { "X-Qid-Poll-Secret": a.pollSecret });
    expect(done.body.status).toBe("done");
    expect(done.cookie).toContain("qid_session=");

    const b = await landedProof(qid);
    expect((await get(`nonce=${b.challenge.nonce}&secret=${b.pollSecret}`)).body.status).toBe("confirm");

    const c = await landedProof(qid);
    const cn = c.challenge.nonce;
    expect((await get(`nonce=${cn}&secret=${c.pollSecret}`, { "X-Qid-Poll-Secret": "f".repeat(32) })).body.status).toBe("expired");
    expect((await get(`nonce=${cn}&secret=${"f".repeat(32)}`, { "X-Qid-Poll-Secret": c.pollSecret })).body.status).toBe("confirm");
    for (const qs of [`nonce=${cn}`, `nonce=${cn}&secret=`, "nonce=never-issued", ""]) {
      const r = await get(qs);
      expect([r.status, r.body]).toEqual([200, { status: "secret_missing" }]);
    }
  }, 60_000);
});

// ---------------------------------------------------------------------------
describe("item 4: poll secrets are compared in constant time, never in the datastore", () => {
  test("secretsEqual: equal strings match; any difference, prefix, extension or non-string does not", () => {
    expect(secretsEqual("abc", "abc")).toBe(true);
    expect(secretsEqual("", "")).toBe(true);
    for (const [a, b] of [["abc", "abd"], ["abc", "ab"], ["abc", "abcd"], ["abc", "ABC"], ["abc", "abc\u0000"],
      ["abc", null], [null, null], [undefined, undefined], ["5", 5], ["abc", ["abc"]], ["abc", { toString: () => "abc" }]]) {
      expect(secretsEqual(a, b)).toBe(false);
    }
  });

  test("the package exports secretsEqual for custom adapters", () => {
    expect(pkg.secretsEqual).toBe(secretsEqual);
  });

  test("SqliteNonceStore prepares no statement that compares the secret in SQL", () => {
    const db = new Database(":memory:");
    const prepared = [];
    const spy = {
      exec: (sql) => db.exec(sql),
      prepare: (sql) => { prepared.push(sql); return db.prepare(sql); },
    };
    new SqliteNonceStore(spy);
    expect(prepared.length).toBeGreaterThan(0);
    for (const sql of prepared) expect(sql).not.toMatch(/secret\s*(=|==|<>|!=|IS\s+\?|LIKE|GLOB)\s*\?/i);
  });

  for (const [name, make] of [
    ["IssuedNonceStore", () => new IssuedNonceStore({ ttlMs: 600_000 })],
    ["SqliteNonceStore", () => new SqliteNonceStore(new Database(":memory:"), { ttlMs: 600_000 })],
  ]) {
    test(`${name}: retire and claim refuse prefixes, extensions and non-strings of the secret`, async () => {
      const T = 1_800_000_000_000;
      const s = make();
      await s.issue("n1", "secret-value", T);
      for (const bad of ["secret-valu", "secret-value ", "secret-value\u0000", "SECRET-VALUE", "", null, undefined, 7, ["secret-value"]]) {
        expect(await s.retire("n1", bad, T)).toBe(false);
        expect((await s.claim("n1", bad, T)).status).toBe("expired");
      }
      expect((await s.claim("n1", "secret-value", T)).status).toBe("pending");
      expect(await s.retire("n1", "secret-value", T)).toBe(true);
    });

    test(`${name}: a re-issued nonce cannot be retired with the superseded secret`, async () => {
      const T = 1_800_000_000_000;
      const s = make();
      await s.issue("n2", "old-secret", T);
      await s.issue("n2", "new-secret", T + 1000);
      expect(await s.retire("n2", "old-secret", T + 1000)).toBe(false);
      expect(await s.has("n2", T + 1000)).toBe(true);
      expect(await s.retire("n2", "new-secret", T + 1000)).toBe(true);
    });

    test(`${name}: retire refuses an expired or already-used nonce even with the right secret`, async () => {
      const T = 1_800_000_000_000;
      const s = make();
      await s.issue("n3", "sec", T);
      expect(await s.retire("n3", "sec", T + 600_001)).toBe(false);
      await s.issue("n4", "sec", T);
      expect(await s.consume("n4", T)).toBe(true);
      expect(await s.retire("n4", "sec", T)).toBe(false);
    });
  }
});

// ---------------------------------------------------------------------------
describe("item 7: session secret sanity floor", () => {
  const make = (sessionSecret) => () => createQidConnect({ origin: ORIGIN, sessionSecret });

  test("placeholders and repeated patterns are refused with a clear message", () => {
    for (const s of ["x".repeat(40), "ab".repeat(20), "0101".repeat(10), "abcde".repeat(8), "aaaaabbbbbcccccdddddeeeee".repeat(2)]) {
      expect(make(s)).toThrow(/distinct characters/);
    }
  });

  test("length is still checked first", () => {
    expect(make("short")).toThrow(/at least 32 characters/);
    expect(make("abcdefghij".repeat(3))).toThrow(/at least 32 characters/);
  });

  test("random secrets in common encodings pass", () => {
    const r = rng("secret-floor");
    const alphabets = ["0123456789", "0123456789abcdef", "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_"];
    for (let i = 0; i < 3000; i++) {
      const a = alphabets[i % alphabets.length];
      let s = "";
      for (let k = 0; k < 32; k++) s += a[r.int(a.length)];
      expect(make(s)).not.toThrow();
    }
    expect(make("abcdef".repeat(6))).not.toThrow(); // exactly 6 distinct: a sanity floor, not a strength meter
  });
});
