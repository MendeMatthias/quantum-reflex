// Pre-audit property-based fuzzing of the untrusted-input parsers of the
// qID Connect server: the BTX ownership verifier, the core verify() boundary,
// both HTTP body readers, and the session token verifier.
//
// Deterministic (seeded mulberry32), fixed iteration counts, no dependencies.
// Replay a failure with QID_FUZZ_SEED=<base seed printed in the failure>.
//
// Findings were kept as skipped tests whose comment starts with "FOUND:". All
// three are fixed (pre-audit hardening) and now run as regression tests.
//
// SPDX-License-Identifier: Apache-2.0

import { test, expect, describe } from "bun:test";
import { Readable } from "node:stream";
import { createHmac } from "node:crypto";
import {
  verifyOwnership,
  verifySignIn,
  hexToBytes,
  makeChallenge,
} from "../src/verifier/btx-ownership-verify.js";
import { createQidConnect } from "../src/core.js";
import { IssuedNonceStore } from "../src/stores.js";
import { qidMiddleware } from "../src/middleware.js";
import { qidNextHandlers } from "../src/next.js";
import { signSession, verifySessionToken } from "../src/session.js";
import { buildProof } from "../../../tools/signer/btx-sign-ownership.mjs";
import { rng, announce, must, randHex, randString, junk } from "./fuzz-util.js";

const ORIGIN = "https://demo.qid.example";
const SECRET = "fuzz-secret-fuzz-secret-fuzz-secret-fuzz";
const NOW = 1_800_000_000_000;
const REASONS = new Set([
  "bad_proof_shape", "origin_mismatch", "address_mismatch", "expired",
  "not_yet_valid", "nonce_used", "bad_signature",
]);

const seed = new Uint8Array(32).map((_, i) => (i * 7 + 3) & 0xff);
const challenge = makeChallenge(ORIGIN, { nonce: "ab".repeat(32), ts: NOW });
const VALID = buildProof(seed, challenge);
const clone = (o) => structuredClone(o);
const signIn = (p) => verifySignIn(p, { expectedOrigin: ORIGIN, now: NOW });
const show = (v) => { try { return typeof v === "string" ? v : JSON.stringify(v) ?? typeof v; } catch { return typeof v; } };
const BECH32 = "qpzry9x8gf2tvdw0s3jn54khce6mua7l";

// ---------------------------------------------------------------------------
describe("btx-ownership-verify: hexToBytes", () => {
  test("total on arbitrary input; accepts exactly even-length [0-9a-fA-F]*", () => {
    const r = rng("hexToBytes");
    const N = 20000;
    announce("hexToBytes", "total; accepts iff even-length hex of either case", r, N);
    for (let i = 0; i < N; i++) {
      const v = r.int(3) === 0
        ? junk(r)
        : r.int(2)
          ? randString(r, 20)
          : randHex(r, r.int(20)).replace(/./g, (c) => (r.bool() ? c.toUpperCase() : c));
      let out;
      try { out = hexToBytes(v); } catch (e) { must(false, r, i, "hexToBytes threw", String(e)); }
      const wellFormed = typeof v === "string" && v.length % 2 === 0 && /^[0-9a-fA-F]*$/.test(v);
      must((out !== null) === wellFormed, r, i, "accept/refuse disagrees with the grammar", show(v));
      if (out) must(out.length === v.length / 2, r, i, "length", v);
    }
  });

  test("upper-case and lower-case spellings decode to the same bytes", () => {
    const r = rng("hexToBytes-case");
    for (let i = 0; i < 500; i++) {
      const h = randHex(r, 2 * r.int(40));
      expect(Array.from(hexToBytes(h.toUpperCase()))).toEqual(Array.from(hexToBytes(h)));
    }
  });
});

// ---------------------------------------------------------------------------
describe("btx-ownership-verify: verifyOwnership / verifySignIn / addressToRoot", () => {
  test("baseline: the valid proof is accepted", () => {
    expect(signIn(clone(VALID)).ok).toBe(true);
    expect(verifyOwnership(VALID.address, VALID.challenge, VALID)).toBe(true);
  });

  test("total on arbitrary proofs, addresses and challenges (refusal, never a throw)", () => {
    const r = rng("verify-total");
    const N = 4000;
    announce("verifyOwnership/verifySignIn", "total on arbitrary input; the result is always a refusal", r, N);
    for (let i = 0; i < N; i++) {
      let proof;
      if (r.int(3) === 0) proof = junk(r);
      else {
        proof = clone(VALID);
        for (let k = r.int(4); k >= 0; k--) {
          proof[r.pick(["v", "alg", "address", "challenge", "login_pubkey", "recovery_leaf_hash", "signature"])] = junk(r);
        }
      }
      const addr = r.int(3) === 0 ? junk(r) : r.int(2) ? proof?.address : randString(r, 70);
      const ch = r.int(3) === 0 ? junk(r) : proof?.challenge;
      let a, b;
      try { a = verifyOwnership(addr, ch, proof); } catch (e) { must(false, r, i, "verifyOwnership threw", String(e)); }
      must(a === false, r, i, "junk accepted by verifyOwnership", { addr, ch });
      try {
        b = verifySignIn(proof, { expectedOrigin: ORIGIN, now: NOW, expectedAddress: r.bool() ? addr : undefined });
      } catch (e) { must(false, r, i, "verifySignIn threw", String(e)); }
      must(b && b.ok === false && REASONS.has(b.reason) && b.address === null, r, i, "verifySignIn verdict malformed", b);
    }
  });

  test("addressToRoot (via verifyOwnership): mutated and junk addresses are refused", () => {
    const r = rng("addressToRoot");
    const N = 3000;
    announce("addressToRoot", "any single-char change, truncation, extension or junk of a valid address is refused", r, N);
    const ADDR = VALID.address;
    const CHARS = [...(BECH32 + BECH32.toUpperCase() + "1b io-_")];
    for (let i = 0; i < N; i++) {
      const pos = r.int(ADDR.length);
      const kind = r.int(6);
      let m;
      if (kind === 0) m = ADDR.slice(0, pos) + r.pick(CHARS) + ADDR.slice(pos + 1);
      else if (kind === 1) m = ADDR.slice(0, pos) + ADDR.slice(pos + 1);
      else if (kind === 2) m = ADDR.slice(0, pos) + r.pick(CHARS) + ADDR.slice(pos);
      else if (kind === 3) m = ADDR.slice(0, r.int(ADDR.length));
      else if (kind === 4) m = ADDR + r.pick(CHARS);
      else m = r.pick(["btx1", "BTX1", "bc1p", "tbtx1", "", " ", "\n"]) + (r.bool() ? ADDR.slice(4) : randString(r, 60));
      if (m === ADDR || m === ADDR.toUpperCase()) continue; // unchanged, or the all-caps spelling covered below
      let ok;
      try { ok = verifyOwnership(m, VALID.challenge, VALID); } catch (e) { must(false, r, i, "threw", String(e)); }
      must(ok === false, r, i, "mutated address accepted", m);
    }
  });

  test("any single mutation of a valid proof is refused", () => {
    const r = rng("single-mutation");
    const N = 900;
    announce("verifySignIn", "single mutation of a valid proof (hex fields, address, nonce, origin, ts, field removal/retyping) is refused", r, N);
    const hexFields = ["login_pubkey", "recovery_leaf_hash", "signature"];
    // a hex digit that differs from c ignoring case (a pure re-case is a separate, documented test)
    const diffHex = (c) => {
      let d;
      do { d = "0123456789abcdef"[r.int(16)]; } while (d === c.toLowerCase());
      return r.bool() ? d : d.toUpperCase();
    };
    let tried = 0;
    for (let i = 0; i < N; i++) {
      const p = clone(VALID);
      const kind = r.int(10);
      let label;
      if (kind <= 3) {
        const f = kind === 3 ? "signature" : r.pick(hexFields);
        const pos = r.int(p[f].length);
        p[f] = p[f].slice(0, pos) + diffHex(p[f][pos]) + p[f].slice(pos + 1);
        label = `flip ${f}[${pos}]`;
      } else if (kind === 4) {
        const f = r.pick(hexFields);
        const how = r.int(5);
        const pos = r.int(p[f].length);
        p[f] = how === 0 ? p[f].slice(0, pos) + p[f].slice(pos + 1)
          : how === 1 ? p[f].slice(0, p[f].length - 1 - r.int(4))
          : how === 2 ? p[f] + r.pick(["00", "0", "g", "\n", " "])
          : how === 3 ? p[f].slice(0, pos) + "zz" + p[f].slice(pos + 2)
          : "";
        label = `truncate/extend ${f}`;
      } else if (kind === 5) {
        const pos = r.int(p.address.length);
        let d;
        do { d = r.pick([...BECH32]); } while (d === p.address[pos]);
        p.address = p.address.slice(0, pos) + d + p.address.slice(pos + 1);
        label = `address[${pos}]`;
      } else if (kind === 6) {
        const pos = r.int(p.challenge.nonce.length);
        p.challenge.nonce = p.challenge.nonce.slice(0, pos) + diffHex(p.challenge.nonce[pos]).toLowerCase() + p.challenge.nonce.slice(pos + 1);
        label = `nonce[${pos}]`;
      } else if (kind === 7) {
        p.challenge.ts += r.pick([1, -1, 2, 1000, -1000, 86400000, 2 ** 20]);
        label = "ts";
      } else if (kind === 8) {
        p.challenge.rp_origin = r.pick([ORIGIN + "/", ORIGIN + ".", "http://demo.qid.example", "https://demo.qid.example:443", "https://DEMO.qid.example", "https://evil.example", ORIGIN.slice(0, -1), ""]);
        label = "rp_origin";
      } else {
        const f = r.pick(["v", "alg", "address", "challenge", ...hexFields, "challenge.nonce", "challenge.rp_origin", "challenge.ts"]);
        const target = f.startsWith("challenge.") ? p.challenge : p;
        const key = f.replace("challenge.", "");
        const del = r.bool();
        if (del) delete target[key];
        else target[key] = r.pick([null, 0, 1, true, "", [], {}, "x", target[key] === 1 ? 2 : 1]);
        label = `${del ? "delete" : "retype"} ${f}`;
      }
      if (JSON.stringify(p) === JSON.stringify(VALID)) continue;
      let res;
      try { res = signIn(p); } catch (e) { must(false, r, i, "verifySignIn threw", `${label}: ${e}`); }
      must(res.ok === false && REASONS.has(res.reason), r, i, "mutated proof accepted", label);
      tried++;
    }
    expect(tried).toBeGreaterThan(N * 0.9);
  }, 60000);

  test("re-cased hex is a second valid spelling of the same proof (documented)", () => {
    // hexToBytes accepts upper-case and the signature covers the challenge JSON,
    // not the hex text, so a bundle with re-cased hex fields verifies. This is
    // harmless to the sign-in decision (the nonce is the single-use key and
    // core.verify() lowercases the address and recovery_leaf_hash) but it means
    // one signature has many valid wire spellings: do not key anything on the
    // proof text.
    for (const fields of [["login_pubkey"], ["signature"], ["recovery_leaf_hash"], ["login_pubkey", "recovery_leaf_hash", "signature"]]) {
      const p = clone(VALID);
      for (const f of fields) p[f] = p[f].toUpperCase();
      expect(signIn(p).ok).toBe(true);
    }
    const mixed = clone(VALID);
    mixed.signature = [...mixed.signature].map((c, i) => (i % 3 ? c : c.toUpperCase())).join("");
    expect(signIn(mixed).ok).toBe(true);
    // all-upper bech32m is valid (BIP-173), mixed-case is not
    const up = clone(VALID);
    up.address = up.address.toUpperCase();
    expect(signIn(up).ok).toBe(true);
    const mix = clone(VALID);
    mix.address = mix.address.slice(0, 10) + mix.address.slice(10).toUpperCase();
    expect(signIn(mix).ok).toBe(false);
  });

  test("freshness window and origin binding", () => {
    const r = rng("freshness");
    for (let i = 0; i < 300; i++) {
      const d = (r.bool() ? 1 : -1) * (r.int(10 * 60 * 1000) + 1);
      const res = verifySignIn(clone(VALID), { expectedOrigin: ORIGIN, now: NOW + d });
      if (res.ok) must(Math.abs(d) <= 5 * 60 * 1000, r, i, "accepted far outside the window", d);
    }
    expect(verifySignIn(clone(VALID), { expectedOrigin: "https://other.example", now: NOW }).reason).toBe("origin_mismatch");
  });
});

// ---------------------------------------------------------------------------
describe("core.js verify() boundary clone", () => {
  const mk = () => createQidConnect({ origin: ORIGIN, sessionSecret: SECRET });

  test("hostile objects (getters, proxies, cycles, BigInt, toJSON, __proto__) resolve to a refusal, never a throw", async () => {
    const r = rng("core-clone");
    const N = 1500;
    announce("core.verify boundary", "total on hostile objects; no prototype pollution; always a refusal", r, N);
    const qid = mk();
    const hostile = () => {
      const k = r.int(9);
      if (k === 0) return { get challenge() { throw new Error("boom"); } };
      if (k === 1) return new Proxy({}, { ownKeys() { throw new Error("boom"); }, get() { throw new Error("boom"); } });
      if (k === 2) { const o = {}; o.self = o; return o; }
      if (k === 3) return { ts: 10n };
      if (k === 4) return { toJSON() { throw new Error("boom"); } };
      if (k === 5) return JSON.parse('{"__proto__":{"polluted":1},"challenge":{"__proto__":{"polluted":2},"nonce":"zz"}}');
      if (k === 6) return Object.create({ inherited: 1 });
      if (k === 7) return junk(r);
      return r.pick([undefined, null, 1, "x", true, [], Symbol("s"), () => 1]);
    };
    for (let i = 0; i < N; i++) {
      let res;
      try { res = await qid.verify(hostile()); } catch (e) { must(false, r, i, "verify threw", String(e)); }
      must(res && res.ok === false && typeof res.reason === "string", r, i, "not a refusal", res);
    }
    expect({}.polluted).toBeUndefined();
    expect(Object.prototype.polluted).toBeUndefined();
  }, 60000);

  // Signing a proof costs about a second (key derivation), so the proofs are
  // signed once and each iteration gets a fresh store that has issued their nonces.
  const fresh = (...proofs) => {
    const nonceStore = new IssuedNonceStore();
    for (const p of proofs) nonceStore.issue(p.challenge.nonce, "s", NOW);
    return createQidConnect({ origin: ORIGIN, sessionSecret: SECRET, nonceStore });
  };
  const VALID_B = buildProof(seed, makeChallenge(ORIGIN, { nonce: "cd".repeat(32), ts: NOW }));

  test("a live accessor cannot split the verified nonce from the consumed nonce", async () => {
    const r = rng("core-accessor");
    const N = 200;
    announce("core.verify boundary", "accessor returning a different nonce on each read: the consumed nonce is the signed one", r, N);
    for (let i = 0; i < N; i++) {
      const qid = fresh(VALID, VALID_B);
      const flip = r.int(3);
      let reads = 0;
      const live = {
        ...VALID,
        challenge: {
          get nonce() { reads++; return reads <= flip ? VALID.challenge.nonce : VALID_B.challenge.nonce; },
          rp_origin: ORIGIN,
          ts: NOW,
        },
      };
      const res = await qid.verify(live, { now: NOW });
      // The clone reads each field once, so the verdict concerns one nonce only.
      // The B nonce never signed this proof, so it can only ever be a refusal.
      if (res.ok) must(res.nonce === VALID.challenge.nonce, r, i, "consumed a different nonce than the one signed", res.nonce);
      const other = await qid.verify(clone(VALID_B), { now: NOW });
      must(other.ok === true, r, i, "the other challenge was burned by the accessor", other);
    }
  }, 60000);

  test("mutated proofs through the async path are refused and do not consume the nonce", async () => {
    const r = rng("core-mut");
    const N = 200;
    announce("core.verify boundary", "single hex/address mutation through verify(): refused, nonce still usable", r, N);
    for (let i = 0; i < N; i++) {
      const qid = fresh(VALID);
      const p = clone(VALID);
      const f = r.pick(["login_pubkey", "recovery_leaf_hash", "signature", "address"]);
      const alphabet = f === "address" ? [...BECH32] : [..."0123456789abcdef"];
      const pos = f === "address" ? 4 + r.int(p[f].length - 4) : r.int(p[f].length);
      let d;
      do { d = r.pick(alphabet); } while (d === p[f][pos]);
      p[f] = p[f].slice(0, pos) + d + p[f].slice(pos + 1);
      const res = await qid.verify(p, { now: NOW });
      must(res.ok === false, r, i, "mutated proof accepted", f);
      const good = await qid.verify(clone(VALID), { now: NOW });
      must(good.ok === true, r, i, "a refused proof burned the nonce", good);
    }
  }, 60000);
});

// ---------------------------------------------------------------------------
const MAX = 64 * 1024;

function expressCall(handler, { method = "POST", path = "/verify", chunks = [], headers = {} }) {
  const req = Object.assign(Readable.from(chunks.map((c) => Buffer.from(c))), { method, url: path, headers });
  let status = 200, text = "";
  const hdrs = {};
  const res = {
    set statusCode(v) { status = v; },
    get statusCode() { return status; },
    setHeader(k, v) { hdrs[k.toLowerCase()] = v; },
    getHeader(k) { return hdrs[k.toLowerCase()]; },
    end(d) { text = d ?? ""; },
  };
  return Promise.resolve(handler(req, res, undefined)).then(() => ({ status, body: text ? JSON.parse(text) : null }));
}

function nextCall(h, { path = "/verify", parts, contentLength }) {
  const enc = new TextEncoder();
  const stream = new ReadableStream({
    start(c) {
      for (const p of parts) c.enqueue(typeof p === "string" ? enc.encode(p) : p);
      c.close();
    },
  });
  const headers = { "content-type": "application/json" };
  if (contentLength != null) headers["content-length"] = String(contentLength);
  const req = new Request(`${ORIGIN}/api/qid${path}`, { method: "POST", body: stream, headers, duplex: "half" });
  return h.POST(req).then(async (res) => ({ status: res.status, body: await res.json() }));
}

function splitRandom(r, buf) {
  const out = [];
  let i = 0;
  while (i < buf.length) {
    const n = 1 + r.int(Math.max(1, Math.min(buf.length - i, r.pick([1, 7, 100, 4096, 70000]))));
    out.push(buf.subarray(i, i + n));
    i += n;
  }
  return out;
}

// valid JSON, ignored by the proof path, exactly `size` bytes
function sizedJson(size) {
  const head = '{"x":"', tail = '"}';
  return head + "a".repeat(Math.max(0, size - head.length - tail.length)) + tail;
}

describe("HTTP body readers: middleware.js readJsonBody and next.js readJsonCapped", () => {
  const qid = createQidConnect({ origin: ORIGIN, sessionSecret: SECRET, apiPath: "/api/qid" });
  const mw = qidMiddleware(qid);
  const nx = qidNextHandlers(qid);

  test("sizes around the 64 KiB cap with random chunking: <= cap is parsed, > cap is refused (both adapters)", async () => {
    const r = rng("body-cap");
    const sizes = [0, 1, 2, 3, MAX - 2, MAX - 1, MAX, MAX + 1, MAX + 2, 2 * MAX, 10 * MAX];
    const N = 120;
    announce("readJsonBody + readJsonCapped", "size and chunking around the cap: <= cap reaches verify (401), > cap is a 400, never 5xx", r, N);
    for (let i = 0; i < N; i++) {
      const size = r.pick(sizes);
      const bytes = Buffer.from(size < 6 ? "{}" : sizedJson(size));
      const over = bytes.length > MAX;
      const chunks = splitRandom(r, bytes);

      const e = await expressCall(mw, { chunks });
      if (over) must(e.status === 400 && e.body.reason === "bad_request_body", r, i, "express accepted oversize", { size, status: e.status });
      else must(e.status === 401, r, i, "express refused an in-cap body", { size, status: e.status, body: e.body });

      const n = await nextCall(nx, { parts: chunks, contentLength: r.bool() ? undefined : bytes.length });
      if (over) must(n.status === 400 && n.body.reason === "body_too_large", r, i, "next accepted oversize", { size, status: n.status });
      else must(n.status === 401, r, i, "next refused an in-cap body", { size, status: n.status, body: n.body });
    }
  }, 60000);

  test("a lying Content-Length cannot smuggle an oversize body past the stream cap (next)", async () => {
    const r = rng("body-cl");
    announce("readJsonCapped", "oversize body under a too-small Content-Length is refused", r, 12);
    for (let i = 0; i < 12; i++) {
      const bytes = Buffer.from(sizedJson(MAX + 1 + r.int(5000)));
      const n = await nextCall(nx, { parts: splitRandom(r, bytes), contentLength: r.pick([1, 10, MAX]) });
      must(n.status === 400 && n.body.reason === "body_too_large", r, i, "oversize body slipped through", { status: n.status });
    }
  });

  test("random bodies: always 400 or 401 (never 5xx, never a sign-in) on /verify and /proof, both adapters", async () => {
    const r = rng("body-random");
    const N = 600;
    announce("readJsonBody + readJsonCapped", "random bytes / random JSON / mangled proofs: status in {400, 401}", r, N);
    for (let i = 0; i < N; i++) {
      let text;
      const k = r.int(5);
      if (k === 0) text = Buffer.from(Array.from({ length: r.int(300) }, () => r.int(256)));
      else if (k === 1) text = JSON.stringify(junk(r, true));
      else if (k === 2) {
        const p = clone(VALID);
        p[r.pick(["signature", "login_pubkey", "address"])] = randString(r, 30);
        text = JSON.stringify(r.bool() ? { proof: p } : p);
      } else if (k === 3) {
        text = r.pick(['{"proof":', "[", "{}", "[]", '""', "0", "true", '{"proof":{"challenge":{"nonce":"' + "ab".repeat(32) + '"}}}', "﻿{}", '{"a":1}garbage', "{'a':1}"]);
      } else text = randString(r, 200);
      const bytes = Buffer.from(text);
      for (const path of ["/verify", "/proof"]) {
        const e = await expressCall(mw, { path, chunks: splitRandom(r, bytes) });
        must(e.status === 400 || e.status === 401, r, i, `express ${path} status`, { status: e.status, body: String(text).slice(0, 80) });
        const n = await nextCall(nx, { path, parts: splitRandom(r, bytes) });
        must(n.status === 400 || n.status === 401, r, i, `next ${path} status`, { status: n.status, body: String(text).slice(0, 80) });
      }
    }
  }, 60000);

  // FIXED (was FOUND: middleware.js:139-140 and :153-154). A body that parsed
  // to JSON `null` made `body.proof` throw a TypeError, which the outer catch
  // turned into a 500 "server_error", while next.js (`body?.proof`) answered the
  // same body with 401. Both adapters now refuse ANY non-object body (null, an
  // array, a primitive) with the same 400 bad_request_body.
  test("FOUND (fixed): a non-object JSON body is a 400 bad_request_body on both adapters, never a 500", async () => {
    for (const text of ["null", "[]", "[1]", "0", "1.5", '""', '"proof"', "true", "false"]) {
      for (const path of ["/verify", "/proof"]) {
        const e = await expressCall(mw, { path, chunks: [text] });
        const n = await nextCall(nx, { path, parts: [text] });
        expect({ text, path, status: e.status, reason: e.body?.reason }).toEqual({ text, path, status: 400, reason: "bad_request_body" });
        expect({ text, path, status: n.status, reason: n.body?.reason }).toEqual({ text, path, status: 400, reason: "bad_request_body" });
      }
    }
  });

  test("an empty body is {} on both adapters (refused by verify, not a parse error)", async () => {
    expect((await expressCall(mw, { chunks: [] })).status).toBe(401);
    expect((await nextCall(nx, { parts: [] })).status).toBe(401);
  });
});

// ---------------------------------------------------------------------------
describe("session.js verifySessionToken", () => {
  const b64 = (b) => Buffer.from(b).toString("base64url");
  const mintRaw = (header, payload, secret = SECRET) => {
    const h = b64(JSON.stringify(header)), p = b64(JSON.stringify(payload));
    return `${h}.${p}.${b64(createHmac("sha256", secret).update(`${h}.${p}`).digest())}`;
  };
  const ADDR = VALID.address;
  const TOKEN = signSession({ address: ADDR, secret: SECRET, maxAgeMs: 3600_000, now: NOW });
  const verify = (t) => verifySessionToken(t, { secret: SECRET, now: NOW + 1000 });

  test("baseline: the genuine token verifies", () => {
    expect(verify(TOKEN)?.address).toBe(ADDR);
  });

  test("total on arbitrary input; junk is refused", () => {
    const r = rng("session-total");
    const N = 20000;
    announce("verifySessionToken", "total on arbitrary tokens; junk is refused", r, N);
    for (let i = 0; i < N; i++) {
      const t = r.int(3) === 0
        ? junk(r)
        : r.int(2)
          ? randString(r, 80)
          : [randString(r, 20), randString(r, 40), randString(r, 50)].join(r.pick([".", ".", "..", ""]));
      let out;
      try { out = verify(t); } catch (e) { must(false, r, i, "threw", String(e)); }
      must(out === null, r, i, "junk token accepted", show(t));
    }
  });

  test("single-character mutations are refused, including re-spellings of the signature", () => {
    const r = rng("session-mutate");
    const N = 8000;
    announce("verifySessionToken", "single-char mutation / deletion / insertion / truncation: always refused (strict base64url)", r, N);
    const [h0, p0, s0] = TOKEN.split(".");
    const sigBytes = Buffer.from(s0, "base64url");
    const B64 = [..."ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_.=+/ \n\u0000"];
    let spellings = 0;
    for (let i = 0; i < N; i++) {
      const pos = r.int(TOKEN.length), kind = r.int(5), c = r.pick(B64);
      const m = kind === 0 ? TOKEN.slice(0, pos) + c + TOKEN.slice(pos + 1)
        : kind === 1 ? TOKEN.slice(0, pos) + TOKEN.slice(pos + 1)
        : kind === 2 ? TOKEN.slice(0, pos) + c + TOKEN.slice(pos)
        : kind === 3 ? TOKEN.slice(0, pos)
        : TOKEN + c;
      if (m === TOKEN) continue;
      if (verify(m) === null) continue;
      const parts = m.split(".");
      const same = parts.length === 3 && parts[0] === h0 && parts[1] === p0 && Buffer.from(parts[2], "base64url").equals(sigBytes);
      must(same, r, i, "mutated token accepted with a different header, payload or MAC", m);
      spellings++;
    }
    console.log(`[fuzz] verifySessionToken | alternative spellings of the genuine signature accepted: ${spellings} of ${N} mutations`);
    expect(spellings).toBe(0);
  });

  test("validly-MAC'd tokens with malformed claims, or a foreign secret, are refused", () => {
    const r = rng("session-forged-claims");
    const N = 3000;
    announce("verifySessionToken", "claims fuzz (alg, iss, sub, exp, iat, missing fields, other secret) is refused", r, N);
    const base = { sub: ADDR, iss: "qid-connect", iat: Math.floor(NOW / 1000), exp: Math.floor(NOW / 1000) + 3600 };
    expect(verify(mintRaw({ alg: "HS256", typ: "JWT" }, base))?.address).toBe(ADDR);
    for (let i = 0; i < N; i++) {
      const payload = { ...base }, header = { alg: "HS256", typ: "JWT" };
      let secret = SECRET;
      const k = r.int(7);
      if (k === 0) secret = "another-secret-" + r.int(1000);
      else if (k === 1) header.alg = r.pick(["none", "HS384", "hs256", "RS256", "", null, 5]);
      else if (k === 2) payload.iss = r.pick(["", "qid", "QID-CONNECT", null, 7]);
      else if (k === 3) payload.sub = r.pick(["", "bc1p", "BTX1abc", "xbtx1", null, 5, ADDR.slice(1), []]);
      else if (k === 4) payload.exp = r.pick([base.exp - 7200, 0, -1, 1.5, "9999999999", null, NaN, Infinity, base.exp + 0.5]);
      else if (k === 5) payload.iat = r.pick(["1", 1.5, null, undefined, NaN]);
      else delete payload[r.pick(["sub", "iss", "iat", "exp"])];
      const out = verify(mintRaw(header, payload, secret));
      must(out === null, r, i, "forged-claim token accepted", { k, payload, header });
    }
  });

  test("expiry boundary and the 4096-character cap", () => {
    const exp = Math.floor(NOW / 1000) + 3600;
    const t = mintRaw({ alg: "HS256", typ: "JWT" }, { sub: ADDR, iss: "qid-connect", iat: 1, exp });
    expect(verifySessionToken(t, { secret: SECRET, now: exp * 1000 - 1 })).not.toBeNull();
    expect(verifySessionToken(t, { secret: SECRET, now: exp * 1000 })).toBeNull();
    const big = mintRaw({ alg: "HS256", typ: "JWT" }, { sub: ADDR, iss: "qid-connect", iat: 1, exp, pad: "a".repeat(4100) });
    expect(big.length).toBeGreaterThan(4096);
    expect(verifySessionToken(big, { secret: SECRET, now: NOW })).toBeNull();
  });

  // FIXED (was FOUND: session.js:11-17 and :33). fromB64url() used
  // Buffer.from(s, "base64url"), which is lenient: it skips characters outside
  // the alphabet ("=", "+", "/", whitespace, NUL) and does not require the
  // unused trailing bits of the last character to be zero, so the genuine
  // signature segment had several textual spellings. Every segment now goes
  // through decodeBase64urlStrict(), which accepts only the canonical spelling.
  test("FOUND (fixed): a token with a non-canonical spelling of its signature is refused", () => {
    const [h, p, s] = TOKEN.split(".");
    expect(verify(`${h}.${p}.${s}=`)).toBeNull();
    expect(verify(`${h}.${p}.${s}\n`)).toBeNull();
    expect(verify(`${h}.${p}.${s}==`)).toBeNull();
    expect(verify(`${h}.${p}.${s.slice(0, 10)}+${s.slice(10)}`)).toBeNull();
    expect(verify(`${h}.${p}.${s.slice(0, 10)}\u0000${s.slice(10)}`)).toBeNull();
    // A different last character that decodes to the same 32 bytes (non-zero
    // unused trailing bits): 43 chars carry 258 bits, the low 2 are unused.
    const last = s[s.length - 1];
    const ALPHA = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
    const idx = ALPHA.indexOf(last);
    for (let bits = 1; bits < 4; bits++) {
      const alt = ALPHA[(idx & ~3) | bits];
      if (alt === last) continue;
      const respelled = `${h}.${p}.${s.slice(0, -1)}${alt}`;
      expect(Buffer.from(respelled.split(".")[2], "base64url").equals(Buffer.from(s, "base64url"))).toBe(true);
      expect(verify(respelled)).toBeNull();
    }
    expect(verify(TOKEN)?.address).toBe(ADDR);
  });
});
