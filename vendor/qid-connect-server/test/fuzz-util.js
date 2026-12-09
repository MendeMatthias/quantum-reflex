// Deterministic, dependency-free fuzz helpers for the pre-audit property tests.
// mulberry32 PRNG; the seed is printed so any failure replays exactly:
//   QID_FUZZ_SEED=<base seed> bun test packages/server/test/fuzz.test.js

export function mulberry32(seed) {
  let a = seed >>> 0;
  return function () {
    a = (a + 0x6d2b79f5) >>> 0;
    let t = a;
    t = Math.imul(t ^ (t >>> 15), t | 1);
    t ^= t + Math.imul(t ^ (t >>> 7), t | 61);
    return ((t ^ (t >>> 14)) >>> 0) / 4294967296;
  };
}

export const BASE_SEED = (() => {
  const e = typeof process !== "undefined" ? process.env.QID_FUZZ_SEED : undefined;
  return e != null && e !== "" ? Number(e) >>> 0 : 0x51d0f022;
})();

// A named, independent random stream derived from the base seed.
export function rng(label) {
  let h = BASE_SEED;
  for (let i = 0; i < label.length; i++) h = Math.imul(h ^ label.charCodeAt(i), 0x01000193) >>> 0;
  const f = mulberry32(h);
  return {
    seed: h,
    f,
    int: (n) => Math.floor(f() * n),
    pick: (a) => a[Math.floor(f() * a.length)],
    bool: () => f() < 0.5,
  };
}

export function announce(parser, property, r, iterations) {
  console.log(`[fuzz] ${parser} | ${property} | base seed=${BASE_SEED} stream seed=${r.seed} iterations=${iterations}`);
}

// Fail with the seeds, iteration and a bounded rendering of the case.
export function must(cond, r, i, what, info) {
  if (cond) return;
  let s;
  try { s = typeof info === "string" ? info : JSON.stringify(info); } catch { s = String(info); }
  if (s && s.length > 400) s = s.slice(0, 400) + "...";
  throw new Error(`FUZZ FAILURE ${what} (base seed ${BASE_SEED}, stream seed ${r.seed}, iteration ${i}): ${s}`);
}

const HEX = "0123456789abcdef";
export function randHex(r, n) {
  let s = "";
  for (let i = 0; i < n; i++) s += HEX[r.int(16)];
  return s;
}

const ALPHABET = ["a", "Z", "0", "9", "g", "-", "_", ".", "=", "+", "/", " ", "\n", "\t", "\u0000", "é", "\ud800", "\u{1F600}", "%", "\\", "\"", "{", "}", "[", "]", ":", ",", "@", "#", "?"];
export function randString(r, max = 24) {
  const n = r.int(max + 1);
  let s = "";
  for (let i = 0; i < n; i++) s += r.pick(ALPHABET);
  return s;
}

// Arbitrary value. jsonOnly=true restricts to what JSON.parse can produce.
export function junk(r, jsonOnly = false, depth = 0) {
  const k = r.int(depth > 2 ? 9 : 12);
  switch (k) {
    case 0: return null;
    case 1: return r.bool();
    case 2: return r.pick([0, 1, -1, 1.5, 2 ** 53, -(2 ** 53), 1e21, 1700000000000]);
    case 3: return r.int(2 ** 31);
    case 4: return randString(r);
    case 5: return randHex(r, r.int(80));
    case 6: return jsonOnly ? "" : r.pick([undefined, NaN, Infinity, -0, 10n, Symbol("x"), () => 1]);
    case 7: return "";
    case 8: return r.pick(["__proto__", "constructor", "btx1", "0x", "null", "true"]);
    case 9: return Array.from({ length: r.int(4) }, () => junk(r, jsonOnly, depth + 1));
    default: {
      const o = {};
      const keys = ["v", "alg", "address", "challenge", "login_pubkey", "recovery_leaf_hash", "signature", "nonce", "rp_origin", "ts", "proof", "__proto__", "constructor", "x"];
      for (let i = r.int(5); i > 0; i--) {
        const key = r.pick(keys);
        // defineProperty so "__proto__" becomes an own key, as JSON.parse makes it
        Object.defineProperty(o, key, { value: junk(r, jsonOnly, depth + 1), enumerable: true, configurable: true, writable: true });
      }
      return o;
    }
  }
}
