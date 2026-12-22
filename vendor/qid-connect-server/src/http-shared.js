// http-shared.js
//
// Small request-handling rules both HTTP adapters (middleware.js and next.js)
// must apply identically. Kept in one place so the adapters cannot drift.
//
// SPDX-License-Identifier: Apache-2.0

// Header that carries the poll secret on GET /poll. A query string lands in
// access logs, proxy logs and browser history; a request header does not by
// default. The ?secret= query parameter stays accepted for older clients.
// Lowercase because node:http lowercases incoming header names.
export const POLL_SECRET_HEADER = "x-qid-poll-secret";

// The POST /challenge response: what the core issued, plus the name of the
// header this adapter reads on GET /poll. A current widget sends the secret in
// the header only when it sees this field, and in ?secret= otherwise (an older
// server never sends it, an older widget ignores it).
//
// The adapters add it, not core.js, because only the adapters read the header.
// An app with its own routes around the core returns challenge() as it is; were
// the field in there, the widget would send a header that app never looks at.
// Such an app adds the field itself once its /poll reads the header.
export function challengeResponse(issued) {
  return { ...issued, pollSecretHeader: POLL_SECRET_HEADER };
}

// The header wins when both are present; the query is the compatibility path.
// Returns null when no secret arrived either way.
export function pickPollSecret(headerValue, queryValue) {
  if (typeof headerValue === "string" && headerValue !== "") return headerValue;
  return typeof queryValue === "string" && queryValue !== "" ? queryValue : null;
}

// GET /poll without any secret. "expired" would be wrong: a proxy that forwards
// only the headers it knows drops X-Qid-Poll-Secret, and the widget could not
// tell that from a request that ran out. This answer lets it use ?secret= for
// that request, and only then. It is given before the nonce is looked at, so it
// says nothing about the nonce.
export const SECRET_MISSING = Object.freeze({ status: "secret_missing" });

// True only for a plain JSON object: not null, not an array, not a primitive.
// /verify and /proof refuse any other parsed body with 400 bad_request_body.
export function isJsonObject(v) {
  return v !== null && typeof v === "object" && !Array.isArray(v);
}
