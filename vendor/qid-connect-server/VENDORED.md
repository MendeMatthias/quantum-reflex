# Vendored: @qid/connect-server

This directory is a **verbatim copy** of `packages/server` from the qID Connect
monorepo (`qid-connect-lab`, the source of the published `qid-connect`), pinned at:

    @qid/connect-server  v1.7.2
    upstream commit      824e37a129eb937607694857ab4673042da9954e  (qid-connect-lab, main)
    licence of the copy  Apache-2.0 (upstream changed from MIT in 4ee942d; the headers say so)
                         except the frozen verifier, which keeps its MIT header (see NOTICE)

It is vendored (not forked) so Quantum Reflex deploys as a single self-contained
project without needing the qID Connect monorepo workspace on the box. The qID
Sign-In protocol is **frozen v1** and the verifier is never modified.

## Rules
- **Do not edit anything here.** This is a consumer copy, not a fork.
- To update, re-copy from upstream (`src/`, `test/`, `test-vectors/`,
  `package.json`) and bump the version and commit above. From a checkout of the
  monorepo next to this repository:

      cp -R ../qid-connect-lab/packages/server/src/. ./src/
      cp -R ../qid-connect-lab/packages/server/test/. ./test/
      cp -R ../qid-connect-lab/packages/server/test-vectors/. ./test-vectors/
      cp ../qid-connect-lab/packages/server/package.json ./package.json
      rm ./test/check-integration.test.js
      cp ../qid-connect-lab/tools/signer/btx-sign-ownership.mjs ../../tools/signer/

- One upstream file is left out on purpose: `test/check-integration.test.js`.
  It tests `skills/qid-connect/scripts/check-integration.mjs`, which lives in
  the monorepo and is not vendored here, so it cannot run in this repository.
  Everything else under `src/`, `test/` and `test-vectors/` is byte-identical to
  upstream at the commit above.
- The vendored tests import the reference signer from
  `tools/signer/btx-sign-ownership.mjs`, a verbatim copy of the monorepo's
  `tools/signer/`. Re-copy it with the package. (`test/lib/btx-sign-ownership.mjs`
  is an older copy that only the game's own end-to-end test uses.)
- After re-copying, run `bun test/vendor-pin.mjs --write`, which rewrites
  `test/vendor-pin.sha256` (one sha256 per vendored file and the signer), then
  `bun run test`. The pin check fails when a vendored file was edited, added or
  removed without that step, when the frozen verifier or its test vectors no
  longer have the sha256 in `src/verifier/VERIFIER-PIN.md`, and when the version
  above disagrees with `package.json`. `test/connect-upgrade.mjs` replays what
  the 1.7.0 server left behind (`test/fixtures/connect-1.7.0.json`, a fixed
  file) and fails if the new copy no longer accepts it.
- Runtime deps (`@noble/post-quantum`, `@noble/hashes`, `@scure/base`) are
  declared in the **root** `package.json` and resolve from the project's
  `node_modules`. Keep those versions matched to `./package.json`.

The game imports it by relative path:

    import { createQidConnect, SqliteNonceStore, SqliteAccounts } from "./vendor/qid-connect-server/src/index.js";
    import { qidMiddleware, requireQidSession } from "./vendor/qid-connect-server/src/middleware.js";

The page loads the hosted widget (`https://qid.dev/connect/widget.js`), which is
not pinned to a version, so a re-copy has no widget version to bump here.
