# Gate conformance suite

The OIDC relying-party conformance suite from
[oidc-worker-gate](https://github.com/cpilsworth/oidc-worker-gate) (commit `32913e7`),
run against this project's browser gate (`src/browser/`) inside `workerd`.

```sh
npm run test:conformance
```

It covers the positive/negative matrix in oidc-worker-gate's `docs/conformance-testing.md`:
P1–P7 (login, callback, session, public, secured, logout, audience) and N1–N17 (forged or
malformed ID tokens, `state`/nonce/PKCE failures, replay, open redirect, 401/403/405
responses, encoded-path bypass), plus the hardening cases H1–H9 and M-1–M-4.

`npm test` excludes this directory. It uses the `cf` toolchain (`cf` and
`@cloudflare/vitest-plugin`, no Wrangler), which needs Node.js `^22.23.0 || ^24.22.0 || ^26.12.0`.

## How it is wired

- `entry.ts` is the Worker under test. It supplies `marker` from the real `GateState`
  Durable Object (`src/state.ts`), as `src/unified.ts` does.
- `marker.ts` gives the same Durable Object-backed marker to tests that build a config
  literal directly.
- `cloudflare.config.ts` was generated from oidc-worker-gate's `wrangler.toml` with
  `cf migrate`. It keeps the upstream test vars and access policy unchanged and adds the
  `GATE_STATE` binding. It is never deployed.
- `tsconfig.json` type-checks the suite against the Workers runtime rather than Node.
  `npm run check` first runs `cf workers types`, which writes the runtime types and the
  `Env` inferred from `cloudflare.config.ts` to `.cloudflare/types` (gitignored).

## Differences from the upstream suite

The suite is converted to TypeScript and imports `../../src/browser/`.
`publisher-worker.test.js` is omitted because this project has no policy-publisher Worker.
No upstream assertions were weakened. Where a test reads a value it expects to exist
(a login-state cookie, a `location` header, the request sent to origin), `present()` fails
the test if it is missing instead of using a non-null assertion. Fixtures changed where
this gate deliberately differs:

| Where                                                 | Change                                                                                                                                                                                                 |
| ----------------------------------------------------- | ------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------ |
| config fixtures in `gate`, `oidc` and `session` tests | add `marker`; cookie keys are bound to issuer, client ID, redirect URI and profile                                                                                                                     |
| `session.test.ts` signing helpers                     | add the `jti` (session) and `exp` (login state) this gate requires, and check that each complete fixture is accepted so field-specific rejections stay meaningful                                      |
| H5 (`oidc.test.ts`)                                   | single-use `state` is recorded in `GateState`, not KV: without KV a replay is still rejected, and a `GateState` outage fails closed with a 500 and no session (upstream expected 503 without KV)       |
| M-3 (`session.test.ts`)                               | every session gets a `jti` because revocation is keyed on it, and the `id_token` never enters the cookie; a session revoked in `GateState` is no longer accepted (upstream minted no `jti` without KV) |

Disabling the replay check in `GateState` fails both N9 tests and the H5 single-use test;
disabling the revocation check fails the M-3 revocation test.
