// Worker under test. Wires pa-oauth-gate's browser gate exactly as src/unified.ts
// does: `marker` (login-state consumption, logout and revocation) is backed by the
// real GateState Durable Object rather than an in-memory stand-in.
import gate from "../../src/browser/index.js";
import { GateState, stateClient } from "../../src/state.ts";

export { GateState };

export const PARTITION = "gate-conformance";

export default {
  fetch: (request, env, ctx) =>
    gate.fetch(
      request,
      { ...env, marker: stateClient(env.GATE_STATE, PARTITION).marker },
      ctx,
    ),
};
