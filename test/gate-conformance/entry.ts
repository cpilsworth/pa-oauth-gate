// Worker under test. Wires pa-oauth-gate's browser gate exactly as src/unified.ts
// does: `marker` (login-state consumption, logout and revocation) is backed by the
// real GateState Durable Object rather than an in-memory stand-in.
import gate from "../../src/browser/index";
import { GateState, stateClient } from "../../src/state";

export { GateState };

export const PARTITION = "gate-conformance";

export default {
  fetch: (request: Request, env: Env) =>
    gate.fetch(request, {
      ...env,
      marker: stateClient(env.GATE_STATE, PARTITION).marker,
    }),
} satisfies ExportedHandler<Env>;
