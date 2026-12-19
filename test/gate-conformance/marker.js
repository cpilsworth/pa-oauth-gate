// The same GateState-backed marker the entry injects, for tests that build an
// OIDC/session config literal directly instead of going through the Worker.
import { env } from "cloudflare:test";
import { stateClient } from "../../src/state.ts";
import { PARTITION } from "./entry.js";

export const marker = (kind, id, until) =>
  stateClient(env.GATE_STATE, PARTITION).marker(kind, id, until);
