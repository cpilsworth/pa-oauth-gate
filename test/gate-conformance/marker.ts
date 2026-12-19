// The same GateState-backed marker the entry injects, for tests that build an
// OIDC/session config literal directly instead of going through the Worker.
import { env } from "cloudflare:test";
import type { Marker } from "../../src/browser/types";
import { stateClient } from "../../src/state";
import { PARTITION } from "./entry";

export const marker: Marker = (kind, id, until) =>
  stateClient(env.GATE_STATE, PARTITION).marker(kind, id, until);
