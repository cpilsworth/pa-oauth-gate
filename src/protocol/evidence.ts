import type { Proof, UserId } from "../domain";

export interface SessionEvidence {
  proof: Proof;
  jti: string;
  until: number;
  agent?: string;
}
export type AcceptSession = (
  input: SessionEvidence & { account?: UserId },
) => Promise<"ok" | "invalid_session" | "session_ended">;
