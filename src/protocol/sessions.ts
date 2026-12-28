import type { AcceptSession } from "./evidence";
// Single-process sandbox. No awaits between the read and update. Replace with
// an atomic store shared by all isolates before deploying the resource.
export function memorySessions() {
  const sessions = new Map<
    string,
    { account?: string; agent: string | undefined; ended: boolean }
  >();
  const proofs = new Map<string, number>();
  const key = (client: string, sid: string, pairwise: string) =>
    JSON.stringify([client, sid, pairwise]);
  const accept: AcceptSession = async ({
    proof,
    jti,
    until,
    account,
    agent,
  }) => {
    const now = Math.floor(Date.now() / 1000);
    for (const [id, t] of proofs) if (t <= now) proofs.delete(id);
    const replay = JSON.stringify([proof.client, jti]);
    if (until <= now || proofs.has(replay)) return "invalid_session";
    proofs.set(replay, until);
    const id = key(proof.client, proof.session, proof.pairwise);
    const record = sessions.get(id) ?? { agent, ended: false };
    if (
      record.ended ||
      record.agent !== agent ||
      (account && record.account && record.account !== account)
    ) {
      record.ended = true;
      return "session_ended";
    }
    if (account) record.account = account;
    sessions.set(id, record);
    return "ok";
  };
  return {
    accept,
    end(client: string, sid: string, pairwise: string) {
      const session = sessions.get(key(client, sid, pairwise));
      if (session) session.ended = true;
    },
  };
}
