import { deriveCookieKey } from "../browser/cookies";
import { agentHeaders } from "../channel";
import type { Proof, Token, RuleFor } from "../domain";
import type { Publication } from "../publishing/profile";
import { required, type Match } from "../services/registry";

const documents = new Map([
  ["/.well-known/poppy.json", "discovery"],
  ["/.well-known/oauth-protected-resource", "oauth_metadata"],
  ["/openapi.json", "openapi"],
]);
const errors = new Set([
  "method_not_allowed",
  "invalid_request",
  "version_unsupported",
  "invalid_session",
  "session_ended",
  "invalid_token",
  "invalid_origin",
  "mixed_credentials",
  "unavailable",
  "not_found",
  "forbidden",
  "insufficient_scope",
  "bad_request",
]);
const decisions: Record<RuleFor<"D">, string> = {
  D01: "unavailable",
  D02: "operation_denied",
  D03: "invalid_token",
  D04: "public_access",
  D05: "login_required",
  D06: "token_required",
  D07: "forbidden",
  D08: "insufficient_scope",
  D09: "mfa_required",
  D10: "approval_required",
  D11: "allowed",
};

function stageFor(req: Request) {
  const path = new URL(req.url).pathname;
  if (documents.has(path)) return documents.get(path);
  if (path.startsWith("/poppy/skills/")) return "skill";
  if (path === "/poppy/tasks") return "tasks";
  if (agentHeaders(req.headers) || path.startsWith("/poppy/"))
    return "operation";
  return undefined;
}

// Each instance belongs to one request. Only contract values and closed
// classifications enter the log. Never spread a request, proof, JWT or response.
export class Negotiation {
  private proof?: Proof;
  private sessionCheck?: "ok" | "invalid_session" | "session_ended";
  private operation?: string;
  private scopes: readonly string[] = [];
  private usable?: string[];
  private grant?: "active" | "inactive" | "unavailable";
  private rule?: RuleFor<"D">;
  private failure?: string;
  private skill?: string;
  private offered?: string[];
  private issuer?: string;
  private tokenCheck?: "verified" | "invalid";
  private attempted = false;
  private readonly started = Date.now();

  published(pub: Publication, req: Request) {
    this.issuer = pub.profile.issuer;
    const path = new URL(req.url).pathname;
    const skills = pub.tasks.skill_index?.skills ?? [];
    if (path === "/poppy/tasks") this.offered = skills.map((s) => s.name);
    const skill = skills.find((s) => new URL(s.url).pathname === path);
    if (skill) this.skill = skill.name;
  }
  matched(match: Match | undefined) {
    if (!match) return;
    this.operation = match.service + "." + match.operation.id;
    this.scopes = required(match.operation);
  }
  verified(proof: Proof | undefined) {
    this.attempted = true;
    if (proof) this.proof = proof;
  }
  accepted(status: "ok" | "invalid_session" | "session_ended") {
    this.sessionCheck = status;
  }
  checkedToken(valid: boolean) {
    this.tokenCheck = valid ? "verified" : "invalid";
  }
  authority(token: Token, allowed: readonly string[] | null | "unknown") {
    this.grant =
      allowed === "unknown"
        ? "unavailable"
        : allowed === null
          ? "inactive"
          : "active";
    this.usable = this.scopes.filter(
      (s) =>
        token.scopes.some((t) => t === s) &&
        Array.isArray(allowed) &&
        allowed.includes(s),
    );
  }
  result(data: unknown) {
    if (!data || typeof data !== "object") return;
    if (
      "error" in data &&
      typeof data.error === "string" &&
      errors.has(data.error)
    )
      this.failure = data.error;
    if (
      "rule" in data &&
      typeof data.rule === "string" &&
      Object.hasOwn(decisions, data.rule)
    )
      this.rule = data.rule as RuleFor<"D">;
  }
  private async conversation(req: Request, secret: string) {
    if (!this.proof) return undefined;
    const key = await deriveCookieKey(secret, "agent-log-v1");
    const { client, session, pairwise } = this.proof;
    const input = JSON.stringify([
      new URL(req.url).origin,
      this.issuer,
      client,
      session,
      pairwise,
    ]);
    const tag = await crypto.subtle.sign(
      "HMAC",
      key,
      new TextEncoder().encode(input),
    );
    return Array.from(new Uint8Array(tag, 0, 12), (b) =>
      b.toString(16).padStart(2, "0"),
    ).join("");
  }
  async emit(req: Request, secret: string, stage: string, status: number) {
    const isPublic = stage !== "operation" && stage !== "tasks";
    const mixed =
      !isPublic &&
      req.headers.has("cookie") &&
      (agentHeaders(req.headers) || stage === "tasks");
    const version = req.headers.get("poppy-version");
    const outcome =
      status >= 500
        ? "unavailable"
        : mixed && status === 400
          ? "mixed_credentials"
          : this.rule
            ? decisions[this.rule]
            : (this.failure ??
              (status < 300
                ? "served"
                : status === 404
                  ? "not_found"
                  : "rejected"));
    const challenge =
      this.rule === "D06"
        ? "bearer"
        : this.rule === "D08"
          ? "insufficient_scope"
          : status === 401
            ? "invalid_token"
            : undefined;
    const conversationId = await this.conversation(req, secret).catch(
      () => undefined,
    );
    console.info({
      event: "agent.negotiation",
      message: [stage, this.operation ?? this.skill, status, this.rule, outcome]
        .filter(Boolean)
        .join(" "),
      requestId: crypto.randomUUID(),
      conversationId,
      stage,
      method: ["GET", "HEAD", "POST", "PUT", "PATCH", "DELETE"].includes(
        req.method,
      )
        ? req.method
        : "other",
      caller: isPublic
        ? "public"
        : this.proof
          ? "verified_agent"
          : "unverified",
      clientOrigin: this.proof ? new URL(this.proof.client).origin : undefined,
      version: isPublic
        ? undefined
        : version === null
          ? "absent"
          : /^1\.(0|[1-9]\d{0,3})$/.test(version)
            ? version
            : "other",
      proof: this.proof ? "verified" : this.attempted ? "invalid" : undefined,
      sessionCheck: this.sessionCheck,
      token: isPublic
        ? undefined
        : (this.tokenCheck ??
          (req.headers.has("authorization") ? "unchecked" : "absent")),
      grant: this.grant,
      operation: this.operation,
      requiredScopes: this.operation ? this.scopes : undefined,
      effectiveScopes: this.usable,
      challenge,
      skill: this.skill,
      offeredSkills: status === 200 ? this.offered : undefined,
      status,
      rule: this.rule,
      outcome,
      durationMs: Date.now() - this.started,
    });
  }
}

export async function observeAgent(
  req: Request,
  env: { AGENT_LOGS?: string; SESSION_HMAC_KEY: string },
  run: (trace?: Negotiation) => Promise<Response>,
) {
  const stage = env.AGENT_LOGS === "off" ? undefined : stageFor(req);
  if (!stage) return run();
  const trace = new Negotiation();
  const response = await run(trace);
  // A logging failure cannot turn a successful operation into a retry.
  await trace
    .emit(req, env.SESSION_HMAC_KEY, stage, response.status)
    .catch(() => {});
  return response;
}
