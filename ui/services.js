import {
  compile,
  examples,
  authorise,
  required,
  fromOpenAPI,
} from "../src/services";
import { initial } from "../src/engine";
import { proof, issue, owner, other } from "../src/fixtures";
const el = (id) => document.getElementById(id);
const text = (id, v) => (el(id).textContent = v);
const pretty = (x) => JSON.stringify(x, null, 2);
const reasons = {
  D01: "Missing or invalid service facts",
  D02: "Prohibited by policy",
  D03: "Invalid or revoked token",
  D04: "Public access",
  D05: "Sign in required",
  D06: "Account token needed",
  D07: "Ownership check failed",
  D08: "Required scopes missing",
  D09: "Fresh MFA required",
  D10: "Customer confirmation required",
  D11: "Allowed",
};
let registry;
export function setup(stop) {
  el("switch").onclick = () => {
    stop();
    const editing = el("lab").hidden;
    el("lab").hidden = !editing;
    el("journey").hidden = editing;
    el("im").hidden = el("ex").hidden = editing;
    text("switch", editing ? "← Order simulator" : "Service contracts →");
  };
  function evaluate() {
    if (!registry) return;
    try {
      const op = registry.services[0].operations[el("operation").selectedIndex];
      const needed = required(op),
        s = initial(),
        state = el("authority").value;
      const facts = JSON.parse(el("facts").value);
      if (!facts || Array.isArray(facts) || typeof facts !== "object")
        throw Error("Use a JSON object for facts");
      const context = {
        facts,
        owner: el("own").checked ? owner : other,
        validToken: state !== "revoked",
        scopes: state === "missing" ? [] : needed,
      };
      const direct =
        el("assurance").value === "guest"
          ? { kind: "guest" }
          : {
              kind: "direct",
              account: owner,
              fresh: el("assurance").value === "mfa",
            };
      const agent = {
        kind: "agent",
        proof: proof(s),
        token: state === "none" ? null : { ...issue(s), scopes: needed },
      };
      for (const [id, actor] of [
        ["customerResult", direct],
        ["agentResult", agent],
      ]) {
        const d = authorise(op, actor, context);
        el(id).className =
          "node " +
          (["D04", "D11"].includes(d)
            ? "active"
            : ["D10", "D09", "D05", "D06"].includes(d)
              ? "warn"
              : "bad");
        text(id, d + " · " + reasons[d]);
      }
      text(
        "need",
        op.method +
          " " +
          op.path +
          "  ·  " +
          (needed.join(" + ") || op.agent.access),
      );
      text("problem", "");
    } catch (e) {
      text("problem", e.message);
      text("customerResult", "—");
      text("agentResult", "—");
    }
  }
  function setOp() {
    const op = registry.services[0].operations[el("operation").selectedIndex];
    el("facts").value = pretty(
      op.agent.access === "conditional"
        ? {
            currency: "GBP",
            amountMinor: 8500,
            allowanceMinor: 15000,
            knownPayee: true,
          }
        : {},
    );
    evaluate();
  }
  function apply() {
    try {
      const input = JSON.parse(el("contract").value);
      registry = compile([input.openapi ? fromOpenAPI(input) : input]);
      const service = registry.services[0];
      el("operation").replaceChildren(
        ...service.operations.map((o) => new Option(o.summary, o.id)),
      );
      el("operation").selectedIndex = service.operations.length - 1;
      if (
        service.id === "retail" &&
        service.operations.some((o) => o.id === "cancel")
      )
        el("operation").value = "cancel";
      text(
        "metadata",
        pretty(
          registry.documents(
            "https://shop.example",
            "https://issuer.example",
            "Sandbox",
          ),
        ),
      );
      setOp();
    } catch (e) {
      registry = null;
      text("metadata", "");
      text("problem", e.message.slice(0, 500));
      text("customerResult", "—");
      text("agentResult", "—");
      text("need", "Invalid contract");
      el("operation").replaceChildren();
    }
  }
  function select() {
    el("contract").value = pretty(examples[el("service").selectedIndex]);
    apply();
  }
  el("service").onchange = select;
  el("operation").onchange = setOp;
  for (const id of ["facts", "authority", "own", "assurance"])
    el(id).oninput = evaluate;
  el("compile").onclick = apply;
  el("contract").oninput = () => {
    registry = null;
    text("need", "Draft changed. Compile to evaluate.");
    text("metadata", "");
    text("customerResult", "—");
    text("agentResult", "—");
  };
  el("restore").onclick = select;
  el("service").selectedIndex = 2;
  select();
}
