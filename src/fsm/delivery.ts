import type { RuleFor } from "../domain";

// Only a confirmed absence of a business effect can be classified as failure.
// An interrupted submission stays unresolved until an authority reconciles it.
const rules = {
  done: "T08",
  lost: "T09",
  recover: "T10",
  failure: "T11",
} as const satisfies Record<string, RuleFor<"T">>;
export type Delivery = keyof typeof rules;
export function deliveryRule(event: Delivery) {
  return rules[event];
}
