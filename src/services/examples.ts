import { defineService } from "./contract";
const approval = { assurance: "mfa", expiresIn: 300, singleUse: true } as const;
export const retail = defineService({
  id: "retail",
  version: "1.0.0",
  scopes: {
    "orders:read": "Read your order",
    "orders:cancel": "Request cancellation with customer confirmation",
  },
  operations: [
    {
      id: "products",
      method: "GET",
      path: "/products",
      summary: "Browse products",
      human: "public",
      ownership: "none",
      agent: { access: "public" },
    },
    {
      id: "read",
      method: "GET",
      path: "/orders/{orderId}",
      summary: "Read an order",
      human: "authenticated",
      ownership: "required",
      agent: { access: "allowed", scopes: ["orders:read"] },
    },
    {
      id: "cancel",
      method: "POST",
      path: "/orders/{orderId}/cancel",
      summary: "Request cancellation",
      human: "approval",
      ownership: "required",
      agent: { access: "approval", scopes: ["orders:cancel"], approval },
    },
    {
      id: "security",
      method: "GET",
      path: "/account/security",
      summary: "Review security settings",
      human: "mfa",
      ownership: "required",
      agent: { access: "prohibited" },
    },
  ],
});
export const banking = defineService({
  id: "banking",
  version: "1.0.0",
  scopes: {
    "accounts:read": "Read account balance",
    "payments:create": "Request payment to an existing payee",
  },
  operations: [
    {
      id: "balance",
      method: "GET",
      path: "/accounts/{accountId}/balance",
      summary: "Read balance",
      human: "authenticated",
      ownership: "required",
      agent: { access: "allowed", scopes: ["accounts:read"] },
    },
    {
      id: "payment",
      method: "POST",
      path: "/accounts/{accountId}/payments",
      summary: "Request payment",
      human: "mfa",
      ownership: "required",
      agent: {
        access: "conditional",
        scopes: ["payments:create"],
        conditions: [
          { fact: "knownPayee", operator: "equals", value: true },
          { fact: "amountMinor", operator: "lte", valueFrom: "allowanceMinor" },
        ],
        onFailure: "deny",
      },
    },
  ],
});
export const travel = defineService({
  id: "travel",
  version: "1.0.0",
  scopes: { "bookings:change": "Request a booking change" },
  operations: [
    {
      id: "rebook",
      method: "POST",
      path: "/bookings/{bookingId}/change",
      summary: "Change booking",
      human: "mfa",
      ownership: "required",
      agent: {
        access: "conditional",
        scopes: ["bookings:change"],
        conditions: [
          { fact: "currency", operator: "equals", value: "GBP" },
          { fact: "amountMinor", operator: "lte", value: 10000 },
          { fact: "amountMinor", operator: "lte", valueFrom: "allowanceMinor" },
        ],
        onFailure: "approval",
        approval,
      },
    },
  ],
});
export const examples = [retail, banking, travel];
