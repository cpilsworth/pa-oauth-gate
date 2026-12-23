# Sandbox acceptance test

Run after the [credential proof](commerce-proof.md) and [staged configuration](../../docs/commerce.md). This walkthrough creates and cancels a real sandbox order. Use a dedicated test customer, non-fulfilling SKU, test address and test mailbox. Verify the sandbox has no downstream fulfilment or production notifications. Never run against production.

- [ ] Confirm the correct sandbox tenant, GBP, GB, flat rate, checkmo, the default Customer group and a one-hour customer token lifetime. Check cancellation is enabled in Commerce Admin for the intended order status. Stop if cancellation is unavailable.
- [ ] Use the staging gate URL, with the Poppy preview as its EDS origin. Confirm the site and issuer are correct. Open a fresh guest browser. Add one item. Confirm `GET /api/commerce/session` returns only `{"signedIn":false}`.
- [ ] From `/checkout` sign in through Auth0 with the linked test account. Check return to checkout, first name in the header, saved addresses, no guest email prompt and one merge of the guest item. Check the basket after reload. Browser core requests must be same-origin with no bearer header.
- [ ] Place one checkmo order. Record only the sandbox order number. Find it under `/orders`, then open the details. Verify date, lines, currency and total against Commerce Admin.
- [ ] In an independent browser, sign in as a different user. Confirm no row for that number in the history or API, no detail page access, and no data in the HTML. Log out or switch and check that the previous customer's basket has disappeared.
- [ ] Use a separately approved test agent bound to the first account. A read-only grant can read this order but cannot propose cancellation. A grant with cancellation scope can request cancellation via `POST /api/orders/{ref}/cancel`. Confirm the 202 and check the order has not changed.
- [ ] As the customer, open `/account/security`, complete fresh MFA and verify the agent, order, amount and reason. Approve once. Check the Commerce status and confirm one attempt for the approval ID. For a timeout or uncertain result, reconcile in Commerce Admin before taking further action.
- [ ] Revoke the grant, verify the agent loses access and sign out. Check the session flag and basket again. Retain only redacted pass/fail evidence.
