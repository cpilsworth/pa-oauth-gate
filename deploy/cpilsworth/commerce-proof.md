# Sandbox credential check

Run this before enabling the integration. The exchange can create a customer and the lookup can create a basket. Use an authorised sandbox test mailbox only. This check does not place or cancel orders.

Use Node 24. Keep the following in a private file outside the repo with owner-only permissions. Replace the blank values locally with the server-to-server credential and test address. Use the exact scopes from Developer Console. Omit the organisation if unnecessary.

```dotenv
COMMERCE_PROOF=sandbox
COMMERCE_GRAPHQL=https://na1-sandbox.api.commerce.adobe.com/WRxH6QdfXZgiHr8XG8HUHQ/graphql
COMMERCE_STORE=default
COMMERCE_IMS_CLIENT_ID=
COMMERCE_IMS_CLIENT_SECRET=
COMMERCE_IMS_SCOPES=
COMMERCE_IMS_ORG=
COMMERCE_TEST_EMAIL=
```

From the repository root on the commerce-identity branch run

```sh
npm ci
sh deploy/cpilsworth/prove-commerce.sh "$HOME/.config/pa-oauth-gate/commerce.env"
```

The script exchanges an IMS client credential, verifies a stable customer ID and matching email, reads the customer basket and attempts to revoke the token. No credential, email, customer ID or cart ID is printed. If IMS succeeds but Commerce refuses the exchange, stop the rollout and verify SaaS access and the permitted integration with Adobe. A working REST credential alone is insufficient evidence.
