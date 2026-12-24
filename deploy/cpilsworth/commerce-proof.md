# Sandbox credential check

Run this before enabling the integration. The exchange can create a customer and the lookup can create a basket. Use an authorised sandbox test mailbox only. This check does not place or cancel orders.

Use Node 24. Keep the following in a private file outside the repo with owner-only permissions. Replace the blank values locally with the server-to-server credential and test address. Use the exact scopes from Developer Console. Include the organisation ID from that same project for the REST check.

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

## If the exchange fails

Update the commerce-identity branch and rerun with the same private file. Share only the diagnostic line. The reason is a local classification of the HTTP status and GraphQL error, including errors returned with HTTP 200.

| Reason | Next check |
| --- | --- |
| permission or authentication | Confirm the credential belongs to the correct Adobe org and sandbox, has the intended Commerce API access, and is supported for this specific mutation. Keep the feature off pending confirmation. |
| schema | Compare the mutation, input and output fields with the SaaS schema for this tenant. |
| input | Verify the test customer's required fields and store configuration locally. |
| missing_token | Verify the mutation response contract. |
| rate_limited or upstream_error | Check service availability and wait before retrying. |
| unclassified | Check the corresponding Commerce logs privately using the time of the attempt. |

Never paste the environment file, response body or tokens into chat or a pull request.

## Read-only IMS control

After an exchange authentication error, check the same tenant independently. In the shell, override the private file's mode for one run.

```sh
COMMERCE_PROOF=rest-only sh deploy/cpilsworth/prove-commerce.sh "$HOME/.config/pa-oauth-gate/commerce.env"
```

This requests only the product count using Adobe's [server-to-server REST authentication](https://developer.adobe.com/commerce/webapi/rest/authentication/). It prints the result classification and missing documented scope names. No customer email, mutation, product data or token is printed. A valid REST response confirms access to this endpoint only. A 401 suggests the tenant did not accept the credential. A 403 can mean the product resource is restricted. Check the project, organisation, tenant and assigned permissions before drawing conclusions. Do not broaden access just for the test. If REST succeeds and GraphQL still fails, confirm the supported external customer exchange method with Adobe before rollout.
