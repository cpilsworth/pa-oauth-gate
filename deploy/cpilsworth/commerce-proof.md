# Sandbox credential check

Run this before enabling the integration. The exchange can create a customer and the lookup can create a basket. Use an authorised sandbox test mailbox only. This check does not place or cancel orders.

Use Node 24. Keep the following in a private file outside the repo with owner-only permissions. Replace the blank values locally with the server-to-server credential and test address. Use the exact scopes from Developer Console. Include the organisation ID from that same project for the REST check.

```dotenv
COMMERCE_PROOF=sandbox
COMMERCE_GRAPHQL=https://na1-sandbox.api.commerce.adobe.com/WRxH6QdfXZgiHr8XG8HUHQ/graphql
COMMERCE_STORE=default
COMMERCE_WEBSITE_ID=1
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

Check that website ID 1 matches this store or change the value. The default is 1. A test address matching an existing sandbox customer skips creation. A new address exercises creation, which may send a welcome email. The [Adobe storefront SSO flow](https://developer.adobe.com/commerce/extensibility/app-development/use-cases/social-login-sso) requires customer management and Retrieve tokens access.

The proof uses IMS for Admin REST search, optional creation and token issuance. It checks the customer email and cart over shopper GraphQL and attempts revocation. Successful verification of products alone does not exercise customer permissions.

## If the proof fails

Share only the diagnostic line. Never share credentials, raw response bodies or search URLs.

| Stage | Check |
| --- | --- |
| REST search | Customer read access, organisation, tenant and store |
| REST create | Customer creation permission, website, required customer fields and password policy |
| REST token | Customer > Manage > Actions > Retrieve tokens (`Magento_Customer::retrieve_tokens`) |
| Conflicting identity | Verify the email, website and existing customer ID. Never reassign a binding automatically. |
| Identity mismatch or cart unavailable | Check the shopper GraphQL schema, customer and selected store |

A 401 indicates failed authentication. A 403 indicates denied access to that specific operation. The proof never retries a create or token request automatically.

## Read-only IMS control

To check the same tenant independently, override the private file's mode for one run.

```sh
COMMERCE_PROOF=rest-only sh deploy/cpilsworth/prove-commerce.sh "$HOME/.config/pa-oauth-gate/commerce.env"
```

This requests only the product count using Adobe's [server-to-server REST authentication](https://developer.adobe.com/commerce/webapi/rest/authentication/). It prints the result classification and missing documented scope names. No customer email, mutation, product data or token is printed. A valid REST response confirms access to this endpoint only. A 401 suggests the tenant did not accept the credential. A 403 can mean the product resource is restricted. Check the project, organisation, tenant and assigned permissions before drawing conclusions. Do not broaden access just for the test. Run the full proof to verify the three customer operations.
