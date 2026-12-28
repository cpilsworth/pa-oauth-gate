# Personal Agent OAuth Gate

This project models how a company can serve customers directly through OpenID Connect and delegate scoped access to personal agents through OAuth and the [Personal Agent Protocol](https://personalagentprotocol.org/docs/1.0/spec). [View the five state machines](docs/diagrams.md) or download the [standalone simulator](dist/Delegated-Access-TS.html).

## Unified browser and personal agent Worker

The [single Worker](examples/cloudflare/worker.ts) combines OIDC login, EDS delivery and signed agent requests. Browser sessions and delegated grants use the same business routes and [decision rules](src/policy.ts) as the order model. The [integration tests](test/protocol.test.ts) compare HTTP outcomes against the executable FSM.

See the [configuration and verification guide](docs/cloudflare-eds.md). Default deployments return policy decisions. The [opt-in synthetic retail service](docs/retail-demo.md) adds order reads, approval and local disconnection. Live fulfilment and issuer grant management require trusted adapters.

## Follow a personal agent session

Run `npm run demo:agent-logs` with the default retail profile for a local signed exchange. In Cloudflare Workers Logs, filter on `event = agent.negotiation`, then select a `conversationId` to follow the same verified session through challenges, retries and customer approval requests. [Read the log guide](docs/agent-logs.md).

## Poppy task and skill publishing with AEM Edge Delivery Services

**Cloudflare BYO CDN** · [Route website authentication, Poppy discovery and agent API requests through one public Worker](docs/cloudflare-eds.md).

[Publication guide](docs/poppy-eds.md) · [Business profile](examples/eds/business-profile.json) · [Authoring template](examples/eds/agent-content.csv) · [Task response preview](examples/eds/release/private/tasks-preview.json)

One public domain serves one active business profile. EDS handles pages, including `/orders`. The gate handles `/api/orders/...`, discovery and Poppy. Run `npm ci` and `npm run verify` with Node 24 to build and test the default retail demo.

| Local release | Command after verification | Landing page | Agent skills |
|---|---|---|---|
| Retail (default) | `npm run profile` | `/` | Check or cancel an order |
| Travel | `npm run profile -- travel` | `/travel/` | Request a booking change |

Each command replaces the generated example release. Build and verify regenerate retail, so select travel last when packaging that demo. The [Worker guide](docs/cloudflare-eds.md) explains how to pair the release with existing EDS pages. These commands only prepare local files.

## Phase 4.5 · Business service contracts

[Register a service](docs/service-contracts.md) · [JSON Schema](docs/service.schema.json) · [Examples](examples) · [Compiler](src/services)

Open the offline simulator and select **Service contracts** to compare direct and delegated access. Change the travel quote from 8500 to 12000 pence and see where customer confirmation becomes necessary. The three sample services are synthetic.

The gateway now resolves parameterised paths using the service registry. Replace the old fixed owner option with a trusted resource resolver. Run `npm run test:contracts` for the contract tests.

## Phase 4 · Protocol sandbox

Run `npm ci` and `npm run verify` with Node 24. For the protocol journeys alone, run `npm run test:protocol`. The tests use ephemeral keys and an in-process test issuer. No account or client secret is needed.

[Protocol integration guide and feature matrix](docs/protocols.md) · [Adapters](src/protocol) · [End-to-end examples](test/protocol.test.ts)

## Phase 3 · Executable specification

A deterministic TypeScript reference model for direct and agent access to order O42. The offline simulator runs the same engine as the tests. Open **dist/Delegated-Access-TS.html** in a browser. Select **Confirm with MFA** in the first run’s event log, select **Disconnect**, then **Step**. The old token fails, no cancellation commits, and **Read in browser** still succeeds.

## Run the FSM independently

After installing the locked dependencies with Node 24 and `npm ci`, run these commands from the repository root.

```sh
npm run test:fsm
npm run build:fsm
```

The first command exercises the reducer, service contracts, transaction guards and dependency boundaries. The second rebuilds the standalone simulator, model, diagrams and model JavaScript. Both work without Worker bindings, credentials, a running issuer or Commerce. Open [the simulator](dist/Delegated-Access-TS.html) directly in a browser. Use the full build below before committing changes to the protocol or service bundles.

The [reducer](src/fsm/reducer.ts) takes its scenario through `createMachine`. [The default engine](src/engine.ts) supplies the synthetic identities, order and [retail policy](src/retail-policy.ts). The [boundary tests](test/boundaries.test.ts) walk imports including type references, so indirect dependencies on deployment code fail the offline suite.

### Runtime boundaries

| Module | Responsibility |
| --- | --- |
| [Poppy verifier](src/protocol/poppy.ts) | Check delegation, session signature, request binding and access token hash. Return evidence without consuming the replay ID. |
| [OAuth verifier](src/oauth/access.ts) | Validate the issuer's access token and retain recognised scopes. |
| [Resource gateway](src/protocol/resource.ts) | Select a channel, check the account and grant, then submit evidence for the atomic replay and session pin check in [GateState](src/state.ts). |
| [Service dispatch](src/services/dispatch.ts) | Resolve trusted facts, apply [shared policy](src/policy.ts) and invoke eligible handlers. |
| [Commerce adapter](src/commerce/adapter.ts) | Translate verified actors and browser requests into [Commerce commands](src/commerce/port.ts). |
| [Transaction guards](src/services/transaction.ts) | Review a bound approval against current facts. The service claims the ID in its own storage transaction before dispatch. |

The Worker shares decisions and transaction rules with the model. It does not run the simulator or mint synthetic credentials. The HTTP tests compare delegated cancellation through the initial claim, success, refusal, lost response and retry. A missing response corresponds to T09. The simulator can exercise T10, while live reconciliation requires [operator review](docs/commerce.md).

## Rebuild and verify

Use Node.js 24 and npm. The lockfile pins the build and test dependencies.

```sh
npm ci
npm run verify
SEED=421019 npm test
```

The [GitHub Actions workflow](.github/workflows/verify.yml) verifies pull requests, manual runs and pushes to `main`. After verification, a push to `main` also [deploys the Worker to Cloudflare](deploy/cpilsworth/README.md#automatic-deployment). It builds the project, runs both suites, checks both profiles and checks the simulator in Chromium without live credentials. Run `npm run test:conformance` separately for the workerd suite. The [independent properties](test/policy-invariants.test.ts) exercise policy overlap and authoring order. The contract and FSM suites check authority, changes to pending approvals and revocation across retries.

The browser smoke check uses Python Playwright with its installed Chromium or the executable given by CHROMIUM. Run `python3 scripts/browser.py` from this directory after building.

## Design

- **src/catalogue.ts** describes the five machines, their 48 rules and 22 scenario requirements. Each rule names its owner (see [Model boundary](#model-boundary)). State and rule unions derive from the literal catalogue. Edit the catalogue and guard implementation together. Regenerate JSON, diagrams and the browser bundle with `npm run build`.
- **src/domain.ts** distinguishes the company account, PAP pairwise reference, client, session, grant and operation. The authenticated actor is a discriminated union. Branded evidence is a compile-time boundary only.
- **src/fsm/reducer.ts** implements the guards, state changes and typed effects. The exported target helper checks literal source/rule pairs. Dynamic dispatch checks row membership at runtime. State changes operate on a fresh draft. No ambient time, I/O or random input enters the reducer.
- **src/events.ts** holds the simulator vocabulary and scripts. **src/fixtures.ts** supplies synthetic proofs and tokens. **ui/** contains a TypeScript view and HTML shell. It imports the TypeScript model and has no second decision engine.
- **dist/model.json** and **docs/diagrams.md** are generated. The diagrams label edges with catalogue IDs. Consult the matching JSON entry for each condition.
- **test/types.ts** checks nine rejected programmes with @ts-expect-error. **test/engine.test.ts** checks expected transition subsequences and outcomes, rule witnesses, stale completions, approval binding, scope intersection and generated properties. fast-check prints the seed, shrink path and counterexample on failure. Preserve the seed and pass the failing path to the relevant fc.assert options to reproduce.

## Model boundary

Each catalogue rule has an `owner`. The runtime is held to the gateway rules. The other owners are obligations that the gateway relies on.

| Owner | Rules | What holds it |
|---|---|---|
| gateway | A01–A08, D01–D11, H01–H09 | This Worker. A grid test drives the real Worker and the catalogue's decision function over every caller, operation and outage, and witnesses each A and D rule over HTTP. The [conformance suite](test/gate-conformance) covers login, callback and logout |
| issuer | G01–G09 | The OAuth issuer and grant store, through `active(token)`. See the [integration steps](docs/protocols.md) |
| service | T01–T11 | The business service, through `commitGuard` and a durable store. See [prepare, approve and commit](docs/service-contracts.md#prepare-approve-and-commit) |

These checks are tests, not proofs. Nothing here model-checks the catalogue or proves that the Worker refines it.

## Example

```js
import { replay, advance, stamp, transition } from './dist/engine.js'
const approved = replay('connect grant expand allow cancel login step mfa approve')
const request = stamp(approved, 'commit')
const closed = advance(approved, 'disconnect')
const stale = transition(closed, request) // no new effects
const retry = advance(closed, 'commit') // D03, zero commits
```

Use advance for fresh synthetic events. Retain the original stamp across asynchronous work. The revision is deliberately conservative and covers the entire demonstration aggregate. Persist state and any command together with a conditional write in a future adapter. Two independent reducers can both propose an effect against the same old snapshot. Only the winning write may publish it.

## Boundaries

The offline simulator fixture models one browser, one agent client and one operation at a time. The account holder approves only while signed in with fresh MFA. The UI accepts only known event names and computes state again on import, ignoring recorded evidence. Imported older logs may therefore produce updated decisions. Token expiry is 15 simulated minutes and approval expiry is five. Protocol verification runs separately in the Phase 4 sandbox. The Worker uses durable session state. Business transactions still require durable storage and real provider configuration. Never use the fixture as an authentication service.

Generated tests sample event sequences and serialised races. They do not prove distributed atomicity or protocol conformance. The witness test fails if any rule never runs, independently of source-line coverage. No live account or order is involved.

