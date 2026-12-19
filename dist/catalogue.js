// src/catalogue.ts
var model = {
  version: "0.3",
  semantics: "First applicable decision wins. = retains source. Typed guards live in src/engine.ts.",
  machines: [
    {
      id: "A",
      name: "Actor verification",
      transitions: [
        {
          id: "A01",
          sources: ["New"],
          event: "browser",
          guard: "valid company session",
          target: "Direct",
          effect: "Attach verified account"
        },
        {
          id: "A02",
          sources: ["New"],
          event: "browser",
          guard: "absent or expired session",
          target: "Guest",
          effect: "Clear stale cookie"
        },
        {
          id: "A03",
          sources: ["New"],
          event: "pap",
          guard: "unsupported or absent version",
          target: "Rejected",
          effect: "400 version_unsupported"
        },
        {
          id: "A04",
          sources: ["New"],
          event: "pap",
          guard: "compatible version",
          target: "Checking",
          effect: "Verify session proof"
        },
        {
          id: "A05",
          sources: ["Checking"],
          event: "invalid",
          guard: "missing or failed proof, binding or client check",
          target: "Rejected",
          effect: "400 invalid_session"
        },
        {
          id: "A06",
          sources: ["Checking"],
          event: "ended",
          guard: "verified but ended or valid token changes pinned account",
          target: "Rejected",
          effect: "400 session_ended"
        },
        {
          id: "A07",
          sources: ["Checking"],
          event: "verified",
          guard: "live or new session",
          target: "Agent",
          effect: "Record continuity and pass token evidence to D"
        },
        {
          id: "A08",
          sources: ["New"],
          event: "conflict",
          guard: "mixed credentials or channel mismatch",
          target: "Rejected",
          effect: "400 bad_request"
        }
      ],
      initial: "New"
    },
    {
      id: "H",
      name: "Human authentication",
      transitions: [
        {
          id: "H01",
          sources: ["Out"],
          event: "start",
          guard: "fresh login attempt",
          target: "Pending",
          effect: "Begin code flow with PKCE"
        },
        {
          id: "H02",
          sources: ["Pending"],
          event: "callback",
          guard: "correlation and issuer match",
          target: "Checking",
          effect: "Redeem once and verify ID token"
        },
        {
          id: "H03",
          sources: ["Pending"],
          event: "invalid",
          guard: "mismatch, refusal or timeout",
          target: "Out",
          effect: "Clear attempt"
        },
        {
          id: "H04",
          sources: ["Checking"],
          event: "success",
          guard: "validated tokens and subject",
          target: "In",
          effect: "Rotate session and record assurance"
        },
        {
          id: "H05",
          sources: ["Checking"],
          event: "failure",
          guard: "exchange or validation fails",
          target: "Out",
          effect: "Clear attempt"
        },
        {
          id: "H06",
          sources: ["In"],
          event: "stepUp",
          guard: "operation requires stronger evidence",
          target: "Elevating",
          effect: "Issue bound challenge"
        },
        {
          id: "H07",
          sources: ["Elevating"],
          event: "success",
          guard: "same account and valid fresh proof",
          target: "In",
          effect: "Update assurance"
        },
        {
          id: "H08",
          sources: ["Elevating"],
          event: "failure",
          guard: "original session still valid",
          target: "In",
          effect: "Keep old assurance and refuse operation"
        },
        {
          id: "H09",
          sources: ["In", "Elevating"],
          event: "expire",
          guard: "timeout or logout",
          target: "Out",
          effect: "Invalidate browser session"
        }
      ],
      initial: "Out"
    },
    {
      id: "G",
      name: "OAuth delegation",
      transitions: [
        {
          id: "G01",
          sources: ["Absent"],
          event: "request",
          guard: "user initiates connection",
          target: "Pending",
          effect: "Request consent for specified scopes"
        },
        {
          id: "G02",
          sources: ["Pending"],
          event: "refuse",
          guard: "declined, expired or failed",
          target: "Absent",
          effect: "Issue nothing"
        },
        {
          id: "G03",
          sources: ["Pending"],
          event: "issue",
          guard: "user approved and issuer completed exchange",
          target: "Live",
          effect: "Record actual nonempty granted subset"
        },
        {
          id: "G04",
          sources: ["Live"],
          event: "expand",
          guard: "additional permission sought",
          target: "Extending",
          effect: "Keep prior grant effective"
        },
        {
          id: "G05",
          sources: ["Extending"],
          event: "decline",
          guard: "refusal or timeout",
          target: "Live",
          effect: "Keep existing scopes"
        },
        {
          id: "G06",
          sources: ["Extending"],
          event: "issue",
          guard: "successful authorised replacement",
          target: "Live",
          effect: "Store actual grant and increment version"
        },
        {
          id: "G07",
          sources: ["Live", "Extending"],
          event: "refresh",
          guard: "valid refresh for this grant",
          target: "=",
          effect: "Issue permitted subset without widening grant"
        },
        {
          id: "G08",
          sources: ["Live", "Extending"],
          event: "revoke",
          guard: "disconnect, grant expiry or confirmed revocation",
          target: "Closed",
          effect: "Increment version and block use"
        },
        {
          id: "G09",
          sources: ["Closed"],
          event: "reconnect",
          guard: "fresh user initiation",
          target: "Pending",
          effect: "Create separate attempt and preserve closed grant history"
        }
      ],
      initial: "Absent"
    },
    {
      id: "D",
      name: "Request decision",
      transitions: [
        {
          id: "D01",
          sources: ["Evaluate"],
          event: "check",
          guard: "policy or authority dependency unavailable",
          target: "Unavailable",
          effect: "503"
        },
        {
          id: "D02",
          sources: ["Evaluate"],
          event: "check",
          guard: "unknown operation or prohibited channel",
          target: "Denied",
          effect: "403"
        },
        {
          id: "D03",
          sources: ["Evaluate"],
          event: "check",
          guard: "agent supplied expired, revoked or otherwise invalid token",
          target: "InvalidToken",
          effect: "401 invalid_token"
        },
        {
          id: "D04",
          sources: ["Evaluate"],
          event: "check",
          guard: "public action",
          target: "Allowed",
          effect: "Serve public representation only"
        },
        {
          id: "D05",
          sources: ["Evaluate"],
          event: "check",
          guard: "guest on protected browser page",
          target: "Login",
          effect: "302 to OIDC"
        },
        {
          id: "D06",
          sources: ["Evaluate"],
          event: "check",
          guard: "agent missing account token",
          target: "Challenge",
          effect: "401 Bearer with required scope"
        },
        {
          id: "D07",
          sources: ["Evaluate"],
          event: "check",
          guard: "account lacks entitlement or ownership",
          target: "Denied",
          effect: "403"
        },
        {
          id: "D08",
          sources: ["Evaluate"],
          event: "check",
          guard: "agent lacks required effective scope",
          target: "MoreScope",
          effect: "403 insufficient_scope with required scope"
        },
        {
          id: "D09",
          sources: ["Evaluate"],
          event: "check",
          guard: "direct session lacks mandated assurance",
          target: "StepUp",
          effect: "Start H challenge"
        },
        {
          id: "D10",
          sources: ["Evaluate"],
          event: "check",
          guard: "confirmation required and no matching approval",
          target: "Approval",
          effect: "Create or report pending T, no mutation"
        },
        {
          id: "D11",
          sources: ["Evaluate"],
          event: "check",
          guard: "all applicable checks pass",
          target: "Allowed",
          effect: "Read or submit conditional commit"
        }
      ],
      initial: "Evaluate"
    },
    {
      id: "T",
      name: "Transaction approval",
      transitions: [
        {
          id: "T01",
          sources: ["None"],
          event: "propose",
          guard: "eligible request, unique operation ID",
          target: "Waiting",
          effect: "Display immutable operation to account holder"
        },
        {
          id: "T02",
          sources: ["Waiting"],
          event: "confirm",
          guard: "same account, fresh required assurance and exact details",
          target: "Approved",
          effect: "Record one-use confirmation"
        },
        {
          id: "T03",
          sources: ["Waiting"],
          event: "decline",
          guard: "customer refuses",
          target: "Rejected",
          effect: "Close without mutation"
        },
        {
          id: "T04",
          sources: ["Waiting", "Approved"],
          event: "invalidate",
          guard: "expiry, changed details or authority withdrawn",
          target: "Cancelled",
          effect: "Discard approval"
        },
        {
          id: "T05",
          sources: ["Approved"],
          event: "submit",
          guard: "fresh request with matching operation",
          target: "Checking",
          effect: "Rerun A and D with current facts"
        },
        {
          id: "T06",
          sources: ["Checking"],
          event: "fail",
          guard: "decision other than Allowed or stale binding",
          target: "Cancelled",
          effect: "No mutation"
        },
        {
          id: "T07",
          sources: ["Checking"],
          event: "commit",
          guard: "Allowed and atomic preconditions hold",
          target: "Committed",
          effect: "Consume approval and persist command once"
        },
        {
          id: "T08",
          sources: ["Committed"],
          event: "complete",
          guard: "service confirms success",
          target: "Done",
          effect: "Store result"
        },
        {
          id: "T09",
          sources: ["Committed"],
          event: "unknown",
          guard: "uncertain delivery",
          target: "Reconciling",
          effect: "Query by idempotency key"
        },
        {
          id: "T10",
          sources: ["Reconciling"],
          event: "complete",
          guard: "confirmed applied",
          target: "Done",
          effect: "Store result"
        },
        {
          id: "T11",
          sources: ["Committed", "Reconciling"],
          event: "failed",
          guard: "confirmed no business effect",
          target: "Failed",
          effect: "Require new proposal for retry"
        }
      ],
      initial: "None"
    }
  ],
  scenarios: [
    {
      id: "I01",
      property: "Identity separation",
      stimulus: "Verified PAP session without token reads products then O42",
      expected: "Public response then 401 with orders:read, no account data"
    },
    {
      id: "I02",
      property: "Direct access",
      stimulus: "Guest requests O42, completes OIDC and retries",
      expected: "302 then Allowed for C1"
    },
    {
      id: "I03",
      property: "Login integrity",
      stimulus: "Callback state mismatch then late success",
      expected: "Out, no session created"
    },
    {
      id: "I04",
      property: "Proof binding",
      stimulus: "Wrong proof target or token client mismatch",
      expected: "400 invalid_session, no fallback"
    },
    {
      id: "I05",
      property: "Session continuity",
      stimulus: "End session then present old sid, then fresh sid with valid token",
      expected: "400 session_ended then Allowed"
    },
    {
      id: "I06",
      property: "Per-request authority",
      stimulus: "Read O42 with token then omit it on same sid",
      expected: "Allowed then 401"
    },
    {
      id: "I07",
      property: "Least privilege",
      stimulus: "C2 has orders:read and requests C1's O42",
      expected: "403, no resource or consent prompt"
    },
    {
      id: "I08",
      property: "Scope isolation",
      stimulus: "Read-only agent requests cancellation, user declines expansion",
      expected: "403 insufficient_scope, original read still Allowed"
    },
    {
      id: "I09",
      property: "Expiry independence",
      stimulus: "Token expires then agent refreshes within live grant",
      expected: "401 invalid_token then Allowed on fresh read"
    },
    {
      id: "I10",
      property: "Actor restriction",
      stimulus: "Agent presents broad token for security settings",
      expected: "403, no escalation"
    },
    {
      id: "I11",
      property: "Assurance",
      stimulus: "Direct customer requests security settings and fails step-up",
      expected: "No security data, original assurance unchanged"
    },
    {
      id: "I12",
      property: "Approval binding",
      stimulus: "C1 confirms cancellation, submitted parameters change",
      expected: "Original approval cancelled, zero commits"
    },
    {
      id: "I13",
      property: "Revocation precedence",
      stimulus: "Disconnect after confirmation before conditional commit",
      expected: "Zero commits, stale token rejected, direct read still Allowed"
    },
    {
      id: "I14",
      property: "At most once",
      stimulus: "Two simultaneous valid submissions for one confirmed ID",
      expected: "One durable command, no second mutation"
    },
    {
      id: "I15",
      property: "Fail closed",
      stimulus: "Mandatory policy lookup fails during read",
      expected: "503, no forwarding"
    },
    {
      id: "I16",
      property: "Account isolation",
      stimulus: "Same PAP session changes from C1 to valid C2 token",
      expected: "400 session_ended under local policy"
    },
    {
      id: "I17",
      property: "Independent logout",
      stimulus: "Browser logout then agent reads with live grant",
      expected: "Browser challenged, agent Allowed"
    },
    {
      id: "I18",
      property: "Uncertain effects",
      stimulus: "Commit then lose response, reconcile successful result",
      expected: "Reconciling then Done, one business effect"
    },
    {
      id: "I19",
      property: "Approval expiry",
      stimulus: "Submit at the exact confirmation expiry time",
      expected: "Cancelled, zero commits"
    },
    {
      id: "I20",
      property: "Happy path",
      stimulus: "Agent proposes cancellation, C1 confirms with MFA, fresh retry succeeds",
      expected: "Waiting then Approved then Checking then Committed then Done"
    },
    {
      id: "I21",
      property: "No downgrade",
      stimulus: "Agent supplies invalid proof alongside browser cookie on PAP API",
      expected: "400 bad_request, no direct fallback"
    },
    {
      id: "I22",
      property: "Token independence",
      stimulus: "Close grant during expansion then deliver stale issue event",
      expected: "Closed, prior authority cannot resume"
    }
  ]
};
export {
  model
};
