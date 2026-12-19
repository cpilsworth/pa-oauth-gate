# Generated state diagrams

## Actor verification

```mermaid
stateDiagram-v2
    [*] --> New
    New --> Direct : A01 browser
    New --> Guest : A02 browser
    New --> Rejected : A03 pap
    New --> Checking : A04 pap
    Checking --> Rejected : A05 invalid
    Checking --> Rejected : A06 ended
    Checking --> Agent : A07 verified
    New --> Rejected : A08 conflict
```

## Human authentication

```mermaid
stateDiagram-v2
    [*] --> Out
    Out --> Pending : H01 start
    Pending --> Checking : H02 callback
    Pending --> Out : H03 invalid
    Checking --> In : H04 success
    Checking --> Out : H05 failure
    In --> Elevating : H06 stepUp
    Elevating --> In : H07 success
    Elevating --> In : H08 failure
    In --> Out : H09 expire
    Elevating --> Out : H09 expire
```

## OAuth delegation

```mermaid
stateDiagram-v2
    [*] --> Absent
    Absent --> Pending : G01 request
    Pending --> Absent : G02 refuse
    Pending --> Live : G03 issue
    Live --> Extending : G04 expand
    Extending --> Live : G05 decline
    Extending --> Live : G06 issue
    Live --> Live : G07 refresh
    Extending --> Extending : G07 refresh
    Live --> Closed : G08 revoke
    Extending --> Closed : G08 revoke
    Closed --> Pending : G09 reconnect
```

## Request decision

```mermaid
stateDiagram-v2
    [*] --> Evaluate
    Evaluate --> Unavailable : D01 check
    Evaluate --> Denied : D02 check
    Evaluate --> InvalidToken : D03 check
    Evaluate --> Allowed : D04 check
    Evaluate --> Login : D05 check
    Evaluate --> Challenge : D06 check
    Evaluate --> Denied : D07 check
    Evaluate --> MoreScope : D08 check
    Evaluate --> StepUp : D09 check
    Evaluate --> Approval : D10 check
    Evaluate --> Allowed : D11 check
```

## Transaction approval

```mermaid
stateDiagram-v2
    [*] --> None
    None --> Waiting : T01 propose
    Waiting --> Approved : T02 confirm
    Waiting --> Rejected : T03 decline
    Waiting --> Cancelled : T04 invalidate
    Approved --> Cancelled : T04 invalidate
    Approved --> Checking : T05 submit
    Checking --> Cancelled : T06 fail
    Checking --> Committed : T07 commit
    Committed --> Done : T08 complete
    Committed --> Reconciling : T09 unknown
    Reconciling --> Done : T10 complete
    Committed --> Failed : T11 failed
    Reconciling --> Failed : T11 failed
```
