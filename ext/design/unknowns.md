# Unknown Requests and Handlers in Core CEL Design

Status: draft for review by core maintainers. The proposal touches `common/types`,
`interpreter`, `cel`, `cel/async` and `policy`. Related designs:
[Annotations on CEL Object Types](annotations.md) and the
[classify extension](classify.md), which is the first user.

## 1. Problem

CEL's `types.Unknown` describes **missing input**: attribute trails for variables the caller has
not supplied, as used by partial evaluation. Some extensions need a second kind of "not known
yet": **work outside the evaluation** that must be done before an expression can decide. Examples:

- content that must be classified before `skill.signals([...]).anyMatch()` can answer;
- an asynchronous function call whose result has not arrived.

Before this proposal, these needs were handled in two unrelated ways:

| | Async functions (`ConcurrentEval`) | Extension work (`ext.Resolver`, now removed) |
|---|---|---|
| Unknown marker | Bare `Unknown` whose IDs were **call IDs**, detected with `HasUnknownFunction` | Library-defined requests on the `Unknown` |
| Re-evaluation | Same execution frame re-executed; results cached in the frame | New `ContextEval` per round; variables rebuilt by `Prepare` |
| Batching | A `DrainStrategy` decides when to re-execute as completions arrive | One batch per pass |

So there were two driver loops, and the async one was closed to extension. Call IDs also shared a
number space with expression IDs: `DispatchPendingAsyncCalls(unk.IDs())` could treat an attribute
unknown as a call.

## 2. Proposal

### 2.1. Requests on `types.Unknown`

```go
// common/types
type UnknownRequestKind string // open set; libraries define their own constants

type UnknownRequest interface {
    Kind() UnknownRequestKind // selects the handler
    Key() any                 // identity within the kind; should be comparable, for deduplication
}

func NewUnknownRequest(id int64, reqs ...UnknownRequest) *Unknown
func LabelUnknownNode(id int64, val ref.Val) ref.Val
func (u *Unknown) GetRequests(id int64) ([]UnknownRequest, bool) // primitive accessor
func (u *Unknown) Requests() []UnknownRequest                   // derived: GetRequests over IDs()
func (u *Unknown) HasRequests() bool
```

- **Keyed like trails.** Requests are recorded against an expression ID, like attribute trails.
- **Labeled by the interpreter.** A function binding doesn't know its expression ID, so it creates
  requests at ID 0. The interpreter relabels them with the call's ID (`LabelUnknownNode`),
  including on the late-bound and async paths.
- **Never deduplicated inside an `Unknown`.** `MergeUnknowns` unions requests, so the same request
  may appear once per comprehension iteration. Handlers deduplicate by kind and key.
- **Equality.** `Contains` compares requests by kind and key, and `IDs()` includes request IDs.
- **Naming.** `types.UnknownKind` already names the kind of the unknown type, so the request kind
  type is `UnknownRequestKind`. The `cel` package aliases it as `cel.UnknownKind`.

### 2.2. Handlers and the `ConcurrentEval` loop

```go
// cel
type UnknownKind = types.UnknownRequestKind
type UnknownRequest = types.UnknownRequest

type UnknownHandler interface {
    Kind() UnknownKind
    // Resolve handles every request of this kind from one pass, deduplicated by key, and returns
    // once the program is worth evaluating again. ctx is the context passed to ConcurrentEval.
    Resolve(ctx context.Context, reqs []UnknownRequest) (progress bool, err error)
}

func UnknownHandlers(handlers ...UnknownHandler) ProgramOption
```

```mermaid
flowchart LR
    X["Exec on frame"] -->|"Unknown with requests"| G["group by kind, dedupe by key"]
    G --> A["async handler (default)"]
    G --> C["other handlers"]
    A --> W["all handlers returned"]
    C --> W
    W -->|"progress"| X
    W -->|"no progress / error / ctx done"| R["result"]
```

`ConcurrentEval` is the single resolving loop. After each pass it does the following:

1. **Final results.** A result that is not an `Unknown`, or is an `Unknown` with no requests, is
   final.
2. **Grouping.** Requests are grouped by kind and deduplicated by key. Requests with no
   registered handler are not passed to any handler.
3. **Resolving.** The handlers run **concurrently** across kinds, each with the caller's `ctx`. A
   panic becomes an error.
4. **Exits.** Evaluation stops with:
   - `ctx.Err()` if the context ended;
   - the joined handler errors (prefixed by kind) if any handler failed;
   - an **unresolved-requests error** if requests remain that no handler can resolve: no kind
     has a handler, or no handler made progress. The error is a `*types.Err` (both
     `EvalResult.Val` and `EvalResult.Err`), labeled with the first expression ID holding a
     request. It names each unresolved kind with its count of distinct requests, for example
     `unresolved unknown requests: cel.lib.ext.classify.need (3)`.
5. **Next pass.** Otherwise the program executes again **on the same frame with the same input**.

**Registration and state:**

- **Scope.** Handlers are registered per program and shared by every evaluation of it, so they
  must be safe for concurrent use. A later registration of the same kind replaces an earlier one.
  Libraries can register handlers through `cel.Lib`'s `ProgramOptions`.
- **No `Prepare`.** Handlers write results where the requesting functions read them on the next
  pass. The request usually points there: the evaluation's call tracker for async calls, or a
  session for classification. `ConcurrentEval` accepts any `Activation`, so there is no variable
  map to rewrite.
- **Per-evaluation state** travels in the requests, not in the handler.
- **Attribute unknowns are unchanged.** An `Unknown` with only attribute trails (partial
  evaluation) is returned as before. Only unresolved **requests** become errors.
- **`Eval` and `ContextEval`** remain single passes. They return the `Unknown` with its requests
  unresolved, without converting it to an error.

### 2.3. Asynchronous calls as requests

- **Pending calls.** A pending async call is an `AsyncCallRequest` of kind `cel.AsyncCallKind`
  (`"cel.async"`), keyed by its call state and labeled with the call's expression ID. This removes
  the call-ID/expression-ID overlap.
- **The request.** It exposes `CallID`, `Function`, `Overload`, `Args`, `Launch()` (the default
  path), and `Invoke(ctx)` with `Complete(val)` (custom scheduling). `Evaluation()` gives access to
  the evaluation's completions, active-call count and calls.
- **The default handler.** `async.Handler` holds the behaviour previously inlined in
  `ConcurrentEval`: launch through the concurrency gate, notify the observer, then wait as the
  `DrainStrategy` dictates. Programs install it unless another handler of `AsyncCallKind` is
  registered. Replacements can batch calls to a backend, record and replay, or run
  deterministically in tests.
- **Compatibility:**
  - `DispatchPendingAsyncCalls` still works but is deprecated.
  - `ExecutionFrame.SetCompletions` takes a `chan int64` instead of a send-only channel.
  - A pending call's `Unknown` carries a request instead of a call-ID attribute trail.
  - `HasUnknownFunction` is no longer used internally.

### 2.4. Liveness

There is **no pass limit**. The caller's context is the backstop, as it already was for async
calls.

- **Ends on its own** when no handler can make progress.
- **May not end on its own** when a handler keeps reporting progress without converging, for
  example a cache that evicts results during one evaluation. Hosts must pass a context with a
  deadline.

## 3. Open issues

### 3.1. Policy outputs and unresolved requests

The policy composer builds outputs from ternaries and list concatenation:

- `aggregate`: `(c1 ? [o1] : []) + (c2 ? [o2] : []) + …` ([composer.go](../../policy/composer.go))
- `match`: nested `c1 ? o1 : (c2 ? o2 : …)`

`Unknown + list` and `Unknown ? a : b` are both `Unknown`. So **one condition that cannot be
decided makes the whole policy result Unknown**, hiding outputs that are already certain: a
definite `BLOCK` disappears when an unrelated rule depends on an uncovered signal. In
`tools/scanner`, before the decision below, this turned a document containing a secret from BLOCK
into MONITOR.

| Option | Sketch | Trade-offs |
|---|---|---|
| A. Partial aggregation | `aggregate` returns the certain outputs plus a marker (or a separate Unknown) for the undecided rules | Best fidelity, but changes the language-level meaning of `aggregate` and its result type |
| B. Host-side rule evaluation | Hosts evaluate each `aggregate` rule as its own program, using a compiled rule list from the policy package | No language change; hosts lose the single-program optimization |
| C. Ordered `match` with certain-first semantics | For `match`, return the first rule that is certainly true when every earlier rule is certainly false; otherwise Unknown | Narrow; doesn't help `aggregate` |
| D. Document only | Unknown results stay all-or-nothing; hosts must treat Unknown as the strictest verdict | Simple; makes hosts choose deny on Unknown, which is safe but noisy |

**Decision (initial):** requests that can't be resolved become an **error** (§2.2), rather than an
`Unknown` that hosts must interpret. Configurations are expected to resolve everything a policy
asks for. A failure to do so is reported explicitly, and hosts treat it as a failed evaluation, not
as a verdict. Attribute unknowns from partial evaluation are unaffected.

**Decision (output shape):** `aggregate` keeps returning a single `list` of outputs, as it does
today. Returning a set of responses for the evaluator to combine (options A and B) is not pursued
now; it can be revisited if hosts need per-rule intermediate findings.

### 3.2. Redundant attribute trails

`classify` still emits `signals["category:tag"]` attribute trails next to its `Need` requests.
Once hosts move to requests, the trails duplicate the same information. Proposal: drop them for
values classified on demand, and keep them only for unannotated targets used with partial
evaluation.

### 3.3. Serialization

`cel/io.go` can't encode requests. That blocks resolving them out of process, or persisting an
undecided result. Proposal: an optional `RequestProto` or marshaling hook per kind. Deferred until
there is a user.

### 3.4. Should `Eval` and `ContextEval` resolve?

**Recommendation: no.** Keep `ConcurrentEval` as the only entry point that resolves. Synchronous
entry points stay predictable, and their behaviour for async expressions doesn't change.

## 4. Alternatives considered

1. **Keep `ext.Resolver` in `ext`.** It works for extensions, but leaves two loops, keeps async
   closed, and needs `Prepare` to rebuild variables, which `Activation` inputs can't support.
2. **Per-evaluation handler registration** (through the context, a new `Program` method, or the
   activation). Rejected: requests already carry per-evaluation state, so handlers registered
   per program suffice.
3. **Represent extension work as attribute trails.** No new type, but trails can't carry the data
   a handler needs (which content, which session) and can't be deduplicated by identity.

## 5. Test plan

- **`cel/unknown_handlers_test.go`:**
  - one batch per pass, with deduplication;
  - the caller's context passed through;
  - an unresolved-requests error when no handler makes progress, counting distinct requests;
  - an unresolved-requests error for kinds with no handler;
  - attribute unknowns from partial evaluation returned unchanged;
  - handler errors and cancellation;
  - replacement order;
  - `Eval` staying single-pass;
  - async calls carrying requests;
  - a replaced async handler;
  - async and other handlers together.
- **`cel/program_async_test.go`** passes unchanged, which shows behavioural compatibility.
- **Interpreter tests** cover `AsyncCallRequest` (keys, `Invoke`/`Complete`, the evaluation view)
  and the deprecated dispatch.
- **`common/types` tests** cover request merging, labeling, and that `Requests()` equals
  `GetRequests` over `IDs()`.
