# Classify: On-Demand Sessions Design

Status: follow-up draft. It depends on the [classify core model](classify.md), the
[annotation mechanism](annotations.md), and the core
[unknown requests and handlers](unknowns.md).

## 1. Motivation

Classification is expensive. A policy that only asks about `privacy:secret-key` should not pay for
safety and injection models. A `Session` computes signals **only when a policy asks about them**,
and never runs the same classifier on the same content twice.

| Layer | Type | Responsibility |
| :--- | :--- | :--- |
| Data | `ext.Content`, `ext.MarkdownContent`, `mcp.Tool`, `a2a.AgentCard`, `os.Command`, `api.Request` | Plain values with no classification state |
| Annotation | `*classify.Classifiable` attached to a value (see [annotations.md](annotations.md)) | Names the content to classify and the session that owns its results |
| State | `classify.Session` | Owns per-content, per-classifier facts; resolves needs in batches; bounded |

## 2. API

```go
s := classify.NewSession(scanner, classify.MaxContents(1024)) // classifiers come from the Scanner
md, err := ext.ParseMarkdown(raw)
skill, err := s.Annotate(adapter, md, nil)       // classified from md's own content
tool, err := s.Annotate(adapter, t, &md.Content) // classified from the document it came from
res, err := s.Evaluate(ctx, prg, map[string]any{"skill": skill, "tools": []ref.Val{tool}})
// res.Value, res.Details, res.Rounds (handler passes + 1), res.Classified (runs started)
```

| Method | Purpose |
|---|---|
| `Annotate(target, content)` | Attaches an on-demand session handle to `target` (any struct embedding `ext.Annotated`) classifying from `content`. When `content` is nil, a target that is itself an `*ext.Content` or `*ext.MarkdownContent` is classified directly. Returns an error if the target's declared signals are invalid |
| `Evaluate(ctx, prg, vars)` | Runs `prg.ConcurrentEval`. `prg` must come from an environment with `classify.Library()` |
| `Prefetch(ctx, content, keys...)` | Runs every covering classifier not yet run on `content` (all classifiers when no keys are given), so later evaluations use cached results |
| `Record(id, source, findings)` | Stores host findings, such as structural checks of linked files. They are present signals but **resolve no coverage**. Every recorded signal is attributed to `source` (its spans' `source`, and `Finding.Detector` in `Results`). Recording under the same `source` again replaces the earlier findings |
| `Signals(id)` | The `SignalSet` known so far for a content ID |
| `Results(id)` | Findings, additional findings and errors, in classifier order, followed by host findings (recorded and declared) in source order, for audit and reporting |

## 3. How evaluation works

```mermaid
sequenceDiagram
    participant E as Program.ConcurrentEval
    participant T as Terminal (anyMatch, allMatch, spans)
    participant H as Need handler (registered by classify.Library)
    participant S as classify.Session
    E->>T: pass N, reading the signals the Session knows
    alt decided by known signals
        T-->>E: true / false
    else needs unresolved keys
        T-->>E: Unknown carrying Need{Session, ContentID, key} requests
    end
    E->>H: Resolve(ctx, all deduplicated Needs from pass N)
    H->>S: classify each content with covering classifiers only
    S-->>H: new facts
    H-->>E: progress
    E->>T: pass N+1
```

1. **Record needs instead of classifying.** Filters only narrow a view. When a terminal's answer
   depends on unresolved keys, it returns an `Unknown` carrying one `Need` per key. The `Unknown`
   also carries the `signals[...]` attribute trails described in [classify.md §2.3](classify.md).
   An unfiltered query needs every canonical category.
2. **One batch per pass.** `classify.Library()` registers a stateless `cel.UnknownHandler` for
   `NeedKind` on every program. `ConcurrentEval` gives it every `Need` from the pass, deduplicated
   by `(session, content, key)`. Each `Need` points at the session that annotated its value, so
   one handler serves every session. For each content, the session runs every classifier it hasn't
   yet run whose `Covers()` overlaps the needed keys.
3. **Re-evaluate on the same frame.** Annotated values read the session's facts directly, so the
   next pass sees the new results. Evaluation ends:
   - with the result, when it no longer depends on unresolved signals;
   - with an unresolved-requests error, when no classifier can make progress, for example because
     no classifier covers a queried key or its classifier failed
     ([unknowns.md §2.2](unknowns.md));
   - with that error, when a handler fails;
   - with `ctx.Err()`, when `ctx` ends.

## 4. Facts and the signal view

- **Content identity.** A `ContentID` is the SHA-256 of `Content.Body` only. Two content values
  with the same body but different sections or source share facts, spans and section IDs.
- **Facts per classifier and per tag.** Each classifier run is recorded separately, keyed by
  classifier name plus an optional `Version()`.
  - **Completed run:** fixes each covered tag at `[c, c]` for a finding at confidence `c`, or
    `[0, 0]` for no finding.
  - **Failed or unrun:** leaves the classifier's tags at `[0, 1]`.
  - **Combining:** findings max-merge, and a tag resolves only once every classifier covering it
    has completed. A failed classifier is not retried within the session. A run **cancelled** by
    `ctx` is not recorded, so a later evaluation retries it.
- **The view.** `Signals(id)` is a **default-unknown** set ([classify.md §2.2](classify.md)).
  - `resolved` holds the coverage of completed classifiers.
  - The view contains the findings from completed classifiers, and recorded host findings.
  - **Vendor keys** in a namespace a configured classifier covers resolve like canonical keys,
    when that classifier completes. Querying a namespace no configured classifier covers is an
    evaluation error ([classify.md §3.4](classify.md)).
- **Scoped queries.** Every signal query names its scope ([classify.md §2.3](classify.md)), so
  queries over a session view resolve once the classifiers covering that scope complete.
- **Declared signals.** `Annotate` records a target's frontmatter-declared signals for its content
  as host findings (source `declared`), so every target classified from that content sees them.
  `unknown:` declarations are ignored, and declared signals never resolve coverage.
- **Bounds and eviction.**
  - **Bound.** A session keeps facts for at most `MaxContents` contents (default 1024). When full,
    it evicts the content first inserted.
  - **Mid-evaluation eviction.** If one evaluation touches more contents than the bound, facts can
    be evicted during the evaluation and classifiers rerun. `ConcurrentEval` has no pass limit
    ([unknowns.md §2.4](unknowns.md)), so hosts must size `MaxContents` above the number of
    contents per evaluation, and must pass a context with a deadline.
- **Sharing.** Results persist across rounds, evaluations and policies. Concurrent requests for
  the same content and classifier share a single run. Scope a session to **one tenant**: shared
  results reveal whether content was classified before.

## 5. Relationship to the DataLoader pattern

| DataLoader | `classify.Session` |
| :--- | :--- |
| `load(key)` queues a key and returns a promise | A terminal returns an `Unknown` carrying `Need` requests |
| Batch window: one tick of the event loop | Batch window: one evaluation pass |
| `batchFn(keys)` called once per window | One resolve per pass, running only covering classifiers |
| Per-request cache deduplicates keys | Facts keyed by content and classifier deduplicate across call sites, targets, rounds and evaluations |
| Promises resolve and code resumes | The program re-executes and reads the new facts |

Go has no event-loop tick, so Go DataLoader ports fall back to timers or batch-size limits. Using
the end of an evaluation pass as the window gives the same batching deterministically, with no
timers or latches.

## 6. Open questions

1. **Uncovered signals.** A policy that queries a signal no classifier covers fails with an
   unresolved-requests error. Should sessions check policies against classifier coverage ahead of
   time, for example when a program is bound to a session, so that gaps are reported before any
   content is evaluated?
2. **Content identity.** Should `ContentID` also hash sections, so different extractions of the
   same text don't share section attribution?
3. **Eviction.** Should the session pin contents for the length of an evaluation, or should
   `ConcurrentEval` gain an optional pass limit?
4. **Attribute trails.** Should the redundant `signals[...]` trails be dropped for session-backed
   values ([unknowns.md §3.2](unknowns.md))?
