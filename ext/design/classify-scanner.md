# Classify: Scanner & Ingestion Design

Status: follow-up draft. It depends on the core model in [classify.md](classify.md).

This document specifies how `ext/classify` **produces** `SignalSet`s from text:

- the `Scanner`;
- the classifier contract;
- chunking and coverage;
- how hosts turn files into scannable content.

## 1. Scope and layering

| Concern | Owner |
|---|---|
| Reading files of unknown format; detecting JSON, YAML or Markdown | Host (for example `tools/scanner/ingest.go`) |
| Extracting text structure: sections, code blocks, links, images, with spans | `ext.ParseMarkdown`, `ext.ExtractStructured` ([markdown.go](../markdown.go), [structured.go](../structured.go)) |
| Decoding MCP tools and A2A agent cards, with spans | Host, using `mcp.ParseManifestNode`, `a2a.DecodeAgentCard`, and `StructuredContent.NodeSpan` / `KeyValueSpan` |
| Running classifiers over content and computing coverage | `classify.Scanner` ([scanner.go](../classify/scanner.go)) |
| Attaching results to policy targets | Host, using `target.Annotate(classify.Signals.Value(...))` or `ScanResult.ContentTarget()` |

`classify` never parses files itself. It only scans `ext.Content`.

## 2. Content extraction (`ext`)

- **`ext.ParseMarkdown(raw)`** splits YAML frontmatter, then extracts sections (which partition
  the body), fenced and indented code blocks, links and images. Input is limited to 10 MiB and
  must be valid UTF-8.
- **`ext.ExtractStructured(body, opts...)`** parses JSON or YAML and scans each prose string field
  as Markdown.
  - **Section IDs** are field paths (`tools[1].description`).
  - **Spans** are relative to the whole document.
  - **Skipped by default:** well-known structural values (JSON Schema type names, MIME types,
    identifiers in `id`, `name` and `version` fields). Credential-shaped identifiers are not
    skipped.
  - **Options:** `StructuredFields(patterns...)` restricts extraction to matching paths, and
    `StructuredSkip(fn)` adds skips.
  - **Also returned:** the parsed YAML tree, for decoding schema-specific views.
- **`ext.MarkdownRange(start, stop)`** extracts a sub-range of a larger text, with spans relative
  to the whole text. **`ext.NormalizeEscapes`** replaces JSON escape sequences with same-length
  characters, so byte offsets stay aligned.

## 3. Classifier contract

```go
type Classifier interface {
    Name() string
    Covers() []TagKey // keys whose every category:tag pair this classifier detects (strict)
    Classify(ctx context.Context, chunk Chunk) ([]Finding, error)
}
```

- **Coverage.** `Covers()` is strict ([classify.md §3.4](classify.md)): list a leaf, category or
  tag group only if every tag it names is detected in full, and list a tag group when all of its
  members are covered.
  - **Owned by configuration.** Adapters ship conservative defaults, but only the person
    configuring the scanner knows what a deployment covers: no backend setting reveals locale or
    region limits (for example, US-only identifier detection). Adapters therefore let the
    configuration override coverage (Model Armor's `WithCovers`), and that declaration is
    authoritative.
- **Provenance.** Every finding's span records the classifier's `Name()` as its `source`, and
  `Finding.Detector` names it in `Findings`, so results can be audited.
- **Concurrency.** Classifiers must be safe for concurrent use.
- **Naming findings.** A finding names its tag with `Category` and `Tag`, or with a canonical leaf
  `Key`.
- **Locating findings.** It gives its location as `StartByte` / `StopByte` relative to
  `Chunk.Text`. A zero or out-of-range span means the whole chunk.
- **Normalization.** Confidence is clamped to `(0.0, 1.0]`. Findings with non-positive confidence,
  or with no name, are dropped.
- **Non-canonical findings.** Findings whose `category:tag` isn't in the `Dictionary` go to
  `ScanResult.AdditionalFindings`. Reverse-DNS `<vendor>:<label>` findings are also recorded in the
  `SignalSet` under their vendor key.
- **Errors.** Error messages are recorded in `ScanError.Message`, truncated to 256 bytes but
  otherwise verbatim. Classifiers must not echo credentials or content in errors.

## 4. Scanning

`Scanner.Scan(ctx, *ext.Content) (*ScanResult, error)`:

1. **Size limits.** Content larger than `MaxContentBytes` (default 4 MiB) is too large to scan:
   no classifier is called, every classifier records a `ScanError` saying so, and its covered keys
   stay unknown, so policies over them fail closed (an error under on-demand evaluation).
2. **Chunking.** Consecutive sections are grouped into chunks of up to `MaxChunkRunes` (default
   4000). Code blocks, and structured sections that aren't adjacent, are chunked separately.
   Oversized sections are split, preferably at a newline. Blank chunks are skipped. Content with no
   sections is scanned as a single text section. Each chunk's text has escapes normalized.
   - **Backend input limits** are a chunking requirement, not a coverage condition. A classifier
     whose backend rejects large inputs implements `InputLimiter` (`MaxInputBytes() int`), and
     every chunk is kept within the smallest limit, without splitting a character. Model Armor
     declares 64 KiB, which fits both its 65,536-token filters and SDP's 0.5 MB.
3. **Classification.** Every classifier runs on every chunk, with at most `Concurrency` calls in
   flight (default 4). Each call is bounded by `ClassifierTimeout` (default 30s). Errors, timeouts
   and panics become `ScanError`s.
4. **Anchoring.** Finding spans are mapped onto `Content.Body`, widened to whole UTF-8 characters,
   and attributed to the enclosing section (`SectionID`, `SectionKind`).
5. **Coverage.** Unknown keys are the canonical categories no cleanly completed classifier covers,
   plus the coverage of every classifier that failed on **any** chunk.
   - A failed classifier with an empty `Covers()` marks every canonical category unknown.
   - A successful classifier with an empty `Covers()` covers nothing.
   - Vendor keys in a namespace a classifier covers are known-absent unless found, or unknown if
     that classifier failed. Querying any other vendor namespace is an evaluation error
     ([classify.md §3.4](classify.md)).

The result's `SignalSet` is **closed-world** (see [classify.md §2.2](classify.md)).

**`ScanResult`** carries:

- `Content`, `Signals`, `Findings`, `AdditionalFindings`, `Errors`;
- `Complete()`, which is true when there are no errors;
- `Dictionary()`;
- `ContentTarget()`, a copy of `Content` annotated with its signals.

`Scanner.Covers()` returns the union of the classifiers' `Covers()`, with tag groups expanded.
Hosts pass it to `classify.WithCoverage` so policies are rejected at compile time when they query
tags the scanner can't prove absent ([classify.md §3.4](classify.md)).

Results are **not redacted**: content and finding spans may include sensitive text.

**`<classify.ScanResult>.complete() -> bool`.** CEL policies over a `ScanResult` can check
`result.complete()`, which is `Complete()`: every classifier scanned every chunk without error.
Signal queries already fail closed on the keys they name; `complete()` is a coarser, whole-scan
check for policies that must not decide on a partial scan at all, including failures on keys the
policy never queries. It applies only to `ScanResult` receivers; sessions have no equivalent.

**Cancellation.** If `ctx` ends, the partial result is returned with `ctx.Err()`, and it is never
`Complete()`.

## 5. Deterministic detectors

| Detector | Signals | Location |
|---|---|---|
| `detect.Secrets` | `privacy:secret-key` (API tokens, private keys, credentials) | [detect/secrets.go](../classify/detect/secrets.go) |
| Script analysis (labels such as dependency and execution features) | Labels, not signals | [detect/script.go](../classify/detect/script.go) |

Host-specific checks, such as `tools/scanner`'s pattern classifier and relative-link inspection,
are recorded as host findings, not as part of `ext/classify`.

**Not yet implemented** (aspirational, for discussion):

- lookalike-domain and dangerous-scheme detection for links;
- prompt-injection checks over MCP tool descriptions and schemas;
- credential and destination checks for `api.Request`;
- provenance checks for `os.Command`.

## 6. Open questions

1. A merging annotation for host-provided signals (today `Annotate` replaces; see
   [classify.md §4](classify.md)).
