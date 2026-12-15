// Copyright 2026 Google LLC
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//      http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

package classify

// On-demand classification.
//
// A Session classifies content only when a policy asks about it, and never runs the same
// classifier on the same content twice. It follows the DataLoader pattern:
//
//   - Evaluation requests instead of classifying. A signal query whose answer is not yet known
//     evaluates to a CEL Unknown carrying Need requests (cel.UnknownRequest) for the content and
//     signal keys it needed, labeled with the id of the call that made them.
//   - One batch per pass. The classify library registers a cel.UnknownHandler for NeedKind on
//     every program. ConcurrentEval gives it every Need from an evaluation pass at once; it asks
//     the Session that annotated each value to run only the classifiers that cover the requested
//     keys, and the program evaluates again, reading the new results from the Session. The end
//     of a pass is the batch window, so no timers or latches are involved.
//   - Results are cached by content. Facts are keyed by ContentID (a hash of the classified text)
//     and classifier, so identical text in different targets, call sites, evaluations, or
//     policies is classified once. Concurrent requests for the same (content, classifier) share
//     a single run.

import (
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"slices"
	"strings"
	"sync"
	"sync/atomic"

	"cel.dev/cel-go/cel"
	"cel.dev/cel-go/common/types"
	"cel.dev/cel-go/common/types/ref"
	"cel.dev/cel-go/ext"
)

// ContentID identifies classifiable text by the SHA-256 hash of its body.
type ContentID [32]byte

// ContentIDOf returns the ContentID of text.
func ContentIDOf(text string) ContentID {
	return sha256.Sum256([]byte(text))
}

// Classifiable is the annotation that makes a CEL value classifiable on demand by a Session. It
// names the content to classify, which may be the value itself (a document) or the document a
// value was extracted from (a tool or agent card).
type Classifiable struct {
	ID      ContentID
	content *ext.Content
	session *Session
}

// NeedKind is the kind of Need requests.
const NeedKind cel.UnknownKind = "cel.lib.ext.classify.need"

// Need is a request to classify one signal key (a category or leaf TagKey) of one piece of
// content. Signal queries return unknowns carrying Needs when they depend on signals that have not
// been classified yet; a Session resolves them.
type Need struct {
	content *Classifiable
	key     TagKey
}

// Kind implements cel.UnknownRequest.
func (n Need) Kind() cel.UnknownKind { return NeedKind }

// Key implements cel.UnknownRequest.
func (n Need) Key() any { return needKey{session: n.content.session, id: n.content.ID, key: n.key} }

// ContentID returns the ID of the content to classify.
func (n Need) ContentID() ContentID { return n.content.ID }

// SignalKey returns the signal key (a category or leaf TagKey) that is needed.
func (n Need) SignalKey() TagKey { return n.key }

type needKey struct {
	session *Session
	id      ContentID
	key     TagKey
}

// classifiableOf returns the Classifiable annotation of a CEL target, if any.
func classifiableOf(target ref.Val) *Classifiable {
	c, _ := classifiableKey.Get(target)
	return c
}

// needsUnknown returns an unknown carrying a Need per key, or nil when source is nil.
func needsUnknown(source *Classifiable, keys []TagKey) *types.Unknown {
	if source == nil || len(keys) == 0 {
		return nil
	}
	reqs := make([]types.UnknownRequest, len(keys))
	for i, k := range keys {
		reqs[i] = Need{content: source, key: k}
	}
	return types.NewUnknownRequest(0, reqs...)
}

// mergeNeeds merges needs, if any, into the unknown value v.
func mergeNeeds(v ref.Val, needs *types.Unknown) ref.Val {
	unk, ok := v.(*types.Unknown)
	if !ok || needs == nil {
		return v
	}
	return types.MergeUnknowns(unk, needs)
}

// withNeeds adds Needs for the keys left unresolved by res to the result value v.
func withNeeds(dict *Dictionary, m *SignalMatch, res Result, v ref.Val) ref.Val {
	if m == nil || m.source == nil || !res.IsUnknown() {
		return v
	}
	keys := res.Unknown
	if res.AllUnknown || len(keys) == 0 {
		keys = m.Targets()
		if keys == nil {
			keys = dict.AllCategoryKeys()
		}
	}
	return mergeNeeds(v, needsUnknown(m.source, keys))
}

// classifierFacts records one classifier's completed or failed run on one piece of content.
// Per tag, a completed run is a definite confidence interval: [c, c] for a finding at
// confidence c, or [0, 0] for a covered tag with no finding. A failed or unrun classifier leaves
// its covered tags at [0, 1] (unknown).
type classifierFacts struct {
	done       bool
	signals    *SignalSet // the classifier's findings, spans, and vendor names
	findings   []Finding  // canonical findings, for reporting
	additional []Finding  // findings outside the Dictionary, for reporting
	errors     []ScanError
	// external marks findings recorded by the host (Session.Record) rather than produced by one
	// of the session's classifiers. They contribute findings but resolve no coverage.
	external bool
}

// SessionOption configures a Session.
type SessionOption func(*Session)

// MaxContents bounds the number of distinct contents whose facts a Session retains
// (default 1024). The oldest content is evicted first.
func MaxContents(n int) SessionOption {
	return func(s *Session) {
		if n > 0 {
			s.maxContents = n
		}
	}
}

// Session classifies content on demand for CEL evaluations and caches the results. A Session is
// safe for concurrent use. Scope a Session to a single tenant: shared results reveal whether
// content has been classified before.
type Session struct {
	scanner     *Scanner
	maxContents int

	mu       sync.Mutex
	facts    map[ContentID]map[string]*classifierFacts
	order    []ContentID
	inflight map[flightKey]*flight
}

type flightKey struct {
	id         ContentID
	classifier string
}

type flight struct {
	done chan struct{}
}

// NewSession returns a Session that classifies content with scanner's classifiers.
func NewSession(scanner *Scanner, opts ...SessionOption) *Session {
	if scanner == nil {
		scanner = NewScanner()
	}
	s := &Session{
		scanner:     scanner,
		maxContents: 1024,
		facts:       map[ContentID]map[string]*classifierFacts{},
		inflight:    map[flightKey]*flight{},
	}
	for _, opt := range opts {
		if opt != nil {
			opt(s)
		}
	}
	return s
}

// Annotate attaches an on-demand Session handle to target so that signal queries against target
// classify content on demand. Pass the content of the document a target was extracted from (such
// as the body of the manifest an MCP tool came from); when content is nil, a target that is
// itself an *ext.Content or *ext.MarkdownContent is classified directly, and any other target as
// empty content. Shallow-copy target first if it is shared.
//
// Signals the target declares itself (the 'signals' field of Markdown frontmatter) are recorded
// for content as present signals, as by Record, so every target classified from the same content
// sees them; they never resolve coverage, and 'unknown' declarations are ignored. A declaration
// that does not resolve against the Scanner's Dictionary is an error so that callers fail
// closed. Labels the target declares are read by <T>.labels() directly; attach host labels via
// target.Annotate(classify.Labels.Value(...)).
func (s *Session) Annotate(target interface{ Annotate(...ext.AnnotationEntry) }, content *ext.Content) error {
	declared, err := declaredSignals(s.scanner.Dictionary(), target)
	if err != nil {
		return err
	}
	if content == nil {
		content = contentOf(target)
	}
	c := &Classifiable{ID: ContentIDOf(content.Body), content: content, session: s}
	if declared != nil {
		s.Record(c.ID, DeclaredSource, declared)
	}
	target.Annotate(classifiableKey.Value(c))
	return nil
}

// contentOf returns the content of a target that is itself classifiable text.
func contentOf(target any) *ext.Content {
	if rv, ok := target.(ref.Val); ok {
		target = rv.Value()
	}
	switch v := target.(type) {
	case *ext.Content:
		if v != nil {
			return v
		}
	case *ext.MarkdownContent:
		if v != nil {
			return &v.Content
		}
	}
	return &ext.Content{}
}

// Signals returns the SignalSet known so far for content id: findings from completed
// classifiers, with signals not covered by a completed classifier reported as unknown.
func (s *Session) Signals(id ContentID) *SignalSet {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.signalsLocked(id)
}

func (s *Session) signalsLocked(id ContentID) *SignalSet {
	b := NewSignalBuilder()
	var resolved, unresolved []TagKey
	facts := s.facts[id]
	for _, cl := range s.scanner.classifiers {
		f := facts[classifierID(cl)]
		if f == nil || !f.done {
			unresolved = append(unresolved, cl.Covers()...)
			continue
		}
		resolved = append(resolved, cl.Covers()...)
		for _, e := range f.signals.Present() {
			if name, ok := f.signals.Name(e.Key); ok {
				b.AddNamed(e.Key, name, e.Confidence)
			} else {
				b.Add(e.Key, e.Confidence)
			}
		}
		b.AddSpan(f.signals.Spans()...)
	}
	for _, f := range facts {
		if !f.external {
			continue
		}
		for _, e := range f.signals.Present() {
			if name, ok := f.signals.Name(e.Key); ok {
				b.AddNamed(e.Key, name, e.Confidence)
			} else {
				b.Add(e.Key, e.Confidence)
			}
		}
		b.AddSpan(f.signals.Spans()...)
	}
	b.AddUnknown(unresolved...)
	out := b.Build()
	out.allUnknown = true
	out.resolved = ExpandGroups(resolved)
	return out.withVendorCoverage(s.scanner.Covers())
}

// EvalResult reports the outcome of Session.Evaluate.
type EvalResult struct {
	Value   ref.Val
	Details *cel.EvalDetails
	// Rounds is the number of evaluation passes performed.
	Rounds int
	// Classified counts classifier runs started by this call (cached results are not counted).
	Classified int
}

// Evaluate evaluates prg (built from an environment with the classify Library) with
// prg.ConcurrentEval, classifying on demand: values annotated by Session.Annotate read the
// signals the Session knows, and the Library's handler asks the Session to classify what a pass
// still needs. Evaluation ends when the result no longer depends on unclassified signals, when no
// classifier can make progress, or when ctx ends. A result that still depends on unclassified
// signals is CEL Unknown, so callers fail closed.
func (s *Session) Evaluate(ctx context.Context, prg cel.Program, vars any) (*EvalResult, error) {
	stats := &callStats{}
	res := <-prg.ConcurrentEval(context.WithValue(ctx, callStatsKey{}, stats), vars)
	return &EvalResult{
		Value:      res.Val,
		Details:    res.EvalDetails,
		Rounds:     int(stats.passes.Load()) + 1,
		Classified: int(stats.classified.Load()),
	}, res.Err
}

type callStatsKey struct{}

type callStats struct {
	passes     atomic.Int64
	classified atomic.Int64
}

// needHandler is the cel.UnknownHandler for NeedKind that the classify Library registers on
// every program. It is stateless: each Need points at the Session that annotated its value, and
// the handler asks each Session to classify its needs.
type needHandler struct{}

// Kind implements cel.UnknownHandler.
func (needHandler) Kind() cel.UnknownKind { return NeedKind }

// Resolve implements cel.UnknownHandler.
func (needHandler) Resolve(ctx context.Context, reqs []cel.UnknownRequest) (bool, error) {
	bySession := map[*Session]map[ContentID]*pendingNeed{}
	var order []*Session
	for _, r := range reqs {
		n, ok := r.(Need)
		if !ok || n.content == nil || n.content.session == nil {
			continue
		}
		s := n.content.session
		needs := bySession[s]
		if needs == nil {
			needs = map[ContentID]*pendingNeed{}
			bySession[s] = needs
			order = append(order, s)
		}
		p := needs[n.content.ID]
		if p == nil {
			p = &pendingNeed{content: n.content.content}
			needs[n.content.ID] = p
		}
		p.keys = UnionTagKeys(p.keys, []TagKey{n.key})
	}
	stats, _ := ctx.Value(callStatsKey{}).(*callStats)
	if stats != nil {
		stats.passes.Add(1)
	}
	progress := false
	var errs []error
	for _, s := range order {
		ran, waited, err := s.resolve(ctx, bySession[s])
		if stats != nil {
			stats.classified.Add(int64(ran))
		}
		progress = progress || ran+waited > 0
		if err != nil {
			errs = append(errs, err)
		}
	}
	return progress, errors.Join(errs...)
}

type pendingNeed struct {
	content *ext.Content
	keys    []TagKey
}

// Prefetch classifies content ahead of evaluation with every classifier that covers keys (every
// classifier when no keys are given) and has not yet run on it, so later evaluations read the
// cached results. It returns the number of classifier runs started.
func (s *Session) Prefetch(ctx context.Context, content *ext.Content, keys ...TagKey) (int, error) {
	if content == nil {
		content = &ext.Content{}
	}
	if len(keys) == 0 {
		for _, cl := range s.scanner.classifiers {
			keys = append(keys, cl.Covers()...)
		}
	}
	ran, _, err := s.resolve(ctx, map[ContentID]*pendingNeed{
		ContentIDOf(content.Body): {content: content, keys: ExpandGroups(keys)},
	})
	return ran, err
}

// Record stores findings that the host produced for content id outside the session's classifiers
// (for example, structural checks of linked files) under source. Recorded findings are present
// signals for policies; they do not resolve coverage, so signals that no completed classifier
// covers remain unknown. Recording again under the same source replaces the earlier findings.
//
// For audit, every recorded signal is attributed to source: spans without a Source get it, a
// span is added for each finding without one, and Results reports the findings with source as
// their Detector.
func (s *Session) Record(id ContentID, source string, findings *SignalSet) {
	if findings == nil {
		return
	}
	signals, reported := attribute(s.scanner.Dictionary(), source, findings)
	s.mu.Lock()
	defer s.mu.Unlock()
	s.storeLocked(id, "external:"+source, &classifierFacts{done: true, external: true, signals: signals, findings: reported})
}

// attribute returns a copy of set whose spans all name a source (source when unset), with a span
// for every finding that had none, plus the findings as Findings detected by source.
func attribute(dict *Dictionary, source string, set *SignalSet) (*SignalSet, []Finding) {
	out := set.clone()
	spanned := map[TagKey]bool{}
	for i := range out.spans {
		if out.spans[i].Source == "" {
			out.spans[i].Source = source
		}
		spanned[out.spans[i].Key] = true
	}
	var findings []Finding
	for _, e := range out.present {
		name := dict.FormatKey(e.Key, set)
		if !spanned[e.Key] {
			out.spans = append(out.spans, SignalSpan{Signal: name, Confidence: e.Confidence, Source: source, Key: e.Key})
		}
		cat, tag, _ := strings.Cut(name, ":")
		findings = append(findings, Finding{Category: cat, Tag: tag, Key: e.Key, Confidence: e.Confidence, Detector: source})
	}
	return out, findings
}

// Results returns the findings, findings outside the Dictionary, and errors recorded by the
// classifiers that ran on content id, in classifier order, followed by host findings (from
// Record and declared signals) in source order. Each finding's Detector names its source.
func (s *Session) Results(id ContentID) (findings, additional []Finding, errs []ScanError) {
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, cl := range s.scanner.classifiers {
		f := s.facts[id][classifierID(cl)]
		if f == nil {
			continue
		}
		findings = append(findings, f.findings...)
		additional = append(additional, f.additional...)
		errs = append(errs, f.errors...)
	}
	var sources []string
	for key, f := range s.facts[id] {
		if f.external {
			sources = append(sources, key)
		}
	}
	slices.Sort(sources)
	for _, key := range sources {
		findings = append(findings, s.facts[id][key].findings...)
	}
	return findings, additional, errs
}

// resolve runs, for each needed content, every not-yet-run classifier whose coverage overlaps the
// needed keys. It returns the number of classifier runs it started and the number of runs by
// other callers it waited for.
func (s *Session) resolve(ctx context.Context, needs map[ContentID]*pendingNeed) (int, int, error) {
	type job struct {
		id      ContentID
		content *ext.Content
		cl      Classifier
		f       *flight
	}
	var jobs []job
	var waits []*flight
	s.mu.Lock()
	for id, n := range needs {
		for _, cl := range s.coveringLocked(n.keys) {
			key := flightKey{id: id, classifier: classifierID(cl)}
			if f := s.facts[id][key.classifier]; f != nil {
				continue // completed or failed: not retried within the session
			}
			if f, ok := s.inflight[key]; ok {
				waits = append(waits, f)
				continue
			}
			f := &flight{done: make(chan struct{})}
			s.inflight[key] = f
			jobs = append(jobs, job{id: id, content: n.content, cl: cl, f: f})
		}
	}
	s.mu.Unlock()

	var wg sync.WaitGroup
	for _, j := range jobs {
		wg.Add(1)
		go func(j job) {
			defer wg.Done()
			defer close(j.f.done)
			sub := *s.scanner
			sub.classifiers = []Classifier{j.cl}
			r, err := sub.Scan(ctx, j.content)
			facts := &classifierFacts{done: err == nil && r.Complete()}
			if r != nil {
				facts.signals = r.Signals
				facts.findings, facts.additional, facts.errors = r.Findings, r.AdditionalFindings, r.Errors
			}
			if facts.signals == nil {
				facts.signals = NewSignalSet()
			}
			s.mu.Lock()
			defer s.mu.Unlock()
			key := flightKey{id: j.id, classifier: classifierID(j.cl)}
			delete(s.inflight, key)
			if ctx.Err() != nil {
				return // cancelled runs are not recorded, so a later call can retry
			}
			s.storeLocked(j.id, key.classifier, facts)
		}(j)
	}
	wg.Wait()
	for _, f := range waits {
		select {
		case <-f.done:
		case <-ctx.Done():
			return len(jobs), len(waits), ctx.Err()
		}
	}
	return len(jobs), len(waits), ctx.Err()
}

// coveringLocked returns the scanner's classifiers whose coverage overlaps any of keys.
func (s *Session) coveringLocked(keys []TagKey) []Classifier {
	var out []Classifier
	for _, cl := range s.scanner.classifiers {
		for _, c := range cl.Covers() {
			if overlapsAny(keys, c) {
				out = append(out, cl)
				break
			}
		}
	}
	return out
}

func overlapsAny(keys []TagKey, k TagKey) bool {
	for _, q := range keys {
		if q.Overlaps(k) {
			return true
		}
	}
	return false
}

func (s *Session) storeLocked(id ContentID, classifier string, f *classifierFacts) {
	m := s.facts[id]
	if m == nil {
		for len(s.order) >= s.maxContents {
			delete(s.facts, s.order[0])
			s.order = s.order[1:]
		}
		m = map[string]*classifierFacts{}
		s.facts[id] = m
		s.order = append(s.order, id)
	}
	m[classifier] = f
}

// classifierID identifies a classifier and its version for caching. Classifiers may implement
// interface{ Version() string } so that a model or rules change never serves stale results.
func classifierID(cl Classifier) string {
	if v, ok := cl.(interface{ Version() string }); ok {
		return fmt.Sprintf("%s@%s", cl.Name(), v.Version())
	}
	return cl.Name()
}
