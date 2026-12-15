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

// Package classify provides content classification and signal tracking primitives for CEL
// policies.
package classify

import (
	"context"
	"fmt"
	"sort"
	"strings"
	"sync"
	"time"
	"unicode/utf8"

	"cel.dev/cel-go/ext"
)

// Finding is a probabilistic (category, tag) classification with confidence in (0.0, 1.0].
type Finding struct {
	Category    string  `json:"category" cel:"category"`
	Tag         string  `json:"tag" cel:"tag"`
	Key         TagKey  `json:"-" cel:"-"`
	Confidence  float64 `json:"confidence" cel:"confidence"`
	Span        Span    `json:"span" cel:"span"`
	SectionID   string  `json:"section_id,omitempty" cel:"section_id"`
	SectionKind string  `json:"section_kind,omitempty" cel:"section_kind"`
	Detector    string  `json:"detector,omitempty" cel:"detector"`
	Explanation string  `json:"explanation,omitempty" cel:"explanation"`
}

// Name returns the finding's 'category:tag' identifier, or its non-empty part when only one of
// Category or Tag is set.
func (f Finding) Name() string {
	switch {
	case f.Category != "" && f.Tag != "":
		return f.Category + ":" + f.Tag
	case f.Category != "":
		return f.Category
	default:
		return f.Tag
	}
}

// Signal returns the finding as a classify.Signal value.
func (f Finding) Signal() Signal {
	return Signal{
		Name:       f.Name(),
		Category:   f.Category,
		Tag:        f.Tag,
		Confidence: f.Confidence,
	}
}

// Chunk is the unit of text handed to a Classifier.
type Chunk struct {
	Content    *ext.Content
	Dictionary *Dictionary
	SectionID  string // ID of the first section in the chunk
	Kind       string // Kind of the first section in the chunk
	Span       Span   // Global span of Text within Content.Body
	// Text is the chunk's slice of Content.Body with JSON/YAML escape sequences normalized by
	// ext.NormalizeEscapes, so its byte offsets match Content.Body.
	Text string
}

// Classifier produces findings for a chunk. Implementations must be safe for concurrent use.
//
// Covers declares the canonical category or leaf TagKeys that the classifier is authoritative
// for. Any canonical TagKey not covered by a cleanly-completed classifier—or covered by a
// classifier that returned an error, timed out, or panicked—remains in SignalSet.Unknown so
// CEL queries fail closed to Unknown rather than assuming false.
//
// Each returned Finding names its tag with Category and Tag, or with a canonical leaf Key in
// Chunk.Dictionary; any other Key is ignored. It gives its location as
// StartByte/StopByte relative to Chunk.Text. A zero or out-of-range span means the whole chunk.
// All other Span fields, and SectionID/SectionKind, are filled in by the Scanner. Findings whose
// category:tag is not in the Dictionary are reported in ScanResult.AdditionalFindings, and those
// with a reverse-DNS '<vendor>:<label>' name are also recorded in SignalSet under their
// vendor-scoped TagKey; findings with non-positive confidence or no name are dropped.
//
// Error messages are recorded in ScanError.Message truncated but otherwise verbatim, so
// implementations must not echo credentials, request bodies, or content text in errors.
type Classifier interface {
	Name() string
	Covers() []TagKey
	Classify(ctx context.Context, chunk Chunk) ([]Finding, error)
}

// ScanError records a classifier failure for a chunk, so missing coverage can be attributed.
type ScanError struct {
	Classifier string `json:"classifier" cel:"classifier"`
	SectionID  string `json:"section_id,omitempty" cel:"section_id"`
	Span       Span   `json:"span" cel:"span"`
	Message    string `json:"message" cel:"message"`
}

// ScanResult holds the signals, findings, and errors for scanned content.
//
// In CEL policies, ScanResult is exposed as classify.ScanResult, with content typed as
// content.Content (ext.Content) and classification properties accessed via .signal(spec),
// .signals(specs), .labels(), and .complete().
//
// A ScanResult is not redacted: Content holds the full text, and findings and errors refer to
// sensitive ranges of it. Callers are responsible for redacting a result before storing or
// exporting it.
type ScanResult struct {
	Content  *ext.Content `json:"content" cel:"content"`
	Signals  *SignalSet   `json:"signals" cel:"-"`
	Findings []Finding    `json:"findings,omitempty" cel:"findings"`
	Errors   []ScanError  `json:"errors,omitempty" cel:"errors"`

	// AdditionalFindings holds findings whose category:tag is not in the Dictionary. They are
	// re-anchored like other findings, and reverse-DNS '<vendor>:<label>' findings are also
	// recorded in Signals under their vendor-scoped TagKey without matching canonical categories.
	AdditionalFindings []Finding `json:"additional_findings,omitempty" cel:"additional_findings"`

	dict *Dictionary
}

// Complete reports whether every classifier evaluated every chunk successfully. Policies use it
// to fail closed: an incomplete scan must never be treated as "no findings". A nil result is
// never complete.
func (r *ScanResult) Complete() bool { return r != nil && len(r.Errors) == 0 }

// Dictionary returns the Dictionary used during the scan.
func (r *ScanResult) Dictionary() *Dictionary {
	if r == nil || r.dict == nil {
		return DefaultDictionary()
	}
	return r.dict
}

// ContentTarget returns a shallow copy of r.Content annotated with r.Signals.
func (r *ScanResult) ContentTarget() *ext.Content {
	var out ext.Content
	sigs := UnclassifiedSignals()
	if r != nil {
		if r.Content != nil {
			out = *r.Content
		}
		if r.Signals != nil {
			sigs = r.Signals
		}
	}
	out.Annotate(Signals.Value(sigs))
	return &out
}

// SignalSpans returns the structured SignalSpan values attached to the scan result's SignalSet.
func (r *ScanResult) SignalSpans() []SignalSpan {
	if r == nil || r.Signals == nil {
		return nil
	}
	return r.Signals.Spans()
}

// FormattedSpans returns human-readable finding span summaries ("category:tag: 'snippet' [start..stop]")
// for all Findings in the scan result.
func (r *ScanResult) FormattedSpans() []string {
	if r == nil || len(r.Findings) == 0 {
		return nil
	}
	body := ""
	if r.Content != nil {
		body = r.Content.Body
	}
	out := make([]string, 0, len(r.Findings))
	for _, f := range r.Findings {
		snippet := ""
		if f.Span.StartByte >= 0 && int(f.Span.StopByte) <= len(body) && f.Span.StartByte < f.Span.StopByte {
			snippet = body[f.Span.StartByte:f.Span.StopByte]
			if len(snippet) > 48 {
				snippet = strings.ToValidUTF8(snippet[:48], "") + "..."
			}
			snippet = strings.ReplaceAll(snippet, "\n", " ")
		}
		out = append(out, fmt.Sprintf("%s: '%s' [%d..%d]", f.Name(), snippet, f.Span.Start, f.Span.Stop))
	}
	return out
}

// maxErrorMessage bounds ScanError.Message.
const maxErrorMessage = 256

// Scanner chunks Content along its sections and fans chunks out to classifiers.
type Scanner struct {
	classifiers     []Classifier
	dict            *Dictionary
	maxChunkRunes   int
	maxContentBytes int
	concurrency     int
	timeout         time.Duration
}

// Covers returns the union of the keys the configured classifiers cover, with tag groups
// expanded to their members. Pass it to WithCoverage so policies are validated against what the scanner can
// actually prove absent.
func (s *Scanner) Covers() []TagKey {
	var keys []TagKey
	for _, cl := range s.classifiers {
		keys = append(keys, cl.Covers()...)
	}
	return ExpandGroups(keys)
}

// ScannerOption configures a Scanner.
type ScannerOption func(*Scanner)

// ScanDictionary sets the Dictionary used to resolve findings and coverage (default
// DefaultDictionary()). It must match the Dictionary of the Library evaluating the results. A nil
// Dictionary keeps the default.
func ScanDictionary(d *Dictionary) ScannerOption {
	return func(s *Scanner) {
		if d != nil {
			s.dict = d
		}
	}
}

// WithClassifiers adds classifiers to the Scanner. Nil classifiers are ignored.
func WithClassifiers(cs ...Classifier) ScannerOption {
	return func(s *Scanner) {
		for _, c := range cs {
			if c != nil {
				s.classifiers = append(s.classifiers, c)
			}
		}
	}
}

// InputLimiter is implemented by classifiers whose backend rejects inputs above a size, such as
// Model Armor. The Scanner splits content into chunks no larger than the smallest limit among its
// classifiers, so oversized input is chunked rather than skipped by the backend.
type InputLimiter interface {
	// MaxInputBytes returns the largest chunk, in bytes, the classifier accepts (<= 0: no limit).
	MaxInputBytes() int
}

// MaxContentBytes bounds the size of content the Scanner accepts (default 4 MiB). Larger content
// is not sent to any classifier: every classifier records a ScanError saying the content is too
// large, so its covered keys stay unknown and policies over them fail closed. Values < 1 keep
// the default.
func MaxContentBytes(n int) ScannerOption {
	return func(s *Scanner) {
		if n > 0 {
			s.maxContentBytes = n
		}
	}
}

// MaxChunkRunes bounds the size of each chunk (default 4000). Values < 1 keep the default.
func MaxChunkRunes(n int) ScannerOption {
	return func(s *Scanner) {
		if n > 0 {
			s.maxChunkRunes = n
		}
	}
}

// Concurrency bounds the number of in-flight classifier calls (default 4).
func Concurrency(n int) ScannerOption {
	return func(s *Scanner) {
		if n > 0 {
			s.concurrency = n
		}
	}
}

// ClassifierTimeout bounds each classifier call (default 30s). Zero disables the timeout.
func ClassifierTimeout(d time.Duration) ScannerOption {
	return func(s *Scanner) {
		if d >= 0 {
			s.timeout = d
		}
	}
}

// NewScanner returns a Scanner configured by opts.
func NewScanner(opts ...ScannerOption) *Scanner {
	s := &Scanner{
		dict:            DefaultDictionary(),
		maxChunkRunes:   4000,
		maxContentBytes: defaultMaxContentBytes,
		concurrency:     4,
		timeout:         30 * time.Second,
	}
	for _, opt := range opts {
		opt(s)
	}
	return s
}

// Dictionary returns the Dictionary used by the Scanner.
func (s *Scanner) Dictionary() *Dictionary {
	if s == nil || s.dict == nil {
		return DefaultDictionary()
	}
	return s.dict
}

// Scan classifies c along its sections (when c.Sections is empty, c.Body is treated as a single
// text section). Classifier failures, timeouts, and panics become ScanErrors and leave the failed
// classifier's Covers() keys in SignalSet.Unknown so queries over uninspected tags fail closed to
// CEL Unknown while healthy positive hits still short-circuit. A nil c is scanned as empty
// content. The error is non-nil only when ctx ends before the scan completes; the partial result
// is still returned and is not Complete.
func (s *Scanner) Scan(ctx context.Context, c *ext.Content) (*ScanResult, error) {
	var contentCopy ext.Content
	if c != nil {
		contentCopy = c.Clone()
	}
	ix := ext.NewTextIndex(contentCopy.Body)
	type job struct {
		clIdx int
		cl    Classifier
		chunk Chunk
	}
	type outcome struct {
		findings []Finding
		err      error
	}
	var jobs []job
	tooLarge := len(contentCopy.Body) > s.maxContentBytes
	if !tooLarge {
		for _, ch := range s.chunks(&contentCopy, ix) {
			for ci, cl := range s.classifiers {
				jobs = append(jobs, job{ci, cl, ch})
			}
		}
	}
	outcomes := make([]outcome, len(jobs))
	sem := make(chan struct{}, s.concurrency)
	var wg sync.WaitGroup
	for i, j := range jobs {
		wg.Add(1)
		sem <- struct{}{}
		go func() {
			defer func() { <-sem; wg.Done() }()
			outcomes[i].findings, outcomes[i].err = s.classify(ctx, j.cl, j.chunk)
		}()
	}
	wg.Wait()

	dict := s.Dictionary()
	b := NewSignalBuilder()
	res := &ScanResult{Content: &contentCopy, dict: dict}
	errored := make([]bool, len(s.classifiers))
	if tooLarge {
		sp, _ := ix.SpanFromBytes(0, len(contentCopy.Body))
		for ci, cl := range s.classifiers {
			errored[ci] = true
			res.Errors = append(res.Errors, ScanError{Classifier: cl.Name(), Span: sp,
				Message: fmt.Sprintf("content is too large to scan: %d bytes exceeds the %d-byte limit",
					len(contentCopy.Body), s.maxContentBytes)})
		}
	}
	for i, o := range outcomes {
		j := jobs[i]
		if o.err != nil {
			errored[j.clIdx] = true
			msg := o.err.Error()
			if len(msg) > maxErrorMessage {
				msg = strings.ToValidUTF8(msg[:maxErrorMessage], "") + "..."
			}
			res.Errors = append(res.Errors, ScanError{Classifier: j.cl.Name(), SectionID: j.chunk.SectionID,
				Span: j.chunk.Span, Message: msg})
			continue
		}
		for _, f := range o.findings {
			switch f, known, ok := s.anchor(&contentCopy, ix, dict, j.cl, j.chunk, f); {
			case ok && known:
				b.Add(f.Key, f.Confidence)
				b.AddSpan(SignalSpan{
					Signal:     f.Name(),
					Confidence: f.Confidence,
					SectionID:  f.SectionID,
					Span:       f.Span,
					Source:     j.cl.Name(),
					Key:        f.Key,
				})
				res.Findings = append(res.Findings, f)
			case ok:
				if f.Key.IsLeaf() {
					b.AddNamed(f.Key, f.Name(), f.Confidence)
					b.AddSpan(SignalSpan{
						Signal:     f.Name(),
						Confidence: f.Confidence,
						SectionID:  f.SectionID,
						Span:       f.Span,
						Source:     j.cl.Name(),
						Key:        f.Key,
					})
				}
				res.AdditionalFindings = append(res.AdditionalFindings, f)
			}
		}
	}

	// Compute coverage and conservative unknown clearing:
	// a canonical TagKey is cleared from unknown only when at least one classifier covers it
	// AND every invoked classifier covering it completed cleanly.
	var cleanlyCovered, failedCovered []TagKey
	for ci, cl := range s.classifiers {
		cov := cl.Covers()
		if errored[ci] {
			if len(cov) == 0 {
				failedCovered = append(failedCovered, dict.AllCategoryKeys()...)
			} else {
				failedCovered = append(failedCovered, cov...)
			}
			continue
		}
		cleanlyCovered = append(cleanlyCovered, cov...)
	}
	unknown := UnionTagKeys(dict.UncoveredKeys(cleanlyCovered), failedCovered)
	b.AddUnknown(unknown...)

	res.Signals = b.Build().withVendorCoverage(s.Covers())
	return res, ctx.Err()
}

// classify runs one classifier call with a timeout, converting panics into errors.
func (s *Scanner) classify(ctx context.Context, cl Classifier, ch Chunk) (fs []Finding, err error) {
	defer func() {
		if r := recover(); r != nil {
			fs, err = nil, fmt.Errorf("classifier panic: %v", r)
		}
	}()
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if s.timeout > 0 {
		var cancel context.CancelFunc
		ctx, cancel = context.WithTimeout(ctx, s.timeout)
		defer cancel()
	}
	return cl.Classify(ctx, ch)
}

// anchor resolves a finding's tag and maps its chunk-relative byte span onto Content.Body. It
// reports whether the tag is in the canonical Dictionary, and whether the finding should be kept.
func (s *Scanner) anchor(c *ext.Content, ix *ext.TextIndex, dict *Dictionary, cl Classifier, ch Chunk, f Finding) (_ Finding, known, ok bool) {
	// Category and Tag name the finding. A finding named only by Key must resolve to a valid
	// canonical leaf tag in dict; any other Key is discarded.
	if f.Category == "" && f.Tag == "" && f.Key.IsLeaf() {
		if cat, tag, found := dict.Split(f.Key); found {
			f.Category, f.Tag = cat, tag
		}
	}
	if key, err := dict.Tag(f.Category, f.Tag); err == nil {
		if key.IsGroup() {
			// Findings name leaf tags; a tag group such as privacy:government-id is not a finding.
			return f, false, false
		}
		f.Key, known = key, true
	} else if IsReverseDNS(f.Category) && ValidateName(f.Tag) == nil {
		f.Key, known = VendorTagKey(f.Category, f.Tag), false
	} else {
		f.Key, known = 0, false
	}
	f.Confidence = ClampConfidence(f.Confidence)
	if f.Confidence == 0.0 || (!known && f.Category == "" && f.Tag == "") {
		return f, known, false
	}
	start, stop := int(f.Span.StartByte), int(f.Span.StopByte)
	if start < 0 || start >= stop || stop > len(ch.Text) {
		start, stop = 0, len(ch.Text)
	}
	start, stop = int(ch.Span.StartByte)+start, int(ch.Span.StartByte)+stop
	for start > 0 && !utf8.RuneStart(c.Body[start]) {
		start--
	}
	for stop < len(c.Body) && !utf8.RuneStart(c.Body[stop]) {
		stop++
	}
	f.Span, _ = ix.SpanFromBytes(start, stop)
	secs := c.Sections
	if i := sort.Search(len(secs), func(i int) bool { return secs[i].Span.StopByte > int64(start) }); i < len(secs) {
		f.SectionID, f.SectionKind = secs[i].ID, secs[i].Kind
	} else if ch.SectionID != "" {
		f.SectionID, f.SectionKind = ch.SectionID, ch.Kind
	}
	if f.Detector == "" {
		f.Detector = cl.Name()
	}
	return f, known, true
}

// defaultMaxContentBytes is the default MaxContentBytes limit.
const defaultMaxContentBytes = 4 << 20

// maxInputBytes returns the smallest positive InputLimiter limit among the classifiers, or 0.
func (s *Scanner) maxInputBytes() int {
	limit := 0
	for _, cl := range s.classifiers {
		if l, ok := cl.(InputLimiter); ok {
			if n := l.MaxInputBytes(); n > 0 && (limit == 0 || n < limit) {
				limit = n
			}
		}
	}
	return limit
}

// chunks groups consecutive contiguous non-code sections up to maxChunkRunes; each code block
// or non-contiguous structured section is its own chunk, oversized sections are split
// (preferably at a newline), and blank chunks are skipped.
func (s *Scanner) chunks(c *ext.Content, ix *ext.TextIndex) []Chunk {
	dict := s.Dictionary()
	secs := c.Sections
	if len(secs) == 0 && strings.TrimSpace(c.Body) != "" {
		sp, _ := ix.SpanFromBytes(0, len(c.Body))
		secs = []ext.Section{{ID: "text_1", Kind: ext.SectionText, Span: sp}}
	}
	var out []Chunk
	maxBytes := s.maxInputBytes()
	emit := func(start, stop int, sec ext.Section) {
		for start < stop {
			bodySlice := ext.NormalizeEscapes(c.Body[start:stop])
			end, n := 0, 0
			for end < len(bodySlice) && n < s.maxChunkRunes {
				_, size := utf8.DecodeRuneInString(bodySlice[end:])
				if maxBytes > 0 && n > 0 && end+size > maxBytes {
					break
				}
				end, n = end+size, n+1
			}
			if nl := strings.LastIndexByte(bodySlice[:end], '\n'); end < len(bodySlice) && nl > 0 {
				end = nl + 1
			}
			if text := bodySlice[:end]; strings.TrimSpace(text) != "" {
				sp, _ := ix.SpanFromBytes(start, start+end)
				out = append(out, Chunk{Content: c, Dictionary: dict, SectionID: sec.ID, Kind: sec.Kind, Span: sp, Text: text})
			}
			start += end
		}
	}
	var first ext.Section
	start, stop, runes := 0, 0, 0
	flush := func() {
		emit(start, stop, first)
		start, runes = stop, 0
	}
	for _, sec := range secs {
		n := int(sec.Span.Len())
		if sec.Kind == ext.SectionCodeBlock || (runes > 0 && (sec.Span.StartByte != int64(stop) || runes+n > s.maxChunkRunes)) {
			flush()
		}
		if runes == 0 {
			first, start = sec, int(sec.Span.StartByte)
		}
		stop, runes = int(sec.Span.StopByte), runes+n
		if sec.Kind == ext.SectionCodeBlock {
			flush()
		}
	}
	flush()
	return out
}
