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

import (
	"cmp"
	"fmt"
	"maps"
	"math"
	"slices"
)

// ClampConfidence normalizes a floating-point confidence into [0.0, 1.0]:
// NaN and values <= 0.0 return 0.0 (absent), and values >= 1.0 clamp to 1.0.
func ClampConfidence(x float64) float64 {
	if math.IsNaN(x) || x <= 0.0 {
		return 0.0
	}
	if x >= 1.0 {
		return 1.0
	}
	return x
}

// ValidateThreshold validates a confidence threshold in [0.0, 1.0].
// NaN, infinity, and values outside [0.0, 1.0] return an error.
func ValidateThreshold(x float64) (float64, error) {
	if math.IsNaN(x) || math.IsInf(x, 0) || x < 0.0 || x > 1.0 {
		return 0, fmt.Errorf("confidence threshold %v must be in [0.0, 1.0]", x)
	}
	return x, nil
}

// SignalEntry pairs a leaf TagKey with its confidence score in (0.0, 1.0].
type SignalEntry struct {
	Key        TagKey  // Leaf TagKey (category_id != 0, tag_id != 0)
	Confidence float64 // (0.0, 1.0]
}

// Result is the three-valued outcome of a boolean SignalSet / SignalMatch terminal.
// When Unknown is non-empty or AllUnknown is true, the predicate could not be decided due to
// unclassified or incomplete TagKeys and evaluates to CEL Unknown carrying those keys.
type Result struct {
	Value      bool
	Unknown    []TagKey
	AllUnknown bool
}

// IsUnknown reports whether the result is indeterminate due to unresolved unknown TagKeys.
func (r Result) IsUnknown() bool {
	return r.AllUnknown || len(r.Unknown) > 0
}

// SignalSet is an immutable set of observed classification findings (sorted []SignalEntry)
// paired with any unclassified or incomplete TagKeys (sorted, normalized []TagKey) and
// SignalSet is an immutable classification state holding active findings, unknown TagKeys, and
// optional source SignalSpans. Attach it to target structs via target.Annotate(Signals.Value(s)).
type SignalSet struct {
	present    []SignalEntry     // Sorted by Key; each entry has Key.IsLeaf() && Confidence > 0.0
	unknown    []TagKey          // Sorted, normalized TagKeys; tag_id == 0 means entire category unknown
	allUnknown bool              // True when keys are unknown unless covered by resolved
	resolved   []TagKey          // With allUnknown: sorted keys whose classification is complete
	spans      []SignalSpan      // Optional source spans for UI / audit reporting
	names      map[TagKey]string // Optional reverse names for vendor-scoped TagKeys
	// vendorStrict, when true, limits vendor-scoped queries to the vendor namespaces and labels in
	// vendorCovered, the vendor coverage of the classifiers that produced s. Queries outside it are
	// evaluation errors rather than known-absent results.
	vendorStrict  bool
	vendorCovered []TagKey
}

var unclassifiedSignalSet = &SignalSet{allUnknown: true}

// NewSignalSet returns a definitively empty SignalSet with no active findings and no unknown keys
// (representing a completed scan that found nothing). Use UnclassifiedSignals when signals have
// not been computed yet.
func NewSignalSet() *SignalSet {
	return &SignalSet{}
}

// UnclassifiedSignals returns an immutable SignalSet indicating that signals have not been
// computed yet. Any single-signal lookup or non-vacuous set query against it evaluates to CEL
// Unknown carrying the exact queried TagKey(s) (or the root signals trail when unfiltered).
func UnclassifiedSignals() *SignalSet {
	return unclassifiedSignalSet
}

// NewUnknownSignalSet returns a SignalSet marking the given category or leaf TagKeys as not
// computed yet, with no active findings.
func NewUnknownSignalSet(keys ...TagKey) *SignalSet {
	return &SignalSet{unknown: ExpandGroups(keys)}
}

// isUnknownKey reports whether k is not yet classified in s: either k overlaps an explicit unknown
// key, or s defaults to unknown (allUnknown) and k is not covered by a resolved key.
func (s *SignalSet) isUnknownKey(k TagKey) bool {
	if s == nil {
		return false
	}
	if s.allUnknown && !coveredBy(s.resolved, k) {
		return true
	}
	return TagKeysOverlap(s.unknown, k)
}

// coveredBy reports whether k is fully covered by the sorted keys: k itself or, for a leaf, its
// category key is present.
func coveredBy(sorted []TagKey, k TagKey) bool {
	if len(sorted) == 0 || k.IsZero() {
		return false
	}
	if _, ok := slices.BinarySearch(sorted, k); ok {
		return true
	}
	if k.IsLeaf() {
		_, ok := slices.BinarySearch(sorted, k.CategoryKey())
		return ok
	}
	return false
}

// IsUnclassified reports whether s represents an uncomputed SignalSet (nil or UnclassifiedSignals).
func (s *SignalSet) IsUnclassified() bool {
	return s == nil || (s.allUnknown && len(s.resolved) == 0)
}

// Present returns a copy of the sorted active SignalEntries.
func (s *SignalSet) Present() []SignalEntry {
	if s == nil || len(s.present) == 0 {
		return nil
	}
	return slices.Clone(s.present)
}

// Unknown returns a copy of the sorted, normalized unknown TagKeys.
func (s *SignalSet) Unknown() []TagKey {
	if s == nil || len(s.unknown) == 0 {
		return nil
	}
	return slices.Clone(s.unknown)
}

// Spans returns a copy of all recorded SignalSpans.
func (s *SignalSet) Spans() []SignalSpan {
	if s == nil || len(s.spans) == 0 {
		return nil
	}
	return slices.Clone(s.spans)
}

// Name returns the recorded string name for a vendor-scoped TagKey, if present.
func (s *SignalSet) Name(k TagKey) (string, bool) {
	if s == nil || s.names == nil {
		return "", false
	}
	name, ok := s.names[k]
	return name, ok
}

// Lookup performs a single-signal lookup for a leaf TagKey:
//   - unknown == true when leaf overlaps any key in s.unknown (even if also in s.present,
//     since a partial scan cannot certify the final confidence value);
//   - found == true with entry when leaf is in s.present and not overlapping s.unknown;
//   - found == false, unknown == false when definitively absent.
func (s *SignalSet) Lookup(leaf TagKey) (entry SignalEntry, found bool, unknown bool) {
	if s == nil || !leaf.IsLeaf() {
		return SignalEntry{}, false, false
	}
	idx, present := s.findPresent(leaf)
	// A present entry at the maximum confidence is definitive: max-merging further findings
	// cannot change it, even if classifiers covering leaf have not run.
	if present && s.present[idx].Confidence >= 1.0 {
		return s.present[idx], true, false
	}
	if s.isUnknownKey(leaf) {
		return SignalEntry{}, false, true
	}
	if present {
		return s.present[idx], true, false
	}
	return SignalEntry{}, false, false
}

func (s *SignalSet) findPresent(leaf TagKey) (int, bool) {
	if s == nil || len(s.present) == 0 {
		return 0, false
	}
	return slices.BinarySearchFunc(s.present, leaf, func(e SignalEntry, target TagKey) int {
		return cmp.Compare(e.Key, target)
	})
}

// With returns the union of s and o: present entries are max-merged by TagKey, unknown keys
// are unioned and normalized, spans are concatenated, and vendor names are merged.
func (s *SignalSet) With(o *SignalSet) *SignalSet {
	if s == nil && o == nil {
		return NewSignalSet()
	}
	if s == nil {
		return o.clone()
	}
	if o == nil {
		return s.clone()
	}
	b := NewSignalBuilder()
	for _, e := range s.present {
		b.Add(e.Key, e.Confidence)
	}
	for _, e := range o.present {
		b.Add(e.Key, e.Confidence)
	}
	b.AddUnknown(s.unknown...)
	b.AddUnknown(o.unknown...)
	b.AddSpan(s.spans...)
	b.AddSpan(o.spans...)
	for k, n := range s.names {
		b.recordName(k, n)
	}
	for k, n := range o.names {
		b.recordName(k, n)
	}
	out := b.Build()
	out.allUnknown = s.allUnknown || o.allUnknown
	// A vendor key is covered only if every strict set covers it.
	switch {
	case s.vendorStrict && o.vendorStrict:
		out.vendorStrict, out.vendorCovered = true, intersectCovered(s.vendorCovered, o.vendorCovered)
	case s.vendorStrict:
		out.vendorStrict, out.vendorCovered = true, slices.Clone(s.vendorCovered)
	case o.vendorStrict:
		out.vendorStrict, out.vendorCovered = true, slices.Clone(o.vendorCovered)
	}
	switch {
	case s.allUnknown && o.allUnknown:
		// A key is resolved only if it is resolved in both sets.
		out.resolved = intersectCovered(s.resolved, o.resolved)
	case s.allUnknown:
		out.resolved = slices.Clone(s.resolved)
	case o.allUnknown:
		out.resolved = slices.Clone(o.resolved)
	}
	return out
}

// intersectCovered returns the keys of a that are covered by b, and of b that are covered by a.
func intersectCovered(a, b []TagKey) []TagKey {
	var out []TagKey
	for _, k := range a {
		if coveredBy(b, k) {
			out = append(out, k)
		}
	}
	for _, k := range b {
		if coveredBy(a, k) {
			out = append(out, k)
		}
	}
	return NormalizeTagKeys(out)
}

// WithUnknown returns a copy of s with keys unioned into its unknown set.
func (s *SignalSet) WithUnknown(keys ...TagKey) *SignalSet {
	out := s.clone()
	out.unknown = UnionTagKeys(out.unknown, keys)
	return out
}

func (s *SignalSet) clone() *SignalSet {
	if s == nil {
		return NewSignalSet()
	}
	return &SignalSet{
		present:    slices.Clone(s.present),
		unknown:    slices.Clone(s.unknown),
		allUnknown: s.allUnknown,
		resolved:   slices.Clone(s.resolved),
		spans:      slices.Clone(s.spans),
		names:      maps.Clone(s.names),

		vendorStrict:  s.vendorStrict,
		vendorCovered: slices.Clone(s.vendorCovered),
	}
}

// withVendorCoverage marks s as produced by classifiers whose vendor coverage is the vendor keys
// in covers, so vendor-scoped queries outside it are errors. It returns s.
func (s *SignalSet) withVendorCoverage(covers []TagKey) *SignalSet {
	var vendor []TagKey
	for _, k := range covers {
		if k.IsVendor() {
			vendor = append(vendor, k)
		}
	}
	s.vendorStrict, s.vendorCovered = true, NormalizeTagKeys(vendor)
	return s
}

// UncoveredVendorKey returns the first vendor key in keys that the classifiers which produced s
// do not cover, if s records its vendor coverage (as Scanner results and Session views do).
func (s *SignalSet) UncoveredVendorKey(keys []TagKey) (TagKey, bool) {
	if s == nil || !s.vendorStrict {
		return 0, false
	}
	for _, k := range keys {
		if k.IsVendor() && !coveredBy(s.vendorCovered, k) {
			return k, true
		}
	}
	return 0, false
}

// Match returns an unfiltered lazy SignalMatch view over s.
func (s *SignalSet) Match() *SignalMatch {
	if s == nil {
		s = NewSignalSet()
	}
	return &SignalMatch{
		signals: s,
		targets: nil,
		minConf: 0.0,
		maxConf: 1.0,
	}
}

// Matching returns a lazy SignalMatch view narrowed to targets.
func (s *SignalSet) Matching(targets ...TagKey) *SignalMatch {
	return s.Match().Matching(targets...)
}

// MinConfidenceOf returns a lazy SignalMatch view requiring Confidence >= minConf.
func (s *SignalSet) MinConfidenceOf(minConf float64) *SignalMatch {
	return s.Match().MinConfidenceOf(minConf)
}

// MaxConfidenceOf returns a lazy SignalMatch view requiring 0.0 < Confidence <= maxConf.
func (s *SignalSet) MaxConfidenceOf(maxConf float64) *SignalMatch {
	return s.Match().MaxConfidenceOf(maxConf)
}

// ConfidenceOf returns a lazy SignalMatch view requiring minConf <= Confidence <= maxConf.
func (s *SignalSet) ConfidenceOf(minConf, maxConf float64) *SignalMatch {
	return s.Match().ConfidenceOf(minConf, maxConf)
}

// HasAny evaluates three-valued existential membership over s.
func (s *SignalSet) HasAny(targets ...TagKey) Result { return s.Match().HasAny(targets...) }

// HasAll evaluates three-valued universal membership over s.
func (s *SignalSet) HasAll(targets ...TagKey) Result { return s.Match().HasAll(targets...) }

// HasOnly evaluates closed-world subset membership over s.
func (s *SignalSet) HasOnly(targets ...TagKey) Result { return s.Match().HasOnly(targets...) }

// HasExactly evaluates closed-world exact equality over s.
func (s *SignalSet) HasExactly(targets ...TagKey) Result { return s.Match().HasExactly(targets...) }

// HasValue reports whether any active finding is present in s (or Unknown if unresolved).
func (s *SignalSet) HasValue() Result { return s.Match().HasValue() }

// SignalBuilder accumulates findings, unknown keys, and spans into an immutable SignalSet.
// It is not safe for concurrent use.
type SignalBuilder struct {
	present map[TagKey]float64
	unknown []TagKey
	spans   []SignalSpan
	names   map[TagKey]string
}

// NewSignalBuilder returns an empty SignalBuilder.
func NewSignalBuilder() *SignalBuilder {
	return &SignalBuilder{}
}

// Add records a leaf TagKey with confidence in (0.0, 1.0], clamped via ClampConfidence and
// max-merged with any existing confidence for key. Non-leaf keys and non-positive/NaN
// confidences are ignored.
func (b *SignalBuilder) Add(key TagKey, confidence float64) *SignalBuilder {
	c := ClampConfidence(confidence)
	if !key.IsLeaf() || c == 0.0 {
		return b
	}
	if b.present == nil {
		b.present = make(map[TagKey]float64)
	}
	if c > b.present[key] {
		b.present[key] = c
	}
	return b
}

// AddAll records each leaf TagKey in keys with confidence (useful after Dictionary.ExpandCategory).
func (b *SignalBuilder) AddAll(keys []TagKey, confidence float64) *SignalBuilder {
	c := ClampConfidence(confidence)
	for _, k := range keys {
		b.Add(k, c)
	}
	return b
}

// AddNamed records a leaf TagKey (typically a reverse-DNS vendor key) along with its string
// name so it can be formatted back into classify.Signal and AttributeTrail values.
func (b *SignalBuilder) AddNamed(key TagKey, name string, confidence float64) *SignalBuilder {
	c := ClampConfidence(confidence)
	if !key.IsLeaf() || c == 0.0 {
		return b
	}
	b.Add(key, c)
	if name != "" {
		b.recordName(key, name)
	}
	return b
}

func (b *SignalBuilder) recordName(key TagKey, name string) {
	if key.IsZero() || name == "" {
		return
	}
	if b.names == nil {
		b.names = make(map[TagKey]string)
	}
	b.names[key] = name
}

// AddUnknown records one or more unclassified or incomplete TagKeys.
func (b *SignalBuilder) AddUnknown(keys ...TagKey) *SignalBuilder {
	b.unknown = append(b.unknown, keys...)
	return b
}

// AddSpan records one or more source SignalSpans.
func (b *SignalBuilder) AddSpan(spans ...SignalSpan) *SignalBuilder {
	for _, sp := range spans {
		sp.Confidence = ClampConfidence(sp.Confidence)
		b.spans = append(b.spans, sp)
	}
	return b
}

// Build returns an immutable SignalSet snapshot. The builder may continue to be used.
func (b *SignalBuilder) Build() *SignalSet {
	out := &SignalSet{
		unknown: ExpandGroups(b.unknown),
		spans:   slices.Clone(b.spans),
		names:   maps.Clone(b.names),
	}
	if len(b.present) > 0 {
		entries := make([]SignalEntry, 0, len(b.present))
		for k, conf := range b.present {
			entries = append(entries, SignalEntry{Key: k, Confidence: conf})
		}
		slices.SortFunc(entries, func(a, c SignalEntry) int {
			return cmp.Compare(a.Key, c.Key)
		})
		out.present = entries
	}
	return out
}

// SignalMatch is an immutable, lazy query/filter view over a *SignalSet. Chained filters narrow
// target keys and confidence bounds without copying SignalSet slices or materializing elements
// on boolean evaluation paths.
type SignalMatch struct {
	signals *SignalSet    // Backing immutable SignalSet
	targets []TagKey      // nil => unfiltered; non-nil => narrowed sorted/normalized targets (empty matches nothing)
	terms   [][]TagKey    // Per-spec expanded leaf sets (after except), used by AllMatch
	minConf float64       // Inclusive lower bound (0.0 => unbounded)
	maxConf float64       // Inclusive upper bound (1.0 => unbounded)
	source  *Classifiable // Content to request classification for when keys are unresolved
}

// Signals returns the backing immutable *SignalSet.
func (m *SignalMatch) Signals() *SignalSet {
	if m == nil {
		return NewSignalSet()
	}
	return m.signals
}

// Targets returns a copy of the narrowed target TagKeys, or nil when unfiltered.
func (m *SignalMatch) Targets() []TagKey {
	if m == nil || m.targets == nil {
		return nil
	}
	return slices.Clone(m.targets)
}

// MinConfidence returns the inclusive lower confidence bound in [0.0, 1.0].
func (m *SignalMatch) MinConfidence() float64 {
	if m == nil {
		return 0.0
	}
	return m.minConf
}

// MaxConfidence returns the inclusive upper confidence bound in [0.0, 1.0].
func (m *SignalMatch) MaxConfidence() float64 {
	if m == nil {
		return 1.0
	}
	return m.maxConf
}

// Scope returns a SignalMatch over s narrowed to keys. Canonical category keys are expanded into
// their registered leaf tags, so a category is decided once every one of its tags is, and so that
// Except can remove individual tags. Vendor category keys are kept as is.
func (s *SignalSet) Scope(dict *Dictionary, keys ...TagKey) *SignalMatch {
	if s == nil {
		s = NewSignalSet()
	}
	scope := expandScope(dict, keys)
	if scope == nil {
		scope = []TagKey{}
	}
	terms := make([][]TagKey, 0, len(keys))
	for _, k := range keys {
		if expanded := expandScope(dict, []TagKey{k}); len(expanded) > 0 {
			terms = append(terms, expanded)
		}
	}
	return &SignalMatch{
		signals: s,
		targets: scope,
		terms:   terms,
		minConf: 0.0,
		maxConf: 1.0,
	}
}

// expandScope expands canonical category keys and tag groups into their registered leaf tags.
func expandScope(dict *Dictionary, keys []TagKey) []TagKey {
	var out []TagKey
	for _, k := range keys {
		if k.IsGroup() {
			out = append(out, k.Members()...)
			continue
		}
		if k.IsCategory() && !k.IsVendor() {
			if leaves := dict.ExpandCategory(k); len(leaves) > 0 {
				out = append(out, leaves...)
				continue
			}
		}
		out = append(out, k)
	}
	return NormalizeTagKeys(out)
}

// Except returns a new SignalMatch with keys removed from m's scope. Exceptions can only narrow
// a scope: every key an exception expands to must already be in the scope, so an exception
// outside it (including a vendor label within a vendor category scope, which cannot be
// enumerated) is an error. Removed keys leave both the findings and the unknown keys considered
// by terminals.
func (m *SignalMatch) Except(dict *Dictionary, keys ...TagKey) (*SignalMatch, error) {
	if m == nil || m.targets == nil {
		return nil, fmt.Errorf("except requires a signal scope")
	}
	remove := map[TagKey]bool{}
	for _, e := range keys {
		for _, x := range expandScope(dict, []TagKey{e}) {
			if _, found := slices.BinarySearch(m.targets, x); !found {
				return nil, fmt.Errorf("except %q is outside the signal scope", dict.FormatKey(e, m.signals))
			}
			remove[x] = true
		}
	}
	targets := make([]TagKey, 0, len(m.targets))
	for _, t := range m.targets {
		if !remove[t] {
			targets = append(targets, t)
		}
	}
	var terms [][]TagKey
	for _, term := range m.terms {
		filtered := make([]TagKey, 0, len(term))
		for _, t := range term {
			if !remove[t] {
				filtered = append(filtered, t)
			}
		}
		if len(filtered) > 0 {
			terms = append(terms, filtered)
		}
	}
	return &SignalMatch{
		signals: m.signals,
		targets: targets,
		terms:   terms,
		minConf: m.minConf,
		maxConf: m.maxConf,
		source:  m.source,
	}, nil
}

// Matching returns a new SignalMatch narrowed to keys overlapping targets.
func (m *SignalMatch) Matching(targets ...TagKey) *SignalMatch {
	if m == nil {
		m = NewSignalSet().Match()
	}
	norm := ExpandGroups(targets)
	if norm == nil {
		norm = []TagKey{}
	}
	return &SignalMatch{
		signals: m.signals,
		targets: IntersectTagKeys(m.targets, norm),
		minConf: m.minConf,
		maxConf: m.maxConf,
		source:  m.source,
	}
}

// MinConfidenceOf returns a new SignalMatch requiring Confidence >= minConf.
func (m *SignalMatch) MinConfidenceOf(minConf float64) *SignalMatch {
	if m == nil {
		m = NewSignalSet().Match()
	}
	if !math.IsNaN(minConf) && minConf < 0.0 {
		minConf = 0.0
	}
	nextMin := m.minConf
	if math.IsNaN(minConf) || minConf > nextMin {
		nextMin = minConf
	}
	return &SignalMatch{
		signals: m.signals,
		targets: m.targets,
		terms:   m.terms,
		minConf: nextMin,
		maxConf: m.maxConf,
		source:  m.source,
	}
}

// MaxConfidenceOf returns a new SignalMatch requiring 0.0 < Confidence <= maxConf.
func (m *SignalMatch) MaxConfidenceOf(maxConf float64) *SignalMatch {
	if m == nil {
		m = NewSignalSet().Match()
	}
	if !math.IsNaN(maxConf) && maxConf > 1.0 {
		maxConf = 1.0
	}
	nextMax := m.maxConf
	if math.IsNaN(maxConf) || maxConf < nextMax {
		nextMax = maxConf
	}
	return &SignalMatch{
		signals: m.signals,
		targets: m.targets,
		terms:   m.terms,
		minConf: m.minConf,
		maxConf: nextMax,
		source:  m.source,
	}
}

// ConfidenceOf returns a new SignalMatch requiring minConf <= Confidence <= maxConf.
func (m *SignalMatch) ConfidenceOf(minConf, maxConf float64) *SignalMatch {
	return m.MinConfidenceOf(minConf).MaxConfidenceOf(maxConf)
}

func (m *SignalMatch) impossible() bool {
	return m == nil || math.IsNaN(m.minConf) || math.IsNaN(m.maxConf) ||
		m.minConf > m.maxConf || m.maxConf <= 0.0 ||
		(m.targets != nil && len(m.targets) == 0)
}

func (m *SignalMatch) keyInTargets(k TagKey) bool {
	return m.targets == nil || TagKeysOverlap(m.targets, k)
}

func (m *SignalMatch) entryInEffectivePresent(e SignalEntry) bool {
	if m.impossible() || !m.keyInTargets(e.Key) {
		return false
	}
	if e.Confidence < m.minConf || e.Confidence > m.maxConf {
		return false
	}
	// When an upper bound < 1.0 is active, an unrun classifier overlapping e.Key could max-merge
	// it above maxConf, so e.Key is uncertain rather than definitively inside the band.
	if m.maxConf < 1.0 && m.signals.isUnknownKey(e.Key) {
		return false
	}
	return true
}

// targetMatchedInPresent reports whether target q overlaps any entry in effective P. A tag group
// matches when any of its members does.
func (m *SignalMatch) targetMatchedInPresent(q TagKey) bool {
	if q.IsGroup() {
		return slices.ContainsFunc(q.Members(), m.targetMatchedInPresent)
	}
	if m.impossible() || m.signals == nil || len(m.signals.present) == 0 || !m.keyInTargets(q) {
		return false
	}
	if q.IsLeaf() {
		idx, ok := m.signals.findPresent(q)
		return ok && m.entryInEffectivePresent(m.signals.present[idx])
	}
	// q is a category-only key: binary search to the first entry in q's category.
	catKey := q.CategoryKey()
	idx, _ := slices.BinarySearchFunc(m.signals.present, catKey, func(e SignalEntry, target TagKey) int {
		return cmp.Compare(e.Key, target)
	})
	for i := idx; i < len(m.signals.present) && m.signals.present[i].Key.CategoryID() == q.CategoryID(); i++ {
		if m.entryInEffectivePresent(m.signals.present[i]) {
			return true
		}
	}
	return false
}

// isLeafUnknownResolved reports whether a leaf unknown TagKey u is already definitively decided
// under m's confidence bounds due to monotonic max-merge.
func (m *SignalMatch) isLeafUnknownResolved(u TagKey) bool {
	if !u.IsLeaf() || m.signals == nil {
		return false
	}
	idx, ok := m.signals.findPresent(u)
	if !ok {
		return false
	}
	conf := m.signals.present[idx].Confidence
	// Monotonic max-merge:
	// 1. If conf > maxConf, future classifiers can never lower u back into [minConf, maxConf].
	if conf > m.maxConf {
		return true
	}
	// 2. If there is no restrictive upper bound and conf >= minConf, u is already proven in P.
	if m.maxConf >= 1.0 && conf >= m.minConf {
		return true
	}
	return false
}

// effectiveUnknown returns the sorted, normalized unknown TagKeys active within m's view,
// along with allUnknown == true when the entire unfiltered signal set has not been computed yet.
func (m *SignalMatch) effectiveUnknown() ([]TagKey, bool) {
	if m.impossible() || m.signals == nil {
		return nil, false
	}
	if m.signals.allUnknown {
		if m.targets == nil {
			return nil, true
		}
		var out []TagKey
		for _, u := range m.targets {
			if !m.signals.isUnknownKey(u) || m.isLeafUnknownResolved(u) {
				continue
			}
			out = append(out, u)
		}
		return out, false
	}
	if len(m.signals.unknown) == 0 {
		return nil, false
	}
	candidates := m.signals.unknown
	if m.targets != nil {
		candidates = IntersectTagKeys(m.signals.unknown, m.targets)
	}
	if len(candidates) == 0 {
		return nil, false
	}
	var out []TagKey
	for _, u := range candidates {
		if m.isLeafUnknownResolved(u) {
			continue
		}
		out = append(out, u)
	}
	return out, false
}

// targetUnknowns returns the effective unknown TagKeys within m's view that overlap target q. For
// a tag group, these are the unknowns of all its members.
func (m *SignalMatch) targetUnknowns(q TagKey) []TagKey {
	if q.IsGroup() {
		var out []TagKey
		for _, leaf := range q.Members() {
			out = append(out, m.targetUnknowns(leaf)...)
		}
		return NormalizeTagKeys(out)
	}
	if m.impossible() || m.signals == nil || !m.keyInTargets(q) {
		return nil
	}
	if !m.signals.allUnknown && len(m.signals.unknown) == 0 {
		return nil
	}
	scoped := []TagKey{q}
	if m.targets != nil {
		scoped = IntersectTagKeys(m.targets, scoped)
		if len(scoped) == 0 {
			return nil
		}
	}
	var overlap []TagKey
	if m.signals.allUnknown {
		for _, k := range scoped {
			if m.signals.isUnknownKey(k) {
				overlap = append(overlap, k)
			}
		}
	} else {
		overlap = IntersectTagKeys(m.signals.unknown, scoped)
	}
	if len(overlap) == 0 {
		return nil
	}
	var out []TagKey
	for _, u := range overlap {
		if m.isLeafUnknownResolved(u) {
			continue
		}
		out = append(out, u)
	}
	return out
}

// HasAny evaluates existential membership (matching CEL exists / || unknown folding):
//   - true immediately if any q in targets matches effective P (short-circuits over U);
//   - Unknown if no q matches P and at least one q overlaps effective U;
//   - false otherwise.
func (m *SignalMatch) HasAny(targets ...TagKey) Result {
	if len(targets) == 0 || m.impossible() {
		return Result{Value: false}
	}
	var unknowns []TagKey
	for _, q := range targets {
		if q.IsZero() {
			continue
		}
		if m.targetMatchedInPresent(q) {
			return Result{Value: true}
		}
		if u := m.targetUnknowns(q); len(u) > 0 {
			unknowns = append(unknowns, u...)
		}
	}
	if len(unknowns) > 0 {
		return Result{Unknown: NormalizeTagKeys(unknowns)}
	}
	return Result{Value: false}
}

// HasAll evaluates universal membership (matching CEL all / && unknown folding):
//   - true vacuously when targets is empty;
//   - false immediately if any q in targets matches neither effective P nor effective U
//     (short-circuits over U);
//   - Unknown if every q matches P or U and at least one matched only U;
//   - true if every q matches P.
func (m *SignalMatch) HasAll(targets ...TagKey) Result {
	if len(targets) == 0 {
		return Result{Value: true}
	}
	if m.impossible() {
		return Result{Value: false}
	}
	var unknowns []TagKey
	for _, q := range targets {
		if q.IsZero() {
			return Result{Value: false}
		}
		if m.targetMatchedInPresent(q) {
			continue
		}
		if u := m.targetUnknowns(q); len(u) > 0 {
			unknowns = append(unknowns, u...)
			continue
		}
		return Result{Value: false}
	}
	if len(unknowns) > 0 {
		return Result{Unknown: NormalizeTagKeys(unknowns)}
	}
	return Result{Value: true}
}

// HasOnly evaluates closed-world subset membership (requires full knowledge of the signal set):
//   - false immediately if any entry in effective P matches no q in targets;
//   - Unknown if effective U is non-empty;
//   - true when effective U is empty and every entry in P matches targets (with |P| > 0, or
//     targets empty when P is empty).
func (m *SignalMatch) HasOnly(targets ...TagKey) Result {
	normQ := ExpandGroups(targets)
	if m.impossible() {
		return Result{Value: len(normQ) == 0}
	}
	hasPresent := false
	if m.signals != nil {
		for _, e := range m.signals.present {
			if !m.entryInEffectivePresent(e) {
				continue
			}
			hasPresent = true
			if !TagKeysOverlap(normQ, e.Key) {
				return Result{Value: false}
			}
		}
	}
	if u, allUnk := m.effectiveUnknown(); allUnk || len(u) > 0 {
		return Result{Unknown: u, AllUnknown: allUnk}
	}
	if hasPresent {
		return Result{Value: true}
	}
	return Result{Value: len(normQ) == 0}
}

// HasExactly evaluates closed-world exact equality (requires full knowledge of all listed and
// present tags):
//   - false immediately if any entry in effective P is outside targets or any q in targets
//     matches neither effective P nor effective U;
//   - Unknown if effective U is non-empty;
//   - true when effective U is empty, every q in targets matches P, and every p in P matches targets.
func (m *SignalMatch) HasExactly(targets ...TagKey) Result {
	normQ := NormalizeTagKeys(targets)
	if m.impossible() {
		return Result{Value: len(normQ) == 0}
	}
	allowed := ExpandGroups(normQ)
	if m.signals != nil {
		for _, e := range m.signals.present {
			if !m.entryInEffectivePresent(e) {
				continue
			}
			if !TagKeysOverlap(allowed, e.Key) {
				return Result{Value: false}
			}
		}
	}
	for _, q := range normQ {
		if m.targetMatchedInPresent(q) {
			continue
		}
		if len(m.targetUnknowns(q)) == 0 {
			return Result{Value: false}
		}
	}
	if u, allUnk := m.effectiveUnknown(); allUnk || len(u) > 0 {
		return Result{Unknown: u, AllUnknown: allUnk}
	}
	return Result{Value: true}
}

// AnyMatch reports whether at least one finding in m's scope and confidence band is present:
//   - true immediately if effective P is non-empty (true || Unknown == true);
//   - Unknown if effective P is empty and effective U is non-empty;
//   - false otherwise.
func (m *SignalMatch) AnyMatch() Result {
	return m.HasValue()
}

// AllMatch reports whether every spec term in m's scope has at least one finding in m's
// confidence band:
//   - true vacuously when m has no remaining terms;
//   - false immediately if any term matches neither effective P nor effective U (or the
//     confidence band is impossible);
//   - Unknown if every term matches P or U and at least one matched only U;
//   - true if every term has at least one finding in P.
func (m *SignalMatch) AllMatch() Result {
	if m == nil || len(m.terms) == 0 {
		return Result{Value: true}
	}
	if m.impossible() {
		return Result{Value: false}
	}
	var unknowns []TagKey
	for _, term := range m.terms {
		matched := false
		var termUnk []TagKey
		for _, k := range term {
			if m.targetMatchedInPresent(k) {
				matched = true
				break
			}
			if u := m.targetUnknowns(k); len(u) > 0 {
				termUnk = append(termUnk, u...)
			}
		}
		if matched {
			continue
		}
		if len(termUnk) == 0 {
			return Result{Value: false}
		}
		unknowns = append(unknowns, termUnk...)
	}
	if len(unknowns) > 0 {
		return Result{Unknown: NormalizeTagKeys(unknowns)}
	}
	return Result{Value: true}
}

// HasValue reports whether at least one finding in m's view is present:
//   - true immediately if effective P is non-empty (true || Unknown == true);
//   - Unknown if effective P is empty and effective U is non-empty;
//   - false otherwise.
func (m *SignalMatch) HasValue() Result {
	if m.impossible() {
		return Result{Value: false}
	}
	if m.signals != nil {
		if slices.ContainsFunc(m.signals.present, m.entryInEffectivePresent) {
			return Result{Value: true}
		}
	}
	if u, allUnk := m.effectiveUnknown(); allUnk || len(u) > 0 {
		return Result{Unknown: u, AllUnknown: allUnk}
	}
	return Result{Value: false}
}

// Spans materializes the SignalSpans matching both m's target filter and confidence band.
func (m *SignalMatch) Spans() []SignalSpan {
	if m.impossible() || m.signals == nil || len(m.signals.spans) == 0 {
		return nil
	}
	var out []SignalSpan
	for _, sp := range m.signals.spans {
		if !m.keyInTargets(sp.Key) {
			continue
		}
		conf := ClampConfidence(sp.Confidence)
		if conf == 0.0 || conf < m.minConf || conf > m.maxConf {
			continue
		}
		if m.maxConf < 1.0 && sp.Key != 0 && m.signals.isUnknownKey(sp.Key) {
			continue
		}
		out = append(out, sp)
	}
	return out
}
