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
	"math"
	"slices"
	"testing"
)

func TestConfidenceClampAndValidate(t *testing.T) {
	cases := []struct {
		in   float64
		want float64
	}{
		{math.NaN(), 0.0},
		{-0.5, 0.0},
		{0.0, 0.0},
		{0.00001, 0.00001},
		{0.5, 0.5},
		{0.70, 0.7},
		{0.8765, 0.8765},
		{1.0, 1.0},
		{2.5, 1.0},
	}
	for _, tc := range cases {
		if got := ClampConfidence(tc.in); got != tc.want {
			t.Errorf("ClampConfidence(%v) = %v, want %v", tc.in, got, tc.want)
		}
	}
	if _, err := ValidateThreshold(-0.01); err == nil {
		t.Error("ValidateThreshold(-0.01) expected error")
	}
	if _, err := ValidateThreshold(1.01); err == nil {
		t.Error("ValidateThreshold(1.01) expected error")
	}
	if _, err := ValidateThreshold(math.NaN()); err == nil {
		t.Error("ValidateThreshold(NaN) expected error")
	}
	if _, err := ValidateThreshold(math.Inf(1)); err == nil {
		t.Error("ValidateThreshold(+Inf) expected error")
	}
	if got, err := ValidateThreshold(0.0); err != nil || got != 0.0 {
		t.Errorf("ValidateThreshold(0.0) = %v, %v", got, err)
	}
	if got, err := ValidateThreshold(1.0); err != nil || got != 1.0 {
		t.Errorf("ValidateThreshold(1.0) = %v, %v", got, err)
	}
}

func TestSignalSetMaxMergeAndLookup(t *testing.T) {
	d := DefaultDictionary()
	inj, _ := d.Tag("threat", "injection")
	exp, _ := d.Tag("threat", "exploit")
	cc, _ := d.Tag("privacy", "payment-card")
	safetyCat, _ := d.Category("safety")
	violence, _ := d.Tag("safety", "violence")

	s1 := NewSignalBuilder().
		Add(inj, 0.60).
		Add(cc, 0.90).
		AddUnknown(safetyCat).
		Build()
	s2 := NewSignalBuilder().
		Add(inj, 0.85).
		Add(exp, 0.40).
		AddUnknown(exp). // partial scan: exp in both present and unknown
		Build()

	merged := s1.With(s2)

	// Definitive present lookup.
	e, found, unk := merged.Lookup(inj)
	if !found || unk || e.Confidence != 0.85 {
		t.Fatalf("Lookup(threat:injection) = (%+v, %v, %v), want 0.85/true/false", e, found, unk)
	}
	// Definitive absent lookup.
	if _, found, unk := merged.Lookup(mustTag(t, d, "privacy:email")); found || unk {
		t.Fatalf("Lookup(privacy:email) = found=%v unk=%v, want false/false", found, unk)
	}
	// Category-unknown lookup -> unknown.
	if _, found, unk := merged.Lookup(violence); found || !unk {
		t.Fatalf("Lookup(safety:violence) = found=%v unk=%v, want false/true", found, unk)
	}
	// Partial scan (both present and unknown) -> unknown on single-signal lookup.
	if _, found, unk := merged.Lookup(exp); found || !unk {
		t.Fatalf("Lookup(threat:exploit) = found=%v unk=%v, want false/true", found, unk)
	}
}

func TestSignalMatchThreeValuedSemantics(t *testing.T) {
	d := DefaultDictionary()
	cc, _ := d.Tag("privacy", "payment-card")
	govID, _ := d.Tag("privacy", "national-id")
	secret, _ := d.Tag("privacy", "secret-key")
	inj, _ := d.Tag("threat", "injection")
	exp, _ := d.Tag("threat", "exploit")
	threatCat, _ := d.Category("threat")
	privacyCat, _ := d.Category("privacy")
	safetyCat, _ := d.Category("safety")

	// payment-account known at 0.95; government-id unknown; entire threat category unknown.
	ss := NewSignalBuilder().
		Add(cc, 0.95).
		AddUnknown(govID, threatCat).
		Build()

	// 1. HasAny short-circuits to true when payment-account >= 0.70 even though govID is unknown.
	if r := ss.MinConfidenceOf(0.70).HasAny(cc, govID); r.IsUnknown() || !r.Value {
		t.Errorf("HasAny(cc, govID) @ >=0.70 = %+v, want true", r)
	}
	// At >= 0.99, payment-account is below threshold, so govID forces Unknown.
	if r := ss.MinConfidenceOf(0.99).HasAny(cc, govID); !r.IsUnknown() || !slices.Equal(r.Unknown, []TagKey{govID}) {
		t.Errorf("HasAny(cc, govID) @ >=0.99 = %+v, want Unknown([govID])", r)
	}
	// Checked & absent tag returns false (not Unknown).
	if r := ss.MinConfidenceOf(0.50).HasAny(secret); r.IsUnknown() || r.Value {
		t.Errorf("HasAny(secret) = %+v, want false", r)
	}
	// Empty HasAny returns false.
	if r := ss.HasAny(); r.IsUnknown() || r.Value {
		t.Errorf("HasAny() = %+v, want false", r)
	}

	// 2. HasAll short-circuits to false when any required tag is known absent, even if another is unknown.
	if r := ss.MinConfidenceOf(0.70).HasAll(secret, govID); r.IsUnknown() || r.Value {
		t.Errorf("HasAll(secret, govID) = %+v, want false", r)
	}
	// HasAll with one present and one unknown returns Unknown.
	if r := ss.MinConfidenceOf(0.70).HasAll(cc, govID); !r.IsUnknown() || !slices.Equal(r.Unknown, []TagKey{govID}) {
		t.Errorf("HasAll(cc, govID) = %+v, want Unknown([govID])", r)
	}
	// Empty HasAll is vacuously true.
	if r := ss.HasAll(); r.IsUnknown() || !r.Value {
		t.Errorf("HasAll() = %+v, want true", r)
	}

	// 3. Matching narrows out unrelated unknown categories.
	if r := ss.Matching(safetyCat).MinConfidenceOf(0.50).HasValue(); r.IsUnknown() || r.Value {
		t.Errorf("Matching(safety).HasValue() = %+v, want false (unrelated threat unknown filtered out)", r)
	}
	if r := ss.Matching(threatCat).MinConfidenceOf(0.50).HasValue(); !r.IsUnknown() || !slices.Equal(r.Unknown, []TagKey{threatCat}) {
		t.Errorf("Matching(threat).HasValue() = %+v, want Unknown([threat])", r)
	}
	// Narrowing a category-unknown with leaf tags produces specific leaf unknowns.
	if r := ss.Matching(inj, exp).MinConfidenceOf(0.50).HasValue(); !r.IsUnknown() || !slices.Equal(r.Unknown, []TagKey{inj, exp}) {
		t.Errorf("Matching(inj, exp).HasValue() = %+v, want Unknown([inj, exp])", r)
	}

	// 4. Closed-world HasOnly & HasExactly.
	// Out-of-set signal payment-account falsifies HasOnly([secret]) immediately despite unknowns.
	if r := ss.Matching(privacyCat).HasOnly(secret); r.IsUnknown() || r.Value {
		t.Errorf("HasOnly(secret) = %+v, want false", r)
	}
	// Within privacy, govID is unknown so HasOnly([cc]) cannot be decided -> Unknown.
	if r := ss.Matching(privacyCat).HasOnly(cc); !r.IsUnknown() || !slices.Equal(r.Unknown, []TagKey{govID}) {
		t.Errorf("HasOnly(cc) with unknown govID = %+v, want Unknown([govID])", r)
	}
	// Without unknowns: HasOnly and HasExactly decide cleanly.
	clean := NewSignalBuilder().Add(cc, 0.90).Build()
	if r := clean.HasOnly(cc, secret); r.IsUnknown() || !r.Value {
		t.Errorf("clean.HasOnly(cc, secret) = %+v, want true", r)
	}
	if r := clean.HasExactly(cc); r.IsUnknown() || !r.Value {
		t.Errorf("clean.HasExactly(cc) = %+v, want true", r)
	}
	if r := clean.HasExactly(cc, secret); r.IsUnknown() || r.Value {
		t.Errorf("clean.HasExactly(cc, secret) = %+v, want false", r)
	}
	empty := NewSignalSet()
	if r := empty.HasOnly(cc); r.IsUnknown() || r.Value {
		t.Errorf("empty.HasOnly(cc) = %+v, want false", r)
	}
	if r := empty.HasOnly(); r.IsUnknown() || !r.Value {
		t.Errorf("empty.HasOnly() = %+v, want true", r)
	}
	if r := empty.HasExactly(); r.IsUnknown() || !r.Value {
		t.Errorf("empty.HasExactly() = %+v, want true", r)
	}

	// 5. HasValue.
	if r := ss.Matching(privacyCat).HasValue(); r.IsUnknown() || !r.Value {
		t.Errorf("HasValue() with cc present = %+v, want true", r)
	}
	if r := ss.Matching(threatCat).HasValue(); !r.IsUnknown() {
		t.Errorf("HasValue() on unknown threat = %+v, want Unknown", r)
	}
	if r := empty.HasValue(); r.IsUnknown() || r.Value {
		t.Errorf("empty.HasValue() = %+v, want false", r)
	}
}

func TestUpperBoundAndPartialScanMonotonicity(t *testing.T) {
	d := DefaultDictionary()
	inj, _ := d.Tag("threat", "injection")
	exp, _ := d.Tag("threat", "exploit")
	threatCat, _ := d.Category("threat")

	// Partial scan: threat:injection already at 0.90, threat:exploit at 0.60, whole threat category still unknown.
	ss := NewSignalBuilder().
		Add(inj, 0.90).
		Add(exp, 0.60).
		AddUnknown(threatCat).
		Build()

	// No upper bound: inj at 0.90 already satisfies >= 0.85 (monotonic max-merge -> true!).
	if r := ss.MinConfidenceOf(0.85).HasAny(inj); r.IsUnknown() || !r.Value {
		t.Errorf("MinConfidenceOf(0.85).HasAny(inj) = %+v, want true", r)
	}
	// Band [0.50, 0.85]: inj is ALREADY 0.90 > 0.85, so it can NEVER fall back into [0.50, 0.85] -> false!
	if r := ss.ConfidenceOf(0.50, 0.85).HasAny(inj); r.IsUnknown() || r.Value {
		t.Errorf("ConfidenceOf(0.50, 0.85).HasAny(inj) = %+v, want false", r)
	}
	// Band [0.50, 0.85]: exp is 0.60, but threat is unknown so another classifier could push exp > 0.85 -> Unknown!
	if r := ss.ConfidenceOf(0.50, 0.85).HasAny(exp); !r.IsUnknown() || !slices.Equal(r.Unknown, []TagKey{exp}) {
		t.Errorf("ConfidenceOf(0.50, 0.85).HasAny(exp) = %+v, want Unknown([exp])", r)
	}
	// HasAll([inj, exp]) in [0.50, 0.85]: inj is provably outside band -> short-circuits to false!
	if r := ss.ConfidenceOf(0.50, 0.85).HasAll(inj, exp); r.IsUnknown() || r.Value {
		t.Errorf("ConfidenceOf(0.50, 0.85).HasAll(inj, exp) = %+v, want false", r)
	}
}

func TestSignalMatchSpansFiltering(t *testing.T) {
	d := DefaultDictionary()
	inj, _ := d.Tag("threat", "injection")
	cc, _ := d.Tag("privacy", "payment-card")
	threatCat, _ := d.Category("threat")

	ss := NewSignalBuilder().
		Add(inj, 0.90).
		Add(cc, 0.60).
		AddSpan(
			SignalSpan{Signal: "threat:injection", Key: inj, Confidence: 0.90, SectionID: "s1", Span: Span{Start: 0, Stop: 10}},
			SignalSpan{Signal: "threat:injection", Key: inj, Confidence: 0.45, SectionID: "s2", Span: Span{Start: 20, Stop: 30}},
			SignalSpan{Signal: "privacy:payment-card", Key: cc, Confidence: 0.60, SectionID: "s3", Span: Span{Start: 40, Stop: 50}},
		).
		Build()

	got := ss.Matching(threatCat).MinConfidenceOf(0.80).Spans()
	if len(got) != 1 || got[0].SectionID != "s1" {
		t.Fatalf("filtered spans = %+v, want only s1", got)
	}
	mid := ss.ConfidenceOf(0.40, 0.70).Spans()
	if len(mid) != 2 {
		t.Fatalf("mid-band spans = %+v, want 2 spans (s2 and s3)", mid)
	}
}

func TestUnclassifiedSignalsAndUnknownConstructors(t *testing.T) {
	d := DefaultDictionary()
	inj := mustTag(t, d, "threat:injection")
	threatCat, _ := d.Category("threat")
	vendorKey := VendorTagKey("com.meta", "s8-intellectual-property")

	uncomp := UnclassifiedSignals()
	if !uncomp.IsUnclassified() || !(*SignalSet)(nil).IsUnclassified() || NewSignalSet().IsUnclassified() {
		t.Fatal("IsUnclassified() mismatch")
	}
	if _, found, unk := uncomp.Lookup(inj); found || !unk {
		t.Errorf("UnclassifiedSignals.Lookup(threat:injection) = (found=%v, unk=%v), want (false, true)", found, unk)
	}
	if _, found, unk := uncomp.Lookup(vendorKey); found || !unk {
		t.Errorf("UnclassifiedSignals.Lookup(vendor) = (found=%v, unk=%v), want (false, true)", found, unk)
	}
	if r := uncomp.HasAny(inj); !r.IsUnknown() || !slices.Equal(r.Unknown, []TagKey{inj}) {
		t.Errorf("UnclassifiedSignals.HasAny(inj) = %+v, want Unknown([inj])", r)
	}
	if r := uncomp.HasAny(vendorKey); !r.IsUnknown() || !slices.Equal(r.Unknown, []TagKey{vendorKey}) {
		t.Errorf("UnclassifiedSignals.HasAny(vendor) = %+v, want Unknown([vendor])", r)
	}
	if r := uncomp.Matching(threatCat).MinConfidenceOf(0.80).HasValue(); !r.IsUnknown() || !slices.Equal(r.Unknown, []TagKey{threatCat}) {
		t.Errorf("UnclassifiedSignals.Matching(threat).HasValue() = %+v, want Unknown([threat])", r)
	}
	if r := uncomp.HasValue(); !r.IsUnknown() || !r.AllUnknown {
		t.Errorf("UnclassifiedSignals.HasValue() = %+v, want AllUnknown=true", r)
	}
	if r := uncomp.HasOnly(inj); !r.IsUnknown() || !r.AllUnknown {
		t.Errorf("UnclassifiedSignals.HasOnly(inj) = %+v, want AllUnknown=true", r)
	}
	if r := uncomp.HasExactly(inj); !r.IsUnknown() || !r.AllUnknown {
		t.Errorf("UnclassifiedSignals.HasExactly(inj) = %+v, want AllUnknown=true", r)
	}
	// Vacuous and impossible queries still decide cleanly without Unknown.
	if r := uncomp.HasAny(); r.IsUnknown() || r.Value {
		t.Errorf("UnclassifiedSignals.HasAny() = %+v, want false", r)
	}
	if r := uncomp.HasAll(); r.IsUnknown() || !r.Value {
		t.Errorf("UnclassifiedSignals.HasAll() = %+v, want true", r)
	}
	if r := uncomp.Matching().HasValue(); r.IsUnknown() || r.Value {
		t.Errorf("UnclassifiedSignals.Matching().HasValue() = %+v, want false", r)
	}
	// Merging present findings with UnclassifiedSignals short-circuits satisfied thresholds.
	withAsserted := uncomp.With(NewSignalBuilder().Add(inj, 0.90).Build())
	if r := withAsserted.MinConfidenceOf(0.85).HasAny(inj); r.IsUnknown() || !r.Value {
		t.Errorf("UnclassifiedSignals.With(inj@0.90).MinConfidenceOf(0.85).HasAny(inj) = %+v, want true", r)
	}
	if r := withAsserted.ConfidenceOf(0.50, 0.85).HasAny(inj); r.IsUnknown() || r.Value {
		t.Errorf("UnclassifiedSignals.With(inj@0.90).ConfidenceOf(0.50,0.85).HasAny(inj) = %+v, want false", r)
	}
	// NewUnknownSignalSet marks only specified keys unknown.
	partial := NewUnknownSignalSet(threatCat)
	if partial.IsUnclassified() {
		t.Error("NewUnknownSignalSet(threat) should not be AllUnknown")
	}
	if r := partial.Matching(threatCat).HasValue(); !r.IsUnknown() {
		t.Errorf("partial.Matching(threat).HasValue() = %+v, want Unknown", r)
	}
	safetyCat, _ := d.Category("safety")
	if r := partial.Matching(safetyCat).HasValue(); r.IsUnknown() || r.Value {
		t.Errorf("partial.Matching(safety).HasValue() = %+v, want false", r)
	}
}

func mustTag(t *testing.T, d *Dictionary, spec string) TagKey {
	t.Helper()
	k, err := d.ParseLeaf(spec)
	if err != nil {
		t.Fatalf("ParseLeaf(%q) failed: %v", spec, err)
	}
	return k
}
