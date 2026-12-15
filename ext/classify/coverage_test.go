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
	"context"
	"slices"
	"strings"
	"testing"

	"cel.dev/cel-go/cel"
	"cel.dev/cel-go/common/types"
	"cel.dev/cel-go/common/types/ref"
	"cel.dev/cel-go/ext"
)

func TestCoverageValidation(t *testing.T) {
	// The configured classifiers cover payment cards, national IDs, the threat category except
	// malicious URIs, and one vendor label.
	sc := NewScanner(WithClassifiers(
		stubClassifier{name: "pci", covers: []TagKey{mustKey(t, "privacy:payment-card"), mustKey(t, "privacy:national-id")}},
		stubClassifier{name: "threats", covers: []TagKey{
			mustKey(t, "threat:injection"), mustKey(t, "threat:exploit"), mustKey(t, "threat:exfiltration"),
			mustKey(t, "threat:obfuscation"), mustKey(t, "threat:untrusted-executable"),
			mustKey(t, "threat:privilege-escalation"), mustKey(t, "com.example:flag"),
		}},
	))
	env, err := cel.NewEnv(
		cel.Variable("skill", MarkdownContentType),
		cel.Variable("spec", cel.StringType),
		Library(WithCoverage(sc.Covers()...)),
	)
	if err != nil {
		t.Fatalf("cel.NewEnv() failed: %v", err)
	}

	for _, expr := range []string{
		`!skill.signals(['privacy:payment-card', 'privacy:national-id']).anyMatch()`,
		`skill.signals('threat').except('threat:malicious-uri').anyMatch()`,
		`skill.signals('threat').minConfidenceOf(0.8).except('threat:malicious-uri').spans().size() > 0`,
		`skill.signals('com.example:flag').anyMatch()`,
		// Dynamic scopes can't be checked at compile time; they fail closed when evaluated.
		`skill.signals(spec).anyMatch()`,
		`skill.signals([spec, 'privacy:tax-id']).anyMatch()`,
	} {
		if _, iss := env.Compile(expr); iss.Err() != nil {
			t.Errorf("Compile(%q) failed: %v", expr, iss.Err())
		}
	}

	for _, tc := range []struct {
		expr string
		want []string
	}{
		{`!skill.signals(['privacy:payment-account', 'privacy:tax-id']).anyMatch()`, []string{
			`signal "privacy:payment-account" is not fully covered by the configured classifiers: missing privacy:bank-account`,
			`signal "privacy:tax-id" is not covered by the configured classifiers`,
		}},
		{`skill.signals('threat').anyMatch()`, []string{
			`signal "threat" is not fully covered by the configured classifiers: missing threat:malicious-uri`,
		}},
		{`skill.signals('privacy:government-id').except('privacy:passport').anyMatch()`, []string{
			`missing privacy:tax-id, privacy:drivers-license`,
		}},
		// A scope bound without a terminal, as in a policy variable, is checked too.
		{`skill.signals('safety').minConfidenceOf(0.5)`, []string{`signal "safety" is not fully covered`}},
		{`skill.signals('com.example').anyMatch()`, []string{`signal "com.example" is not covered`}},
		{`skill.signals('com.example:other').anyMatch()`, []string{`signal "com.example:other" is not covered`}},
	} {
		_, iss := env.Compile(tc.expr)
		if iss.Err() == nil {
			t.Errorf("Compile(%q) succeeded, want coverage errors", tc.expr)
			continue
		}
		for _, want := range tc.want {
			if !strings.Contains(iss.Err().Error(), want) {
				t.Errorf("Compile(%q) err = %v, want %q", tc.expr, iss.Err(), want)
			}
		}
	}

	// Each chain is reported once, at its outermost scope.
	_, iss := env.Compile(`skill.signals('privacy:tax-id').minConfidenceOf(0.5).maxConfidenceOf(0.9).anyMatch()`)
	if got := strings.Count(iss.Err().Error(), "not covered"); got != 1 {
		t.Errorf("errors reported %d times, want once: %v", got, iss.Err())
	}

	// Without WithCoverage, nothing is checked; WithCoverage() with no keys covers nothing.
	plain, _ := cel.NewEnv(cel.Variable("skill", MarkdownContentType), Library())
	if _, iss := plain.Compile(`skill.signals('privacy:tax-id').anyMatch()`); iss.Err() != nil {
		t.Errorf("Compile() without coverage failed: %v", iss.Err())
	}
	none, _ := cel.NewEnv(cel.Variable("skill", MarkdownContentType), Library(WithCoverage()))
	if _, iss := none.Compile(`skill.signals('privacy:email').anyMatch()`); iss.Err() == nil {
		t.Error("Compile() with empty coverage succeeded, want error")
	}
}

func TestScannerCovers(t *testing.T) {
	sc := NewScanner(WithClassifiers(
		stubClassifier{name: "a", covers: []TagKey{mustKey(t, "privacy:payment-account")}},
		stubClassifier{name: "b", covers: []TagKey{mustKey(t, "safety")}},
		stubClassifier{name: "c"},
	))
	want := []TagKey{mustKey(t, "safety"), mustKey(t, "privacy:payment-card"), mustKey(t, "privacy:bank-account")}
	slices.Sort(want)
	if got := sc.Covers(); !slices.Equal(got, want) {
		t.Errorf("Covers() = %v, want %v", got, want)
	}
	if got := NewScanner().Covers(); got != nil {
		t.Errorf("Covers() with no classifiers = %v, want nil", got)
	}
}

func TestVendorCoverageAtRuntime(t *testing.T) {
	acme := VendorCategoryKey("com.acme")
	sc := NewScanner(WithClassifiers(stubClassifier{
		name:     "acme",
		covers:   []TagKey{mustKey(t, "threat"), acme},
		findings: []Finding{{Category: "com.acme", Tag: "flag", Confidence: 0.9}},
	}))
	res, err := sc.Scan(context.Background(), &ext.Content{Body: "text"})
	if err != nil {
		t.Fatalf("Scan() failed: %v", err)
	}
	env, err := cel.NewEnv(cel.Variable("result", ScanResultType), Library())
	if err != nil {
		t.Fatalf("cel.NewEnv() failed: %v", err)
	}
	eval := func(expr string) (ref.Val, error) {
		t.Helper()
		ast, iss := env.Compile(expr)
		if iss.Err() != nil {
			t.Fatalf("Compile(%q) failed: %v", expr, iss.Err())
		}
		prg, err := env.Program(ast)
		if err != nil {
			t.Fatalf("Program() failed: %v", err)
		}
		out, _, err := prg.Eval(map[string]any{"result": res})
		return out, err
	}
	// A configured vendor namespace answers definitively, including absence.
	for expr, want := range map[string]bool{
		`result.signals('com.acme:flag').anyMatch()`:  true,
		`result.signals('com.acme:other').anyMatch()`: false,
		`result.signals('com.acme').anyMatch()`:       true,
	} {
		if out, err := eval(expr); err != nil || out != types.Bool(want) {
			t.Errorf("Eval(%q) = %v, %v; want %v", expr, out, err, want)
		}
	}
	// A vendor namespace no configured classifier covers is an error, not a known absence.
	for _, expr := range []string{
		`!result.signals('com.other:flag').anyMatch()`,
		`result.signals(['threat', 'com.other']).anyMatch()`,
	} {
		if out, err := eval(expr); err == nil || !strings.Contains(err.Error(), "not covered by the configured classifiers") {
			t.Errorf("Eval(%q) = %v, %v; want vendor coverage error", expr, out, err)
		}
	}

	// Merging keeps only vendor coverage every strict set shares; host sets impose none.
	other := (&SignalSet{}).withVendorCoverage([]TagKey{VendorCategoryKey("com.other")})
	if _, bad := res.Signals.With(other).UncoveredVendorKey([]TagKey{acme}); !bad {
		t.Error("merged set covers com.acme, want it uncovered")
	}
	if _, bad := res.Signals.With(NewSignalSet()).UncoveredVendorKey([]TagKey{acme}); bad {
		t.Error("merging a host set dropped com.acme coverage")
	}
	if _, bad := NewSignalSet().With(res.Signals).UncoveredVendorKey([]TagKey{VendorTagKey("com.other", "x")}); !bad {
		t.Error("merging into a host set dropped vendor strictness")
	}
	if _, bad := NewSignalSet().UncoveredVendorKey([]TagKey{acme}); bad {
		t.Error("host set reported vendor coverage")
	}
	if c := res.Signals.WithUnknown(mustKey(t, "safety")); !c.vendorStrict {
		t.Error("WithUnknown dropped vendor coverage")
	}
}
