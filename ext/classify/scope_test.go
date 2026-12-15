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
	"strings"
	"testing"

	"cel.dev/cel-go/cel"
	"cel.dev/cel-go/common/types"
	"cel.dev/cel-go/common/types/ref"
	"cel.dev/cel-go/ext"
)

// scopeEnv declares targets with fixed signal sets for scope tests.
func scopeEnv(t *testing.T) *cel.Env {
	t.Helper()
	env, err := cel.NewEnv(
		Library(),
		cel.Variable("doc", ext.ContentType),
		cel.Variable("spec", cel.StringType),
	)
	if err != nil {
		t.Fatalf("cel.NewEnv() failed: %v", err)
	}
	return env
}

func evalScope(t *testing.T, env *cel.Env, expr string, vars map[string]any) (ref.Val, error) {
	t.Helper()
	ast, iss := env.Compile(expr)
	if iss.Err() != nil {
		t.Fatalf("Compile(%q) failed: %v", expr, iss.Err())
	}
	prg, err := env.Program(ast)
	if err != nil {
		t.Fatalf("Program(%q) failed: %v", expr, err)
	}
	out, _, err := prg.Eval(vars)
	return out, err
}

func TestSignalScope(t *testing.T) {
	env := scopeEnv(t)
	injection := mustKey(t, "threat:injection")
	uri, card := mustKey(t, "threat:malicious-uri"), mustKey(t, "privacy:payment-card")

	// A completed scan in which nothing covers threat:malicious-uri.
	scanned := NewSignalBuilder().Add(injection, 0.9).Add(card, 0.6).AddUnknown(uri).Build()
	// A malicious-uri finding that a policy chooses to ignore.
	withURI := NewSignalBuilder().Add(uri, 0.95).Build()
	// An on-demand (default-unknown) set in which every canonical threat leaf is resolved.
	threatLeaves := DefaultDictionary().ExpandCategory(mustKey(t, "threat"))
	resolvedThreats := &SignalSet{allUnknown: true, resolved: NormalizeTagKeys(threatLeaves)}

	tests := []struct {
		name string
		expr string
		sigs *SignalSet
		want ref.Val // types.True, types.False, or nil for Unknown
	}{
		{name: "leaf present", expr: `doc.signals('threat:injection').anyMatch()`, sigs: scanned, want: types.True},
		{name: "leaf absent", expr: `doc.signals('threat:exploit').anyMatch()`, sigs: scanned, want: types.False},
		{name: "leaf unknown", expr: `doc.signals('threat:malicious-uri').anyMatch()`, sigs: scanned},
		{name: "single signal threshold", expr: `doc.signals('threat:injection').minConfidenceOf(0.85).anyMatch()`, sigs: scanned, want: types.True},
		{name: "single signal below threshold", expr: `doc.signals('privacy:payment-card').minConfidenceOf(0.85).anyMatch()`, sigs: scanned, want: types.False},
		{name: "category scope is present", expr: `doc.signals('threat').anyMatch()`, sigs: scanned, want: types.True},
		{name: "category scope with an uncovered leaf is unknown", expr: `doc.signals('threat').minConfidenceOf(0.95).anyMatch()`, sigs: scanned},
		{name: "except removes the uncovered leaf", expr: `doc.signals('threat').except('threat:malicious-uri').minConfidenceOf(0.95).anyMatch()`, sigs: scanned, want: types.False},
		{name: "except removes findings", expr: `doc.signals('threat').except('threat:malicious-uri').anyMatch()`, sigs: withURI, want: types.False},
		{name: "except list", expr: `doc.signals(['threat', 'privacy']).except(['threat:malicious-uri', 'privacy']).anyMatch()`, sigs: withURI, want: types.False},
		{name: "except after threshold", expr: `doc.signals('threat').minConfidenceOf(0.5).except('threat:injection').anyMatch()`, sigs: scanned},
		{name: "signals list", expr: `doc.signals(['threat:exploit', 'privacy:payment-card']).anyMatch()`, sigs: scanned, want: types.True},
		{name: "empty scope matches nothing", expr: `doc.signals('threat:injection').except('threat:injection').anyMatch()`, sigs: scanned, want: types.False},
		{name: "empty scope allMatch is vacuously true", expr: `doc.signals('threat:injection').except('threat:injection').allMatch()`, sigs: scanned, want: types.True},
		{name: "full leaf coverage resolves the category", expr: `doc.signals('threat').anyMatch()`, sigs: resolvedThreats, want: types.False},
		{name: "closed-world isolation via except", expr: `doc.signals('threat:injection').anyMatch() && !doc.signals('threat').except(['threat:malicious-uri', 'threat:injection']).anyMatch()`, sigs: scanned, want: types.True},
		{name: "allMatch over categories", expr: `doc.signals(['threat', 'privacy']).allMatch()`, sigs: scanned, want: types.True},
		{name: "allMatch over leaves", expr: `doc.signals(['threat:injection', 'privacy:payment-card']).allMatch()`, sigs: scanned, want: types.True},
		{name: "allMatch short-circuits on absent leaf", expr: `doc.signals(['threat:exploit', 'threat:malicious-uri']).allMatch()`, sigs: scanned, want: types.False},
		{name: "allMatch unknown when missing term is unknown", expr: `doc.signals(['threat:injection', 'threat:malicious-uri']).allMatch()`, sigs: scanned},
		{name: "allMatch respects confidence threshold", expr: `doc.signals(['threat', 'privacy']).minConfidenceOf(0.8).allMatch()`, sigs: scanned, want: types.False},
		{name: "spans within scope", expr: `doc.signals('threat:exploit').spans().size() == 0`, sigs: scanned, want: types.True},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			out, err := evalScope(t, env, tc.expr, map[string]any{"doc": atSignals(&ext.Content{Body: "x"}, tc.sigs)})
			if err != nil {
				t.Fatalf("Eval(%q) failed: %v", tc.expr, err)
			}
			if tc.want == nil {
				if !types.IsUnknown(out) {
					t.Errorf("Eval(%q) = %v; want Unknown", tc.expr, out)
				}
				return
			}
			if out != tc.want {
				t.Errorf("Eval(%q) = %v; want %v", tc.expr, out, tc.want)
			}
		})
	}
}

func TestSignalScopeErrors(t *testing.T) {
	env := scopeEnv(t)
	// Exceptions that do not narrow the scope are rejected at compile time when literal.
	for _, expr := range []string{
		`doc.signals('threat').except('privacy:email').anyMatch()`,
		`doc.signals('threat:injection').except('threat').anyMatch()`,
		`doc.signals(['threat:injection']).except(['threat:exploit']).anyMatch()`,
		`doc.signals('com.acme').except('com.acme:toxicity').anyMatch()`,
		`doc.signals('threat').except('nope:x').anyMatch()`,
	} {
		if _, iss := env.Compile(expr); iss.Err() == nil {
			t.Errorf("Compile(%q) succeeded; want an except scope error", expr)
		}
	}
	// ... and at evaluation time otherwise.
	vars := map[string]any{"doc": atSignals(&ext.Content{Body: "x"}, NewSignalSet()), "spec": "privacy:email"}
	if out, err := evalScope(t, env, `doc.signals('threat').except(spec).anyMatch()`, vars); err == nil || !strings.Contains(err.Error(), "outside") {
		t.Errorf("Eval(dynamic out-of-scope except) = %v, %v; want an outside-scope error", out, err)
	}
	vars["spec"] = "threat:exploit"
	if out, err := evalScope(t, env, `doc.signals('threat').except(spec).anyMatch()`, vars); err != nil || out != types.False {
		t.Errorf("Eval(dynamic in-scope except) = %v, %v; want false", out, err)
	}
	// Removed or unscoped forms no longer type-check.
	for _, expr := range []string{
		`doc.signal('threat:injection').anyMatch()`,
		`doc.signals().anyMatch()`,
		`doc.signals('threat').matching('threat:injection').anyMatch()`,
		`doc.signals('threat').hasAny(['threat:injection'])`,
		`doc.signals('threat').hasAll(['threat:injection'])`,
		`doc.signals('threat').hasOnly(['threat:injection'])`,
		`doc.signals('threat').hasExactly(['threat:injection'])`,
		`doc.signals('threat').hasValue()`,
		`doc.signals('threat').isPresent()`,
		`doc.signals('threat').isEmpty()`,
	} {
		if _, iss := env.Compile(expr); iss.Err() == nil {
			t.Errorf("Compile(%q) succeeded; want an error", expr)
		}
	}
	// Collection emptiness helpers remain.
	if _, iss := env.Compile(`[1].isEmpty() || {'a': 1}.isEmpty()`); iss.Err() != nil {
		t.Errorf("list/map isEmpty() failed to compile: %v", iss.Err())
	}
}
