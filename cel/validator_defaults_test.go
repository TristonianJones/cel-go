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

package cel_test

import (
	"fmt"
	"strings"
	"testing"

	"cel.dev/cel-go/cel"
	"cel.dev/cel-go/ext"
)

// nestedAll returns an expression with depth nested, non-empty range comprehensions.
func nestedAll(depth int) string {
	expr := "true"
	for i := 0; i < depth; i++ {
		expr = fmt.Sprintf("[1].all(x%d, %s)", i, expr)
	}
	return expr
}

// nestedBind returns an expression with depth nested cel.bind() calls.
func nestedBind(depth int) string {
	expr := "1"
	for i := 0; i < depth; i++ {
		expr = fmt.Sprintf("cel.bind(v%d, %d, %s)", i, i, expr)
	}
	return expr
}

func TestDefaultNestingLimits(t *testing.T) {
	const (
		compErr = "comprehension exceeds nesting limit"
		bindErr = "cel.bind exceeds nesting limit"
	)
	tests := []struct {
		name    string
		envOpts []cel.EnvOption
		extOpts []cel.EnvOption
		expr    string
		wantErr string
	}{
		{
			name: "comprehension at default limit",
			expr: nestedAll(cel.DefaultComprehensionNestingLimit),
		},
		{
			name:    "comprehension exceeds default limit",
			expr:    nestedAll(cel.DefaultComprehensionNestingLimit + 1),
			wantErr: compErr,
		},
		{
			name: "binds do not count toward comprehension limit",
			expr: fmt.Sprintf("cel.bind(a, 1, cel.bind(b, 2, %s))",
				nestedAll(cel.DefaultComprehensionNestingLimit)),
		},
		{
			name:    "comprehension limit raised via extend",
			extOpts: []cel.EnvOption{cel.ASTValidators(cel.ValidateComprehensionNestingLimit(10))},
			expr:    nestedAll(cel.DefaultComprehensionNestingLimit + 1),
		},
		{
			name:    "comprehension limit lowered via extend",
			extOpts: []cel.EnvOption{cel.ASTValidators(cel.ValidateComprehensionNestingLimit(1))},
			expr:    nestedAll(2),
			wantErr: compErr,
		},
		{
			name:    "comprehension limit disabled",
			extOpts: []cel.EnvOption{cel.ASTValidators(cel.ValidateComprehensionNestingLimit(-1))},
			expr:    nestedAll(20),
		},
		{
			name:    "comprehension limit zero disallows comprehensions",
			extOpts: []cel.EnvOption{cel.ASTValidators(cel.ValidateComprehensionNestingLimit(0))},
			expr:    nestedAll(1),
			wantErr: compErr,
		},
		{
			name:    "comprehension limit set at construction",
			envOpts: []cel.EnvOption{cel.ASTValidators(cel.ValidateComprehensionNestingLimit(2))},
			expr:    nestedAll(3),
			wantErr: compErr,
		},
		{
			name: "bind at default limit",
			expr: nestedBind(cel.DefaultBindNestingLimit),
		},
		{
			name:    "bind exceeds default limit",
			expr:    nestedBind(cel.DefaultBindNestingLimit + 1),
			wantErr: bindErr,
		},
		{
			name:    "bind limit raised via extend",
			extOpts: []cel.EnvOption{cel.ASTValidators(cel.ValidateBindNestingLimit(20))},
			expr:    nestedBind(cel.DefaultBindNestingLimit + 1),
		},
		{
			name:    "bind limit disabled",
			extOpts: []cel.EnvOption{cel.ASTValidators(cel.ValidateBindNestingLimit(-1))},
			expr:    nestedBind(30),
		},
		{
			name:    "bind limit set at construction",
			envOpts: []cel.EnvOption{cel.ASTValidators(cel.ValidateBindNestingLimit(2))},
			expr:    nestedBind(3),
			wantErr: bindErr,
		},
	}
	for _, tst := range tests {
		tc := tst
		t.Run(tc.name, func(t *testing.T) {
			e, err := cel.NewEnv(append([]cel.EnvOption{ext.Bindings()}, tc.envOpts...)...)
			if err != nil {
				t.Fatalf("NewEnv() failed: %v", err)
			}
			if len(tc.extOpts) > 0 {
				e, err = e.Extend(tc.extOpts...)
				if err != nil {
					t.Fatalf("Extend() failed: %v", err)
				}
			}
			_, iss := e.Compile(tc.expr)
			if tc.wantErr == "" {
				if iss.Err() != nil {
					t.Fatalf("Compile(%q) failed: %v", tc.expr, iss.Err())
				}
				return
			}
			if iss.Err() == nil || !strings.Contains(iss.Err().Error(), tc.wantErr) {
				t.Fatalf("Compile(%q) got %v, wanted error containing %q", tc.expr, iss.Err(), tc.wantErr)
			}
		})
	}
}
