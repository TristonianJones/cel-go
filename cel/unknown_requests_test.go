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

package cel

import (
	"testing"

	"cel.dev/cel-go/common/ast"
	"cel.dev/cel-go/common/types"
	"cel.dev/cel-go/common/types/ref"
)

type needRequest string

func (r needRequest) Kind() UnknownKind { return "test.need" }
func (r needRequest) Key() any          { return string(r) }

// TestUnknownRequestsAreLabeledByCall verifies that requests returned by function bindings are
// attributed to the id of their call and propagate through logical operators and comprehensions.
func TestUnknownRequestsAreLabeledByCall(t *testing.T) {
	env, err := NewEnv(
		Variable("x", IntType),
		Function("need",
			Overload("need_string", []*Type{StringType}, BoolType,
				UnaryBinding(func(arg ref.Val) ref.Val {
					return types.NewUnknownRequest(0, needRequest(arg.(types.String)))
				}))),
	)
	if err != nil {
		t.Fatalf("NewEnv() failed: %v", err)
	}
	tests := []struct {
		expr      string
		wantCalls int // distinct call sites holding requests
		wantReqs  int // total requests (not deduplicated)
		wantAttrs bool
	}{
		{expr: `need('a') || need('b')`, wantCalls: 2, wantReqs: 2},
		{expr: `need('a') && need('a')`, wantCalls: 2, wantReqs: 2},
		{expr: `['a', 'b', 'a'].exists(s, need(s))`, wantCalls: 1, wantReqs: 3},
		{expr: `need('a') || x > 0`, wantCalls: 1, wantReqs: 1, wantAttrs: true},
	}
	for _, tc := range tests {
		t.Run(tc.expr, func(t *testing.T) {
			checked, iss := env.Compile(tc.expr)
			if iss.Err() != nil {
				t.Fatalf("Compile() failed: %v", iss.Err())
			}
			callIDs := map[int64]bool{}
			ast.PostOrderVisit(checked.NativeRep().Expr(), ast.NewExprVisitor(func(e ast.Expr) {
				if e.Kind() == ast.CallKind && e.AsCall().FunctionName() == "need" {
					callIDs[e.ID()] = true
				}
			}))
			prg, err := env.Program(checked, EvalOptions(OptPartialEval))
			if err != nil {
				t.Fatalf("Program() failed: %v", err)
			}
			var vars any = NoVars()
			if tc.wantAttrs {
				vars, _ = PartialVars(map[string]any{}, AttributePattern("x"))
			}
			out, _, err := prg.Eval(vars)
			if err != nil {
				t.Fatalf("Eval() failed: %v", err)
			}
			unk, ok := out.(*types.Unknown)
			if !ok {
				t.Fatalf("Eval() = %v; want Unknown", out)
			}
			calls := 0
			for _, id := range unk.IDs() {
				if rs, found := unk.GetRequests(id); found {
					if !callIDs[id] {
						t.Errorf("requests %v recorded at id %d, which is not a need() call", rs, id)
					}
					calls++
				}
			}
			if calls != tc.wantCalls || len(unk.Requests()) != tc.wantReqs {
				t.Errorf("got %d call sites and %d requests in %v; want %d and %d", calls, len(unk.Requests()), unk, tc.wantCalls, tc.wantReqs)
			}
			if _, found := unk.GetRequests(0); found {
				t.Error("requests left unlabeled at id 0")
			}
			if hasAttr := len(unk.IDs()) > calls; hasAttr != tc.wantAttrs {
				t.Errorf("attribute unknowns present = %v; want %v", hasAttr, tc.wantAttrs)
			}
		})
	}
}
