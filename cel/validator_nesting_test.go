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
	"fmt"
	"math/rand"
	"reflect"
	"testing"

	"cel.dev/cel-go/common"
	"cel.dev/cel-go/common/ast"
	"cel.dev/cel-go/common/types"
)

// legacyComprehensionNestingErrors is the ast.NavigateAST based implementation of the
// comprehension nesting limit validator which nestingWalker replaced. It is retained as a
// reference to verify that the single-pass walk reports identical errors.
func legacyComprehensionNestingErrors(a *ast.AST, limit int, iss *Issues) {
	root := ast.NavigateAST(a)
	comprehensions := ast.MatchDescendants(root, ast.KindMatcher(ast.ComprehensionKind))
	if len(comprehensions) <= limit {
		return
	}
	for _, comp := range comprehensions {
		count := 0
		e := comp
		hasParent := true
		for hasParent {
			if e.Kind() != ast.ComprehensionKind {
				e, hasParent = e.Parent()
				continue
			}
			if isEmptyRangeComprehension(e) {
				e, hasParent = e.Parent()
				continue
			}
			count++
			if count > limit {
				iss.ReportErrorAtID(comp.ID(), "comprehension exceeds nesting limit")
				break
			}
			e, hasParent = e.Parent()
		}
	}
}

// legacyBindNestingErrors is the ast.NavigateAST based implementation of the cel.bind nesting
// limit validator which nestingWalker replaced.
func legacyBindNestingErrors(a *ast.AST, limit int, iss *Issues) {
	root := ast.NavigateAST(a)
	comprehensions := ast.MatchDescendants(root, ast.KindMatcher(ast.ComprehensionKind))
	var celBinds []ast.NavigableExpr
	for _, comp := range comprehensions {
		if isCelBind(comp) {
			celBinds = append(celBinds, comp)
		}
	}
	if len(celBinds) <= limit {
		return
	}
	for _, comp := range celBinds {
		count := 0
		e := comp
		hasParent := true
		for hasParent {
			if isCelBind(e) {
				count++
				if count > limit {
					iss.ReportErrorAtID(comp.ID(), "cel.bind exceeds nesting limit")
					break
				}
			}
			e, hasParent = e.Parent()
		}
	}
}

// testBindMacro mirrors the ext.Bindings() cel.bind() expansion, which cannot be imported here.
var testBindMacro = GlobalMacro("bind", 3,
	func(mef MacroExprFactory, _ ast.Expr, args []ast.Expr) (ast.Expr, *common.Error) {
		return mef.NewComprehension(
			mef.NewList(),
			unusedIterVar,
			args[0].AsIdent(),
			args[1],
			mef.NewLiteral(types.False),
			mef.NewIdent(args[0].AsIdent()),
			args[2],
		), nil
	})

type nestingGen struct {
	r    *rand.Rand
	vars int
}

func (g *nestingGen) expr(depth int) string {
	if depth == 0 {
		return "x"
	}
	g.vars++
	v := fmt.Sprintf("v%d", g.vars)
	switch g.r.Intn(11) {
	case 0:
		return "x"
	case 1:
		return fmt.Sprintf("[%s, %s]", g.expr(depth-1), g.expr(depth-1))
	case 2:
		return fmt.Sprintf("{%s: %s}", g.expr(depth-1), g.expr(depth-1))
	case 3:
		return fmt.Sprintf("(%s).f", g.expr(depth-1))
	case 4:
		return fmt.Sprintf("f(%s, %s)", g.expr(depth-1), g.expr(depth-1))
	case 5:
		return fmt.Sprintf("(%s).exists(%s, %s)", g.expr(depth-1), v, g.expr(depth-1))
	case 6:
		return fmt.Sprintf("(%s).map(%s, %s)", g.expr(depth-1), v, g.expr(depth-1))
	case 7:
		return fmt.Sprintf("bind(%s, %s, %s)", v, g.expr(depth-1), g.expr(depth-1))
	case 8:
		// Empty-range comprehensions which are not cel.bind() calls.
		return fmt.Sprintf("[].all(%s, %s)", v, g.expr(depth-1))
	case 9:
		return fmt.Sprintf("Msg{f: %s}", g.expr(depth-1))
	default:
		return fmt.Sprintf("(%s).g(%s)", g.expr(depth-1), g.expr(depth-1))
	}
}

func nestingErrors(t *testing.T, a *ast.AST, fn func(*ast.AST, *Issues)) []common.Error {
	t.Helper()
	iss := NewIssuesWithSourceInfo(common.NewErrors(common.NewTextSource("")), a.SourceInfo())
	fn(a, iss)
	var out []common.Error
	for _, err := range iss.Errors() {
		out = append(out, *err)
	}
	return out
}

// TestNestingWalkerMatchesLegacy verifies that the single-pass nesting limit validators report the
// same errors, in the same order, as the ast.NavigateAST based implementations they replaced.
func TestNestingWalkerMatchesLegacy(t *testing.T) {
	e, err := NewEnv(Macros(testBindMacro))
	if err != nil {
		t.Fatalf("NewEnv() failed: %v", err)
	}
	g := &nestingGen{r: rand.New(rand.NewSource(1))}
	sawComp, sawBind := 0, 0
	for i := 0; i < 3000; i++ {
		src := g.expr(1 + g.r.Intn(7))
		parsed, iss := e.Parse(src)
		if iss.Err() != nil {
			t.Fatalf("Parse(%q) failed: %v", src, iss.Err())
		}
		a := parsed.NativeRep()
		for limit := 0; limit <= 4; limit++ {
			want := nestingErrors(t, a, func(a *ast.AST, iss *Issues) {
				legacyComprehensionNestingErrors(a, limit, iss)
			})
			got := nestingErrors(t, a, func(a *ast.AST, iss *Issues) {
				nestingLimitValidator{limit: limit}.Validate(e, nil, a, iss)
			})
			if !reflect.DeepEqual(got, want) {
				t.Fatalf("comprehension limit %d on %q: got %v, wanted %v", limit, src, got, want)
			}
			sawComp += len(want)

			want = nestingErrors(t, a, func(a *ast.AST, iss *Issues) {
				legacyBindNestingErrors(a, limit, iss)
			})
			got = nestingErrors(t, a, func(a *ast.AST, iss *Issues) {
				bindNestingLimitValidator{limit: limit}.Validate(e, nil, a, iss)
			})
			if !reflect.DeepEqual(got, want) {
				t.Fatalf("bind limit %d on %q: got %v, wanted %v", limit, src, got, want)
			}
			sawBind += len(want)
		}
	}
	// Guard against a generator which never exercises the error paths.
	if sawComp == 0 || sawBind == 0 {
		t.Fatalf("generator produced no limit violations: comprehension=%d, bind=%d", sawComp, sawBind)
	}
}

// TestNestingValidatorsNoAllocs verifies that the nesting limit validators allocate nothing when
// the expression is within the limits.
func TestNestingValidatorsNoAllocs(t *testing.T) {
	e, err := NewEnv(Variable("x", ListType(StringType)), Macros(testBindMacro))
	if err != nil {
		t.Fatalf("NewEnv() failed: %v", err)
	}
	checked, iss := e.Compile(`bind(y, x.filter(s, s.startsWith('a')), y.map(s, s + 'b').exists(s, s.size() > 3))`)
	if iss.Err() != nil {
		t.Fatalf("Compile() failed: %v", iss.Err())
	}
	a := checked.NativeRep()
	issues := NewIssuesWithSourceInfo(common.NewErrors(checked.Source()), a.SourceInfo())
	comp := nestingLimitValidator{limit: DefaultComprehensionNestingLimit}
	bind := bindNestingLimitValidator{limit: DefaultBindNestingLimit}
	allocs := testing.AllocsPerRun(100, func() {
		comp.Validate(e, nil, a, issues)
		bind.Validate(e, nil, a, issues)
	})
	if allocs != 0 {
		t.Errorf("nesting validators allocated %v times per run, wanted 0", allocs)
	}
	if len(issues.Errors()) != 0 {
		t.Errorf("nesting validators reported errors: %v", issues.Errors())
	}
}
