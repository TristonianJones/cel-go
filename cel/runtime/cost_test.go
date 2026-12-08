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

package runtime

import (
	"context"
	"errors"
	"testing"

	"cel.dev/cel-go/common/ast"
	"cel.dev/cel-go/common/cost"
	"cel.dev/cel-go/common/functions"
	"cel.dev/cel-go/common/operators"
	"cel.dev/cel-go/common/types"
	"cel.dev/cel-go/common/types/ref"
	"cel.dev/cel-go/interpreter"
)

// listOfLists returns the AST for `[1, 2].map(x, [x])`.
func listOfLists() *ast.AST {
	fac := ast.NewExprFactory()
	return ast.NewAST(fac.NewComprehension(1,
		fac.NewList(2, []ast.Expr{fac.NewLiteral(3, types.Int(1)), fac.NewLiteral(4, types.Int(2))}, nil),
		"x", "@result",
		fac.NewList(5, nil, nil),
		fac.NewLiteral(6, types.True),
		fac.NewCall(7, operators.Add, fac.NewAccuIdent(8), fac.NewList(9, []ast.Expr{fac.NewIdent(10, "x")}, nil)),
		fac.NewAccuIdent(11),
	), nil)
}

func TestCostTracking(t *testing.T) {
	env := testEnv(t)
	a := allLessThanTwo()

	for _, opt := range []ProgramOption{CostTracking(nil), EvalOptions(OptTrackCost)} {
		prg := mustProgram(t, env, a, opt)
		_, det, err := prg.Eval(NoVars())
		if err != nil {
			t.Fatalf("Eval() failed: %v", err)
		}
		if det.ActualCost() == nil || *det.ActualCost() == 0 {
			t.Errorf("Eval() ActualCost() = %v, wanted > 0", det.ActualCost())
		}
		res := awaitResult(t, prg, context.Background(), NoVars())
		if res.Err != nil || res.EvalDetails.ActualCost() == nil || *res.EvalDetails.ActualCost() == 0 {
			t.Errorf("ConcurrentEval() got (%v, %v), wanted cost > 0", res.EvalDetails.ActualCost(), res.Err)
		}
	}

	t.Run("cost limit", func(t *testing.T) {
		prg := mustProgram(t, env, a, CostLimit(1))
		_, det, err := prg.Eval(NoVars())
		var cancelErr interpreter.EvalCancelledError
		if !errors.As(err, &cancelErr) || cancelErr.Cause != interpreter.CostLimitExceeded {
			t.Errorf("Eval() got %v, wanted CostLimitExceeded", err)
		}
		if det.ActualCost() == nil {
			t.Error("Eval() ActualCost() = nil after exceeding the limit, wanted non-nil")
		}
		res := awaitResult(t, prg, context.Background(), NoVars())
		if !errors.As(res.Err, &cancelErr) || cancelErr.Cause != interpreter.CostLimitExceeded {
			t.Errorf("ConcurrentEval() got %v, wanted CostLimitExceeded", res.Err)
		}
	})

	t.Run("cost estimator", func(t *testing.T) {
		fac := ast.NewExprFactory()
		call := ast.NewAST(fac.NewCall(1, "expensive", fac.NewLiteral(2, types.Int(1))), nil)
		fnEnv := testEnv(t, FunctionBindings(&functions.Overload{
			Operator: "expensive",
			Unary:    func(v ref.Val) ref.Val { return v },
		}))
		_, det, err := mustProgram(t, fnEnv, call, CostTracking(fixedCost(100))).Eval(NoVars())
		if err != nil {
			t.Fatalf("Eval() failed: %v", err)
		}
		if det.ActualCost() == nil || *det.ActualCost() < 100 {
			t.Errorf("ActualCost() = %v, wanted >= 100", det.ActualCost())
		}
	})

	t.Run("tracker options", func(t *testing.T) {
		if _, err := env.Program(a, CostTracking(nil), CostTrackerOptions(cost.Model(cost.Overload("bad_id")))); err == nil {
			t.Error("Program() with an invalid cost tracker option succeeded, wanted error")
		}
		// CostTrackerOptions is a no-op unless cost tracking is enabled.
		if _, det, err := mustProgram(t, env, a, CostTrackerOptions(cost.TrackerLimit(1))).Eval(NoVars()); err != nil || det.ActualCost() != nil {
			t.Errorf("Eval() got (%v, %v), wanted no cost and no error", det.ActualCost(), err)
		}
	})

	t.Run("limit exceeded panic", func(t *testing.T) {
		fac := ast.NewExprFactory()
		call := ast.NewAST(fac.NewCall(1, "cost_panic", fac.NewLiteral(2, types.True)), nil)
		panicEnv := testEnv(t, FunctionBindings(&functions.Overload{
			Operator: "cost_panic",
			Unary: func(ref.Val) ref.Val {
				panic(cost.LimitExceededError{Message: "cost exceeded"})
			},
		}))
		prg := mustProgram(t, panicEnv, call)
		var cancelErr interpreter.EvalCancelledError
		if _, _, err := prg.Eval(NoVars()); !errors.As(err, &cancelErr) || cancelErr.Cause != interpreter.CostLimitExceeded {
			t.Errorf("Eval() got %v, wanted CostLimitExceeded", err)
		}
		res := awaitResult(t, prg, context.Background(), NoVars())
		if !errors.As(res.Err, &cancelErr) || cancelErr.Cause != interpreter.CostLimitExceeded {
			t.Errorf("ConcurrentEval() got %v, wanted CostLimitExceeded", res.Err)
		}
	})
}

func TestCostModel(t *testing.T) {
	fac := ast.NewExprFactory()
	call := ast.NewCheckedAST(
		ast.NewAST(fac.NewCall(1, "modeled", fac.NewLiteral(2, types.Int(1))), nil),
		map[int64]*types.Type{1: types.IntType, 2: types.IntType},
		map[int64]*ast.ReferenceInfo{1: ast.NewFunctionReference("modeled_int")},
	)
	binding := FunctionBindings(&functions.Overload{
		Operator: "modeled_int",
		Unary:    func(v ref.Val) ref.Val { return v },
	})
	actualCost := func(t *testing.T, env *Env) uint64 {
		t.Helper()
		_, det, err := mustProgram(t, env, call, CostTracking(nil)).Eval(NoVars())
		if err != nil {
			t.Fatalf("Eval() failed: %v", err)
		}
		return *det.ActualCost()
	}

	base := testEnv(t, binding)
	baseCost := actualCost(t, base)
	modeled := testEnv(t, binding, CostModel(cost.Overload("modeled_int", cost.EvalCost(cost.Const(50)))))
	if got := actualCost(t, modeled); got < baseCost+49 {
		t.Errorf("ActualCost() with CostModel got %d, wanted at least %d", got, baseCost+49)
	}

	t.Run("extend shares and copies cost config", func(t *testing.T) {
		shared, err := modeled.Extend()
		if err != nil {
			t.Fatalf("Extend() failed: %v", err)
		}
		if got, want := actualCost(t, shared), actualCost(t, modeled); got != want {
			t.Errorf("ActualCost() in extended env got %d, wanted %d", got, want)
		}
		copied, err := modeled.Extend(CostModelVersion(1), CostSizingStrategy(cost.DefaultSizingStrategy()))
		if err != nil {
			t.Fatalf("Extend() failed: %v", err)
		}
		if copied.costConfig == modeled.costConfig {
			t.Error("Extend() with cost options did not copy the cost configuration")
		}
		if modeled.costConfig.version != nil || modeled.costConfig.strategy != nil {
			t.Error("Extend() with cost options modified the parent cost configuration")
		}
	})

	t.Run("no-op options", func(t *testing.T) {
		env := testEnv(t, CostModelVersion(1), CostSizingStrategy(nil))
		ext, err := env.Extend(CostModel(), CostModelVersion(1), CostSizingStrategy(nil))
		if err != nil {
			t.Fatalf("Extend() failed: %v", err)
		}
		if ext.costConfig != env.costConfig {
			t.Error("Extend() with unchanged cost options copied the cost configuration")
		}
	})

	t.Run("invalid model", func(t *testing.T) {
		if _, err := NewCustomEnv(CostModel(cost.Overload(""))); err == nil {
			t.Error("CostModel() with an invalid model succeeded, wanted error")
		}
	})
}

func TestSameSizingStrategy(t *testing.T) {
	def := cost.DefaultSizingStrategy()
	tests := []struct {
		a, b cost.SizingStrategy
		want bool
	}{
		{nil, nil, true},
		{def, nil, false},
		{nil, def, false},
		{def, def, true},
	}
	for _, tc := range tests {
		if got := sameSizingStrategy(tc.a, tc.b); got != tc.want {
			t.Errorf("sameSizingStrategy(%v, %v) got %t, wanted %t", tc.a, tc.b, got, tc.want)
		}
	}
}

func TestMemoryTracking(t *testing.T) {
	env := testEnv(t)
	a := listOfLists()

	for _, opt := range []ProgramOption{MemoryTracking(), EvalOptions(OptTrackMemory)} {
		prg := mustProgram(t, env, a, opt)
		_, det, err := prg.Eval(NoVars())
		if err != nil {
			t.Fatalf("Eval() failed: %v", err)
		}
		if det.PeakMemory() == nil || *det.PeakMemory() == 0 {
			t.Errorf("Eval() PeakMemory() = %v, wanted > 0", det.PeakMemory())
		}
		res := awaitResult(t, prg, context.Background(), NoVars())
		if res.Err != nil || res.EvalDetails.PeakMemory() == nil {
			t.Errorf("ConcurrentEval() got (%v, %v), wanted non-nil peak memory", res.EvalDetails.PeakMemory(), res.Err)
		}
	}

	t.Run("memory limit", func(t *testing.T) {
		prg := mustProgram(t, env, a, MemoryLimit(1))
		var cancelErr interpreter.EvalCancelledError
		if _, _, err := prg.Eval(NoVars()); !errors.As(err, &cancelErr) || cancelErr.Cause != interpreter.MemoryLimitExceeded {
			t.Errorf("Eval() got %v, wanted MemoryLimitExceeded", err)
		}
		res := awaitResult(t, prg, context.Background(), NoVars())
		if !errors.As(res.Err, &cancelErr) || cancelErr.Cause != interpreter.MemoryLimitExceeded {
			t.Errorf("ConcurrentEval() got %v, wanted MemoryLimitExceeded", res.Err)
		}
	})

	t.Run("combined tracking", func(t *testing.T) {
		prg := mustProgram(t, env, a, EvalOptions(OptExhaustiveEval, OptTrackCost, OptTrackMemory))
		_, det, err := prg.Eval(NoVars())
		if err != nil {
			t.Fatalf("Eval() failed: %v", err)
		}
		if det.ActualCost() == nil || det.PeakMemory() == nil || det.State() == nil {
			t.Errorf("Eval() details got (cost=%v, memory=%v, state=%v), wanted all non-nil",
				det.ActualCost(), det.PeakMemory(), det.State())
		}
	})

	t.Run("nil details", func(t *testing.T) {
		var nilDet *EvalDetails
		if nilDet.ActualCost() != nil || nilDet.PeakMemory() != nil {
			t.Error("nil EvalDetails returned non-nil cost or memory")
		}
	})
}

type fixedCost uint64

func (c fixedCost) CallCost(function, overloadID string, args []ref.Val, result ref.Val) *uint64 {
	v := uint64(c)
	return &v
}
