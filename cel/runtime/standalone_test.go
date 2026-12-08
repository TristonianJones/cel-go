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
	"errors"
	"sync"
	"testing"

	"cel.dev/cel-go/common/ast"
	"cel.dev/cel-go/common/operators"
	"cel.dev/cel-go/common/types"

	proto3pb "cel.dev/cel-go/test/proto3pb"
)

func TestNewEnv(t *testing.T) {
	env, err := NewEnv(
		Container("google.expr.proto3.test"),
		Types(&proto3pb.TestAllTypes{}),
	)
	if err != nil {
		t.Fatalf("NewEnv() failed: %v", err)
	}
	// TestAllTypes{single_int64: x + 1}.single_int64 == 3
	fac := ast.NewExprFactory()
	expr := fac.NewCall(1, operators.Equals,
		fac.NewSelect(2,
			fac.NewStruct(3, "TestAllTypes", []ast.EntryExpr{
				fac.NewStructField(4, "single_int64",
					fac.NewCall(5, operators.Add, fac.NewIdent(6, "x"), fac.NewLiteral(7, types.Int(1))),
					false),
			}),
			"single_int64"),
		fac.NewLiteral(8, types.Int(3)),
	)
	out, _, err := mustProgram(t, env, ast.NewAST(expr, nil)).Eval(map[string]any{"x": int64(2)})
	if err != nil || out != types.True {
		t.Errorf("Eval() got (%v, %v), wanted (true, nil)", out, err)
	}

	// The standard environment is shared, and is not modified by the options of another NewEnv.
	other, err := NewEnv()
	if err != nil {
		t.Fatalf("NewEnv() failed: %v", err)
	}
	if _, found := other.CELTypeProvider().FindStructType("google.expr.proto3.test.TestAllTypes"); found {
		t.Error("NewEnv() shared a type registered by another NewEnv() call")
	}
	if other.Container.Name() != "" {
		t.Errorf("NewEnv() got container %q, wanted the default container", other.Container.Name())
	}
}

func TestNewEnvError(t *testing.T) {
	wantErr := errors.New("registry failure")
	defer func(orig func() (*types.Registry, error)) {
		newRegistry = orig
		resetStdEnv()
	}(newRegistry)
	newRegistry = func() (*types.Registry, error) { return nil, wantErr }
	resetStdEnv()
	if _, err := NewEnv(); !errors.Is(err, wantErr) {
		t.Errorf("NewEnv() got %v, wanted %v", err, wantErr)
	}
}

// resetStdEnv clears the cached standard environment so that it is rebuilt on next use.
func resetStdEnv() {
	stdEnvOnce = sync.Once{}
	stdEnv, stdEnvErr = nil, nil
}

func TestStdLib(t *testing.T) {
	fac := ast.NewExprFactory()
	a := ast.NewAST(fac.NewCall(1, operators.Add, fac.NewLiteral(2, types.Int(1)), fac.NewLiteral(3, types.Int(2))), nil)

	custom, err := NewCustomEnv()
	if err != nil {
		t.Fatalf("NewCustomEnv() failed: %v", err)
	}
	if out, _, err := mustProgram(t, custom, a).Eval(NoVars()); err == nil {
		t.Errorf("Eval() without StdLib() got %v, wanted a no such overload error", out)
	}
	std, err := NewCustomEnv(StdLib())
	if err != nil {
		t.Fatalf("NewCustomEnv(StdLib()) failed: %v", err)
	}
	if out, _, err := mustProgram(t, std, a).Eval(NoVars()); err != nil || out != types.Int(3) {
		t.Errorf("Eval() with StdLib() got (%v, %v), wanted (3, nil)", out, err)
	}
}

func TestProgramOptions(t *testing.T) {
	fac := ast.NewExprFactory()
	a := ast.NewAST(fac.NewCall(1, operators.Add, fac.NewIdent(2, "x"), fac.NewIdent(3, "y")), nil)
	env, err := NewEnv(ProgramOptions(Globals(map[string]any{"x": int64(1), "y": int64(2)})))
	if err != nil {
		t.Fatalf("NewEnv() failed: %v", err)
	}
	if out, _, err := mustProgram(t, env, a).Eval(NoVars()); err != nil || out != types.Int(3) {
		t.Errorf("Eval() got (%v, %v), wanted (3, nil)", out, err)
	}
	// Program options supplied to the Program call are applied after the environment's.
	if out, _, err := mustProgram(t, env, a, Globals(map[string]any{"y": int64(10)})).Eval(NoVars()); err != nil || out != types.Int(11) {
		t.Errorf("Eval() got (%v, %v), wanted (11, nil)", out, err)
	}

	// Extended environments inherit, but do not share, the program options.
	ext, err := env.Extend(ProgramOptions(Globals(map[string]any{"x": int64(5)})))
	if err != nil {
		t.Fatalf("Extend() failed: %v", err)
	}
	if out, _, err := mustProgram(t, ext, a).Eval(NoVars()); err != nil || out != types.Int(7) {
		t.Errorf("extended Eval() got (%v, %v), wanted (7, nil)", out, err)
	}
	if out, _, err := mustProgram(t, env, a).Eval(NoVars()); err != nil || out != types.Int(3) {
		t.Errorf("parent Eval() got (%v, %v), wanted (3, nil)", out, err)
	}
	if _, err := NewEnv(ProgramOptions(Globals(123))); err != nil {
		t.Fatalf("NewEnv() failed: %v", err)
	}
	bad, _ := NewEnv(ProgramOptions(Globals(123)))
	if _, err := bad.Program(a); err == nil {
		t.Error("Program() with an invalid environment program option succeeded, wanted error")
	}
}
