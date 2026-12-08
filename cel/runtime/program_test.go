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
	"reflect"
	"strings"
	"testing"

	"cel.dev/cel-go/cel/typeenv"
	"cel.dev/cel-go/common/ast"
	"cel.dev/cel-go/common/functions"
	"cel.dev/cel-go/common/operators"
	"cel.dev/cel-go/common/overloads"
	"cel.dev/cel-go/common/stdlib/bindings"
	"cel.dev/cel-go/common/types"
	"cel.dev/cel-go/common/types/ref"
	"cel.dev/cel-go/interpreter"

	proto3pb "cel.dev/cel-go/test/proto3pb"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/reflect/protodesc"
	"google.golang.org/protobuf/reflect/protoreflect"
	descpb "google.golang.org/protobuf/types/descriptorpb"
	"google.golang.org/protobuf/types/dynamicpb"
)

// testEnv returns a runtime environment with the standard function bindings and the given options.
func testEnv(t testing.TB, opts ...EnvOption) *Env {
	t.Helper()
	env, err := NewCustomEnv(append([]EnvOption{FunctionBindings(bindings.Overloads()...)}, opts...)...)
	if err != nil {
		t.Fatalf("NewCustomEnv() failed: %v", err)
	}
	return env
}

// withTypes returns a TypeEnv option for a type environment configured with the given options.
func withTypes(t testing.TB, opts ...typeenv.TypeEnvOption) EnvOption {
	t.Helper()
	te, err := typeenv.NewEnv(opts...)
	if err != nil {
		t.Fatalf("typeenv.NewEnv() failed: %v", err)
	}
	return TypeEnv(te)
}

func mustProgram(t testing.TB, env *Env, a *ast.AST, opts ...ProgramOption) Program {
	t.Helper()
	prg, err := env.Program(a, opts...)
	if err != nil {
		t.Fatalf("Program() failed: %v", err)
	}
	return prg
}

// allLessThanTwo returns the AST for `[1, 2, 3].all(x, x < 2)`.
func allLessThanTwo() *ast.AST {
	fac := ast.NewExprFactory()
	comp := fac.NewComprehension(1,
		fac.NewList(2, []ast.Expr{
			fac.NewLiteral(3, types.Int(1)),
			fac.NewLiteral(4, types.Int(2)),
			fac.NewLiteral(5, types.Int(3)),
		}, nil),
		"x", "@result",
		fac.NewLiteral(6, types.True),
		fac.NewCall(7, operators.NotStrictlyFalse, fac.NewAccuIdent(8)),
		fac.NewCall(9, operators.LogicalAnd, fac.NewAccuIdent(10),
			fac.NewCall(11, operators.Less, fac.NewIdent(12, "x"), fac.NewLiteral(13, types.Int(2)))),
		fac.NewAccuIdent(14),
	)
	return ast.NewAST(comp, nil)
}

func TestProgramEval(t *testing.T) {
	env := testEnv(t)
	// x + 1 == 3
	fac := ast.NewExprFactory()
	expr := fac.NewCall(1, operators.Equals,
		fac.NewCall(2, operators.Add, fac.NewIdent(3, "x"), fac.NewLiteral(4, types.Int(1))),
		fac.NewLiteral(5, types.Int(3)),
	)
	prg := mustProgram(t, env, ast.NewAST(expr, nil), EvalOptions(OptOptimize))
	out, det, err := prg.Eval(map[string]any{"x": int64(2)})
	if err != nil || out != types.True {
		t.Fatalf("Eval() got (%v, %v), wanted (true, nil)", out, err)
	}
	if det != nil {
		t.Errorf("Eval() got details %v, wanted nil without state tracking", det)
	}
	if out, _, err := prg.Eval(map[string]any{"x": "2"}); err == nil {
		t.Errorf("Eval() with a string input got %v, wanted error", out)
	}
	if _, _, err := prg.Eval(123); err == nil {
		t.Error("Eval(123) succeeded, wanted an invalid input error")
	}
}

func TestProgramTypes(t *testing.T) {
	env := testEnv(t,
		withTypes(t,
			typeenv.Container("google.expr.proto3.test"),
			typeenv.Types(&proto3pb.TestAllTypes{}),
		),
	)
	// TestAllTypes{single_int64: 42}.single_int64
	fac := ast.NewExprFactory()
	expr := fac.NewSelect(1,
		fac.NewStruct(2, "TestAllTypes", []ast.EntryExpr{
			fac.NewStructField(3, "single_int64", fac.NewLiteral(4, types.Int(42)), false),
		}),
		"single_int64")
	out, _, err := mustProgram(t, env, ast.NewAST(expr, nil)).Eval(NoVars())
	if err != nil || out != types.Int(42) {
		t.Errorf("Eval() got (%v, %v), wanted (42, nil)", out, err)
	}
}

func TestProgramStateTracking(t *testing.T) {
	env := testEnv(t)
	a := allLessThanTwo()

	t.Run("track state", func(t *testing.T) {
		out, det, err := mustProgram(t, env, a, EvalOptions(OptTrackState)).Eval(NoVars())
		if err != nil || out != types.False {
			t.Fatalf("Eval() got (%v, %v), wanted (false, nil)", out, err)
		}
		if v, ok := det.State().Value(1); !ok || v != types.False {
			t.Errorf("State().Value(1) got (%v, %t), wanted (false, true)", v, ok)
		}
		if _, traced := interpreter.TraceRecords(det.State()); traced {
			t.Error("TraceRecords() reported true without OptTraceIterations")
		}
	})

	t.Run("exhaustive eval and tracing", func(t *testing.T) {
		out, det, err := mustProgram(t, env, a, EvalOptions(OptExhaustiveEval, OptTraceIterations)).Eval(NoVars())
		if err != nil || out != types.False {
			t.Fatalf("Eval() got (%v, %v), wanted (false, nil)", out, err)
		}
		records, traced := interpreter.TraceRecords(det.State())
		if !traced {
			t.Fatal("TraceRecords() reported false with OptTraceIterations")
		}
		var keys []int64
		for _, r := range records {
			if r.IsIteration() {
				keys = append(keys, int64(r.Key.(types.Int)))
			}
		}
		if want := []int64{0, 1, 2}; !reflect.DeepEqual(keys, want) {
			t.Errorf("traced iteration keys = %v, wanted %v", keys, want)
		}
	})

	t.Run("nil details", func(t *testing.T) {
		var nilDet *EvalDetails
		if nilDet.State() == nil {
			t.Error("nil EvalDetails.State() returned nil")
		}
	})
}

func TestProgramPartialEval(t *testing.T) {
	env := testEnv(t)
	// x && y with x unknown, y false -> false
	fac := ast.NewExprFactory()
	expr := fac.NewCall(1, operators.LogicalAnd, fac.NewIdent(2, "x"), fac.NewIdent(3, "y"))
	prg := mustProgram(t, env, ast.NewAST(expr, nil), EvalOptions(OptPartialEval))
	vars, err := PartialVars(map[string]any{"y": false}, AttributePattern("x"))
	if err != nil {
		t.Fatalf("PartialVars() failed: %v", err)
	}
	if out, _, err := prg.Eval(vars); err != nil || out != types.False {
		t.Errorf("Eval() got (%v, %v), wanted (false, nil)", out, err)
	}
	vars, err = PartialVars(map[string]any{"y": true}, AttributePattern("x"))
	if err != nil {
		t.Fatalf("PartialVars() failed: %v", err)
	}
	if out, _, err := prg.Eval(vars); err != nil || !types.IsUnknown(out) {
		t.Errorf("Eval() got (%v, %v), wanted (unknown, nil)", out, err)
	}
}

func TestProgramContextEval(t *testing.T) {
	env := testEnv(t)
	prg := mustProgram(t, env, allLessThanTwo(), InterruptCheckFrequency(1))
	if out, _, err := prg.ContextEval(context.Background(), NoVars()); err != nil || out != types.False {
		t.Errorf("ContextEval() got (%v, %v), wanted (false, nil)", out, err)
	}
	ctx, cancel := context.WithCancelCause(context.Background())
	cause := errors.New("stop")
	cancel(cause)
	_, _, err := prg.ContextEval(ctx, NoVars())
	if !errors.Is(err, interpreter.InterruptError{}) || !errors.Is(err, cause) {
		t.Errorf("ContextEval(cancelled) got %v, wanted InterruptError wrapping the cause", err)
	}
	//lint:ignore SA1012 testing the nil context check
	if _, _, err := prg.ContextEval(nil, NoVars()); err == nil { //nolint:staticcheck
		t.Error("ContextEval(nil) succeeded, wanted error")
	}
	if _, _, err := prg.ContextEval(context.Background(), 123); err == nil {
		t.Error("ContextEval(123) succeeded, wanted an invalid input error")
	}
}

func TestProgramFunctions(t *testing.T) {
	doubleIt := func(factor types.Int) *functions.Overload {
		return &functions.Overload{
			Operator: "double_it",
			Unary: func(v ref.Val) ref.Val {
				return v.(types.Int) * factor
			},
		}
	}
	fac := ast.NewExprFactory()
	a := ast.NewAST(fac.NewCall(1, "double_it", fac.NewIdent(2, "x")), nil)
	vars := map[string]any{"x": int64(5)}

	env, err := NewCustomEnv(FunctionBindings(nil, doubleIt(2)))
	if err != nil {
		t.Fatalf("NewCustomEnv() failed: %v", err)
	}
	prg := mustProgram(t, env, a)
	if out, _, err := prg.Eval(vars); err != nil || out != types.Int(10) {
		t.Fatalf("Eval() got (%v, %v), wanted (10, nil)", out, err)
	}

	t.Run("extend shares bindings", func(t *testing.T) {
		ext, err := env.Extend()
		if err != nil {
			t.Fatalf("Extend() failed: %v", err)
		}
		if out, _, err := mustProgram(t, ext, a).Eval(vars); err != nil || out != types.Int(10) {
			t.Errorf("Eval() got (%v, %v), wanted (10, nil)", out, err)
		}
	})

	t.Run("extend replaces binding", func(t *testing.T) {
		ext, err := env.Extend(FunctionBindings(doubleIt(3)))
		if err != nil {
			t.Fatalf("Extend() failed: %v", err)
		}
		if out, _, err := mustProgram(t, ext, a).Eval(vars); err != nil || out != types.Int(15) {
			t.Errorf("Eval() got (%v, %v), wanted (15, nil)", out, err)
		}
		// The parent environment is unaffected.
		if out, _, err := mustProgram(t, env, a).Eval(vars); err != nil || out != types.Int(10) {
			t.Errorf("parent Eval() got (%v, %v), wanted (10, nil)", out, err)
		}
	})

	t.Run("program functions override bindings", func(t *testing.T) {
		if out, _, err := mustProgram(t, env, a, Functions(doubleIt(4))).Eval(vars); err != nil || out != types.Int(20) {
			t.Errorf("Eval() got (%v, %v), wanted (20, nil)", out, err)
		}
	})

	t.Run("duplicate program functions", func(t *testing.T) {
		if _, err := env.Program(a, Functions(doubleIt(4), doubleIt(5))); err == nil {
			t.Error("Program() with duplicate Functions succeeded, wanted error")
		}
	})

	t.Run("with dispatcher", func(t *testing.T) {
		disp := interpreter.NewDispatcher()
		if err := disp.Add(doubleIt(6)); err != nil {
			t.Fatalf("disp.Add() failed: %v", err)
		}
		if out, _, err := mustProgram(t, env, a, WithDispatcher(disp, false)).Eval(vars); err != nil || out != types.Int(30) {
			t.Errorf("Eval() got (%v, %v), wanted (30, nil)", out, err)
		}
	})

	t.Run("panic recovery", func(t *testing.T) {
		panicEnv, err := NewCustomEnv(FunctionBindings(&functions.Overload{
			Operator: "double_it",
			Unary:    func(ref.Val) ref.Val { panic("boom") },
		}))
		if err != nil {
			t.Fatalf("NewCustomEnv() failed: %v", err)
		}
		if _, _, err := mustProgram(t, panicEnv, a).Eval(vars); err == nil || !strings.Contains(err.Error(), "internal error: boom") {
			t.Errorf("Eval() got %v, wanted internal error: boom", err)
		}
		cancelEnv, err := NewCustomEnv(FunctionBindings(&functions.Overload{
			Operator: "double_it",
			Unary: func(ref.Val) ref.Val {
				panic(interpreter.EvalCancelledError{Cause: interpreter.CostLimitExceeded, Message: "cancelled"})
			},
		}))
		if err != nil {
			t.Fatalf("NewCustomEnv() failed: %v", err)
		}
		var cancelErr interpreter.EvalCancelledError
		if _, _, err := mustProgram(t, cancelEnv, a).Eval(vars); !errors.As(err, &cancelErr) {
			t.Errorf("Eval() got %v, wanted EvalCancelledError", err)
		}
	})
}

func TestProgramGlobals(t *testing.T) {
	env := testEnv(t)
	fac := ast.NewExprFactory()
	a := ast.NewAST(fac.NewCall(1, operators.Add, fac.NewIdent(2, "x"), fac.NewIdent(3, "y")), nil)
	prg := mustProgram(t, env, a,
		Globals(map[string]any{"x": int64(1), "y": int64(2)}),
		Globals(map[string]any{"y": int64(3)}),
	)
	if out, _, err := prg.Eval(NoVars()); err != nil || out != types.Int(4) {
		t.Errorf("Eval() got (%v, %v), wanted (4, nil)", out, err)
	}
	if out, _, err := prg.Eval(map[string]any{"x": int64(10)}); err != nil || out != types.Int(13) {
		t.Errorf("Eval() with shadowed global got (%v, %v), wanted (13, nil)", out, err)
	}
	if _, err := env.Program(a, Globals(123)); err == nil {
		t.Error("Globals(123) succeeded, wanted error")
	}
	f1, _ := FunctionVars(map[string]any{}, map[string]LateBoundFunction{})
	f2, _ := FunctionVars(map[string]any{}, map[string]LateBoundFunction{})
	if _, err := env.Program(a, Globals(f1), Globals(f2)); err == nil {
		t.Error("Globals() with two function activations succeeded, wanted error")
	}
	// Function bindings may be supplied by the globals or the input, but not both.
	fnPrg := mustProgram(t, env, a, Globals(f1))
	if _, _, err := fnPrg.Eval(f2); err == nil {
		t.Error("Eval() with function bindings in the globals and input succeeded, wanted error")
	}
	if _, _, err := fnPrg.ContextEval(context.Background(), f2); err == nil {
		t.Error("ContextEval() with function bindings in the globals and input succeeded, wanted error")
	}
}

func TestProgramDecorators(t *testing.T) {
	env := testEnv(t)
	fac := ast.NewExprFactory()
	a := ast.NewAST(fac.NewLiteral(1, types.Int(1)), nil)
	var v1, v2 bool
	prg := mustProgram(t, env, a,
		CustomDecorator(func(i interpreter.Interpretable) (interpreter.Interpretable, error) {
			v1 = true
			return i, nil
		}),
		CustomDecoratorV2(func(i interpreter.InterpretableV2) (interpreter.InterpretableV2, error) {
			v2 = true
			return i, nil
		}),
	)
	if out, _, err := prg.Eval(NoVars()); err != nil || out != types.Int(1) {
		t.Errorf("Eval() got (%v, %v), wanted (1, nil)", out, err)
	}
	if !v1 || !v2 {
		t.Errorf("decorators applied got (%t, %t), wanted (true, true)", v1, v2)
	}
}

func TestProgramOptimize(t *testing.T) {
	env := testEnv(t)
	fac := ast.NewExprFactory()
	list := func(id int64) ast.Expr {
		return fac.NewList(id, []ast.Expr{fac.NewLiteral(id+1, types.Int(1)), fac.NewLiteral(id+2, types.Int(2))}, nil)
	}
	tests := []struct {
		name string
		expr ast.Expr
		want ref.Val
	}{
		{
			name: "list literal",
			expr: fac.NewCall(1, overloads.Size, list(2)),
			want: types.Int(2),
		},
		{
			name: "map literal",
			expr: fac.NewCall(1, overloads.Size, fac.NewMap(2, []ast.EntryExpr{
				fac.NewMapEntry(3, fac.NewLiteral(4, types.String("k")), fac.NewLiteral(5, types.Int(1)), false),
			})),
			want: types.Int(1),
		},
		{
			name: "set membership",
			expr: fac.NewCall(1, operators.In, fac.NewIdent(2, "x"), list(3)),
			want: types.True,
		},
		{
			name: "type conversion",
			expr: fac.NewCall(1, overloads.TypeConvertInt, fac.NewLiteral(2, types.String("42"))),
			want: types.Int(42),
		},
		{
			name: "no optimization targets",
			expr: fac.NewCall(1, operators.Add, fac.NewIdent(2, "x"), fac.NewLiteral(3, types.Int(1))),
			want: types.Int(3),
		},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			prg := mustProgram(t, env, ast.NewAST(tc.expr, nil), EvalOptions(OptOptimize))
			out, _, err := prg.Eval(map[string]any{"x": int64(2)})
			if err != nil || out.Equal(tc.want) != types.True {
				t.Errorf("Eval() got (%v, %v), wanted (%v, nil)", out, err, tc.want)
			}
		})
	}
}

func TestProgramRegex(t *testing.T) {
	fac := ast.NewExprFactory()
	matches := func(pattern string) *ast.AST {
		return ast.NewAST(fac.NewCall(1, overloads.Matches, fac.NewIdent(2, "s"), fac.NewLiteral(3, types.String(pattern))), nil)
	}
	env := testEnv(t, RegexProgramSizeLimit(100))
	for _, opt := range []ProgramOption{
		EvalOptions(OptOptimize),
		OptimizeRegex(interpreter.MatchesRegexOptimization),
	} {
		prg := mustProgram(t, env, matches("^a+$"), opt)
		if out, _, err := prg.Eval(map[string]any{"s": "aaa"}); err != nil || out != types.True {
			t.Errorf("Eval() got (%v, %v), wanted (true, nil)", out, err)
		}
		if _, err := env.Program(matches("("), opt); err == nil {
			t.Error("Program() with an invalid constant regex succeeded, wanted error")
		}
	}
	tiny := testEnv(t, RegexProgramSizeLimit(1))
	if _, err := tiny.Program(matches("^a+b+c+$"), EvalOptions(OptOptimize)); err == nil {
		t.Error("Program() exceeding the regex program size limit succeeded, wanted error")
	}
	if _, err := NewCustomEnv(RegexProgramSizeLimit(-1)); err == nil {
		t.Error("RegexProgramSizeLimit(-1) succeeded, wanted error")
	}
}

func TestProgramPresenceTest(t *testing.T) {
	// has(x.y) where x is an int
	fac := ast.NewExprFactory()
	a := ast.NewAST(fac.NewPresenceTest(1, fac.NewIdent(2, "x"), "y"), nil)
	vars := map[string]any{"x": int64(1)}
	if _, _, err := mustProgram(t, testEnv(t), a).Eval(vars); err != nil {
		t.Errorf("Eval() got error %v, wanted none", err)
	}
	strict := testEnv(t, EnableErrorOnBadPresenceTest(true))
	if _, _, err := mustProgram(t, strict, a).Eval(vars); err == nil {
		t.Error("Eval() with EnableErrorOnBadPresenceTest(true) succeeded, wanted error")
	}
}

func TestProgramJSONFieldNames(t *testing.T) {
	msg := &proto3pb.TestAllTypes{SingleInt64: 99}
	fac := ast.NewExprFactory()
	info := ast.NewSourceInfo(nil)
	info.AddExtension(ast.NewExtension("json_name", ast.NewExtensionVersion(1, 1), ast.ComponentRuntime))
	a := ast.NewAST(fac.NewSelect(1, fac.NewIdent(2, "msg"), "singleInt64"), info)

	env := testEnv(t, withTypes(t, typeenv.Types(msg), typeenv.JSONFieldNames(true)))
	if out, _, err := mustProgram(t, env, a).Eval(map[string]any{"msg": msg}); err != nil || out != types.Int(99) {
		t.Errorf("Eval() got (%v, %v), wanted (99, nil)", out, err)
	}
	if _, err := testEnv(t, withTypes(t, typeenv.Types(msg))).Program(a); err == nil {
		t.Error("Program(json_name) without JSONFieldNames(true) succeeded, wanted error")
	}
}

func TestContextProtoVars(t *testing.T) {
	msg := &proto3pb.TestAllTypes{SingleInt64: 99}
	fac := ast.NewExprFactory()
	env := testEnv(t, withTypes(t, typeenv.Types(msg)))

	vars, err := ContextProtoVars(msg)
	if err != nil {
		t.Fatalf("ContextProtoVars() failed: %v", err)
	}
	prg := mustProgram(t, env, ast.NewAST(fac.NewIdent(1, "single_int64"), nil))
	if out, _, err := prg.Eval(vars); err != nil || out != types.Int(99) {
		t.Errorf("Eval() got (%v, %v), wanted (99, nil)", out, err)
	}

	jsonVars, err := ContextProtoVars(msg, types.JSONFieldNames(true))
	if err != nil {
		t.Fatalf("ContextProtoVars(JSONFieldNames) failed: %v", err)
	}
	jsonPrg := mustProgram(t, env, ast.NewAST(fac.NewIdent(1, "singleInt64"), nil))
	if out, _, err := jsonPrg.Eval(jsonVars); err != nil || out != types.Int(99) {
		t.Errorf("Eval() got (%v, %v), wanted (99, nil)", out, err)
	}

	if vars, err := ContextProtoVars(nil); err != nil || vars == nil {
		t.Errorf("ContextProtoVars(nil) got (%v, %v), wanted an empty activation", vars, err)
	}

	t.Run("registry option error", func(t *testing.T) {
		wantErr := errors.New("bad option")
		badOpt := func(*types.Registry) (*types.Registry, error) { return nil, wantErr }
		if _, err := ContextProtoVars(msg, badOpt); !errors.Is(err, wantErr) {
			t.Errorf("ContextProtoVars() got %v, wanted %v", err, wantErr)
		}
	})

	// Registry options may redefine the context message type, in which case the fields of the
	// input message may not be found, or may not be readable.
	dynFile := func(file, field, jsonName string) protoreflect.FileDescriptor {
		t.Helper()
		fd, err := protodesc.NewFile(&descpb.FileDescriptorProto{
			Name:    proto.String(file),
			Package: proto.String("dyn"),
			Syntax:  proto.String("proto3"),
			MessageType: []*descpb.DescriptorProto{{
				Name: proto.String("Msg"),
				Field: []*descpb.FieldDescriptorProto{{
					Name:     proto.String(field),
					Number:   proto.Int32(1),
					Label:    descpb.FieldDescriptorProto_LABEL_OPTIONAL.Enum(),
					Type:     descpb.FieldDescriptorProto_TYPE_INT64.Enum(),
					JsonName: proto.String(jsonName),
				}},
			}},
		}, nil)
		if err != nil {
			t.Fatalf("protodesc.NewFile() failed: %v", err)
		}
		return fd
	}
	redefine := func(fd protoreflect.FileDescriptor, jsonNames bool) types.RegistryOption {
		return func(r *types.Registry) (*types.Registry, error) {
			if err := r.RegisterDescriptor(fd); err != nil {
				return nil, err
			}
			return r, r.WithJSONFieldNames(jsonNames)
		}
	}
	dynMsg := dynamicpb.NewMessage(dynFile("dyn.proto", "id_val", "idVal").Messages().Get(0))

	t.Run("dynamic message", func(t *testing.T) {
		vars, err := ContextProtoVars(dynMsg)
		if err != nil {
			t.Fatalf("ContextProtoVars() failed: %v", err)
		}
		if v, found := vars.ResolveName("id_val"); !found || v != int64(0) {
			t.Errorf("ResolveName('id_val') got (%v, %t), wanted (0, true)", v, found)
		}
	})

	t.Run("no such field", func(t *testing.T) {
		opt := redefine(dynFile("other.proto", "other", "other"), false)
		if _, err := ContextProtoVars(dynMsg, opt); err == nil || !strings.Contains(err.Error(), "no such field") {
			t.Errorf("ContextProtoVars() got %v, wanted a no such field error", err)
		}
	})

	t.Run("field getter error", func(t *testing.T) {
		// The redefined field shares the JSON name of the input field, but not its proto name.
		opt := redefine(dynFile("other.proto", "other", "idVal"), true)
		if _, err := ContextProtoVars(dynMsg, opt); err == nil || !strings.Contains(err.Error(), "unsupported field selection target") {
			t.Errorf("ContextProtoVars() got %v, wanted an unsupported field selection error", err)
		}
	})
}

func TestNilProgram(t *testing.T) {
	var prg Program = (*prog)(nil)
	if _, _, err := prg.Eval(NoVars()); err == nil || !strings.Contains(err.Error(), "program is nil") {
		t.Errorf("prg.Eval() got error %v, wanted error containing 'program is nil'", err)
	}
	if _, _, err := prg.ContextEval(context.Background(), NoVars()); err == nil || !strings.Contains(err.Error(), "program is nil") {
		t.Errorf("prg.ContextEval() got error %v, wanted error containing 'program is nil'", err)
	}
}
