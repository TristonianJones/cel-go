// Copyright 2019 Google LLC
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
	"cel.dev/cel-go/cel/runtime"
	"cel.dev/cel-go/cel/typeenv"
	"cel.dev/cel-go/common/ast"
	"cel.dev/cel-go/common/containers"
)

// Program is an evaluable view of an Ast.
//
// Programs support synchronous evaluation via Eval, evaluation with cancellation and timeouts via
// ContextEval, and evaluation of expressions containing asynchronous function calls via
// ConcurrentEval. See runtime.Program for the contract of each method.
type Program = runtime.Program

// Activation used to resolve identifiers by name and references by id.
//
// An Activation is the primary mechanism by which a caller supplies input into a CEL program.
type Activation = runtime.Activation

// NewActivation returns an activation based on a map-based binding where the map keys are
// expected to be qualified names used with ResolveName calls.
//
// The input `bindings` may either be of type `Activation` or `map[string]any`.
//
// Lazy bindings may be supplied within the map-based input in either of the following forms:
// - func() any
// - func() ref.Val
//
// The output of the lazy binding will overwrite the variable reference in the internal map.
//
// Values which are not represented as ref.Val types on input may be adapted to a ref.Val using
// the types.Adapter configured in the environment.
func NewActivation(bindings any) (Activation, error) {
	return runtime.NewActivation(bindings)
}

// PartialActivation extends the Activation interface with a set of unknown AttributePatterns.
type PartialActivation = runtime.PartialActivation

// NoVars returns an empty Activation.
func NoVars() Activation {
	return runtime.NoVars()
}

// PartialVars returns a PartialActivation which contains variables and a set of AttributePattern
// values that indicate variables or parts of variables whose value are not yet known.
//
// This method relies on manually configured sets of missing attribute patterns. For a method which
// infers the missing variables from the input and the configured environment, use Env.PartialVars().
//
// The `vars` value may either be an Activation or any valid input to the NewActivation call.
func PartialVars(vars any,
	unknowns ...*AttributePatternType) (PartialActivation, error) {
	return runtime.PartialVars(vars, unknowns...)
}

// FunctionActivation extends the Activation interface with implementations for the functions
// declared with a late binding.
type FunctionActivation = runtime.FunctionActivation

// LateBoundFunction is the signature required of all late-bound function implementations.
//
// The overload id indicates which of the declared overloads matched the call arguments, which
// permits a single implementation to serve all overloads of the function.
//
// An implementation which depends on the state of the evaluation should capture that state in a
// closure, as the activation is not an input to the call.
type LateBoundFunction = runtime.LateBoundFunction

// FunctionVars returns a FunctionActivation combining the variable bindings from `vars` with
// the late-bound function implementations from `funcs`. FunctionVars support late-bound function
// definitions where the function behavior depends on the context of the evaluation. This can only
// be accomplished by closing over state that is not otherwise exposed to the CEL author or CEL
// runtime.
//
// - Function bindings occupy a namespace separate from variables, allowing a function and a
// variable to share the same qualified name.
// - The `vars` argument may be an Activation or any valid input to NewActivation (e.g. map[string]any).
// - FunctionVars may not be nested, and only one instance of FunctionVars may be supplied to an
// evaluation. FunctionVars returns an error if `vars` already contains function bindings.
//
// Function implementations can capture evaluation-scoped state via closures without exposing that
// state directly as expression variables:
//
//	roles := map[string]string{"tristan": "admin"}
//	act, err := cel.FunctionVars(map[string]any{"user": "tristan"}, map[string]cel.LateBoundFunction{
//	    "role": func(overloadID string, args ...ref.Val) ref.Val {
//	        role, found := roles[string(args[0].(types.String))]
//	        if !found {
//	            return types.NewErr("no role for user: %s", args[0])
//	        }
//	        return types.String(role)
//	    },
//	})
//
// CEL expects that late-bound functions, like regular functions, yield the same output given the same
// input. For example, a function comparing a validity window `valid_until(t)` could be implemented as
// a late-bound function closed over a fixed timestamp value.
func FunctionVars(vars any, funcs map[string]LateBoundFunction) (FunctionActivation, error) {
	return runtime.FunctionVars(vars, funcs)
}

// AttributePattern returns an AttributePattern that matches a top-level variable. The pattern is
// mutable, and its methods support the specification of one or more qualifier patterns.
//
// For example, the AttributePattern(`a`).QualString(`b`) represents a variable access `a` with a
// string field or index qualification `b`. This pattern will match Attributes `a`, and `a.b`,
// but not `a.c`.
//
// When using a CEL expression within a container, e.g. a package or namespace, the variable name
// in the pattern must match the qualified name produced during the variable namespace resolution.
// For example, when variable `a` is declared within an expression whose container is `ns.app`, the
// fully qualified variable name may be `ns.app.a`, `ns.a`, or `a` per the CEL namespace resolution
// rules. Pick the fully qualified variable name that makes sense within the container as the
// AttributePattern `varName` argument.
func AttributePattern(varName string) *AttributePatternType {
	return runtime.AttributePattern(varName)
}

// AttributePatternType represents a top-level variable with an optional set of qualifier patterns.
//
// See the interpreter.AttributePattern and interpreter.AttributeQualifierPattern for more info
// about how to create and manipulate AttributePattern values.
type AttributePatternType = runtime.AttributePatternType

// EvalDetails holds additional information observed during the Eval() call.
//
// State() returns the state of the evaluation, non-nil if the OptTrackState or OptExhaustiveEval
// is specified within EvalOptions.
//
// ActualCost() returns the tracked cost through the course of execution when `CostTracking` is
// enabled. Otherwise, returns nil if the cost was not enabled.
//
// PeakMemory() returns the peak memory watermark observed through the course of execution when
// `MemoryTracking` is enabled. Otherwise, returns nil if memory tracking was not enabled.
type EvalDetails = runtime.EvalDetails

// EvalResult encapsulates the response from a ConcurrentEval call.
type EvalResult = runtime.EvalResult

// newProgram creates a program instance with an environment, an ast, and an optional list of
// ProgramOption values.
//
// If the program cannot be configured the prog will be nil, with a non-nil error response.
func newProgram(e *Env, a *ast.AST, opts []ProgramOption) (Program, error) {
	return planProgram(e, a, runtime.NewCustomEnv, opts)
}

// planProgram plans the AST within the Env's planner runtime environment, see Env.plannerRuntime.
func planProgram(e *Env, a *ast.AST, newRuntime func(...runtime.EnvOption) (*runtime.Env, error), opts []ProgramOption) (Program, error) {
	rt, err := e.plannerRuntime(newRuntime)
	if err != nil {
		return nil, err
	}
	// The environment's cost models precede the caller's options so the caller may override them.
	if len(e.costModel.tracker) > 0 {
		progOpts := make([]ProgramOption, 0, len(opts)+1)
		progOpts = append(progOpts, runtime.CostTrackerOptions(e.costModel.tracker...))
		opts = append(progOpts, opts...)
	}
	return rt.Program(a, opts...)
}

// plannerRuntime caches the runtime environment which plans an Env's programs, along with the Env
// settings it was created from.
type plannerRuntime struct {
	types        *typeenv.Env
	container    *containers.Container
	presenceTest bool
	regexLimit   int
	env          *runtime.Env
}

// plannerRuntime returns a runtime environment, created by newRuntime, which plans programs with
// the Env's function bindings, sealed type environment, and the Env settings which affect
// planning.
//
// The runtime environment is created on first use and reused by later calls, as the settings it
// depends on are fixed once the Env has been configured. It is re-created if any of them have
// changed since, e.g. when a container is assigned to the Env directly.
func (e *Env) plannerRuntime(newRuntime func(...runtime.EnvOption) (*runtime.Env, error)) (*runtime.Env, error) {
	// Build the env's function bindings and shared dispatcher once (pure functions of the env).
	// The dispatcher is identical across every Program() built from the env and read-only during
	// planning, so it is supplied to the runtime as the base dispatcher for its programs.
	sharedDisp, hasAsync, err := e.initDispatcher()
	if err != nil {
		return nil, err
	}
	want := plannerRuntime{
		types:        e.types,
		container:    e.Container,
		presenceTest: e.HasFeature(featureEnableErrorOnBadPresenceTest),
		regexLimit:   max(e.limits[limitRegexProgramSize], 0),
	}
	if cached := e.planner.Load(); cached != nil &&
		cached.types == want.types && cached.container == want.container &&
		cached.presenceTest == want.presenceTest && cached.regexLimit == want.regexLimit {
		return cached.env, nil
	}
	types := e.types
	if e.Container != types.Container() {
		// Plan within a container assigned directly to the Env after it was configured. Extending
		// a type environment with a container cannot fail.
		if ext, err := types.Extend(typeenv.WithContainer(e.Container)); err == nil {
			types = ext
		}
	}
	rt, err := newRuntime(
		runtime.TypeEnv(types),
		runtime.EnableErrorOnBadPresenceTest(want.presenceTest),
		runtime.RegexProgramSizeLimit(want.regexLimit),
		runtime.ProgramOptions(runtime.WithDispatcher(sharedDisp, hasAsync)),
	)
	if err != nil {
		return nil, err
	}
	// Store a copy so that want, which is compared on every call, does not escape to the heap.
	planned := want
	planned.env = rt
	e.planner.Store(&planned)
	return rt, nil
}
