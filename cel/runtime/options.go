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
	"fmt"
	"reflect"

	"cel.dev/cel-go/cel/async"
	"cel.dev/cel-go/common/containers"
	"cel.dev/cel-go/common/cost"
	"cel.dev/cel-go/common/functions"
	"cel.dev/cel-go/common/stdlib/bindings"
	"cel.dev/cel-go/common/types"
	"cel.dev/cel-go/common/types/pb"
	"cel.dev/cel-go/common/types/ref"
	"cel.dev/cel-go/interpreter"

	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/reflect/protodesc"
	"google.golang.org/protobuf/reflect/protoreflect"
	"google.golang.org/protobuf/reflect/protoregistry"

	descpb "google.golang.org/protobuf/types/descriptorpb"
)

// EnvOption is a functional interface for configuring the runtime environment.
type EnvOption func(e *Env) (*Env, error)

// StdLib adds the function bindings for the CEL standard library to the environment.
func StdLib() EnvOption {
	return FunctionBindings(bindings.Overloads()...)
}

// FunctionBindings adds one or more function overload implementations to the environment.
//
// An overload with the same Operator as an existing binding replaces it.
func FunctionBindings(funcs ...*functions.Overload) EnvOption {
	return func(e *Env) (*Env, error) {
		e.ensureMutableBindings()
		for _, fn := range funcs {
			if fn != nil {
				e.bindings[fn.Operator] = fn
			}
		}
		return e, nil
	}
}

// Container sets the container for resolving variable names. Defaults to an empty container.
//
// If all references within an expression are relative to a protocol buffer package, then
// specifying a container of `google.type` would make it possible to write expressions such as
// `Expr{expression: 'a < b'}` instead of having to write `google.type.Expr{...}`.
func Container(name string) EnvOption {
	return func(e *Env) (*Env, error) {
		cont, err := e.Container.Extend(containers.Name(name))
		if err != nil {
			return nil, err
		}
		e.Container = cont
		return e, nil
	}
}

// Abbrevs configures a set of simple names as abbreviations for fully-qualified names.
//
// See cel.Abbrevs for the rules which govern abbreviations.
func Abbrevs(qualifiedNames ...string) EnvOption {
	return func(e *Env) (*Env, error) {
		cont, err := e.Container.Extend(containers.Abbrevs(qualifiedNames...))
		if err != nil {
			return nil, err
		}
		e.Container = cont
		return e, nil
	}
}

// CustomTypeAdapter swaps the default types.Adapter implementation with a custom one.
//
// Note: This option must be specified before the Types and TypeDescs options when used together.
func CustomTypeAdapter(adapter types.Adapter) EnvOption {
	return func(e *Env) (*Env, error) {
		if adapter == nil {
			return nil, errors.New("custom type adapter must not be nil")
		}
		e.adapter = adapter
		return e, nil
	}
}

// CustomTypeProvider replaces the types.Provider implementation with a custom one.
//
// The `provider` variable type may either be types.Provider or ref.TypeProvider (deprecated)
//
// Note: This option must be specified before the Types and TypeDescs options when used together.
func CustomTypeProvider(provider any) EnvOption {
	return func(e *Env) (*Env, error) {
		if provider == nil {
			return nil, errors.New("custom type provider must not be nil")
		}
		var err error
		e.provider, err = maybeInteropProvider(provider)
		return e, err
	}
}

// NativeTypeDesc describes a native Go struct type for registration with CEL.
type NativeTypeDesc = types.NativeTypeDesc

// NativeTypeOption is a functional option for configuring handling of native types.
type NativeTypeOption = types.NativeTypeOption

var (
	// NativeTypeAlias configures a custom CEL type name (alias) for a native type descriptor.
	NativeTypeAlias = types.NativeTypeAlias
)

// NativeTypeFor constructs a NativeTypeDesc for a Go struct type T with the given options.
func NativeTypeFor[T any](opts ...NativeTypeOption) *NativeTypeDesc {
	return types.NativeTypeFor[T](opts...)
}

// protoTypeRegistry is an internal-only interface containing the minimum methods required to support
// custom types. It is a subset of methods from ref.TypeRegistry.
type protoTypeRegistry interface {
	RegisterDescriptor(protoreflect.FileDescriptor) error
	RegisterType(...ref.Type) error
}

type nativeTypeRegistry interface {
	RegisterNativeType(reflect.Type, ...types.NativeTypeOption) error
	RegisterNativeTypeDesc(*types.NativeTypeDesc) error
}

// Types adds one or more type declarations to the environment, allowing for construction of
// type-literals whose definitions are included in the common expression built-in set.
//
// The input types may either be instances of `proto.Message`, `ref.Type`, `reflect.Type`, or `*NativeTypeDesc`.
// Any other type provided to this option will result in an error.
//
// Well-known protobuf types within the `google.protobuf.*` package are included in the standard
// environment by default.
//
// Note: This option must be specified after the CustomTypeProvider option when used together.
func Types(addTypes ...any) EnvOption {
	return func(e *Env) (*Env, error) {
		reg, isReg := e.provider.(protoTypeRegistry)
		if !isReg {
			return nil, fmt.Errorf("custom types not supported by provider: %T", e.provider)
		}
		for _, t := range addTypes {
			switch v := t.(type) {
			case proto.Message:
				fdMap := pb.CollectFileDescriptorSet(v)
				for _, fd := range fdMap {
					err := reg.RegisterDescriptor(fd)
					if err != nil {
						return nil, err
					}
				}
			case ref.Type:
				err := reg.RegisterType(v)
				if err != nil {
					return nil, err
				}
			case reflect.Type:
				nreg, isNReg := e.provider.(nativeTypeRegistry)
				if !isNReg {
					return nil, fmt.Errorf("native types not supported by provider: %T", e.provider)
				}
				err := nreg.RegisterNativeType(v)
				if err != nil {
					return nil, err
				}
			case *types.NativeTypeDesc:
				nreg, isNReg := e.provider.(nativeTypeRegistry)
				if !isNReg {
					return nil, fmt.Errorf("native types not supported by provider: %T", e.provider)
				}
				err := nreg.RegisterNativeTypeDesc(v)
				if err != nil {
					return nil, err
				}
			default:
				return nil, fmt.Errorf("unsupported type: %T", t)
			}
		}
		return e, nil
	}
}

// TypeDescs adds type declarations from any protoreflect.FileDescriptor, protoregistry.Files,
// google.protobuf.FileDescriptorProto or google.protobuf.FileDescriptorSet provided.
//
// Note that messages instantiated from these descriptors will be *dynamicpb.Message values
// rather than the concrete message type.
//
// TypeDescs are hermetic to a single Env object, but may be copied to other Env values via
// extension or by re-using the same EnvOption with another NewEnv() call.
func TypeDescs(descs ...any) EnvOption {
	return func(e *Env) (*Env, error) {
		reg, isReg := e.provider.(protoTypeRegistry)
		if !isReg {
			return nil, fmt.Errorf("custom types not supported by provider: %T", e.provider)
		}
		// Scan the input descriptors for FileDescriptorProto messages and accumulate them into a
		// synthetic FileDescriptorSet as the FileDescriptorProto messages may refer to each other
		// and will not resolve properly unless they are part of the same set.
		var fds *descpb.FileDescriptorSet
		for _, d := range descs {
			switch f := d.(type) {
			case *descpb.FileDescriptorProto:
				if fds == nil {
					fds = &descpb.FileDescriptorSet{
						File: []*descpb.FileDescriptorProto{},
					}
				}
				fds.File = append(fds.File, f)
			}
		}
		if fds != nil {
			if err := registerFileSet(reg, fds); err != nil {
				return nil, err
			}
		}
		for _, d := range descs {
			switch f := d.(type) {
			case *protoregistry.Files:
				if err := registerFiles(reg, f); err != nil {
					return nil, err
				}
			case protoreflect.FileDescriptor:
				if err := reg.RegisterDescriptor(f); err != nil {
					return nil, err
				}
			case *descpb.FileDescriptorSet:
				if err := registerFileSet(reg, f); err != nil {
					return nil, err
				}
			case *descpb.FileDescriptorProto:
				// skip, handled as a synthetic file descriptor set.
			default:
				return nil, fmt.Errorf("unsupported type descriptor: %T", d)
			}
		}
		return e, nil
	}
}

func registerFileSet(reg protoTypeRegistry, fileSet *descpb.FileDescriptorSet) error {
	files, err := protodesc.NewFiles(fileSet)
	if err != nil {
		return fmt.Errorf("protodesc.NewFiles(%v) failed: %v", fileSet, err)
	}
	return registerFiles(reg, files)
}

func registerFiles(reg protoTypeRegistry, files *protoregistry.Files) error {
	var err error
	files.RangeFiles(func(fd protoreflect.FileDescriptor) bool {
		err = reg.RegisterDescriptor(fd)
		return err == nil
	})
	return err
}

// JSONFieldNames supports accessing protocol buffer fields by json-name.
//
// Enabling JSON field name support will create a copy of the types.Registry with fields indexed
// by JSON name once the environment has been configured, so that the registry is re-indexed at
// most once regardless of the order of the options. The option requires the environment's
// provider to be a *types.Registry.
//
// Disabling the option does not re-index a registry which was already configured with JSON field
// names, e.g. by a parent environment.
func JSONFieldNames(enabled bool) EnvOption {
	return func(e *Env) (*Env, error) {
		e.jsonFieldNames = enabled
		return e, nil
	}
}

// EnableErrorOnBadPresenceTest controls whether presence tests (`has()`) on a value which does not
// support field selection produce an error rather than false.
func EnableErrorOnBadPresenceTest(enabled bool) EnvOption {
	return func(e *Env) (*Env, error) {
		e.errorOnBadPresenceTest = enabled
		return e, nil
	}
}

// RegexProgramSizeLimit caps the maximum regex program plan size permitted for regular expressions.
// A zero value means unbounded.
func RegexProgramSizeLimit(limit int) EnvOption {
	return func(e *Env) (*Env, error) {
		if limit < 0 {
			return nil, fmt.Errorf("regex program size limit must be non-negative: %d", limit)
		}
		e.regexProgramSizeLimit = limit
		return e, nil
	}
}

// CostModel configures runtime cost trackers from a set of cost.OverloadModel definitions.
//
// Models are validated here because the tracker compiled from a model cannot report a problem
// once evaluation has begun. See cost.OverloadModel.Validate.
func CostModel(models ...cost.OverloadModel) EnvOption {
	return func(e *Env) (*Env, error) {
		if len(models) == 0 {
			return e, nil
		}
		if err := cost.ValidateOverloadModels(models...); err != nil {
			return nil, err
		}
		e.ensureMutableCostConfig()
		e.costConfig.models = append(e.costConfig.models, models...)
		return e, nil
	}
}

// CostSizingStrategy configures a SizingStrategy for runtime cost tracking.
func CostSizingStrategy(strategy cost.SizingStrategy) EnvOption {
	return func(e *Env) (*Env, error) {
		if sameSizingStrategy(e.costConfig.strategy, strategy) {
			return e, nil
		}
		e.ensureMutableCostConfig()
		e.costConfig.strategy = strategy
		return e, nil
	}
}

func sameSizingStrategy(a, b cost.SizingStrategy) bool {
	if a == nil || b == nil {
		return a == b
	}
	ta, tb := reflect.TypeOf(a), reflect.TypeOf(b)
	return ta == tb && ta.Comparable() && a == b
}

// CostModelVersion pins runtime cost tracking to a revision of the cost model's rules.
//
// The pin applies to the standard models and to any model supplied via CostModel.
//
// If this option is not set, the latest cost model version is used. See cost.ModelVersion for
// the per-revision details.
func CostModelVersion(version uint32) EnvOption {
	return func(e *Env) (*Env, error) {
		if e.costConfig.version != nil && *e.costConfig.version == version {
			return e, nil
		}
		e.ensureMutableCostConfig()
		e.costConfig.version = &version
		return e, nil
	}
}

// ProgramOptions configures ProgramOption values which apply to every Program created from the
// environment.
func ProgramOptions(opts ...ProgramOption) EnvOption {
	return func(e *Env) (*Env, error) {
		e.progOpts = append(e.progOpts, opts...)
		return e, nil
	}
}

// ProgramOption is a functional interface for configuring evaluation bindings and behaviors.
type ProgramOption func(p *prog) (*prog, error)

// WithDispatcher replaces the environment's function bindings with the given dispatcher as the
// base dispatcher for the program.
//
// The hasAsync flag indicates whether the dispatcher contains asynchronous overloads, in which
// case the program must be evaluated with ConcurrentEval.
//
// The dispatcher must not be modified after it is supplied, as it may be shared by all programs
// which use it. Overloads supplied via the Functions option are layered on top of it.
func WithDispatcher(disp interpreter.Dispatcher, hasAsync bool) ProgramOption {
	return func(p *prog) (*prog, error) {
		p.baseDispatcher = disp
		p.baseHasAsync = hasAsync
		return p, nil
	}
}

// CustomDecorator appends an InterpreterDecorator to the program.
//
// InterpretableDecorators can be used to inspect, alter, or replace the Program plan.
func CustomDecorator(dec interpreter.InterpretableDecorator) ProgramOption {
	return func(p *prog) (*prog, error) {
		p.plannerOptions = append(p.plannerOptions, interpreter.CustomDecorator(dec))
		return p, nil
	}
}

// CustomDecoratorV2 appends an InterpreterDecoratorV2 to the program.
func CustomDecoratorV2(dec interpreter.InterpretableDecoratorV2) ProgramOption {
	return func(p *prog) (*prog, error) {
		p.plannerOptions = append(p.plannerOptions, interpreter.CustomDecoratorV2(dec))
		return p, nil
	}
}

// Functions adds function overloads that extend or override the environment's function bindings
// for a single program.
func Functions(funcs ...*functions.Overload) ProgramOption {
	return func(p *prog) (*prog, error) {
		p.progFuncs = append(p.progFuncs, funcs...)
		return p, nil
	}
}

// Globals sets the global variable values for a given program. These values may be shadowed by
// variables with the same name provided to the Eval() call.
//
// The vars value may either be an `Activation` instance or a `map[string]any`.
//
// The vars value may supply late-bound function implementations, e.g. via FunctionVars, in which
// case they apply to every evaluation of the program. Only one source of function bindings is
// permitted, so an error is returned when Globals is applied more than once and more than one of
// the activations supplies them.
func Globals(vars any) ProgramOption {
	return func(p *prog) (*prog, error) {
		defaultVars, err := NewActivation(vars)
		if err != nil {
			return nil, err
		}
		if p.defaultVars != nil {
			defaultVars = interpreter.NewHierarchicalActivation(p.defaultVars, defaultVars)
		}
		if _, err := interpreter.FindFunctionActivation(defaultVars); err != nil {
			return nil, err
		}
		p.defaultVars = defaultVars
		return p, nil
	}
}

// OptimizeRegex provides a way to replace the InterpretableCall for regex functions. This can be used
// to compile regex string constants at program creation time and report any errors and then use the
// compiled regex for all regex function invocations.
func OptimizeRegex(regexOptimizations ...*interpreter.RegexOptimization) ProgramOption {
	return func(p *prog) (*prog, error) {
		p.regexOptimizations = append(p.regexOptimizations, regexOptimizations...)
		return p, nil
	}
}

// EvalOption indicates an evaluation option that may affect the evaluation behavior or information
// in the output result.
type EvalOption int

const (
	// OptTrackState will cause the runtime to return an immutable EvalState value in the Result.
	OptTrackState EvalOption = 1 << iota

	// OptExhaustiveEval causes the runtime to disable short-circuits and track state.
	OptExhaustiveEval EvalOption = 1<<iota | OptTrackState

	// OptOptimize precomputes functions and operators with constants as arguments at program
	// creation time. It also pre-compiles regex pattern constants passed to 'matches', reports any compilation errors
	// at program creation and uses the compiled regex pattern for all 'matches' function invocations.
	// This flag is useful when the expression will be evaluated repeatedly against
	// a series of different inputs.
	OptOptimize EvalOption = 1 << iota

	// OptPartialEval enables the evaluation of a partial state where the input data that may be
	// known to be missing, either as top-level variables, or somewhere within a variable's object
	// member graph.
	//
	// By itself, OptPartialEval does not change evaluation behavior unless the input to the
	// Program Eval() call is created via PartialVars().
	OptPartialEval EvalOption = 1 << iota

	// OptTrackCost enables the runtime cost calculation while validation and return cost within evalDetails
	// cost calculation is available via func ActualCost()
	OptTrackCost EvalOption = 1 << iota

	// OptCheckStringFormat enables compile-time checking of string.format calls for syntax/cardinality.
	//
	// Deprecated: use ext.StringsValidateFormatCalls() as this option is now a no-op.
	OptCheckStringFormat EvalOption = 1 << iota

	// OptTrackMemory enables the runtime peak memory tracking and returns the peak watermark within
	// evalDetails via func PeakMemory()
	OptTrackMemory EvalOption = 1 << iota

	// OptTraceIterations tracks state and additionally records, in evaluation order, the start of
	// each comprehension iteration with its list index or map key, and each observed value with the
	// iteration in which it was observed.
	//
	// The records of the EvalState returned from EvalDetails.State() are available from
	// interpreter.TraceRecords. Combine with OptExhaustiveEval to observe every iteration rather
	// than only the iterations evaluated before the result was determined.
	//
	// Tracing is intended for diagnosing an evaluation result, e.g. re-evaluating an input which
	// failed a policy, and adds overhead proportional to the number of observed values.
	OptTraceIterations EvalOption = 1<<iota | OptTrackState
)

// EvalOptions sets one or more evaluation options which may affect the evaluation or Result.
func EvalOptions(opts ...EvalOption) ProgramOption {
	return func(p *prog) (*prog, error) {
		for _, opt := range opts {
			p.evalOpts |= opt
		}
		return p, nil
	}
}

// InterruptCheckFrequency configures the number of iterations within a comprehension to evaluate
// before checking whether the function evaluation has been interrupted.
func InterruptCheckFrequency(checkFrequency uint) ProgramOption {
	return func(p *prog) (*prog, error) {
		p.interruptCheckFrequency = checkFrequency
		return p, nil
	}
}

// AsyncCallObserver sets the observer for monitoring asynchronous function calls during ConcurrentEval.
func AsyncCallObserver(observer async.Observer) ProgramOption {
	return func(p *prog) (*prog, error) {
		p.asyncObserver = observer
		return p, nil
	}
}

// AsyncCompletionBufferSize sets the size of the buffer for the async completion channel.
//
// By default, the buffer size matches the effective AsyncMaxConcurrency.
func AsyncCompletionBufferSize(size int) ProgramOption {
	return func(p *prog) (*prog, error) {
		p.asyncCompletionBufferSize = size
		return p, nil
	}
}

// AsyncMaxConcurrency sets the maximum number of concurrently launched async calls during
// ConcurrentEval. This bounds the number of in-flight async goroutines, so a wide fan-out (such
// as an async call inside a comprehension over a large list) cannot exhaust memory.
//
// A value of 0 (unset) applies a built-in default bound. A positive value sets an explicit bound.
// A negative value disables the limiter (unbounded launches) and should only be used when
// concurrency is bounded by other means.
func AsyncMaxConcurrency(maxConcurrency int) ProgramOption {
	return func(p *prog) (*prog, error) {
		p.asyncMaxConcurrency = maxConcurrency
		return p, nil
	}
}

// ConcurrentDrainStrategy configures the strategy for when to re-evaluate the program
// during a ConcurrentEval call after receiving asynchronous completion signals.
//
// By default, the program waits up to 100 microseconds for additional completions before
// re-evaluating.
func ConcurrentDrainStrategy(strategy async.DrainStrategy) ProgramOption {
	return func(p *prog) (*prog, error) {
		p.drainStrategy = strategy
		return p, nil
	}
}

// BypassAsyncProtection allows for the bypass of hasAsync protection in Eval and ContextEval if present.
//
// By default, expressions in an environment with asynchronous functions will reject calls to
// Eval and ContextEval, requiring ConcurrentEval instead. This option bypasses that check, allowing
// synchronous evaluation of expressions that do not actually call asynchronous functions (such as
// constant validations).
func BypassAsyncProtection() ProgramOption {
	return func(p *prog) (*prog, error) {
		p.bypassAsync = true
		return p, nil
	}
}

// CostTrackerOptions configures a set of options for cost-tracking.
//
// Note, CostTrackerOptions is a no-op unless CostTracking is also enabled.
func CostTrackerOptions(costOpts ...cost.TrackerOption) ProgramOption {
	return func(p *prog) (*prog, error) {
		p.costOptions = append(p.costOptions, costOpts...)
		return p, nil
	}
}

// CostTracking enables cost tracking and registers a ActualCostEstimator that can optionally provide a runtime cost estimate for any function calls.
func CostTracking(costEstimator cost.ActualCostEstimator) ProgramOption {
	return func(p *prog) (*prog, error) {
		p.callCostEstimator = costEstimator
		p.evalOpts |= OptTrackCost
		return p, nil
	}
}

// MemoryTracking enables peak memory tracking during evaluation with an optional set of
// types.MemoryTrackerOption values to configure the tracker's size calculator, sample
// interval, and limit behaviors.
//
// Peak memory is measured in aggregate element counts as computed by a types.SizeCalculator
// and is observed at the points where values materialize during evaluation: resolved
// attributes, call results, constructed aggregates, and comprehension results. The peak
// watermark is available via the EvalDetails.PeakMemory() method.
func MemoryTracking(memOpts ...types.MemoryTrackerOption) ProgramOption {
	return func(p *prog) (*prog, error) {
		p.memoryOptions = append(p.memoryOptions, memOpts...)
		p.evalOpts |= OptTrackMemory
		return p, nil
	}
}

// MemoryLimit enables memory tracking and configures program evaluation to exit early with a
// "memory limit exceeded" error if the peak tracked memory exceeds the limit.
//
// The MemoryLimit is a metric that corresponds to the aggregate element counts of the values
// observed during evaluation. It is indicative of memory usage, not CPU usage; see CostLimit
// for bounding compute.
func MemoryLimit(memLimit uint32) ProgramOption {
	return func(p *prog) (*prog, error) {
		p.memoryLimit = &memLimit
		p.evalOpts |= OptTrackMemory
		return p, nil
	}
}

// CostLimit enables cost tracking and sets configures program evaluation to exit early with a
// "runtime cost limit exceeded" error if the runtime cost exceeds the costLimit.
// The CostLimit is a metric that corresponds to the number and estimated expense of operations
// performed while evaluating an expression. It is indicative of CPU usage, not memory usage.
func CostLimit(costLimit uint64) ProgramOption {
	return func(p *prog) (*prog, error) {
		p.costLimit = &costLimit
		p.evalOpts |= OptTrackCost
		return p, nil
	}
}

// ContextProtoVars uses the fields of the input proto.Messages as top-level variables within an Activation.
//
// Use the types.JSONFieldNames(true) option to populate the context proto vars using the JSON field names.
func ContextProtoVars(ctx proto.Message, opts ...types.RegistryOption) (Activation, error) {
	if ctx == nil || !ctx.ProtoReflect().IsValid() {
		return interpreter.EmptyActivation(), nil
	}
	regOpts := []types.RegistryOption{types.ProtoTypeDefs(ctx)}
	regOpts = append(regOpts, opts...)
	var ro []any
	for _, opt := range regOpts {
		ro = append(ro, opt)
	}
	reg, err := types.NewRegistry(ro...)
	if err != nil {
		return nil, err
	}
	pbRef := ctx.ProtoReflect()
	typeName := string(pbRef.Descriptor().FullName())
	fields := pbRef.Descriptor().Fields()
	vars := make(map[string]any, fields.Len())
	for i := 0; i < fields.Len(); i++ {
		field := fields.Get(i)
		fieldName := field.TextName()
		if reg.JSONFieldNames() {
			fieldName = field.JSONName()
		}
		sft, found := reg.FindStructFieldType(typeName, fieldName)
		if !found {
			return nil, fmt.Errorf("no such field: %s", fieldName)
		}
		fieldVal, err := sft.GetFrom(ctx)
		if err != nil {
			return nil, err
		}
		vars[fieldName] = fieldVal
	}
	return NewActivation(vars)
}
