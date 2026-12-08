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

// Package runtime provides a CEL evaluation environment which does not depend on the CEL parser,
// type-checker, or AST optimizer.
//
// The runtime plans and evaluates ASTs in the common/ast representation which have been parsed,
// and optionally type-checked, by a separate process. This is useful for services which only
// evaluate expressions, as well as for embedders which construct ASTs directly:
//
//	env, err := runtime.NewEnv(runtime.Types(&mypb.Request{}))
//	if err != nil {
//		return err
//	}
//	prg, err := env.Program(checkedAST)
//	if err != nil {
//		return err
//	}
//	out, _, err := prg.Eval(map[string]any{"request": req})
//
// The cel package uses the runtime to plan and evaluate programs, and most runtime options have
// a cel package equivalent.
package runtime

import (
	"fmt"
	"maps"
	"slices"
	"sync"

	"cel.dev/cel-go/common/ast"
	"cel.dev/cel-go/common/containers"
	"cel.dev/cel-go/common/cost"
	"cel.dev/cel-go/common/functions"
	"cel.dev/cel-go/common/types"
	"cel.dev/cel-go/common/types/ref"
	"cel.dev/cel-go/interpreter"
)

// Env encapsulates the runtime context necessary to plan and evaluate CEL ASTs.
type Env struct {
	Container *containers.Container
	adapter   types.Adapter
	provider  types.Provider
	bindings  map[string]*functions.Overload

	jsonFieldNames         bool
	errorOnBadPresenceTest bool
	regexProgramSizeLimit  int

	costConfig *costConfig
	costModel  []cost.TrackerOption

	// Program options tied to the environment.
	progOpts []ProgramOption

	// Flags for copy-on-write behavior with Env.Extend.
	funcsShared bool
	costShared  bool

	parent *Env

	// sharedDispatcher caches a dispatcher populated with the env's function
	// bindings, built once and reused across every Program() constructed from
	// this env. It is read-only after construction; each Program layers a thin
	// child over it for per-program Functions(). Extended envs reuse the parent's
	// dispatcher if functions are unchanged.
	sharedDispatcher interpreter.Dispatcher
	dispOnce         sync.Once
	hasAsync         bool
}

// costConfig accumulates the cost options while the environment is configured. Env.configure
// builds the environment's cost tracker options from it once the options have run; it is kept
// only so that Env.Extend can configure a copy.
type costConfig struct {
	strategy cost.SizingStrategy
	models   []cost.OverloadModel

	// version pins the cost model revision used for tracking.
	//
	// A pointer rather than a value because version 0 is a meaningful pin, so the
	// nil case is the only way to express "caller did not ask for a revision".
	version *uint32
}

func (c *costConfig) copy() *costConfig {
	return &costConfig{
		strategy: c.strategy,
		models:   slices.Clone(c.models),
		version:  c.version,
	}
}

// buildTrackerOptions derives the cost tracker options from the configuration.
func (c *costConfig) buildTrackerOptions() []cost.TrackerOption {
	var opts []cost.TrackerOption
	if len(c.models) > 0 {
		opts = append(opts, cost.Model(c.models...))
	}
	if c.strategy != nil {
		opts = append(opts, cost.WithSizingStrategy(c.strategy))
	}
	if c.version != nil {
		opts = append(opts, cost.ModelVersion(*c.version))
	}
	return opts
}

func defaultRegistry() (*types.Registry, error) {
	return types.NewRegistry()
}

var (
	stdEnvOnce sync.Once
	stdEnv     *Env
	stdEnvErr  error
)

// getStdEnv lazily initializes the standard runtime environment.
func getStdEnv() (*Env, error) {
	stdEnvOnce.Do(func() {
		stdEnv, stdEnvErr = NewCustomEnv(StdLib())
	})
	return stdEnv, stdEnvErr
}

// NewEnv creates a runtime environment with the standard library of CEL function bindings,
// configured with the provided options.
//
// See the EnvOption helper functions for the options that can be used to configure the environment.
func NewEnv(opts ...EnvOption) (*Env, error) {
	return newEnv(getStdEnv, opts...)
}

func newEnv(getStd func() (*Env, error), opts ...EnvOption) (*Env, error) {
	env, err := getStd()
	if err != nil {
		return nil, err
	}
	return env.Extend(opts...)
}

// NewCustomEnv creates a runtime environment without any function bindings, configured with the
// provided options.
//
// See the EnvOption helper functions for the options that can be used to configure the environment.
func NewCustomEnv(opts ...EnvOption) (*Env, error) {
	return newCustomEnv(defaultRegistry, opts...)
}

func newCustomEnv(newReg func() (*types.Registry, error), opts ...EnvOption) (*Env, error) {
	registry, err := newReg()
	if err != nil {
		return nil, err
	}
	return (&Env{
		Container:  containers.DefaultContainer,
		adapter:    registry,
		provider:   registry,
		bindings:   map[string]*functions.Overload{},
		costConfig: &costConfig{},
	}).configure(opts)
}

// Extend creates a new runtime environment by extending the current one with additional options.
//
// The extended Env does not share mutable state with the original. A types.Registry used as the
// adapter or provider is copied via Registry.Copy().
func (e *Env) Extend(opts ...EnvOption) (*Env, error) {
	// Copy the adapter / provider if they appear to be mutable.
	adapter := e.adapter
	provider := e.provider
	adapterReg, isAdapterReg := e.adapter.(*types.Registry)
	providerReg, isProviderReg := e.provider.(*types.Registry)
	// In most cases the provider and adapter will be a ref.TypeRegistry;
	// however, in the rare cases where they are not, they are assumed to
	// be immutable. Since it is possible to set the TypeProvider separately
	// from the TypeAdapter, the possible configurations which could use a
	// TypeRegistry as the base implementation are captured below.
	if isAdapterReg && isProviderReg {
		reg := providerReg.Copy()
		provider = reg
		// If the adapter and provider are the same object, set the adapter
		// to the same ref.TypeRegistry as the provider.
		if adapterReg == providerReg {
			adapter = reg
		} else {
			// Otherwise, make a copy of the adapter.
			adapter = adapterReg.Copy()
		}
	} else if isProviderReg {
		provider = providerReg.Copy()
	} else if isAdapterReg {
		adapter = adapterReg.Copy()
	}

	ext := &Env{
		parent:                 e,
		Container:              e.Container,
		adapter:                adapter,
		provider:               provider,
		bindings:               e.bindings,
		jsonFieldNames:         e.jsonFieldNames,
		errorOnBadPresenceTest: e.errorOnBadPresenceTest,
		regexProgramSizeLimit:  e.regexProgramSizeLimit,
		costConfig:             e.costConfig,
		costModel:              e.costModel,
		progOpts:               slices.Clone(e.progOpts),
		funcsShared:            true,
		costShared:             true,
	}
	return ext.configure(opts)
}

// configure applies a series of EnvOptions to the current environment.
func (e *Env) configure(opts []EnvOption) (*Env, error) {
	var err error
	for _, opt := range opts {
		if opt == nil {
			continue
		}
		e, err = opt(e)
		if err != nil {
			return nil, err
		}
	}
	// JSON field names are applied once all options have run so that the setting also applies to
	// a provider configured after the JSONFieldNames option.
	if e.jsonFieldNames {
		if err := e.applyJSONFieldNames(); err != nil {
			return nil, err
		}
	}
	// If the cost configuration is not shared with a parent environment by way of Extend(),
	// then build the cost tracker options; otherwise, they have already been built and no
	// change to the configuration was made.
	if !e.costShared {
		e.costModel = e.costConfig.buildTrackerOptions()
	}
	return e, nil
}

// JSONFieldNames reports whether JSON field names are enabled on the environment.
func (e *Env) JSONFieldNames() bool {
	return e.jsonFieldNames
}

func (e *Env) ensureMutableBindings() {
	if e.funcsShared {
		e.bindings = maps.Clone(e.bindings)
		e.funcsShared = false
	}
}

func (e *Env) ensureMutableCostConfig() {
	if e.costShared {
		e.costConfig = e.costConfig.copy()
		e.costShared = false
	}
}

// Program generates an evaluable instance of the AST within the runtime environment.
//
// The AST is planned as-is: it is expected to have been parsed, and optionally type-checked,
// by a separate process.
//
// Program options configured on the environment via ProgramOptions are applied before the
// options provided to this call.
func (e *Env) Program(a *ast.AST, opts ...ProgramOption) (Program, error) {
	optSet := e.progOpts
	if len(opts) != 0 {
		optSet = make([]ProgramOption, 0, len(e.progOpts)+len(opts))
		optSet = append(optSet, e.progOpts...)
		optSet = append(optSet, opts...)
	}
	return newProgram(e, a, optSet)
}

func (e *Env) initDispatcher() (interpreter.Dispatcher, bool) {
	e.dispOnce.Do(func() {
		if e.parent != nil && e.funcsShared {
			// The dispatcher setup is skipped when the child has mutated the function set.
			// As the child function set contains a copy of all parent function bindings
			// by virtue of copy on write semantics.
			e.sharedDispatcher, e.hasAsync = e.parent.initDispatcher()
			return
		}
		hasAsync := false
		overloads := make([]*functions.Overload, 0, len(e.bindings))
		for _, b := range e.bindings {
			if b.Async != nil {
				hasAsync = true
			}
			overloads = append(overloads, b)
		}
		d := interpreter.NewDispatcher()
		// The bindings are keyed by operator, so adding them cannot fail with a duplicate
		// overload error.
		_ = d.Add(overloads...)
		e.sharedDispatcher = d
		e.hasAsync = hasAsync
	})
	return e.sharedDispatcher, e.hasAsync
}

// CELTypeAdapter returns the `types.Adapter` configured for the environment.
func (e *Env) CELTypeAdapter() types.Adapter {
	return e.adapter
}

// CELTypeProvider returns the `types.Provider` configured for the environment.
func (e *Env) CELTypeProvider() types.Provider {
	return e.provider
}

// TypeAdapter returns the `ref.TypeAdapter` configured for the environment.
//
// Deprecated: use CELTypeAdapter()
func (e *Env) TypeAdapter() ref.TypeAdapter {
	return e.adapter
}

// TypeProvider returns the `ref.TypeProvider` configured for the environment.
//
// Deprecated: use CELTypeProvider()
func (e *Env) TypeProvider() ref.TypeProvider {
	if legacyProvider, ok := e.provider.(ref.TypeProvider); ok {
		return legacyProvider
	}
	return &interopLegacyTypeProvider{Provider: e.provider}
}

// applyJSONFieldNames enables JSON field names on a proto-based *types.Registry provider.
func (e *Env) applyJSONFieldNames() error {
	reg, isReg := e.provider.(*types.Registry)
	if !isReg {
		return fmt.Errorf("JSONFieldNames() option is only compatible with *types.Registry providers")
	}
	return reg.WithJSONFieldNames(true)
}
