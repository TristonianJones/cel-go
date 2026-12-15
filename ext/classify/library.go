// Copyright 2026 Google LLC
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//    https://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

package classify

import (
	"fmt"
	"reflect"

	"cel.dev/cel-go/cel"
	"cel.dev/cel-go/common/cost"
	"cel.dev/cel-go/common/functions"
	"cel.dev/cel-go/common/types"
	"cel.dev/cel-go/common/types/ref"
	"cel.dev/cel-go/common/types/traits"
	"cel.dev/cel-go/ext"
	"cel.dev/cel-go/ext/a2a"
	"cel.dev/cel-go/ext/mcp"
)

const classifyLibraryName = "cel.lib.ext.classify"

// CEL object types exposed by the classify library for open protocol and policy targets.
var (
	ContentType         = ext.ContentType
	MCPToolType         = mcp.ToolType
	A2AAgentCardType    = a2a.AgentCardType
	MarkdownContentType = ext.MarkdownContentType
	OSCommandType       = cel.ObjectType("os.Command")
	APIRequestType      = cel.ObjectType("api.Request")

	ScanResultType = cel.ObjectType("classify.ScanResult")
	SignalSetType  = cel.ObjectType("classify.SignalSet")
	SignalSpanType = cel.ObjectType("classify.SignalSpan")
	SpanType       = ext.TextSpanType
	LinkType       = ext.LinkType
	ImageType      = ext.ImageType
)

type targetTypeSpec struct {
	idPrefix string
	celType  *cel.Type
}

var typedTargetSpecs = []targetTypeSpec{
	{"content", ContentType},
	{"markdown", MarkdownContentType},
	{"mcp_tool", MCPToolType},
	{"a2a_agent_card", A2AAgentCardType},
	{"os_command", OSCommandType},
	{"api_request", APIRequestType},
	{"scan_result", ScanResultType},
}

// LibraryOption configures the classify CEL extension library.
type LibraryOption func(*classifyLib) *classifyLib

// WithDictionary sets the Dictionary used by Library for compile-time signal spec validation
// and runtime dynamic spec resolution. A nil Dictionary keeps DefaultDictionary().
func WithDictionary(dict *Dictionary) LibraryOption {
	return func(l *classifyLib) *classifyLib {
		if dict != nil {
			l.dict = dict
		}
		return l
	}
}

// WithCoverage declares the keys the configured classifiers cover (see Classifier.Covers and
// Scanner.Covers), enabling compile-time coverage validation: an expression whose literal signal
// scope includes a tag outside the coverage fails to compile, naming the spec and the uncovered
// tags. Such a query can only fail closed at evaluation, and a negated one, such as
// !doc.signal('privacy:tax-id').hasValue(), would otherwise look like a policy that proves
// absence. Scopes built from dynamic specs are not checked and fail closed when evaluated.
// Calling WithCoverage with no keys declares that nothing is covered.
func WithCoverage(keys ...TagKey) LibraryOption {
	return func(l *classifyLib) *classifyLib {
		l.coverage = ExpandGroups(keys)
		if l.coverage == nil {
			l.coverage = []TagKey{}
		}
		return l
	}
}

// Library returns a cel.EnvOption that registers the classify types, signal and label target
// methods on well-defined types (content.Content, markdown.Content, mcp.Tool, a2a.AgentCard,
// os.Command, api.Request, and classify.ScanResult), SignalSet filter and 3-valued boolean
// terminal methods, collection isEmpty helpers, cost models, and compile-time AST validation.
// It automatically composes ext.ContentTypes(), ext.Markdown(), mcp.Library(), and a2a.Library()
// if not already present in the environment.
func Library(opts ...LibraryOption) cel.EnvOption {
	lib := &classifyLib{dict: DefaultDictionary()}
	for _, opt := range opts {
		if opt != nil {
			lib = opt(lib)
		}
	}
	return cel.Lib(lib)
}

type classifyLib struct {
	dict *Dictionary
	// coverage, when non-nil, enables compile-time coverage validation (see WithCoverage).
	coverage []TagKey
}

func (*classifyLib) LibraryName() string {
	return classifyLibraryName
}

func (l *classifyLib) CompileOptions() []cel.EnvOption {
	return []cel.EnvOption{classifyEnvOption(l.dict, l.coverage)}
}

// ProgramOptions registers the handler that resolves Need requests during ConcurrentEval by
// asking the Session that annotated each value to classify it.
func (*classifyLib) ProgramOptions() []cel.ProgramOption {
	return []cel.ProgramOption{cel.UnknownHandlers(needHandler{})}
}

func classifyEnvOption(dict *Dictionary, coverage []TagKey) cel.EnvOption {
	if dict == nil {
		dict = DefaultDictionary()
	}
	return func(env *cel.Env) (*cel.Env, error) {
		for _, dep := range []struct {
			name string
			opt  cel.EnvOption
		}{
			{"cel.lib.optional", cel.OptionalTypes()},
			{"cel.lib.ext.content", ext.ContentTypes()},
			{"cel.lib.ext.markdown", ext.Markdown()},
			{"cel.lib.ext.mcp", mcp.Library()},
			{"cel.lib.ext.a2a", a2a.Library()},
		} {
			if !env.HasLibrary(dep.name) {
				var err error
				if env, err = dep.opt(env); err != nil {
					return nil, err
				}
			}
		}

		p, a, err := types.ComposeTypes(env.CELTypeProvider(), env.CELTypeAdapter(),
			types.ParseStructTags(true),
			types.NativeTypeFor[Command](types.NativeTypeAlias("os.Command"), types.ParseStructTags(true)),
			types.NativeTypeFor[Request](types.NativeTypeAlias("api.Request"), types.ParseStructTags(true)),
			types.NativeTypeFor[SignalSpan](types.NativeTypeAlias("classify.SignalSpan"), types.ParseStructTags(true)),
			types.NativeTypeFor[SignalMatch](types.NativeTypeAlias("classify.SignalSet"), types.ParseStructTags(true)),
			reflect.TypeFor[ScanResult](), reflect.TypeFor[Finding](), reflect.TypeFor[ScanError]())
		if err != nil {
			return nil, err
		}

		f := &classifyFuncs{dict: dict, a: a}
		envOpts := append([]cel.EnvOption{
			cel.CustomTypeAdapter(a),
			cel.CustomTypeProvider(p),
			cel.ASTValidators(classifyValidator{dict: dict, coverage: coverage}),
		}, f.envOptions()...)
		for _, opt := range envOpts {
			if env, err = opt(env); err != nil {
				return nil, err
			}
		}
		return env, nil
	}
}

// classifyFuncs holds the state shared by the library's function bindings.
type classifyFuncs struct {
	dict *Dictionary
	a    types.Adapter
}

// overload declares one member overload, its binding, and its runtime cost.
type overload struct {
	fn      string
	id      string
	args    []*cel.Type
	ret     *cel.Type
	binding cel.OverloadOpt
	// argCost adds the size of the first argument after the receiver to the call cost.
	argCost bool
}

// overloads lists every function overload the library provides. Function declarations and cost
// models are both generated from this table, so they cannot drift apart.
func (f *classifyFuncs) overloads() []overload {
	var out []overload
	// 1. Target extension methods, declared for every well-defined target type.
	for _, ts := range typedTargetSpecs {
		out = append(out,
			overload{fn: "signals", id: ts.idPrefix + "_signals_string",
				args: []*cel.Type{ts.celType, cel.StringType}, ret: SignalSetType,
				binding: cel.BinaryBinding(f.signal)},
			overload{fn: "signals", id: ts.idPrefix + "_signals_list_string",
				args: []*cel.Type{ts.celType, cel.ListType(cel.StringType)}, ret: SignalSetType,
				binding: cel.BinaryBinding(f.signals), argCost: true},
			overload{fn: "labels", id: ts.idPrefix + "_labels",
				args: []*cel.Type{ts.celType}, ret: cel.MapType(cel.StringType, cel.DynType),
				binding: cel.UnaryBinding(f.labels)},
		)
	}
	set := SignalSetType
	specs := cel.ListType(cel.StringType)
	out = append(out,
		// 2. Exceptions and confidence-band filters.
		overload{fn: "except", id: "signal_set_except_string",
			args: []*cel.Type{set, cel.StringType}, ret: set, binding: cel.BinaryBinding(onMatch1(f.exceptSpec))},
		overload{fn: "except", id: "signal_set_except_list_string",
			args: []*cel.Type{set, specs}, ret: set, binding: cel.BinaryBinding(onMatch1(f.exceptSpecs)), argCost: true},
		overload{fn: "minConfidenceOf", id: "signal_set_minConfidenceOf_double",
			args: []*cel.Type{set, cel.DoubleType}, ret: set, binding: cel.BinaryBinding(onMatch1(f.minConfidenceOf))},
		overload{fn: "maxConfidenceOf", id: "signal_set_maxConfidenceOf_double",
			args: []*cel.Type{set, cel.DoubleType}, ret: set, binding: cel.BinaryBinding(onMatch1(f.maxConfidenceOf))},
		overload{fn: "confidenceOf", id: "signal_set_confidenceOf_double_double",
			args: []*cel.Type{set, cel.DoubleType, cel.DoubleType}, ret: set, binding: cel.FunctionBinding(f.confidenceOf)},

		// 3. Three-valued boolean terminals.
		overload{fn: "anyMatch", id: "signal_set_anyMatch",
			args: []*cel.Type{set}, ret: cel.BoolType, binding: cel.UnaryBinding(onMatch(f.anyMatch))},
		overload{fn: "allMatch", id: "signal_set_allMatch",
			args: []*cel.Type{set}, ret: cel.BoolType, binding: cel.UnaryBinding(onMatch(f.allMatch))},

		// 4. Emptiness helpers for companion collections.
		overload{fn: "isEmpty", id: "list_isEmpty",
			args: []*cel.Type{cel.ListType(cel.TypeParamType("T"))}, ret: cel.BoolType, binding: cel.UnaryBinding(sizerIsEmpty)},
		overload{fn: "isEmpty", id: "map_isEmpty",
			args: []*cel.Type{cel.MapType(cel.TypeParamType("K"), cel.TypeParamType("V"))}, ret: cel.BoolType, binding: cel.UnaryBinding(sizerIsEmpty)},

		// 5. Span inspection on filtered signals.
		overload{fn: "spans", id: "signal_set_spans",
			args: []*cel.Type{set}, ret: cel.ListType(SignalSpanType), binding: cel.UnaryBinding(onMatch(f.spans))},

		// 6. Scan completion check.
		overload{fn: "complete", id: "scan_result_complete",
			args: []*cel.Type{ScanResultType}, ret: cel.BoolType, binding: cel.UnaryBinding(scanResultComplete)},
	)
	return out
}

// envOptions declares the functions in overloads(), grouped by name, plus their cost models.
func (f *classifyFuncs) envOptions() []cel.EnvOption {
	byName := map[string][]cel.FunctionOpt{}
	var names []string
	var costs []cost.OverloadModel
	for _, o := range f.overloads() {
		if _, found := byName[o.fn]; !found {
			names = append(names, o.fn)
		}
		byName[o.fn] = append(byName[o.fn], cel.MemberOverload(o.id, o.args, o.ret, o.binding))
		eval := cost.Const(cost.CallCost)
		if o.argCost {
			eval = cost.Sum(eval, cost.Arg(0))
		}
		costs = append(costs, cost.MemberOverload(o.id, cost.EvalCost(eval)))
	}
	opts := make([]cel.EnvOption, 0, len(names)+1)
	for _, name := range names {
		opts = append(opts, cel.Function(name, byName[name]...))
	}
	return append(opts, cel.CostModel(costs...))
}

// onMatch adapts a binding over an unwrapped classify.SignalSet receiver.
func onMatch(fn func(*SignalMatch) ref.Val) functions.UnaryOp {
	return func(target ref.Val) ref.Val {
		m, err := unwrapSignalMatch(target)
		if err != nil {
			return types.WrapErr(err)
		}
		return fn(m)
	}
}

// onMatch1 adapts a binding over an unwrapped classify.SignalSet receiver and one argument.
func onMatch1(fn func(*SignalMatch, ref.Val) ref.Val) functions.BinaryOp {
	return func(target, arg ref.Val) ref.Val {
		m, err := unwrapSignalMatch(target)
		if err != nil {
			return types.WrapErr(err)
		}
		return fn(m, arg)
	}
}

// signal implements <T>.signal(spec): the target's signals scoped to one category or tag.
func (f *classifyFuncs) signal(target, specVal ref.Val) ref.Val {
	spec, ok := specVal.Value().(string)
	if !ok {
		return types.NewErr("signal spec must be a string, got %T", specVal.Value())
	}
	key, err := f.dict.Parse(spec)
	if err != nil {
		return types.WrapErr(err)
	}
	return f.scope(target, key)
}

// signals implements <T>.signals(specs): the target's signals scoped to the listed specs,
// preserving each spec as a separate term for allMatch().
func (f *classifyFuncs) signals(target, specsVal ref.Val) ref.Val {
	specs, err := requireStringList(specsVal)
	if err != nil {
		return types.WrapErr(err)
	}
	keys := make([]TagKey, 0, len(specs))
	for _, spec := range specs {
		k, err := f.dict.Parse(spec)
		if err != nil {
			return types.WrapErr(err)
		}
		keys = append(keys, k)
	}
	return f.scope(target, keys...)
}

// scope returns the target's signals scoped to keys, as a classify.SignalSet value.
func (f *classifyFuncs) scope(target ref.Val, keys ...TagKey) ref.Val {
	s, err := typedSignalSet(f.dict, target)
	if err != nil {
		return types.WrapErr(err)
	}
	m := s.Scope(f.dict, keys...)
	if k, uncovered := s.UncoveredVendorKey(m.targets); uncovered {
		return types.NewErr("signal %q is not covered by the configured classifiers", f.dict.FormatKey(k, s))
	}
	m.source = classifiableOf(target)
	return f.a.NativeToValue(m)
}

// labels implements <T>.labels().
func (f *classifyFuncs) labels(target ref.Val) ref.Val {
	return f.a.NativeToValue(typedLabels(target))
}

// exceptSpec implements <SignalSet>.except(spec).
func (f *classifyFuncs) exceptSpec(m *SignalMatch, specVal ref.Val) ref.Val {
	spec, ok := specVal.Value().(string)
	if !ok {
		return types.NewErr("except spec must be a string, got %T", specVal.Value())
	}
	key, err := f.dict.Parse(spec)
	if err != nil {
		return types.WrapErr(err)
	}
	return f.except(m, key)
}

// exceptSpecs implements <SignalSet>.except(specs).
func (f *classifyFuncs) exceptSpecs(m *SignalMatch, specsVal ref.Val) ref.Val {
	specs, err := requireStringList(specsVal)
	if err != nil {
		return types.WrapErr(err)
	}
	keys, err := f.dict.ParseAll(specs)
	if err != nil {
		return types.WrapErr(err)
	}
	return f.except(m, keys...)
}

func (f *classifyFuncs) except(m *SignalMatch, keys ...TagKey) ref.Val {
	out, err := m.Except(f.dict, keys...)
	if err != nil {
		return types.WrapErr(err)
	}
	return f.a.NativeToValue(out)
}

// minConfidenceOf implements <SignalSet>.minConfidenceOf(min).
func (f *classifyFuncs) minConfidenceOf(m *SignalMatch, minVal ref.Val) ref.Val {
	minConf, err := doubleToThreshold(minVal)
	if err != nil {
		return types.WrapErr(err)
	}
	return f.a.NativeToValue(m.MinConfidenceOf(minConf))
}

// maxConfidenceOf implements <SignalSet>.maxConfidenceOf(max).
func (f *classifyFuncs) maxConfidenceOf(m *SignalMatch, maxVal ref.Val) ref.Val {
	maxConf, err := doubleToThreshold(maxVal)
	if err != nil {
		return types.WrapErr(err)
	}
	return f.a.NativeToValue(m.MaxConfidenceOf(maxConf))
}

// confidenceOf implements <SignalSet>.confidenceOf(min, max).
func (f *classifyFuncs) confidenceOf(args ...ref.Val) ref.Val {
	m, err := unwrapSignalMatch(args[0])
	if err != nil {
		return types.WrapErr(err)
	}
	minConf, err := doubleToThreshold(args[1])
	if err != nil {
		return types.WrapErr(err)
	}
	maxConf, err := doubleToThreshold(args[2])
	if err != nil {
		return types.WrapErr(err)
	}
	if minConf > maxConf {
		return types.NewErr("confidenceOf min (%v) exceeds max (%v)", minConf, maxConf)
	}
	return f.a.NativeToValue(m.ConfidenceOf(minConf, maxConf))
}

// anyMatch implements <SignalSet>.anyMatch().
func (f *classifyFuncs) anyMatch(m *SignalMatch) ref.Val {
	res := m.AnyMatch()
	return withNeeds(f.dict, m, res, resultToCELVal(f.dict, m.Signals(), res))
}

// allMatch implements <SignalSet>.allMatch().
func (f *classifyFuncs) allMatch(m *SignalMatch) ref.Val {
	res := m.AllMatch()
	return withNeeds(f.dict, m, res, resultToCELVal(f.dict, m.Signals(), res))
}

// spans implements <SignalSet>.spans().
func (f *classifyFuncs) spans(m *SignalMatch) ref.Val {
	spans := m.Spans()
	if len(spans) > 0 || !m.Signals().IsUnclassified() || m.impossible() {
		return evalSignalSpans(f.a, spans)
	}
	all := Result{AllUnknown: true}
	if targets := m.Targets(); len(targets) > 0 {
		return withNeeds(f.dict, m, all, resultToCELVal(f.dict, m.Signals(), Result{Unknown: targets}))
	}
	return withNeeds(f.dict, m, all, types.NewUnknown(0, types.NewAttributeTrail("signals")))
}

// sizerIsEmpty implements <list>.isEmpty() and <map>.isEmpty().
func sizerIsEmpty(target ref.Val) ref.Val {
	s, ok := target.(traits.Sizer)
	if !ok {
		return types.MaybeNoSuchOverloadErr(target)
	}
	return types.Bool(s.Size() == types.IntZero)
}

// scanResultComplete implements <classify.ScanResult>.complete().
func scanResultComplete(target ref.Val) ref.Val {
	switch v := target.Value().(type) {
	case *ScanResult:
		return types.Bool(v.Complete())
	case ScanResult:
		return types.Bool(v.Complete())
	}
	return types.False
}

func evalSignalSpans(a types.Adapter, spans []SignalSpan) ref.Val {
	if spans == nil {
		spans = []SignalSpan{}
	}
	return a.NativeToValue(spans)
}

// typedSignalSet returns the SignalSet attached to a CEL target. Targets without attached signals
// are unclassified (all signals unknown); a markdown.Content target additionally contributes the
// signals asserted by its frontmatter, and invalid frontmatter signal specs are an error.
func typedSignalSet(dict *Dictionary, target ref.Val) (*SignalSet, error) {
	if target == nil {
		return UnclassifiedSignals(), nil
	}
	// Values annotated by a Session read the signals it knows now, so results classified during
	// one evaluation pass are visible to the next.
	if c := classifiableOf(target); c != nil && c.session != nil {
		return c.session.Signals(c.ID), nil
	}
	if s, ok := Signals.Get(target); ok && s != nil {
		return s, nil
	}
	switch v := target.Value().(type) {
	case *SignalSet:
		if v != nil {
			return v, nil
		}
	case SignalSet:
		return &v, nil
	case *SignalMatch:
		if v != nil {
			return v.Signals(), nil
		}
	case SignalMatch:
		return v.Signals(), nil
	case *ScanResult:
		if v != nil && v.Signals != nil {
			return v.Signals, nil
		}
	case ScanResult:
		if v.Signals != nil {
			return v.Signals, nil
		}
	case *ext.MarkdownContent, ext.MarkdownContent:
		asserted, err := declaredSignals(dict, v)
		if err != nil {
			return nil, err
		}
		return UnclassifiedSignals().With(asserted), nil
	}
	return UnclassifiedSignals(), nil
}

func typedLabels(target ref.Val) map[string]any {
	if target == nil {
		return map[string]any{}
	}
	var out map[string]any
	switch v := target.Value().(type) {
	case *ext.MarkdownContent:
		if v != nil {
			out = documentLabels(v.Frontmatter)
		}
	case ext.MarkdownContent:
		out = documentLabels(v.Frontmatter)
	case *Tool:
		if v != nil {
			out = metaLabels(v.Meta)
		}
	case Tool:
		out = metaLabels(v.Meta)
	}
	if out == nil {
		out = map[string]any{}
	}
	if attached, ok := Labels.Get(target); ok {
		for k, v := range attached {
			mergeLabel(out, k, v)
		}
	}
	return out
}

// signalAttr returns the 'signals[name]' attribute trail used to label CEL Unknown values.
func signalAttr(name string) *types.AttributeTrail {
	return types.QualifyAttribute[string](types.NewAttributeTrail("signals"), name)
}

// resultToCELVal converts a three-valued Result into a CEL bool, or into a CEL Unknown whose
// attribute trails name each unresolved signal key (or 'signals' when every key is unresolved).
func resultToCELVal(dict *Dictionary, raw *SignalSet, res Result) ref.Val {
	if !res.IsUnknown() {
		return types.Bool(res.Value)
	}
	if len(res.Unknown) == 0 {
		return types.NewUnknown(0, types.NewAttributeTrail("signals"))
	}
	var unk *types.Unknown
	for _, k := range res.Unknown {
		unk = types.MergeUnknowns(unk, types.NewUnknown(0, signalAttr(dict.FormatKey(k, raw))))
	}
	return unk
}

func doubleToThreshold(val ref.Val) (float64, error) {
	switch v := val.Value().(type) {
	case float64:
		return ValidateThreshold(v)
	default:
		return 0, fmt.Errorf("expected double confidence threshold, got %T", val.Value())
	}
}

func toFloat(v any) (float64, bool) {
	switch n := v.(type) {
	case float64:
		return n, true
	case int:
		return float64(n), true
	case int64:
		return float64(n), true
	case uint64:
		return float64(n), true
	case bool:
		if n {
			return 1.0, true
		}
		return 0.0, true
	default:
		return 0, false
	}
}

func requireStringList(v ref.Val) ([]string, error) {
	l, ok := v.(traits.Lister)
	if !ok {
		return nil, fmt.Errorf("expected list(string), got %T", v.Value())
	}
	var out []string
	for it := l.Iterator(); it.HasNext() == types.True; {
		elem := it.Next()
		s, ok := elem.Value().(string)
		if !ok {
			return nil, fmt.Errorf("expected string element in signal list, got %T", elem.Value())
		}
		out = append(out, s)
	}
	return out, nil
}

func unwrapSignalMatch(target ref.Val) (*SignalMatch, error) {
	if target == nil {
		return NewSignalSet().Match(), nil
	}
	switch v := target.Value().(type) {
	case *SignalMatch:
		if v == nil {
			return NewSignalSet().Match(), nil
		}
		return v, nil
	case SignalMatch:
		return &v, nil
	case *SignalSet:
		return v.Match(), nil
	case SignalSet:
		return v.Match(), nil
	}
	return nil, fmt.Errorf("expected classify.SignalSet, got %T", target.Value())
}
