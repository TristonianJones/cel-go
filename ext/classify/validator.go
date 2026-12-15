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

package classify

import (
	"math"
	"slices"
	"strings"

	"cel.dev/cel-go/cel"
	"cel.dev/cel-go/common/ast"
	"cel.dev/cel-go/common/operators"
	"cel.dev/cel-go/common/types"
)

const classifyValidatorName = "cel.validator.classify"

// NewValidator returns a cel.ASTValidator that validates literal signal specs against dict
// and checks literal confidence bounds in [0.0, 1.0] (and min <= max for confidenceOf).
func NewValidator(dict *Dictionary) cel.ASTValidator {
	if dict == nil {
		dict = DefaultDictionary()
	}
	return classifyValidator{dict: dict}
}

type classifyValidator struct {
	dict *Dictionary
	// coverage, when non-nil, is the sorted, group-expanded set of keys the configured
	// classifiers cover; literal signal scopes must stay within it.
	coverage []TagKey
}

func (classifyValidator) Name() string {
	return classifyValidatorName
}

func (v classifyValidator) Validate(_ *cel.Env, _ cel.ValidatorConfig, a *ast.AST, iss *cel.Issues) {
	root := ast.NavigateAST(a)
	calls := ast.MatchDescendants(root, func(e ast.NavigableExpr) bool {
		return e.Kind() == ast.CallKind
	})
	for _, nav := range calls {
		call := nav.AsCall()
		if !call.IsMemberFunction() {
			continue
		}
		fn := call.FunctionName()
		args := call.Args()
		targetType := a.GetType(call.Target().ID())
		if v.coverage != nil && scopeFunctions[fn] && isOutermostScope(nav) {
			v.validateCoverage(a, nav, iss)
		}

		switch fn {
		case "signals":
			if len(args) != 1 || !isSignalTargetType(targetType) {
				continue
			}
			v.validateSpecArg(args[0], iss)

		case "except":
			if len(args) != 1 || !isSignalSetType(targetType) {
				continue
			}
			if !v.validateSpecArg(args[0], iss) {
				continue
			}
			scope, ok := v.literalScope(a, call.Target())
			if !ok {
				continue
			}
			keys, ok := v.literalSpecs(args[0])
			if !ok {
				continue
			}
			if _, err := scope.Except(v.dict, keys...); err != nil {
				iss.ReportErrorAtID(args[0].ID(), "%v", err)
			}

		case "minConfidenceOf", "maxConfidenceOf":
			if len(args) != 1 || !isSignalSetType(targetType) {
				continue
			}
			v.validateThresholdArg(args[0], iss)

		case "confidenceOf":
			if len(args) != 2 || !isSignalSetType(targetType) {
				continue
			}
			minConf, hasMin := v.validateThresholdArg(args[0], iss)
			maxConf, hasMax := v.validateThresholdArg(args[1], iss)
			if hasMin && hasMax && minConf > maxConf {
				iss.ReportErrorAtID(nav.ID(), "confidenceOf min (%v) exceeds max (%v)", minConf, maxConf)
			}
		}
	}
}

// validateSpecArg reports invalid literal specs in a string or list argument. It returns false
// when an error was reported.
func (v classifyValidator) validateSpecArg(arg ast.Expr, iss *cel.Issues) bool {
	valid := true
	check := func(e ast.Expr) {
		if spec, ok := stringLiteral(e); ok {
			if _, err := v.dict.Parse(spec); err != nil {
				iss.ReportErrorAtID(e.ID(), "invalid signal spec %q: %v", spec, err)
				valid = false
			}
		}
	}
	if arg.Kind() == ast.ListKind {
		for _, elem := range arg.AsList().Elements() {
			check(elem)
		}
		return valid
	}
	check(arg)
	return valid
}

// literalSpecs parses a string literal or a list of string literals into tag keys. It returns
// false when any part of the argument is not a valid literal spec.
func (v classifyValidator) literalSpecs(arg ast.Expr) ([]TagKey, bool) {
	elems := []ast.Expr{arg}
	if arg.Kind() == ast.ListKind {
		elems = arg.AsList().Elements()
	}
	keys := make([]TagKey, 0, len(elems))
	for _, e := range elems {
		spec, ok := stringLiteral(e)
		if !ok {
			return nil, false
		}
		key, err := v.dict.Parse(spec)
		if err != nil {
			return nil, false
		}
		keys = append(keys, key)
	}
	return keys, true
}

// literalScope computes the scope of a SignalSet expression whose base is a literal
// <T>.signal(spec) or <T>.signals([specs]) call, followed by confidence filters and literal
// exceptions. It returns false when the scope cannot be determined at compile time.
func (v classifyValidator) literalScope(a *ast.AST, e ast.Expr) (*SignalMatch, bool) {
	if e.Kind() != ast.CallKind {
		return nil, false
	}
	call := e.AsCall()
	if !call.IsMemberFunction() {
		return nil, false
	}
	args := call.Args()
	switch call.FunctionName() {
	case "signals":
		if len(args) != 1 || !isSignalTargetType(a.GetType(call.Target().ID())) {
			return nil, false
		}
		keys, ok := v.literalSpecs(args[0])
		if !ok {
			return nil, false
		}
		return NewSignalSet().Scope(v.dict, keys...), true
	case "minConfidenceOf", "maxConfidenceOf", "confidenceOf":
		return v.literalScope(a, call.Target())
	case "except":
		if len(args) != 1 {
			return nil, false
		}
		scope, ok := v.literalScope(a, call.Target())
		if !ok {
			return nil, false
		}
		keys, ok := v.literalSpecs(args[0])
		if !ok {
			return nil, false
		}
		narrowed, err := scope.Except(v.dict, keys...)
		if err != nil {
			return nil, false
		}
		return narrowed, true
	}
	return nil, false
}

func (v classifyValidator) validateThresholdArg(arg ast.Expr, iss *cel.Issues) (float64, bool) {
	if d, ok := doubleLiteral(arg); ok {
		if math.IsNaN(d) || math.IsInf(d, 0) || d < 0.0 || d > 1.0 {
			iss.ReportErrorAtID(arg.ID(), "confidence threshold %v must be in [0.0, 1.0]", d)
			return 0, false
		}
		return d, true
	}
	return 0, false
}

func isSignalSetType(t *cel.Type) bool {
	return t != nil && t.TypeName() == "classify.SignalSet"
}

func isSignalTargetType(t *cel.Type) bool {
	if t == nil {
		return false
	}
	if t.Kind() == types.DynKind {
		return true
	}
	switch t.TypeName() {
	case "content.Content", "markdown.Content", "mcp.Tool", "a2a.AgentCard",
		"os.Command", "api.Request", "classify.ScanResult":
		return true
	}
	return false
}

func stringLiteral(e ast.Expr) (string, bool) {
	if e.Kind() != ast.LiteralKind {
		return "", false
	}
	s, ok := e.AsLiteral().(types.String)
	return string(s), ok
}

func doubleLiteral(e ast.Expr) (float64, bool) {
	switch e.Kind() {
	case ast.LiteralKind:
		if d, ok := e.AsLiteral().(types.Double); ok {
			return float64(d), true
		}
	case ast.CallKind:
		call := e.AsCall()
		if !call.IsMemberFunction() && call.FunctionName() == operators.Negate && len(call.Args()) == 1 {
			if d, ok := doubleLiteral(call.Args()[0]); ok {
				return -d, true
			}
		}
	}
	return 0, false
}

// scopeFunctions are the calls that produce a classify.SignalSet scope or narrow one.
var scopeFunctions = map[string]bool{
	"signals": true, "except": true,
	"minConfidenceOf": true, "maxConfidenceOf": true, "confidenceOf": true,
}

// isOutermostScope reports whether nav is the last scope-producing call of a chain, so that its
// scope includes every exception applied to it.
func isOutermostScope(nav ast.NavigableExpr) bool {
	parent, ok := nav.Parent()
	if !ok || parent.Kind() != ast.CallKind {
		return true
	}
	call := parent.AsCall()
	return !(call.IsMemberFunction() && scopeFunctions[call.FunctionName()] && call.Target().ID() == nav.ID())
}

// validateCoverage reports each literal spec in the scope of e that names a tag the configured
// classifiers do not cover, after exceptions are applied.
func (v classifyValidator) validateCoverage(a *ast.AST, e ast.Expr, iss *cel.Issues) {
	scope, ok := v.literalScope(a, e)
	if !ok {
		return
	}
	for _, spec := range v.literalBase(e) {
		var missing []string
		for _, leaf := range expandScope(v.dict, []TagKey{spec.key}) {
			if _, inScope := slices.BinarySearch(scope.targets, leaf); inScope && !coveredBy(v.coverage, leaf) {
				missing = append(missing, v.dict.FormatKey(leaf, nil))
			}
		}
		if len(missing) == 0 {
			continue
		}
		if len(missing) == 1 && missing[0] == spec.text {
			iss.ReportErrorAtID(spec.id, "signal %q is not covered by the configured classifiers", spec.text)
			continue
		}
		iss.ReportErrorAtID(spec.id, "signal %q is not fully covered by the configured classifiers: missing %s",
			spec.text, strings.Join(missing, ", "))
	}
}

type literalSpec struct {
	id   int64
	text string
	key  TagKey
}

// literalBase returns the literal specs of the signal(...) or signals([...]) call at the base of
// the scope chain e.
func (v classifyValidator) literalBase(e ast.Expr) []literalSpec {
	for e.Kind() == ast.CallKind {
		call := e.AsCall()
		if !call.IsMemberFunction() || !scopeFunctions[call.FunctionName()] {
			return nil
		}
		if call.FunctionName() == "signals" {
			arg := call.Args()[0]
			elems := []ast.Expr{arg}
			if arg.Kind() == ast.ListKind {
				elems = arg.AsList().Elements()
			}
			var out []literalSpec
			for _, el := range elems {
				text, ok := stringLiteral(el)
				if !ok {
					return nil
				}
				key, err := v.dict.Parse(text)
				if err != nil {
					return nil
				}
				out = append(out, literalSpec{id: el.ID(), text: text, key: key})
			}
			return out
		}
		e = call.Target()
	}
	return nil
}
