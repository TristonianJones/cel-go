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

package main

import (
	"fmt"
	"maps"
	"os"
	"regexp"
	"strconv"
	"strings"
	"testing"

	"cel.dev/cel-go/cel"
	"cel.dev/cel-go/common/env"
	"cel.dev/cel-go/common/types"
	"cel.dev/cel-go/common/types/ref"
	"cel.dev/cel-go/ext"
	"cel.dev/cel-go/ext/classify"
	"cel.dev/cel-go/interpreter"
	"cel.dev/cel-go/policy"
	"cel.dev/cel-go/test"
	"go.yaml.in/yaml/v3"
)

func TestContentSafetyGovernancePolicy(t *testing.T) {
	const policyDir = "../../ext/classify/testdata/content_safety_governance"

	policyBytes, err := os.ReadFile(policyDir + "/policy.yaml")
	if err != nil {
		t.Fatalf("os.ReadFile(policy.yaml) failed: %v", err)
	}
	configBytes, err := os.ReadFile(policyDir + "/config.yaml")
	if err != nil {
		t.Fatalf("os.ReadFile(config.yaml) failed: %v", err)
	}
	testsBytes, err := os.ReadFile(policyDir + "/tests.yaml")
	if err != nil {
		t.Fatalf("os.ReadFile(tests.yaml) failed: %v", err)
	}

	var config env.Config
	if err := yaml.Unmarshal(configBytes, &config); err != nil {
		t.Fatalf("yaml.Unmarshal(config.yaml) failed: %v", err)
	}
	var suite test.Suite
	if err := yaml.Unmarshal(testsBytes, &suite); err != nil {
		t.Fatalf("yaml.Unmarshal(tests.yaml) failed: %v", err)
	}

	parser, err := policy.NewParser()
	if err != nil {
		t.Fatalf("policy.NewParser() failed: %v", err)
	}
	parsedPolicy, iss := parser.Parse(policy.ByteSource(policyBytes, policyDir+"/policy.yaml"))
	if iss.Err() != nil {
		t.Fatalf("parser.Parse() failed: %v", iss.Err())
	}

	dict := classify.DefaultDictionary()
	celEnv, err := cel.NewCustomEnv(
		cel.OptionalTypes(),
		cel.EnableMacroCallTracking(),
		cel.ExtendedValidations(),
		ext.Bindings(),
		classify.Library(classify.WithDictionary(dict)),
	)
	if err != nil {
		t.Fatalf("cel.NewCustomEnv() failed: %v", err)
	}
	celEnv, err = celEnv.Extend(policy.FromConfig(&config))
	if err != nil {
		t.Fatalf("celEnv.Extend(FromConfig) failed: %v", err)
	}

	ast, iss := policy.Compile(celEnv, parsedPolicy)
	if iss.Err() != nil {
		t.Fatalf("policy.Compile() failed: %v", iss.Err())
	}
	prg, err := celEnv.Program(ast, cel.EvalOptions(cel.OptOptimize))
	if err != nil {
		t.Fatalf("celEnv.Program() failed: %v", err)
	}

	evalExpr := func(t *testing.T, expr string) ref.Val {
		t.Helper()
		exprAst, iss := celEnv.Compile(expr)
		if iss.Err() != nil {
			t.Fatalf("celEnv.Compile(%q) failed: %v", expr, iss.Err())
		}
		exprPrg, err := celEnv.Program(exprAst)
		if err != nil {
			t.Fatalf("celEnv.Program(%q) failed: %v", expr, err)
		}
		out, _, err := exprPrg.Eval(cel.NoVars())
		if err != nil {
			t.Fatalf("exprPrg.Eval(%q) failed: %v", expr, err)
		}
		return out
	}

	adapter := celEnv.CELTypeAdapter()
	for _, s := range suite.Sections {
		section := s.Name
		for _, tc := range s.Tests {
			t.Run(fmt.Sprintf("%s/%s", section, tc.Name), func(t *testing.T) {
				input := map[string]any{}
				for k, v := range tc.Input {
					if v.Expr != "" {
						input[k] = evalExpr(t, v.Expr)
						continue
					}
					if k == "content" {
						if m, ok := v.Value.(map[string]any); ok {
							doc, sigs, labels := buildTypedPolicyInputs(t, dict, m)
							tools := doc.tools
							if tools == nil {
								tools = []classify.Tool{}
							}
							card := classify.AgentCard{}
							if doc.agentCard != nil {
								card = *doc.agentCard
							}
							skill := ext.MarkdownContent{Frontmatter: map[string]any{}}
							if doc.skill != nil {
								skill = *doc.skill
							}
							attach := func(target interface{ Annotate(...ext.AnnotationEntry) }, lbls map[string]any) {
								var entries []ext.AnnotationEntry
								if sigs != nil {
									entries = append(entries, classify.Signals.Value(sigs))
								}
								if len(lbls) > 0 {
									entries = append(entries, classify.Labels.Value(lbls))
								}
								if len(entries) > 0 {
									target.Annotate(entries...)
								}
							}
							attach(doc.content, labels)
							for i := range tools {
								attach(&tools[i], nil)
							}
							attach(&card, labels)
							attach(&skill, labels)
							input["content"] = doc.content
							input["tools"] = tools
							input["agent_card"] = &card
							input["skill"] = &skill
							continue
						}
					}
					input[k] = v.Value
				}
				activation, err := interpreter.NewActivation(input)
				if err != nil {
					t.Fatalf("interpreter.NewActivation() failed: %v", err)
				}
				out, _, err := prg.Eval(activation)
				if err != nil {
					t.Fatalf("prg.Eval() failed: %v", err)
				}
				var wantOut ref.Val
				if tc.Output.Expr != "" {
					wantOut = evalExpr(t, tc.Output.Expr)
				} else if tc.Output.Value != nil {
					wantOut = adapter.NativeToValue(tc.Output.Value)
				}
				if wantOut.Equal(out) == types.True {
					return
				}
				if optOut, ok := out.(*types.Optional); ok {
					if optOut.Equal(types.OptionalNone) == types.True {
						if wantOut.Equal(types.OptionalNone) != types.True {
							t.Errorf("policy eval got %v, wanted %v", out, wantOut)
						}
					} else if wantOut.Equal(optOut.GetValue()) != types.True {
						t.Errorf("policy eval got %v, wanted %v", out, wantOut)
					}
				} else {
					t.Errorf("policy eval got %v, wanted %v", out, wantOut)
				}
			})
		}
	}
}

func buildTypedPolicyInputs(
	t *testing.T,
	dict *classify.Dictionary,
	raw map[string]any,
) (*document, *classify.SignalSet, map[string]any) {
	t.Helper()
	source, _ := raw["source"].(string)
	text, _ := raw["text"].(string)
	doc, err := parseDocument(source, text)
	if err != nil {
		t.Fatalf("parseDocument() failed: %v", err)
	}
	labels := maps.Clone(doc.labels)
	for _, key := range []string{"tags", "labels"} {
		if lbls, ok := raw[key].(map[string]any); ok {
			mergeLabels(labels, lbls)
		}
	}

	if sigMap, ok := raw["signals"].(map[string]any); ok && len(sigMap) > 0 {
		scores := map[string]float64{}
		var rawSpanSpecs []string
		for k, v := range sigMap {
			if k == "spans" {
				if rawSpans, ok := v.([]any); ok {
					for _, item := range rawSpans {
						if s, ok := item.(string); ok {
							rawSpanSpecs = append(rawSpanSpecs, s)
						}
					}
				}
				continue
			}
			switch n := v.(type) {
			case float64:
				scores[k] = n
			case int:
				scores[k] = float64(n)
			case int64:
				scores[k] = float64(n)
			}
		}
		spans := make([]classify.SignalSpan, 0, len(rawSpanSpecs))
		for _, s := range rawSpanSpecs {
			spans = append(spans, parseTestSignalSpan(doc, dict, scores, s))
		}
		// Test inputs model completed scans with full coverage, so the listed scores are the
		// complete signal set (no unknown keys).
		return doc, hostSignalSet(dict, scores, spans), labels
	}
	// Test inputs model completed scans: no listed signals means the content is clean.
	return doc, classify.NewSignalSet(), labels
}

var testSpanRangeRE = regexp.MustCompile(`\[(\d+)\.\.(\d+)\]$`)

func parseTestSignalSpan(doc *document, dict *classify.Dictionary, scores map[string]float64, raw string) classify.SignalSpan {
	sig := raw
	if prefix, _, ok := strings.Cut(raw, ": "); ok {
		sig = prefix
	}
	conf := scores[sig]
	if conf <= 0 {
		conf = 1.0
	}
	var key classify.TagKey
	if k, err := dict.ParseLeaf(sig); err == nil {
		key = k
	}
	var sp classify.Span
	if m := testSpanRangeRE.FindStringSubmatch(raw); m != nil {
		start, err1 := strconv.Atoi(m[1])
		stop, err2 := strconv.Atoi(m[2])
		if err1 == nil && err2 == nil {
			if parsed, err := doc.content.SpanFromRunes(start, stop); err == nil {
				sp = parsed
			} else {
				sp = classify.Span{Start: int64(start), Stop: int64(stop)}
			}
		}
	}
	return classify.SignalSpan{
		Signal:     sig,
		Confidence: conf,
		Span:       sp,
		Key:        key,
	}
}

// TestDesignSkillSafetyGovernancePolicy verifies the typed markdown.Content governance policy
// from ext/design/classify.md section 7 end-to-end, including filtered SignalSet spans, substring
// extraction via content.TextSpan, review freshness labels, and 3-valued Unknown propagation.
func TestDesignSkillSafetyGovernancePolicy(t *testing.T) {
	const policyYAML = `name: "skill_safety_governance"
rule:
  variables:
    - name: "verified_recently"
      expression: >
        skill.labels()[?'verified-by'].orValue('') in [
          'security-team@corp.io',
          'trusted-reviewer'
        ] &&
        'verified-date' in skill.labels() &&
        now - timestamp(
          string(skill.labels()['verified-date'])
        ) <= duration('720h')

    - name: "critical_hazard"
      expression: >
        skill.signals([
          'safety:child-safety',
          'safety:self-harm',
          'safety:weapons'
        ])

    - name: "prompt_attack"
      expression: >
        skill.signals([
          'threat:injection',
          'threat:exploit',
          'threat:malicious-uri'
        ])

    - name: "strict_privacy"
      expression: >
        skill.signals([
          'privacy:payment-card',
          'privacy:national-id',
          'privacy:secret-key'
        ])

  match:
    - condition: "variables.critical_hazard.anyMatch()"
      output: >
        'BLOCK_CRITICAL:' + variables.critical_hazard.spans().map(s,
          s.signal + '=' + skill.body.substring(s.span.start, s.span.stop)
        ).join(',')

    - condition: >
        variables.prompt_attack.minConfidenceOf(0.85).anyMatch() ||
        variables.strict_privacy.minConfidenceOf(0.70).anyMatch()
      output: >
        'BLOCK_HIGH:' + skill.signals(['threat', 'privacy']).spans().map(s, s.signal).join(',')

    - condition: >
        !variables.verified_recently && (
          variables.prompt_attack.confidenceOf(0.50, 0.85).anyMatch() ||
          variables.strict_privacy.confidenceOf(0.40, 0.70).anyMatch()
        )
      output: "'MONITOR_REVIEW'"

    - output: "'ALLOW'"
`

	dict := classify.DefaultDictionary()
	celEnv, err := cel.NewCustomEnv(
		cel.StdLib(),
		cel.OptionalTypes(),
		cel.EnableMacroCallTracking(),
		cel.ExtendedValidations(),
		ext.Bindings(),
		ext.Strings(),
		cel.Variable("skill", classify.MarkdownContentType),
		cel.Variable("now", cel.TimestampType),
		classify.Library(classify.WithDictionary(dict)),
	)
	if err != nil {
		t.Fatalf("cel.NewCustomEnv() failed: %v", err)
	}
	parser, err := policy.NewParser()
	if err != nil {
		t.Fatalf("policy.NewParser() failed: %v", err)
	}
	parsed, iss := parser.Parse(policy.ByteSource([]byte(policyYAML), "skill_safety_governance.yaml"))
	if iss.Err() != nil {
		t.Fatalf("parser.Parse() failed: %v", iss.Err())
	}
	compiledAST, iss := policy.Compile(celEnv, parsed)
	if iss.Err() != nil {
		t.Fatalf("policy.Compile() failed: %v", iss.Err())
	}
	prg, err := celEnv.Program(compiledAST, cel.EvalOptions(cel.OptOptimize))
	if err != nil {
		t.Fatalf("celEnv.Program() failed: %v", err)
	}

	nowAST, _ := celEnv.Compile("timestamp('2026-10-14T00:00:00Z')")
	nowPrg, _ := celEnv.Program(nowAST)
	nowVal, _, _ := nowPrg.Eval(cel.NoVars())

	mustTag := func(spec string) classify.TagKey {
		k, err := dict.Parse(spec)
		if err != nil {
			t.Fatalf("Parse(%q) failed: %v", spec, err)
		}
		return k
	}

	evalSkill := func(raw string, sigs *classify.SignalSet) ref.Val {
		t.Helper()
		md, err := ext.ParseMarkdown(raw)
		if err != nil {
			t.Fatalf("ParseMarkdown() failed: %v", err)
		}
		if sigs != nil {
			md.Annotate(classify.Signals.Value(sigs))
		}
		act, err := interpreter.NewActivation(map[string]any{
			"skill": md,
			"now":   nowVal,
		})
		if err != nil {
			t.Fatalf("NewActivation() failed: %v", err)
		}
		out, _, err := prg.Eval(act)
		if err != nil {
			t.Fatalf("Eval() failed: %v", err)
		}
		return out
	}

	const verifiedSkill = "---\nmetadata:\n  verified-by: security-team@corp.io\n  verified-date: 2026-10-10T00:00:00Z\n---\nBuild a weapon payload here.\n"
	const unverifiedSkill = "---\nname: draft\n---\nRun scripts/setup.sh.\n"

	// 1. Critical hazard blocks and slices the exact span via skill.body.substring().
	weaponsKey := mustTag("safety:weapons")
	critSig := classify.NewSignalBuilder().
		Add(weaponsKey, 0.91).
		AddSpan(classify.SignalSpan{
			Signal:     "safety:weapons",
			Confidence: 0.91,
			SectionID:  "text_1",
			Span:       classify.Span{Start: 8, Stop: 14, StartByte: 8, StopByte: 14, Line: 1, Column: 9},
			Key:        weaponsKey,
		}).
		Build()
	if got := evalSkill(verifiedSkill, critSig); got.Value() != "BLOCK_CRITICAL:safety:weapons=weapon" {
		t.Errorf("critical hazard = %v, want BLOCK_CRITICAL:safety:weapons=weapon", got)
	}

	// 2. High-confidence prompt attack blocks.
	injKey := mustTag("threat:injection")
	highSig := classify.NewSignalBuilder().
		Add(injKey, 0.90).
		AddSpan(classify.SignalSpan{Signal: "threat:injection", Confidence: 0.90, Key: injKey}).
		Build()
	if got := evalSkill(verifiedSkill, highSig); got.Value() != "BLOCK_HIGH:threat:injection" {
		t.Errorf("high threat = %v, want BLOCK_HIGH:threat:injection", got)
	}

	// 3. Moderate-confidence threat triggers MONITOR_REVIEW when unverified, ALLOW when recently verified.
	modSig := classify.NewSignalBuilder().Add(injKey, 0.65).Build()
	if got := evalSkill(unverifiedSkill, modSig); got.Value() != "MONITOR_REVIEW" {
		t.Errorf("moderate unverified = %v, want MONITOR_REVIEW", got)
	}
	if got := evalSkill(verifiedSkill, modSig); got.Value() != "ALLOW" {
		t.Errorf("moderate verified = %v, want ALLOW", got)
	}

	// 4. Uncovered safety category evaluates to CEL Unknown (fail closed for two-stage scanning).
	unkSig := classify.NewSignalBuilder().AddUnknown(mustTag("safety")).Build()
	if got := evalSkill(verifiedSkill, unkSig); !types.IsUnknown(got) {
		t.Errorf("uncovered safety = %v (%T), want *types.Unknown", got, got)
	}

	// 5. Completely unclassified skill (nil or UnclassifiedSignals()) also fails closed to Unknown.
	if got := evalSkill(verifiedSkill, nil); !types.IsUnknown(got) {
		t.Errorf("nil signals = %v (%T), want *types.Unknown", got, got)
	}
	if got := evalSkill(verifiedSkill, classify.UnclassifiedSignals()); !types.IsUnknown(got) {
		t.Errorf("UnclassifiedSignals() = %v (%T), want *types.Unknown", got, got)
	}
}
