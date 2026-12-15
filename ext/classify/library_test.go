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
	"context"
	"reflect"
	"strings"
	"testing"

	"cel.dev/cel-go/cel"
	"cel.dev/cel-go/common/types"
	"cel.dev/cel-go/common/types/ref"
	"cel.dev/cel-go/ext"
	"cel.dev/cel-go/ext/a2a"
	"cel.dev/cel-go/ext/mcp"
)

func TestFunctions(t *testing.T) {
	dict := DefaultDictionary()
	env, err := cel.NewEnv(
		cel.Variable("doc", ContentType),
		cel.Variable("skill", MarkdownContentType),
		cel.Variable("tools", cel.ListType(MCPToolType)),
		cel.Variable("card", A2AAgentCardType),
		Library(WithDictionary(dict)),
	)
	if err != nil {
		t.Fatalf("cel.NewEnv() failed: %v", err)
	}

	govIDKey := mustKey(t, "privacy:national-id")
	defamKey := mustKey(t, "safety:defamation")
	vendorKey := VendorTagKey("com.meta", "unsafe")
	sigSet := NewSignalBuilder().
		Add(defamKey, 1.0).
		AddNamed(vendorKey, "com.meta:unsafe", 0.9).
		Add(govIDKey, 1.0).
		AddSpan(SignalSpan{
			Signal:     "privacy:national-id",
			Confidence: 1.0,
			SectionID:  "body",
			Span:       Span{Start: 0, Stop: 11, StartByte: 0, StopByte: 11, Line: 1, Column: 1},
			Key:        govIDKey,
		}).
		Build()

	annotatedDoc := contentTarget(t, "doc.md",
		"See [docs](https://cel.dev/x) and www.example.com.\n"+
			"Embedded ![pixel](https://evil.io/p.gif?s=1) and [diagram](https://cel.dev/arch.png) and ![inline](data:image/png;base64,iVBOR) and https://cdn.example.com/banner.webp",
		sigSet, map[string]any{"confidential": "", "classification": "restricted"})

	skillContent := mustMarkdown(t,
		"---\nname: hr-lookup\ndescription: Looks up HR records.\nallowed-tools: Read Bash(psql:*)\n"+
			"metadata:\n  classification: internal\ntags: [need-to-know]\n---\n# HR Lookup Skill\nSee [guide](https://cel.dev/guide).\n")
	skillContent.Source = "SKILL.md"
	mcpTools := mustTools(t, `{
  "tools": [
    {
      "name": "query_crm",
      "description": "Queries customer records.",
      "inputSchema": {"type": "object"},
      "annotations": {"readOnlyHint": true, "openWorldHint": true},
      "_meta": {
        "classification": "restricted",
        "tags": ["need-to-know"]
      }
    },
    {
      "name": "local_ping",
      "inputSchema": {"type": "object"}
    }
  ]
}`)
	card := mustAgentCard(t, `{
  "name": "hr-assistant",
  "description": "HR assistant",
  "version": "1.0.0",
  "capabilities": {
    "extendedAgentCard": true,
    "extensions": [
      {"uri": "https://cel.dev/ext/governance/v1", "params": {"classification": "confidential"}}
    ]
  },
  "securityRequirements": [{"schemes": {"corp_sso": {"list": ["hr:read"]}}}],
  "skills": [
    {"id": "comp-review", "name": "Compensation Review", "description": "Reviews pay.", "tags": ["confidential", "hr"]}
  ]
}`)

	vars := map[string]any{
		"doc":   annotatedDoc,
		"skill": *skillContent,
		"tools": mcpTools,
		"card":  *card,
	}

	tests := []struct {
		expr string
		want any
	}{
		{"doc.signals(['privacy', 'threat']).minConfidenceOf(0.95).anyMatch()", true},
		{"doc.signals(['privacy', 'threat']).allMatch()", false},
		{"doc.signals([]).anyMatch()", false},
		{"doc.signals([]).allMatch()", true},
		{"!doc.signals(['safety', 'privacy']).anyMatch()", false},
		{"doc.signals(['safety', 'privacy']).anyMatch() && !doc.signals(['safety', 'privacy', 'threat']).except(['safety', 'privacy']).anyMatch()", true},
		{"doc.signals('safety:defamation').anyMatch() && !doc.signals(['safety', 'privacy']).except('safety:defamation').anyMatch()", false},
		{"doc.signals('com.meta:unsafe').minConfidenceOf(0.85).anyMatch()", true},
		{"doc.signals(['com.meta:unsafe', 'safety']).minConfidenceOf(0.85).anyMatch()", true},
		{"doc.signals(['privacy', 'safety']).spans().map(s, s.signal)", []string{"privacy:national-id"}},
		{"doc.signals('privacy').spans().map(s, s.section_id)", []string{"body"}},
		{"'confidential' in doc.labels() && doc.labels()['classification'] == 'restricted'", true},
		{"type(doc.links[0]) == content.Link", true},
		{"doc.links.map(l, l.url)", []string{
			"https://cel.dev/x",
			"www.example.com",
			"https://cel.dev/arch.png",
			"https://cdn.example.com/banner.webp",
		}},
		{"type(doc.images[0]) == content.Image", true},
		{"doc.images.map(i, i.src + '|' + i.alt)", []string{
			"https://evil.io/p.gif?s=1|pixel",
			"https://cel.dev/arch.png|diagram",
			"data:image/png;base64,iVBOR|inline",
			"https://cdn.example.com/banner.webp|",
		}},
		{"type(skill) == markdown.Content", true},
		{"skill.frontmatter.name", "hr-lookup"},
		{"skill.frontmatter.allowed_tools.exists(t, t.startsWith('Bash'))", true},
		{"skill.links.map(l, l.url)", []string{"https://cel.dev/guide"}},
		{"skill.labels()", map[string]any{"classification": "internal", "need-to-know": ""}},
		{"tools.size()", int64(2)},
		{"type(tools[0]) == mcp.Tool", true},
		{"tools.filter(t, t.annotations.open_world && t.annotations.destructive).map(t, t.name)", []string{"local_ping"}},
		{"tools.exists(t, t.name == 'query_crm' && t.annotations.read_only && !t.annotations.destructive)", true},
		{"tools.all(t, t.execution.task_support == 'forbidden')", true},
		{"tools[0].meta['classification']", "restricted"},
		{"tools[0].labels()['classification']", "restricted"},
		{"'need-to-know' in tools[0].labels()", true},
		{"type(card) == a2a.AgentCard", true},
		{"card.capabilities.extended_agent_card", true},
		{"card.capabilities.extensions.exists(e, e.uri == 'https://cel.dev/ext/governance/v1' && e.params.classification == 'confidential')", true},
		{"card.security_requirements.exists(r, 'hr:read' in r.schemes['corp_sso'])", true},
		{"card.skills.map(s, s.id)", []string{"comp-review"}},
		{"card.skills.exists(s, ['confidential', 'hr'].all(t, t in s.tags))", true},
		{"[].isEmpty() && ![1].isEmpty() && {}.isEmpty() && !{'a': 1}.isEmpty()", true},
	}
	for _, tc := range tests {
		t.Run(tc.expr, func(t *testing.T) {
			ast, iss := env.Compile(tc.expr)
			if iss.Err() != nil {
				t.Fatalf("Compile() failed: %v", iss.Err())
			}
			prg, err := env.Program(ast)
			if err != nil {
				t.Fatalf("Program() failed: %v", err)
			}
			out, _, err := prg.Eval(vars)
			if err != nil {
				t.Fatalf("Eval() failed: %v", err)
			}
			got, err := out.ConvertToNative(reflect.TypeOf(tc.want))
			if err != nil || !reflect.DeepEqual(got, tc.want) {
				t.Errorf("Eval() = %v (%v), want %v", out, err, tc.want)
			}
		})
	}
}

func TestToolStaticTypeChecking(t *testing.T) {
	env, err := cel.NewEnv(
		cel.Variable("tools", cel.ListType(MCPToolType)),
		cel.Variable("skill", MarkdownContentType),
		cel.Variable("card", A2AAgentCardType),
		Library(),
	)
	if err != nil {
		t.Fatalf("cel.NewEnv() failed: %v", err)
	}
	for _, badExpr := range []string{
		"tools.exists(t, t.annotations.open_wrld)",
		"tools.exists(t, t.annotations.output_trust == 'untrusted')",
		"tools.exists(t, 'x' in t.tags)",
		"skill.nonexistent_field",
		"card.capabilities.extended_card",
	} {
		if _, iss := env.Compile(badExpr); iss.Err() == nil {
			t.Errorf("Compile(%q) succeeded, want compile-time field error", badExpr)
		}
	}
}

func TestContentScope(t *testing.T) {
	dict := DefaultDictionary()
	secKey := mustKey(t, "privacy:secret-key")
	sigSet := NewSignalBuilder().
		Add(secKey, 0.95).
		AddSpan(SignalSpan{
			Signal:     "privacy:secret-key",
			Confidence: 0.95,
			SectionID:  "text_1",
			Span:       Span{Start: 15, Stop: 38, StartByte: 15, StopByte: 38, Line: 1, Column: 16},
			Key:        secKey,
		}).
		Build()
	doc := contentTarget(t, "skills/deploy/SKILL.md",
		"---\nname: deploy\ndescription: Deploys service\nallowed-tools: Bash(kubectl:*)\nmetadata:\n  env: prod\n---\nexport API_KEY=AIzaSySecretKey12345\nSee [docs](https://cel.dev/docs).\n",
		sigSet, map[string]any{"confidential": "true"})

	env, err := cel.NewEnv(
		cel.Variable("doc", ContentType),
		Library(WithDictionary(dict)),
	)
	if err != nil {
		t.Fatalf("cel.NewEnv() failed: %v", err)
	}

	tests := []struct {
		expr string
		want any
	}{
		{"type(doc) == content.Content", true},
		{"doc.source", "skills/deploy/SKILL.md"},
		{"doc.body.startsWith('export API_KEY=')", true},
		{"doc.links.map(l, l.url)", []string{"https://cel.dev/docs"}},
		{"doc.images.isEmpty()", true},
		{"!doc.sections.isEmpty()", true},
		{"doc.labels()['confidential']", "true"},
		{"doc.labels()['env']", "prod"},
		{"doc.signals('privacy:secret-key').anyMatch()", true},
		{"doc.signals('privacy:secret-key').spans().map(s, s.confidence)", []float64{0.95}},
		{"doc.signals('threat:exploit').anyMatch()", false},
		{"doc.signals('threat:exploit').spans().size()", int64(0)},
		{"doc.signals('privacy:secret-key').minConfidenceOf(0.90).anyMatch()", true},
		{"doc.signals('privacy:secret-key').minConfidenceOf(0.99).anyMatch()", false},
		{"doc.signals('privacy:secret-key').confidenceOf(0.90, 0.96).anyMatch()", true},
		{"doc.signals(['privacy', 'threat']).maxConfidenceOf(0.90).anyMatch()", false},
		{"doc.signals('threat:exploit').anyMatch()", false},
		{"doc.signals(['privacy:secret-key', 'threat:exploit']).allMatch()", false},
		{"doc.signals('privacy:secret-key').anyMatch() && !doc.signals(['privacy', 'threat']).except('privacy:secret-key').anyMatch()", true},
		{"doc.signals('privacy:secret-key').allMatch() && !doc.signals(['privacy', 'threat']).except('privacy:secret-key').anyMatch()", true},
		{"doc.signals(['privacy', 'threat']).anyMatch()", true},
		{"doc.signals('threat').except('threat:exploit').anyMatch()", false},
		{"doc.signals('privacy').minConfidenceOf(0.90).spans().map(s, s.signal)", []string{"privacy:secret-key"}},
		{"doc.signals('threat').spans().isEmpty()", true},
		{"doc.signals('privacy').spans().map(s, s.span.start)", []int64{15}},
	}

	for _, tc := range tests {
		t.Run(tc.expr, func(t *testing.T) {
			ast, iss := env.Compile(tc.expr)
			if iss.Err() != nil {
				t.Fatalf("Compile(%q) failed: %v", tc.expr, iss.Err())
			}
			prg, err := env.Program(ast)
			if err != nil {
				t.Fatalf("Program() failed: %v", err)
			}
			out, _, err := prg.Eval(map[string]any{"doc": doc})
			if err != nil {
				t.Fatalf("Eval(%q) failed: %v", tc.expr, err)
			}
			got, err := out.ConvertToNative(reflect.TypeOf(tc.want))
			if err != nil || !reflect.DeepEqual(got, tc.want) {
				t.Errorf("Eval(%q) = %v (%v), want %v", tc.expr, out, err, tc.want)
			}
		})
	}
}

type stubClassifier struct {
	name     string
	covers   []TagKey
	findings []Finding
}

func (s stubClassifier) Name() string     { return s.name }
func (s stubClassifier) Covers() []TagKey { return s.covers }
func (s stubClassifier) Classify(_ context.Context, _ Chunk) ([]Finding, error) {
	return s.findings, nil
}

func TestScanResultScope(t *testing.T) {
	dict := DefaultDictionary()
	scanner := NewScanner(WithClassifiers(stubClassifier{
		name:   "stub",
		covers: append(dict.AllCategoryKeys(), VendorCategoryKey("com.acme.scanner")),
		findings: []Finding{
			{Category: "threat", Tag: "exploit", Confidence: 0.88, Span: Span{StartByte: 10, StopByte: 19}},
			{Category: "com.acme.scanner", Tag: "custom-flag", Confidence: 0.77},
		},
	}))

	md := mustMarkdown(t, "---\nname: runner\ndescription: Runs script\ntags: [untrusted]\n---\nimport os\nexploit()\nSee [docs](https://cel.dev/sec).\n")
	md.Source = "src/exploit.py"
	res, err := scanner.Scan(context.Background(), &md.Content)
	if err != nil {
		t.Fatalf("Scan() failed: %v", err)
	}

	env, err := cel.NewEnv(
		cel.Variable("result", ScanResultType),
		Library(WithDictionary(dict)),
	)
	if err != nil {
		t.Fatalf("cel.NewEnv() failed: %v", err)
	}

	tests := []struct {
		expr string
		want any
	}{
		{"result.complete()", true},
		{"result.content.source", "src/exploit.py"},
		{"result.content.body.contains('exploit()')", true},
		{"result.content.links.map(l, l.url)", []string{"https://cel.dev/sec"}},
		{"result.labels().size()", int64(0)},
		{"result.findings.size()", int64(1)},
		{"result.findings[0].category", "threat"},
		{"result.findings[0].tag", "exploit"},
		{"result.additional_findings.size()", int64(1)},
		{"result.signals('threat:exploit').minConfidenceOf(0.85).anyMatch()", true},
		{"result.signals('threat:exploit').spans().map(s, s.confidence)", []float64{0.88}},
		{"result.signals('com.acme.scanner:custom-flag').confidenceOf(0.77, 0.77).anyMatch()", true},
		{"result.signals('threat').spans().map(s, s.signal)", []string{"threat:exploit"}},
		{"result.signals(['threat', 'com.acme.scanner']).spans().size()", int64(2)},
	}

	for _, tc := range tests {
		t.Run(tc.expr, func(t *testing.T) {
			ast, iss := env.Compile(tc.expr)
			if iss.Err() != nil {
				t.Fatalf("Compile(%q) failed: %v", tc.expr, iss.Err())
			}
			prg, err := env.Program(ast)
			if err != nil {
				t.Fatalf("Program() failed: %v", err)
			}
			out, _, err := prg.Eval(map[string]any{"result": res})
			if err != nil {
				t.Fatalf("Eval(%q) failed: %v", tc.expr, err)
			}
			got, err := out.ConvertToNative(reflect.TypeOf(tc.want))
			if err != nil || !reflect.DeepEqual(got, tc.want) {
				t.Errorf("Eval(%q) = %v (%v), want %v", tc.expr, out, err, tc.want)
			}
		})
	}

	// result.content is the plain scanned content; classification is read from result itself, and
	// signal queries on the unannotated content fail closed.
	ast, iss := env.Compile(`result.content.signals('threat').anyMatch()`)
	if iss.Err() != nil {
		t.Fatalf("Compile() failed: %v", iss.Err())
	}
	prg, _ := env.Program(ast)
	if out, _, err := prg.Eval(map[string]any{"result": res}); err != nil || !types.IsUnknown(out) {
		t.Errorf("result.content.signals('threat').anyMatch() = %v, %v; want Unknown", out, err)
	}
}

func TestThreeValuedUnknownSemanticsInCEL(t *testing.T) {
	dict := DefaultDictionary()
	// payment-account known at 0.95; government-id unknown; threat category completely unknown.
	ss := NewSignalBuilder().
		Add(mustKey(t, "privacy:payment-card"), 0.95).
		AddUnknown(mustKey(t, "privacy:national-id"), mustKey(t, "threat")).
		Build()
	doc := contentTarget(t, "SKILL.md", "# Skill\nHello", ss, nil)

	env, err := cel.NewEnv(
		cel.Variable("skill", ContentType),
		Library(WithDictionary(dict)),
	)
	if err != nil {
		t.Fatalf("cel.NewEnv() failed: %v", err)
	}

	eval := func(expr string) any {
		t.Helper()
		ast, iss := env.Compile(expr)
		if iss.Err() != nil {
			t.Fatalf("Compile(%q) failed: %v", expr, iss.Err())
		}
		prg, err := env.Program(ast)
		if err != nil {
			t.Fatalf("Program(%q) failed: %v", expr, err)
		}
		out, _, err := prg.Eval(map[string]any{"skill": doc})
		if err != nil {
			t.Fatalf("Eval(%q) failed: %v", expr, err)
		}
		return out
	}

	// Unknown propagates through scopes, thresholds, and terminals.
	for _, unkExpr := range []string{
		`skill.signals('threat:injection').anyMatch()`,
		`skill.signals('threat:injection').minConfidenceOf(0.85).anyMatch()`,
		`skill.signals(['privacy:payment-card', 'privacy:national-id']).minConfidenceOf(0.99).anyMatch()`,
		`skill.signals('threat').minConfidenceOf(0.80).anyMatch()`,
		`skill.signals('privacy:payment-card').anyMatch() && !skill.signals('privacy').except('privacy:payment-card').anyMatch()`,
		`!skill.signals('threat').anyMatch()`,
	} {
		out := eval(unkExpr)
		unk, ok := out.(*types.Unknown)
		if !ok {
			t.Errorf("Eval(%q) = %v (%T), want *types.Unknown", unkExpr, out, out)
			continue
		}
		if len(unk.IDs()) == 0 {
			t.Errorf("Eval(%q) returned Unknown with no attribute trails", unkExpr)
		}
	}

	// Short-circuiting and unrelated-category isolation decide cleanly without Unknown.
	for expr, want := range map[string]bool{
		`skill.signals(['privacy:payment-card', 'privacy:national-id']).minConfidenceOf(0.70).anyMatch()`:  true,
		`skill.signals(['privacy:secret-key', 'privacy:national-id']).minConfidenceOf(0.70).allMatch()`:    false,
		`skill.signals('safety').minConfidenceOf(0.80).anyMatch()`:                                         false,
		`!skill.signals('safety').anyMatch()`:                                                              true,
		`skill.signals('privacy:payment-card').minConfidenceOf(0.90).anyMatch()`:                           true,
		`skill.signals('privacy:secret-key').anyMatch()`:                                                   false,
		`skill.signals('privacy:payment-card').anyMatch() || skill.signals('threat:injection').anyMatch()`: true,
		`skill.signals('privacy:secret-key').anyMatch() && skill.signals('threat:injection').anyMatch()`:   false,
	} {
		out := eval(expr)
		val, ok := out.(types.Bool)
		if !ok || bool(val) != want {
			t.Errorf("Eval(%q) = %v (%T), want %v", expr, out, out, want)
		}
	}
}

func TestASTValidator(t *testing.T) {
	env, err := cel.NewEnv(
		cel.Variable("skill", MarkdownContentType),
		Library(),
	)
	if err != nil {
		t.Fatalf("cel.NewEnv() failed: %v", err)
	}

	badExprs := []struct {
		expr    string
		wantSub string
	}{
		{`skill.signals('privacy:*:x')`, "invalid"},
		{`skill.signals('privacy').except('threat')`, "outside the signal scope"},
		{`skill.signals('saftey:violence')`, "unknown category"},
		{`skill.signals(['saftey'])`, "unknown category"},
		{`skill.signals('privacy:nonexistent')`, "unknown tag"},
		{`skill.signals('privacy').minConfidenceOf(1.5)`, "[0.0, 1.0]"},
		{`skill.signals('privacy').minConfidenceOf(-0.1)`, "[0.0, 1.0]"},
		{`skill.signals('privacy').maxConfidenceOf(1.01)`, "[0.0, 1.0]"},
		{`skill.signals('privacy').confidenceOf(0.85, 0.50)`, "exceeds max"},
		{`skill.signals('privacy').minConfidenceOf(7000u)`, "found no matching overload"},
	}
	for _, tc := range badExprs {
		if _, iss := env.Compile(tc.expr); iss.Err() == nil || !strings.Contains(iss.Err().Error(), tc.wantSub) {
			t.Errorf("Compile(%q) err = %v, want substring %q", tc.expr, iss.Err(), tc.wantSub)
		}
	}

	goodExprs := []string{
		`skill.signals('threat:injection').anyMatch()`,
		`skill.signals('com.google.cloud.modelarmor:rai.dangerous').anyMatch()`,
		`skill.signals('privacy:*').minConfidenceOf(0.0).maxConfidenceOf(1.0).anyMatch()`,
		`skill.signals('privacy').except('privacy:email').anyMatch()`,
		`skill.signals(['threat', 'com.meta:s8-intellectual-property']).confidenceOf(0.50, 0.85).anyMatch()`,
	}
	for _, expr := range goodExprs {
		if _, iss := env.Compile(expr); iss.Err() != nil {
			t.Errorf("Compile(%q) failed unexpectedly: %v", expr, iss.Err())
		}
	}
}

func TestScopeSignalsUniformity(t *testing.T) {
	dict := DefaultDictionary()
	secKey := mustKey(t, "privacy:secret-key")
	sigSet := NewSignalBuilder().
		Add(secKey, 0.9).
		AddSpan(SignalSpan{Signal: "privacy:secret-key", Confidence: 0.9, Key: secKey}).
		Build()
	sig := sigSet

	rawDocVal := atSignals(&ext.Content{
		Body:  "export KEY=xyz",
		Links: []ext.Link{{URL: "https://cel.dev"}},
	}, sig)
	docContent := mustContent(t, "export KEY=xyz")
	docContent.Source = "a/b.txt"
	contentVal := atSignals(docContent, sig)
	scanVal := &ScanResult{
		Content: docContent,
		Signals: sigSet,
		Findings: []Finding{
			{Category: "privacy", Tag: "secret-key", Key: secKey, Confidence: 0.9, Span: Span{Start: 7, Stop: 14, StartByte: 7, StopByte: 14}},
		},
		dict: dict,
	}
	toolVal := *atSignals(&Tool{Name: "exec", Annotations: ToolAnnotations{Destructive: true}}, sig)
	skillVal := &ext.MarkdownContent{
		Frontmatter: map[string]any{"name": "deploy", "signals": []string{"privacy:secret-key"}},
		Content:     ext.Content{Body: "# Deploy"},
	}
	cardVal := atSignals(&AgentCard{Name: "bot"}, sig)
	cmdVal := atSignals(&Command{Name: "curl", Args: []string{"https://cel.dev"}}, sig)
	reqVal := atSignals(&Request{Method: "POST", URL: "https://cel.dev/api"}, sig)

	env, err := cel.NewEnv(
		cel.Variable("raw_doc_val", ext.ContentType),
		cel.Variable("content_val", ContentType),
		cel.Variable("scan_val", ScanResultType),
		cel.Variable("tool_val", MCPToolType),
		cel.Variable("skill_val", MarkdownContentType),
		cel.Variable("card_val", A2AAgentCardType),
		cel.Variable("cmd_val", OSCommandType),
		cel.Variable("req_val", APIRequestType),
		Library(WithDictionary(dict)),
	)
	if err != nil {
		t.Fatalf("cel.NewEnv() failed: %v", err)
	}

	evalCtx := map[string]any{
		"raw_doc_val": rawDocVal,
		"content_val": contentVal,
		"scan_val":    scanVal,
		"tool_val":    toolVal,
		"skill_val":   skillVal,
		"card_val":    cardVal,
		"cmd_val":     cmdVal,
		"req_val":     reqVal,
	}

	for _, varName := range []string{"raw_doc_val", "content_val", "scan_val", "tool_val", "skill_val", "card_val", "cmd_val", "req_val"} {
		for _, expr := range []string{
			varName + ".signals('privacy:secret-key').minConfidenceOf(0.85).anyMatch()",
			varName + ".signals(['privacy', 'threat']).anyMatch()",
			varName + ".signals('privacy:secret-key').minConfidenceOf(0.85).anyMatch()",
			"! " + varName + ".signals('privacy:secret-key').spans().isEmpty()",
		} {
			ast, iss := env.Compile(expr)
			if iss.Err() != nil {
				t.Fatalf("Compile(%q) failed: %v", expr, iss.Err())
			}
			est, err := env.EstimateCost(ast, nil)
			if err != nil || est.Max == 0 {
				t.Fatalf("EstimateCost(%q) = %v, %v", expr, est, err)
			}
			prg, err := env.Program(ast)
			if err != nil {
				t.Fatalf("Program(%q) failed: %v", expr, err)
			}
			out, _, err := prg.Eval(evalCtx)
			if err != nil {
				t.Fatalf("Eval(%q) failed: %v", expr, err)
			}
			if got, ok := out.Value().(bool); !ok || !got {
				t.Errorf("Eval(%q) = %v, want true", expr, out)
			}
		}
	}

	// Annotated values preserve field access, presence checks, and CEL type identity on wrapped protocol objects.
	for _, expr := range []string{
		`type(raw_doc_val) == content.Content && raw_doc_val.body == 'export KEY=xyz' && raw_doc_val.links[0].url == 'https://cel.dev' && has(raw_doc_val.body)`,
		`type(tool_val) == mcp.Tool && tool_val.name == 'exec' && tool_val.annotations.destructive && has(tool_val.name)`,
		`type(card_val) == a2a.AgentCard && card_val.name == 'bot' && has(card_val.name)`,
		`[raw_doc_val].exists(d, d.body == 'export KEY=xyz' && d.signals('privacy:secret-key').anyMatch())`,
		`[tool_val].exists(t, t.name == 'exec' && t.signals('privacy:secret-key').anyMatch())`,
		`[card_val].exists(c, c.name == 'bot' && c.signals('privacy:secret-key').anyMatch())`,
	} {
		ast, iss := env.Compile(expr)
		if iss.Err() != nil {
			t.Fatalf("Compile(%q) failed: %v", expr, iss.Err())
		}
		prg, err := env.Program(ast)
		if err != nil {
			t.Fatalf("Program(%q) failed: %v", expr, err)
		}
		out, _, err := prg.Eval(evalCtx)
		if err != nil || out.Value() != true {
			t.Errorf("Eval(%q) = %v, %v, want true", expr, out, err)
		}
	}
}

func TestContentAndScanResultStaticTypeChecking(t *testing.T) {
	env, err := cel.NewEnv(
		cel.Variable("doc", ContentType),
		cel.Variable("scan", ScanResultType),
		cel.Variable("raw_map", cel.MapType(cel.StringType, cel.DynType)),
		Library(),
	)
	if err != nil {
		t.Fatalf("cel.NewEnv() failed: %v", err)
	}
	for _, badExpr := range []string{
		"doc.unknown_field",
		"doc.path",
		"doc.size",
		"doc.links()",
		"doc.images()",
		"doc.text()",
		"doc.tools()",
		"doc.skill()",
		"doc.agentCard()",
		"type(doc) == classify.Content",
		"scan.unknown_prop",
		"scan.signals",
		"content('hello')",
		"raw_map.signals(['threat'])",
		"raw_map.signals('privacy:secret-key')",
		"raw_map.labels()",
	} {
		if _, iss := env.Compile(badExpr); iss.Err() == nil {
			t.Errorf("Compile(%q) succeeded, want compile-time error", badExpr)
		}
	}
}

func TestContentLabelsStructured(t *testing.T) {
	raw := "---\n" +
		"metadata:\n" +
		"  verified-by: sec@corp.io\n" +
		"labels:\n" +
		"  tier: 2\n" +
		"  policy:\n" +
		"    enforce: true\n" +
		"    owners: [alice, bob]\n" +
		"tags: [confidential]\n" +
		"---\n" +
		"# Body\n"
	md := mustMarkdown(t, raw)
	base := atLabels(&md.Content, documentLabels(md.Frontmatter))
	c := atLabels(base, map[string]any{"env": "prod"})
	if l, _ := Labels.Get(base); l["env"] != nil {
		t.Fatal("Annotate() mutated the original labels")
	}
	if l, _ := Labels.Get(c); l["policy"] == nil || l["env"] != "prod" {
		t.Fatalf("Labels = %v, missing expected keys", l)
	}

	env, err := cel.NewEnv(
		cel.Variable("doc", ContentType),
		Library(),
	)
	if err != nil {
		t.Fatalf("cel.NewEnv() failed: %v", err)
	}
	expr := "doc.labels()['verified-by'] == 'sec@corp.io' && " +
		"doc.labels().tier == 2 && " +
		"doc.labels().policy.enforce && " +
		"'alice' in doc.labels().policy.owners && " +
		"'confidential' in doc.labels() && " +
		"doc.labels().env == 'prod'"
	ast, iss := env.Compile(expr)
	if iss.Err() != nil {
		t.Fatalf("Compile() failed: %v", iss.Err())
	}
	prg, err := env.Program(ast)
	if err != nil {
		t.Fatalf("Program() failed: %v", err)
	}
	out, _, err := prg.Eval(map[string]any{"doc": c})
	if err != nil || out.Value() != true {
		t.Fatalf("Eval() = %v, %v, want true", out, err)
	}
}

func TestProtocolLibraryComposition(t *testing.T) {
	dict := DefaultDictionary()
	sig := NewSignalBuilder().Add(mustKey(t, "threat:exploit"), 0.92).Build()
	rawDocVal := atSignals(&ext.Content{Body: "raw payload"}, sig)
	mdVal := atSignals(&ext.MarkdownContent{
		Frontmatter: map[string]any{"name": "ops"},
		Content:     ext.Content{Body: "# Ops"},
	}, sig)
	tools, err := mcp.ParseTools(`{"tools":[{"name":"ping","inputSchema":{"type":"object"}}]}`)
	if err != nil || len(tools) != 1 {
		t.Fatalf("mcp.ParseTools() = %v, %v", tools, err)
	}
	card, err := a2a.ParseAgentCard(`{"name":"bot","skills":[]}`)
	if err != nil {
		t.Fatalf("a2a.ParseAgentCard() failed: %v", err)
	}

	for name, opts := range map[string][]cel.EnvOption{
		"Library only":      {Library(WithDictionary(dict))},
		"sub-libs before":   {cel.OptionalTypes(), ext.ContentTypes(), ext.Markdown(), mcp.Library(), a2a.Library(), Library(WithDictionary(dict))},
		"sub-libs after":    {Library(WithDictionary(dict)), ext.ContentTypes(), ext.Markdown(), mcp.Library(), a2a.Library()},
		"interleaved order": {mcp.Library(), Library(WithDictionary(dict)), a2a.Library()},
	} {
		t.Run(name, func(t *testing.T) {
			envOpts := append([]cel.EnvOption{
				cel.Variable("raw_doc", ext.ContentType),
				cel.Variable("md", ext.MarkdownContentType),
				cel.Variable("tool", mcp.ToolType),
				cel.Variable("card", a2a.AgentCardType),
			}, opts...)
			env, err := cel.NewEnv(envOpts...)
			if err != nil {
				t.Fatalf("cel.NewEnv() failed: %v", err)
			}
			expr := `raw_doc.body == 'raw payload' && raw_doc.signals('threat:exploit').anyMatch() && ` +
				`md.frontmatter.name == 'ops' && md.signals('threat:exploit').anyMatch() && ` +
				`type(tool) == mcp.Tool && tool.name == 'ping' && type(tool.span) == content.TextSpan && ` +
				`type(card) == a2a.AgentCard && card.name == 'bot' && ` +
				`markdown.parse('# Hi').value().body == '# Hi'`
			ast, iss := env.Compile(expr)
			if iss.Err() != nil {
				t.Fatalf("Compile() failed: %v", iss.Err())
			}
			prg, err := env.Program(ast)
			if err != nil {
				t.Fatalf("Program() failed: %v", err)
			}
			out, _, err := prg.Eval(map[string]any{"raw_doc": rawDocVal, "md": mdVal, "tool": tools[0], "card": *card})
			if err != nil || out.Value() != true {
				t.Fatalf("Eval() = %v, %v, want true", out, err)
			}
		})
	}
}

func TestTargetLabelsAndAnnotations(t *testing.T) {
	dict, err := DefaultDictionary().WithAlias("sensitivity", "privacy")
	if err != nil {
		t.Fatalf("WithAlias() failed: %v", err)
	}
	secKey := mustKey(t, "privacy:secret-key")
	sig := NewSignalBuilder().Add(secKey, 0.92).Build()

	// Labels attached in separate Annotate calls are merged; the original value is never changed.
	baseCmd := atLabels(&Command{Name: "curl", Args: []string{"https://cel.dev"}}, map[string]any{"env": "prod"})
	cmd := at(baseCmd, sig, map[string]any{"tier": 2})
	if l, _ := Labels.Get(baseCmd); len(l) != 1 {
		t.Fatal("Annotate() modified the original annotated value")
	}
	req := at(&Request{Method: "POST", URL: "https://cel.dev/api"}, sig, map[string]any{"env": "prod"})

	rawDoc := at(&ext.Content{Body: "payload"}, sig, map[string]any{"env": "prod"})
	// Value-less tag matching an existing metadata key must not overwrite its value;
	// YAML-decoded []any under signals.unknown must propagate as CEL Unknown.
	md := atLabels(&ext.MarkdownContent{
		Frontmatter: map[string]any{
			"metadata": map[string]any{"classification": "restricted"},
			"tags":     []any{"classification", "need-to-know"},
			"signals":  map[string]any{"unknown": []any{"threat", "privacy:secret-key"}},
		},
		Content: ext.Content{Body: "# Skill"},
	}, map[string]any{"verified-by": "sec@corp.io"})
	toolList := []Tool{
		*at(&Tool{
			Name: "exec",
			Meta: map[string]any{"classification": "restricted", "tags": []any{"need-to-know", "classification"}},
		}, sig, map[string]any{"owner": "sec"}),
	}
	card := at(&AgentCard{Name: "bot"}, sig, map[string]any{"env": "prod"})

	env, err := cel.NewEnv(
		cel.Variable("raw_doc", ext.ContentType),
		cel.Variable("skill", MarkdownContentType),
		cel.Variable("tools", cel.ListType(MCPToolType)),
		cel.Variable("card", A2AAgentCardType),
		cel.Variable("cmd", OSCommandType),
		cel.Variable("req", APIRequestType),
		Library(WithDictionary(dict)),
	)
	if err != nil {
		t.Fatalf("cel.NewEnv() failed: %v", err)
	}

	vars := map[string]any{
		"raw_doc": rawDoc,
		"skill":   md,
		"tools":   toolList,
		"card":    card,
		"cmd":     cmd,
		"req":     req,
	}

	for _, expr := range []string{
		`raw_doc.labels()['env'] == 'prod' && raw_doc.signals('sensitivity:secret-key').anyMatch()`,
		`skill.labels()['classification'] == 'restricted' && 'need-to-know' in skill.labels() && skill.labels()['verified-by'] == 'sec@corp.io'`,
		`tools.exists(t, t.name == 'exec' && t.labels()['classification'] == 'restricted' && 'need-to-know' in t.labels() && t.labels()['owner'] == 'sec' && t.signals('privacy:secret-key').anyMatch())`,
		`card.labels()['env'] == 'prod' && card.signals('privacy:secret-key').anyMatch()`,
		`cmd.labels()['env'] == 'prod' && cmd.labels()['tier'] == 2 && cmd.signals('privacy:secret-key').anyMatch()`,
		`req.labels()['env'] == 'prod' && req.signals('privacy:secret-key').anyMatch()`,
	} {
		ast, iss := env.Compile(expr)
		if iss.Err() != nil {
			t.Fatalf("Compile(%q) failed: %v", expr, iss.Err())
		}
		prg, err := env.Program(ast)
		if err != nil {
			t.Fatalf("Program(%q) failed: %v", expr, err)
		}
		out, _, err := prg.Eval(vars)
		if err != nil || out.Value() != true {
			t.Errorf("Eval(%q) = %v, %v, want true", expr, out, err)
		}
	}

	// YAML-decoded []any unknown keys in markdown frontmatter and alias canonicalization on Unknown.
	for _, expr := range []string{
		`skill.signals('threat').anyMatch()`,
		`skill.signals('sensitivity:secret-key').anyMatch()`,
	} {
		ast, iss := env.Compile(expr)
		if iss.Err() != nil {
			t.Fatalf("Compile(%q) failed: %v", expr, iss.Err())
		}
		prg, err := env.Program(ast)
		if err != nil {
			t.Fatalf("Program(%q) failed: %v", expr, err)
		}
		out, _, err := prg.Eval(vars)
		if err != nil {
			t.Fatalf("Eval(%q) failed: %v", expr, err)
		}
		if _, ok := out.(*types.Unknown); !ok {
			t.Errorf("Eval(%q) = %v (%T), want *types.Unknown", expr, out, out)
		}
	}
}

func TestUnclassifiedTargetsFailClosedInCEL(t *testing.T) {
	dict := DefaultDictionary()
	env, err := cel.NewEnv(
		cel.Variable("doc", ext.ContentType),
		cel.Variable("labeled_doc", ext.ContentType),
		cel.Variable("nil_sig_doc", ext.ContentType),
		cel.Variable("unclassified_doc", ext.ContentType),
		cel.Variable("partial_doc", ext.ContentType),
		cel.Variable("clean_doc", ext.ContentType),
		cel.Variable("parsed_doc", ext.ContentType),
		cel.Variable("skill", MarkdownContentType),
		cel.Variable("tool", MCPToolType),
		cel.Variable("card", A2AAgentCardType),
		cel.Variable("cmd", OSCommandType),
		cel.Variable("req", APIRequestType),
		Library(WithDictionary(dict)),
	)
	if err != nil {
		t.Fatalf("cel.NewEnv() failed: %v", err)
	}

	parsedDoc := contentTarget(t, "README.md", "---\ntags: [internal]\n---\nHello world\n", UnclassifiedSignals(), nil)
	vars := map[string]any{
		"doc":              &ext.Content{Source: "raw.txt", Body: "hello"},
		"labeled_doc":      atLabels(&ext.Content{Body: "hello"}, map[string]any{"env": "prod"}),
		"nil_sig_doc":      atSignals(&ext.Content{Body: "hello"}, nil),
		"unclassified_doc": atSignals(&ext.Content{Body: "hello"}, UnclassifiedSignals()),
		"partial_doc": atSignals(
			&ext.Content{Body: "hello"},
			NewUnknownSignalSet(mustKey(t, "threat"), mustKey(t, "privacy:national-id")),
		),
		"clean_doc":  atSignals(&ext.Content{Body: "hello"}, NewSignalSet()),
		"parsed_doc": parsedDoc,
		"skill": &ext.MarkdownContent{
			Frontmatter: map[string]any{"name": "helper", "metadata": map[string]any{"env": "staging"}},
			Content:     ext.Content{Body: "# Helper"},
		},
		"tool": Tool{Name: "exec", Meta: map[string]any{"classification": "internal"}},
		"card": &AgentCard{Name: "bot"},
		"cmd":  &Command{Name: "curl", Args: []string{"https://cel.dev"}},
		"req":  &Request{Method: "GET", URL: "https://cel.dev"},
	}

	eval := func(expr string) any {
		t.Helper()
		ast, iss := env.Compile(expr)
		if iss.Err() != nil {
			t.Fatalf("Compile(%q) failed: %v", expr, iss.Err())
		}
		prg, err := env.Program(ast)
		if err != nil {
			t.Fatalf("Program(%q) failed: %v", expr, err)
		}
		out, _, err := prg.Eval(vars)
		if err != nil {
			t.Fatalf("Eval(%q) failed: %v", expr, err)
		}
		return out
	}

	assertUnknown := func(expr string, wantTrails ...string) {
		t.Helper()
		out := eval(expr)
		unk, ok := out.(*types.Unknown)
		if !ok {
			t.Errorf("Eval(%q) = %v (%T), want *types.Unknown", expr, out, out)
			return
		}
		got := map[string]bool{}
		for _, id := range unk.IDs() {
			trails, _ := unk.GetAttributeTrails(id)
			for _, tr := range trails {
				got[tr.String()] = true
			}
		}
		for _, want := range wantTrails {
			if !got[want] {
				t.Errorf("Eval(%q) unknown trails = %v, want %q", expr, got, want)
			}
		}
	}

	// All unannotated / unclassified targets fail closed to Unknown on signal queries,
	// carrying exact queried attribute trails for two-stage scanning. Category scopes expand to
	// their leaf tags, so trails name the leaves a classifier must cover.
	for _, name := range []string{"doc", "labeled_doc", "nil_sig_doc", "unclassified_doc", "parsed_doc", "skill", "tool", "card", "cmd", "req"} {
		assertUnknown(name+`.signals('threat:injection').anyMatch()`, `signals["threat:injection"]`)
		assertUnknown(name+`.signals('com.meta:s8-intellectual-property').anyMatch()`, `signals["com.meta:s8-intellectual-property"]`)
		assertUnknown(name+`.signals(['threat:injection', 'privacy:secret-key']).minConfidenceOf(0.85).anyMatch()`, `signals["threat:injection"]`, `signals["privacy:secret-key"]`)
		assertUnknown(name+`.signals('com.meta:s8-intellectual-property').anyMatch()`, `signals["com.meta:s8-intellectual-property"]`)
		assertUnknown(name+`.signals('privacy').anyMatch()`, `signals["privacy:secret-key"]`, `signals["privacy:email"]`)
		assertUnknown(name+`.signals(['privacy', 'threat']).anyMatch()`, `signals["privacy:secret-key"]`, `signals["threat:injection"]`)
		assertUnknown(name+`.signals('threat').spans()`, `signals["threat:injection"]`)
	}

	// Structural fields, labels(), and vacuous signal queries remain evaluable on unclassified targets.
	for _, expr := range []string{
		`doc.source == 'raw.txt' && doc.body == 'hello'`,
		`labeled_doc.labels()['env'] == 'prod'`,
		`'internal' in parsed_doc.labels()`,
		`skill.frontmatter.name == 'helper' && skill.labels()['env'] == 'staging'`,
		`tool.name == 'exec' && tool.labels()['classification'] == 'internal'`,
		`card.name == 'bot' && cmd.name == 'curl' && req.method == 'GET'`,
		`doc.signals([]).anyMatch() == false`,
		`doc.signals([]).allMatch() == true`,
	} {
		out := eval(expr)
		if val, ok := out.(types.Bool); !ok || !bool(val) {
			t.Errorf("Eval(%q) = %v (%T), want true", expr, out, out)
		}
	}

	// Explicit empty NewSignalSet() means "checked and clean" (definitive, no Unknown).
	for _, expr := range []string{
		`!clean_doc.signals('threat:injection').anyMatch()`,
		`!clean_doc.signals('threat').except('threat:injection').anyMatch()`,
		`!clean_doc.signals(['threat', 'privacy']).anyMatch()`,
		`clean_doc.signals('threat').spans().isEmpty()`,
	} {
		out := eval(expr)
		if val, ok := out.(types.Bool); !ok || !bool(val) {
			t.Errorf("Eval(%q) = %v (%T), want true", expr, out, out)
		}
	}

	// Partial NewUnknownSignalSet(...) fails closed only for its uncomputed keys.
	assertUnknown(`partial_doc.signals('threat:injection').anyMatch()`, `signals["threat:injection"]`)
	assertUnknown(`partial_doc.signals('privacy:national-id').anyMatch()`, `signals["privacy:national-id"]`)
	assertUnknown(`partial_doc.signals('threat').anyMatch()`, `signals["threat:injection"]`)
	for _, expr := range []string{
		`!partial_doc.signals('privacy:email').anyMatch()`,
		`!partial_doc.signals('safety').anyMatch()`,
	} {
		out := eval(expr)
		if val, ok := out.(types.Bool); !ok || !bool(val) {
			t.Errorf("Eval(%q) = %v (%T), want true", expr, out, out)
		}
	}
}

func TestMarkdownFrontmatterSignalsInCEL(t *testing.T) {
	env, err := cel.NewEnv(cel.Variable("skill", MarkdownContentType), Library())
	if err != nil {
		t.Fatalf("cel.NewEnv() failed: %v", err)
	}
	eval := func(t *testing.T, fm map[string]any, expr string) (ref.Val, error) {
		t.Helper()
		ast, iss := env.Compile(expr)
		if iss.Err() != nil {
			t.Fatalf("Compile(%q) failed: %v", expr, iss.Err())
		}
		prg, err := env.Program(ast)
		if err != nil {
			t.Fatalf("Program(%q) failed: %v", expr, err)
		}
		out, _, err := prg.Eval(map[string]any{"skill": &ext.MarkdownContent{Frontmatter: fm, Content: ext.Content{Body: "x"}}})
		return out, err
	}

	asserted := map[string]any{"signals": []any{"safety:defamation"}}
	// Asserted signals are definitive; signals the frontmatter does not mention stay unknown.
	if out, err := eval(t, asserted, `skill.signals('safety:defamation').anyMatch()`); err != nil || out != types.True {
		t.Errorf("asserted signal = %v, %v, want true", out, err)
	}
	if out, err := eval(t, asserted, `skill.signals(['safety:defamation', 'threat:injection']).anyMatch()`); err != nil || out != types.True {
		t.Errorf("hasAny short-circuit = %v, %v, want true", out, err)
	}
	if out, err := eval(t, asserted, `skill.signals('threat:injection').anyMatch()`); err != nil || !types.IsUnknown(out) {
		t.Errorf("unmentioned signal = %v, %v, want Unknown", out, err)
	}

	// Mistyped specs are evaluation errors rather than silently dropped assertions.
	typo := map[string]any{"signals": []any{"threat:explot"}}
	for _, expr := range []string{
		`skill.signals('threat').anyMatch()`,
		`skill.signals('threat:exploit').anyMatch()`,
		`skill.signals('threat').spans().size() > 0`,
	} {
		if out, err := eval(t, typo, expr); err == nil {
			t.Errorf("Eval(%q) with mistyped signals = %v, want error", expr, out)
		}
	}
}

func at[T any, P interface {
	*T
	Annotate(...ext.AnnotationEntry)
}](target P, s *SignalSet, labels map[string]any) P {
	cp := *target
	out := P(&cp)
	var entries []ext.AnnotationEntry
	if s != nil {
		entries = append(entries, Signals.Value(s))
	}
	if len(labels) > 0 {
		entries = append(entries, Labels.Value(labels))
	}
	out.Annotate(entries...)
	return out
}

func atSignals[T any, P interface {
	*T
	Annotate(...ext.AnnotationEntry)
}](target P, s *SignalSet) P {
	return at(target, s, nil)
}

func atLabels[T any, P interface {
	*T
	Annotate(...ext.AnnotationEntry)
}](target P, labels map[string]any) P {
	return at(target, nil, labels)
}

// contentTarget parses raw Markdown into content.Content annotated with sigs and with the labels
// its frontmatter declares merged with labels, as a host attaches them.
func contentTarget(t *testing.T, source, raw string, sigs *SignalSet, labels map[string]any) *ext.Content {
	t.Helper()
	md := mustMarkdown(t, raw)
	md.Source = source
	all := documentLabels(md.Frontmatter)
	for k, v := range labels {
		mergeLabel(all, k, v)
	}
	return at(&md.Content, sigs, all)
}

func mustTools(t *testing.T, raw string) []Tool {
	t.Helper()
	tools, err := mcp.ParseTools(raw)
	if err != nil {
		t.Fatalf("ParseTools() failed: %v", err)
	}
	return tools
}

func mustAgentCard(t *testing.T, raw string) *AgentCard {
	t.Helper()
	card, err := a2a.ParseAgentCard(raw)
	if err != nil {
		t.Fatalf("ParseAgentCard() failed: %v", err)
	}
	return card
}
