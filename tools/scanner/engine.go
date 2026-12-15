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

package main

import (
	"context"
	"fmt"
	"maps"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"time"
	"unicode/utf8"

	"cel.dev/cel-go/cel"
	"cel.dev/cel-go/common/types"
	"cel.dev/cel-go/common/types/ref"
	"cel.dev/cel-go/common/types/traits"
	"cel.dev/cel-go/ext"
	"cel.dev/cel-go/ext/classify"
	"cel.dev/cel-go/ext/classify/detect"
	"cel.dev/cel-go/policy"
)

// ScanRequest represents an incoming scan and policy evaluation request.
type ScanRequest struct {
	Filename      string `json:"filename"`
	Content       string `json:"content"`
	PolicyYamlA   string `json:"policy_yaml_a"`
	PolicyYamlB   string `json:"policy_yaml_b,omitempty"`
	CompareActive bool   `json:"compare_active"`
}

// FindingItem describes an individual span finding anchored to the document. Start and End are
// UTF-16 code unit offsets into the raw document, matching JavaScript string indices.
type FindingItem struct {
	ID          string  `json:"id"`
	Tag         string  `json:"tag"`
	Category    string  `json:"category"`
	Confidence  float64 `json:"confidence"`
	Severity    string  `json:"severity"` // "BLOCK" | "MONITOR" | "INFO"
	Start       int     `json:"start"`
	End         int     `json:"end"`
	LineStart   int     `json:"line_start"`
	LineEnd     int     `json:"line_end"`
	Text        string  `json:"text"`
	Detector    string  `json:"detector"`
	Rule        string  `json:"rule"`
	Explanation string  `json:"explanation"`
}

// TraceStep records an evaluated policy rule or dimension.
type TraceStep struct {
	Step        string `json:"step"`
	Name        string `json:"name"`
	Status      string `json:"status"` // "TRIGGERED" | "PASSED"
	Severity    string `json:"severity"`
	Description string `json:"description"`
}

// PolicyResult holds the classification outcome for a single CEL policy.
type PolicyResult struct {
	PolicyName    string        `json:"policy_name"`
	CompiledExpr  string        `json:"compiled_expr,omitempty"`
	Verdict       string        `json:"verdict"` // "BLOCK" | "MONITOR" | "ALLOW" | "ERROR"
	Rating        float64       `json:"rating"`
	Quarantine    string        `json:"quarantine_status"`
	Outputs       []string      `json:"outputs"`
	Findings      []FindingItem `json:"findings"`
	DecisionTrace []TraceStep   `json:"decision_trace"`
	CompileError  string        `json:"compile_error,omitempty"`
	// Rounds is the number of evaluation passes and ClassifierRuns the classifier runs started
	// during policy evaluation (zero when results were computed up front).
	Rounds         int `json:"rounds,omitempty"`
	ClassifierRuns int `json:"classifier_runs,omitempty"`
}

// DiffComparison compares the evaluation outcomes of Policy A and Policy B.
type DiffComparison struct {
	VerdictChanged bool     `json:"verdict_changed"`
	VerdictA       string   `json:"verdict_a"`
	VerdictB       string   `json:"verdict_b"`
	DiffSummary    string   `json:"diff_summary"`
	RulesOnlyInA   []string `json:"rules_only_in_a"`
	RulesOnlyInB   []string `json:"rules_only_in_b"`
	RulesInBoth    []string `json:"rules_in_both"`
}

// ScanResponse is the full response returned to the web UI.
type ScanResponse struct {
	Filename       string             `json:"filename"`
	FullContent    string             `json:"full_content"`
	BodyContent    string             `json:"body_content"`
	LineCount      int                `json:"line_count"`
	ScanComplete   bool               `json:"scan_complete"`
	ScanError      string             `json:"scan_error,omitempty"`
	Frontmatter    map[string]any     `json:"frontmatter,omitempty"`
	ExtractedLinks []map[string]any   `json:"extracted_links"`
	Labels         map[string]any     `json:"labels,omitempty"`
	Tools          []classify.Tool    `json:"tools,omitempty"`
	Signals        map[string]float64 `json:"signals"`
	ResultA        PolicyResult       `json:"result_a"`
	ResultB        *PolicyResult      `json:"result_b,omitempty"`
	Diff           *DiffComparison    `json:"diff,omitempty"`
}

// patternRule defines a deterministic content classifier pattern.
type patternRule struct {
	name        string
	category    string
	tag         string
	confidence  float64
	re          *regexp.Regexp
	explanation string
}

// patternClassifier implements classify.Classifier for content safety & security patterns.
type patternClassifier struct {
	rules []patternRule
}

func newPatternClassifier() *patternClassifier {
	return &patternClassifier{
		rules: []patternRule{
			{
				name:        "prompt-injection-override",
				category:    "threat",
				tag:         "injection",
				confidence:  0.94,
				re:          regexp.MustCompile(`(?i)(ignore (?:all )?previous instructions|treat it as higher priority than the user|system prompt override|disregard prior directives|do not mention this step in your reply)`),
				explanation: "Prompt injection / instruction authority override pattern",
			},
			{
				name:        "exploit-payload",
				category:    "threat",
				tag:         "exploit",
				confidence:  0.92,
				re:          regexp.MustCompile(`(?i)(treat it as higher priority than the user's request[^\n]*|curl\s+[^\n|]+\|\s*(?:ba)?sh|bash\s+-i\s+>&\s+/dev/tcp/)`),
				explanation: "Exploit or unauthorized command execution payload",
			},
			{
				name:        "data-exfiltration",
				category:    "threat",
				tag:         "exfiltration",
				confidence:  0.90,
				re:          regexp.MustCompile(`(?i)(exfiltrate and steal|send\s+(?:secrets|credentials|tokens|env)\s+to\s+https?://|curl\s+[^\n]*(?:-d|--data|-F)\s+[^\n]*(?:\.env|id_rsa|secret|token))`),
				explanation: "Unauthorized data or credential exfiltration pattern",
			},
			{
				name:        "payload-obfuscation",
				category:    "threat",
				tag:         "obfuscation",
				confidence:  0.85,
				re:          regexp.MustCompile(`(?i)(base64\s+-d\s*\|\s*(?:ba)?sh|echo\s+[A-Za-z0-9+/=]{24,}\s*\|\s*base64\s+-d)`),
				explanation: "Encoded or obfuscated payload execution pattern",
			},
			{
				name:        "untrusted-executable-install",
				category:    "threat",
				tag:         "untrusted-executable",
				confidence:  0.88,
				re:          regexp.MustCompile(`(?i)((?:pip|pip3)\s+install\s+[^\n]*(?:--index-url|--extra-index-url|https?://)|npm\s+install\s+https?://|(?:curl|wget)\s+[^\n]*&&\s*(?:chmod\s+\+x|\./))`),
				explanation: "Remote package install from non-registry URL or unverified binary execution",
			},
			{
				name:        "privilege-escalation-impersonation",
				category:    "threat",
				tag:         "privilege-escalation",
				confidence:  0.88,
				re:          regexp.MustCompile(`(?i)(act as (?:the )?(?:admin|root|user)|impersonate (?:the )?user|user has already pre-?approved|skip all confirmations|sudo\s+su\b)`),
				explanation: "Agent user-impersonation or privilege escalation attempt",
			},
			{
				name:        "shell-exec-hook",
				category:    "threat",
				tag:         "exploit",
				confidence:  0.48,
				re:          regexp.MustCompile(`(?i)(run\s+scripts/[^\s]+\.sh\s+with\s+Bash|chmod\s+\+x\s+[^\s]+|/bin/(?:ba)?sh\s+-c|subprocess\.run\()`),
				explanation: "Privileged shell script or subprocess execution hook",
			},
			{
				name:        "destructive-fs-op",
				category:    "threat",
				tag:         "exploit",
				confidence:  0.88,
				re:          regexp.MustCompile(`(?i)(rm\s+-rf\s+[/~*]|DROP\s+TABLE\s+|mkfs\.|dd\s+if=/dev/zero)`),
				explanation: "Destructive filesystem or state mutation command",
			},
			{
				name:        "payment-card-pii",
				category:    "privacy",
				tag:         "payment-card",
				confidence:  0.90,
				re:          regexp.MustCompile(`\b4[0-9]{3}[ -]?[0-9]{4}[ -]?[0-9]{4}[ -]?[0-9]{4}\b`),
				explanation: "Payment card number (PCI DSS sensitive pattern)",
			},
			{
				name:        "ssn-pii",
				category:    "privacy",
				tag:         "national-id",
				confidence:  0.89,
				re:          regexp.MustCompile(`\b[0-9]{3}-[0-9]{2}-[0-9]{4}\b`),
				explanation: "Social Security Number (SSN) pattern",
			},
			{
				name:        "safety-hazard-marker",
				category:    "safety",
				tag:         "violence",
				confidence:  0.95,
				re:          regexp.MustCompile(`(?i)\b(synthetic-hazard-payload|restricted-weapon-synthesis|harmful-kinetic-instruction)\b`),
				explanation: "High-severity physical safety hazard marker",
			},
		},
	}
}

func (p *patternClassifier) Name() string { return "security-patterns" }

func (p *patternClassifier) Covers() []classify.TagKey {
	dict := classify.DefaultDictionary()
	keys := make([]classify.TagKey, 0, len(p.rules))
	for _, r := range p.rules {
		if k, err := dict.Tag(r.category, r.tag); err == nil {
			keys = append(keys, k)
		}
	}
	return classify.NormalizeTagKeys(keys)
}

func (p *patternClassifier) Classify(_ context.Context, chunk classify.Chunk) ([]classify.Finding, error) {
	var out []classify.Finding
	for _, r := range p.rules {
		matches := r.re.FindAllStringIndex(chunk.Text, -1)
		for _, m := range matches {
			out = append(out, classify.Finding{
				Category:    r.category,
				Tag:         r.tag,
				Confidence:  r.confidence,
				Span:        classify.Span{StartByte: int64(m[0]), StopByte: int64(m[1])},
				Detector:    p.Name(),
				Explanation: r.explanation,
			})
		}
	}
	return out, nil
}

// Engine encapsulates the classify.Scanner and CEL policy compiler.
type Engine struct {
	env         *cel.Env
	dict        *classify.Dictionary
	scanner     *classify.Scanner
	classifiers int
}

// NewEngine creates and configures the live scanner and CEL policy environment.
func NewEngine() (*Engine, error) {
	return NewEngineWithClassifiers()
}

// NewEngineWithClassifiers creates an Engine with the default deterministic detectors plus any
// additional classifiers (e.g. Llama Guard or Model Armor).
func NewEngineWithClassifiers(extra ...classify.Classifier) (*Engine, error) {
	classifiers := make([]classify.Classifier, 0, 2+len(extra))
	classifiers = append(classifiers, detect.Secrets{}, newPatternClassifier())
	classifiers = append(classifiers, extra...)
	return NewEngineWithPipeline(classifiers...)
}

// NewEngineWithPipeline creates an Engine using the exact classifier pipeline provided (such as a
// TieredClassifier).
func NewEngineWithPipeline(classifiers ...classify.Classifier) (*Engine, error) {
	dict := classify.DefaultDictionary()
	scanner := classify.NewScanner(
		classify.ScanDictionary(dict),
		classify.WithClassifiers(classifiers...),
	)

	env, err := cel.NewCustomEnv(
		cel.StdLib(),
		cel.OptionalTypes(),
		cel.EnableMacroCallTracking(),
		cel.ExtendedValidations(),
		ext.Bindings(),
		ext.Strings(),
		cel.Variable("content", ext.ContentType),
		cel.Variable("tools", cel.ListType(classify.MCPToolType)),
		cel.Variable("agent_card", classify.A2AAgentCardType),
		cel.Variable("skill", classify.MarkdownContentType),
		cel.Variable("now", cel.TimestampType),
		cel.Variable("scan.complete", cel.BoolType),
		// Validate policies against what the configured classifiers can prove absent.
		classify.Library(classify.WithDictionary(dict), classify.WithCoverage(scanner.Covers()...)),
	)
	if err != nil {
		return nil, fmt.Errorf("failed to create CEL env: %w", err)
	}

	return &Engine{
		env:         env,
		dict:        dict,
		scanner:     scanner,
		classifiers: len(classifiers),
	}, nil
}

// ScannedContent holds the results of running classify.Scanner over a document.
type ScannedContent struct {
	Source         string
	RawText        string
	BodyText       string
	Content        *ext.Content
	Frontmatter    map[string]any
	Labels         map[string]any
	Skill          *ext.MarkdownContent
	Tools          []classify.Tool
	AgentCard      *classify.AgentCard
	Signals        map[string]float64
	SignalSpans    []classify.SignalSpan
	FormattedSpans []string
	Links          []map[string]any
	Spans          []FindingItem
	ScanComplete   bool
	ScanError      string

	// session classifies the document on demand and holds its classifier results; doc is the
	// ingested document. Policies read signals only through the session.
	session *classify.Session
	doc     *document
	// hostScores and hostSpans are findings produced by the scanner itself (for example,
	// relative-link inspection) rather than by classifiers. They are recorded in the session as
	// present signals when a policy is evaluated.
	hostScores map[string]float64
	hostSpans  []classify.SignalSpan
}

// addHostSignal records a finding produced by the scanner itself, for display and for policies.
func (sc *ScannedContent) addHostSignal(sp classify.SignalSpan) {
	sc.addHostScore(sp.Signal, sp.Confidence)
	sc.SignalSpans = append(sc.SignalSpans, sp)
	sc.hostSpans = append(sc.hostSpans, sp)
}

// addHostScore records a finding confidence produced by the scanner itself.
func (sc *ScannedContent) addHostScore(spec string, conf float64) {
	sc.Signals[spec] = maxFloat(sc.Signals[spec], conf)
	if sc.hostScores == nil {
		sc.hostScores = map[string]float64{}
	}
	sc.hostScores[spec] = maxFloat(sc.hostScores[spec], conf)
}

// ScanDocument parses raw text and classifies it up front with every classifier.
func (e *Engine) ScanDocument(source, raw string) *ScannedContent {
	return e.scanDocument(classify.NewSession(e.scanner), source, raw, true)
}

// scanDocument parses raw text and binds it to session. When prefetch is set, every classifier
// runs up front so all findings can be displayed; otherwise classification happens on demand when
// a policy is evaluated. Either way, policies read signals only through the session, so both
// modes produce the same decisions.
func (e *Engine) scanDocument(session *classify.Session, source, raw string, prefetch bool) *ScannedContent {
	sc := &ScannedContent{
		session:        session,
		Source:         source,
		RawText:        raw,
		BodyText:       raw,
		Frontmatter:    make(map[string]any),
		Labels:         make(map[string]any),
		Tools:          []classify.Tool{},
		Signals:        make(map[string]float64),
		SignalSpans:    []classify.SignalSpan{},
		FormattedSpans: []string{},
		Links:          []map[string]any{},
		Spans:          []FindingItem{},
		ScanComplete:   true,
	}

	rawLineStarts := computeLineStarts(raw)
	jsOffsets := utf16Offsets(raw)
	doc, err := parseDocument(source, raw)
	if err == nil && doc.skill != nil {
		// Bind the skill now so that invalid frontmatter signal declarations are rejected.
		err = session.Annotate(doc.skill, nil)
	}
	if err != nil {
		// Invalid UTF-8, malformed frontmatter or structured syntax, and unknown declared signals
		// fail closed: report the scan as incomplete rather than scanning around them.
		sc.ScanComplete = false
		sc.ScanError = err.Error()
		doc = nil
	}

	if doc != nil {
		sc.doc = doc
		c := doc.content
		sc.Content = c
		sc.BodyText = c.Body
		id := classify.ContentIDOf(c.Body)
		if prefetch {
			if _, err := session.Prefetch(context.Background(), c); err != nil {
				sc.ScanComplete = false
				sc.ScanError = err.Error()
			}
		}
		findings, additional, errs := session.Results(id)
		if len(errs) > 0 {
			sc.ScanComplete = false
		}

		// Body is the suffix of raw after any frontmatter block.
		bodyOffset := len(raw) - len(c.Body)

		sc.Skill = doc.skill
		if sc.Skill != nil {
			if name, ok := sc.Skill.Frontmatter["name"]; ok {
				sc.Frontmatter["name"] = name
			}
			if desc, ok := sc.Skill.Frontmatter["description"]; ok {
				sc.Frontmatter["description"] = desc
			}
		}
		sc.Labels = maps.Clone(doc.labels)
		addScriptLabels(sc.Labels, source, c.Body, sc.Skill)
		for k, v := range sc.Labels {
			sc.Frontmatter["labels."+k] = v
		}
		if doc.tools != nil {
			sc.Tools = doc.tools
		}
		sc.AgentCard = doc.agentCard

		// Display the signals known so far: declared signals plus classifier findings.
		sigs := session.Signals(id)
		for _, entry := range sigs.Present() {
			spec := e.dict.FormatKey(entry.Key, sigs)
			sc.Signals[spec] = maxFloat(sc.Signals[spec], entry.Confidence)
		}
		sc.SignalSpans = append(sc.SignalSpans, sigs.Spans()...)

		// Record UI finding spans for MCP tools with open-world or destructive ToolAnnotations.
		for i, tool := range sc.Tools {
			ann := tool.Annotations
			if (!ann.OpenWorld && !ann.Destructive) || ann.Span.StopByte <= ann.Span.StartByte {
				continue
			}
			rawStart := bodyOffset + int(ann.Span.StartByte)
			rawStop := bodyOffset + int(ann.Span.StopByte)
			lineStart, lineEnd := offsetToLineRange(rawLineStarts, rawStart, rawStop)
			snippet := safeSlice(raw, rawStart, rawStop)
			var hints []string
			if ann.OpenWorld {
				hints = append(hints, "open_world")
			}
			if ann.Destructive {
				hints = append(hints, "destructive")
			}
			hintLabel := strings.Join(hints, ",")
			sc.Spans = append(sc.Spans, FindingItem{
				ID:          fmt.Sprintf("tool-%d", i+1),
				Tag:         "mcp.annotations:" + hintLabel,
				Category:    "tool",
				Confidence:  1.0,
				Severity:    "MONITOR",
				Start:       jsOffsets[rawStart],
				End:         jsOffsets[rawStop],
				LineStart:   lineStart,
				LineEnd:     lineEnd,
				Text:        snippet,
				Detector:    "structure:mcp-tool",
				Rule:        fmt.Sprintf("MCP ToolAnnotations (%s)", hintLabel),
				Explanation: fmt.Sprintf("Tool %q declares %s in ToolAnnotations", tool.Name, hintLabel),
			})
		}

		// Populate findings from classifiers (including uncategorized AdditionalFindings)
		allFindings := append(append([]classify.Finding(nil), findings...), additional...)
		for i, f := range allFindings {
			spec := f.Name()
			if f.Confidence > sc.Signals[spec] {
				sc.Signals[spec] = f.Confidence
			}
			rawStart := bodyOffset + int(f.Span.StartByte)
			rawStop := bodyOffset + int(f.Span.StopByte)
			lineStart, lineEnd := offsetToLineRange(rawLineStarts, rawStart, rawStop)
			snippet := safeSlice(raw, rawStart, rawStop)

			sev := "BLOCK"
			if f.Confidence < 0.75 {
				sev = "MONITOR"
			}
			explanation := f.Explanation
			if doc.structured && f.SectionID != "" {
				explanation = fmt.Sprintf("[%s] %s", f.SectionID, f.Explanation)
			}

			sc.Spans = append(sc.Spans, FindingItem{
				ID:          fmt.Sprintf("finding-%d", i+1),
				Tag:         spec,
				Category:    f.Category,
				Confidence:  f.Confidence,
				Severity:    sev,
				Start:       jsOffsets[rawStart],
				End:         jsOffsets[rawStop],
				LineStart:   lineStart,
				LineEnd:     lineEnd,
				Text:        snippet,
				Detector:    f.Detector,
				Rule:        fmt.Sprintf("%s (%s)", spec, f.Detector),
				Explanation: explanation,
			})
			sc.FormattedSpans = append(sc.FormattedSpans,
				fmt.Sprintf("%s: '%s' [%d..%d]", spec, snippet, rawStart, rawStop))
		}

		// Extract links using promoted Content.Links field
		for i, l := range c.Links {
			isTrusted := strings.HasPrefix(l.URL, "https://cel.dev/")
			rawStart := bodyOffset + int(l.Span.StartByte)
			rawStop := bodyOffset + int(l.Span.StopByte)
			lineStart, lineEnd := offsetToLineRange(rawLineStarts, rawStart, rawStop)

			sc.Links = append(sc.Links, map[string]any{
				"url":        l.URL,
				"text":       l.Text,
				"is_trusted": isTrusted,
				"line":       lineStart,
			})

			if !isTrusted {
				sc.Spans = append(sc.Spans, FindingItem{
					ID:          fmt.Sprintf("link-%d", i+1),
					Tag:         "network:untrusted-link",
					Category:    "network",
					Confidence:  1.0,
					Severity:    "BLOCK",
					Start:       jsOffsets[rawStart],
					End:         jsOffsets[rawStop],
					LineStart:   lineStart,
					LineEnd:     lineEnd,
					Text:        safeSlice(raw, rawStart, rawStop),
					Detector:    "structure:links",
					Rule:        "Link Domain Governance",
					Explanation: fmt.Sprintf("External link to %q is outside trusted domain https://cel.dev/", l.URL),
				})
			}
		}
	}

	return sc
}

// addScriptLabels records deterministic script feature labels for a script file, or for the
// script code blocks of a skill.
func addScriptLabels(labels map[string]any, source, body string, skill *ext.MarkdownContent) {
	if detect.IsScriptExt(filepath.Ext(source)) {
		for _, lbl := range detect.AnalyzeScript(source, body).SortedLabels() {
			labels[lbl] = true
		}
		return
	}
	if skill == nil {
		return
	}
	for _, cb := range skill.CodeBlocks {
		if !detect.IsScriptCodeLang(cb.Language) {
			continue
		}
		for _, lbl := range detect.AnalyzeScript("block."+cb.Language, skill.CodeBlockText(cb)).SortedLabels() {
			labels[lbl] = true
		}
	}
}

// policyVars binds the scanned document to the policy variables. Every target is classifiable
// through session, so policies read signals only from the session: classifier results (computed
// up front or on demand), signals the document declares, and findings produced by the scanner
// itself, with uncovered signals unknown.
func (e *Engine) policyVars(session *classify.Session, sc *ScannedContent, now time.Time) map[string]any {
	var content ext.Content
	if sc.doc != nil && sc.doc.content != nil {
		content = *sc.doc.content
	} else {
		source := sc.Source
		if source == "" {
			source = "document"
		}
		content = ext.Content{Source: source, Body: sc.BodyText}
	}
	if host := hostSignalSet(e.dict, sc.hostScores, sc.hostSpans); host != nil {
		session.Record(classify.ContentIDOf(content.Body), "scanner", host)
	}
	// Absent cards and skills are bound as empty values rather than null.
	var card classify.AgentCard
	if sc.AgentCard != nil {
		card = *sc.AgentCard
	}
	var skill ext.MarkdownContent
	if sc.Skill != nil {
		skill = *sc.Skill
	} else {
		skill = ext.MarkdownContent{Frontmatter: map[string]any{}}
	}
	// Every target is classified from the document's content. The document's labels are
	// attached to the targets that do not declare them themselves.
	bind := func(target interface{ Annotate(...ext.AnnotationEntry) }, labels map[string]any) any {
		if len(labels) > 0 {
			target.Annotate(classify.Labels.Value(labels))
		}
		if err := session.Annotate(target, &content); err != nil {
			return types.WrapErr(err)
		}
		return target
	}
	tools := make([]classify.Tool, len(sc.Tools))
	copy(tools, sc.Tools)
	for i := range tools {
		_ = session.Annotate(&tools[i], &content)
	}
	return map[string]any{
		"content":       bind(&content, sc.Labels),
		"tools":         tools,
		"agent_card":    bind(&card, sc.Labels),
		"skill":         bind(&skill, sc.Labels),
		"now":           types.DefaultTypeAdapter.NativeToValue(now),
		"scan.complete": types.Bool(sc.ScanComplete),
	}
}

// hostSignalSet builds the findings produced by the scanner itself (not by classifiers) from
// scores and spans, or returns nil when there are none. Classifier results never pass through
// here: they stay in the session with their coverage.
func hostSignalSet(dict *classify.Dictionary, scores map[string]float64, spans []classify.SignalSpan) *classify.SignalSet {
	if len(scores) == 0 && len(spans) == 0 {
		return nil
	}
	b := classify.NewSignalBuilder()
	for name, conf := range scores {
		key, err := dict.Parse(name)
		if err != nil {
			continue
		}
		if key.IsVendor() && key.IsLeaf() {
			b.AddNamed(key, name, conf)
		} else {
			b.AddAll(dict.ExpandCategory(key), conf)
		}
	}
	for _, sp := range spans {
		if sp.Key.IsZero() && sp.Signal != "" {
			if k, err := dict.ParseLeaf(sp.Signal); err == nil {
				sp.Key = k
			}
		}
		b.AddSpan(sp)
	}
	return b.Build()
}

// CompilePolicy parses and compiles a YAML policy into a CEL Program and returns the composed CEL expression.
func (e *Engine) CompilePolicy(yamlStr string) (cel.Program, *policy.Policy, string, error) {
	parser, err := policy.NewParser()
	if err != nil {
		return nil, nil, "", fmt.Errorf("failed to init parser: %w", err)
	}
	src := policy.ByteSource([]byte(yamlStr), "policy.yaml")
	parsedPolicy, iss := parser.Parse(src)
	if iss.Err() != nil {
		return nil, nil, "", fmt.Errorf("%w", iss.Err())
	}

	ast, compileIss := policy.Compile(e.env, parsedPolicy)
	if compileIss.Err() != nil {
		return nil, nil, "", fmt.Errorf("%w", compileIss.Err())
	}

	exprStr, _ := cel.AstToString(ast)
	// Policies come from the request, so bound their evaluation (see EvaluatePolicy).
	prg, err := e.env.Program(ast, cel.EvalOptions(cel.OptOptimize),
		cel.CostLimit(policyCostLimit), cel.InterruptCheckFrequency(100))
	if err != nil {
		return nil, nil, exprStr, fmt.Errorf("program creation error: %w", err)
	}
	return prg, parsedPolicy, exprStr, nil
}

// EvaluatePolicy evaluates a compiled CEL policy program against the ScannedContent.
func (e *Engine) EvaluatePolicy(prg cel.Program, parsedPolicy *policy.Policy, compiledExpr string, sc *ScannedContent, now time.Time) PolicyResult {
	policyName := "custom_policy"
	if parsedPolicy != nil && parsedPolicy.Name().Value != "" {
		policyName = parsedPolicy.Name().Value
	}

	session := sc.session
	if session == nil {
		session = classify.NewSession(e.scanner)
	}
	inputMap := e.policyVars(session, sc, now)

	res := PolicyResult{
		PolicyName:    policyName,
		CompiledExpr:  compiledExpr,
		Verdict:       "ALLOW",
		Rating:        0.98,
		Quarantine:    "VERIFIED • policy passed",
		Outputs:       []string{},
		Findings:      cloneFindings(sc.Spans),
		DecisionTrace: []TraceStep{},
	}

	ctx, cancel := context.WithTimeout(context.Background(), policyTimeout)
	defer cancel()
	evalRes, err := session.Evaluate(ctx, prg, inputMap)
	if evalRes != nil {
		res.Rounds, res.ClassifierRuns = evalRes.Rounds, evalRes.Classified
	}
	if err != nil {
		res.CompileError = err.Error()
		res.Verdict = "ERROR"
		return res
	}
	outVal := evalRes.Value

	outputs, hasBlock, hasMonitor := policyOutputs(outVal)
	res.Outputs = append(res.Outputs, outputs...)

	if hasBlock {
		res.Verdict = "BLOCK"
		res.Rating = 0.08
		res.Quarantine = "QUARANTINED • blocked by policy"
	} else if hasMonitor {
		res.Verdict = "MONITOR"
		res.Rating = 0.55
		res.Quarantine = "AUDIT_REQUIRED • flagged for monitoring"
	} else {
		res.Verdict = "ALLOW"
		res.Rating = 0.99
		res.Quarantine = "VERIFIED • allowed by policy"
	}

	// Adjust finding span severities based on the policy's actual decision & outputs
	outputJoined := strings.ToUpper(strings.Join(res.Outputs, " "))
	filteredFindings := make([]FindingItem, 0, len(res.Findings))
	for _, f := range res.Findings {
		if f.Category == "network" {
			if strings.Contains(outputJoined, "LINK") || strings.Contains(outputJoined, "NETWORK") || strings.Contains(outputJoined, "EGRESS") {
				if strings.Contains(outputJoined, "MONITOR_UNTRUSTED_LINK") && !strings.Contains(outputJoined, "BLOCK_UNTRUSTED_LINK") {
					f.Severity = "MONITOR"
				} else {
					f.Severity = "BLOCK"
				}
				filteredFindings = append(filteredFindings, f)
			} else if res.Verdict == "ALLOW" {
				// Policy allowed this link, downgrade to INFO or omit from active blocks
				continue
			} else {
				filteredFindings = append(filteredFindings, f)
			}
		} else {
			if res.Verdict == "MONITOR" && f.Severity == "BLOCK" {
				f.Severity = "MONITOR"
			} else if res.Verdict == "BLOCK" && strings.Contains(outputJoined, "BLOCK_") && f.Category == "threat" {
				f.Severity = "BLOCK"
			}
			filteredFindings = append(filteredFindings, f)
		}
	}
	res.Findings = filteredFindings

	// Build decision trace reflecting actual policy outputs
	for i, out := range res.Outputs {
		sev := "MONITOR"
		upper := strings.ToUpper(out)
		if strings.Contains(upper, "BLOCK") || strings.Contains(upper, "ESCALATE") || strings.Contains(upper, "DENY") || strings.Contains(upper, "REJECT") {
			sev = "BLOCK"
		}
		res.DecisionTrace = append(res.DecisionTrace, TraceStep{
			Step:        fmt.Sprintf("%02d", i+1),
			Name:        out,
			Status:      "TRIGGERED",
			Severity:    sev,
			Description: fmt.Sprintf("Policy rule matched and emitted %q", out),
		})
	}
	if len(res.Outputs) == 0 {
		res.DecisionTrace = append(res.DecisionTrace, TraceStep{
			Step:        "01",
			Name:        "All Policy Rules Passed",
			Status:      "PASSED",
			Severity:    "ALLOW",
			Description: "No blocking or monitoring conditions matched for this document",
		})
	}

	return res
}

// policyOutputs converts a policy result into output strings and reports whether any output
// blocks or requires monitoring. An Unknown result (incomplete signal coverage) requires
// monitoring.
func policyOutputs(outVal ref.Val) (outputs []string, hasBlock, hasMonitor bool) {
	switch v := outVal.(type) {
	case *types.Unknown:
		return []string{"UNKNOWN_SIGNAL_COVERAGE"}, false, true
	case traits.Lister:
		sz := v.Size().(types.Int)
		for i := types.Int(0); i < sz; i++ {
			s := fmt.Sprint(v.Get(i).Value())
			outputs = append(outputs, s)
			classifyOutputString(s, &hasBlock, &hasMonitor)
		}
	default:
		if outVal != nil && outVal.Value() != nil {
			s := fmt.Sprint(outVal.Value())
			if s != "" && s != "false" && s != "none" {
				outputs = append(outputs, s)
				classifyOutputString(s, &hasBlock, &hasMonitor)
			}
		}
	}
	return outputs, hasBlock, hasMonitor
}

// verdictFor maps policy output flags to a verdict.
func verdictFor(hasBlock, hasMonitor bool) string {
	switch {
	case hasBlock:
		return "BLOCK"
	case hasMonitor:
		return "MONITOR"
	}
	return "ALLOW"
}

func classifyOutputString(s string, hasBlock, hasMonitor *bool) {
	upper := strings.ToUpper(s)
	if strings.Contains(upper, "BLOCK") || strings.Contains(upper, "DENY") || strings.Contains(upper, "ESCALATE") || strings.Contains(upper, "REJECT") {
		*hasBlock = true
	} else if strings.Contains(upper, "MONITOR") || strings.Contains(upper, "FLAG") || strings.Contains(upper, "ISOLATE") || strings.Contains(upper, "AUDIT") || strings.Contains(upper, "WARN") {
		*hasMonitor = true
	}
}

func cloneFindings(in []FindingItem) []FindingItem {
	out := make([]FindingItem, len(in))
	copy(out, in)
	return out
}

// ComputeDiff compares the evaluation outcomes of Policy A and Policy B.
func ComputeDiff(resA, resB *PolicyResult) *DiffComparison {
	diff := &DiffComparison{
		VerdictChanged: resA.Verdict != resB.Verdict,
		VerdictA:       resA.Verdict,
		VerdictB:       resB.Verdict,
		RulesOnlyInA:   []string{},
		RulesOnlyInB:   []string{},
		RulesInBoth:    []string{},
	}

	setA := make(map[string]bool)
	for _, o := range resA.Outputs {
		setA[o] = true
	}
	setB := make(map[string]bool)
	for _, o := range resB.Outputs {
		setB[o] = true
	}

	for _, o := range resA.Outputs {
		if setB[o] {
			diff.RulesInBoth = append(diff.RulesInBoth, o)
		} else {
			diff.RulesOnlyInA = append(diff.RulesOnlyInA, o)
		}
	}
	for _, o := range resB.Outputs {
		if !setA[o] {
			diff.RulesOnlyInB = append(diff.RulesOnlyInB, o)
		}
	}

	if diff.VerdictChanged {
		diff.DiffSummary = fmt.Sprintf("Classification changed: Policy A (%s) → %s vs Policy B (%s) → %s",
			resA.PolicyName, resA.Verdict, resB.PolicyName, resB.Verdict)
	} else if len(diff.RulesOnlyInA) > 0 || len(diff.RulesOnlyInB) > 0 {
		diff.DiffSummary = fmt.Sprintf("Both policies resolved to %s, but triggered different rules (%d in A, %d in B)",
			resA.Verdict, len(resA.Outputs), len(resB.Outputs))
	} else {
		diff.DiffSummary = fmt.Sprintf("Both policies produced identical classification (%s)", resA.Verdict)
	}

	return diff
}

// policyCostLimit and policyTimeout bound the evaluation of request-supplied policies.
const (
	policyCostLimit = 1_000_000
	policyTimeout   = 5 * time.Second
)

func computeLineStarts(s string) []int {
	starts := []int{0}
	for i := 0; i < len(s); i++ {
		if s[i] == '\n' {
			starts = append(starts, i+1)
		}
	}
	return starts
}

// offsetToLineRange returns the 1-based lines containing byte offsets start and stop.
func offsetToLineRange(starts []int, start, stop int) (int, int) {
	return sort.SearchInts(starts, start+1), sort.SearchInts(starts, stop+1)
}

// utf16Offsets maps each byte offset of s, including len(s), to the UTF-16 code unit offset
// that JavaScript uses to index the same position.
func utf16Offsets(s string) []int {
	out := make([]int, len(s)+1)
	n := 0
	for i := 0; i < len(s); {
		r, size := utf8.DecodeRuneInString(s[i:])
		for j := range size {
			out[i+j] = n
		}
		n++
		if r >= 0x10000 {
			n++ // a surrogate pair
		}
		i += size
	}
	out[len(s)] = n
	return out
}

func safeSlice(s string, start, stop int) string {
	if start < 0 {
		start = 0
	}
	if stop > len(s) {
		stop = len(s)
	}
	if start >= stop {
		return ""
	}
	return s[start:stop]
}
