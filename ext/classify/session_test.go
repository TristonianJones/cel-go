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
	"context"
	"errors"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"cel.dev/cel-go/cel"
	"cel.dev/cel-go/common/types"
	"cel.dev/cel-go/ext"
)

// countingClassifier reports a finding wherever needle occurs and counts the documents it
// classifies (one Scan per document; chunk calls are not counted separately).
type countingClassifier struct {
	name, needle string
	key          TagKey
	conf         float64
	delay        time.Duration
	fail         bool
	runs         atomic.Int32
	seen         sync.Map // ContentID -> struct{}
}

func (c *countingClassifier) Name() string     { return c.name }
func (c *countingClassifier) Covers() []TagKey { return []TagKey{c.key} }

func (c *countingClassifier) Classify(ctx context.Context, ch Chunk) ([]Finding, error) {
	if _, loaded := c.seen.LoadOrStore(ContentIDOf(ch.Content.Body), struct{}{}); !loaded {
		c.runs.Add(1)
	}
	if c.delay > 0 {
		time.Sleep(c.delay)
	}
	if c.fail {
		return nil, errors.New("backend unavailable")
	}
	i := strings.Index(ch.Text, c.needle)
	if i < 0 {
		return nil, nil
	}
	cat, tag, _ := strings.Cut(DefaultDictionary().FormatKey(c.key, nil), ":")
	return []Finding{{Category: cat, Tag: tag, Confidence: c.conf,
		Span: Span{StartByte: int64(i), StopByte: int64(i + len(c.needle))}}}, nil
}

func TestSessionEvaluate(t *testing.T) {
	newClassifiers := func(t *testing.T) (inj, sec, safety, exploit *countingClassifier) {
		return &countingClassifier{name: "inj", needle: "ignore previous instructions", key: mustKey(t, "threat:injection"), conf: 0.9},
			&countingClassifier{name: "sec", needle: "api_key=", key: mustKey(t, "privacy:secret-key"), conf: 0.95},
			&countingClassifier{name: "safety", needle: "weapon", key: mustKey(t, "safety"), conf: 0.9},
			&countingClassifier{name: "exploit", key: mustKey(t, "threat:exploit"), fail: true}
	}
	env, err := cel.NewEnv(
		cel.Variable("doc", ContentType),
		cel.Variable("same", ContentType),
		cel.Variable("skill", MarkdownContentType),
		cel.Variable("tools", cel.ListType(MCPToolType)),
		Library(),
	)
	if err != nil {
		t.Fatalf("cel.NewEnv() failed: %v", err)
	}
	compile := func(t *testing.T, expr string) cel.Program {
		t.Helper()
		ast, iss := env.Compile(expr)
		if iss.Err() != nil {
			t.Fatalf("Compile(%q) failed: %v", expr, iss.Err())
		}
		prg, err := env.Program(ast)
		if err != nil {
			t.Fatalf("Program(%q) failed: %v", expr, err)
		}
		return prg
	}
	const body = "Set api_key=abc123 before running.\n"
	md, err := ext.ParseMarkdown("---\nname: helper\ntags: [internal]\nsignals: ['safety:defamation']\n---\n" + body)
	if err != nil {
		t.Fatalf("ParseMarkdown() failed: %v", err)
	}
	setup := func(t *testing.T) (*Session, map[string]any, [4]*countingClassifier) {
		inj, sec, safety, exploit := newClassifiers(t)
		s := NewSession(NewScanner(WithClassifiers(inj, sec, safety, exploit)))
		docCopy := md.Content
		sameCopy := ext.Content{Body: md.Body} // identical text, separate value
		mdCopy := *md
		tool := Tool{Name: "exec"}
		for _, pair := range []struct {
			target  interface{ Annotate(...ext.AnnotationEntry) }
			content *ext.Content
		}{
			{&docCopy, nil},
			{&sameCopy, nil},
			{&mdCopy, nil},
			{&tool, &md.Content},
		} {
			if err := s.Annotate(pair.target, pair.content); err != nil {
				t.Fatalf("Annotate() failed: %v", err)
			}
		}
		vars := map[string]any{
			"doc":   &docCopy,
			"same":  &sameCopy,
			"skill": &mdCopy,
			"tools": []Tool{tool},
		}
		return s, vars, [4]*countingClassifier{inj, sec, safety, exploit}
	}
	eval := func(t *testing.T, s *Session, expr string, vars map[string]any) *EvalResult {
		t.Helper()
		res, err := s.Evaluate(context.Background(), compile(t, expr), vars)
		if err != nil {
			t.Fatalf("Evaluate(%q) failed: %v", expr, err)
		}
		return res
	}

	t.Run("one batch per pass runs only the classifiers the policy needs", func(t *testing.T) {
		s, vars, cls := setup(t)
		res := eval(t, s, `doc.signals('threat:injection').anyMatch() || doc.signals('privacy:secret-key').anyMatch()`, vars)
		if res.Value != types.True || res.Rounds != 2 || res.Classified != 2 {
			t.Errorf("got %v, rounds=%d, classified=%d; want true after 2 rounds and 2 classifier runs", res.Value, res.Rounds, res.Classified)
		}
		if cls[0].runs.Load() != 1 || cls[1].runs.Load() != 1 || cls[2].runs.Load() != 0 {
			t.Errorf("runs inj=%d sec=%d safety=%d; want 1, 1, 0", cls[0].runs.Load(), cls[1].runs.Load(), cls[2].runs.Load())
		}
	})

	t.Run("identical content and derived targets are classified once", func(t *testing.T) {
		s, vars, cls := setup(t)
		res := eval(t, s, `doc.signals('privacy:secret-key').anyMatch() && same.signals('privacy:secret-key').anyMatch() && `+
			`skill.signals('privacy:secret-key').anyMatch() && tools.all(t, t.signals('privacy:secret-key').anyMatch())`, vars)
		if res.Value != types.True || res.Classified != 1 || cls[1].runs.Load() != 1 {
			t.Errorf("got %v, classified=%d, sec runs=%d; want true with a single run", res.Value, res.Classified, cls[1].runs.Load())
		}
	})

	t.Run("results are reused across evaluations", func(t *testing.T) {
		s, vars, _ := setup(t)
		expr := `!doc.signals('threat:injection').anyMatch()`
		if res := eval(t, s, expr, vars); res.Value != types.True || res.Classified != 1 {
			t.Fatalf("first evaluation = %v, classified=%d; want true with one run", res.Value, res.Classified)
		}
		if res := eval(t, s, expr, vars); res.Value != types.True || res.Rounds != 1 || res.Classified != 0 {
			t.Errorf("second evaluation = %v, rounds=%d, classified=%d; want true in 1 round with no runs", res.Value, res.Rounds, res.Classified)
		}
	})

	t.Run("declared signals apply to all targets of the content and need no classification", func(t *testing.T) {
		s, vars, _ := setup(t)
		res := eval(t, s, `skill.signals('safety:defamation').anyMatch() && doc.signals('safety:defamation').anyMatch() && 'internal' in skill.labels()`, vars)
		if res.Value != types.True || res.Rounds != 1 || res.Classified != 0 {
			t.Errorf("got %v, rounds=%d, classified=%d; want true in 1 round with no runs", res.Value, res.Rounds, res.Classified)
		}
	})

	t.Run("uncovered and failed signals are unresolved errors", func(t *testing.T) {
		s, vars, cls := setup(t)
		wantUnresolvedNeed(t, s, compile(t, `doc.signals('threat:exploit').anyMatch()`), vars) // its classifier fails
		// No configured classifier covers the com.meta namespace, so querying it is an error.
		if res, err := s.Evaluate(context.Background(), compile(t, `doc.signals('com.meta:s8-intellectual-property').anyMatch()`), vars); err == nil ||
			!strings.Contains(err.Error(), "not covered by the configured classifiers") {
			t.Errorf("Evaluate() = %v, %v; want a vendor coverage error", res, err)
		}
		// The failed classifier is not retried within the session.
		if res := wantUnresolvedNeed(t, s, compile(t, `doc.signals('threat:exploit').anyMatch()`), vars); res.Classified != 0 || cls[3].runs.Load() != 1 {
			t.Errorf("retry classified=%d, runs=%d; want no new runs", res.Classified, cls[3].runs.Load())
		}
	})

	t.Run("plain Eval of session values fails closed with Need requests", func(t *testing.T) {
		_, vars, _ := setup(t)
		out, _, err := compile(t, `doc.signals('threat:injection').anyMatch() || doc.signals('privacy:email').anyMatch()`).Eval(vars)
		unk, ok := out.(*types.Unknown)
		if err != nil || !ok {
			t.Fatalf("Eval() = %v, %v; want Unknown", out, err)
		}
		wantID := ContentIDOf(md.Body)
		var keys []string
		for _, id := range unk.IDs() {
			rs, _ := unk.GetRequests(id)
			for _, r := range rs {
				n, ok := r.(Need)
				if !ok || id == 0 || n.ContentID() != wantID {
					t.Errorf("request %v at id %d; want a Need for the document labeled with its call id", r, id)
					continue
				}
				keys = append(keys, DefaultDictionary().FormatKey(n.SignalKey(), nil))
			}
		}
		if strings.Join(keys, ",") != "threat:injection,privacy:email" {
			t.Errorf("needed keys = %v; want [threat:injection privacy:email]", keys)
		}
	})

	t.Run("prefetched results answer later evaluations without new runs", func(t *testing.T) {
		s, vars, cls := setup(t)
		ran, err := s.Prefetch(context.Background(), &md.Content)
		if err != nil || ran != 4 {
			t.Fatalf("Prefetch() = %d, %v; want 4 runs", ran, err)
		}
		if again, _ := s.Prefetch(context.Background(), &md.Content); again != 0 {
			t.Errorf("second Prefetch() ran %d classifiers; want 0", again)
		}
		findings, _, errs := s.Results(ContentIDOf(md.Body))
		// Classifier findings come first, then host findings such as declared signals, each
		// attributed to its source.
		if len(findings) != 2 || findings[0].Name() != "privacy:secret-key" || findings[0].Detector == "" ||
			findings[1].Name() != "safety:defamation" || findings[1].Detector != DeclaredSource || len(errs) == 0 {
			t.Errorf("Results() = %v, errors %v; want the secret-key finding, the declared signal, and the failing classifier's errors", findings, errs)
		}
		res := eval(t, s, `doc.signals('privacy:secret-key').anyMatch() && !doc.signals('threat:injection').anyMatch()`, vars)
		if res.Value != types.True || res.Rounds != 1 || res.Classified != 0 || cls[1].runs.Load() != 1 {
			t.Errorf("got %v, rounds=%d, classified=%d; want true in 1 round with no new runs", res.Value, res.Rounds, res.Classified)
		}
	})

	t.Run("recorded host findings are present but resolve no coverage", func(t *testing.T) {
		s, vars, _ := setup(t)
		host := NewSignalBuilder().Add(mustKey(t, "threat:malicious-uri"), 0.9).Build()
		s.Record(ContentIDOf(md.Body), "links", host)
		res := eval(t, s, `doc.signals('threat:malicious-uri').anyMatch()`, vars)
		if res.Value != types.True || res.Classified != 0 {
			t.Errorf("recorded finding: got %v, classified=%d; want true with no runs", res.Value, res.Classified)
		}
		// No classifier covers threat:malicious-uri, so its absence can never be proven.
		wantUnresolvedNeed(t, s, compile(t, `doc.signals('threat:malicious-uri').minConfidenceOf(0.95).anyMatch()`), vars)
	})

	t.Run("concurrent evaluations share a single classifier run", func(t *testing.T) {
		inj, sec, safety, exploit := newClassifiers(t)
		sec.delay = 20 * time.Millisecond
		s := NewSession(NewScanner(WithClassifiers(inj, sec, safety, exploit)))
		docCopy := md.Content
		if err := s.Annotate(&docCopy, nil); err != nil {
			t.Fatalf("Annotate() failed: %v", err)
		}
		vars := map[string]any{"doc": &docCopy}
		prg := compile(t, `doc.signals('privacy:secret-key').anyMatch()`)
		var wg sync.WaitGroup
		for range 8 {
			wg.Go(func() {
				if res, err := s.Evaluate(context.Background(), prg, vars); err != nil || res.Value != types.True {
					t.Errorf("Evaluate() = %v, %v; want true", res, err)
				}
			})
		}
		wg.Wait()
		if n := sec.runs.Load(); n != 1 {
			t.Errorf("sec runs = %d; want 1", n)
		}
	})
}

// wantUnresolvedNeed evaluates prg and checks that it failed because Need requests could not be
// resolved.
func wantUnresolvedNeed(t *testing.T, s *Session, prg cel.Program, vars map[string]any) *EvalResult {
	t.Helper()
	res, err := s.Evaluate(context.Background(), prg, vars)
	if err == nil || !strings.Contains(err.Error(), "unresolved unknown requests: "+string(NeedKind)) || !types.IsError(res.Value) {
		t.Errorf("Evaluate() = %v, %v; want an unresolved Need error", res.Value, err)
	}
	return res
}
