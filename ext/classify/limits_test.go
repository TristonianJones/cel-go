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
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"unicode/utf8"

	"cel.dev/cel-go/ext"
)

// limitedClassifier records the chunks it receives and declares an input limit.
type limitedClassifier struct {
	limit  int
	calls  atomic.Int32
	mu     sync.Mutex
	chunks []string
	starts []int64
}

// ordered returns the received chunk texts in content order (classifier calls run in parallel).
func (c *limitedClassifier) ordered() []string {
	idx := make([]int, len(c.chunks))
	for i := range idx {
		idx[i] = i
	}
	slices.SortFunc(idx, func(a, b int) int { return int(c.starts[a] - c.starts[b]) })
	out := make([]string, len(idx))
	for i, j := range idx {
		out[i] = c.chunks[j]
	}
	return out
}

func (c *limitedClassifier) Name() string       { return "limited" }
func (c *limitedClassifier) Covers() []TagKey   { return []TagKey{VendorCategoryKey("com.example")} }
func (c *limitedClassifier) MaxInputBytes() int { return c.limit }
func (c *limitedClassifier) Classify(_ context.Context, ch Chunk) ([]Finding, error) {
	c.calls.Add(1)
	c.mu.Lock()
	defer c.mu.Unlock()
	c.chunks = append(c.chunks, ch.Text)
	c.starts = append(c.starts, ch.Span.StartByte)
	return nil, nil
}

func TestScannerInputLimits(t *testing.T) {
	t.Run("chunks fit the smallest classifier limit", func(t *testing.T) {
		small := &limitedClassifier{limit: 10}
		large := &limitedClassifier{limit: 1000}
		body := "aaaaaaaa\nbbbbbbbbbbbbbbbbbbbbbbbb\nccc héllo wörld ünïcode"
		res, err := NewScanner(WithClassifiers(large, small, stubClassifier{name: "none"})).Scan(context.Background(), &ext.Content{Body: body})
		if err != nil || !res.Complete() {
			t.Fatalf("Scan() = %v, %v", res, err)
		}
		if len(small.chunks) < 5 {
			t.Errorf("got %d chunks, want the body split into several", len(small.chunks))
		}
		for _, ch := range small.chunks {
			if len(ch) > 10 || !utf8.ValidString(ch) {
				t.Errorf("chunk %q is %d bytes or splits a character; want <= 10 valid bytes", ch, len(ch))
			}
		}
		if got := strings.Join(small.ordered(), ""); got != body {
			t.Errorf("chunks rejoin to %q, want %q", got, body)
		}
	})

	t.Run("a limit below one character still makes progress", func(t *testing.T) {
		c := &limitedClassifier{limit: 1}
		if _, err := NewScanner(WithClassifiers(c)).Scan(context.Background(), &ext.Content{Body: "日本"}); err != nil {
			t.Fatal(err)
		}
		if !slices.Equal(c.ordered(), []string{"日", "本"}) {
			t.Errorf("chunks = %q, want one character each", c.chunks)
		}
	})

	t.Run("content above MaxContentBytes is not scanned", func(t *testing.T) {
		c := &limitedClassifier{}
		threat := stubClassifier{name: "threats", covers: []TagKey{mustKey(t, "threat")}}
		res, err := NewScanner(WithClassifiers(c, threat), MaxContentBytes(8)).Scan(context.Background(), &ext.Content{Body: "123456789"})
		if err != nil {
			t.Fatalf("Scan() failed: %v", err)
		}
		if c.calls.Load() != 0 {
			t.Errorf("classifier called %d times, want 0", c.calls.Load())
		}
		if res.Complete() || len(res.Errors) != 2 {
			t.Fatalf("Errors = %v, want one per classifier", res.Errors)
		}
		for _, e := range res.Errors {
			if !strings.Contains(e.Message, "too large to scan: 9 bytes exceeds the 8-byte limit") {
				t.Errorf("error %q, want too-large message", e.Message)
			}
		}
		if r := res.Signals.Match().Matching(mustKey(t, "threat:injection")).HasValue(); !r.IsUnknown() {
			t.Errorf("threat:injection = %+v, want Unknown", r)
		}
		// At or below the limit, content is scanned; the default limit is 4 MiB.
		if res, _ := NewScanner(WithClassifiers(c), MaxContentBytes(9), MaxContentBytes(0)).Scan(context.Background(), &ext.Content{Body: "123456789"}); !res.Complete() || c.calls.Load() != 1 {
			t.Errorf("Scan() at the limit: complete=%v calls=%d", res.Complete(), c.calls.Load())
		}
		if NewScanner().maxContentBytes != 4<<20 {
			t.Errorf("default MaxContentBytes = %d", NewScanner().maxContentBytes)
		}
	})
}

func TestSignalSources(t *testing.T) {
	sc := NewScanner(WithClassifiers(stubClassifier{
		name:     "pci",
		covers:   []TagKey{mustKey(t, "privacy:payment-card"), VendorCategoryKey("com.example")},
		findings: []Finding{{Category: "privacy", Tag: "payment-card", Confidence: 0.9}, {Category: "com.example", Tag: "flag", Confidence: 0.5}},
	}))
	res, err := sc.Scan(context.Background(), &ext.Content{Body: "4111 1111 1111 1111"})
	if err != nil {
		t.Fatalf("Scan() failed: %v", err)
	}
	for _, sp := range res.Signals.Spans() {
		if sp.Source != "pci" {
			t.Errorf("span %+v, want Source pci", sp)
		}
	}

	// Declared signals and recorded host findings are attributed too.
	s := NewSession(sc)
	md := &ext.MarkdownContent{Frontmatter: map[string]any{"signals": []any{"safety:defamation"}}, Content: ext.Content{Body: "x"}}
	if err := s.Annotate(md, nil); err != nil {
		t.Fatalf("Annotate() failed: %v", err)
	}
	id := ContentIDOf("x")
	host := NewSignalBuilder().
		Add(mustKey(t, "threat:exfiltration"), 0.7).
		Add(mustKey(t, "threat:exploit"), 0.6).
		AddSpan(SignalSpan{Signal: "threat:exploit", Confidence: 0.6, Key: mustKey(t, "threat:exploit")}).
		AddSpan(SignalSpan{Signal: "threat:exploit", Confidence: 0.6, Source: "linter", Key: mustKey(t, "threat:exploit")}).
		Build()
	s.Record(id, "link-checker", host)
	s.Record(id, "ignored", nil)

	sources := map[string][]string{}
	for _, sp := range s.Signals(id).Spans() {
		sources[sp.Signal] = append(sources[sp.Signal], sp.Source)
	}
	for sig, want := range map[string][]string{
		"safety:defamation":   {DeclaredSource},
		"threat:exfiltration": {"link-checker"},
		"threat:exploit":      {"link-checker", "linter"},
	} {
		got := sources[sig]
		slices.Sort(got)
		if !slices.Equal(got, want) {
			t.Errorf("sources of %s = %q, want %q", sig, got, want)
		}
	}
	findings, _, _ := s.Results(id)
	var got []string
	for _, f := range findings {
		got = append(got, f.Detector+"/"+f.Name())
	}
	want := []string{"declared/safety:defamation", "link-checker/threat:exploit", "link-checker/threat:exfiltration"}
	if !slices.Equal(got, want) {
		t.Errorf("Results() = %q, want %q", got, want)
	}
}
