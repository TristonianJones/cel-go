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
	"fmt"
	"strings"

	"cel.dev/cel-go/common/types/ref"
	"cel.dev/cel-go/ext"
)

// This file holds the single implementation of the metadata conventions by which a target
// declares its own labels and signals: Markdown (SKILL.md) frontmatter and MCP _meta objects.
// They are read from the typed target value itself by <T>.labels(), <T>.signal(spec), <T>.signals(specs), and
// Session.Annotate.
//
// Labels are flexible: maps of any value type, and tags written as a list or as a comma- or
// space-separated string, are all accepted, and values of an unexpected shape are ignored.
//
// Signals fail closed: every spec must resolve against the Dictionary, so a mistyped spec is an
// error rather than a silently dropped assertion. The accepted shapes are:
//
//	signals: 'threat:exploit'                          # one spec, or comma/space-separated specs
//	signals: ['threat:exploit', 'privacy']             # list of specs at confidence 1.0
//	signals: {'threat:exploit': 0.8, unknown: [privacy]} # spec -> confidence, plus uncomputed keys

// declaredSignals returns the signals a target declares itself (the 'signals' field of Markdown
// frontmatter), or nil when it declares none.
func declaredSignals(dict *Dictionary, target any) (*SignalSet, error) {
	if rv, ok := target.(ref.Val); ok {
		target = rv.Value()
	}
	var fm map[string]any
	switch v := target.(type) {
	case *ext.MarkdownContent:
		if v != nil {
			fm = v.Frontmatter
		}
	case ext.MarkdownContent:
		fm = v.Frontmatter
	}
	s, err := parseSignals(dict, fm["signals"], "frontmatter")
	if err != nil {
		return nil, fmt.Errorf("invalid frontmatter: %w", err)
	}
	return s, nil
}

// documentLabels returns the labels declared by Markdown frontmatter:
// entries of the metadata and labels maps (labels win on conflict), then value-less tags.
func documentLabels(m map[string]any) map[string]any {
	out := map[string]any{}
	mergeLabelMap(out, m["metadata"])
	mergeLabelMap(out, m["labels"])
	mergeTags(out, m["tags"])
	return out
}

// metaLabels returns the labels declared by an MCP _meta object: every entry except tags is a
// key-value label, and tags contributes value-less labels.
func metaLabels(meta map[string]any) map[string]any {
	out := map[string]any{}
	for k, v := range meta {
		if k != "tags" {
			mergeLabel(out, k, v)
		}
	}
	mergeTags(out, meta["tags"])
	return out
}

func mergeLabelMap(dst map[string]any, raw any) {
	switch m := raw.(type) {
	case map[string]any:
		for k, v := range m {
			mergeLabel(dst, k, v)
		}
	case map[string]string:
		for k, v := range m {
			mergeLabel(dst, k, v)
		}
	}
}

func mergeTags(dst map[string]any, raw any) {
	for _, t := range stringList(raw) {
		mergeLabel(dst, t, "")
	}
}

// mergeLabel records key=value in dst, except that a value-less label never overwrites an
// existing value.
func mergeLabel(dst map[string]any, key string, value any) {
	key = strings.TrimSpace(key)
	if key == "" {
		return
	}
	if _, found := dst[key]; found && value == "" {
		return
	}
	dst[key] = value
}

// stringList flexibly reads a list of strings from a string (comma- or space-separated), a
// []string, or a []any; non-string list elements are skipped.
func stringList(raw any) []string {
	switch v := raw.(type) {
	case string:
		return strings.FieldsFunc(v, func(r rune) bool { return r == ',' || r == ' ' || r == '\t' || r == '\n' })
	case []string:
		return v
	case []any:
		out := make([]string, 0, len(v))
		for _, e := range v {
			if s, ok := e.(string); ok {
				out = append(out, s)
			}
		}
		return out
	}
	return nil
}

// strictStringList is stringList for signal specs: non-string elements are an error.
func strictStringList(raw any) ([]string, error) {
	if l, ok := raw.([]any); ok {
		for _, e := range l {
			if _, ok := e.(string); !ok {
				return nil, fmt.Errorf("expected string spec, got %T", e)
			}
		}
	}
	switch raw.(type) {
	case nil, string, []string, []any:
		return stringList(raw), nil
	}
	return nil, fmt.Errorf("expected spec string or list, got %T", raw)
}

// parseSignals converts a document-asserted signals value into a SignalSet. It returns nil when
// raw is nil, and an error for unsupported shapes, non-numeric confidences, or specs that do not
// resolve against dict.
func parseSignals(dict *Dictionary, raw any, sectionID string) (*SignalSet, error) {
	if raw == nil {
		return nil, nil
	}
	if s, ok := raw.(*SignalSet); ok {
		return s, nil
	}
	b := NewSignalBuilder()
	m, isMap := raw.(map[string]any)
	if !isMap {
		specs, err := strictStringList(raw)
		if err != nil {
			return nil, fmt.Errorf("signals: %w", err)
		}
		if err := addSignalSpecs(b, dict, specs, 1.0, sectionID); err != nil {
			return nil, err
		}
		return b.Build(), nil
	}
	for k, v := range m {
		if k == "unknown" {
			specs, err := strictStringList(v)
			if err != nil {
				return nil, fmt.Errorf("signals.unknown: %w", err)
			}
			for _, spec := range specs {
				key, err := dict.Parse(spec)
				if err != nil {
					return nil, fmt.Errorf("signals.unknown: %w", err)
				}
				b.AddUnknown(key)
			}
			continue
		}
		conf, ok := toFloat(v)
		if !ok {
			return nil, fmt.Errorf("signals[%q]: expected numeric confidence, got %T", k, v)
		}
		if err := addSignalSpecs(b, dict, []string{k}, conf, sectionID); err != nil {
			return nil, err
		}
	}
	return b.Build(), nil
}

// addSignalSpecs parses specs against dict and records each resolved leaf key and SignalSpan
// into b. Whole-category specs expand to every registered tag in the category.
func addSignalSpecs(b *SignalBuilder, dict *Dictionary, specs []string, conf float64, sectionID string) error {
	c := ClampConfidence(conf)
	for _, spec := range specs {
		spec = strings.TrimSpace(spec)
		if spec == "" {
			continue
		}
		key, err := dict.Parse(spec)
		if err != nil {
			return fmt.Errorf("signals: %w", err)
		}
		if key.IsGroup() {
			// A group means "one of these leaves", which is not a finding on any one leaf.
			return fmt.Errorf("signals: %q is a tag group; declare its member tags instead", spec)
		}
		if c == 0.0 {
			continue
		}
		if key.IsVendor() && key.IsLeaf() {
			b.AddNamed(key, spec, c)
			b.AddSpan(SignalSpan{Signal: spec, Confidence: c, SectionID: sectionID, Source: DeclaredSource, Key: key})
			continue
		}
		leaves := dict.ExpandCategory(key)
		if len(leaves) == 0 {
			return fmt.Errorf("signals: cannot expand %q", spec)
		}
		for _, leaf := range leaves {
			name := dict.FormatKey(leaf, nil)
			b.Add(leaf, c)
			b.AddSpan(SignalSpan{Signal: name, Confidence: c, SectionID: sectionID, Source: DeclaredSource, Key: leaf})
		}
	}
	return nil
}
