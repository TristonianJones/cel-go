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

package ext

import (
	"testing"

	"cel.dev/cel-go/cel"
	"cel.dev/cel-go/common/types"
)

func TestTextIndexAndSpan(t *testing.T) {
	text := "héllo\nworld 🚀!"
	ix := NewTextIndex(text)
	if ix.RuneLen() != 14 {
		t.Fatalf("RuneLen() = %d, want 14", ix.RuneLen())
	}
	if ix.LineCount() != 2 || ix.LineStartRune(1) != 0 || ix.LineStartRune(2) != 6 {
		t.Fatalf("LineCount=%d LineStartRune(2)=%d", ix.LineCount(), ix.LineStartRune(2))
	}
	sp, err := ix.SpanFromRunes(6, 13)
	if err != nil {
		t.Fatalf("SpanFromRunes() failed: %v", err)
	}
	if got := text[sp.StartByte:sp.StopByte]; got != "world 🚀" {
		t.Errorf("slice = %q, want %q", got, "world 🚀")
	}
	if sp.Line != 2 || sp.Column != 1 || sp.Len() != 7 {
		t.Errorf("unexpected span: %+v", sp)
	}
	inner, err := ix.SpanFromBytes(int(sp.StartByte), int(sp.StartByte)+5)
	if err != nil {
		t.Fatalf("SpanFromBytes() failed: %v", err)
	}
	if !sp.Contains(inner) || !sp.Overlaps(inner) {
		t.Errorf("Contains/Overlaps failed for %+v and %+v", sp, inner)
	}
	if _, err := ix.SpanFromBytes(1, 2); err == nil {
		t.Error("expected error for mid-UTF-8 byte span")
	}
}

func TestContentTypesLibrary(t *testing.T) {
	env, err := cel.NewEnv(
		cel.Variable("doc", ContentType),
		ContentTypes(),
	)
	if err != nil {
		t.Fatalf("cel.NewEnv() failed: %v", err)
	}
	doc := Content{
		Source: "docs/guide.md",
		Body:   "See [docs](https://cel.dev)\n```go\nfmt.Println()\n```\n",
		Links: []Link{
			{URL: "https://cel.dev", Text: "docs", Span: TextSpan{Start: 4, Stop: 27, StartByte: 4, StopByte: 27, Line: 1, Column: 5}},
		},
		Images: []Image{
			{Src: "assets/logo.png", Alt: "logo"},
		},
		CodeBlocks: []CodeBlock{
			{ID: "code_1", Language: "go", CodeSpan: TextSpan{StartByte: 34, StopByte: 48}},
		},
		Sections: []Section{
			{ID: "text_1", Kind: SectionText},
		},
	}
	if got := doc.CodeBlockText(doc.CodeBlocks[0]); got != "fmt.Println()\n" {
		t.Errorf("CodeBlockText() = %q, want %q", got, "fmt.Println()\n")
	}
	if doc.RuneLen() != 52 {
		t.Errorf("RuneLen() = %d, want 52", doc.RuneLen())
	}
	if sp, err := doc.SpanFromRunes(0, 3); err != nil || doc.Body[sp.StartByte:sp.StopByte] != "See" {
		t.Errorf("SpanFromRunes(0, 3) = %+v, %v", sp, err)
	}
	if doc.Links[0].IsRelative() || !doc.Images[0].IsRelative() || !IsImageURL(doc.Images[0].Src) {
		t.Errorf("relative/image helpers mismatch")
	}

	exprs := []string{
		`type(doc) == content.Content`,
		`doc.source == 'docs/guide.md'`,
		`type(doc.links[0]) == content.Link && type(doc.links[0].span) == content.TextSpan`,
		`type(doc.images[0]) == content.Image && type(doc.code_blocks[0]) == content.CodeBlock`,
		`type(doc.sections[0]) == content.Section`,
		`doc.links[0].url == 'https://cel.dev' && doc.links[0].span.line == 1`,
	}
	for _, expr := range exprs {
		ast, iss := env.Compile(expr)
		if iss.Err() != nil {
			t.Fatalf("Compile(%q) failed: %v", expr, iss.Err())
		}
		prg, err := env.Program(ast)
		if err != nil {
			t.Fatalf("Program(%q) failed: %v", expr, err)
		}
		out, _, err := prg.Eval(map[string]any{"doc": doc})
		if err != nil || out != types.True {
			t.Errorf("Eval(%q) = %v, %v, want true", expr, out, err)
		}
	}
}
