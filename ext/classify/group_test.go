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
	"fmt"
	"slices"
	"strings"
	"testing"

	"cel.dev/cel-go/cel"
	"cel.dev/cel-go/common/types"
	"cel.dev/cel-go/ext"
)

func TestTagGroupKeys(t *testing.T) {
	d := DefaultDictionary()
	card := mustKey(t, "privacy:payment-card")
	bank := mustKey(t, "privacy:bank-account")
	email := mustKey(t, "privacy:email")
	privacy := mustKey(t, "privacy")

	group, err := d.Parse("privacy:payment-account")
	if err != nil {
		t.Fatalf("Parse(privacy:payment-account) failed: %v", err)
	}
	if !group.IsGroup() || group.IsLeaf() || group.IsCategory() {
		t.Fatalf("payment-account: IsGroup=%v IsLeaf=%v IsCategory=%v", group.IsGroup(), group.IsLeaf(), group.IsCategory())
	}
	if got := group.Members(); !slices.Equal(got, []TagKey{card, bank}) {
		t.Errorf("Members() = %v, want [payment-card bank-account]", got)
	}
	if group != NewGroupKey(bank, card) {
		t.Errorf("NewGroupKey(bank, card) = %v, want %v", NewGroupKey(bank, card), group)
	}
	if name, ok := d.Format(group); !ok || name != "privacy:payment-account" {
		t.Errorf("Format(group) = %q, %v", name, ok)
	}
	if got := d.Groups("privacy"); !slices.Equal(got, []string{"payment-account", "government-id"}) {
		t.Errorf("Groups(privacy) = %v", got)
	}
	if got := d.Groups("threat"); got != nil {
		t.Errorf("Groups(threat) = %v, want nil", got)
	}
	if got := d.Tags("privacy"); slices.Contains(got, "payment-account") {
		t.Errorf("Tags(privacy) = %v, want leaves only", got)
	}
	if !group.Overlaps(card) || !card.Overlaps(group) || group.Overlaps(email) || !group.Overlaps(privacy) {
		t.Error("group overlap with members, non-members, and category is wrong")
	}
	if got := d.ExpandCategory(group); !slices.Equal(got, []TagKey{card, bank}) {
		t.Errorf("ExpandCategory(group) = %v", got)
	}
	if got := ExpandGroups([]TagKey{group, email}); !slices.Equal(got, []TagKey{card, bank, email}) {
		t.Errorf("ExpandGroups() = %v", got)
	}
	if _, err := d.ParseLeaf("privacy:payment-account"); err == nil || !strings.Contains(err.Error(), "tag group") {
		t.Errorf("ParseLeaf(group) err = %v, want tag group error", err)
	}
	// Non-groups and invalid member lists.
	if got := card.Members(); !slices.Equal(got, []TagKey{card}) {
		t.Errorf("leaf Members() = %v", got)
	}
	if TagKey(0).Members() != nil || NewGroupKey() != 0 ||
		NewGroupKey(card, mustKey(t, "threat:exploit")) != 0 || NewGroupKey(privacy) != 0 ||
		NewGroupKey(VendorTagKey("com.example", "x")) != 0 || NewTagKey(3, groupTagBit).IsGroup() {
		t.Error("invalid group keys were accepted")
	}
	if VendorTagKey("com.example", "x").IsGroup() {
		t.Error("vendor key reported as group")
	}
	// A coverage claim on a group covers exactly its members.
	uncovered := d.UncoveredKeys([]TagKey{group})
	if TagKeysOverlap(uncovered, card) || TagKeysOverlap(uncovered, bank) || !TagKeysOverlap(uncovered, email) {
		t.Errorf("UncoveredKeys(payment-account) = %v", uncovered)
	}
}

func TestTagGroupDictionaryErrors(t *testing.T) {
	leaf := Entry{Category: "c", Tag: "a"}
	tests := []struct {
		name    string
		entries []Entry
		want    string
	}{
		{"empty", []Entry{leaf, {Category: "c", Tag: "g", Members: []string{}}}, "no members"},
		{"unknown member", []Entry{leaf, {Category: "c", Tag: "g", Members: []string{"b"}}}, "unknown member"},
		{"leaf name clash", []Entry{leaf, {Category: "c", Tag: "a", Members: []string{"a"}}}, "duplicate"},
		{"group name clash", []Entry{leaf, {Category: "c", Tag: "g", Members: []string{"a"}}, {Category: "c", Tag: "g", Members: []string{"a"}}}, "duplicate"},
		{"same members", []Entry{leaf, {Category: "c", Tag: "g", Members: []string{"a"}}, {Category: "c", Tag: "h", Members: []string{"a"}}}, "same members"},
		{"cross category", []Entry{leaf, {Category: "d", Tag: "g", Members: []string{"a"}}}, "unknown member"},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			if _, err := NewDictionary(tc.entries...); err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Errorf("NewDictionary() err = %v, want %q", err, tc.want)
			}
		})
	}
	// Only the first 47 leaves of a category can be group members.
	var many []Entry
	for i := 0; i < 48; i++ {
		many = append(many, Entry{Category: "c", Tag: "t" + string(rune('a'+i/26)) + string(rune('a'+i%26))})
	}
	if _, err := NewDictionary(append(many, Entry{Category: "c", Tag: "g", Members: []string{many[47].Tag}})...); err == nil ||
		!strings.Contains(err.Error(), "beyond") {
		t.Errorf("member beyond 47 err = %v", err)
	}
	d, err := NewDictionary(append(many, Entry{Category: "c", Tag: "g", Members: []string{many[46].Tag}})...)
	if err != nil {
		t.Fatalf("member 47: %v", err)
	}
	group, _ := d.Parse("c:g")
	last, _ := d.Parse("c:" + many[47].Tag)
	if group.Overlaps(last) || last.Overlaps(group) {
		t.Errorf("group %v overlaps leaf 48 %v", group, last)
	}
}

func TestTagGroupQueries(t *testing.T) {
	// payment-card found; bank-account unknown; national-id checked and absent.
	ss := NewSignalBuilder().
		Add(mustKey(t, "privacy:payment-card"), 0.9).
		AddUnknown(mustKey(t, "privacy:bank-account"), mustKey(t, "privacy:passport")).
		Build()
	env, err := cel.NewEnv(cel.Variable("doc", ContentType), Library())
	if err != nil {
		t.Fatalf("cel.NewEnv() failed: %v", err)
	}
	doc := contentTarget(t, "doc.md", "body", ss, nil)
	tests := []struct {
		expr string
		want any // bool, or string naming an Unknown trail
	}{
		// Scopes expand groups to their members.
		{`doc.signals('privacy:payment-account').anyMatch()`, true},
		{`doc.signals('privacy:payment-account').except('privacy:payment-card').anyMatch()`, `signals["privacy:bank-account"]`},
		{`doc.signals('privacy:government-id').anyMatch()`, `signals["privacy:passport"]`},
		{`doc.signals('privacy:government-id').except('privacy:passport').anyMatch()`, false},
		{`doc.signals('privacy').except('privacy:government-id').anyMatch()`, true},
		// Each group counts as one term in allMatch().
		{`doc.signals(['privacy:payment-account', 'privacy:payment-card']).allMatch()`, true},
		{`doc.signals(['privacy:payment-account', 'privacy:government-id']).except('privacy:passport').allMatch()`, false},
		{`doc.signals('privacy:payment-account').anyMatch() && !doc.signals('privacy:payment-account').except('privacy:payment-card').anyMatch()`, `signals["privacy:bank-account"]`},
		{`doc.signals('privacy:payment-card').anyMatch() && !doc.signals(['privacy:payment-card', 'privacy:national-id']).except('privacy:payment-card').anyMatch()`, true},
		{`doc.signals('privacy:government-id').except(['privacy:passport', 'privacy:tax-id', 'privacy:drivers-license']).anyMatch()`, false},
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
			out, _, err := prg.Eval(map[string]any{"doc": doc})
			if err != nil {
				t.Fatalf("Eval() failed: %v", err)
			}
			if trail, isUnk := tc.want.(string); isUnk {
				if !types.IsUnknown(out) || !strings.Contains(fmt.Sprint(out), trail) {
					t.Errorf("Eval() = %v, want Unknown with %s", out, trail)
				}
				return
			}
			if out.Value() != tc.want {
				t.Errorf("Eval() = %v, want %v", out, tc.want)
			}
		})
	}
	// A group can't be excepted partly outside a scope.
	if _, iss := env.Compile(`doc.signals('privacy:payment-card').except('privacy:payment-account')`); iss.Err() == nil ||
		!strings.Contains(iss.Err().Error(), "outside the signal scope") {
		t.Errorf("partial group except err = %v", iss.Err())
	}
}

func TestTagGroupFindingsAreDropped(t *testing.T) {
	card := mustKey(t, "privacy:payment-card")
	sc := NewScanner(WithClassifiers(stubClassifier{
		name:   "stub",
		covers: []TagKey{mustKey(t, "privacy:payment-account")},
		findings: []Finding{
			{Category: "privacy", Tag: "payment-account", Confidence: 0.9},
			{Key: mustKey(t, "privacy:payment-account"), Confidence: 0.9},
			{Category: "privacy", Tag: "payment-card", Confidence: 0.8},
		},
	}))
	res, err := sc.Scan(context.Background(), &ext.Content{Body: "card 4111"})
	if err != nil {
		t.Fatalf("Scan() failed: %v", err)
	}
	if len(res.Findings) != 1 || res.Findings[0].Key != card {
		t.Errorf("Findings = %+v, want only the payment-card finding", res.Findings)
	}
	// Covering the group resolves both members.
	if r := res.Signals.Match().Matching(mustKey(t, "privacy:bank-account")).HasValue(); r.IsUnknown() || r.Value {
		t.Errorf("bank-account HasValue() = %+v, want false", r)
	}
}

func TestTagGroupDeclaredSignalsRejected(t *testing.T) {
	env, err := cel.NewEnv(cel.Variable("skill", MarkdownContentType), Library())
	if err != nil {
		t.Fatalf("cel.NewEnv() failed: %v", err)
	}
	ast, iss := env.Compile(`skill.signals('privacy').anyMatch()`)
	if iss.Err() != nil {
		t.Fatalf("Compile() failed: %v", iss.Err())
	}
	prg, err := env.Program(ast)
	if err != nil {
		t.Fatalf("Program() failed: %v", err)
	}
	for _, fm := range []map[string]any{
		{"signals": []any{"privacy:government-id"}},
		{"signals": map[string]any{"privacy:payment-account": 0.9}},
	} {
		skill := &ext.MarkdownContent{Frontmatter: fm, Content: ext.Content{Body: "x"}}
		if out, _, err := prg.Eval(map[string]any{"skill": skill}); err == nil || !strings.Contains(err.Error(), "tag group") {
			t.Errorf("Eval(%v) = %v, %v; want tag group error", fm, out, err)
		}
	}
	// Declaring a group as unknown marks every member unknown.
	skill := &ext.MarkdownContent{
		Frontmatter: map[string]any{"signals": map[string]any{"privacy:payment-card": 1.0, "unknown": []any{"privacy:government-id"}}},
		Content:     ext.Content{Body: "x"},
	}
	if out, _, err := prg.Eval(map[string]any{"skill": skill}); err != nil || out != types.True {
		t.Errorf("Eval() = %v, %v; want true", out, err)
	}
}
