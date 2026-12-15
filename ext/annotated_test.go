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

package ext_test

import (
	"encoding/json"
	"maps"
	"reflect"
	"slices"
	"sync"
	"testing"

	"cel.dev/cel-go/cel"
	"cel.dev/cel-go/common/types"
	"cel.dev/cel-go/common/types/ref"
	"cel.dev/cel-go/ext"
)

type sampleItem struct {
	ext.Annotated `cel:"-" json:"-"`
	Name          string `cel:"name" json:"name"`
	Annotations   string `cel:"annotations" json:"annotations"` // verifies no collision with promoted methods
}

type sampleContainer struct {
	ext.Annotated `cel:"-" json:"-"`
	sampleItem
	Extra string `cel:"extra" json:"extra"`
}

func TestAnnotatedKeysAndStorage(t *testing.T) {
	tagKey := ext.NewAnnotationKey[string]("test.tag", nil)
	otherTagKey := ext.NewAnnotationKey[string]("test.other_tag")
	scoreKey := ext.NewAnnotationKey[int]("test.score", ext.WithMerge(func(a, b int) int { return a + b }))
	labelsKey := ext.NewAnnotationKey[map[string]string]("test.labels", ext.WithMerge(func(a, b map[string]string) map[string]string {
		out := maps.Clone(a)
		maps.Copy(out, b)
		return out
	}))

	if tagKey.Name() != "test.tag" {
		t.Errorf("Name() = %q, want test.tag", tagKey.Name())
	}
	var nilKey *ext.AnnotationKey[string]
	if nilKey.Name() != "" {
		t.Errorf("nil key Name() = %q, want empty", nilKey.Name())
	}

	// Unannotated values report false and zero allocations.
	orig := &sampleItem{Name: "alpha", Annotations: "readonly"}
	if orig.HasAnnotations() {
		t.Error("HasAnnotations() = true on zero Annotated")
	}
	if _, ok := tagKey.Get(orig); ok {
		t.Error("Get() succeeded on unannotated struct")
	}
	if _, ok := tagKey.First(orig); ok {
		t.Error("First() succeeded on unannotated struct")
	}
	if _, ok := tagKey.Last(orig); ok {
		t.Error("Last() succeeded on unannotated struct")
	}
	if got := tagKey.All(orig); got != nil {
		t.Errorf("All() = %v, want nil", got)
	}

	// Single-key fast path: Value appends and Last wins when no merge is configured.
	cp1 := *orig
	cp1.Annotate(tagKey.Value("first"))
	if orig.HasAnnotations() {
		t.Error("Annotate on shallow copy mutated original")
	}
	if !cp1.HasAnnotations() {
		t.Error("HasAnnotations() = false after Annotate")
	}
	if v, ok := tagKey.Get(&cp1); !ok || v != "first" {
		t.Errorf("Get() = %q, %v; want first, true", v, ok)
	}
	if v, ok := tagKey.Last(cp1); !ok || v != "first" {
		t.Errorf("Last() on value = %q, %v; want first, true", v, ok)
	}
	if _, ok := otherTagKey.Get(&cp1); ok {
		t.Error("distinct key of same Go type matched single-key store")
	}

	// Second Value on the same key stays on the single-key fast path and preserves history.
	cp2 := cp1
	cp2.Annotate(tagKey.Value("second"), nilKey.Value("ignored"))
	if v, ok := tagKey.First(&cp2); !ok || v != "first" {
		t.Errorf("First() = %q, %v; want first", v, ok)
	}
	if v, ok := tagKey.Last(&cp2); !ok || v != "second" {
		t.Errorf("Last() = %q, %v; want second", v, ok)
	}
	if v, ok := tagKey.Get(&cp2); !ok || v != "second" {
		t.Errorf("Get() = %q, %v; want second", v, ok)
	}
	if got := tagKey.All(&cp2); !slices.Equal(got, []string{"first", "second"}) {
		t.Errorf("All() = %v, want [first second]", got)
	}
	// cp1 was not mutated.
	if got := tagKey.All(&cp1); !slices.Equal(got, []string{"first"}) {
		t.Errorf("cp1 All() = %v, want [first]", got)
	}

	// Replace clears prior history for that key.
	cp3 := cp2
	cp3.Annotate(tagKey.Replace("fresh"))
	if got := tagKey.All(&cp3); !slices.Equal(got, []string{"fresh"}) {
		t.Errorf("after Replace, All() = %v, want [fresh]", got)
	}
	if v, ok := tagKey.First(&cp3); !ok || v != "fresh" {
		t.Errorf("after Replace, First() = %q, %v", v, ok)
	}

	// Promoting from 1-key fast path to 2+ keys map store, plus eager WithMerge.
	cp4 := cp3
	cp4.Annotate(scoreKey.Value(10), labelsKey.Value(map[string]string{"owner": "sec"}))
	cp4.Annotate(scoreKey.Value(5), labelsKey.Value(map[string]string{"env": "prod"}), nilKey.Replace("ignored"))
	if v, ok := tagKey.Get(&cp4); !ok || v != "fresh" {
		t.Errorf("tagKey after promotion = %q, %v", v, ok)
	}
	if v, ok := scoreKey.Get(&cp4); !ok || v != 15 {
		t.Errorf("merged score = %d, %v; want 15", v, ok)
	}
	if v, ok := scoreKey.First(&cp4); !ok || v != 10 {
		t.Errorf("score First() = %d, %v; want 10", v, ok)
	}
	if v, ok := scoreKey.Last(&cp4); !ok || v != 5 {
		t.Errorf("score Last() = %d, %v; want 5", v, ok)
	}
	if got := scoreKey.All(&cp4); !slices.Equal(got, []int{10, 5}) {
		t.Errorf("score All() = %v, want [10 5]", got)
	}
	if got, ok := labelsKey.Get(&cp4); !ok || !maps.Equal(got, map[string]string{"owner": "sec", "env": "prod"}) {
		t.Errorf("merged labels = %v, %v", got, ok)
	}
	if _, ok := otherTagKey.Get(&cp4); ok {
		t.Error("unset key matched in map store")
	}

	// Replace clears merged state and history in map store too.
	cp5 := cp4
	cp5.Annotate(scoreKey.Replace(1))
	if v, ok := scoreKey.Get(&cp5); !ok || v != 1 {
		t.Errorf("after Replace in map store, score = %d, %v; want 1", v, ok)
	}
	if got := scoreKey.All(&cp5); !slices.Equal(got, []int{1}) {
		t.Errorf("after Replace in map store, All() = %v, want [1]", got)
	}

	// Independent Annotated on an outer struct embedding an inner Annotated struct.
	cont := &sampleContainer{sampleItem: sampleItem{Name: "doc"}, Extra: "frontmatter"}
	cont.Annotate(tagKey.Value("outer"))
	cont.sampleItem.Annotate(tagKey.Value("inner"))
	if v, _ := tagKey.Get(cont); v != "outer" {
		t.Errorf("outer tag = %q, want outer", v)
	}
	if v, _ := tagKey.Get(&cont.sampleItem); v != "inner" {
		t.Errorf("inner tag = %q, want inner", v)
	}

	// Comparable structs remain comparable in Go; JSON omits Annotated.
	a, b := sampleItem{Name: "x"}, sampleItem{Name: "x"}
	if a != b {
		t.Error("identical unannotated sampleItems not equal in Go")
	}
	data, err := json.Marshal(cp4)
	if err != nil {
		t.Fatalf("json.Marshal() failed: %v", err)
	}
	if string(data) != `{"name":"alpha","annotations":"readonly"}` {
		t.Errorf("json.Marshal() = %s, want only exported JSON fields", data)
	}

	// Defensive edge cases: nil receiver, empty entries, nil entries, nil/typed-nil/non-annotatable targets.
	var nilAnn *ext.Annotated
	nilAnn.Annotate(tagKey.Value("x"))
	orig.Annotate()
	orig.Annotate(nilKey.Value("ignored"))
	if orig.HasAnnotations() {
		t.Error("no-op Annotate marked orig annotated")
	}
	var nilItem *sampleItem
	for _, target := range []any{nil, nilItem, "not-annotatable", types.NullValue, types.String("x"), nilValueRef{}} {
		if _, ok := tagKey.Get(target); ok {
			t.Errorf("Get(%T) = true, want false", target)
		}
	}
	if _, ok := nilKey.Get(&cp4); ok {
		t.Error("nilKey.Get() = true, want false")
	}
}

func TestAnnotatedInCEL(t *testing.T) {
	sigKey := ext.NewAnnotationKey[string]("test.signal")
	itemType := cel.ObjectType("test.Item")

	env, err := cel.NewEnv(
		cel.Variable("a", itemType),
		cel.Variable("b", itemType),
		cel.Variable("items", cel.ListType(itemType)),
		func(env *cel.Env) (*cel.Env, error) {
			p, a, err := types.ComposeTypes(env.CELTypeProvider(), env.CELTypeAdapter(),
				types.ParseStructTags(true),
				types.NativeTypeFor[sampleItem](types.NativeTypeAlias("test.Item"), types.ParseStructTags(true)),
			)
			if err != nil {
				return nil, err
			}
			return env.Extend(
				cel.CustomTypeProvider(p),
				cel.CustomTypeAdapter(a),
			)
		},
		cel.Function("tag",
			cel.MemberOverload("item_tag", []*cel.Type{itemType}, cel.StringType,
				cel.UnaryBinding(func(target ref.Val) ref.Val {
					if v, ok := sigKey.Get(target); ok {
						return types.String(v)
					}
					return types.String("")
				}))),
	)
	if err != nil {
		t.Fatalf("cel.NewEnv() failed: %v", err)
	}

	// Hidden Annotated field is invisible to CEL expressions.
	for _, bad := range []string{`a.Annotated`, `has(a.Annotated)`} {
		if _, iss := env.Compile(bad); iss.Err() == nil {
			t.Errorf("Compile(%q) succeeded, want error (hidden field)", bad)
		}
	}

	a := &sampleItem{Name: "exec", Annotations: "readonly"}
	b := &sampleItem{Name: "exec", Annotations: "readonly"}
	a.Annotate(sigKey.Value("high-risk"))

	items := []sampleItem{
		{Name: "safe"},
		{Name: "risky"},
	}
	items[1].Annotate(sigKey.Value("flagged"))

	vars := map[string]any{"a": a, "b": b, "items": items}
	for _, expr := range []string{
		`type(a) == test.Item`,
		`a == b`,
		`a.name == 'exec' && a.annotations == 'readonly'`,
		`a.tag() == 'high-risk'`,
		`b.tag() == ''`,
		`items.exists(i, i.name == 'risky' && i.tag() == 'flagged')`,
		`items.filter(i, i.tag() != '').size() == 1`,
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
		if err != nil || out != types.True {
			t.Errorf("Eval(%q) = %v, %v; want true", expr, out, err)
		}
	}

	// Annotated values keep their concrete Go type (no ref.Val wrapper).
	ast, iss := env.Compile(`a`)
	if iss.Err() != nil {
		t.Fatal(iss.Err())
	}
	prg, _ := env.Program(ast)
	out, _, err := prg.Eval(vars)
	if err != nil {
		t.Fatal(err)
	}
	gotPtr, ok := out.Value().(*sampleItem)
	if !ok || gotPtr.Name != "exec" {
		t.Fatalf("out.Value() = %T (%v), want *sampleItem", out.Value(), out.Value())
	}
	if got, _ := sigKey.Get(gotPtr); got != "high-risk" {
		t.Errorf("returned *sampleItem lost annotation: got %q", got)
	}
	if _, err := out.ConvertToNative(reflect.TypeFor[*sampleItem]()); err != nil {
		t.Errorf("ConvertToNative(*sampleItem) failed: %v", err)
	}

	// Zero-value check ignores hidden annotations.
	zeroAnn := &sampleItem{}
	zeroAnn.Annotate(sigKey.Value("hidden"))
	if !env.CELTypeAdapter().NativeToValue(zeroAnn).(interface{ IsZeroValue() bool }).IsZeroValue() {
		t.Error("IsZeroValue() = false on zero struct with hidden annotation")
	}

	// Concurrent reads on shared annotated value are race-free.
	var wg sync.WaitGroup
	for range 8 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for range 100 {
				if v, ok := sigKey.Get(a); !ok || v != "high-risk" {
					t.Errorf("concurrent Get() = %q, %v", v, ok)
				}
			}
		}()
	}
	wg.Wait()
}

func TestAnnotatedAllocations(t *testing.T) {
	k1 := ext.NewAnnotationKey[int]("alloc.k1")
	k2 := ext.NewAnnotationKey[int]("alloc.k2")
	var item sampleItem

	// Single-key fast path: 1 allocation (no map, no slice).
	allocs1 := testing.AllocsPerRun(100, func() {
		cp := item
		cp.Annotate(k1.Value(42))
	})
	if allocs1 > 1 {
		t.Errorf("1-key Annotate allocs = %v, want <= 1", allocs1)
	}

	// Reading an annotation allocates nothing.
	item.Annotate(k1.Value(42))
	readAllocs := testing.AllocsPerRun(100, func() {
		_, _ = k1.Get(&item)
	})
	if readAllocs != 0 {
		t.Errorf("Get() allocs = %v, want 0", readAllocs)
	}

	// Batching 2 keys in one call: store + map header/table (zero per-key slices).
	var empty sampleItem
	allocs2 := testing.AllocsPerRun(100, func() {
		cp := empty
		cp.Annotate(k1.Value(1), k2.Value(2))
	})
	if allocs2 > 3 {
		t.Errorf("2-key batched Annotate allocs = %v, want <= 3", allocs2)
	}
}

type nilValueRef struct{ ref.Val }

func (nilValueRef) Value() any { return nil }
