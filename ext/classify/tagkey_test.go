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
	"slices"
	"testing"
)

func TestTagKeyEncoding(t *testing.T) {
	if k := NewTagKey(0, 1); !k.IsZero() {
		t.Errorf("NewTagKey(0, 1) = %v, want 0", k)
	}
	if k := NewTagKey(categoryIDMask+1, 1); !k.IsZero() {
		t.Errorf("NewTagKey(overflow, 1) = %v, want 0", k)
	}

	cat := NewTagKey(3, 0)
	if cat.CategoryID() != 3 || cat.TagID() != 0 || !cat.IsCategory() || cat.IsLeaf() || cat.IsVendor() {
		t.Errorf("cat key unexpected fields: %+v", cat)
	}
	leaf := NewTagKey(3, 42)
	if leaf.CategoryID() != 3 || leaf.TagID() != 42 || !leaf.IsLeaf() || leaf.IsCategory() || leaf.IsVendor() {
		t.Errorf("leaf key unexpected fields: %+v", leaf)
	}
	if leaf.CategoryKey() != cat {
		t.Errorf("leaf.CategoryKey() = %v, want %v", leaf.CategoryKey(), cat)
	}
	if !cat.Overlaps(leaf) || !leaf.Overlaps(cat) || !leaf.Overlaps(leaf) {
		t.Error("expected category and leaf in same category to overlap")
	}
	otherLeaf := NewTagKey(3, 43)
	if leaf.Overlaps(otherLeaf) {
		t.Error("distinct leaves in same category should not overlap")
	}
	otherCat := NewTagKey(4, 42)
	if leaf.Overlaps(otherCat) || cat.Overlaps(otherCat) {
		t.Error("keys in distinct categories should not overlap")
	}
}

func TestVendorTagKeysAndReverseDNS(t *testing.T) {
	valid := []string{
		"com.meta",
		"com.google.cloud.modelarmor",
		"com.openai.moderation",
		"io.acme-corp.guard_v2",
	}
	for _, v := range valid {
		if !IsReverseDNS(v) {
			t.Errorf("IsReverseDNS(%q) = false, want true", v)
		}
		catKey := VendorCategoryKey(v)
		tagKey := VendorTagKey(v, "rai.dangerous")
		if !catKey.IsCategory() || !catKey.IsVendor() {
			t.Errorf("VendorCategoryKey(%q) = %v, want vendor category", v, catKey)
		}
		if !tagKey.IsLeaf() || !tagKey.IsVendor() {
			t.Errorf("VendorTagKey(%q) = %v, want vendor leaf", v, tagKey)
		}
		if !catKey.Overlaps(tagKey) {
			t.Errorf("VendorCategoryKey(%q) does not overlap its leaf", v)
		}
		// Never collides with canonical category IDs.
		canonical := NewTagKey(1, 0)
		if canonical.Overlaps(tagKey) || canonical.Overlaps(catKey) {
			t.Errorf("vendor key %q collided with canonical category", v)
		}
	}

	invalid := []string{"", "threat", ".com", "com.", "com..meta", "Com.Meta", "com.meta:foo", "com.meta/x"}
	for _, inv := range invalid {
		if IsReverseDNS(inv) {
			t.Errorf("IsReverseDNS(%q) = true, want false", inv)
		}
	}
}

func TestNormalizeAndSetOps(t *testing.T) {
	c1 := NewTagKey(1, 0)
	c1t1 := NewTagKey(1, 1)
	c1t2 := NewTagKey(1, 2)
	c2t1 := NewTagKey(2, 1)
	c2t2 := NewTagKey(2, 2)

	// Category subsumes leaves, zeros dropped, deduplicated and sorted.
	got := NormalizeTagKeys([]TagKey{c2t2, 0, c1t2, c1, c1t1, c2t1, c2t2})
	want := []TagKey{c1, c2t1, c2t2}
	if !slices.Equal(got, want) {
		t.Fatalf("NormalizeTagKeys = %v, want %v", got, want)
	}

	if !TagKeysOverlap(got, c1t1) || !TagKeysOverlap(got, c1) || !TagKeysOverlap(got, c2t1) || !TagKeysOverlap(got, NewTagKey(2, 0)) {
		t.Error("TagKeysOverlap returned false for overlapping keys")
	}
	if TagKeysOverlap(got, NewTagKey(2, 3)) || TagKeysOverlap(got, NewTagKey(3, 0)) {
		t.Error("TagKeysOverlap returned true for disjoint keys")
	}

	// Intersection narrows category keys to specific leaf keys.
	inter := IntersectTagKeys([]TagKey{c1, c2t1}, []TagKey{c1t2, NewTagKey(2, 0)})
	wantInter := []TagKey{c1t2, c2t1}
	if !slices.Equal(inter, wantInter) {
		t.Fatalf("IntersectTagKeys = %v, want %v", inter, wantInter)
	}

	// Disjoint intersection returns non-nil empty slice.
	disjoint := IntersectTagKeys([]TagKey{c1t1}, []TagKey{c2t1})
	if disjoint == nil || len(disjoint) != 0 {
		t.Fatalf("IntersectTagKeys(disjoint) = %#v, want non-nil empty slice", disjoint)
	}
}
