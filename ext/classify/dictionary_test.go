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
	"slices"
	"strings"
	"testing"
)

func TestDefaultDictionaryTaxonomy(t *testing.T) {
	d := DefaultDictionary()
	wantCats := []string{"threat", "safety", "privacy"}
	if got := d.Categories(); !slices.Equal(got, wantCats) {
		t.Fatalf("Categories() = %v, want %v", got, wantCats)
	}
	if len(DefaultEntries()) != 27 {
		t.Fatalf("len(DefaultEntries()) = %d, want 27", len(DefaultEntries()))
	}

	// Canonical category and wildcard parsing produce identical category-only TagKeys.
	catKey, err := d.Parse("privacy")
	if err != nil {
		t.Fatalf("Parse(privacy) failed: %v", err)
	}
	wildKey, err := d.Parse("privacy:*")
	if err != nil {
		t.Fatalf("Parse(privacy:*) failed: %v", err)
	}
	if catKey != wildKey || !catKey.IsCategory() {
		t.Fatalf("privacy (%v) != privacy:* (%v)", catKey, wildKey)
	}
	if name, ok := d.Format(catKey); !ok || name != "privacy" {
		t.Errorf("Format(privacy) = %q, %v", name, ok)
	}

	// Canonical leaf tag parsing and formatting round-trip.
	leafKey, err := d.Parse("privacy:payment-card")
	if err != nil {
		t.Fatalf("Parse(privacy:payment-card) failed: %v", err)
	}
	if !leafKey.IsLeaf() || !catKey.Overlaps(leafKey) {
		t.Fatalf("leafKey %v invalid or does not overlap category %v", leafKey, catKey)
	}
	if got, ok := d.Format(leafKey); !ok || got != "privacy:payment-card" {
		t.Errorf("Format(leaf) = %q, %v", got, ok)
	}

	// ParseLeaf rejects whole-category and wildcard specs.
	for _, bad := range []string{"privacy", "privacy:*", "com.meta", "com.meta:*", "privacy:", "unknown:tag"} {
		if _, err := d.ParseLeaf(bad); err == nil {
			t.Errorf("ParseLeaf(%q) succeeded, want error", bad)
		}
	}
	// Parse rejects typos and non-reverse-DNS unknown categories.
	for _, bad := range []string{"", "privcy", "privcy:payment-account", "privacy:nonexistent", "vendor:foo"} {
		if _, err := d.Parse(bad); err == nil {
			t.Errorf("Parse(%q) succeeded, want error", bad)
		}
	}
}

func TestDictionaryVendorNamespaces(t *testing.T) {
	d := DefaultDictionary()

	vendorLeaf, err := d.ParseLeaf("com.google.cloud.modelarmor:rai.dangerous")
	if err != nil {
		t.Fatalf("ParseLeaf(vendor) failed: %v", err)
	}
	if !vendorLeaf.IsLeaf() || !vendorLeaf.IsVendor() {
		t.Fatalf("expected vendor leaf TagKey, got %v", vendorLeaf)
	}
	vendorCat, err := d.Parse("com.google.cloud.modelarmor:*")
	if err != nil {
		t.Fatalf("Parse(vendor:*) failed: %v", err)
	}
	if !vendorCat.IsCategory() || !vendorCat.Overlaps(vendorLeaf) {
		t.Fatalf("vendor category %v does not overlap %v", vendorCat, vendorLeaf)
	}
	// Vendor tags never overlap canonical category keys.
	for _, catKey := range d.AllCategoryKeys() {
		if catKey.Overlaps(vendorLeaf) {
			t.Errorf("canonical category %v overlapped vendor key %v", catKey, vendorLeaf)
		}
	}
}

func TestDictionaryRemembersVendorNames(t *testing.T) {
	d, err := NewDictionary(DefaultEntries()...)
	if err != nil {
		t.Fatal(err)
	}
	// Unresolved vendor keys cannot be named.
	unseen := VendorTagKey("com.example", "never-parsed")
	if name, ok := d.Format(unseen); ok {
		t.Errorf("Format(unseen vendor key) = %q, want not found", name)
	}
	if got := d.FormatKey(unseen, nil); !strings.HasPrefix(got, "unknown:0x") {
		t.Errorf("FormatKey(unseen vendor key) = %q, want unknown:0x...", got)
	}
	// Parse, ParseLeaf, VendorTag, and VendorCategory all record vendor names.
	leaf, _ := d.Parse("com.meta:s8-intellectual-property")
	cat, _ := d.Parse("com.meta:*")
	leaf2, _ := d.ParseLeaf("com.acme:toxicity")
	for k, want := range map[TagKey]string{
		leaf:  "com.meta:s8-intellectual-property",
		cat:   "com.meta",
		leaf2: "com.acme:toxicity",
	} {
		if got, ok := d.Format(k); !ok || got != want {
			t.Errorf("Format(%v) = %q, %v, want %q", k, got, ok, want)
		}
	}
	if sig, ok := d.Signal(leaf, 0.8, nil); !ok || sig.Name != "com.meta:s8-intellectual-property" || sig.Category != "com.meta" {
		t.Errorf("Signal(vendor leaf) = %+v, %v", sig, ok)
	}
	// Aliased copies share the registry.
	aliased, err := d.WithAlias("sensitivity", "privacy")
	if err != nil {
		t.Fatal(err)
	}
	if got, ok := aliased.Format(leaf); !ok || got != "com.meta:s8-intellectual-property" {
		t.Errorf("aliased Format(vendor leaf) = %q, %v", got, ok)
	}
	k3, _ := aliased.Parse("com.other:x")
	if got, ok := d.Format(k3); !ok || got != "com.other:x" {
		t.Errorf("shared registry Format = %q, %v", got, ok)
	}

	// The registry is bounded so untrusted specs cannot grow it without limit.
	for i := range maxVendorNames + 10 {
		if _, err := d.Parse(fmt.Sprintf("com.flood:label-%d", i)); err != nil {
			t.Fatal(err)
		}
	}
	if n := len(d.vendors.names); n != maxVendorNames {
		t.Errorf("vendor registry size = %d, want %d", n, maxVendorNames)
	}
	overflow, err := d.Parse(fmt.Sprintf("com.flood:label-%d", maxVendorNames+5))
	if err != nil {
		t.Fatalf("Parse() past the registry limit failed: %v", err)
	}
	if _, ok := d.Format(overflow); ok {
		t.Error("Format() named a vendor key recorded past the registry limit")
	}
}

func TestDictionaryAliases(t *testing.T) {
	d, err := DefaultDictionary().WithAlias("sensitivity", "privacy")
	if err != nil {
		t.Fatalf("WithAlias failed: %v", err)
	}
	k1, err := d.Parse("sensitivity:payment-card")
	if err != nil {
		t.Fatalf("Parse(sensitivity:payment-card) failed: %v", err)
	}
	k2, err := d.Parse("privacy:payment-card")
	if err != nil {
		t.Fatalf("Parse(privacy:payment-card) failed: %v", err)
	}
	if k1 != k2 {
		t.Fatalf("alias key %v != canonical key %v", k1, k2)
	}
	catAlias, err := d.Parse("sensitivity")
	if err != nil {
		t.Fatalf("Parse(sensitivity) failed: %v", err)
	}
	catPriv, _ := d.Parse("privacy")
	if catAlias != catPriv {
		t.Fatalf("alias category %v != privacy category %v", catAlias, catPriv)
	}
	if _, err := d.WithAlias("threat", "privacy"); err == nil {
		t.Error("expected error when alias collides with canonical category")
	}
	if _, err := d.WithAlias("foo", "nonexistent"); err == nil {
		t.Error("expected error for unknown alias target")
	}
}

func TestDictionaryUncoveredKeys(t *testing.T) {
	d := DefaultDictionary()
	secretKey, _ := d.Tag("privacy", "secret-key")
	threatCat, _ := d.Category("threat")
	safetyCat, _ := d.Category("safety")

	// Covering only privacy:secret-key leaves threat and safety as compact category-only keys,
	// and privacy with its 5 uncovered leaf tags.
	uncovered := d.UncoveredKeys([]TagKey{secretKey})
	if !slices.Contains(uncovered, threatCat) {
		t.Errorf("expected compact threat category key in uncovered: %v", uncovered)
	}
	if !slices.Contains(uncovered, safetyCat) {
		t.Errorf("expected compact safety category key in uncovered: %v", uncovered)
	}
	if TagKeysOverlap(uncovered, secretKey) {
		t.Errorf("covered key privacy:secret-key should not overlap uncovered: %v", uncovered)
	}
	ccKey, _ := d.Tag("privacy", "payment-card")
	if !TagKeysOverlap(uncovered, ccKey) {
		t.Errorf("uncovered privacy:payment-card should overlap uncovered: %v", uncovered)
	}

	// Covering all categories yields empty uncovered set.
	if got := d.UncoveredKeys(d.AllCategoryKeys()); len(got) != 0 {
		t.Errorf("UncoveredKeys(all) = %v, want empty", got)
	}
}

func TestNewDictionaryValidation(t *testing.T) {
	if _, err := NewDictionary(Entry{Category: "", Tag: "a"}); err == nil {
		t.Error("expected error for empty category")
	}
	if _, err := NewDictionary(Entry{Category: "a", Tag: ""}); err == nil {
		t.Error("expected error for empty tag")
	}
	if _, err := NewDictionary(Entry{Category: "Bad", Tag: "a"}); err == nil {
		t.Error("expected error for uppercase category")
	}
	if _, err := NewDictionary(Entry{Category: "a", Tag: "x"}, Entry{Category: "a", Tag: "x"}); err == nil {
		t.Error("expected error for duplicate entry")
	}
}
