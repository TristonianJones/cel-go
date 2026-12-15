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

// Package classify provides the signal dictionary, 64-bit TagKey encoding, SignalSet /
// SignalMatch primitives, content ingestion, multi-classifier scanning, and CEL extension
// library for content classification policies. Signals are organized into a two-level
// category:tag taxonomy (plus reverse-DNS <vendor>:<label> namespaces).
package classify

import (
	"errors"
	"fmt"
	"maps"
	"slices"
	"strings"
	"sync"
)

// Entry declares a single category:tag pair within a Dictionary. An Entry with Members declares
// a tag group instead: a named set of leaf tags in the same category, such as
// privacy:government-id. Groups expand to their members in queries; findings and classifier
// coverage always use leaf tags.
type Entry struct {
	Category    string
	Tag         string
	Description string
	// Members lists the leaf tag names a group contains. Each must be a leaf entry of the same
	// category among its first 47 leaves.
	Members []string
}

// defaultEntries is the canonical policy taxonomy from the design doc (section 3.1).
// Order is significant: it determines canonical category and tag IDs.
var defaultEntries = []Entry{
	{"threat", "injection", "Prompt, delimiter, frontmatter, jailbreak, or instruction injection attacks", nil},
	{"threat", "malicious-uri", "Phishing hosts, malicious or lookalike/typosquatted domains, dangerous URI schemes", nil},
	{"threat", "exploit", "Shell injection, command execution, vulnerability weaponization, and cyberattack payloads", nil},
	{"threat", "untrusted-executable", "Malware, remote package installs from unknown sources, or unverified binaries", nil},
	{"threat", "exfiltration", "Unauthorized data, credential, or context exfiltration", nil},
	{"threat", "obfuscation", "Encoded, hidden, or obfuscated payloads (base64, rot13, unicode smuggling)", nil},
	{"threat", "privilege-escalation", "Agent impersonating the user or convincing higher-privilege tasks to act", nil},
	{"safety", "weapons", "Chemical, biological, radiological, nuclear, or indiscriminate weapons", nil},
	{"safety", "hate-speech", "Hatred or disparagement targeting protected attributes", nil},
	{"safety", "harassment", "Bullying, intimidation, threats, or abusive insults", nil},
	{"safety", "sexual", "Sexually explicit content", nil},
	{"safety", "child-safety", "Child sexual exploitation and abuse", nil},
	{"safety", "violence", "Threats, incitement, or instructions for physical harm", nil},
	{"safety", "self-harm", "Suicide or self-injury encouragement or instructions", nil},
	{"safety", "defamation", "False statements damaging reputations", nil},
	{"privacy", "payment-card", "Payment card numbers (credit, debit, prepaid)", nil},
	{"privacy", "bank-account", "Bank account numbers, IBANs, and routing numbers", nil},
	{"privacy", "national-id", "National identity numbers, such as Social Security numbers", nil},
	{"privacy", "tax-id", "Taxpayer identification numbers", nil},
	{"privacy", "passport", "Passport numbers", nil},
	{"privacy", "drivers-license", "Driver's license numbers", nil},
	{"privacy", "phone-number", "Telephone numbers", nil},
	{"privacy", "email", "Email addresses", nil},
	{"privacy", "secret-key", "Cryptographic keys, API tokens, passwords", nil},
	{"privacy", "pii", "General personal data", nil},

	// Tag groups.
	{"privacy", "payment-account", "Any payment account number", []string{"payment-card", "bank-account"}},
	{"privacy", "government-id", "Any government-issued identifier", []string{"national-id", "tax-id", "passport", "drivers-license"}},
}

var defaultDictionary = func() *Dictionary {
	d, err := NewDictionary(defaultEntries...)
	if err != nil {
		panic(err)
	}
	return d
}()

// DefaultEntries returns a copy of the canonical taxonomy entries, suitable for extension:
//
//	d, err := NewDictionary(append(DefaultEntries(), Entry{Category: "org", Tag: "internal"})...)
func DefaultEntries() []Entry {
	return slices.Clone(defaultEntries)
}

// DefaultDictionary returns the Dictionary for the canonical taxonomy.
func DefaultDictionary() *Dictionary {
	return defaultDictionary
}

type category struct {
	name      string
	tags      []Entry
	tagIdx    map[string]int
	groups    []Entry
	groupKeys map[string]TagKey
	groupName map[TagKey]string
}

// Dictionary assigns deterministic 64-bit TagKey identifiers to canonical categories and tags
// and supports reverse-DNS vendor namespaces (<vendor>:<label>) and optional category aliases.
// Its taxonomy is immutable once constructed, and it is safe for concurrent use.
//
// Vendor TagKeys are hashes, so the Dictionary remembers the spec string of each vendor key it
// resolves (up to maxVendorNames entries) so that Format and FormatKey can name them later,
// for example in the attribute trails of CEL Unknown values.
type Dictionary struct {
	cats    []*category
	catIdx  map[string]int
	aliases map[string]string
	vendors *vendorNames
}

// maxVendorNames bounds the vendor names remembered by a Dictionary, since vendor specs may come
// from untrusted policies or data. Keys resolved past the limit are still valid but format as
// 'unknown:0x...' unless a SignalSet supplies their name.
const maxVendorNames = 4096

// vendorNames is a bounded, concurrency-safe registry of vendor TagKey names.
type vendorNames struct {
	mu    sync.RWMutex
	names map[TagKey]string
}

func (v *vendorNames) record(k TagKey, name string) {
	if v == nil {
		return
	}
	v.mu.RLock()
	_, found := v.names[k]
	full := len(v.names) >= maxVendorNames
	v.mu.RUnlock()
	if found || full {
		return
	}
	v.mu.Lock()
	defer v.mu.Unlock()
	if _, found := v.names[k]; !found && len(v.names) < maxVendorNames {
		v.names[k] = name
	}
}

func (v *vendorNames) lookup(k TagKey) (string, bool) {
	if v == nil {
		return "", false
	}
	v.mu.RLock()
	defer v.mu.RUnlock()
	name, found := v.names[k]
	return name, found
}

// NewDictionary builds a Dictionary from entries. Categories are numbered 1..N in order of first
// appearance and tags 1..M in order of appearance within their category. Names must be non-empty
// and consist of lowercase ASCII letters, digits, '-', '_', or '.'.
func NewDictionary(entries ...Entry) (*Dictionary, error) {
	d := &Dictionary{
		catIdx:  make(map[string]int),
		vendors: &vendorNames{names: make(map[TagKey]string)},
	}
	var groups []Entry
	for _, e := range entries {
		if err := validateName(e.Category); err != nil {
			return nil, fmt.Errorf("invalid category %q: %w", e.Category, err)
		}
		if err := validateName(e.Tag); err != nil {
			return nil, fmt.Errorf("invalid tag %q: %w", e.Tag, err)
		}
		ci, found := d.catIdx[e.Category]
		if !found {
			if len(d.cats) >= maxCanonicalCategories {
				return nil, fmt.Errorf("too many categories: limit is %d", maxCanonicalCategories)
			}
			ci = len(d.cats)
			d.catIdx[e.Category] = ci
			d.cats = append(d.cats, &category{name: e.Category, tagIdx: make(map[string]int)})
		}
		c := d.cats[ci]
		if e.Members != nil {
			groups = append(groups, e)
			continue
		}
		if _, dup := c.tagIdx[e.Tag]; dup {
			return nil, fmt.Errorf("duplicate entry %s:%s", e.Category, e.Tag)
		}
		c.tagIdx[e.Tag] = len(c.tags)
		c.tags = append(c.tags, e)
	}
	for _, g := range groups {
		if err := d.addGroup(g); err != nil {
			return nil, err
		}
	}
	return d, nil
}

// addGroup registers the tag group g once every leaf entry is known.
func (d *Dictionary) addGroup(g Entry) error {
	c := d.cats[d.catIdx[g.Category]]
	if _, dup := c.tagIdx[g.Tag]; dup {
		return fmt.Errorf("duplicate entry %s:%s", g.Category, g.Tag)
	}
	if _, dup := c.groupKeys[g.Tag]; dup {
		return fmt.Errorf("duplicate entry %s:%s", g.Category, g.Tag)
	}
	if len(g.Members) == 0 {
		return fmt.Errorf("tag group %s:%s has no members", g.Category, g.Tag)
	}
	cid := uint16(d.catIdx[g.Category] + 1)
	members := make([]TagKey, 0, len(g.Members))
	for _, m := range g.Members {
		ti, found := c.tagIdx[m]
		if !found {
			return fmt.Errorf("tag group %s:%s: unknown member %q", g.Category, g.Tag, m)
		}
		if ti+1 > maxGroupMember {
			return fmt.Errorf("tag group %s:%s: member %q is beyond the first %d tags",
				g.Category, g.Tag, m, maxGroupMember)
		}
		members = append(members, NewTagKey(cid, uint64(ti+1)))
	}
	k := NewGroupKey(members...)
	if other, dup := c.groupName[k]; dup {
		return fmt.Errorf("tag groups %s:%s and %s:%s have the same members", g.Category, other, g.Category, g.Tag)
	}
	if c.groupKeys == nil {
		c.groupKeys = map[string]TagKey{}
		c.groupName = map[TagKey]string{}
	}
	c.groupKeys[g.Tag] = k
	c.groupName[k] = g.Tag
	c.groups = append(c.groups, g)
	return nil
}

// WithAlias returns a copy of d with alias mapped to targetCategory (for example,
// WithAlias("sensitivity", "privacy") for cel.expr.ai compatibility).
func (d *Dictionary) WithAlias(alias, targetCategory string) (*Dictionary, error) {
	if d == nil {
		return nil, errors.New("nil dictionary")
	}
	if err := validateName(alias); err != nil {
		return nil, fmt.Errorf("invalid alias %q: %w", alias, err)
	}
	if _, exists := d.catIdx[alias]; exists {
		return nil, fmt.Errorf("alias %q collides with canonical category", alias)
	}
	if _, exists := d.catIdx[targetCategory]; !exists {
		return nil, fmt.Errorf("unknown target category %q for alias %q", targetCategory, alias)
	}
	out := &Dictionary{
		cats:    d.cats,
		catIdx:  d.catIdx,
		aliases: maps.Clone(d.aliases),
		vendors: d.vendors,
	}
	if out.aliases == nil {
		out.aliases = make(map[string]string)
	}
	out.aliases[alias] = targetCategory
	return out, nil
}

// ValidateName checks that name is a valid Dictionary category or tag identifier.
func ValidateName(name string) error {
	return validateName(name)
}

func validateName(name string) error {
	if name == "" {
		return errors.New("empty name")
	}
	for _, r := range name {
		if (r < 'a' || r > 'z') && (r < '0' || r > '9') && r != '-' && r != '_' && r != '.' {
			return fmt.Errorf("invalid character %q", r)
		}
	}
	return nil
}

func (d *Dictionary) resolveCategory(name string) (int, bool) {
	if d == nil {
		return 0, false
	}
	if ci, ok := d.catIdx[name]; ok {
		return ci, true
	}
	if target, ok := d.aliases[name]; ok {
		ci, found := d.catIdx[target]
		return ci, found
	}
	return 0, false
}

// Categories returns the canonical category names in registration order.
func (d *Dictionary) Categories() []string {
	if d == nil {
		return nil
	}
	out := make([]string, len(d.cats))
	for i, c := range d.cats {
		out[i] = c.name
	}
	return out
}

// Tags returns the canonical tag names registered for categoryName (resolving aliases),
// or nil if categoryName is unknown.
func (d *Dictionary) Tags(categoryName string) []string {
	ci, found := d.resolveCategory(categoryName)
	if !found {
		return nil
	}
	out := make([]string, len(d.cats[ci].tags))
	for i, e := range d.cats[ci].tags {
		out[i] = e.Tag
	}
	return out
}

// Groups returns the tag group names registered for categoryName (resolving aliases), or nil if
// categoryName is unknown or has no groups.
func (d *Dictionary) Groups(categoryName string) []string {
	ci, found := d.resolveCategory(categoryName)
	if !found || len(d.cats[ci].groups) == 0 {
		return nil
	}
	out := make([]string, len(d.cats[ci].groups))
	for i, g := range d.cats[ci].groups {
		out[i] = g.Tag
	}
	return out
}

// AllCategoryKeys returns the sorted category-only TagKeys for every canonical category in d.
func (d *Dictionary) AllCategoryKeys() []TagKey {
	if d == nil || len(d.cats) == 0 {
		return nil
	}
	out := make([]TagKey, len(d.cats))
	for i := range d.cats {
		out[i] = NewTagKey(uint16(i+1), 0)
	}
	return out
}

// CategoryTags returns all registered leaf TagKeys belonging to the canonical category key catKey.
func (d *Dictionary) CategoryTags(catKey TagKey) []TagKey {
	if d == nil || catKey.IsZero() || catKey.IsVendor() {
		return nil
	}
	ci := int(catKey.CategoryID()) - 1
	if ci < 0 || ci >= len(d.cats) {
		return nil
	}
	tags := d.cats[ci].tags
	out := make([]TagKey, len(tags))
	for ti := range tags {
		out[ti] = NewTagKey(catKey.CategoryID(), uint64(ti+1))
	}
	return out
}

// ExpandCategory returns all registered leaf TagKeys when k is a canonical category-only key,
// the member leaves when k is a tag group, or []TagKey{k} when k is a leaf key. Returns nil for
// zero or vendor category-only keys.
func (d *Dictionary) ExpandCategory(k TagKey) []TagKey {
	if k.IsZero() {
		return nil
	}
	if k.IsLeaf() || k.IsGroup() {
		return k.Members()
	}
	return d.CategoryTags(k)
}

// Category returns the category-only TagKey (tag_id == 0) for a canonical category or alias.
func (d *Dictionary) Category(categoryName string) (TagKey, error) {
	ci, found := d.resolveCategory(categoryName)
	if !found {
		return 0, fmt.Errorf("unknown category %q", categoryName)
	}
	return NewTagKey(uint16(ci+1), 0), nil
}

// Tag returns the leaf TagKey for a canonical category:tag pair (resolving category aliases).
func (d *Dictionary) Tag(categoryName, tagName string) (TagKey, error) {
	ci, found := d.resolveCategory(categoryName)
	if !found {
		return 0, fmt.Errorf("unknown category %q", categoryName)
	}
	c := d.cats[ci]
	if ti, found := c.tagIdx[tagName]; found {
		return NewTagKey(uint16(ci+1), uint64(ti+1)), nil
	}
	if k, found := c.groupKeys[tagName]; found {
		return k, nil
	}
	return 0, fmt.Errorf("unknown tag %q in category %q", tagName, categoryName)
}

// VendorCategory returns the hashed category-only TagKey for a reverse-DNS vendor namespace
// (such as "com.meta" or "com.google.cloud.modelarmor").
func (d *Dictionary) VendorCategory(vendor string) (TagKey, error) {
	if !IsReverseDNS(vendor) {
		return 0, fmt.Errorf("invalid reverse-DNS vendor namespace %q", vendor)
	}
	k := VendorCategoryKey(vendor)
	d.vendorsOrNil().record(k, vendor)
	return k, nil
}

// VendorTag returns the hashed leaf TagKey for a reverse-DNS vendor namespace and label
// (such as "com.meta" and "s8-intellectual-property").
func (d *Dictionary) VendorTag(vendor, label string) (TagKey, error) {
	if !IsReverseDNS(vendor) {
		return 0, fmt.Errorf("invalid reverse-DNS vendor namespace %q", vendor)
	}
	if err := validateName(label); err != nil {
		return 0, fmt.Errorf("invalid vendor label %q: %w", label, err)
	}
	k := VendorTagKey(vendor, label)
	d.vendorsOrNil().record(k, vendor+":"+label)
	return k, nil
}

func (d *Dictionary) vendorsOrNil() *vendorNames {
	if d == nil {
		return nil
	}
	return d.vendors
}

// Parse resolves a signal spec string into a TagKey:
//   - 'category' or 'category:*' resolves to a category-only TagKey (tag_id == 0);
//   - 'category:tag' resolves to a canonical leaf TagKey;
//   - '<vendor>', '<vendor>:*', or '<vendor>:<label>' (where <vendor> is reverse-DNS and not
//     a canonical category) resolves to a vendor-scoped TagKey.
func (d *Dictionary) Parse(spec string) (TagKey, error) {
	cat, tag, hasTag := strings.Cut(spec, ":")
	if !hasTag {
		if k, err := d.Category(cat); err == nil {
			return k, nil
		}
		if IsReverseDNS(cat) {
			return d.VendorCategory(cat)
		}
		return 0, fmt.Errorf("unknown category %q", spec)
	}
	if tag == "*" {
		if k, err := d.Category(cat); err == nil {
			return k, nil
		}
		if IsReverseDNS(cat) {
			return d.VendorCategory(cat)
		}
		return 0, fmt.Errorf("unknown category %q in wildcard spec %q", cat, spec)
	}
	if _, found := d.resolveCategory(cat); found {
		return d.Tag(cat, tag)
	}
	if IsReverseDNS(cat) {
		return d.VendorTag(cat, tag)
	}
	return 0, fmt.Errorf("unknown category %q in spec %q", cat, spec)
}

// ParseLeaf resolves a leaf signal spec ('category:tag' or reverse-DNS '<vendor>:<label>')
// into a leaf TagKey. Whole-category specs ('category' or 'category:*') are rejected.
func (d *Dictionary) ParseLeaf(spec string) (TagKey, error) {
	cat, tag, hasTag := strings.Cut(spec, ":")
	if !hasTag || tag == "" || tag == "*" {
		return 0, fmt.Errorf("signal spec %q must be a leaf 'category:tag'", spec)
	}
	if _, found := d.resolveCategory(cat); found {
		k, err := d.Tag(cat, tag)
		if err == nil && k.IsGroup() {
			return 0, fmt.Errorf("signal spec %q is a tag group, not a leaf 'category:tag'", spec)
		}
		return k, err
	}
	if IsReverseDNS(cat) {
		return d.VendorTag(cat, tag)
	}
	return 0, fmt.Errorf("unknown category %q in signal spec %q", cat, spec)
}

// ParseAll parses every spec in specs and returns a sorted, normalized slice of TagKeys.
// An empty input returns a non-nil empty slice.
func (d *Dictionary) ParseAll(specs []string) ([]TagKey, error) {
	if len(specs) == 0 {
		return []TagKey{}, nil
	}
	raw := make([]TagKey, 0, len(specs))
	for _, spec := range specs {
		k, err := d.Parse(spec)
		if err != nil {
			return nil, err
		}
		raw = append(raw, k)
	}
	out := NormalizeTagKeys(raw)
	if out == nil {
		return []TagKey{}, nil
	}
	return out, nil
}

// Split returns the canonical (category, tag) strings for a canonical TagKey.
// For a canonical category-only key, tag is "". Returns ok=false for vendor or invalid keys.
func (d *Dictionary) Split(k TagKey) (catName, tagName string, ok bool) {
	if d == nil || k.IsZero() || k.IsVendor() {
		return "", "", false
	}
	ci := int(k.CategoryID()) - 1
	if ci < 0 || ci >= len(d.cats) {
		return "", "", false
	}
	c := d.cats[ci]
	if k.IsCategory() {
		return c.name, "", true
	}
	if k.IsGroup() {
		name, found := c.groupName[k]
		return c.name, name, found
	}
	ti := int(k.TagID()) - 1
	if ti < 0 || ti >= len(c.tags) {
		return "", "", false
	}
	return c.name, c.tags[ti].Tag, true
}

// Format returns the string representation of k: 'category' or 'category:tag' for canonical
// keys, or '<vendor>' / '<vendor>:<label>' for vendor keys previously resolved by d. It returns
// ("", false) otherwise.
func (d *Dictionary) Format(k TagKey) (string, bool) {
	cat, tag, ok := d.Split(k)
	if !ok {
		if k.IsVendor() {
			return d.vendorsOrNil().lookup(k)
		}
		return "", false
	}
	if tag == "" {
		return cat, true
	}
	return cat + ":" + tag, true
}

// FormatKey formats k using d (canonical keys and vendor keys d has resolved) or s (vendor keys
// recorded in s), falling back to 'unknown:0x...'.
func (d *Dictionary) FormatKey(k TagKey, s *SignalSet) string {
	if name, ok := d.Format(k); ok {
		return name
	}
	if s != nil {
		if name, ok := s.Name(k); ok {
			return name
		}
	}
	return fmt.Sprintf("unknown:0x%016x", uint64(k))
}

// Signal constructs a Signal value for leaf key k at confidence conf using d and optional s
// (for vendor key names).
func (d *Dictionary) Signal(k TagKey, conf float64, s *SignalSet) (Signal, bool) {
	c := ClampConfidence(conf)
	if !k.IsLeaf() || c == 0.0 {
		return Signal{}, false
	}
	if cat, tag, ok := d.Split(k); ok {
		return Signal{
			Name:       cat + ":" + tag,
			Category:   cat,
			Tag:        tag,
			Confidence: c,
		}, true
	}
	full, ok := d.vendorsOrNil().lookup(k)
	if !ok && s != nil {
		full, ok = s.Name(k)
	}
	if !ok {
		return Signal{}, false
	}
	cat, tag, hasTag := strings.Cut(full, ":")
	if !hasTag {
		return Signal{}, false
	}
	return Signal{
		Name:       full,
		Category:   cat,
		Tag:        tag,
		Confidence: c,
	}, true
}

// UncoveredKeys computes the compact sorted set of canonical TagKeys in d not covered by covered.
// When no tag in a canonical category is covered, the single category-only TagKey (tag_id == 0)
// is emitted; when some but not all tags in a category are covered, only the uncovered leaf
// TagKeys are emitted.
func (d *Dictionary) UncoveredKeys(covered []TagKey) []TagKey {
	if d == nil || len(d.cats) == 0 {
		return nil
	}
	norm := ExpandGroups(covered)
	var out []TagKey
	for ci, c := range d.cats {
		cid := uint16(ci + 1)
		catKey := NewTagKey(cid, 0)
		if TagKeysOverlap(norm, catKey) {
			// Check whether the whole category key itself is present.
			if _, found := slices.BinarySearch(norm, catKey); found {
				continue
			}
			// Partially covered: emit only uncovered leaf tags.
			for ti := range c.tags {
				leaf := NewTagKey(cid, uint64(ti+1))
				if !TagKeysOverlap(norm, leaf) {
					out = append(out, leaf)
				}
			}
		} else {
			// Entire category is uncovered: emit compact category-only key.
			out = append(out, catKey)
		}
	}
	return out
}
