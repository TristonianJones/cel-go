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
	"strings"
)

const (
	tagIDBits = 48
	tagIDMask = (uint64(1) << tagIDBits) - 1

	categoryIDBits    = 15
	categoryIDMask    = uint16((1 << categoryIDBits) - 1) // 0x7fff (32767)
	vendorCategoryBit = uint16(1 << (categoryIDBits - 1)) // 0x4000 (16384)
	vendorCategoryMax = vendorCategoryBit - 1             // 0x3fff (16383)

	maxCanonicalCategories = int(vendorCategoryBit - 1)

	// groupTagBit marks a canonical tag_id as a tag group: the remaining tag_id bits are a
	// bitmask over the category's leaf tags, where bit i (0-based) is the leaf with tag_id i+1.
	groupTagBit = uint64(1) << (tagIDBits - 1)
	// maxGroupMember is the largest leaf tag_id that can belong to a tag group.
	maxGroupMember = tagIDBits - 1
)

// TagKey encodes a two-level classification signal identifier into a single 64-bit integer:
//
//	[0 (1b) | category_id (15b) | tag_id (48b)]
//
// A non-zero category_id identifies either a canonical Dictionary category (1..16383) or a
// hashed reverse-DNS vendor namespace (16384..32767, with bit 62 set). A tag_id of 0 denotes
// the entire category (synonymous with 'category' or 'category:*'), while a non-zero tag_id
// denotes a specific leaf 'category:tag' or '<vendor>:<label>'.
//
// A canonical tag_id with its top bit set is a tag group, such as 'privacy:government-id': the
// low 47 bits are a bitmask over the category's leaf tags (bit i is the leaf with tag_id i+1).
// Groups name a set of leaves in queries; findings and classifier coverage are always leaves.
type TagKey uint64

// NewTagKey constructs a TagKey from a 15-bit category ID and 48-bit tag ID.
// Returns 0 if categoryID is 0 or exceeds 15 bits.
func NewTagKey(categoryID uint16, tagID uint64) TagKey {
	if categoryID == 0 || categoryID > categoryIDMask {
		return 0
	}
	return TagKey((uint64(categoryID) << tagIDBits) | (tagID & tagIDMask))
}

// CategoryID returns the 15-bit category identifier encoded in k, or 0 if k is zero.
func (k TagKey) CategoryID() uint16 {
	return uint16((uint64(k) >> tagIDBits) & uint64(categoryIDMask))
}

// TagID returns the 48-bit tag identifier encoded in k (0 for category-only keys).
func (k TagKey) TagID() uint64 {
	return uint64(k) & tagIDMask
}

// IsZero reports whether k is the zero (unset) TagKey.
func (k TagKey) IsZero() bool {
	return k == 0
}

// IsCategory reports whether k represents an entire category (non-zero category_id, tag_id == 0).
func (k TagKey) IsCategory() bool {
	return k.CategoryID() != 0 && k.TagID() == 0
}

// IsLeaf reports whether k represents a specific leaf tag (non-zero category_id and tag_id,
// and not a tag group).
func (k TagKey) IsLeaf() bool {
	return k.CategoryID() != 0 && k.TagID() != 0 && !k.IsGroup()
}

// IsGroup reports whether k is a canonical tag group: a bitmask over leaf tags in its category.
func (k TagKey) IsGroup() bool {
	return k.CategoryID() != 0 && !k.IsVendor() && k.TagID()&groupTagBit != 0 &&
		k.TagID()&^groupTagBit != 0
}

// NewGroupKey returns the tag group TagKey for the given canonical leaf keys, which must all
// belong to one canonical category and have tag_id <= 47. It returns 0 otherwise.
func NewGroupKey(members ...TagKey) TagKey {
	if len(members) == 0 {
		return 0
	}
	cid := members[0].CategoryID()
	var mask uint64
	for _, m := range members {
		if !m.IsLeaf() || m.IsVendor() || m.CategoryID() != cid || m.TagID() > maxGroupMember {
			return 0
		}
		mask |= uint64(1) << (m.TagID() - 1)
	}
	return NewTagKey(cid, groupTagBit|mask)
}

// Members returns the leaf keys of a tag group in ascending order, []TagKey{k} for any other
// non-zero key, and nil for the zero key.
func (k TagKey) Members() []TagKey {
	if k.IsZero() {
		return nil
	}
	if !k.IsGroup() {
		return []TagKey{k}
	}
	cid := k.CategoryID()
	mask := k.TagID() &^ groupTagBit
	var out []TagKey
	for id := uint64(1); mask != 0; id, mask = id+1, mask>>1 {
		if mask&1 != 0 {
			out = append(out, NewTagKey(cid, id))
		}
	}
	return out
}

// ExpandGroups returns keys with every tag group replaced by its leaf members, sorted and
// normalized.
func ExpandGroups(keys []TagKey) []TagKey {
	if !slices.ContainsFunc(keys, TagKey.IsGroup) {
		return NormalizeTagKeys(keys)
	}
	var out []TagKey
	for _, k := range keys {
		out = append(out, k.Members()...)
	}
	return NormalizeTagKeys(out)
}

// IsVendor reports whether k belongs to a hashed reverse-DNS vendor namespace.
func (k TagKey) IsVendor() bool {
	return (k.CategoryID() & vendorCategoryBit) != 0
}

// CategoryKey returns the category-only TagKey (tag_id == 0) sharing k's category_id.
func (k TagKey) CategoryKey() TagKey {
	cid := k.CategoryID()
	if cid == 0 {
		return 0
	}
	return TagKey(uint64(cid) << tagIDBits)
}

// Overlaps reports whether k and other refer to the same category and either one is a
// category-only key (tag_id == 0), both have the same leaf tag_id, or their tag groups and
// leaves share a member.
func (k TagKey) Overlaps(other TagKey) bool {
	cid := k.CategoryID()
	if cid == 0 || cid != other.CategoryID() {
		return false
	}
	if k.TagID() == 0 || other.TagID() == 0 || k.TagID() == other.TagID() {
		return true
	}
	if k.IsGroup() || other.IsGroup() {
		return k.memberMask()&other.memberMask() != 0
	}
	return false
}

// memberMask returns the leaf bitmask of a canonical group or leaf key (0 if not representable).
func (k TagKey) memberMask() uint64 {
	switch {
	case k.IsGroup():
		return k.TagID() &^ groupTagBit
	case k.IsLeaf() && !k.IsVendor() && k.TagID() <= maxGroupMember:
		return uint64(1) << (k.TagID() - 1)
	}
	return 0
}

// IsReverseDNS reports whether name is a valid reverse-DNS vendor namespace (such as
// "com.meta" or "com.google.cloud.modelarmor"): at least two non-empty dot-separated segments,
// each consisting of lowercase ASCII letters, digits, '-', or '_'.
func IsReverseDNS(name string) bool {
	if !strings.ContainsRune(name, '.') {
		return false
	}
	segments := strings.Split(name, ".")
	if len(segments) < 2 {
		return false
	}
	for _, seg := range segments {
		if seg == "" {
			return false
		}
		for _, r := range seg {
			if (r < 'a' || r > 'z') && (r < '0' || r > '9') && r != '-' && r != '_' {
				return false
			}
		}
	}
	return true
}

// fnv64a computes the standard 64-bit FNV-1a hash of s without allocations.
func fnv64a(s string) uint64 {
	const (
		offset64 = 14695981039346656037
		prime64  = 1099511628211
	)
	h := uint64(offset64)
	for i := 0; i < len(s); i++ {
		h ^= uint64(s[i])
		h *= prime64
	}
	return h
}

func vendorCategoryID(vendor string) uint16 {
	h := fnv64a(vendor)
	folded := uint16((h ^ (h >> 14) ^ (h >> 28) ^ (h >> 42)) & uint64(vendorCategoryMax))
	if folded == 0 {
		folded = 1
	}
	return vendorCategoryBit | folded
}

func vendorTagID(label string) uint64 {
	h := fnv64a(label)
	id := (h ^ (h >> 48)) & tagIDMask
	if id == 0 {
		id = 1
	}
	return id
}

// VendorCategoryKey returns the hashed category-only TagKey for a reverse-DNS vendor namespace.
func VendorCategoryKey(vendor string) TagKey {
	if vendor == "" {
		return 0
	}
	return NewTagKey(vendorCategoryID(vendor), 0)
}

// VendorTagKey returns the hashed leaf TagKey for a reverse-DNS vendor namespace and label.
func VendorTagKey(vendor, label string) TagKey {
	if vendor == "" || label == "" {
		return 0
	}
	return NewTagKey(vendorCategoryID(vendor), vendorTagID(label))
}

// NormalizeTagKeys returns a sorted, deduplicated copy of keys with zero keys removed and
// any leaf keys subsumed by a category-only key in the same category eliminated.
// Returns nil when no valid keys remain.
func NormalizeTagKeys(keys []TagKey) []TagKey {
	if len(keys) == 0 {
		return nil
	}
	out := make([]TagKey, 0, len(keys))
	for _, k := range keys {
		if k.CategoryID() != 0 {
			out = append(out, k)
		}
	}
	if len(out) == 0 {
		return nil
	}
	slices.Sort(out)
	w := 0
	var coveredCat uint16
	for _, k := range out {
		if w > 0 && out[w-1] == k {
			continue
		}
		cid := k.CategoryID()
		if k.IsCategory() {
			coveredCat = cid
			out[w] = k
			w++
			continue
		}
		if cid == coveredCat {
			// Subsumed by preceding category-only key (cid, 0).
			continue
		}
		out[w] = k
		w++
	}
	return out[:w]
}

// TagKeysOverlap reports whether k overlaps any TagKey in the sorted, normalized slice sortedKeys.
func TagKeysOverlap(sortedKeys []TagKey, k TagKey) bool {
	if len(sortedKeys) == 0 || k.CategoryID() == 0 {
		return false
	}
	catKey := k.CategoryKey()
	idx, found := slices.BinarySearch(sortedKeys, catKey)
	if found {
		// Category-only key (cid, 0) overlaps every key in this category.
		return true
	}
	if k.IsCategory() {
		// Any leaf key in the same category will start immediately at idx.
		return idx < len(sortedKeys) && sortedKeys[idx].CategoryID() == k.CategoryID()
	}
	// k is a leaf; check for exact match in sortedKeys[idx:].
	_, found = slices.BinarySearch(sortedKeys[idx:], k)
	return found
}

// UnionTagKeys returns the sorted, normalized union of a and b.
func UnionTagKeys(a, b []TagKey) []TagKey {
	if len(a) == 0 && len(b) == 0 {
		return nil
	}
	combined := make([]TagKey, 0, len(a)+len(b))
	combined = append(combined, a...)
	combined = append(combined, b...)
	return NormalizeTagKeys(combined)
}

// IntersectTagKeys computes the sorted, normalized intersection of two sorted, normalized TagKey
// slices. When a category-only key overlaps a leaf key, the more specific leaf key is emitted.
// Returns an empty non-nil slice when both slices are non-nil and disjoint.
func IntersectTagKeys(a, b []TagKey) []TagKey {
	if a == nil {
		if b == nil {
			return nil
		}
		out := make([]TagKey, len(b))
		copy(out, b)
		return out
	}
	if b == nil {
		out := make([]TagKey, len(a))
		copy(out, a)
		return out
	}
	if len(a) == 0 || len(b) == 0 {
		return []TagKey{}
	}
	var out []TagKey
	i, j := 0, 0
	for i < len(a) && j < len(b) {
		ci, cj := a[i].CategoryID(), b[j].CategoryID()
		if ci < cj {
			i++
			continue
		}
		if cj < ci {
			j++
			continue
		}
		// Advance across the entire category block in both slices.
		iEnd := i
		for iEnd < len(a) && a[iEnd].CategoryID() == ci {
			iEnd++
		}
		jEnd := j
		for jEnd < len(b) && b[jEnd].CategoryID() == cj {
			jEnd++
		}
		blockA, blockB := a[i:iEnd], b[j:jEnd]
		switch {
		case blockA[0].IsCategory():
			out = append(out, blockB...)
		case blockB[0].IsCategory():
			out = append(out, blockA...)
		default:
			// Both blocks contain sorted leaf keys in the same category.
			p, q := 0, 0
			for p < len(blockA) && q < len(blockB) {
				switch {
				case blockA[p] < blockB[q]:
					p++
				case blockB[q] < blockA[p]:
					q++
				default:
					out = append(out, blockA[p])
					p++
					q++
				}
			}
		}
		i, j = iEnd, jEnd
	}
	if out == nil {
		return []TagKey{}
	}
	return out
}
