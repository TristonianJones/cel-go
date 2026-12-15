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
	"maps"
	"reflect"

	"cel.dev/cel-go/common/types/ref"
)

// AnnotationOption configures an AnnotationKey.
type AnnotationOption[T any] func(*AnnotationKey[T])

// WithMerge configures an AnnotationKey to combine values when Value is attached more than once
// for the same key. Merging runs eagerly during Annotate so Get stays O(1) at evaluation time.
func WithMerge[T any](fn func(prev, next T) T) AnnotationOption[T] {
	return func(k *AnnotationKey[T]) {
		k.merge = fn
	}
}

// AnnotationKey identifies a typed out-of-band annotation on structs that embed Annotated,
// analogous to a protobuf extension descriptor. Key pointer identity is the lookup key, so two
// libraries can attach the same Go type (such as map[string]any) under distinct keys without
// colliding and without requiring marker interfaces on T.
type AnnotationKey[T any] struct {
	name  string
	merge func(prev, next T) T
}

// NewAnnotationKey defines a typed annotation key with a diagnostic name and optional merge rule.
func NewAnnotationKey[T any](name string, opts ...AnnotationOption[T]) *AnnotationKey[T] {
	k := &AnnotationKey[T]{name: name}
	for _, opt := range opts {
		if opt != nil {
			opt(k)
		}
	}
	return k
}

// Name returns the diagnostic name given to NewAnnotationKey.
func (k *AnnotationKey[T]) Name() string {
	if k == nil {
		return ""
	}
	return k.name
}

// AnnotationEntry is an opaque key-value entry passed to (*Annotated).Annotate.
type AnnotationEntry struct {
	key     any
	value   any
	merge   func(prev, next any) any
	replace bool
}

// Value creates an entry that appends v to this key's history, eagerly applying the key's merge
// function if one was configured with WithMerge.
func (k *AnnotationKey[T]) Value(v T) AnnotationEntry {
	if k == nil {
		return AnnotationEntry{}
	}
	var merge func(prev, next any) any
	if k.merge != nil {
		fn := k.merge
		merge = func(prev, next any) any {
			return fn(prev.(T), next.(T))
		}
	}
	return AnnotationEntry{key: k, value: v, merge: merge}
}

// Replace creates an entry that clears any prior history for this key and stores only v.
func (k *AnnotationKey[T]) Replace(v T) AnnotationEntry {
	if k == nil {
		return AnnotationEntry{}
	}
	return AnnotationEntry{key: k, value: v, replace: true}
}

// Get returns the active annotation for k on target in O(1): the merged value when k was
// configured with WithMerge, otherwise the most recently attached value. target may be a native
// value T, a pointer *T, or a ref.Val holding one.
func (k *AnnotationKey[T]) Get(target any) (T, bool) {
	if s, ok := k.slot(target); ok {
		return s.merged.(T), true
	}
	var zero T
	return zero, false
}

// First returns the earliest annotation attached for k on target (since the last Replace) in O(1).
func (k *AnnotationKey[T]) First(target any) (T, bool) {
	if s, ok := k.slot(target); ok {
		return s.first.(T), true
	}
	var zero T
	return zero, false
}

// Last returns the most recently attached annotation for k on target in O(1).
func (k *AnnotationKey[T]) Last(target any) (T, bool) {
	if s, ok := k.slot(target); ok {
		if len(s.rest) == 0 {
			return s.first.(T), true
		}
		return s.rest[len(s.rest)-1].(T), true
	}
	var zero T
	return zero, false
}

// All returns every annotation attached for k on target (since the last Replace) in attachment
// order.
func (k *AnnotationKey[T]) All(target any) []T {
	s, ok := k.slot(target)
	if !ok {
		return nil
	}
	out := make([]T, 1+len(s.rest))
	out[0] = s.first.(T)
	for i, v := range s.rest {
		out[i+1] = v.(T)
	}
	return out
}

func (k *AnnotationKey[T]) slot(target any) (keySlot, bool) {
	if k == nil || target == nil {
		return keySlot{}, false
	}
	if rv, ok := target.(ref.Val); ok {
		target = rv.Value()
		if target == nil {
			return keySlot{}, false
		}
	}
	if rv := reflect.ValueOf(target); rv.Kind() == reflect.Pointer && rv.IsNil() {
		return keySlot{}, false
	}
	a, ok := target.(Annotatable)
	if !ok {
		return keySlot{}, false
	}
	return a.CELAnnotations().store.lookup(k)
}

// Annotatable is implemented automatically by any struct T (and pointer *T) that embeds Annotated.
type Annotatable interface {
	CELAnnotations() Annotated
}

// Annotated holds out-of-band host annotations on a CEL native object struct. Embed it with
// `cel:"-" json:"-"` so CEL expressions and JSON encoders never see it:
//
//	type Tool struct {
//	    ext.Annotated `cel:"-" json:"-"`
//	    Name string `cel:"name"`
//	}
//
// Its properties are unexported (private) and its methods are exported (public). Backing storage
// is an immutable copy-on-write pointer: unannotated structs pay 8 bytes and zero allocations,
// stay comparable in Go, and shallow copies never alias each other's subsequent annotations.
type Annotated struct {
	store *annotationStore
}

// Annotate attaches entries by swapping store to a new immutable annotation store. Shallow-copying
// the enclosing struct before calling Annotate leaves the original untouched.
func (a *Annotated) Annotate(entries ...AnnotationEntry) {
	if a == nil || len(entries) == 0 {
		return
	}
	a.store = a.store.with(entries...)
}

// HasAnnotations reports whether any annotations are attached.
func (a Annotated) HasAnnotations() bool {
	return a.store != nil && (a.store.singleKey != nil || len(a.store.entries) > 0)
}

// CELAnnotations returns a read-only handle to the attached annotations (value receiver, so both
// value-typed structs and pointers implement Annotatable).
func (a Annotated) CELAnnotations() Annotated {
	return a
}

type keySlot struct {
	first  any
	merged any
	rest   []any
}

type annotationStore struct {
	// Fast path when only 1 key is attached (zero map allocation).
	singleKey  any
	singleSlot keySlot
	// Populated once 2+ distinct keys are attached.
	entries map[any]keySlot
}

func (s *annotationStore) lookup(key any) (keySlot, bool) {
	if s == nil {
		return keySlot{}, false
	}
	if s.entries == nil {
		if s.singleKey == key {
			return s.singleSlot, true
		}
		return keySlot{}, false
	}
	slot, ok := s.entries[key]
	return slot, ok
}

func (s *annotationStore) with(entries ...AnnotationEntry) *annotationStore {
	// Check whether all valid entries collapse onto a single key (the 1-key fast path).
	var firstKey any
	single := s == nil || s.entries == nil
	if single && s != nil {
		firstKey = s.singleKey
	}
	valid := 0
	for _, e := range entries {
		if e.key == nil {
			continue
		}
		valid++
		if firstKey == nil {
			firstKey = e.key
		} else if e.key != firstKey {
			single = false
		}
	}
	if valid == 0 {
		return s
	}

	if single {
		hasPrev := s != nil && s.singleKey == firstKey
		var slot keySlot
		if hasPrev {
			slot = s.singleSlot
		}
		for _, e := range entries {
			if e.key == nil {
				continue
			}
			slot = applySlot(slot, hasPrev, e)
			hasPrev = true
		}
		return &annotationStore{singleKey: firstKey, singleSlot: slot}
	}

	var next map[any]keySlot
	if s != nil && s.entries != nil {
		next = maps.Clone(s.entries)
	} else {
		next = make(map[any]keySlot, 1+valid)
		if s != nil && s.singleKey != nil {
			next[s.singleKey] = s.singleSlot
		}
	}
	for _, e := range entries {
		if e.key == nil {
			continue
		}
		prev, hasPrev := next[e.key]
		next[e.key] = applySlot(prev, hasPrev, e)
	}
	return &annotationStore{entries: next}
}

func applySlot(prev keySlot, hasPrev bool, e AnnotationEntry) keySlot {
	if !hasPrev || e.replace {
		return keySlot{first: e.value, merged: e.value}
	}
	rest := make([]any, len(prev.rest)+1)
	copy(rest, prev.rest)
	rest[len(prev.rest)] = e.value
	merged := e.value
	if e.merge != nil {
		merged = e.merge(prev.merged, e.value)
	}
	return keySlot{first: prev.first, merged: merged, rest: rest}
}
