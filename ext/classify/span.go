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

import "cel.dev/cel-go/ext"

// Span is a half-open interval [Start, Stop) within a document body, aliased to ext.TextSpan
// (exposed in CEL as content.TextSpan).
type Span = ext.TextSpan

// Signal represents an individual classification finding exposed in CEL as classify.Signal.
type Signal struct {
	Name       string  `json:"name" cel:"name"`
	Category   string  `json:"category" cel:"category"`
	Tag        string  `json:"tag" cel:"tag"`
	Confidence float64 `json:"confidence" cel:"confidence"`
}

// SignalSpan records the content location and source of a detected classification signal,
// exposed in CEL as classify.SignalSpan. Every contributing finding keeps its own span, so the
// spans of a SignalSet are its audit trail.
type SignalSpan struct {
	Signal     string  `json:"signal" cel:"signal"`
	Confidence float64 `json:"confidence" cel:"confidence"`
	SectionID  string  `json:"section_id,omitempty" cel:"section_id"`
	Span       Span    `json:"span" cel:"span"`
	// Source names who produced the signal: the classifier's Name() for scanner findings,
	// "declared" for frontmatter-declared signals, or the source a host passes to Session.Record
	// or sets when it builds a SignalSet.
	Source string `json:"source,omitempty" cel:"source"`
	Key    TagKey `json:"-" cel:"-"`
}

// DeclaredSource is the SignalSpan.Source of signals declared in a target's own metadata, such
// as Markdown frontmatter.
const DeclaredSource = "declared"
