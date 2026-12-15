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

// Signals is the typed annotation key attaching a *SignalSet to any target struct that embeds
// ext.Annotated (such as ext.Content, ext.MarkdownContent, mcp.Tool, a2a.AgentCard,
// classify.Command, or classify.Request).
//
// Signals uses replacement semantics by default: Get returns the most recently attached
// *SignalSet, while First and All retain prior values unless Replace is used. Targets without
// attached signals are unclassified: signal queries over them evaluate to CEL Unknown. Attach
// NewSignalSet() to assert that a target was checked and is clean.
var Signals = ext.NewAnnotationKey[*SignalSet]("classify.signals")

// Labels is the typed annotation key attaching user-defined host labels to any target struct that
// embeds ext.Annotated. Multiple attachments merge (a value-less label never overwrites an
// existing value), and attached labels are merged with labels declared by the target itself
// (Markdown frontmatter, MCP _meta) when a policy calls <T>.labels().
var Labels = ext.NewAnnotationKey[map[string]any]("classify.labels", ext.WithMerge(mergeLabelsMap))

// classifiableKey attaches an on-demand Session handle to a target struct.
var classifiableKey = ext.NewAnnotationKey[*Classifiable]("classify.classifiable")

func mergeLabelsMap(prev, next map[string]any) map[string]any {
	out := make(map[string]any, len(prev)+len(next))
	for k, v := range prev {
		mergeLabel(out, k, v)
	}
	for k, v := range next {
		mergeLabel(out, k, v)
	}
	return out
}
