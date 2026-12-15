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

package mcp

import (
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"unicode/utf8"

	"go.yaml.in/yaml/v3"
)

// MaxParseBytes bounds raw MCP manifest input accepted by ParseManifest / ParseTools.
const MaxParseBytes = 10 * 1024 * 1024

// SpanResolvers maps YAML AST nodes back to source document spans. Either callback may be nil.
type SpanResolvers struct {
	NodeSpan     func(n *yaml.Node) (Span, bool)
	KeyValueSpan func(key, val *yaml.Node) (Span, bool)
	FullSpan     func() Span
	OnMetaNode   func(meta *yaml.Node)
}

type rawTool struct {
	Name         string          `yaml:"name"`
	Title        string          `yaml:"title"`
	Description  string          `yaml:"description"`
	InputSchema  map[string]any  `yaml:"inputSchema"`
	OutputSchema map[string]any  `yaml:"outputSchema"`
	Annotations  *rawAnnotations `yaml:"annotations"`
	Execution    struct {
		TaskSupport string `yaml:"taskSupport"`
	} `yaml:"execution"`
	Meta map[string]any `yaml:"_meta"`
}

type rawAnnotations struct {
	Title           string `yaml:"title"`
	ReadOnlyHint    *bool  `yaml:"readOnlyHint"`
	DestructiveHint *bool  `yaml:"destructiveHint"`
	IdempotentHint  *bool  `yaml:"idempotentHint"`
	OpenWorldHint   *bool  `yaml:"openWorldHint"`
}

// ParseManifest parses a JSON or YAML MCP tool object, {"tools": [...]} manifest, JSON-RPC
// tools/list response, or sequence of tools into a Manifest.
func ParseManifest(raw string) (*Manifest, error) {
	if len(raw) > MaxParseBytes {
		return nil, fmt.Errorf("mcp parse error: input exceeds maximum allowed limit of %d bytes", MaxParseBytes)
	}
	if !utf8.ValidString(raw) {
		return nil, errors.New("mcp parse error: input is not valid UTF-8")
	}
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return &Manifest{}, nil
	}
	if (strings.HasPrefix(trimmed, "{") || strings.HasPrefix(trimmed, "[")) && !json.Valid([]byte(trimmed)) {
		// Allow valid YAML flow syntax only if YAML unmarshal succeeds; reject truncated JSON.
		var check yaml.Node
		if err := yaml.Unmarshal([]byte(raw), &check); err != nil {
			return nil, fmt.Errorf("mcp parse error: %w", err)
		}
	}
	var doc yaml.Node
	if err := yaml.Unmarshal([]byte(raw), &doc); err != nil {
		return nil, fmt.Errorf("mcp parse error: %w", err)
	}
	if len(doc.Content) == 0 {
		return &Manifest{}, nil
	}
	root := doc.Content[0]
	if root.Kind == yaml.ScalarNode && root.Tag == "!!null" {
		return &Manifest{}, nil
	}
	if !IsManifestNode(root) {
		return nil, errors.New("mcp parse error: document is not a valid MCP tool or tool manifest")
	}
	return ParseManifestNode(root, true, SpanResolvers{})
}

// ParseTools parses a JSON or YAML MCP tool or tool manifest and returns the decoded tools.
func ParseTools(raw string) ([]Tool, error) {
	m, err := ParseManifest(raw)
	if err != nil {
		return nil, err
	}
	return m.Tools, nil
}

// IsManifestNode reports whether n can represent an MCP tool object, manifest, or tool sequence.
func IsManifestNode(n *yaml.Node) bool {
	if n == nil {
		return false
	}
	if n.Kind == yaml.SequenceNode {
		return len(n.Content) > 0 && n.Content[0].Kind == yaml.MappingNode
	}
	return n.Kind == yaml.MappingNode
}

// IsMapping reports whether m looks like an MCP tool manifest, JSON-RPC tools/list response,
// or single MCP tool object.
func IsMapping(m *yaml.Node) bool {
	if m == nil || m.Kind != yaml.MappingNode {
		return false
	}
	if v := mappingValue(m, "tools"); v != nil && v.Kind == yaml.SequenceNode {
		return true
	}
	if res := mappingValue(m, "result"); res != nil && res.Kind == yaml.MappingNode {
		if v := mappingValue(res, "tools"); v != nil && v.Kind == yaml.SequenceNode {
			return true
		}
	}
	return IsToolObject(m)
}

// IsToolObject reports whether m has MCP tool distinguishing keys (name + inputSchema/outputSchema,
// or annotations with MCP hint fields).
func IsToolObject(m *yaml.Node) bool {
	if m == nil || m.Kind != yaml.MappingNode {
		return false
	}
	if mappingValue(m, "name") != nil &&
		(mappingValue(m, "inputSchema") != nil || mappingValue(m, "outputSchema") != nil) {
		return true
	}
	if ann := mappingValue(m, "annotations"); ann != nil && ann.Kind == yaml.MappingNode {
		for _, hint := range []string{"readOnlyHint", "destructiveHint", "idempotentHint", "openWorldHint"} {
			if mappingValue(ann, hint) != nil {
				return true
			}
		}
	}
	return false
}

// ParseManifestNode extracts MCP tools and manifest-level metadata from an already-parsed YAML/JSON
// root node. When explicit is true, a root mapping without a "tools" list (and without A2A "skills")
// is decoded as a single MCP tool object even if optional schema hints are omitted.
func ParseManifestNode(root *yaml.Node, explicit bool, spans SpanResolvers) (*Manifest, error) {
	out := &Manifest{}
	if root == nil {
		return out, nil
	}
	extractOne := func(n *yaml.Node) {
		if n == nil || n.Kind != yaml.MappingNode {
			return
		}
		tool := DecodeTool(n)
		if spans.NodeSpan != nil {
			if sp, ok := spans.NodeSpan(n); ok {
				tool.Span = sp
			} else if spans.FullSpan != nil {
				tool.Span = spans.FullSpan()
			}
		}
		if annKey, ann := mappingKeyValue(n, "annotations"); ann != nil && ann.Kind == yaml.MappingNode {
			if spans.KeyValueSpan != nil {
				if sp, ok := spans.KeyValueSpan(annKey, ann); ok {
					tool.Annotations.Span = sp
				} else {
					tool.Annotations.Span = tool.Span
				}
			}
		}
		if spans.OnMetaNode != nil {
			spans.OnMetaNode(mappingValue(n, "_meta"))
		}
		out.Tools = append(out.Tools, tool)
	}

	switch root.Kind {
	case yaml.SequenceNode:
		for _, item := range root.Content {
			if item.Kind == yaml.MappingNode {
				extractOne(item)
			}
		}
	case yaml.MappingNode:
		hasToolList := false
		for _, holder := range []*yaml.Node{root, mappingValue(root, "result")} {
			if holder == nil || holder.Kind != yaml.MappingNode {
				continue
			}
			tools := mappingValue(holder, "tools")
			if tools == nil || tools.Kind != yaml.SequenceNode {
				continue
			}
			hasToolList = true
			if meta := mappingValue(holder, "_meta"); meta != nil && meta.Kind == yaml.MappingNode {
				if spans.OnMetaNode != nil {
					spans.OnMetaNode(meta)
				}
				var decoded map[string]any
				if err := meta.Decode(&decoded); err == nil && len(decoded) > 0 {
					if out.Meta == nil {
						out.Meta = decoded
					} else {
						for k, v := range decoded {
							out.Meta[k] = v
						}
					}
				}
			}
			for _, t := range tools.Content {
				extractOne(t)
			}
		}
		if !hasToolList && mappingValue(root, "skills") == nil && (explicit || IsToolObject(root)) {
			extractOne(root)
		}
	}
	return out, nil
}

// DecodeTool decodes an MCP tool mapping node with MCP 2025-11-25 specification defaults applied.
// Fields with mismatched types are left at their zero value (or specification default) rather than
// failing the whole document.
func DecodeTool(n *yaml.Node) Tool {
	var raw rawTool
	_ = decodeLenient(n, &raw)
	t := Tool{
		Name:         raw.Name,
		Title:        raw.Title,
		Description:  raw.Description,
		InputSchema:  raw.InputSchema,
		OutputSchema: raw.OutputSchema,
		Meta:         raw.Meta,
		Execution:    ToolExecution{TaskSupport: raw.Execution.TaskSupport},
	}
	if t.Execution.TaskSupport == "" {
		t.Execution.TaskSupport = "forbidden"
	}
	ann := raw.Annotations
	if ann == nil {
		ann = &rawAnnotations{}
	}
	t.Annotations = ToolAnnotations{
		Title:      ann.Title,
		ReadOnly:   boolOr(ann.ReadOnlyHint, false),
		Idempotent: boolOr(ann.IdempotentHint, false),
		OpenWorld:  boolOr(ann.OpenWorldHint, true),
	}
	t.Annotations.Destructive = !t.Annotations.ReadOnly && boolOr(ann.DestructiveHint, true)
	return t
}

func boolOr(b *bool, def bool) bool {
	if b == nil {
		return def
	}
	return *b
}

func decodeLenient(n *yaml.Node, v any) error {
	err := n.Decode(v)
	var te *yaml.TypeError
	if errors.As(err, &te) {
		return nil
	}
	return err
}

func mappingValue(m *yaml.Node, key string) *yaml.Node {
	if m == nil || m.Kind != yaml.MappingNode {
		return nil
	}
	for i := 0; i+1 < len(m.Content); i += 2 {
		if m.Content[i].Value == key {
			return m.Content[i+1]
		}
	}
	return nil
}

func mappingKeyValue(m *yaml.Node, key string) (*yaml.Node, *yaml.Node) {
	if m == nil || m.Kind != yaml.MappingNode {
		return nil, nil
	}
	for i := 0; i+1 < len(m.Content); i += 2 {
		if m.Content[i].Value == key {
			return m.Content[i], m.Content[i+1]
		}
	}
	return nil, nil
}
