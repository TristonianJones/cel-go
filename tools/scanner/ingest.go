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

package main

import (
	"path/filepath"
	"strings"

	"cel.dev/cel-go/ext"
	"cel.dev/cel-go/ext/a2a"
	"cel.dev/cel-go/ext/classify"
	"cel.dev/cel-go/ext/mcp"
	"go.yaml.in/yaml/v3"
)

// document is an ingested input file: the content classifiers scan, plus the typed views that
// policies evaluate. Ingestion is the scanner's job rather than the classify library's: it
// decides how files of unknown format are read and which metadata conventions apply.
type document struct {
	// content is the classifiable text with its sections, links, images, and code blocks. Its
	// spans are relative to content.Body, which is the input after any frontmatter block.
	content *ext.Content
	// structured reports whether the input was parsed as JSON or YAML.
	structured bool
	// skill is the parsed Markdown, or nil for structured input.
	skill *ext.MarkdownContent
	// tools and agentCard are the MCP tools and A2A agent card the input describes, if any.
	tools     []classify.Tool
	agentCard *classify.AgentCard
	// labels are the labels the document declares: the metadata, labels, and tags entries of
	// its frontmatter or structured root, and the entries of MCP _meta objects.
	labels map[string]any
}

// parseDocument reads raw as a structured JSON or YAML document (by file extension, or when its
// content is unambiguously structured and it has no frontmatter) or else as Markdown. Invalid
// UTF-8, oversized input, and malformed frontmatter, JSON, or YAML are errors so that callers
// fail closed.
func parseDocument(source, raw string) (*document, error) {
	format, structured := structuredFormat(source, raw)
	if !structured {
		md, err := ext.ParseMarkdown(raw)
		if err != nil {
			return nil, err
		}
		md.Source = source
		return &document{content: &md.Content, skill: md, labels: documentLabels(md.Frontmatter)}, nil
	}
	sc, err := ext.ExtractStructured(raw, ext.StructuredAs(format))
	if err != nil {
		return nil, err
	}
	sc.Source = source
	d := &document{content: &sc.Content, structured: true, labels: map[string]any{}}
	if sc.Root == nil {
		return d, nil
	}
	if sc.Root.Kind == yaml.MappingNode {
		var m map[string]any
		if err := sc.Root.Decode(&m); err == nil {
			mergeLabels(d.labels, documentLabels(m))
		}
	}
	manifest, err := mcp.ParseManifestNode(sc.Root, false, mcp.SpanResolvers{
		NodeSpan:     sc.NodeSpan,
		KeyValueSpan: sc.KeyValueSpan,
		FullSpan:     sc.FullSpan,
		OnMetaNode: func(meta *yaml.Node) {
			var m map[string]any
			if meta != nil && meta.Kind == yaml.MappingNode && meta.Decode(&m) == nil {
				mergeLabels(d.labels, metaLabels(m))
			}
		},
	})
	if err != nil {
		return nil, err
	}
	d.tools = manifest.Tools
	if sc.Root.Kind == yaml.MappingNode && a2a.IsAgentCardMapping(sc.Root) {
		if d.agentCard, err = a2a.DecodeAgentCard(sc.Root); err != nil {
			return nil, err
		}
	}
	return d, nil
}

// structuredFormat reports whether raw should be parsed as a structured document, and as which
// syntax.
func structuredFormat(source, raw string) (ext.StructuredFormat, bool) {
	switch strings.ToLower(filepath.Ext(strings.TrimSpace(source))) {
	case ".json":
		return ext.StructuredJSON, true
	case ".yaml", ".yml":
		return ext.StructuredYAML, true
	}
	if front, _ := ext.SplitFrontmatter(raw); front != "" {
		return ext.StructuredAuto, false
	}
	return ext.DetectStructuredFormat(raw, mcp.IsMapping, a2a.IsAgentCardMapping)
}

// documentLabels returns the labels declared by frontmatter or a structured root: the entries of
// its metadata and labels maps (labels win on conflict), then its value-less tags.
func documentLabels(m map[string]any) map[string]any {
	out := map[string]any{}
	for _, key := range []string{"metadata", "labels"} {
		if entries, ok := m[key].(map[string]any); ok {
			for k, v := range entries {
				setLabel(out, k, v)
			}
		}
	}
	for _, t := range tagList(m["tags"]) {
		setLabel(out, t, "")
	}
	return out
}

// metaLabels returns the labels declared by an MCP _meta object: every entry except tags is a
// key-value label, and tags contributes value-less labels.
func metaLabels(meta map[string]any) map[string]any {
	out := map[string]any{}
	for k, v := range meta {
		if k != "tags" {
			setLabel(out, k, v)
		}
	}
	for _, t := range tagList(meta["tags"]) {
		setLabel(out, t, "")
	}
	return out
}

func mergeLabels(dst, src map[string]any) {
	for k, v := range src {
		setLabel(dst, k, v)
	}
}

// setLabel records key=value in dst, except that a value-less label never overwrites a value.
func setLabel(dst map[string]any, key string, value any) {
	key = strings.TrimSpace(key)
	if key == "" {
		return
	}
	if _, found := dst[key]; found && value == "" {
		return
	}
	dst[key] = value
}

// tagList reads tags written as a list or as a comma- or space-separated string.
func tagList(raw any) []string {
	switch v := raw.(type) {
	case string:
		return strings.FieldsFunc(v, func(r rune) bool { return r == ',' || r == ' ' || r == '\t' || r == '\n' })
	case []any:
		out := make([]string, 0, len(v))
		for _, e := range v {
			if s, ok := e.(string); ok {
				out = append(out, s)
			}
		}
		return out
	}
	return nil
}
