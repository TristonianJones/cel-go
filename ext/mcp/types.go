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

// Package mcp provides strongly-typed Go models, JSON/YAML parsers, and a CEL extension library
// for Model Context Protocol (MCP) tool definitions (schema 2025-11-25).
package mcp

import (
	"maps"

	"cel.dev/cel-go/cel"
	"cel.dev/cel-go/ext"
)

// CEL object types exposed by the mcp extension library.
var (
	ToolType            = cel.ObjectType("mcp.Tool")
	ToolAnnotationsType = cel.ObjectType("mcp.ToolAnnotations")
	ToolExecutionType   = cel.ObjectType("mcp.ToolExecution")
	SpanType            = ext.TextSpanType
)

// Span is a half-open interval [Start, Stop) within a source document, aliased to ext.TextSpan.
type Span = ext.TextSpan

// Tool is an MCP tool definition (MCP specification 2025-11-25).
type Tool struct {
	ext.Annotated `json:"-" cel:"-"`
	Name          string          `json:"name" cel:"name"`
	Title         string          `json:"title,omitempty" cel:"title"`
	Description   string          `json:"description,omitempty" cel:"description"`
	InputSchema   map[string]any  `json:"inputSchema,omitempty" cel:"input_schema"`
	OutputSchema  map[string]any  `json:"outputSchema,omitempty" cel:"output_schema"`
	Annotations   ToolAnnotations `json:"annotations" cel:"annotations"`
	Execution     ToolExecution   `json:"execution" cel:"execution"`
	Meta          map[string]any  `json:"_meta,omitempty" cel:"meta"`
	Span          Span            `json:"span" cel:"span"`
}

// Clone returns a copy of t with cloned top-level schema and metadata maps.
func (t Tool) Clone() Tool {
	t.InputSchema = maps.Clone(t.InputSchema)
	t.OutputSchema = maps.Clone(t.OutputSchema)
	t.Meta = maps.Clone(t.Meta)
	return t
}

// ToolAnnotations are the MCP behavioral hints for a tool with the specification defaults
// applied: a tool without annotations is assumed to be non-read-only, destructive,
// non-idempotent, and open-world. Destructive and Idempotent are only meaningful when ReadOnly
// is false, so Destructive is always false for a read-only tool. Span covers the annotations
// object and is zero when the tool declares no annotations.
type ToolAnnotations struct {
	Title       string `json:"title,omitempty" cel:"title"`
	ReadOnly    bool   `json:"readOnlyHint" cel:"read_only"`
	Destructive bool   `json:"destructiveHint" cel:"destructive"`
	Idempotent  bool   `json:"idempotentHint" cel:"idempotent"`
	OpenWorld   bool   `json:"openWorldHint" cel:"open_world"`
	Span        Span   `json:"span" cel:"span"`
}

// ToolExecution describes MCP tool execution properties. TaskSupport is "forbidden",
// "optional", or "required", and is "forbidden" when unspecified.
type ToolExecution struct {
	TaskSupport string `json:"taskSupport,omitempty" cel:"task_support"`
}

// Manifest is a parsed MCP tool manifest (a single tool object, a {"tools": [...]} manifest,
// a JSON-RPC tools/list response, or a sequence of tool objects).
type Manifest struct {
	Tools []Tool
	Meta  map[string]any
}
