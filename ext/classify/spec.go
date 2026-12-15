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
	"cel.dev/cel-go/ext"
	"cel.dev/cel-go/ext/a2a"
	"cel.dev/cel-go/ext/mcp"
)

// This file exposes strongly-typed views of documents and targets governed by open specifications.
// Protocol models for MCP and A2A live in their dedicated cel.dev/cel-go/ext/mcp and
// cel.dev/cel-go/ext/a2a submodules and are re-exported here as type aliases for convenience.
//
//   - Tool (mcp.Tool):           MCP Tool, schema 2025-11-25 (cel.dev/cel-go/ext/mcp)
//   - AgentCard (a2a.AgentCard): A2A AgentCard (cel.dev/cel-go/ext/a2a)
//   - Command (os.Command):      OS command invocation target
//   - Request (api.Request):     API / HTTP request target

// MCP tool types re-exported from cel.dev/cel-go/ext/mcp.
type (
	Tool            = mcp.Tool
	ToolAnnotations = mcp.ToolAnnotations
	ToolExecution   = mcp.ToolExecution
)

// A2A Agent Card types re-exported from cel.dev/cel-go/ext/a2a.
type (
	AgentCard           = a2a.AgentCard
	AgentInterface      = a2a.AgentInterface
	AgentProvider       = a2a.AgentProvider
	AgentCapabilities   = a2a.AgentCapabilities
	AgentExtension      = a2a.AgentExtension
	AgentSkill          = a2a.AgentSkill
	SecurityRequirement = a2a.SecurityRequirement
)

// Command represents an OS command invocation target (exposed as os.Command in CEL). Attach
// classification state with cmd.Annotate(classify.Signals.Value(...), classify.Labels.Value(...)).
type Command struct {
	ext.Annotated `json:"-" yaml:"-" cel:"-"`
	Name          string            `json:"name" yaml:"name" cel:"name"`
	Args          []string          `json:"args,omitempty" yaml:"args" cel:"args"`
	Env           map[string]string `json:"env,omitempty" yaml:"env" cel:"env"`
	Dir           string            `json:"dir,omitempty" yaml:"dir" cel:"dir"`
}

// Request represents an API / HTTP request target (exposed as api.Request in CEL). Attach
// classification state with req.Annotate(classify.Signals.Value(...), classify.Labels.Value(...)).
type Request struct {
	ext.Annotated `json:"-" yaml:"-" cel:"-"`
	Method        string            `json:"method" yaml:"method" cel:"method"`
	URL           string            `json:"url" yaml:"url" cel:"url"`
	Headers       map[string]string `json:"headers,omitempty" yaml:"headers" cel:"headers"`
	Body          string            `json:"body,omitempty" yaml:"body" cel:"body"`
	Params        map[string]any    `json:"params,omitempty" yaml:"params" cel:"params"`
}
