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
	"testing"

	"cel.dev/cel-go/cel"
	"cel.dev/cel-go/common/types"
)

func TestParseManifestAndDefaults(t *testing.T) {
	raw := `{
  "result": {
    "_meta": {"env": "prod"},
    "tools": [
      {
        "name": "query_db",
        "description": "Runs a read-only SQL query.",
        "inputSchema": {"type": "object"},
        "annotations": {"readOnlyHint": true, "destructiveHint": true}
      },
      {
        "name": "exec_cmd",
        "inputSchema": {"type": "object"},
        "execution": {"taskSupport": "required"}
      }
    ]
  }
}`
	m, err := ParseManifest(raw)
	if err != nil {
		t.Fatalf("ParseManifest() failed: %v", err)
	}
	if m.Meta["env"] != "prod" {
		t.Errorf("Meta = %v, want env=prod", m.Meta)
	}
	if len(m.Tools) != 2 {
		t.Fatalf("len(Tools) = %d, want 2", len(m.Tools))
	}
	q := m.Tools[0]
	if !q.Annotations.ReadOnly || q.Annotations.Destructive || !q.Annotations.OpenWorld || q.Execution.TaskSupport != "forbidden" {
		t.Errorf("read-only tool defaults wrong: %+v", q)
	}
	ex := m.Tools[1]
	if ex.Annotations.ReadOnly || !ex.Annotations.Destructive || !ex.Annotations.OpenWorld || ex.Execution.TaskSupport != "required" {
		t.Errorf("unannotated tool defaults wrong: %+v", ex)
	}
	cp := q.Clone()
	cp.InputSchema["mutated"] = true
	if _, ok := q.InputSchema["mutated"]; ok {
		t.Error("Clone() aliased InputSchema")
	}
}

func TestParseToolsErrors(t *testing.T) {
	for name, raw := range map[string]string{
		"invalid utf8": "\xff",
		"scalar":       `"just a string"`,
		"malformed":    "{bad json",
	} {
		t.Run(name, func(t *testing.T) {
			if _, err := ParseTools(raw); err == nil {
				t.Errorf("ParseTools(%q) succeeded, want error", raw)
			}
		})
	}
}

func TestLibrary(t *testing.T) {
	env, err := cel.NewEnv(
		cel.Variable("tool", ToolType),
		Library(),
	)
	if err != nil {
		t.Fatalf("cel.NewEnv() failed: %v", err)
	}

	// Misspelled fields fail at compile time.
	for _, bad := range []string{
		`tool.annotations.open_wrld`,
		`tool.nonexistent`,
	} {
		if _, iss := env.Compile(bad); iss.Err() == nil {
			t.Errorf("Compile(%q) succeeded, want compile-time field error", bad)
		}
	}

	parsed, err := ParseTools(`{"tools":[{"name":"ping","inputSchema":{"type":"object"}}]}`)
	if err != nil || len(parsed) != 1 {
		t.Fatalf("ParseTools() = %v, %v", parsed, err)
	}
	tool := Tool{
		Name:        "delete_file",
		Annotations: ToolAnnotations{ReadOnly: false, Destructive: true, OpenWorld: true},
		Execution:   ToolExecution{TaskSupport: "forbidden"},
		Meta:        map[string]any{"tier": "restricted"},
		Span:        Span{Start: 0, Stop: 10, StartByte: 0, StopByte: 10, Line: 1, Column: 1},
	}
	exprs := []string{
		`type(tool) == mcp.Tool && type(tool.span) == content.TextSpan`,
		`tool.name == 'delete_file' && tool.annotations.destructive && !tool.annotations.read_only`,
		`tool.execution.task_support == 'forbidden' && tool.meta['tier'] == 'restricted' && tool.span.line == 1`,
	}
	for _, expr := range exprs {
		t.Run(expr, func(t *testing.T) {
			ast, iss := env.Compile(expr)
			if iss.Err() != nil {
				t.Fatalf("Compile() failed: %v", iss.Err())
			}
			prg, err := env.Program(ast)
			if err != nil {
				t.Fatalf("Program() failed: %v", err)
			}
			out, _, err := prg.Eval(map[string]any{"tool": tool})
			if err != nil {
				t.Fatalf("Eval() failed: %v", err)
			}
			if out != types.True {
				t.Errorf("Eval() = %v, want true", out)
			}
		})
	}
}
