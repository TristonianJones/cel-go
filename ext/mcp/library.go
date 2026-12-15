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
	"cel.dev/cel-go/cel"
	"cel.dev/cel-go/common/types"
	"cel.dev/cel-go/ext"
)

const libraryName = "cel.lib.ext.mcp"

// Option configures the MCP CEL extension library.
type Option func(*mcpLib) *mcpLib

// Version sets the library version for environment serialization.
func Version(version uint32) Option {
	return func(l *mcpLib) *mcpLib {
		l.version = version
		return l
	}
}

// Library returns a cel.EnvOption that registers the mcp.Tool, mcp.ToolAnnotations, and
// mcp.ToolExecution types (composing ext.ContentTypes() for content.TextSpan).
func Library(opts ...Option) cel.EnvOption {
	l := &mcpLib{version: ^uint32(0)}
	for _, opt := range opts {
		if opt != nil {
			l = opt(l)
		}
	}
	return cel.Lib(l)
}

type mcpLib struct {
	version uint32
}

func (*mcpLib) LibraryName() string {
	return libraryName
}

func (l *mcpLib) LibraryVersion() uint32 {
	return l.version
}

func (*mcpLib) CompileOptions() []cel.EnvOption {
	return []cel.EnvOption{
		func(env *cel.Env) (*cel.Env, error) {
			if !env.HasLibrary("cel.lib.ext.content") {
				var err error
				if env, err = ext.ContentTypes()(env); err != nil {
					return nil, err
				}
			}
			p, a, err := types.ComposeTypes(env.CELTypeProvider(), env.CELTypeAdapter(),
				types.ParseStructTags(true),
				types.NativeTypeFor[Tool](types.NativeTypeAlias("mcp.Tool"), types.ParseStructTags(true)),
				types.NativeTypeFor[ToolAnnotations](types.NativeTypeAlias("mcp.ToolAnnotations"), types.ParseStructTags(true)),
				types.NativeTypeFor[ToolExecution](types.NativeTypeAlias("mcp.ToolExecution"), types.ParseStructTags(true)),
			)
			if err != nil {
				return nil, err
			}
			if env, err = cel.CustomTypeProvider(p)(env); err != nil {
				return nil, err
			}
			return cel.CustomTypeAdapter(a)(env)
		},
	}
}

func (*mcpLib) ProgramOptions() []cel.ProgramOption {
	return nil
}
