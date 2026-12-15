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

package a2a

import (
	"cel.dev/cel-go/cel"
	"cel.dev/cel-go/common/types"
)

const libraryName = "cel.lib.ext.a2a"

// Option configures the A2A CEL extension library.
type Option func(*a2aLib) *a2aLib

// Version sets the library version for environment serialization.
func Version(version uint32) Option {
	return func(l *a2aLib) *a2aLib {
		l.version = version
		return l
	}
}

// Library returns a cel.EnvOption that registers the a2a.AgentCard and supporting A2A object types.
func Library(opts ...Option) cel.EnvOption {
	l := &a2aLib{version: ^uint32(0)}
	for _, opt := range opts {
		if opt != nil {
			l = opt(l)
		}
	}
	return cel.Lib(l)
}

type a2aLib struct {
	version uint32
}

func (*a2aLib) LibraryName() string {
	return libraryName
}

func (l *a2aLib) LibraryVersion() uint32 {
	return l.version
}

func (*a2aLib) CompileOptions() []cel.EnvOption {
	return []cel.EnvOption{
		func(env *cel.Env) (*cel.Env, error) {
			p, a, err := types.ComposeTypes(env.CELTypeProvider(), env.CELTypeAdapter(),
				types.ParseStructTags(true),
				types.NativeTypeFor[AgentCard](types.NativeTypeAlias("a2a.AgentCard"), types.ParseStructTags(true)),
				types.NativeTypeFor[AgentInterface](types.NativeTypeAlias("a2a.AgentInterface"), types.ParseStructTags(true)),
				types.NativeTypeFor[AgentProvider](types.NativeTypeAlias("a2a.AgentProvider"), types.ParseStructTags(true)),
				types.NativeTypeFor[AgentCapabilities](types.NativeTypeAlias("a2a.AgentCapabilities"), types.ParseStructTags(true)),
				types.NativeTypeFor[AgentExtension](types.NativeTypeAlias("a2a.AgentExtension"), types.ParseStructTags(true)),
				types.NativeTypeFor[AgentSkill](types.NativeTypeAlias("a2a.AgentSkill"), types.ParseStructTags(true)),
				types.NativeTypeFor[SecurityRequirement](types.NativeTypeAlias("a2a.SecurityRequirement"), types.ParseStructTags(true)),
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

func (*a2aLib) ProgramOptions() []cel.ProgramOption {
	return nil
}
