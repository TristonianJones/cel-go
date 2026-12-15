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

// Package a2a provides strongly-typed Go models, JSON/YAML parsers, and a CEL extension library
// for Agent-to-Agent (A2A) Agent Cards (https://a2a-protocol.org/latest/specification/).
package a2a

import (
	"maps"
	"slices"

	"cel.dev/cel-go/cel"
	"cel.dev/cel-go/ext"
	"go.yaml.in/yaml/v3"
)

// CEL object types exposed by the a2a extension library.
var (
	AgentCardType           = cel.ObjectType("a2a.AgentCard")
	AgentInterfaceType      = cel.ObjectType("a2a.AgentInterface")
	AgentProviderType       = cel.ObjectType("a2a.AgentProvider")
	AgentCapabilitiesType   = cel.ObjectType("a2a.AgentCapabilities")
	AgentExtensionType      = cel.ObjectType("a2a.AgentExtension")
	AgentSkillType          = cel.ObjectType("a2a.AgentSkill")
	SecurityRequirementType = cel.ObjectType("a2a.SecurityRequirement")
)

// AgentCard is an A2A agent card.
type AgentCard struct {
	ext.Annotated        `json:"-" yaml:"-" cel:"-"`
	Name                 string                `json:"name" yaml:"name" cel:"name"`
	Description          string                `json:"description" yaml:"description" cel:"description"`
	Version              string                `json:"version" yaml:"version" cel:"version"`
	SupportedInterfaces  []AgentInterface      `json:"supportedInterfaces,omitempty" yaml:"supportedInterfaces" cel:"supported_interfaces"`
	Provider             AgentProvider         `json:"provider" yaml:"provider" cel:"provider"`
	DocumentationURL     string                `json:"documentationUrl,omitempty" yaml:"documentationUrl" cel:"documentation_url"`
	IconURL              string                `json:"iconUrl,omitempty" yaml:"iconUrl" cel:"icon_url"`
	Capabilities         AgentCapabilities     `json:"capabilities" yaml:"capabilities" cel:"capabilities"`
	SecurityRequirements []SecurityRequirement `json:"securityRequirements,omitempty" yaml:"securityRequirements" cel:"security_requirements"`
	DefaultInputModes    []string              `json:"defaultInputModes,omitempty" yaml:"defaultInputModes" cel:"default_input_modes"`
	DefaultOutputModes   []string              `json:"defaultOutputModes,omitempty" yaml:"defaultOutputModes" cel:"default_output_modes"`
	Skills               []AgentSkill          `json:"skills" yaml:"skills" cel:"skills"`
}

// Clone returns a deep copy of a, or nil when a is nil.
func (a *AgentCard) Clone() *AgentCard {
	if a == nil {
		return nil
	}
	out := *a
	out.SupportedInterfaces = slices.Clone(a.SupportedInterfaces)
	out.SecurityRequirements = cloneRequirements(a.SecurityRequirements)
	out.DefaultInputModes = slices.Clone(a.DefaultInputModes)
	out.DefaultOutputModes = slices.Clone(a.DefaultOutputModes)
	out.Capabilities.Extensions = slices.Clone(a.Capabilities.Extensions)
	for i, e := range out.Capabilities.Extensions {
		out.Capabilities.Extensions[i].Params = maps.Clone(e.Params)
	}
	out.Skills = slices.Clone(a.Skills)
	for i, s := range out.Skills {
		out.Skills[i].Tags = slices.Clone(s.Tags)
		out.Skills[i].Examples = slices.Clone(s.Examples)
		out.Skills[i].InputModes = slices.Clone(s.InputModes)
		out.Skills[i].OutputModes = slices.Clone(s.OutputModes)
		out.Skills[i].SecurityRequirements = cloneRequirements(s.SecurityRequirements)
	}
	return &out
}

// AgentInterface is a protocol binding and URL at which an A2A agent is reachable.
type AgentInterface struct {
	URL             string `json:"url" yaml:"url" cel:"url"`
	ProtocolBinding string `json:"protocolBinding" yaml:"protocolBinding" cel:"protocol_binding"`
	ProtocolVersion string `json:"protocolVersion" yaml:"protocolVersion" cel:"protocol_version"`
	Tenant          string `json:"tenant,omitempty" yaml:"tenant" cel:"tenant"`
}

// AgentProvider identifies the organization that provides an A2A agent.
type AgentProvider struct {
	Organization string `json:"organization" yaml:"organization" cel:"organization"`
	URL          string `json:"url" yaml:"url" cel:"url"`
}

// AgentCapabilities are the optional A2A protocol features an agent supports.
type AgentCapabilities struct {
	Streaming         bool             `json:"streaming,omitempty" yaml:"streaming" cel:"streaming"`
	PushNotifications bool             `json:"pushNotifications,omitempty" yaml:"pushNotifications" cel:"push_notifications"`
	ExtendedAgentCard bool             `json:"extendedAgentCard,omitempty" yaml:"extendedAgentCard" cel:"extended_agent_card"`
	Extensions        []AgentExtension `json:"extensions,omitempty" yaml:"extensions" cel:"extensions"`
}

// AgentExtension declares an A2A protocol extension and its extension-defined parameters.
type AgentExtension struct {
	URI         string         `json:"uri" yaml:"uri" cel:"uri"`
	Description string         `json:"description,omitempty" yaml:"description" cel:"description"`
	Required    bool           `json:"required,omitempty" yaml:"required" cel:"required"`
	Params      map[string]any `json:"params,omitempty" yaml:"params" cel:"params"`
}

// AgentSkill is a capability advertised by an A2A agent.
type AgentSkill struct {
	ID                   string                `json:"id" yaml:"id" cel:"id"`
	Name                 string                `json:"name" yaml:"name" cel:"name"`
	Description          string                `json:"description" yaml:"description" cel:"description"`
	Tags                 []string              `json:"tags" yaml:"tags" cel:"tags"`
	Examples             []string              `json:"examples,omitempty" yaml:"examples" cel:"examples"`
	InputModes           []string              `json:"inputModes,omitempty" yaml:"inputModes" cel:"input_modes"`
	OutputModes          []string              `json:"outputModes,omitempty" yaml:"outputModes" cel:"output_modes"`
	SecurityRequirements []SecurityRequirement `json:"securityRequirements,omitempty" yaml:"securityRequirements" cel:"security_requirements"`
}

// SecurityRequirement maps security scheme names to the scopes they require. All schemes in a
// requirement must be satisfied; any one requirement in a list suffices.
type SecurityRequirement struct {
	Schemes map[string][]string `json:"schemes" cel:"schemes"`
}

// UnmarshalYAML accepts both the A2A JSON binding ({"schemes": {"oauth": {"list": [...]}}}) and
// the OpenAPI-style shorthand ({"oauth": [...]}).
func (r *SecurityRequirement) UnmarshalYAML(n *yaml.Node) error {
	if n.Kind != yaml.MappingNode {
		return &yaml.TypeError{Errors: []string{"security requirement must be a mapping"}}
	}
	schemes := n
	if s := mappingValue(n, "schemes"); s != nil && s.Kind == yaml.MappingNode {
		schemes = s
	}
	r.Schemes = map[string][]string{}
	for i := 0; i+1 < len(schemes.Content); i += 2 {
		k, v := schemes.Content[i], schemes.Content[i+1]
		if l := mappingValue(v, "list"); l != nil {
			v = l
		}
		var scopes []string
		if err := v.Decode(&scopes); err != nil {
			return err
		}
		r.Schemes[k.Value] = scopes
	}
	return nil
}

func cloneRequirements(in []SecurityRequirement) []SecurityRequirement {
	if in == nil {
		return nil
	}
	out := make([]SecurityRequirement, len(in))
	for i, r := range in {
		out[i].Schemes = make(map[string][]string, len(r.Schemes))
		for k, v := range r.Schemes {
			out[i].Schemes[k] = slices.Clone(v)
		}
	}
	return out
}
