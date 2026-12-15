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
	"slices"
	"testing"

	"cel.dev/cel-go/cel"
	"cel.dev/cel-go/common/types"
)

const sampleCardJSON = `{
  "name": "hr-assistant",
  "description": "HR assistant",
  "version": "1.0.0",
  "provider": {"organization": "CEL Foundation", "url": "https://cel.dev"},
  "supportedInterfaces": [
    {"url": "https://agents.cel.dev/hr", "protocolBinding": "JSONRPC", "protocolVersion": "0.3"}
  ],
  "capabilities": {
    "streaming": true,
    "extendedAgentCard": true,
    "extensions": [
      {"uri": "https://cel.dev/ext/governance/v1", "required": true, "params": {"classification": "confidential"}}
    ]
  },
  "securityRequirements": [
    {"schemes": {"corp_sso": {"list": ["hr:read"]}}},
    {"api_key": ["basic"]}
  ],
  "defaultInputModes": ["text/plain"],
  "defaultOutputModes": ["text/plain"],
  "skills": [
    {"id": "comp-review", "name": "Compensation Review", "description": "Reviews pay.", "tags": ["confidential", "hr"]}
  ]
}`

func TestParseAgentCardAndClone(t *testing.T) {
	card, err := ParseAgentCard(sampleCardJSON)
	if err != nil {
		t.Fatalf("ParseAgentCard() failed: %v", err)
	}
	if card.Name != "hr-assistant" || card.Provider.Organization != "CEL Foundation" ||
		!card.Capabilities.Streaming || !card.Capabilities.ExtendedAgentCard ||
		len(card.Skills) != 1 || !slices.Equal(card.Skills[0].Tags, []string{"confidential", "hr"}) {
		t.Fatalf("unexpected card: %+v", card)
	}
	if len(card.SecurityRequirements) != 2 ||
		!slices.Equal(card.SecurityRequirements[0].Schemes["corp_sso"], []string{"hr:read"}) ||
		!slices.Equal(card.SecurityRequirements[1].Schemes["api_key"], []string{"basic"}) {
		t.Fatalf("unexpected security requirements: %+v", card.SecurityRequirements)
	}

	cp := card.Clone()
	cp.Skills[0].Tags[0] = "mutated"
	cp.Capabilities.Extensions[0].Params["classification"] = "public"
	cp.SecurityRequirements[0].Schemes["corp_sso"][0] = "hr:write"
	if card.Skills[0].Tags[0] != "confidential" ||
		card.Capabilities.Extensions[0].Params["classification"] != "confidential" ||
		card.SecurityRequirements[0].Schemes["corp_sso"][0] != "hr:read" {
		t.Error("Clone() aliased mutable nested state")
	}
}

func TestParseAgentCardErrors(t *testing.T) {
	for name, raw := range map[string]string{
		"invalid utf8": "\xff",
		"empty":        "   ",
		"null":         "null",
		"scalar":       `"just a string"`,
		"sequence":     `[{"name": "not a card"}]`,
		"malformed":    "{bad json",
	} {
		t.Run(name, func(t *testing.T) {
			if _, err := ParseAgentCard(raw); err == nil {
				t.Errorf("ParseAgentCard(%q) succeeded, want error", raw)
			}
		})
	}
}

func TestLibrary(t *testing.T) {
	env, err := cel.NewEnv(
		cel.Variable("card", AgentCardType),
		Library(),
	)
	if err != nil {
		t.Fatalf("cel.NewEnv() failed: %v", err)
	}

	// Misspelled fields fail at compile time.
	for _, bad := range []string{
		`card.capabilities.extended_card`,
		`card.nonexistent`,
	} {
		if _, iss := env.Compile(bad); iss.Err() == nil {
			t.Errorf("Compile(%q) succeeded, want compile-time field error", bad)
		}
	}

	card, err := ParseAgentCard(sampleCardJSON)
	if err != nil {
		t.Fatalf("ParseAgentCard() failed: %v", err)
	}

	exprs := []string{
		`type(card) == a2a.AgentCard`,
		`card.name == 'hr-assistant' && card.capabilities.extended_agent_card`,
		`card.provider.organization == 'CEL Foundation' && card.supported_interfaces[0].protocol_binding == 'JSONRPC'`,
		`card.capabilities.extensions.exists(e, e.uri == 'https://cel.dev/ext/governance/v1' && e.params.classification == 'confidential')`,
		`card.security_requirements.exists(r, 'hr:read' in r.schemes['corp_sso'])`,
		`card.skills.exists(s, s.id == 'comp-review' && 'confidential' in s.tags)`,
	}
	for _, expr := range exprs {
		t.Run(expr, func(t *testing.T) {
			ast, iss := env.Compile(expr)
			if iss.Err() != nil {
				t.Fatalf("Compile() failed: %v", iss.Err())
			}
			est, err := env.EstimateCost(ast, nil)
			if err != nil || est.Max == 0 {
				t.Fatalf("EstimateCost() = %v, %v", est, err)
			}
			prg, err := env.Program(ast)
			if err != nil {
				t.Fatalf("Program() failed: %v", err)
			}
			out, _, err := prg.Eval(map[string]any{"card": *card})
			if err != nil {
				t.Fatalf("Eval() failed: %v", err)
			}
			if out != types.True {
				t.Errorf("Eval() = %v, want true", out)
			}
		})
	}
}
