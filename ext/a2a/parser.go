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
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"unicode/utf8"

	"go.yaml.in/yaml/v3"
)

// MaxParseBytes bounds raw A2A Agent Card input accepted by ParseAgentCard.
const MaxParseBytes = 10 * 1024 * 1024

// ParseAgentCard parses a JSON or YAML A2A Agent Card document.
func ParseAgentCard(raw string) (*AgentCard, error) {
	if len(raw) > MaxParseBytes {
		return nil, fmt.Errorf("a2a parse error: input exceeds maximum allowed limit of %d bytes", MaxParseBytes)
	}
	if !utf8.ValidString(raw) {
		return nil, errors.New("a2a parse error: input is not valid UTF-8")
	}
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return nil, errors.New("a2a parse error: document is not a valid Agent Card")
	}
	if (strings.HasPrefix(trimmed, "{") || strings.HasPrefix(trimmed, "[")) && !json.Valid([]byte(trimmed)) {
		var check yaml.Node
		if err := yaml.Unmarshal([]byte(raw), &check); err != nil {
			return nil, fmt.Errorf("a2a parse error: %w", err)
		}
	}
	var doc yaml.Node
	if err := yaml.Unmarshal([]byte(raw), &doc); err != nil {
		return nil, fmt.Errorf("a2a parse error: %w", err)
	}
	if len(doc.Content) == 0 {
		return nil, errors.New("a2a parse error: document is not a valid Agent Card")
	}
	root := doc.Content[0]
	if !IsAgentCardNode(root) {
		return nil, errors.New("a2a parse error: document is not a valid Agent Card")
	}
	return DecodeAgentCard(root)
}

// IsAgentCardNode reports whether n can represent an A2A Agent Card object (a YAML/JSON mapping).
func IsAgentCardNode(n *yaml.Node) bool {
	return n != nil && n.Kind == yaml.MappingNode
}

// IsAgentCardMapping reports whether m has A2A Agent Card distinguishing keys (a skills sequence
// accompanied by name, url, supportedInterfaces, capabilities, defaultInputModes, or provider).
func IsAgentCardMapping(m *yaml.Node) bool {
	if m == nil || m.Kind != yaml.MappingNode {
		return false
	}
	if skills := mappingValue(m, "skills"); skills != nil && skills.Kind == yaml.SequenceNode {
		if mappingValue(m, "name") != nil || mappingValue(m, "url") != nil ||
			mappingValue(m, "supportedInterfaces") != nil || mappingValue(m, "capabilities") != nil ||
			mappingValue(m, "defaultInputModes") != nil || mappingValue(m, "provider") != nil {
			return true
		}
	}
	return false
}

// DecodeAgentCard decodes an A2A Agent Card from an already-parsed YAML/JSON mapping node.
// Per-field type mismatches are tolerated and left at their zero value rather than failing the
// whole document.
func DecodeAgentCard(n *yaml.Node) (*AgentCard, error) {
	if !IsAgentCardNode(n) {
		return nil, errors.New("a2a parse error: document is not a valid Agent Card")
	}
	var card AgentCard
	if err := decodeLenient(n, &card); err != nil {
		return nil, fmt.Errorf("invalid Agent Card: %w", err)
	}
	return &card, nil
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
