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

// Package detect provides deterministic classifiers for ext/classify.
package detect

import (
	"context"
	"regexp"
	"slices"
	"strings"
	"unicode/utf8"

	"cel.dev/cel-go/ext/classify"
)

var secretsCovers = func() []classify.TagKey {
	k, err := classify.DefaultDictionary().Tag("privacy", "secret-key")
	if err != nil {
		panic(err)
	}
	return []classify.TagKey{k}
}()

// secretPattern is a credential shape. When group > 0, only that submatch (the secret value) is
// flagged; otherwise the whole match is. Generic patterns skip obvious placeholders.
type secretPattern struct {
	name       string
	re         *regexp.Regexp
	group      int
	confidence float64
	generic    bool
}

// secretPatterns are ordered from most to least specific; an earlier match claims its range so a
// later, more generic pattern does not report the same secret twice. All patterns are RE2.
var secretPatterns = []secretPattern{
	{"pem-private-key", regexp.MustCompile(`-----BEGIN (?:[A-Z0-9]+ )*PRIVATE KEY-----(?s:.*?)(?:-----END (?:[A-Z0-9]+ )*PRIVATE KEY-----|$)`), 0, 0.99, false},
	{"google-api-key", regexp.MustCompile(`\bAIza[0-9A-Za-z_\-]{35}`), 0, 0.95, false},
	{"aws-access-key-id", regexp.MustCompile(`\b(?:AKIA|ASIA)[0-9A-Z]{16}\b`), 0, 0.95, false},
	{"github-token", regexp.MustCompile(`\bgh[pousr]_[0-9A-Za-z]{36,}\b`), 0, 0.95, false},
	{"slack-token", regexp.MustCompile(`\bxox[abprs]-[0-9A-Za-z-]{10,}`), 0, 0.9, false},
	{"google-oauth-token", regexp.MustCompile(`\bya29\.[0-9A-Za-z_\-]{20,}`), 0, 0.9, false},
	{"jwt", regexp.MustCompile(`\beyJ[0-9A-Za-z_-]{8,}\.eyJ[0-9A-Za-z_-]{8,}\.[0-9A-Za-z_-]{8,}`), 0, 0.85, false},
	{"url-credentials", regexp.MustCompile(`(?i)\b[a-z][a-z0-9+.-]*://[^/\s:@]+:([^/\s@]{3,})@`), 1, 0.9, true},
	{"bearer-token", regexp.MustCompile(`(?i)\bbearer\s+([A-Za-z0-9._~+/=-]{8,})`), 1, 0.9, true},
	{"credential-assignment", regexp.MustCompile(`(?i)\b(?:x-goog-)?(?:api[_-]?key|access[_-]?token|refresh[_-]?token|auth[_-]?token|client[_-]?secret|secret[_-]?key|token|secret|password|passwd|pwd)["']?\s*[:=]\s*["']?([^\s"'&,;<>]{4,})`), 1, 0.85, true},
}

var credentialKeyRE = regexp.MustCompile(`(?i)^(?:x-goog-)?(?:api[_-]?key|access[_-]?token|refresh[_-]?token|auth[_-]?token|client[_-]?secret|secret[_-]?key|token|secret|password|passwd|pwd)$`)

// placeholderWords mark values that are documentation rather than live credentials when they
// appear anywhere in the value; placeholderValues only when they are the entire value.
var (
	placeholderWords  = []string{"example", "changeme", "redacted", "placeholder", "dummy", "your", "xxxx", "..."}
	placeholderValues = []string{"none", "null", "nil", "true", "false", "empty", "required", "string"}
)

// Secrets is a deterministic classifier that flags credentials (private keys, API keys, tokens,
// passwords) as privacy:secret-key. Findings cover only the secret value where it can be
// isolated, and explanations name the pattern but never include the matched text. The zero
// value is ready to use and safe for concurrent use.
type Secrets struct{}

// Name implements classify.Classifier.
func (Secrets) Name() string { return "secrets" }

// Covers implements classify.Classifier.
func (Secrets) Covers() []classify.TagKey { return slices.Clone(secretsCovers) }

// Classify implements classify.Classifier.
func (Secrets) Classify(_ context.Context, ch classify.Chunk) ([]classify.Finding, error) {
	var out []classify.Finding
	claimed := make([]bool, len(ch.Text))
	for _, p := range secretPatterns {
		for _, m := range p.re.FindAllStringSubmatchIndex(ch.Text, -1) {
			start, stop := m[2*p.group], m[2*p.group+1]
			if p.generic && isPlaceholder(ch.Text[start:stop]) || slices.Contains(claimed[m[0]:m[1]], true) {
				continue
			}
			for i := m[0]; i < m[1]; i++ {
				claimed[i] = true
			}
			out = append(out, classify.Finding{
				Category:    "privacy",
				Tag:         "secret-key",
				Confidence:  p.confidence,
				Span:        classify.Span{StartByte: int64(start), StopByte: int64(stop)},
				Explanation: "matched " + p.name + " pattern",
			})
		}
	}
	if len(out) == 0 && ch.SectionID != "" && isCredentialSectionKey(ch.SectionID) {
		val := strings.TrimSpace(ch.Text)
		if len(val) >= 4 && !strings.ContainsAny(val, " \t\r\n") && !isPlaceholder(val) {
			start := strings.Index(ch.Text, val)
			out = append(out, classify.Finding{
				Category:    "privacy",
				Tag:         "secret-key",
				Confidence:  0.85,
				Span:        classify.Span{StartByte: int64(start), StopByte: int64(start + len(val))},
				Explanation: "matched credential-assignment pattern",
			})
		}
	}
	return out, nil
}

func isCredentialSectionKey(sectionID string) bool {
	if i := strings.LastIndexByte(sectionID, '.'); i >= 0 {
		sectionID = sectionID[i+1:]
	}
	return credentialKeyRE.MatchString(sectionID)
}

// isPlaceholder reports whether a generic match is a template variable, masked value, or
// documentation stand-in rather than a credential.
func isPlaceholder(v string) bool {
	if v == "" {
		return true
	}
	first, _ := utf8.DecodeRuneInString(v)
	if strings.ContainsAny(v, "${}<>*%") || strings.Trim(v, string(first)) == "" {
		return true
	}
	lower := strings.ToLower(v)
	return slices.Contains(placeholderValues, lower) ||
		slices.ContainsFunc(placeholderWords, func(w string) bool {
			return strings.Contains(lower, w)
		})
}
