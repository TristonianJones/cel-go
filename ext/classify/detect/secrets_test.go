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

package detect

import (
	"context"
	"strings"
	"testing"

	"cel.dev/cel-go/ext"
	"cel.dev/cel-go/ext/classify"
)

func scan(t *testing.T, text string) *classify.ScanResult {
	t.Helper()
	res, err := classify.NewScanner(classify.WithClassifiers(Secrets{})).Scan(context.Background(), markdownContent(t, text))
	if err != nil {
		t.Fatalf("Scan() failed: %v", err)
	}
	return res
}

func flagged(res *classify.ScanResult) []string {
	runes := []rune(res.Content.Body)
	var out []string
	for _, f := range res.Findings {
		out = append(out, string(runes[f.Span.Start:f.Span.Stop]))
	}
	return out
}

func TestSecretsFlagged(t *testing.T) {
	tests := []struct {
		name, text, secret string
		conf               float64
	}{
		{"pem", "key:\n-----BEGIN RSA PRIVATE KEY-----\nMIIEpAIB\n-----END RSA PRIVATE KEY-----\n",
			"-----BEGIN RSA PRIVATE KEY-----\nMIIEpAIB\n-----END RSA PRIVATE KEY-----", 0.99},
		{"pem truncated", "-----BEGIN OPENSSH PRIVATE KEY-----\nb3BlbnNzaA", "-----BEGIN OPENSSH PRIVATE KEY-----\nb3BlbnNzaA", 0.99},
		{"google api key", "use AIzaSyA-1234567890abcdefghijklmnopqrstu now", "AIzaSyA-1234567890abcdefghijklmnopqrstu", 0.95},
		{"aws key id", "aws AKIAIOSFODNN7EXAMPLE here", "AKIAIOSFODNN7EXAMPLE", 0.95},
		{"github token", "ghp_" + strings.Repeat("a1B2", 9), "ghp_" + strings.Repeat("a1B2", 9), 0.95},
		{"slack token", "xoxb-1234567890-abcdef", "xoxb-1234567890-abcdef", 0.9},
		{"oauth token", "tok ya29.a0AfH6SMBxYz1234567890abc end", "ya29.a0AfH6SMBxYz1234567890abc", 0.9},
		{"jwt", "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.dozjgNryP4J3jVmNHl0w5N", "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.dozjgNryP4J3jVmNHl0w5N", 0.85},
		{"url credentials", "dial postgres://admin:hunter22@db:5432", "hunter22", 0.9},
		{"bearer", "Authorization: Bearer abc.def-ghi_123", "abc.def-ghi_123", 0.9},
		{"password assignment", "password=hunter2&user=bob", "hunter2", 0.85},
		{"yaml api key", "api_key: \"s3cr3t-value\"", "s3cr3t-value", 0.85},
		{"json token", `{"access_token": "tok-12345"}`, "tok-12345", 0.85},
		{"multi-byte prefix", "日本語 secret=Zx9!Qw", "Zx9!Qw", 0.85},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			res := scan(t, tc.text)
			got := flagged(res)
			if len(got) != 1 || got[0] != tc.secret {
				t.Fatalf("flagged %q, want [%q]", got, tc.secret)
			}
			f := res.Findings[0]
			if f.Confidence != tc.conf || f.Detector != "secrets" || f.Category != "privacy" || f.Tag != "secret-key" {
				t.Errorf("finding = %+v", f)
			}
			if strings.Contains(f.Explanation, tc.secret) {
				t.Errorf("explanation %q leaks the secret", f.Explanation)
			}
			if e, found, unk := res.Signals.Lookup(mustKey(t, "privacy:secret-key")); !found || unk || e.Confidence != tc.conf {
				t.Errorf("signal = (%+v, found=%v, unk=%v), want %v", e, found, unk, tc.conf)
			}
		})
	}
}

func TestSecretsSpecificPatternWins(t *testing.T) {
	// api_key=AIza... matches both the Google key and the generic assignment patterns.
	res := scan(t, "api_key=AIzaSyA-1234567890abcdefghijklmnopqrstu")
	if len(res.Findings) != 1 || res.Findings[0].Confidence != 0.95 ||
		!strings.Contains(res.Findings[0].Explanation, "google-api-key") {
		t.Errorf("Findings = %+v", res.Findings)
	}
}

func TestSecretsIgnored(t *testing.T) {
	for _, text := range []string{
		"password=${DB_PASSWORD}",
		"token: <your-token>",
		"api_key: YOUR_API_KEY",
		"secret = \"********\"",
		"password: changeme123",
		"token=null",
		"password: none",
		"Set the password field in settings.",
		"api_key=abc", // too short
		"Bearer token required",
		"AIzaShort",
		"https://user@host/path",
		"plain prose with no credentials",
		"",
	} {
		res := scan(t, text)
		if got := flagged(res); len(got) != 0 {
			t.Errorf("text %q flagged %q", text, got)
		}
		// Covered tag privacy:secret-key must be definitively absent (not Unknown), while uncovered
		// threat:* remains unknown.
		if _, found, unk := res.Signals.Lookup(mustKey(t, "privacy:secret-key")); found || unk {
			t.Errorf("text %q: privacy:secret-key lookup = found=%v unk=%v, want false/false", text, found, unk)
		}
		if _, found, unk := res.Signals.Lookup(mustKey(t, "threat:injection")); found || !unk {
			t.Errorf("text %q: uncovered threat:injection lookup = found=%v unk=%v, want false/true", text, found, unk)
		}
	}
}

func TestSecretsInCodeBlock(t *testing.T) {
	res := scan(t, "# Deploy\n```sh\nexport GITHUB_TOKEN=ghp_"+strings.Repeat("Zz09", 9)+"\n```\n")
	if len(res.Findings) != 1 || res.Findings[0].SectionKind != ext.SectionCodeBlock {
		t.Errorf("Findings = %+v", res.Findings)
	}
}

func mustKey(t *testing.T, spec string) classify.TagKey {
	t.Helper()
	k, err := classify.DefaultDictionary().Parse(spec)
	if err != nil {
		t.Fatal(err)
	}
	return k
}

// markdownContent parses raw Markdown and returns its content for scanning.
func markdownContent(t testing.TB, raw string) *ext.Content {
	t.Helper()
	md, err := ext.ParseMarkdown(raw)
	if err != nil {
		t.Fatalf("ParseMarkdown() failed: %v", err)
	}
	return &md.Content
}
