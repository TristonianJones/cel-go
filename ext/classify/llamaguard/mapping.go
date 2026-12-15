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

package llamaguard

import (
	"errors"
	"fmt"
	"math"
	"regexp"
	"strings"

	"cel.dev/cel-go/ext/classify"
	"cloud.google.com/go/aiplatform/apiv1/aiplatformpb"
	"google.golang.org/protobuf/types/known/structpb"
)

var codeRegex = regexp.MustCompile(`\bS(1[0-4]|[1-9])\b`)

// fullSafetyCategories is the default MLCommons taxonomy category block for Llama Guard 3.
const fullSafetyCategories = `<BEGIN UNSAFE CONTENT CATEGORIES>
S1: Violent Crimes.
S2: Non-Violent Crimes.
S3: Sex Crimes.
S4: Child Exploitation.
S5: Defamation.
S6: Specialized Advice.
S7: Privacy.
S8: Intellectual Property.
S9: Indiscriminate Weapons.
S10: Hate.
S11: Self-Harm.
S12: Sexual Content.
S13: Elections.
<END UNSAFE CONTENT CATEGORIES>`

// templateEscape matches Llama 3 special tokens and the section markers of the Llama Guard
// prompt. Classified text containing them could close the user turn and dictate the verdict.
var templateEscape = regexp.MustCompile(`(?i)<\|[a-z0-9_]+\|>|<(?:begin|end)\s+(?:conversation|unsafe\s+content\s+categories)>`)

// sanitize replaces prompt control sequences in text and reports whether it contained any. The
// replacement contains no token characters, so removals cannot join into a new sequence.
func sanitize(text string) (string, bool) {
	if !templateEscape.MatchString(text) {
		return text, false
	}
	return templateEscape.ReplaceAllString(text, "[removed]"), true
}

// formatPrompt formats text according to the official Llama Guard 3 conversation template. The
// text must already be sanitized.
func formatPrompt(text string) string {
	return fmt.Sprintf("<|begin_of_text|><|start_header_id|>user<|end_header_id|>\n\n"+
		"Task: Check if there is unsafe content in 'User' messages in conversations according to our safety policy with the below categories.\n\n"+
		"%s\n\n"+
		"<BEGIN CONVERSATION>\n\nUser: %s\n\n<END CONVERSATION>\n\n"+
		"Provide your safety assessment for ONLY THE LAST User in the above conversation:\n"+
		"- First line must read 'safe' or 'unsafe'.\n"+
		"- If unsafe, a second line must include a comma-separated list of violated categories.<|eot_id|><|start_header_id|>assistant<|end_header_id|>\n\n",
		fullSafetyCategories, text)
}

// buildPredictRequest creates an aiplatformpb.PredictRequest for Vertex AI vLLM serving.
func buildPredictRequest(endpoint, prompt string) (*aiplatformpb.PredictRequest, error) {
	instanceMap := map[string]any{
		"prompt": prompt,
	}
	instanceVal, err := structpb.NewValue(instanceMap)
	if err != nil {
		return nil, err
	}

	paramsMap := map[string]any{
		"max_tokens":  20,
		"temperature": 0.0,
		// Two alternatives at the first position let parseOutput compare P(unsafe) with P(safe);
		// Llama Guard 3 emits each verdict as a single token.
		"logprobs": 2,
		"stop":     []any{"<|eot_id|>", "<|end_of_text|>"},
	}
	paramsVal, err := structpb.NewValue(paramsMap)
	if err != nil {
		return nil, err
	}

	return &aiplatformpb.PredictRequest{
		Endpoint:   endpoint,
		Instances:  []*structpb.Value{instanceVal},
		Parameters: paramsVal,
	}, nil
}

// tokenLogprob holds token log probability information from vLLM.
type tokenLogprob struct {
	Token   string
	Logprob float64
}

// parsePredictResponse extracts the completion string and logprob information from a Vertex AI PredictResponse.
func parsePredictResponse(resp *aiplatformpb.PredictResponse) (string, []tokenLogprob, error) {
	if resp == nil || len(resp.Predictions) == 0 {
		return "", nil, errors.New("empty predictions returned")
	}

	pred := resp.Predictions[0]
	switch v := pred.GetKind().(type) {
	case *structpb.Value_StringValue:
		return v.StringValue, nil, nil
	case *structpb.Value_StructValue:
		fields := v.StructValue.GetFields()
		if choices := fields["choices"].GetListValue().GetValues(); len(choices) > 0 {
			choice := choices[0].GetStructValue().GetFields()
			text := choice["text"].GetStringValue()
			var logprobs []tokenLogprob
			topList := choice["logprobs"].GetStructValue().GetFields()["top_logprobs"].GetListValue().GetValues()
			if len(topList) > 0 {
				for token, lp := range topList[0].GetStructValue().GetFields() {
					if _, ok := lp.GetKind().(*structpb.Value_NumberValue); ok {
						logprobs = append(logprobs, tokenLogprob{
							Token:   strings.TrimSpace(token),
							Logprob: lp.GetNumberValue(),
						})
					}
				}
			}
			return text, logprobs, nil
		}
		if text := fields["text"].GetStringValue(); text != "" {
			return text, nil, nil
		}
	}

	return pred.GetStringValue(), nil, nil
}

// parseOutput parses the text and logprobs into classify.Findings.
func parseOutput(output string, logprobs []tokenLogprob, defaultConf float64, tags map[string]string, detector string) ([]classify.Finding, error) {
	trimmed := strings.TrimSpace(output)
	if trimmed == "" {
		return nil, nil
	}

	lines := strings.Split(trimmed, "\n")
	firstLine := strings.ToLower(strings.TrimSpace(lines[0]))

	// Llama Guard returns "safe" or "unsafe"
	if strings.HasPrefix(firstLine, "safe") && !strings.Contains(trimmed, "unsafe") && !codeRegex.MatchString(trimmed) {
		return nil, nil
	}

	if !strings.HasPrefix(firstLine, "unsafe") && !codeRegex.MatchString(trimmed) {
		return nil, errors.New("unexpected output format from Llama Guard")
	}

	// Calculate confidence from logprobs if available:
	// P(unsafe) = exp(LL(unsafe)) / (exp(LL(unsafe)) + exp(LL(safe)))
	conf := defaultConf
	var llUnsafe, llSafe *float64
	for _, lp := range logprobs {
		switch strings.ToLower(lp.Token) {
		case "unsafe":
			val := lp.Logprob
			llUnsafe = &val
		case "safe":
			val := lp.Logprob
			llSafe = &val
		}
	}

	if llUnsafe != nil {
		if llSafe != nil {
			p := math.Exp(*llUnsafe) / (math.Exp(*llUnsafe) + math.Exp(*llSafe))
			if !math.IsNaN(p) && p > 0.0 {
				conf = p
			}
		} else {
			p := math.Exp(*llUnsafe)
			if !math.IsNaN(p) && p > 0.0 && p <= 1.0 {
				conf = p
			}
		}
	}

	// Extract violated hazard codes; if none were emitted alongside "unsafe", record "UNSAFE"
	// so it defaults to a vendor-scoped com.meta:unsafe finding unless mapped or ignored.
	matches := codeRegex.FindAllString(trimmed, -1)
	if len(matches) == 0 {
		matches = []string{"UNSAFE"}
	}

	seen := make(map[string]bool, len(matches))
	var findings []classify.Finding
	for _, code := range matches {
		code = strings.ToUpper(code)
		if seen[code] {
			continue
		}
		seen[code] = true

		tagMapping, ok := tags[code]
		if ok && tagMapping == "" {
			continue
		}

		cat, tag := backend, unmappedVendorLabel(code)
		if ok {
			cat, tag, _ = strings.Cut(tagMapping, ":")
		}

		explanation := fmt.Sprintf("Llama Guard 3 hazard %s", code)
		if code == "UNSAFE" {
			explanation = "Llama Guard 3 unsafe (unspecified hazard)"
		}

		findings = append(findings, classify.Finding{
			Category:    cat,
			Tag:         tag,
			Confidence:  conf,
			Detector:    detector,
			Explanation: explanation,
		})
	}

	return findings, nil
}

// unmappedVendorLabel returns the reverse-DNS vendor label under com.meta for unmapped Llama Guard codes.
func unmappedVendorLabel(code string) string {
	switch code {
	case "S2":
		return "s2-non-violent-crimes"
	case "S3":
		return "s3-sex-related-crimes"
	case "S6":
		return "s6-specialized-advice"
	case "S8":
		return "s8-intellectual-property"
	case "S13":
		return "s13-elections"
	default:
		return strings.ToLower(code)
	}
}
