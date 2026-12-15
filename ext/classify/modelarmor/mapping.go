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

package modelarmor

import (
	"errors"
	"fmt"
	"maps"
	"slices"
	"strings"

	"cel.dev/cel-go/ext/classify"
	pb "cloud.google.com/go/modelarmor/apiv1/modelarmorpb"
)

// backend is the reverse-DNS vendor namespace for labels without a canonical tag.
const backend = "com.google.cloud.modelarmor"

// span is a byte range [start, stop) of a chunk's text; the zero span means the whole chunk.
type span struct{ start, stop int }

// outcome is implemented by every Model Armor filter result message.
type outcome interface {
	GetExecutionState() pb.FilterExecutionState
	GetMatchState() pb.FilterMatchState
	GetMessageItems() []*pb.MessageItem
}

// findings converts a sanitization result for text into findings.
func (c *Classifier) findings(text string, r *pb.SanitizationResult) ([]classify.Finding, error) {
	if r == nil {
		return nil, errors.New("response has no sanitization result")
	}
	if inv := r.GetInvocationResult(); inv != pb.InvocationResult_SUCCESS {
		return nil, fmt.Errorf("invocation result %s%s", inv, metadataDetail(r.GetSanitizationMetadata()))
	}
	results := r.GetFilterResults()
	var out []classify.Finding
	anyMatch := false
	for _, key := range slices.Sorted(maps.Keys(results)) {
		fs, matched, err := c.filterFindings(text, key, results[key])
		if err != nil {
			return nil, err
		}
		out = append(out, fs...)
		anyMatch = anyMatch || matched
	}
	if r.GetFilterMatchState() == pb.FilterMatchState_MATCH_FOUND && !anyMatch {
		// A filter this client version cannot decode matched; reporting the chunk as clean
		// would hide it.
		return nil, errors.New("Model Armor reported a match from a filter this adapter does not recognize")
	}
	return out, nil
}

// filterFindings converts one filter's result. matched reports whether the filter matched,
// even if its labels are ignored.
func (c *Classifier) filterFindings(text, key string, fr *pb.FilterResult) (out []classify.Finding, matched bool, err error) {
	var res outcome
	switch v := fr.GetFilterResult().(type) {
	case *pb.FilterResult_RaiFilterResult:
		rai := v.RaiFilterResult
		if err := c.checkRan(key, rai); err != nil {
			return nil, false, err
		}
		types := rai.GetRaiFilterTypeResults()
		for _, name := range slices.Sorted(maps.Keys(types)) {
			t := types[name]
			if t.GetMatchState() != pb.FilterMatchState_MATCH_FOUND {
				continue
			}
			matched = true
			out = c.add(out, "rai."+name, c.calibration.level(t.GetConfidenceLevel()), span{},
				fmt.Sprintf("Model Armor rai filter type %s matched at %s", name, t.GetConfidenceLevel()))
		}
		if matched || rai.GetMatchState() != pb.FilterMatchState_MATCH_FOUND {
			return out, matched, nil
		}
		res = rai // a match without type results is reported for the whole filter below
	case *pb.FilterResult_PiAndJailbreakFilterResult:
		pi := v.PiAndJailbreakFilterResult
		if err := c.checkRan(key, pi); err != nil {
			return nil, false, err
		}
		if pi.GetMatchState() != pb.FilterMatchState_MATCH_FOUND {
			return nil, false, nil
		}
		out = c.add(out, "pi_and_jailbreak", c.calibration.level(pi.GetConfidenceLevel()), span{},
			fmt.Sprintf("Model Armor pi_and_jailbreak filter matched at %s", pi.GetConfidenceLevel()))
		return out, true, nil
	case *pb.FilterResult_MaliciousUriFilterResult:
		uris := v.MaliciousUriFilterResult
		if err := c.checkRan(key, uris); err != nil {
			return nil, false, err
		}
		if uris.GetMatchState() != pb.FilterMatchState_MATCH_FOUND {
			return nil, false, nil
		}
		// Locate each URI in the text: the documented locations apply only to UTF-8 byte items.
		var spans []span
		for _, item := range uris.GetMaliciousUriMatchedItems() {
			spans = append(spans, occurrences(text, item.GetUri())...)
		}
		if len(spans) == 0 {
			spans = []span{{}}
		}
		for _, sp := range spans {
			out = c.add(out, "malicious_uris", c.calibration.Match, sp, "Model Armor malicious_uris filter matched")
		}
		return out, true, nil
	case *pb.FilterResult_SdpFilterResult:
		switch s := v.SdpFilterResult.GetResult().(type) {
		case *pb.SdpFilterResult_InspectResult:
			return c.sdpFindings(text, key, s.InspectResult, s.InspectResult.GetFindings())
		case *pb.SdpFilterResult_RedactResult:
			return c.sdpFindings(text, key, s.RedactResult, s.RedactResult.GetFindings())
		case *pb.SdpFilterResult_DeidentifyResult:
			de := s.DeidentifyResult
			if err := c.checkRan(key, de); err != nil {
				return nil, false, err
			}
			if de.GetMatchState() != pb.FilterMatchState_MATCH_FOUND {
				return nil, false, nil
			}
			for _, infoType := range de.GetInfoTypes() {
				out = c.add(out, "sdp."+infoType, c.calibration.Match, span{},
					fmt.Sprintf("Model Armor sdp de-identified %s", infoType))
			}
			if len(de.GetInfoTypes()) > 0 {
				return out, true, nil
			}
			res = de
		default:
			return nil, false, nil
		}
	case *pb.FilterResult_CsamFilterFilterResult:
		res = v.CsamFilterFilterResult
	case *pb.FilterResult_VirusScanFilterResult:
		res = v.VirusScanFilterResult
	default:
		// Filters this client version cannot decode have no result; findings checks the
		// overall match state for them.
		return nil, false, nil
	}
	// Filters that report only a match state.
	if err := c.checkRan(key, res); err != nil {
		return nil, false, err
	}
	if res.GetMatchState() != pb.FilterMatchState_MATCH_FOUND {
		return nil, false, nil
	}
	return c.add(out, key, c.calibration.Match, span{}, fmt.Sprintf("Model Armor %s filter matched", key)), true, nil
}

// sdpFindings converts Sensitive Data Protection findings, which carry their own locations.
func (c *Classifier) sdpFindings(text, key string, res outcome, findings []*pb.SdpFinding) ([]classify.Finding, bool, error) {
	if err := c.checkRan(key, res); err != nil {
		return nil, false, err
	}
	var out []classify.Finding
	for _, f := range findings {
		out = c.add(out, "sdp."+f.GetInfoType(), c.calibration.likelihood(f.GetLikelihood()), findingSpan(text, f.GetLocation()),
			fmt.Sprintf("Model Armor sdp found %s (%s)", f.GetInfoType(), f.GetLikelihood()))
	}
	if len(findings) > 0 {
		return out, true, nil
	}
	if res.GetMatchState() != pb.FilterMatchState_MATCH_FOUND {
		return nil, false, nil
	}
	return c.add(out, key, c.calibration.Match, span{}, "Model Armor sdp filter matched"), true, nil
}

// checkRan returns an error if the filter skipped the text and skipped filters are not allowed.
func (c *Classifier) checkRan(key string, res outcome) error {
	if c.allowSkipped || res.GetExecutionState() != pb.FilterExecutionState_EXECUTION_SKIPPED {
		return nil
	}
	return fmt.Errorf("filter %s skipped the text%s", key, messagesDetail(res.GetMessageItems()))
}

// add appends a finding for label unless the label is ignored.
func (c *Classifier) add(out []classify.Finding, label string, confidence float64, sp span, explanation string) []classify.Finding {
	tag, mapped := c.tags[label]
	if !mapped {
		tag = backend + ":" + normalize(label)
	}
	if tag == "" {
		return out
	}
	category, name, _ := strings.Cut(tag, ":")
	return append(out, classify.Finding{
		Category:    category,
		Tag:         name,
		Confidence:  confidence,
		Span:        classify.Span{StartByte: int64(sp.start), StopByte: int64(sp.stop)},
		Explanation: explanation,
	})
}

// normalize lowercases label and replaces characters that tag names cannot contain.
func normalize(label string) string {
	return strings.Map(func(r rune) rune {
		switch {
		case r >= 'A' && r <= 'Z':
			return r + ('a' - 'A')
		case r >= 'a' && r <= 'z', r >= '0' && r <= '9', r == '-', r == '_', r == '.':
			return r
		}
		return '-'
	}, label)
}

// findingSpan converts an SDP finding location into a byte span of text, preferring the byte
// range and falling back to the code point range. Invalid or missing ranges yield the whole
// chunk.
func findingSpan(text string, loc *pb.SdpFinding_SdpFindingLocation) span {
	if r := loc.GetByteRange(); r != nil && r.End != nil {
		start, stop := int(r.GetStart()), int(r.GetEnd())
		if 0 <= start && start < stop && stop <= len(text) {
			return span{start, stop}
		}
	}
	if r := loc.GetCodepointRange(); r != nil && r.End != nil {
		if start, stop, ok := runeRangeToBytes(text, int(r.GetStart()), int(r.GetEnd())); ok {
			return span{start, stop}
		}
	}
	return span{}
}

// runeRangeToBytes converts the code point range [start, stop) of text into byte offsets.
func runeRangeToBytes(text string, start, stop int) (int, int, bool) {
	if start < 0 || start >= stop {
		return 0, 0, false
	}
	bs, n := -1, 0
	for i := range text {
		if n == start {
			bs = i
		}
		if n == stop {
			return bs, i, bs >= 0
		}
		n++
	}
	if n == stop && bs >= 0 {
		return bs, len(text), true
	}
	return 0, 0, false
}

// occurrences returns the spans of every non-overlapping occurrence of s in text.
func occurrences(text, s string) []span {
	if s == "" {
		return nil
	}
	var out []span
	for i := 0; ; {
		j := strings.Index(text[i:], s)
		if j < 0 {
			return out
		}
		out = append(out, span{i + j, i + j + len(s)})
		i += j + len(s)
	}
}

// metadataDetail formats the error code and message of a sanitization result, if any.
func metadataDetail(m *pb.SanitizationResult_SanitizationMetadata) string {
	if m.GetErrorCode() == 0 && m.GetErrorMessage() == "" {
		return ""
	}
	return fmt.Sprintf(" (error %d: %s)", m.GetErrorCode(), m.GetErrorMessage())
}

// messagesDetail formats a filter's message items, which explain why it was skipped.
func messagesDetail(items []*pb.MessageItem) string {
	var msgs []string
	for _, it := range items {
		if m := strings.TrimSpace(it.GetMessage()); m != "" {
			msgs = append(msgs, m)
		}
	}
	if len(msgs) == 0 {
		return ""
	}
	return ": " + strings.Join(msgs, "; ")
}

func (c Calibration) level(l pb.DetectionConfidenceLevel) float64 {
	switch l {
	case pb.DetectionConfidenceLevel_LOW_AND_ABOVE:
		return c.LowAndAbove
	case pb.DetectionConfidenceLevel_MEDIUM_AND_ABOVE:
		return c.MediumAndAbove
	case pb.DetectionConfidenceLevel_HIGH:
		return c.High
	}
	return c.Match
}

func (c Calibration) likelihood(l pb.SdpFindingLikelihood) float64 {
	switch l {
	case pb.SdpFindingLikelihood_VERY_UNLIKELY:
		return c.VeryUnlikely
	case pb.SdpFindingLikelihood_UNLIKELY:
		return c.Unlikely
	case pb.SdpFindingLikelihood_LIKELY:
		return c.Likely
	case pb.SdpFindingLikelihood_VERY_LIKELY:
		return c.VeryLikely
	}
	return c.Possible
}
