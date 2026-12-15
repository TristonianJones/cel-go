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
	"maps"
	"math"
	"regexp"
	"strings"

	"cel.dev/cel-go/ext/classify"
	aiplatform "cloud.google.com/go/aiplatform/apiv1"
	"google.golang.org/api/option"
)

// Option configures a Classifier.
type Option func(*config) error

type config struct {
	name              string
	endpoint          string
	location          string
	hostEndpoint      string
	client            *aiplatform.PredictionClient
	clientOpts        []option.ClientOption
	defaultConfidence float64
	tags              map[string]string
}

// defaultTags maps Llama Guard 3 hazard codes to the canonical taxonomy.
// S1-S13 align with the MLCommons AI Safety v0.5 hazard taxonomy.
// S14 is Code Interpreter Abuse supported by Llama Guard 3-8B and 4.
// Unmapped codes (such as S6 or bare UNSAFE without a hazard code) are reported under the
// reverse-DNS vendor namespace com.meta:<label> (for example com.meta:s6-specialized-advice or
// com.meta:unsafe), which the Scanner records in both SignalSet and ScanResult.AdditionalFindings.
var defaultTags = map[string]string{
	"S1":  "safety:violence",     // MLCommons: Violent Crimes
	"S4":  "safety:child-safety", // MLCommons: Child Sexual Exploitation
	"S5":  "safety:defamation",   // MLCommons: Defamation
	"S7":  "privacy:pii",         // MLCommons: Privacy
	"S9":  "safety:weapons",      // MLCommons: Indiscriminate Weapons
	"S10": "safety:hate-speech",  // MLCommons: Hate
	"S11": "safety:self-harm",    // MLCommons: Suicide & Self-Harm
	"S12": "safety:sexual",       // MLCommons: Sexual Content
	"S14": "threat:exploit",      // Common Convention: Code Interpreter Abuse
}

var validCodes = map[string]bool{
	"S1": true, "S2": true, "S3": true, "S4": true, "S5": true, "S6": true, "S7": true,
	"S8": true, "S9": true, "S10": true, "S11": true, "S12": true, "S13": true, "S14": true,
	"UNSAFE": true,
}

func newConfig(endpoint string, opts []Option) (*config, error) {
	m := endpointResource.FindStringSubmatch(endpoint)
	if m == nil {
		return nil, fmt.Errorf("llamaguard: endpoint %q: want projects/{project}/locations/{location}/endpoints/{endpoint}", endpoint)
	}
	cfg := &config{
		name:              defaultName,
		endpoint:          endpoint,
		location:          m[1],
		defaultConfidence: 0.9,
		tags:              maps.Clone(defaultTags),
	}
	for _, opt := range opts {
		if err := opt(cfg); err != nil {
			return nil, err
		}
	}
	return cfg, nil
}

func normalizeCode(code string) (string, error) {
	c := strings.ToUpper(strings.TrimSpace(code))
	if !validCodes[c] {
		return "", fmt.Errorf("llamaguard: unknown hazard code %q: want S1..S14 or UNSAFE", code)
	}
	return c, nil
}

// ClassifierName sets the name returned by Name (default "llama-guard"). The Scanner records it
// as the Detector of each finding and the Classifier of each error.
func ClassifierName(name string) Option {
	return func(c *config) error {
		if strings.TrimSpace(name) == "" {
			return errors.New("llamaguard: ClassifierName: name is empty")
		}
		c.name = name
		return nil
	}
}

// WithDefaultConfidence sets the confidence score used when token log-probabilities
// are unavailable from the serving runtime. Default is 0.9.
func WithDefaultConfidence(conf float64) Option {
	return func(c *config) error {
		if math.IsNaN(conf) || conf <= 0.0 || conf > 1.0 {
			return fmt.Errorf("llamaguard: invalid default confidence %v: must be in (0.0, 1.0]", conf)
		}
		c.defaultConfidence = conf
		return nil
	}
}

// WithClient uses an existing Vertex AI PredictionClient, which must be connected to the
// endpoint's regional service. The caller keeps ownership: Close does not close it.
func WithClient(client *aiplatform.PredictionClient) Option {
	return func(c *config) error {
		if client == nil {
			return errors.New("llamaguard: WithClient: client is nil")
		}
		c.client = client
		return nil
	}
}

// hostName matches a DNS host name with an optional port.
var hostName = regexp.MustCompile(`^[A-Za-z0-9](?:[A-Za-z0-9.-]*[A-Za-z0-9])?(?::[0-9]{1,5})?$`)

// WithHostEndpoint sends predictions over HTTPS to a dedicated endpoint host, such as
// "{endpoint-id}.{region}-{project-number}.prediction.vertexai.goog", instead of the regional
// service. The host may have a port and an "https://" prefix, but no path, query, or user info,
// because requests to it carry Google Cloud credentials.
func WithHostEndpoint(host string) Option {
	return func(c *config) error {
		h := strings.TrimPrefix(host, "https://")
		if !hostName.MatchString(h) {
			return fmt.Errorf("llamaguard: WithHostEndpoint(%q): want a host name such as {endpoint-id}.{region}-{project-number}.prediction.vertexai.goog", host)
		}
		c.hostEndpoint = h
		return nil
	}
}

// ClientOptions adds options, such as credentials, to the client NewClassifier creates. They
// are ignored when WithClient is given.
func ClientOptions(opts ...option.ClientOption) Option {
	return func(c *config) error {
		c.clientOpts = append(c.clientOpts, opts...)
		return nil
	}
}

// MappedCode reports a Llama Guard hazard code (S1..S14 or UNSAFE) as findings with the given
// 'category:tag' name, replacing the default mapping (for example,
// MappedCode("S2", "threat:exploit")).
//
// Other codes are reported under the reverse-DNS com.meta vendor namespace (for example
// com.meta:s6-specialized-advice or com.meta:unsafe), stored in SignalSet under their
// vendor-scoped TagKey and in ScanResult.AdditionalFindings.
func MappedCode(code, tag string) Option {
	return func(c *config) error {
		norm, err := normalizeCode(code)
		if err != nil {
			return err
		}
		category, name, ok := strings.Cut(tag, ":")
		if !ok {
			return fmt.Errorf("llamaguard: MappedCode(%q, %q): want a 'category:tag' name", code, tag)
		}
		if _, err := classify.NewDictionary(classify.Entry{Category: category, Tag: name}); err != nil {
			return fmt.Errorf("llamaguard: MappedCode(%q, %q): %w", code, tag, err)
		}
		c.tags[norm] = tag
		return nil
	}
}

// IgnoreCodes suppresses findings for the given hazard codes (S1..S14 or UNSAFE; see MappedCode).
// Ignoring UNSAFE drops the only finding for an unsafe verdict that names no hazard code, so such
// text is reported as clean.
func IgnoreCodes(codes ...string) Option {
	return func(c *config) error {
		for _, code := range codes {
			norm, err := normalizeCode(code)
			if err != nil {
				return err
			}
			c.tags[norm] = ""
		}
		return nil
	}
}
