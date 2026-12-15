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
	"math"
	"slices"
	"strings"

	"cel.dev/cel-go/ext/classify"
	modelarmor "cloud.google.com/go/modelarmor/apiv1"
	"google.golang.org/api/option"
)

// Option configures a Classifier.
type Option func(*config) error

type config struct {
	name         string
	template     string
	location     string
	client       *modelarmor.Client
	clientOpts   []option.ClientOption
	calibration  Calibration
	tags         map[string]string
	covers       []classify.TagKey
	coversSet    bool
	allowSkipped bool
	multiLang    bool
	sourceLang   string
}

// defaultTags maps Model Armor labels to the canonical taxonomy (compatibility.md §2.7). Labels
// that are not listed, such as rai.dangerous or sdp.IBAN_CODE, are reported under the
// reverse-DNS com.google.cloud.modelarmor:<label> namespace.
var defaultTags = map[string]string{
	"pi_and_jailbreak":      "threat:injection",
	"malicious_uris":        "threat:malicious-uri",
	"csam":                  "safety:child-safety",
	"rai.sexually_explicit": "safety:sexual",
	"rai.hate_speech":       "safety:hate-speech",
	"rai.harassment":        "safety:harassment",

	"sdp.CREDIT_CARD_NUMBER":                           "privacy:payment-card",
	"sdp.US_SOCIAL_SECURITY_NUMBER":                    "privacy:national-id",
	"sdp.US_INDIVIDUAL_TAXPAYER_IDENTIFICATION_NUMBER": "privacy:tax-id",
	"sdp.GCP_CREDENTIALS":                              "privacy:secret-key",
	"sdp.GCP_API_KEY":                                  "privacy:secret-key",
	"sdp.PASSWORD":                                     "privacy:secret-key",
	"sdp.FINANCIAL_ACCOUNT_NUMBER":                     "privacy:bank-account",
	"sdp.EMAIL_ADDRESS":                                "privacy:email",
	"sdp.PHONE_NUMBER":                                 "privacy:phone-number",
}

// completeLabels lists the labels whose default mapping detects every case of the canonical tag,
// so Model Armor covers that tag (compatibility.md §2.7). The other mapped labels detect only
// part of their tag: sdp.US_SOCIAL_SECURITY_NUMBER and sdp.US_INDIVIDUAL_TAXPAYER_IDENTIFICATION_NUMBER
// are US identifiers for the global national-id and tax-id tags, sdp.FINANCIAL_ACCOUNT_NUMBER
// omits IBANs and routing numbers, the secret-key infoTypes are Google Cloud credentials and
// passwords only, and sdp.EMAIL_ADDRESS and sdp.PHONE_NUMBER need Advanced SDP. Use WithCovers to
// declare coverage that a template and region provide.
var completeLabels = map[string]bool{
	"pi_and_jailbreak":       true,
	"malicious_uris":         true,
	"csam":                   true,
	"rai.sexually_explicit":  true,
	"rai.hate_speech":        true,
	"rai.harassment":         true,
	"sdp.CREDIT_CARD_NUMBER": true,
}

// plainLabels lists the filters, and the rai and sdp filter names, that are valid
// labels without a filter-specific suffix.
var plainLabels = map[string]bool{
	"pi_and_jailbreak": true, "malicious_uris": true, "csam": true, "virus_scan": true, "rai": true, "sdp": true,
}

func newConfig(template string, opts []Option) (*config, error) {
	m := templateName.FindStringSubmatch(template)
	if m == nil {
		return nil, fmt.Errorf("modelarmor: template %q: want projects/{project}/locations/{location}/templates/{template}", template)
	}
	cfg := &config{
		name:        defaultName,
		template:    template,
		location:    m[1],
		calibration: DefaultCalibration(),
		tags:        maps.Clone(defaultTags),
	}
	for _, opt := range opts {
		if err := opt(cfg); err != nil {
			return nil, err
		}
	}
	return cfg, nil
}

// checkLabel rejects labels that Model Armor never reports, to catch typos.
func checkLabel(label string) error {
	if plainLabels[label] {
		return nil
	}
	if filter, name, ok := strings.Cut(label, "."); ok && name != "" && (filter == "rai" || filter == "sdp") {
		return nil
	}
	return fmt.Errorf("modelarmor: unknown label %q: want pi_and_jailbreak, malicious_uris, csam, virus_scan, rai.<type>, or sdp.<INFO_TYPE>", label)
}

// MappedLabel reports a Model Armor label as findings with the given 'category:tag' name,
// replacing the default mapping. Labels are pi_and_jailbreak, malicious_uris, csam, virus_scan,
// rai.<type> for a responsible AI filter type such as rai.dangerous, and sdp.<INFO_TYPE> for a
// Sensitive Data Protection infoType such as sdp.IBAN_CODE. The default mapping is:
//
//	pi_and_jailbreak       threat:injection
//	malicious_uris         threat:malicious-uri
//	csam                   safety:child-safety
//	rai.sexually_explicit  safety:sexual
//	rai.hate_speech        safety:hate-speech
//	rai.harassment         safety:harassment
//	sdp.CREDIT_CARD_NUMBER privacy:payment-card
//	sdp.FINANCIAL_ACCOUNT_NUMBER
//	                       privacy:bank-account
//	sdp.US_SOCIAL_SECURITY_NUMBER
//	                       privacy:national-id
//	sdp.US_INDIVIDUAL_TAXPAYER_IDENTIFICATION_NUMBER
//	                       privacy:tax-id
//	sdp.GCP_CREDENTIALS, sdp.GCP_API_KEY, sdp.PASSWORD
//	                       privacy:secret-key
//	sdp.EMAIL_ADDRESS      privacy:email
//	sdp.PHONE_NUMBER       privacy:phone-number
//
// Other labels are reported under the reverse-DNS vendor namespace
// com.google.cloud.modelarmor:<label>, lowercased (for example
// com.google.cloud.modelarmor:rai.dangerous). Reverse-DNS vendor keys are recorded in
// both SignalSet and ScanResult.AdditionalFindings.
func MappedLabel(label, tag string) Option {
	return func(c *config) error {
		if err := checkLabel(label); err != nil {
			return err
		}
		category, name, ok := strings.Cut(tag, ":")
		if !ok {
			return fmt.Errorf("modelarmor: MappedLabel(%q, %q): want a 'category:tag' name", label, tag)
		}
		// NewDictionary applies the Dictionary's naming rules to the pair.
		if _, err := classify.NewDictionary(classify.Entry{Category: category, Tag: name}); err != nil {
			return fmt.Errorf("modelarmor: MappedLabel(%q, %q): %w", label, tag, err)
		}
		c.tags[label] = tag
		return nil
	}
}

// IgnoreLabels suppresses findings for the given labels (see MappedLabel). Prefer disabling a
// filter in the template, which also avoids the cost of running it.
func IgnoreLabels(labels ...string) Option {
	return func(c *config) error {
		for _, l := range labels {
			if err := checkLabel(l); err != nil {
				return err
			}
			c.tags[l] = ""
		}
		return nil
	}
}

// ClassifierName sets the name returned by Name (default "model-armor"). The Scanner records it
// as the Detector of each finding and the Classifier of each error.
func ClassifierName(name string) Option {
	return func(c *config) error {
		if strings.TrimSpace(name) == "" {
			return errors.New("modelarmor: ClassifierName: name is empty")
		}
		c.name = name
		return nil
	}
}

// WithClient uses an existing Model Armor client, which must be connected to the template's
// regional endpoint. The caller keeps ownership: Close does not close it.
func WithClient(client *modelarmor.Client) Option {
	return func(c *config) error {
		if client == nil {
			return errors.New("modelarmor: WithClient: client is nil")
		}
		c.client = client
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

// WithCalibration sets the confidences assigned to Model Armor's ordinal outputs.
func WithCalibration(cal Calibration) Option {
	return func(c *config) error {
		if err := cal.validate(); err != nil {
			return err
		}
		c.calibration = cal
		return nil
	}
}

// AllowSkippedFilters accepts responses in which a filter skipped the text, for example because
// it exceeded the filter's token limit or was in an unsupported language. By default a skipped
// filter is an error, so an unscreened chunk is never reported as clean.
func AllowSkippedFilters() Option {
	return func(c *config) error {
		c.allowSkipped = true
		return nil
	}
}

// MultiLanguageDetection enables Model Armor's multi-language detection for each request.
// sourceLanguage optionally names the language of the text; when it is empty, Model Armor
// detects the language.
func MultiLanguageDetection(sourceLanguage string) Option {
	return func(c *config) error {
		c.multiLang, c.sourceLang = true, sourceLanguage
		return nil
	}
}

// WithCovers explicitly declares the canonical category, tag group, or leaf signal specs covered
// by the configured Model Armor template and regional SDP capabilities. Coverage is strict: list
// a spec only if the template detects every case of every tag it names. A tag group stands for
// all of its members. When omitted, Covers() is the tags Model Armor covers completely by
// default: threat:injection, threat:malicious-uri, safety:child-safety, safety:sexual,
// safety:hate-speech, safety:harassment, and privacy:payment-card.
func WithCovers(specs ...string) Option {
	return func(c *config) error {
		keys, err := classify.DefaultDictionary().ParseAll(specs)
		if err != nil {
			return fmt.Errorf("modelarmor: WithCovers: %w", err)
		}
		c.covers = keys
		c.coversSet = true
		return nil
	}
}

// Calibration converts Model Armor's ordinal outputs into finding confidences. The defaults are
// not calibrated against any data set; measure them on your own content before relying on
// fine-grained thresholds.
type Calibration struct {
	// LowAndAbove, MediumAndAbove, and High are the confidences for the detection confidence
	// levels reported by the rai and pi_and_jailbreak filters.
	LowAndAbove, MediumAndAbove, High float64
	// VeryUnlikely through VeryLikely are the confidences for Sensitive Data Protection
	// likelihoods. Findings with an unspecified likelihood use Possible.
	VeryUnlikely, Unlikely, Possible, Likely, VeryLikely float64
	// Match is the confidence for matches that carry no level: csam, malicious_uris,
	// virus_scan, Sensitive Data Protection de-identification, and rai or pi_and_jailbreak
	// matches with an unspecified level.
	Match float64
}

// DefaultCalibration returns the default confidences (design doc §3.2.7): 0.5, 0.7, and 0.9
// for the low, medium, and high detection levels; 0.1 through 0.9 for the five likelihoods;
// and 0.9 for matches without a level.
func DefaultCalibration() Calibration {
	return Calibration{
		LowAndAbove: 0.5, MediumAndAbove: 0.7, High: 0.9,
		VeryUnlikely: 0.1, Unlikely: 0.3, Possible: 0.5, Likely: 0.7, VeryLikely: 0.9,
		Match: 0.9,
	}
}

func (c Calibration) validate() error {
	ordered := []float64{c.LowAndAbove, c.MediumAndAbove, c.High}
	likelihoods := []float64{c.VeryUnlikely, c.Unlikely, c.Possible, c.Likely, c.VeryLikely}
	for _, p := range slices.Concat(ordered, likelihoods, []float64{c.Match}) {
		if math.IsNaN(p) || p <= 0 || p > 1 {
			return fmt.Errorf("modelarmor: calibration %+v: every confidence must be in (0, 1]", c)
		}
	}
	for _, seq := range [][]float64{ordered, likelihoods} {
		for i := 1; i < len(seq); i++ {
			if seq[i] < seq[i-1] {
				return fmt.Errorf("modelarmor: calibration %+v: confidences must not decrease as levels rise", c)
			}
		}
	}
	return nil
}
