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

// Package modelarmor screens text with Google Cloud Model Armor as a classify.Classifier.
//
// Each chunk is sent to a Model Armor template with SanitizeUserPrompt. Matches from the
// template's filters (responsible AI, prompt injection and jailbreak, malicious URIs, CSAM, and
// Sensitive Data Protection) become findings in the canonical taxonomy; see MappedLabel for the
// default mapping. Model Armor reports ordinal levels rather than probabilities, and a
// Calibration converts them into finding confidences.
package modelarmor

import (
	"context"
	"fmt"
	"regexp"
	"slices"
	"strings"
	"sync"

	"cel.dev/cel-go/ext/classify"
	modelarmor "cloud.google.com/go/modelarmor/apiv1"
	"cloud.google.com/go/modelarmor/apiv1/modelarmorpb"
	"github.com/googleapis/gax-go/v2"
	"google.golang.org/api/option"
)

const defaultName = "model-armor"

// templateName matches projects/{project}/locations/{location}/templates/{template}. The
// location becomes part of the endpoint's host name, so it is restricted to [a-z0-9-].
var templateName = regexp.MustCompile(`^projects/[^/]+/locations/([a-z0-9-]+)/templates/[^/]+$`)

// sanitizer is the subset of *modelarmor.Client a Classifier uses.
type sanitizer interface {
	SanitizeUserPrompt(ctx context.Context, req *modelarmorpb.SanitizeUserPromptRequest, opts ...gax.CallOption) (*modelarmorpb.SanitizeUserPromptResponse, error)
	Close() error
}

// Classifier screens text with a Model Armor template. It is safe for concurrent use.
//
// Findings from filters that locate their matches, Sensitive Data Protection and malicious
// URIs, span the matched text; other findings span the whole chunk.
type Classifier struct {
	name         string
	template     string
	client       sanitizer
	ownsClient   bool
	calibration  Calibration
	tags         map[string]string // label -> "category:tag", or "" when ignored
	covers       []classify.TagKey
	allowSkipped bool
	multiLang    bool
	sourceLang   string

	closeOnce sync.Once
	closeErr  error
}

// NewClassifier returns a Classifier for the Model Armor template with the resource name
// projects/{project}/locations/{location}/templates/{template}:
//
//	c, err := modelarmor.NewClassifier(ctx, "projects/my-project/locations/us-central1/templates/skills")
//
// Unless WithClient is given, it connects to the template's regional endpoint,
// modelarmor.{location}.rep.googleapis.com, with Application Default Credentials. The
// credentials need the modelarmor.templates.useToSanitize permission, which the
// roles/modelarmor.user role grants. Call Close to release the client.
func NewClassifier(ctx context.Context, template string, opts ...Option) (*Classifier, error) {
	cfg, err := newConfig(template, opts)
	if err != nil {
		return nil, err
	}
	if cfg.client != nil {
		return newClassifier(cfg.client, false, cfg), nil
	}
	endpoint := fmt.Sprintf("modelarmor.%s.rep.googleapis.com:443", cfg.location)
	// Options from ClientOptions come last, so they can override the endpoint.
	clientOpts := append([]option.ClientOption{option.WithEndpoint(endpoint)}, cfg.clientOpts...)
	client, err := modelarmor.NewClient(ctx, clientOpts...)
	if err != nil {
		return nil, fmt.Errorf("modelarmor: creating client for %s: %w", endpoint, err)
	}
	return newClassifier(client, true, cfg), nil
}

func newClassifier(client sanitizer, owns bool, cfg *config) *Classifier {
	covers := cfg.covers
	if !cfg.coversSet {
		covers = computeCovers(cfg.tags)
	}
	return &Classifier{
		name:         cfg.name,
		template:     cfg.template,
		client:       client,
		ownsClient:   owns,
		calibration:  cfg.calibration,
		tags:         cfg.tags,
		covers:       covers,
		allowSkipped: cfg.allowSkipped,
		multiLang:    cfg.multiLang,
		sourceLang:   cfg.sourceLang,
	}
}

// computeCovers returns the canonical tags Model Armor covers completely by default: those whose
// label is in completeLabels and still has its default mapping. Labels that detect only part of
// a tag, or that a MappedLabel option remapped, still report findings but claim no coverage.
//
// It also covers the com.google.cloud.modelarmor vendor namespace, where every label without a
// canonical mapping is reported, unless MappedLabel or IgnoreLabels moved one of those labels
// out of it: a missing vendor finding then no longer proves the label absent.
func computeCovers(tags map[string]string) []classify.TagKey {
	dict := classify.DefaultDictionary()
	var keys []classify.TagKey
	vendorComplete := true
	for label := range tags {
		if _, isDefault := defaultTags[label]; !isDefault {
			vendorComplete = false
		}
	}
	if vendorComplete {
		keys = append(keys, classify.VendorCategoryKey(backend))
	}
	for label, spec := range tags {
		if !completeLabels[label] || spec != defaultTags[label] {
			continue
		}
		if k, err := dict.ParseLeaf(spec); err == nil && !k.IsVendor() {
			keys = append(keys, k)
		}
	}
	return classify.NormalizeTagKeys(keys)
}

// maxInputBytes keeps every chunk within Model Armor's limits: 65,536 tokens for the prompt
// injection, responsible AI, and CSAM filters, and 0.5 MB for Sensitive Data Protection. A byte
// never encodes to more than one token, so 65,536 bytes stays within both limits.
const maxInputBytes = 64 << 10

// MaxInputBytes implements classify.InputLimiter, so the Scanner chunks content to sizes Model
// Armor screens in full instead of reporting EXECUTION_SKIPPED.
func (c *Classifier) MaxInputBytes() int { return maxInputBytes }

// Name returns the name set by ClassifierName (default "model-armor").
func (c *Classifier) Name() string { return c.name }

// Covers implements classify.Classifier, returning the canonical TagKeys covered by this
// classifier's enabled filters and label mappings.
func (c *Classifier) Covers() []classify.TagKey { return slices.Clone(c.covers) }

// Classify screens chunk.Text with SanitizeUserPrompt. It returns an error, and no findings,
// if the call fails, if Model Armor reports a partial or failed invocation, or if a filter
// skipped the text (see AllowSkippedFilters), so a Scanner records the chunk as not scanned.
func (c *Classifier) Classify(ctx context.Context, chunk classify.Chunk) ([]classify.Finding, error) {
	if strings.TrimSpace(chunk.Text) == "" {
		return nil, nil
	}
	req := &modelarmorpb.SanitizeUserPromptRequest{
		Name:           c.template,
		UserPromptData: &modelarmorpb.DataItem{DataItem: &modelarmorpb.DataItem_Text{Text: chunk.Text}},
	}
	if c.multiLang {
		req.MultiLanguageDetectionMetadata = &modelarmorpb.MultiLanguageDetectionMetadata{
			EnableMultiLanguageDetection: true,
			SourceLanguage:               c.sourceLang,
		}
	}
	resp, err := c.client.SanitizeUserPrompt(ctx, req)
	if err != nil {
		return nil, fmt.Errorf("modelarmor: %s: %w", c.name, err)
	}
	fs, err := c.findings(chunk.Text, resp.GetSanitizationResult())
	if err != nil {
		return nil, fmt.Errorf("modelarmor: %s: %w", c.name, err)
	}
	return fs, nil
}

// Close closes the client if the Classifier created it; a client passed with WithClient stays
// open for its owner. Close is idempotent.
func (c *Classifier) Close() error {
	c.closeOnce.Do(func() {
		if c.ownsClient && c.client != nil {
			c.closeErr = c.client.Close()
		}
	})
	return c.closeErr
}
