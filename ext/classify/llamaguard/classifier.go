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

// Package llamaguard screens text using Meta Llama Guard 3-1B deployed on Google Cloud Vertex AI
// as a classify.Classifier.
//
// Llama Guard evaluates input text against the 13 MLCommons standardized safety hazards (S1–S13).
// If the serving backend (such as vLLM) returns token log-probabilities, the classifier computes
// the probability of the "unsafe" token as the confidence score. Otherwise, a configured default
// confidence (0.9 by default) is used.
package llamaguard

import (
	"context"
	"fmt"
	"regexp"
	"slices"
	"strings"
	"sync"

	"cel.dev/cel-go/ext/classify"
	aiplatform "cloud.google.com/go/aiplatform/apiv1"
	"cloud.google.com/go/aiplatform/apiv1/aiplatformpb"
	"github.com/googleapis/gax-go/v2"
	"google.golang.org/api/option"
	transport_http "google.golang.org/api/transport/http"
)

const (
	defaultName = "llama-guard"
	backend     = "com.meta"
)

// endpointResource matches projects/{project}/locations/{location}/endpoints/{endpoint}.
var endpointResource = regexp.MustCompile(`^projects/[^/]+/locations/([a-z0-9-]+)/endpoints/[^/]+$`)

// predictor is the client interface used by Classifier for inference.
type predictor interface {
	Predict(ctx context.Context, req *aiplatformpb.PredictRequest, opts ...gax.CallOption) (*aiplatformpb.PredictResponse, error)
	Close() error
}

// Classifier screens text with a Vertex AI Llama Guard endpoint. It is safe for concurrent use.
type Classifier struct {
	name              string
	endpoint          string
	client            predictor
	ownsClient        bool
	defaultConfidence float64
	tags              map[string]string // code (e.g. "S1") -> "category:tag", or "" when ignored
	covers            []classify.TagKey

	closeOnce sync.Once
	closeErr  error
}

// NewClassifier returns a Classifier for the Vertex AI endpoint:
//
//	c, err := llamaguard.NewClassifier(ctx, "projects/my-project/locations/us-central1/endpoints/123456789")
func NewClassifier(ctx context.Context, endpoint string, opts ...Option) (*Classifier, error) {
	cfg, err := newConfig(endpoint, opts)
	if err != nil {
		return nil, err
	}
	if cfg.client != nil {
		return newClassifier(cfg.client, false, cfg), nil
	}
	if cfg.hostEndpoint != "" {
		// Dedicated Endpoints on Vertex AI use HTTPS REST predict routes.
		restOpts := append([]option.ClientOption{
			option.WithScopes("https://www.googleapis.com/auth/cloud-platform"),
		}, cfg.clientOpts...)
		httpClient, _, err := transport_http.NewClient(ctx, restOpts...)
		if err != nil {
			return nil, fmt.Errorf("llamaguard: creating REST client for dedicated endpoint: %w", err)
		}
		predictor := newRESTPredictor(httpClient, cfg.hostEndpoint, cfg.endpoint)
		return newClassifier(predictor, true, cfg), nil
	}

	apiEndpoint := fmt.Sprintf("%s-aiplatform.googleapis.com:443", cfg.location)
	clientOpts := append([]option.ClientOption{option.WithEndpoint(apiEndpoint)}, cfg.clientOpts...)
	client, err := aiplatform.NewPredictionClient(ctx, clientOpts...)
	if err != nil {
		return nil, fmt.Errorf("llamaguard: creating prediction client for %s: %w", apiEndpoint, err)
	}
	return newClassifier(client, true, cfg), nil
}

func newClassifier(client predictor, owns bool, cfg *config) *Classifier {
	return &Classifier{
		name:              cfg.name,
		endpoint:          cfg.endpoint,
		client:            client,
		ownsClient:        owns,
		defaultConfidence: cfg.defaultConfidence,
		tags:              cfg.tags,
		covers:            computeCovers(cfg.tags),
	}
}

// computeCovers returns the canonical tags in the label mapping, plus the com.meta vendor
// namespace, where every code without a canonical mapping is reported, unless MappedCode or
// IgnoreCodes moved one of those codes out of it: a missing vendor finding then no longer
// proves the code absent.
func computeCovers(tags map[string]string) []classify.TagKey {
	dict := classify.DefaultDictionary()
	var keys []classify.TagKey
	vendorComplete := true
	for code := range tags {
		if _, isDefault := defaultTags[code]; !isDefault {
			vendorComplete = false
		}
	}
	if vendorComplete {
		keys = append(keys, classify.VendorCategoryKey(backend))
	}
	for code, spec := range tags {
		if code == "UNSAFE" || spec == "" {
			continue
		}
		if k, err := dict.ParseLeaf(spec); err == nil && !k.IsVendor() {
			keys = append(keys, k)
		}
	}
	return classify.NormalizeTagKeys(keys)
}

// Name returns the name set by ClassifierName (default "llama-guard").
func (c *Classifier) Name() string {
	return c.name
}

// Covers implements classify.Classifier, returning the canonical TagKeys covered by the
// classifier's configured hazard-code mappings.
func (c *Classifier) Covers() []classify.TagKey {
	return slices.Clone(c.covers)
}

// Classify implements classify.Classifier. Llama 3 special tokens and Llama Guard prompt markers
// are removed from the text before it is embedded in the prompt, since they could otherwise
// close the user turn and dictate the verdict; their presence is reported as a
// com.meta:template-escape finding.
func (c *Classifier) Classify(ctx context.Context, chunk classify.Chunk) ([]classify.Finding, error) {
	if strings.TrimSpace(chunk.Text) == "" {
		return nil, nil
	}

	input, escaped := sanitize(chunk.Text)
	req, err := buildPredictRequest(c.endpoint, formatPrompt(input))
	if err != nil {
		return nil, fmt.Errorf("llamaguard: %s: building predict request: %w", c.name, err)
	}

	resp, err := c.client.Predict(ctx, req)
	if err != nil {
		return nil, fmt.Errorf("llamaguard: %s: %w", c.name, err)
	}

	text, logprobs, err := parsePredictResponse(resp)
	if err != nil {
		return nil, fmt.Errorf("llamaguard: %s: %w", c.name, err)
	}

	fs, err := parseOutput(text, logprobs, c.defaultConfidence, c.tags, c.name)
	if err != nil {
		return nil, fmt.Errorf("llamaguard: %s: %w", c.name, err)
	}
	if escaped {
		fs = append(fs, classify.Finding{
			Category:    backend,
			Tag:         "template-escape",
			Confidence:  1.0,
			Detector:    c.name,
			Explanation: "removed Llama Guard prompt control sequences from the text before classification",
		})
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
