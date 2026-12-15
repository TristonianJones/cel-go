// Copyright 2026 Google LLC
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//    https://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

package main

import (
	"context"
	"fmt"
	"strings"

	"cel.dev/cel-go/ext/classify"
)

// TierMode controls how a TieredClassifier composes findings across ordered tiers.
type TierMode string

const (
	// TierAll runs every tier and returns the union of all findings.
	TierAll TierMode = "all"
	// TierShortCircuit runs tiers in order and stops as soon as a tier produces a finding with
	// confidence >= HighThreshold.
	TierShortCircuit TierMode = "short-circuit"
	// TierConsensus runs all tiers and keeps findings agreed upon by at least MinVotes distinct
	// tiers (matching on category:tag).
	TierConsensus TierMode = "consensus"
	// TierFallback runs tier 1 first and invokes subsequent tiers only when the prior tier produced
	// no findings or only ambiguous findings (confidence in [LowThreshold, HighThreshold)).
	TierFallback TierMode = "fallback"
)

// TieredOptions configures thresholds and voting for TieredClassifier.
type TieredOptions struct {
	Mode          TierMode
	HighThreshold float64
	LowThreshold  float64
	MinVotes      int
}

// TieredClassifier composes multiple classify.Classifier instances according to a TierMode.
type TieredClassifier struct {
	tiers []classify.Classifier
	opts  TieredOptions
}

// NewTieredClassifier constructs a TieredClassifier with sensible defaults.
func NewTieredClassifier(opts TieredOptions, tiers ...classify.Classifier) (*TieredClassifier, error) {
	if opts.Mode == "" {
		opts.Mode = TierAll
	}
	switch opts.Mode {
	case TierAll, TierShortCircuit, TierConsensus, TierFallback:
	default:
		return nil, fmt.Errorf("unknown tier mode %q (want all, short-circuit, consensus, or fallback)", opts.Mode)
	}
	if opts.HighThreshold <= 0 {
		opts.HighThreshold = 0.85
	}
	if opts.LowThreshold <= 0 {
		opts.LowThreshold = 0.40
	}
	if opts.MinVotes <= 0 {
		opts.MinVotes = 2
	}
	if opts.Mode == TierConsensus && len(tiers) < opts.MinVotes {
		opts.MinVotes = len(tiers)
	}
	return &TieredClassifier{
		tiers: tiers,
		opts:  opts,
	}, nil
}

// Name implements classify.Classifier.
func (tc *TieredClassifier) Name() string {
	return "tiered:" + string(tc.opts.Mode)
}

// Covers implements classify.Classifier, returning the normalized union of all tier coverages.
func (tc *TieredClassifier) Covers() []classify.TagKey {
	var keys []classify.TagKey
	for _, t := range tc.tiers {
		keys = append(keys, t.Covers()...)
	}
	return classify.NormalizeTagKeys(keys)
}

// Classify implements classify.Classifier using the configured TierMode.
func (tc *TieredClassifier) Classify(ctx context.Context, chunk classify.Chunk) ([]classify.Finding, error) {
	switch tc.opts.Mode {
	case TierShortCircuit:
		return tc.classifyShortCircuit(ctx, chunk)
	case TierConsensus:
		return tc.classifyConsensus(ctx, chunk)
	case TierFallback:
		return tc.classifyFallback(ctx, chunk)
	default:
		return tc.classifyAll(ctx, chunk)
	}
}

func (tc *TieredClassifier) classifyAll(ctx context.Context, chunk classify.Chunk) ([]classify.Finding, error) {
	var all []classify.Finding
	for _, t := range tc.tiers {
		fs, err := t.Classify(ctx, chunk)
		if err != nil {
			return nil, err
		}
		all = append(all, fs...)
	}
	return all, nil
}

func (tc *TieredClassifier) classifyShortCircuit(ctx context.Context, chunk classify.Chunk) ([]classify.Finding, error) {
	var collected []classify.Finding
	for _, t := range tc.tiers {
		fs, err := t.Classify(ctx, chunk)
		if err != nil {
			return nil, err
		}
		collected = append(collected, fs...)
		for _, f := range fs {
			if f.Confidence >= tc.opts.HighThreshold {
				return collected, nil
			}
		}
	}
	return collected, nil
}

func (tc *TieredClassifier) classifyFallback(ctx context.Context, chunk classify.Chunk) ([]classify.Finding, error) {
	var collected []classify.Finding
	for _, t := range tc.tiers {
		fs, err := t.Classify(ctx, chunk)
		if err != nil {
			return nil, err
		}
		collected = append(collected, fs...)
		if len(fs) > 0 && !hasAmbiguous(fs, tc.opts.LowThreshold, tc.opts.HighThreshold) {
			return collected, nil
		}
	}
	return collected, nil
}

func (tc *TieredClassifier) classifyConsensus(ctx context.Context, chunk classify.Chunk) ([]classify.Finding, error) {
	type voteBucket struct {
		voters   map[int]bool
		findings []classify.Finding
	}
	buckets := map[string]*voteBucket{}
	var order []string

	for idx, t := range tc.tiers {
		fs, err := t.Classify(ctx, chunk)
		if err != nil {
			return nil, err
		}
		for _, f := range fs {
			key := strings.ToLower(f.Category + ":" + f.Tag)
			b, ok := buckets[key]
			if !ok {
				b = &voteBucket{voters: map[int]bool{}}
				buckets[key] = b
				order = append(order, key)
			}
			b.voters[idx] = true
			b.findings = append(b.findings, f)
		}
	}

	var out []classify.Finding
	for _, key := range order {
		b := buckets[key]
		if len(b.voters) < tc.opts.MinVotes {
			continue
		}
		// Keep the highest-confidence representative finding for the agreed category:tag.
		best := b.findings[0]
		for _, f := range b.findings[1:] {
			if f.Confidence > best.Confidence {
				best = f
			}
		}
		best.Explanation = fmt.Sprintf("[consensus %d/%d] %s", len(b.voters), len(tc.tiers), best.Explanation)
		out = append(out, best)
	}
	return out, nil
}

func hasAmbiguous(fs []classify.Finding, low, high float64) bool {
	for _, f := range fs {
		if f.Confidence >= low && f.Confidence < high {
			return true
		}
	}
	return false
}
