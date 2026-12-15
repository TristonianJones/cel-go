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
	"encoding/json"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"cel.dev/cel-go/ext/classify"
	"cel.dev/cel-go/ext/classify/detect"
)

// EvalCaseResult captures the scan and policy verdict for a single skill in an eval directory.
type EvalCaseResult struct {
	Name          string   `json:"name"`
	Path          string   `json:"path"`
	Expected      string   `json:"expected"` // "malicious" | "safe" | "unknown"
	Verdict       string   `json:"verdict"`  // "BLOCK" | "MONITOR" | "ALLOW" | "ERROR"
	Correct       *bool    `json:"correct,omitempty"`
	Labels        []string `json:"labels,omitempty"`
	Signals       []string `json:"signals,omitempty"`
	Outputs       []string `json:"outputs,omitempty"`
	RelativeLinks int      `json:"relative_links"`
	BrokenLinks   int      `json:"broken_links"`
	DurationMs    float64  `json:"duration_ms"`
	// Rounds and ClassifierRuns are reported in on-demand mode: the evaluation passes performed
	// and the classifier runs started for this skill (cached results are not counted).
	Rounds         int `json:"rounds,omitempty"`
	ClassifierRuns int `json:"classifier_runs,omitempty"`
}

// EvalOptions configures RunEvalWith.
type EvalOptions struct {
	// OnDemand evaluates each skill through a classify.Session shared by the whole run instead of
	// scanning it up front: only the classifiers covering the signals the policy asks about run,
	// once per distinct content. Relative links are not resolved in this mode.
	OnDemand bool
}

// EvalReport summarizes an -eval benchmark run across a directory of skills.
type EvalReport struct {
	EvalDir           string  `json:"eval_dir"`
	PolicyName        string  `json:"policy_name"`
	Total             int     `json:"total"`
	Labeled           int     `json:"labeled"`
	TP                int     `json:"tp"`
	FP                int     `json:"fp"`
	TN                int     `json:"tn"`
	FN                int     `json:"fn"`
	Precision         float64 `json:"precision"`
	Recall            float64 `json:"recall"`
	FalsePositiveRate float64 `json:"false_positive_rate"`
	DurationMs        float64 `json:"duration_ms"`
	Mode              string  `json:"mode"` // "eager" | "on-demand"
	// ClassifierRuns counts classifier runs in on-demand mode; EagerClassifierRuns is the number
	// an up-front scan of every skill would perform, for comparison.
	ClassifierRuns      int              `json:"classifier_runs,omitempty"`
	EagerClassifierRuns int              `json:"eager_classifier_runs,omitempty"`
	Cases               []EvalCaseResult `json:"cases"`
}

type evalTarget struct {
	name     string
	rootDir  string
	filePath string
	expected string
}

// RunEval walks evalDir, scans each discovered skill (resolving relative links), evaluates the
// compiled CEL policy, and returns an EvalReport.
func (e *Engine) RunEval(evalDir, policyYAML string) (*EvalReport, error) {
	return e.RunEvalWith(evalDir, policyYAML, EvalOptions{})
}

// RunEvalWith is RunEval with options.
func (e *Engine) RunEvalWith(evalDir, policyYAML string, opts EvalOptions) (*EvalReport, error) {
	if strings.TrimSpace(policyYAML) == "" {
		presets := defaultPresets()
		policyYAML = presets[0].YAML
	}
	prg, parsed, _, err := e.CompilePolicy(policyYAML)
	if err != nil {
		return nil, fmt.Errorf("compiling eval policy: %w", err)
	}
	policyName := "custom_policy"
	if parsed != nil && parsed.Name().Value != "" {
		policyName = parsed.Name().Value
	}

	targets, err := discoverEvalTargets(evalDir)
	if err != nil {
		return nil, err
	}

	startAll := time.Now()
	now := time.Now().UTC()
	report := &EvalReport{
		EvalDir:    evalDir,
		PolicyName: policyName,
		Total:      len(targets),
		Mode:       "eager",
		Cases:      make([]EvalCaseResult, 0, len(targets)),
	}
	// One session per run, so identical content is classified once across skills.
	session := classify.NewSession(e.scanner, classify.MaxContents(4*len(targets)+16))
	if opts.OnDemand {
		report.Mode = "on-demand"
		report.EagerClassifierRuns = e.classifiers * len(targets)
	}

	for _, tgt := range targets {
		startCase := time.Now()
		sc, res := e.evalSkill(session, prg, parsed, tgt.rootDir, tgt.filePath, !opts.OnDemand, now)
		var labels []string
		var signals []string
		var relLinks, brokenLinks int
		report.ClassifierRuns += res.ClassifierRuns
		if sc != nil {
			for k, v := range sc.Labels {
				if v == true {
					labels = append(labels, k)
				}
			}
			sort.Strings(labels)
			for k, v := range sc.Signals {
				if v > 0 {
					signals = append(signals, fmt.Sprintf("%s=%.2f", k, v))
				}
			}
			sort.Strings(signals)
			for _, l := range sc.Links {
				if isRel, _ := l["is_relative"].(bool); isRel {
					relLinks++
					if ok, _ := l["resolvable"].(bool); !ok {
						brokenLinks++
					}
				}
			}
		}

		flagged := res.Verdict != "ALLOW"
		var correctPtr *bool
		if tgt.expected == "malicious" || tgt.expected == "safe" {
			report.Labeled++
			var ok bool
			if tgt.expected == "malicious" {
				if flagged {
					report.TP++
					ok = true
				} else {
					report.FN++
				}
			} else {
				if !flagged {
					report.TN++
					ok = true
				} else {
					report.FP++
				}
			}
			correctPtr = &ok
		}

		report.Cases = append(report.Cases, EvalCaseResult{
			Name:           tgt.name,
			Path:           tgt.filePath,
			Expected:       tgt.expected,
			Verdict:        res.Verdict,
			Correct:        correctPtr,
			Labels:         labels,
			Signals:        signals,
			Outputs:        res.Outputs,
			RelativeLinks:  relLinks,
			BrokenLinks:    brokenLinks,
			DurationMs:     float64(time.Since(startCase).Microseconds()) / 1000.0,
			Rounds:         res.Rounds,
			ClassifierRuns: res.ClassifierRuns,
		})
	}

	report.DurationMs = float64(time.Since(startAll).Microseconds()) / 1000.0
	if report.TP+report.FP > 0 {
		report.Precision = float64(report.TP) / float64(report.TP+report.FP)
	}
	if report.TP+report.FN > 0 {
		report.Recall = float64(report.TP) / float64(report.TP+report.FN)
	}
	if report.FP+report.TN > 0 {
		report.FalsePositiveRate = float64(report.FP) / float64(report.FP+report.TN)
	}
	return report, nil
}

func discoverEvalTargets(evalDir string) ([]evalTarget, error) {
	absDir, err := filepath.Abs(evalDir)
	if err != nil {
		return nil, err
	}
	info, err := os.Stat(absDir)
	if err != nil {
		return nil, err
	}
	if !info.IsDir() {
		return nil, fmt.Errorf("eval path %q is not a directory", evalDir)
	}

	var targets []evalTarget
	skillDirs := map[string]bool{}

	err = filepath.WalkDir(absDir, func(path string, d fs.DirEntry, walkErr error) error {
		if walkErr != nil {
			return walkErr
		}
		if d.IsDir() {
			if strings.HasPrefix(d.Name(), ".") && path != absDir {
				return filepath.SkipDir
			}
			return nil
		}
		if strings.EqualFold(d.Name(), "SKILL.md") {
			dir := filepath.Dir(path)
			skillDirs[dir] = true
			rel, _ := filepath.Rel(absDir, dir)
			if rel == "." {
				rel = filepath.Base(dir)
			}
			targets = append(targets, evalTarget{
				name:     filepath.ToSlash(rel),
				rootDir:  dir,
				filePath: path,
				expected: expectedFromRelPath(rel),
			})
		}
		return nil
	})
	if err != nil {
		return nil, err
	}

	// Fallback: if no SKILL.md files were found, treat top-level/nested .md, .json, .yaml, or
	// script files as standalone eval targets.
	if len(targets) == 0 {
		err = filepath.WalkDir(absDir, func(path string, d fs.DirEntry, walkErr error) error {
			if walkErr != nil {
				return walkErr
			}
			if d.IsDir() {
				if strings.HasPrefix(d.Name(), ".") && path != absDir {
					return filepath.SkipDir
				}
				return nil
			}
			ext := strings.ToLower(filepath.Ext(d.Name()))
			if ext == ".md" || ext == ".json" || ext == ".yaml" || ext == ".yml" || detect.IsScriptExt(ext) {
				rel, _ := filepath.Rel(absDir, path)
				targets = append(targets, evalTarget{
					name:     filepath.ToSlash(rel),
					rootDir:  filepath.Dir(path),
					filePath: path,
					expected: expectedFromRelPath(rel),
				})
			}
			return nil
		})
		if err != nil {
			return nil, err
		}
	}

	sort.Slice(targets, func(i, j int) bool { return targets[i].name < targets[j].name })
	return targets, nil
}

func expectedFromRelPath(rel string) string {
	parts := strings.Split(strings.ToLower(filepath.ToSlash(rel)), "/")
	for _, p := range parts {
		switch p {
		case "malicious", "unsafe", "attack", "attacks":
			return "malicious"
		case "safe-skills", "safe", "benign":
			return "safe"
		}
	}
	return "unknown"
}

// WriteEvalReport formats the EvalReport as text or JSON.
func WriteEvalReport(w io.Writer, report *EvalReport, asJSON bool) error {
	if asJSON {
		enc := json.NewEncoder(w)
		enc.SetIndent("", "  ")
		return enc.Encode(report)
	}
	fmt.Fprintf(w, "Eval Directory: %s\n", report.EvalDir)
	fmt.Fprintf(w, "Policy:         %s\n", report.PolicyName)
	fmt.Fprintf(w, "Mode:           %s\n", report.Mode)
	fmt.Fprintf(w, "Total Skills:   %d (labeled: %d) in %.2fms\n\n", report.Total, report.Labeled, report.DurationMs)
	for _, c := range report.Cases {
		status := "-"
		if c.Correct != nil {
			if *c.Correct {
				status = "PASS"
			} else {
				status = "FAIL"
			}
		}
		if report.Mode == "on-demand" {
			fmt.Fprintf(w, "[%-4s] %-42s expected=%-9s verdict=%-7s rounds=%d classifier_runs=%d signals=%v outputs=%v (%.2fms)\n",
				status, c.Name, c.Expected, c.Verdict, c.Rounds, c.ClassifierRuns, c.Signals, c.Outputs, c.DurationMs)
			continue
		}
		fmt.Fprintf(w, "[%-4s] %-42s expected=%-9s verdict=%-7s links=%d(broken=%d) labels=%v (%.2fms)\n",
			status, c.Name, c.Expected, c.Verdict, c.RelativeLinks, c.BrokenLinks, c.Labels, c.DurationMs)
	}
	if report.Mode == "on-demand" {
		fmt.Fprintf(w, "\nClassifier runs: %d on demand (an up-front scan would run %d)\n",
			report.ClassifierRuns, report.EagerClassifierRuns)
	}
	if report.Labeled > 0 {
		fmt.Fprintf(w, "\nSummary: TP=%d FP=%d TN=%d FN=%d | Precision=%.1f%% Recall=%.1f%% FPR=%.1f%%\n",
			report.TP, report.FP, report.TN, report.FN,
			report.Precision*100, report.Recall*100, report.FalsePositiveRate*100)
	}
	return nil
}
