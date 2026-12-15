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
	"time"

	"cel.dev/cel-go/cel"
	"cel.dev/cel-go/ext/classify"
	"cel.dev/cel-go/policy"
)

// evalSkill scans and evaluates one skill with session. Up front (prefetch) and on demand differ
// only in when classifiers run: both read signals through the session, so they reach the same
// decisions.
func (e *Engine) evalSkill(session *classify.Session, prg cel.Program, parsed *policy.Policy, rootDir, filePath string, prefetch bool, now time.Time) (*ScannedContent, PolicyResult) {
	sc, err := e.scanSkillFile(session, rootDir, filePath, prefetch)
	if err != nil {
		return nil, PolicyResult{Verdict: "ERROR", Outputs: []string{err.Error()}}
	}
	res := e.EvaluatePolicy(prg, parsed, "", sc, now)
	if !prefetch && sc.doc != nil {
		// Report the signals classified during evaluation.
		sigs := session.Signals(classify.ContentIDOf(sc.doc.content.Body))
		for _, entry := range sigs.Present() {
			spec := e.dict.FormatKey(entry.Key, sigs)
			sc.Signals[spec] = maxFloat(sc.Signals[spec], entry.Confidence)
		}
	}
	return sc, res
}
