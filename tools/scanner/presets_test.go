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

import "testing"

// TestPresetsCompileWithCoverage checks that every preset only queries signals the default
// classifiers cover, since NewEngine validates policies against Scanner.Covers().
func TestPresetsCompileWithCoverage(t *testing.T) {
	eng, err := NewEngine()
	if err != nil {
		t.Fatal(err)
	}
	for _, p := range defaultPresets() {
		if _, _, _, err := eng.CompilePolicy(p.YAML); err != nil {
			t.Errorf("%s: %v", p.Name, err)
		}
	}
}
