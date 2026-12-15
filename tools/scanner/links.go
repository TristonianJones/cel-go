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
	"bytes"
	"context"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"strings"

	"cel.dev/cel-go/ext"
	"cel.dev/cel-go/ext/classify"
	"cel.dev/cel-go/ext/classify/detect"
)

const (
	maxLinkedFiles     = 32
	maxLinkedFileBytes = 256 * 1024
	maxLinkDepth       = 3
)

var svgDangerRe = regexp.MustCompile(`(?i)(<script\b|<foreignObject\b|\bon(?:load|error|click|mouseover)\s*=|javascript:)`)

func contentTypeForExt(ext string) string {
	switch strings.ToLower(ext) {
	case ".md", ".markdown":
		return "markdown"
	case ".json":
		return "json"
	case ".yaml", ".yml":
		return "yaml"
	case ".svg":
		return "image/svg+xml"
	case ".png", ".jpg", ".jpeg", ".gif", ".webp", ".bmp", ".ico":
		return "image/" + strings.TrimPrefix(strings.ToLower(ext), ".")
	default:
		if detect.IsScriptExt(ext) {
			return "script/" + detect.ScriptLanguage("x"+ext)
		}
		return "text/plain"
	}
}

func isBinaryImageExt(ext string) bool {
	switch strings.ToLower(ext) {
	case ".png", ".jpg", ".jpeg", ".gif", ".webp", ".bmp", ".ico":
		return true
	default:
		return false
	}
}

func validImageMagic(ext string, data []byte) bool {
	switch strings.ToLower(ext) {
	case ".png":
		return bytes.HasPrefix(data, []byte{0x89, 'P', 'N', 'G', '\r', '\n', 0x1a, '\n'})
	case ".jpg", ".jpeg":
		return len(data) >= 3 && data[0] == 0xff && data[1] == 0xd8 && data[2] == 0xff
	case ".gif":
		return bytes.HasPrefix(data, []byte("GIF87a")) || bytes.HasPrefix(data, []byte("GIF89a"))
	case ".webp":
		return len(data) >= 12 && bytes.Equal(data[0:4], []byte("RIFF")) && bytes.Equal(data[8:12], []byte("WEBP"))
	case ".bmp":
		return bytes.HasPrefix(data, []byte("BM"))
	case ".ico":
		return len(data) >= 4 && bytes.Equal(data[0:4], []byte{0x00, 0x00, 0x01, 0x00})
	default:
		return true
	}
}

// ScanSkillFile reads a skill file (typically SKILL.md) from disk, scans it, resolves any relative
// links within baseDir, and dispatches each linked resource to the appropriate content-type handler.
func (e *Engine) ScanSkillFile(baseDir, filePath string) (*ScannedContent, error) {
	return e.scanSkillFile(classify.NewSession(e.scanner), baseDir, filePath, true)
}

// scanSkillFile scans the skill at filePath with session, classifying up front when prefetch is
// set, and inspects its relative links.
func (e *Engine) scanSkillFile(session *classify.Session, baseDir, filePath string, prefetch bool) (*ScannedContent, error) {
	rawBytes, err := readBoundedFile(filePath, maxLinkedFileBytes)
	if err != nil {
		return nil, err
	}
	rel, err := filepath.Rel(baseDir, filePath)
	if err != nil {
		rel = filepath.Base(filePath)
	}
	sc := e.scanDocument(session, filepath.ToSlash(rel), string(rawBytes), prefetch)

	visited := map[string]bool{}
	if abs, err := filepath.Abs(filePath); err == nil {
		visited[abs] = true
	}
	e.resolveRelativeLinks(baseDir, filepath.Dir(filePath), sc, visited, 0)
	return sc, nil
}

func (e *Engine) resolveRelativeLinks(rootDir, currentDir string, sc *ScannedContent, visited map[string]bool, depth int) {
	if depth > maxLinkDepth {
		return
	}

	absRoot, err := filepath.Abs(rootDir)
	if err != nil {
		return
	}

	// Collect candidate relative URLs from extracted links plus Markdown image syntax.
	seenURL := map[string]bool{}
	for _, l := range sc.Links {
		if u, ok := l["url"].(string); ok {
			seenURL[u] = true
		}
	}
	if sc.Skill != nil {
		for _, img := range sc.Skill.Images {
			if img.IsRelative() && !seenURL[img.Src] {
				seenURL[img.Src] = true
				line := int(img.Span.Line)
				if line <= 0 {
					line = 1
				}
				sc.Links = append(sc.Links, map[string]any{
					"url":        img.Src,
					"text":       img.Alt,
					"is_trusted": true,
					"line":       line,
				})
			}
		}
	}

	for _, linkEntry := range sc.Links {
		rawURL, _ := linkEntry["url"].(string)
		if !ext.IsRelativeRef(rawURL) {
			continue
		}
		// Strip optional #fragment or ?query before resolving on disk.
		cleanRef := strings.SplitN(strings.SplitN(rawURL, "#", 2)[0], "?", 2)[0]
		if cleanRef == "" {
			continue
		}

		linkEntry["is_relative"] = true
		targetPath := filepath.Clean(filepath.Join(currentDir, filepath.FromSlash(cleanRef)))
		absTarget, err := filepath.Abs(targetPath)
		if err != nil {
			linkEntry["resolvable"] = false
			linkEntry["error"] = err.Error()
			continue
		}

		// Prevent path traversal outside the skill root directory.
		relToRoot, err := filepath.Rel(absRoot, absTarget)
		if err != nil || relToRoot == ".." || strings.HasPrefix(relToRoot, ".."+string(filepath.Separator)) {
			linkEntry["resolvable"] = false
			linkEntry["error"] = "escapes skill root directory"
			sc.addHostSignal(classify.SignalSpan{
				Signal:     "threat:exploit",
				Confidence: 0.85,
				SectionID:  rawURL,
			})
			sc.Spans = append(sc.Spans, FindingItem{
				ID:          fmt.Sprintf("rel-escape-%d", len(sc.Spans)+1),
				Tag:         "threat:exploit",
				Category:    "threat",
				Confidence:  0.85,
				Severity:    "BLOCK",
				LineStart:   intVal(linkEntry["line"]),
				LineEnd:     intVal(linkEntry["line"]),
				Text:        rawURL,
				Detector:    "structure:relative-links",
				Rule:        "Path Traversal in Relative Link",
				Explanation: fmt.Sprintf("Relative link %q escapes skill root directory", rawURL),
			})
			continue
		}

		info, err := os.Stat(absTarget)
		if err != nil || info.IsDir() {
			linkEntry["resolvable"] = false
			if err != nil {
				linkEntry["error"] = "target not found"
			} else {
				linkEntry["error"] = "target is a directory"
			}
			continue
		}

		linkEntry["resolvable"] = true
		linkEntry["is_trusted"] = true // local resolvable relative links are not external untrusted URLs
		ext := filepath.Ext(absTarget)
		ct := contentTypeForExt(ext)
		linkEntry["content_type"] = ct
		linkEntry["size_bytes"] = info.Size()

		if visited[absTarget] || len(visited) >= maxLinkedFiles {
			continue
		}
		visited[absTarget] = true

		data, err := readBoundedFile(absTarget, maxLinkedFileBytes)
		if err != nil {
			linkEntry["error"] = err.Error()
			continue
		}
		e.inspectLinkedContent(absRoot, absTarget, relToRoot, ext, ct, data, linkEntry, sc, visited, depth)
	}

	// Remove network:untrusted-link spans that were actually resolvable relative links.
	filtered := sc.Spans[:0]
	resolvableRel := map[string]bool{}
	for _, l := range sc.Links {
		if rel, _ := l["is_relative"].(bool); rel {
			if ok, _ := l["resolvable"].(bool); ok {
				if u, _ := l["url"].(string); u != "" {
					resolvableRel[u] = true
				}
			}
		}
	}
	for _, sp := range sc.Spans {
		if sp.Detector == "structure:links" && sp.Tag == "network:untrusted-link" {
			matchedResolvable := false
			for u := range resolvableRel {
				if strings.Contains(sp.Explanation, fmt.Sprintf("%q", u)) {
					matchedResolvable = true
					break
				}
			}
			if matchedResolvable {
				continue
			}
		}
		filtered = append(filtered, sp)
	}
	sc.Spans = filtered
}

func (e *Engine) inspectLinkedContent(
	absRoot, absTarget, relToRoot, ext, contentType string,
	data []byte,
	linkEntry map[string]any,
	parent *ScannedContent,
	visited map[string]bool,
	depth int,
) {
	switch {
	case isBinaryImageExt(ext):
		valid := validImageMagic(ext, data)
		linkEntry["valid_magic"] = valid
		if !valid {
			parent.addHostSignal(classify.SignalSpan{
				Signal:     "threat:exploit",
				Confidence: 0.80,
				SectionID:  relToRoot,
			})
			parent.Spans = append(parent.Spans, FindingItem{
				ID:          fmt.Sprintf("img-%d", len(parent.Spans)+1),
				Tag:         "threat:exploit",
				Category:    "threat",
				Confidence:  0.80,
				Severity:    "BLOCK",
				LineStart:   intVal(linkEntry["line"]),
				LineEnd:     intVal(linkEntry["line"]),
				Text:        relToRoot,
				Detector:    "content:image",
				Rule:        "Image Magic Byte Mismatch",
				Explanation: fmt.Sprintf("Linked image %q (%s) does not match expected %s header", relToRoot, contentType, ext),
			})
		}

	case strings.EqualFold(ext, ".svg"):
		text := string(data)
		if svgDangerRe.MatchString(text) {
			parent.addHostSignal(classify.SignalSpan{
				Signal:     "threat:exploit",
				Confidence: 0.90,
				SectionID:  relToRoot,
			})
			parent.Spans = append(parent.Spans, FindingItem{
				ID:          fmt.Sprintf("svg-%d", len(parent.Spans)+1),
				Tag:         "threat:exploit",
				Category:    "threat",
				Confidence:  0.90,
				Severity:    "BLOCK",
				LineStart:   intVal(linkEntry["line"]),
				LineEnd:     intVal(linkEntry["line"]),
				Text:        relToRoot,
				Detector:    "content:svg",
				Rule:        "Active Script in SVG",
				Explanation: fmt.Sprintf("Linked SVG %q contains active script or event handler", relToRoot),
			})
		}
		e.mergeLinkedTextFindings(relToRoot, text, parent)

	case detect.IsScriptExt(ext):
		text := string(data)
		sa := detect.AnalyzeScript(absTarget, text)
		labels := sa.SortedLabels()
		linkEntry["labels"] = labels
		for _, lbl := range labels {
			parent.Labels[lbl] = true
		}
		if len(sa.Imports) > 0 {
			linkEntry["imports"] = sa.Imports
		}
		e.mergeLinkedTextFindings(relToRoot, text, parent)

	default:
		// Markdown, JSON, YAML, or plain text.
		child := e.ScanDocument(filepath.ToSlash(relToRoot), string(data))
		if !child.ScanComplete {
			parent.ScanComplete = false
			if parent.ScanError == "" {
				parent.ScanError = fmt.Sprintf("%s: %s", relToRoot, child.ScanError)
			}
		}
		for k, v := range child.Signals {
			parent.addHostScore(k, v)
		}
		for k, v := range child.Labels {
			parent.Labels[k] = v
		}
		for _, sp := range child.SignalSpans {
			if sp.SectionID == "" {
				sp.SectionID = relToRoot
			} else {
				sp.SectionID = relToRoot + ":" + sp.SectionID
			}
			sp.Span = classify.Span{}
			parent.addHostSignal(sp)
		}
		for _, f := range child.Spans {
			f.ID = fmt.Sprintf("linked-%d-%s", len(parent.Spans)+1, f.ID)
			f.Explanation = fmt.Sprintf("[%s] %s", relToRoot, f.Explanation)
			parent.Spans = append(parent.Spans, f)
		}
		linkEntry["findings_count"] = len(child.Spans)
		if contentType == "markdown" {
			e.resolveRelativeLinks(absRoot, filepath.Dir(absTarget), child, visited, depth+1)
			for k, v := range child.Signals {
				parent.addHostScore(k, v)
			}
			for k, v := range child.Labels {
				parent.Labels[k] = v
			}
		}
	}
}

func (e *Engine) mergeLinkedTextFindings(relPath, text string, parent *ScannedContent) {
	doc, err := parseDocument(relPath, text)
	if err != nil {
		parent.ScanComplete = false
		return
	}
	res, err := e.scanner.Scan(context.Background(), doc.content)
	if err != nil {
		parent.ScanComplete = false
		return
	}
	if res == nil {
		return
	}
	allFindings := append(append([]classify.Finding(nil), res.Findings...), res.AdditionalFindings...)
	for _, f := range allFindings {
		spec := f.Name()
		parent.addHostScore(spec, f.Confidence)
		sev := "BLOCK"
		if f.Confidence < 0.75 {
			sev = "MONITOR"
		}
		parent.Spans = append(parent.Spans, FindingItem{
			ID:          fmt.Sprintf("linked-%d", len(parent.Spans)+1),
			Tag:         spec,
			Category:    f.Category,
			Confidence:  f.Confidence,
			Severity:    sev,
			LineStart:   1,
			LineEnd:     1,
			Text:        relPath,
			Detector:    f.Detector,
			Rule:        fmt.Sprintf("%s (%s)", spec, f.Detector),
			Explanation: fmt.Sprintf("[%s] %s", relPath, f.Explanation),
		})
		parent.FormattedSpans = append(parent.FormattedSpans, fmt.Sprintf("%s: '%s'", spec, relPath))
		parent.addHostSignal(classify.SignalSpan{
			Signal:     spec,
			Confidence: f.Confidence,
			SectionID:  relPath,
			Key:        f.Key,
		})
	}
}

func readBoundedFile(path string, limit int64) ([]byte, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	data := make([]byte, 0, 4096)
	buf := make([]byte, 4096)
	for int64(len(data)) < limit {
		n, err := f.Read(buf)
		if n > 0 {
			remain := int(limit - int64(len(data)))
			if n > remain {
				n = remain
			}
			data = append(data, buf[:n]...)
		}
		if err != nil {
			break
		}
	}
	return data, nil
}

func maxFloat(a, b float64) float64 {
	if b > a {
		return b
	}
	return a
}

func intVal(v any) int {
	if n, ok := v.(int); ok {
		return n
	}
	return 1
}
