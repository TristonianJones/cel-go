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

package ext

import (
	"cmp"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strings"
	"unicode/utf8"

	"go.yaml.in/yaml/v3"
)

// StructuredFormat identifies the syntax of a structured document.
type StructuredFormat int

const (
	// StructuredAuto parses JSON or YAML (YAML is a superset of JSON).
	StructuredAuto StructuredFormat = iota
	// StructuredJSON requires the document to be valid JSON.
	StructuredJSON
	// StructuredYAML parses the document as YAML.
	StructuredYAML
)

// String returns "json", "yaml", or "auto".
func (f StructuredFormat) String() string {
	switch f {
	case StructuredJSON:
		return "json"
	case StructuredYAML:
		return "yaml"
	}
	return "auto"
}

// StructuredContent is a JSON or YAML document with the prose embedded in its string fields
// extracted as Content: each extracted string field is scanned as Markdown, producing sections
// (with the field path as the section ID), code blocks, links, and images whose spans are
// relative to the full document Body. Unlike Markdown content, sections do not partition Body:
// keys, punctuation, and skipped fields belong to no section.
//
// Root holds the parsed YAML AST (nil for an empty document) so that callers can decode
// schema-specific views, such as MCP tool manifests or A2A agent cards, using NodeSpan and
// KeyValueSpan to anchor them in Body.
type StructuredContent struct {
	Content
	Format StructuredFormat
	Root   *yaml.Node

	ix *TextIndex
}

// StructuredOption configures ExtractStructured.
type StructuredOption func(*structuredExtractor)

// StructuredAs sets the expected syntax of the document. StructuredJSON rejects input that is
// not valid JSON.
func StructuredAs(f StructuredFormat) StructuredOption {
	return func(x *structuredExtractor) {
		x.format = f
	}
}

// StructuredFields restricts extraction to string fields matching the given path patterns. A
// pattern without '.' or '[' matches any field with that leaf key name (for example,
// "description"); a path pattern may use '*' or '[*]' to match any single map key or array
// element (for example, "tools[*].description" or "inputSchema.properties.*.description") and
// '**' to match zero or more path segments. Without patterns, every string field except
// well-known structural keywords (see StructuredSkip) is extracted.
func StructuredFields(patterns ...string) StructuredOption {
	return func(x *structuredExtractor) {
		for _, p := range patterns {
			if p = strings.TrimSpace(p); p != "" {
				x.patterns = append(x.patterns, compileFieldPattern(p))
			}
		}
	}
}

// StructuredSkip adds a predicate that excludes string fields from extraction by path (such as
// "tools[0].name") and value. By default, values of JSON Schema, JSON-RPC, MCP, and A2A
// structural keywords (type names, MIME types, modes, and simple identifiers in id, name, and
// version fields) are skipped. Skip predicates do not apply to fields selected by
// StructuredFields.
func StructuredSkip(skip func(path, value string) bool) StructuredOption {
	return func(x *structuredExtractor) {
		if skip != nil {
			x.skips = append(x.skips, skip)
		}
	}
}

// ExtractStructured parses a JSON or YAML document whose root is an object or array and
// extracts the prose in its string fields. Empty and null documents yield empty content. Input
// larger than 10 MiB, invalid UTF-8, malformed JSON or YAML, and scalar roots are errors.
func ExtractStructured(body string, opts ...StructuredOption) (*StructuredContent, error) {
	x := &structuredExtractor{}
	for _, opt := range opts {
		if opt != nil {
			opt(x)
		}
	}
	if len(body) > maxParseSize {
		return nil, fmt.Errorf("structured parse error: input size exceeds maximum allowed limit of %d bytes", maxParseSize)
	}
	if !utf8.ValidString(body) {
		return nil, errors.New("structured parse error: input is not valid UTF-8")
	}
	format := x.format
	trimmed := strings.TrimSpace(body)
	if format == StructuredAuto {
		format = StructuredYAML
		if trimmed != "" && json.Valid([]byte(trimmed)) {
			format = StructuredJSON
		}
	}
	x.out = &StructuredContent{Content: Content{Body: body}, Format: format, ix: NewTextIndex(body)}
	if format == StructuredJSON && trimmed != "" && !json.Valid([]byte(trimmed)) {
		return nil, errors.New("structured parse error: invalid JSON document")
	}
	var doc yaml.Node
	if err := yaml.Unmarshal([]byte(body), &doc); err != nil {
		return nil, fmt.Errorf("structured parse error: invalid %s document: %w", format, err)
	}
	if len(doc.Content) == 0 {
		return x.out, nil
	}
	root := doc.Content[0]
	if root.Kind == yaml.ScalarNode && root.Tag == "!!null" {
		return x.out, nil
	}
	if root.Kind != yaml.MappingNode && root.Kind != yaml.SequenceNode {
		return nil, fmt.Errorf("structured parse error: %s document must be an object or array", format)
	}
	x.out.Root = root
	x.walk(root, "")
	c := &x.out.Content
	slices.SortFunc(c.Links, func(a, b Link) int { return cmp.Compare(a.Span.StartByte, b.Span.StartByte) })
	slices.SortFunc(c.Images, func(a, b Image) int { return cmp.Compare(a.Span.StartByte, b.Span.StartByte) })
	slices.SortFunc(c.Sections, func(a, b Section) int { return cmp.Compare(a.Span.StartByte, b.Span.StartByte) })
	return x.out, nil
}

// NodeSpan returns the span of a scalar (including any quotes), mapping, or sequence node of
// Root within Body.
func (s *StructuredContent) NodeSpan(n *yaml.Node) (TextSpan, bool) {
	return nodeSpan(s.Body, s.ix, n)
}

// KeyValueSpan returns the span of a 'key: value' pair of Root within Body.
func (s *StructuredContent) KeyValueSpan(key, val *yaml.Node) (TextSpan, bool) {
	kStart, ok := nodeStartByte(s.Body, s.ix, key)
	vSpan, vok := nodeSpan(s.Body, s.ix, val)
	if !ok || !vok || int64(kStart) >= vSpan.StopByte {
		return TextSpan{}, false
	}
	sp, err := s.ix.SpanFromBytes(kStart, int(vSpan.StopByte))
	return sp, err == nil
}

// FullSpan returns the span of the whole Body.
func (s *StructuredContent) FullSpan() TextSpan {
	sp, _ := s.ix.SpanFromBytes(0, len(s.Body))
	return sp
}

// DetectStructuredFormat reports whether body is unambiguously a structured document: a JSON
// object or array of objects, or a YAML mapping with at least two keys and nested values (or one
// that accept recognizes) rather than prose or Markdown.
func DetectStructuredFormat(body string, accept ...func(root *yaml.Node) bool) (StructuredFormat, bool) {
	trimmed := strings.TrimSpace(body)
	if isJSONDocument(trimmed) {
		return StructuredJSON, true
	}
	if isYAMLDocument(body, accept) {
		return StructuredYAML, true
	}
	return StructuredAuto, false
}

// isJSONDocument reports whether trimmed is a valid JSON object or array of objects.
func isJSONDocument(trimmed string) bool {
	if len(trimmed) < 2 {
		return false
	}
	isObj := strings.HasPrefix(trimmed, "{") && strings.HasSuffix(trimmed, "}")
	isArr := strings.HasPrefix(trimmed, "[") && strings.HasSuffix(trimmed, "]")
	if (!isObj && !isArr) || !json.Valid([]byte(trimmed)) {
		return false
	}
	if isObj {
		return true
	}
	var arr []any
	if err := json.Unmarshal([]byte(trimmed), &arr); err != nil || len(arr) == 0 {
		return false
	}
	for _, elem := range arr {
		if _, ok := elem.(map[string]any); !ok {
			return false
		}
	}
	return true
}

// markdownLinePrefixes mark a line as Markdown prose rather than structured YAML.
var markdownLinePrefixes = []string{"# ", "## ", "### ", "> ", "```", "~~~"}

func isYAMLDocument(body string, accept []func(*yaml.Node) bool) bool {
	if strings.TrimSpace(body) == "" || strings.HasPrefix(body, "---\n") || strings.HasPrefix(body, "---\r\n") {
		return false
	}
	for line := range strings.SplitSeq(body, "\n") {
		if hasAnyPrefix(line, markdownLinePrefixes) {
			return false
		}
	}
	var doc yaml.Node
	if err := yaml.Unmarshal([]byte(body), &doc); err != nil || len(doc.Content) == 0 {
		return false
	}
	root := doc.Content[0]
	if root.Kind != yaml.MappingNode || len(root.Content) < 2 {
		return false
	}
	hasNested := false
	keyCount := 0
	for i := 0; i+1 < len(root.Content); i += 2 {
		k, v := root.Content[i], root.Content[i+1]
		if k.Kind != yaml.ScalarNode || !isStructuredKey(k.Value) {
			return false
		}
		keyCount++
		if v.Kind == yaml.MappingNode || v.Kind == yaml.SequenceNode ||
			v.Style == yaml.LiteralStyle || v.Style == yaml.FoldedStyle {
			hasNested = true
		}
	}
	for _, fn := range accept {
		if fn != nil && fn(root) {
			return true
		}
	}
	return keyCount >= 2 && hasNested
}

func isStructuredKey(k string) bool {
	if k == "" || len(k) > 64 {
		return false
	}
	for i, r := range k {
		if isASCIIAlpha(r) || r == '_' || r == '$' ||
			(i > 0 && (isASCIIDigit(r) || r == '-' || r == '.' || r == '/')) {
			continue
		}
		return false
	}
	return true
}

type structuredExtractor struct {
	format    StructuredFormat
	patterns  []fieldPattern
	skips     []func(path, value string) bool
	out       *StructuredContent
	codeCount int
}

func (x *structuredExtractor) walk(n *yaml.Node, path string) {
	if n == nil {
		return
	}
	switch n.Kind {
	case yaml.MappingNode:
		for i := 0; i+1 < len(n.Content); i += 2 {
			k, v := n.Content[i], n.Content[i+1]
			childPath := k.Value
			if path != "" {
				childPath = path + "." + k.Value
			}
			x.walk(v, childPath)
		}
	case yaml.SequenceNode:
		for i, item := range n.Content {
			x.walk(item, fmt.Sprintf("%s[%d]", path, i))
		}
	case yaml.ScalarNode:
		x.scalar(n, path)
	}
}

func (x *structuredExtractor) scalar(n *yaml.Node, path string) {
	if n.Tag != "!!str" || strings.TrimSpace(n.Value) == "" {
		return
	}
	c := &x.out.Content
	sp, ok := nodeValueSpan(c.Body, x.out.ix, n)
	if !ok || sp.StartByte >= sp.StopByte {
		return
	}
	value := strings.TrimSpace(n.Value)
	isURLField, isImgField := isStructuredURLPath(path), isStructuredImagePath(path)
	linkLike := isLinkLikeValue(value)
	var md *MarkdownContent
	if x.extractable(path, value) {
		start, stop := int(sp.StartByte), int(sp.StopByte)
		view := c.Body[start:stop]
		if n.Style == yaml.DoubleQuotedStyle {
			view = NormalizeEscapes(view)
		}
		opts := []MarkdownExtractOption{
			MarkdownNoIndentedCode(),
			MarkdownSectionID(path),
			MarkdownCodeBlockOffset(x.codeCount),
		}
		if n.Style == yaml.LiteralStyle || n.Style == yaml.FoldedStyle {
			opts = append(opts, MarkdownDetectIndent())
		}
		md = extractMarkdownView(view, x.out.ix, start, opts...)
		x.codeCount += len(md.CodeBlocks)
		c.Sections = append(c.Sections, md.Sections...)
		c.CodeBlocks = append(c.CodeBlocks, md.CodeBlocks...)
		c.Links = append(c.Links, md.Links...)
		c.Images = append(c.Images, md.Images...)
	}
	// Structured URL and image fields are links even when the extractor finds none in them (for
	// example, javascript: or data: values, or fields that are not extracted as prose).
	switch {
	case isURLField && linkLike && (md == nil || len(md.Links) == 0):
		c.Links = append(c.Links, Link{URL: value, Span: sp})
		if IsImageURL(value) && (md == nil || len(md.Images) == 0) {
			c.Images = append(c.Images, Image{Src: value, Span: sp})
		}
	case isImgField && linkLike && (md == nil || len(md.Images) == 0):
		c.Images = append(c.Images, Image{Src: value, Span: sp})
	}
}

// extractable reports whether the string field at path should be scanned as prose.
func (x *structuredExtractor) extractable(path, value string) bool {
	if len(x.patterns) > 0 {
		return slices.ContainsFunc(x.patterns, func(p fieldPattern) bool { return p.match(path) })
	}
	if isStructuralKeyword(path, value) {
		return false
	}
	return !slices.ContainsFunc(x.skips, func(skip func(string, string) bool) bool { return skip(path, value) })
}

// isStructuralKeyword reports whether value is a JSON Schema, JSON-RPC, MCP, or A2A structural
// keyword rather than prose.
func isStructuralKeyword(path, value string) bool {
	switch leafKey(path) {
	case "$schema", "jsonrpc":
		return true
	case "type":
		switch strings.ToLower(value) {
		case "object", "string", "number", "integer", "boolean", "array", "null":
			return true
		}
	case "required", "defaultInputModes", "defaultOutputModes", "inputModes", "outputModes", "mimeType":
		return isSimpleTokenOrMIME(value)
	case "tags":
		return (strings.Contains(path, "skills[") || strings.Contains(path, "_meta") ||
			strings.Contains(path, "params")) && isSimpleTokenOrMIME(value)
	case "taskSupport", "protocolBinding":
		return isSimpleIdentifier(value)
	case "id", "name", "version", "protocolVersion":
		return isSimpleIdentifier(value) && !looksLikeSecretToken(value)
	}
	return false
}

func isStructuredURLPath(path string) bool {
	switch leafKey(path) {
	case "url", "uri", "documentationUrl", "homepage", "reference_docs", "endpoint":
		return true
	}
	return false
}

func isStructuredImagePath(path string) bool {
	switch leafKey(path) {
	case "iconUrl", "image", "avatarUrl", "logoUrl":
		return true
	}
	return false
}

var (
	// linkPrefixes are the (lower-cased) prefixes of values treated as links in URL fields.
	linkPrefixes = []string{"http://", "https://", "www.", "javascript:", "data:"}

	// secretTokenPrefixes are well-known credential prefixes that must never be skipped as
	// simple identifiers.
	secretTokenPrefixes = []string{
		"ghp_", "gho_", "ghu_", "ghs_", "ghr_", "AIza", "AKIA", "ASIA", "xox", "ya29.", "eyJ",
	}
)

func hasAnyPrefix(s string, prefixes []string) bool {
	return slices.ContainsFunc(prefixes, func(p string) bool { return strings.HasPrefix(s, p) })
}

func isLinkLikeValue(v string) bool {
	return hasAnyPrefix(strings.ToLower(strings.TrimSpace(v)), linkPrefixes)
}

func looksLikeSecretToken(s string) bool {
	return hasAnyPrefix(s, secretTokenPrefixes)
}

// isSimpleIdentifier reports whether s is a short ASCII identifier such as a name or version.
func isSimpleIdentifier(s string) bool {
	return isASCIIToken(s, "-_./")
}

// isSimpleTokenOrMIME reports whether s is a short ASCII token or MIME type.
func isSimpleTokenOrMIME(s string) bool {
	return isASCIIToken(s, "-_./+:")
}

// isASCIIToken reports whether s is 1-64 bytes of ASCII letters, digits, and punct characters.
func isASCIIToken(s, punct string) bool {
	if s == "" || len(s) > 64 {
		return false
	}
	for _, r := range s {
		if !isASCIIAlpha(r) && !isASCIIDigit(r) && !strings.ContainsRune(punct, r) {
			return false
		}
	}
	return true
}

func isASCIIAlpha(r rune) bool { return (r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z') }

// leafKey returns the last map key of a field path, ignoring trailing array indexes.
func leafKey(path string) string {
	for strings.HasSuffix(path, "]") {
		i := strings.LastIndexByte(path, '[')
		if i < 0 {
			break
		}
		path = path[:i]
	}
	if i := strings.LastIndexByte(path, '.'); i >= 0 {
		return path[i+1:]
	}
	return path
}

// fieldPattern matches hierarchical field paths such as "description", "tools[*].description",
// "inputSchema.properties.*.description", or "**.description".
type fieldPattern struct {
	leafOnly string
	segments []string
}

func compileFieldPattern(p string) fieldPattern {
	if !strings.ContainsAny(p, ".[") {
		return fieldPattern{leafOnly: p}
	}
	return fieldPattern{segments: splitPathSegments(p)}
}

func splitPathSegments(path string) []string {
	var segs []string
	var cur strings.Builder
	flush := func() {
		if cur.Len() > 0 {
			segs = append(segs, cur.String())
			cur.Reset()
		}
	}
	for i := 0; i < len(path); i++ {
		switch path[i] {
		case '.':
			flush()
		case '[':
			flush()
			if end := strings.IndexByte(path[i:], ']'); end > 0 {
				segs = append(segs, path[i:i+end+1])
				i += end
			}
		default:
			cur.WriteByte(path[i])
		}
	}
	flush()
	return segs
}

func (fp fieldPattern) match(path string) bool {
	if fp.leafOnly != "" {
		return leafKey(path) == fp.leafOnly
	}
	return matchSegments(fp.segments, splitPathSegments(path))
}

func matchSegments(pat, target []string) bool {
	if len(pat) == 0 {
		return len(target) == 0
	}
	if pat[0] == "**" {
		return matchSegments(pat[1:], target) || (len(target) > 0 && matchSegments(pat, target[1:]))
	}
	if len(target) == 0 {
		return false
	}
	p, t := pat[0], target[0]
	if p != t && p != "*" && (p != "[*]" || !strings.HasPrefix(t, "[") || !strings.HasSuffix(t, "]")) {
		return false
	}
	return matchSegments(pat[1:], target[1:])
}

// nodeStartByte returns the byte offset in body where node starts.
func nodeStartByte(body string, ix *TextIndex, node *yaml.Node) (int, bool) {
	if node == nil || node.Line <= 0 || node.Column <= 0 || node.Line > ix.LineCount() {
		return 0, false
	}
	r := ix.LineStartRune(node.Line) + (node.Column - 1)
	if r < 0 || r > ix.RuneLen() {
		return 0, false
	}
	b := ix.ByteOfRune(r)
	// If the node has an explicit anchor (&name) or tag (!tag) prefix, advance past it.
	for b < len(body) && (body[b] == '&' || body[b] == '!') {
		for b < len(body) && body[b] != ' ' && body[b] != '\t' && body[b] != '\n' && body[b] != '\r' {
			b++
		}
		for b < len(body) && (body[b] == ' ' || body[b] == '\t') {
			b++
		}
	}
	return b, true
}

// nodeSpan returns the span covering a scalar, mapping, or sequence node in body.
func nodeSpan(body string, ix *TextIndex, node *yaml.Node) (TextSpan, bool) {
	if node == nil {
		return TextSpan{}, false
	}
	if node.Kind == yaml.ScalarNode {
		return nodeRawSpan(body, ix, node)
	}
	start, ok := nodeStartByte(body, ix, node)
	if !ok || start >= len(body) {
		return TextSpan{}, false
	}
	if node.Kind == yaml.MappingNode && body[start] == '{' {
		if stop, ok := scanBalancedFlow(body, start, '{', '}'); ok {
			sp, err := ix.SpanFromBytes(start, stop)
			return sp, err == nil
		}
	}
	if node.Kind == yaml.SequenceNode && body[start] == '[' {
		if stop, ok := scanBalancedFlow(body, start, '[', ']'); ok {
			sp, err := ix.SpanFromBytes(start, stop)
			return sp, err == nil
		}
	}
	maxStop := start
	for _, child := range node.Content {
		if csp, ok := nodeSpan(body, ix, child); ok && int(csp.StopByte) > maxStop {
			maxStop = int(csp.StopByte)
		}
	}
	if maxStop <= start {
		return TextSpan{}, false
	}
	sp, err := ix.SpanFromBytes(start, maxStop)
	return sp, err == nil
}

// closingQuote returns the index of the quote that closes the quoted scalar opening at
// body[start]: double-quoted scalars use backslash escapes and single-quoted scalars escape a
// quote by doubling it.
func closingQuote(body string, start int) (int, bool) {
	q := body[start]
	for i := start + 1; i < len(body); i++ {
		switch {
		case q == '"' && body[i] == '\\':
			i++
		case body[i] != q:
		case q == '\'' && i+1 < len(body) && body[i+1] == '\'':
			i++
		default:
			return i, true
		}
	}
	return 0, false
}

func scanBalancedFlow(body string, start int, openCh, closeCh byte) (int, bool) {
	depth := 0
	for i := start; i < len(body); i++ {
		switch body[i] {
		case '"', '\'':
			end, ok := closingQuote(body, i)
			if !ok {
				return 0, false
			}
			i = end
		case openCh:
			depth++
		case closeCh:
			depth--
			if depth == 0 {
				return i + 1, true
			}
		}
	}
	return 0, false
}

// quoteOf returns the quote character delimiting scalars of the given style.
func quoteOf(style yaml.Style) (byte, bool) {
	switch style {
	case yaml.DoubleQuotedStyle:
		return '"', true
	case yaml.SingleQuotedStyle:
		return '\'', true
	}
	return 0, false
}

// nodeRawSpan returns the span of a scalar node including any surrounding quotes.
func nodeRawSpan(body string, ix *TextIndex, node *yaml.Node) (TextSpan, bool) {
	start, ok := nodeStartByte(body, ix, node)
	if !ok || start >= len(body) {
		return TextSpan{}, false
	}
	if q, ok := quoteOf(node.Style); ok && body[start] == q {
		if end, ok := closingQuote(body, start); ok {
			sp, err := ix.SpanFromBytes(start, end+1)
			return sp, err == nil
		}
	}
	return nodeValueSpan(body, ix, node)
}

// nodeValueSpan returns the span in body covering the inner scalar payload of node (excluding
// surrounding quotes or block header lines).
func nodeValueSpan(body string, ix *TextIndex, node *yaml.Node) (TextSpan, bool) {
	start, ok := nodeStartByte(body, ix, node)
	if !ok || start > len(body) {
		return TextSpan{}, false
	}
	switch node.Style {
	case yaml.DoubleQuotedStyle, yaml.SingleQuotedStyle:
		if q, _ := quoteOf(node.Style); start < len(body) && body[start] == q {
			if end, ok := closingQuote(body, start); ok {
				sp, err := ix.SpanFromBytes(start+1, end)
				return sp, err == nil
			}
		}
	case yaml.LiteralStyle, yaml.FoldedStyle:
		return blockScalarSpan(body, ix, start)
	default:
		return plainScalarSpan(body, ix, start, node.Value)
	}
	return TextSpan{}, false
}

// blockScalarSpan returns the span of the content lines of a block scalar whose header starts
// at byte start.
func blockScalarSpan(body string, ix *TextIndex, start int) (TextSpan, bool) {
	nl := strings.IndexByte(body[start:], '\n')
	if nl < 0 {
		return TextSpan{}, false
	}
	blockStart := start + nl + 1
	blockIndent := -1
	lastNonBlankEnd := blockStart
	for off := blockStart; off < len(body); {
		lineEnd := len(body)
		if i := strings.IndexByte(body[off:], '\n'); i >= 0 {
			lineEnd = off + i + 1
		}
		line := strings.TrimRight(body[off:lineEnd], "\r\n")
		if strings.TrimSpace(line) != "" {
			w := indentWidth(line)
			if blockIndent < 0 {
				if w == 0 {
					break
				}
				blockIndent = w
			} else if w < blockIndent {
				break
			}
			lastNonBlankEnd = off + len(line)
		}
		off = lineEnd
	}
	if lastNonBlankEnd <= blockStart {
		return TextSpan{}, false
	}
	sp, err := ix.SpanFromBytes(blockStart, lastNonBlankEnd)
	return sp, err == nil
}

// plainScalarSpan returns the span of an unquoted scalar with the given decoded value starting
// at byte start, matching multi-line folded scalars token by token across line breaks.
func plainScalarSpan(body string, ix *TextIndex, start int, val string) (TextSpan, bool) {
	if strings.HasPrefix(body[start:], val) {
		sp, err := ix.SpanFromBytes(start, start+len(val))
		return sp, err == nil
	}
	isSpace := func(c byte) bool { return c == ' ' || c == '\n' || c == '\r' || c == '\t' }
	pos := start
	for vi := 0; vi < len(val); {
		if isSpace(val[vi]) {
			for vi < len(val) && isSpace(val[vi]) {
				vi++
			}
			for pos < len(body) && isSpace(body[pos]) {
				pos++
			}
			continue
		}
		rVal, rSize := utf8.DecodeRuneInString(val[vi:])
		rBody, bSize := utf8.DecodeRuneInString(body[pos:])
		if rVal != rBody {
			break
		}
		vi += rSize
		pos += bSize
	}
	if pos > start {
		sp, err := ix.SpanFromBytes(start, pos)
		return sp, err == nil
	}
	return TextSpan{}, false
}

// NormalizeEscapes replaces the 2-byte JSON/YAML escape sequences \n, \r, \t, and \" with the
// 2-byte equivalents " \n", " \r", " \t", and " \"", so that line-oriented extractors and
// classifiers see real line breaks and delimiters in quoted strings while byte offsets stay
// aligned with the original text.
func NormalizeEscapes(s string) string {
	if strings.IndexByte(s, '\\') < 0 {
		return s
	}
	buf := []byte(s)
	for i := 0; i+1 < len(buf); i++ {
		if buf[i] != '\\' {
			continue
		}
		switch buf[i+1] {
		case 'n':
			buf[i], buf[i+1] = ' ', '\n'
		case 'r':
			buf[i], buf[i+1] = ' ', '\r'
		case 't':
			buf[i], buf[i+1] = ' ', '\t'
		case '"':
			buf[i], buf[i+1] = ' ', '"'
		}
		i++ // skip past the 2-byte escape sequence
	}
	return string(buf)
}
