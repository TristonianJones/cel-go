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
	"errors"
	"fmt"
	"regexp"
	"slices"
	"strings"
	"unicode/utf8"

	"cel.dev/cel-go/cel"
	"cel.dev/cel-go/common/types"
	"cel.dev/cel-go/common/types/ref"
	"go.yaml.in/yaml/v3"
)

// MaxMarkdownFrontmatterBytes bounds the size of the YAML frontmatter block recognized by
// markdown.parse.
const MaxMarkdownFrontmatterBytes = 64 << 10

const maxMDSize = maxParseSize // 10MB maximum allowed Markdown input size

// Markdown section kinds. Sections partition MarkdownDocument.Body: every byte belongs to
// exactly one section.
const (
	MarkdownSectionText       = SectionText
	MarkdownSectionHeading    = SectionHeading
	MarkdownSectionBlockquote = SectionBlockquote
	MarkdownSectionCodeBlock  = SectionCodeBlock
)

// Markdown returns a cel.EnvOption which declares the `markdown.Content` type (composing
// `ContentTypes()` for `content.TextSpan`, `content.Link`, `content.Image`, `content.CodeBlock`,
// and `content.Section`) and the `markdown.parse` functions for parsing Markdown text or `bytes`
// into structured content with YAML frontmatter, body text, sections, code blocks, links, and images.
//
// This library requires `cel.OptionalTypes()`.
//
// # Markdown.Parse
//
//	markdown.parse(<string>) -> <optional_type(markdown.Content)>
//	markdown.parse(<bytes>) -> <optional_type(markdown.Content)>
//
// Parses a Markdown string or `bytes` value into an optional `markdown.Content`.
// If the input begins with a `---` YAML frontmatter block closed by another `---` line within
// 64 KiB, the frontmatter is decoded into `frontmatter` (`map(string, dyn)`) and stripped from
// `body`. If the frontmatter block is malformed YAML, not a mapping, or if a `bytes` input is not
// valid UTF-8, `markdown.parse` returns `optional.none()`.
//
// Examples:
//
//	markdown.parse('# Hello\n[CEL](https://cel.dev)').value().links[0].url == 'https://cel.dev'
//	markdown.parse('---\nname: hr\n---\n# HR').value().frontmatter.name == 'hr'
//	markdown.parse(b'# Hello').value().body == '# Hello'
func Markdown(options ...MarkdownOption) cel.EnvOption {
	l := &markdownLib{}
	for _, o := range options {
		l = o(l)
	}
	return cel.Lib(l)
}

// MarkdownOption configures the Markdown extension library.
type MarkdownOption func(*markdownLib) *markdownLib

// MarkdownVersion sets the library version for the Markdown extension.
func MarkdownVersion(version uint32) MarkdownOption {
	return func(lib *markdownLib) *markdownLib {
		lib.version = version
		return lib
	}
}

var (
	// MarkdownContentType is the CEL type of parsed Markdown content.
	MarkdownContentType = cel.ObjectType("markdown.Content")
	// MarkdownDocumentType is an alias for MarkdownContentType.
	MarkdownDocumentType = MarkdownContentType
	// MarkdownSpanType is an alias for TextSpanType (content.TextSpan).
	MarkdownSpanType = TextSpanType
	// MarkdownLinkType is an alias for LinkType (content.Link).
	MarkdownLinkType = LinkType
	// MarkdownImageType is an alias for ImageType (content.Image).
	MarkdownImageType = ImageType
	// MarkdownCodeBlockType is an alias for CodeBlockType (content.CodeBlock).
	MarkdownCodeBlockType = CodeBlockType
	// MarkdownSectionType is an alias for SectionType (content.Section).
	MarkdownSectionType = SectionType
)

// Aliases to the canonical content types in ext/content.go.
type (
	MarkdownSpan      = TextSpan
	MarkdownLink      = Link
	MarkdownImage     = Image
	MarkdownCodeBlock = CodeBlock
	MarkdownSection   = Section
)

// MarkdownContent represents parsed Markdown content with optional YAML frontmatter and
// embedded Content (body, links, images, code blocks, and sections).
type MarkdownContent struct {
	Frontmatter map[string]any `json:"frontmatter,omitempty" cel:"frontmatter"`
	Content
}

// MarkdownDocument is an alias for MarkdownContent.
type MarkdownDocument = MarkdownContent

const (
	markdownParseStringOverload = "markdown_parse_string"
	markdownParseBytesOverload  = "markdown_parse_bytes"
)

type markdownLib struct {
	version uint32
}

// LibraryName implements the cel.SingletonLibrary interface method.
func (*markdownLib) LibraryName() string {
	return "cel.lib.ext.markdown"
}

// CompileOptions implements the cel.Library interface method.
func (*markdownLib) CompileOptions() []cel.EnvOption {
	adapt := func() types.Adapter {
		return types.DefaultTypeAdapter
	}
	return []cel.EnvOption{
		func(env *cel.Env) (*cel.Env, error) {
			if !env.HasLibrary("cel.lib.optional") {
				return nil, fmt.Errorf("markdown library requires the optional library")
			}
			if !env.HasLibrary("cel.lib.ext.content") {
				var err error
				if env, err = ContentTypes()(env); err != nil {
					return nil, err
				}
			}
			p, a, err := types.ComposeTypes(env.CELTypeProvider(), env.CELTypeAdapter(),
				types.ParseStructTags(true),
				types.NativeTypeFor[MarkdownContent](types.NativeTypeAlias("markdown.Content"), types.ParseStructTags(true)),
			)
			if err != nil {
				return nil, err
			}
			adapt = env.CELTypeAdapter
			if env, err = cel.CustomTypeAdapter(a)(env); err != nil {
				return nil, err
			}
			return cel.CustomTypeProvider(p)(env)
		},
		cel.Function("markdown.parse",
			cel.Overload(markdownParseStringOverload,
				[]*cel.Type{cel.StringType},
				cel.OptionalType(MarkdownContentType),
				cel.UnaryBinding(func(val ref.Val) ref.Val {
					raw := string(val.(types.String))
					if len(raw) > maxMDSize {
						return types.NewErr("markdown parse error: input size exceeds maximum allowed limit of %d bytes", maxMDSize)
					}
					doc, err := ParseMarkdown(raw)
					if err != nil {
						return types.OptionalNone
					}
					return types.OptionalOf(adapt().NativeToValue(doc))
				})),
			cel.Overload(markdownParseBytesOverload,
				[]*cel.Type{cel.BytesType},
				cel.OptionalType(MarkdownContentType),
				cel.UnaryBinding(func(val ref.Val) ref.Val {
					b := []byte(val.(types.Bytes))
					if len(b) > maxMDSize {
						return types.NewErr("markdown parse error: input size exceeds maximum allowed limit of %d bytes", maxMDSize)
					}
					strVal := val.ConvertToType(types.StringType)
					if types.IsError(strVal) {
						return types.OptionalNone
					}
					doc, err := ParseMarkdown(string(strVal.(types.String)))
					if err != nil {
						return types.OptionalNone
					}
					return types.OptionalOf(adapt().NativeToValue(doc))
				})),
		),
		cel.CostModel(
			unboundedCostModel(markdownParseStringOverload),
			unboundedCostModel(markdownParseBytesOverload),
		),
	}
}

func (*markdownLib) ProgramOptions() []cel.ProgramOption {
	return []cel.ProgramOption{}
}

// MarkdownExtractOption configures ExtractMarkdownBody when extracting Markdown structure from
// a body string or embedded structured string field.
type MarkdownExtractOption func(*mdExtractor)

// MarkdownBaseIndent strips up to cols leading columns (expanding tabs to 4-column stops) from
// each line when scanning block structure (for example, YAML literal/folded block scalars).
func MarkdownBaseIndent(cols int) MarkdownExtractOption {
	return func(x *mdExtractor) {
		if cols > 0 {
			x.baseIndent = cols
		}
	}
}

// MarkdownNoIndentedCode disables CommonMark 4-space indented code block recognition.
func MarkdownNoIndentedCode() MarkdownExtractOption {
	return func(x *mdExtractor) {
		x.noIndentedCode = true
	}
}

// MarkdownSectionID sets a fixed section ID (and fallback title) for all emitted sections.
func MarkdownSectionID(id string) MarkdownExtractOption {
	return func(x *mdExtractor) {
		x.sectionID = id
	}
}

// MarkdownCodeBlockOffset starts code block ID numbering at offset+1 instead of 1.
func MarkdownCodeBlockOffset(offset int) MarkdownExtractOption {
	return func(x *mdExtractor) {
		if offset > 0 {
			x.codeCount = offset
		}
	}
}

// MarkdownRange restricts extraction to the half-open byte range [start, stop) of the body passed
// to ExtractMarkdownBody. Only the range is scanned, but every returned span is relative to the
// full body (which is also returned as Content.Body), so callers extracting Markdown embedded in
// a larger document need not rebase spans. A range that is out of bounds or does not fall on
// UTF-8 boundaries extracts nothing.
func MarkdownRange(start, stop int) MarkdownExtractOption {
	return func(x *mdExtractor) {
		x.rangeStart, x.rangeStop, x.hasRange = start, stop, true
	}
}

// MarkdownDetectIndent strips the indentation of the first non-blank line from every line when
// scanning block structure, as for the content of a YAML literal or folded block scalar.
// It takes precedence over MarkdownBaseIndent.
func MarkdownDetectIndent() MarkdownExtractOption {
	return func(x *mdExtractor) {
		x.detectIndent = true
	}
}

// ExtractMarkdownBody extracts sections, fenced/indented code blocks, links, and images from a
// Markdown body (without splitting frontmatter). All returned spans are relative to body.
func ExtractMarkdownBody(body string, opts ...MarkdownExtractOption) *MarkdownContent {
	x := &mdExtractor{}
	for _, opt := range opts {
		if opt != nil {
			opt(x)
		}
	}
	view, offset := body, 0
	if x.hasRange {
		view, offset = "", 0
		if s, e := x.rangeStart, x.rangeStop; 0 <= s && s <= e && e <= len(body) &&
			utf8.RuneStart(byteAt(body, s)) && utf8.RuneStart(byteAt(body, e)) {
			view, offset = body[s:e], s
		}
	}
	x.extract(view, NewTextIndex(body), offset)
	return x.content(body)
}

// byteAt returns s[i], or a rune-start byte when i == len(s).
func byteAt(s string, i int) byte {
	if i == len(s) {
		return 0
	}
	return s[i]
}

// extractMarkdownView extracts Markdown structure from view, which occupies the bytes starting
// at offset in the text indexed by ix and has the same length as that range (it may differ in
// content, for example with escape sequences normalized). Spans are relative to the full text.
func extractMarkdownView(view string, ix *TextIndex, offset int, opts ...MarkdownExtractOption) *MarkdownContent {
	x := &mdExtractor{}
	for _, opt := range opts {
		if opt != nil {
			opt(x)
		}
	}
	x.extract(view, ix, offset)
	return x.content("")
}

func (x *mdExtractor) extract(view string, ix *TextIndex, offset int) {
	x.body, x.ix, x.offset = view, ix, offset
	x.code, x.claimed = make([]bool, len(view)), make([]bool, len(view))
	if x.detectIndent {
		x.baseIndent = firstLineIndent(view)
	}
	x.scanBlocks()
	x.extractInline()
}

func (x *mdExtractor) content(body string) *MarkdownContent {
	return &MarkdownContent{
		Frontmatter: map[string]any{},
		Content: Content{
			Body:       body,
			Links:      x.links,
			Images:     x.images,
			CodeBlocks: x.codeBlocks,
			Sections:   x.sections,
		},
	}
}

// ParseMarkdown parses raw Markdown text into a MarkdownDocument. It returns an error if raw
// exceeds maxMDSize, is not valid UTF-8, or if a leading `---` YAML frontmatter block is
// malformed or not a YAML mapping.
func ParseMarkdown(raw string) (*MarkdownDocument, error) {
	if len(raw) > maxMDSize {
		return nil, fmt.Errorf("markdown parse error: input size exceeds maximum allowed limit of %d bytes", maxMDSize)
	}
	if !utf8.ValidString(raw) {
		return nil, errors.New("markdown parse error: input is not valid UTF-8")
	}
	front, body := SplitFrontmatter(raw)
	fm, err := ParseFrontmatter(front)
	if err != nil {
		return nil, fmt.Errorf("markdown parse error: invalid frontmatter: %w", err)
	}
	doc := ExtractMarkdownBody(body)
	doc.Frontmatter = fm
	return doc, nil
}

// SplitFrontmatter separates a leading '---' delimited YAML frontmatter block from the body.
// When no closing '---' delimiter is found within MaxMarkdownFrontmatterBytes, front is empty
// and raw is returned unchanged as body.
func SplitFrontmatter(raw string) (front, body string) {
	rest, found := strings.CutPrefix(raw, "---\n")
	if !found {
		if rest, found = strings.CutPrefix(raw, "---\r\n"); !found {
			return "", raw
		}
	}
	for off := 0; off <= len(rest) && off <= MaxMarkdownFrontmatterBytes; {
		line, next := rest[off:], len(rest)
		if i := strings.IndexByte(line, '\n'); i >= 0 {
			line, next = line[:i], off+i+1
		}
		if strings.TrimSuffix(line, "\r") == "---" {
			return rest[:off], rest[next:]
		}
		if next == len(rest) {
			break
		}
		off = next
	}
	return "", raw
}

// ParseFrontmatter decodes a YAML frontmatter block (as returned by SplitFrontmatter) into a map.
// An empty or null block yields an empty map; a block that is not a YAML mapping is an error.
//
// The Agent Skills 'allowed-tools' field may be written as a space-separated string or as a list;
// either form is normalized to a []string and also exposed under 'allowed_tools' so that CEL
// policies can write frontmatter.allowed_tools.
func ParseFrontmatter(front string) (map[string]any, error) {
	var doc yaml.Node
	if err := yaml.Unmarshal([]byte(front), &doc); err != nil {
		return nil, err
	}
	if len(doc.Content) == 0 {
		return map[string]any{}, nil
	}
	root := doc.Content[0]
	if root.Kind == yaml.ScalarNode && root.Tag == "!!null" {
		return map[string]any{}, nil
	}
	if root.Kind != yaml.MappingNode {
		return nil, errors.New("frontmatter must be a YAML mapping")
	}
	var obj map[string]any
	if err := root.Decode(&obj); err != nil {
		return nil, err
	}
	fm, _ := cleanYAMLObj(obj).(map[string]any)
	if fm == nil {
		fm = map[string]any{}
	}
	if tools, ok := frontmatterStringList(fm["allowed-tools"]); ok {
		fm["allowed-tools"] = tools
		fm["allowed_tools"] = tools
	}
	return fm, nil
}

// frontmatterStringList accepts a space-separated string or a list of strings.
func frontmatterStringList(v any) ([]string, bool) {
	switch t := v.(type) {
	case string:
		return strings.Fields(t), true
	case []string:
		return t, true
	case []any:
		out := make([]string, 0, len(t))
		for _, e := range t {
			s, ok := e.(string)
			if !ok {
				return nil, false
			}
			out = append(out, s)
		}
		return out, true
	}
	return nil, false
}

var (
	mdListItemRE     = regexp.MustCompile(`^(?:[-*+]|\d{1,9}[.)])(?:[ \t]|$)`)
	mdHeadingRE      = regexp.MustCompile(`^ {0,3}(#{1,6})(?:[ \t]+(.*?))?[ \t#]*$`)
	mdInnerImgPat    = `!\[([^\[\]\r\n]*)\](?:\(\s*<?([^\s)>]*)>?(?:\s+["']([^"'\r\n]*)["'])?\s*\)|\[([^\[\]\r\n]*)\])?`
	mdLinkedImageRE  = regexp.MustCompile(`\[\s*(` + mdInnerImgPat + `)\s*\](?:\(\s*<?([^\s)>]*)>?(?:\s+["']([^"'\r\n]*)["'])?\s*\)|\[([^\[\]\r\n]*)\])`)
	mdLinkRE         = regexp.MustCompile(`(!?)\[([^\[\]\r\n]*)\]\(\s*<?([^\s)>]*)>?(?:\s+["']([^"'\r\n]*)["'])?\s*\)`)
	mdRefLinkFullRE  = regexp.MustCompile(`(!?)\[([^\[\]\r\n]*)\]\[([^\[\]\r\n]*)\]`)
	mdRefLinkShortRE = regexp.MustCompile(`(!?)\[([^\[\]\r\n]+)\]`)
	mdAutoRE         = regexp.MustCompile(`<([a-zA-Z][a-zA-Z0-9+.-]*:[^\s<>]*)>`)
	mdRefDefRE       = regexp.MustCompile(`(?m)^ {0,3}\[([^\[\]\r\n]+)\]:[ \t]*(?:\r?\n[ \t]*)?(?:<([^<>\r\n]*)>|([^\s<>]+))(?:(?:[ \t]+|\r?\n[ \t]*)(?:"([^"\r\n]*)"|'([^'\r\n]*)'|\(([^)\r\n]*)\)))?[ \t]*\r?$`)
	mdHTMLImgRE      = regexp.MustCompile(`(?i)<img\b[^>]*>`)
	mdHTMLARE        = regexp.MustCompile(`(?i)<a\b[^>]*>`)
	mdSrcRE          = regexp.MustCompile(`(?i)\bsrc\s*=\s*(?:"([^"]*)"|'([^']*)'|([^\s>]+))`)
	mdHrefRE         = regexp.MustCompile(`(?i)\bhref\s*=\s*(?:"([^"]*)"|'([^']*)'|([^\s>]+))`)
	mdAltRE          = regexp.MustCompile(`(?i)\balt\s*=\s*(?:"([^"]*)"|'([^']*)'|([^\s>]+))`)
	mdTitleRE        = regexp.MustCompile(`(?i)\btitle\s*=\s*(?:"([^"]*)"|'([^']*)'|([^\s>]+))`)
	mdBareURLRE      = regexp.MustCompile("(?i)\\b(?:https?://|www\\.)[^\\s<>()\\[\\]\"'`]+")
	mdInlineCodeRE   = regexp.MustCompile("`[^`\n]+`")
)

type mdRefDef struct {
	label string
	url   string
	title string
	span  []int
	used  bool
}

func mdNormRefLabel(s string) string {
	return strings.Join(strings.Fields(strings.ToLower(s)), " ")
}

type mdExtractor struct {
	body           string // the text being scanned
	ix             *TextIndex
	offset         int // byte offset of body within the text indexed by ix
	baseIndent     int
	detectIndent   bool
	noIndentedCode bool
	sectionID      string
	codeCount      int
	hasRange       bool
	rangeStart     int
	rangeStop      int
	code           []bool
	claimed        []bool
	links          []Link
	images         []Image
	codeBlocks     []CodeBlock
	sections       []Section
}

func (x *mdExtractor) spanFromBytes(start, stop int) TextSpan {
	sp, _ := x.ix.SpanFromBytes(x.offset+start, x.offset+stop)
	return sp
}

func (x *mdExtractor) scanBlocks() {
	counts := map[string]int{}
	kind, title, start := MarkdownSectionText, "", 0
	fence, codeStart := "", 0
	indented, indentEnd := false, 0
	canIndent, inList := true, false
	var cb MarkdownCodeBlock
	flush := func(end int, nextKind string) {
		if end > start {
			counts[kind]++
			id := fmt.Sprintf("%s_%d", kind, counts[kind])
			secTitle := title
			if x.sectionID != "" {
				id = x.sectionID
				if secTitle == "" {
					secTitle = x.sectionID
				}
			}
			x.sections = append(x.sections, MarkdownSection{
				ID:    id,
				Kind:  kind,
				Title: secTitle,
				Span:  x.spanFromBytes(start, end),
			})
		}
		kind, start = nextKind, end
	}
	openCode := func(off, payload int, c MarkdownCodeBlock) {
		flush(off, MarkdownSectionCodeBlock)
		x.codeCount++
		c.ID = fmt.Sprintf("%s_%d", MarkdownSectionCodeBlock, x.codeCount)
		cb, codeStart = c, payload
	}
	closeCode := func(codeEnd, blockEnd int) {
		cb.Span, cb.CodeSpan = x.spanFromBytes(start, blockEnd), x.spanFromBytes(codeStart, codeEnd)
		x.codeBlocks = append(x.codeBlocks, cb)
		mdMark(x.code, start, blockEnd)
		fence, indented = "", false
		flush(blockEnd, MarkdownSectionText)
	}
	for off := 0; off < len(x.body); {
		end := len(x.body)
		if i := strings.IndexByte(x.body[off:], '\n'); i >= 0 {
			end = off + i + 1
		}
		line := strings.TrimRight(x.body[off:end], "\r\n")
		if x.baseIndent > 0 {
			line = mdStripIndent(line, x.baseIndent)
		}
		trimmed := strings.TrimLeft(line, " ")
		indent := len(line) - len(trimmed)
		blank, width := strings.TrimSpace(line) == "", indentWidth(line)
		if indented {
			if blank || width >= 4 {
				if !blank {
					indentEnd = end
				}
				off = end
				continue
			}
			closeCode(indentEnd, indentEnd)
		}
		lineBreaks := blank
		switch {
		case fence != "":
			if indent <= 3 && strings.HasPrefix(trimmed, fence) && strings.Trim(trimmed, fence[:1]+" \t") == "" {
				closeCode(off, end)
				lineBreaks = true
			}
		case !blank && width >= 4 && canIndent && !inList && !x.noIndentedCode:
			openCode(off, off, MarkdownCodeBlock{Indented: true})
			indented, indentEnd = true, end
		case indent <= 3 && (strings.HasPrefix(trimmed, "```") || strings.HasPrefix(trimmed, "~~~")):
			marker := trimmed[:len(trimmed)-len(strings.TrimLeft(trimmed, trimmed[:1]))]
			info := strings.TrimSpace(trimmed[len(marker):])
			if marker[0] == '`' && strings.Contains(info, "`") {
				break
			}
			lang, _, _ := strings.Cut(info, " ")
			openCode(off, end, MarkdownCodeBlock{Language: lang, Info: info})
			fence = marker
		case mdHeadingRE.MatchString(line):
			flush(off, MarkdownSectionHeading)
			title = strings.TrimSpace(mdHeadingRE.FindStringSubmatch(line)[2])
			lineBreaks, inList = true, false
		case indent <= 3 && strings.HasPrefix(trimmed, ">"):
			if kind != MarkdownSectionBlockquote {
				flush(off, MarkdownSectionBlockquote)
			}
		case kind == MarkdownSectionBlockquote:
			flush(off, MarkdownSectionText)
		}
		if fence == "" && !indented && !blank && width <= 3 {
			if mdListItemRE.MatchString(strings.TrimLeft(line, " \t")) {
				inList = true
			} else if canIndent {
				inList = false
			}
		}
		canIndent = lineBreaks
		off = end
	}
	switch {
	case indented:
		closeCode(indentEnd, indentEnd)
	case fence != "":
		closeCode(len(x.body), len(x.body))
	}
	flush(len(x.body), MarkdownSectionText)
}

func (x *mdExtractor) extractInline() {
	body := x.body
	for _, m := range mdInlineCodeRE.FindAllStringIndex(body, -1) {
		mdMark(x.code, m[0], m[1])
	}
	defs := map[string]*mdRefDef{}
	var refDefs []*mdRefDef
	for _, m := range mdRefDefRE.FindAllStringSubmatchIndex(body, -1) {
		label := body[m[2]:m[3]]
		key := mdNormRefLabel(label)
		if key == "" {
			continue
		}
		stop := m[1]
		if stop > m[0] && body[stop-1] == '\r' {
			stop--
		}
		span := []int{m[0], stop}
		if x.claim(span, false) {
			url := mdGroup(body, m, 3)
			if m[4] >= 0 {
				url = body[m[4]:m[5]]
			}
			title := cmp.Or(mdGroup(body, m, 4), mdGroup(body, m, 5), mdGroup(body, m, 6))
			d := &mdRefDef{label: label, url: url, title: title, span: span}
			refDefs = append(refDefs, d)
			if defs[key] == nil {
				defs[key] = d
			}
		}
	}
	for _, m := range mdLinkedImageRE.FindAllStringSubmatchIndex(body, -1) {
		var url, outerTitle string
		var outerDef, innerDef *mdRefDef
		if m[12] >= 0 {
			url, outerTitle = body[m[12]:m[13]], mdGroup(body, m, 7)
		} else {
			outerDef = defs[mdNormRefLabel(body[m[16]:m[17]])]
			if outerDef == nil {
				continue
			}
			url, outerTitle = outerDef.url, outerDef.title
		}
		alt := body[m[4]:m[5]]
		var src, imgTitle string
		if m[6] >= 0 {
			src, imgTitle = body[m[6]:m[7]], mdGroup(body, m, 4)
		} else {
			imgKey := alt
			if m[10] >= 0 && m[11] > m[10] {
				imgKey = body[m[10]:m[11]]
			}
			innerDef = defs[mdNormRefLabel(imgKey)]
			if innerDef == nil {
				continue
			}
			src, imgTitle = innerDef.url, innerDef.title
		}
		if x.claim(m, false) {
			if outerDef != nil {
				outerDef.used = true
			}
			if innerDef != nil {
				innerDef.used = true
			}
			x.addLink(m, url, alt)
			x.addImage(m[2:4], src, alt, imgTitle)
			if IsImageURL(url) && url != src {
				x.addImage(m, url, alt, outerTitle)
			}
		}
	}
	for _, m := range mdLinkRE.FindAllStringSubmatchIndex(body, -1) {
		if x.claim(m, false) {
			url, text, title := body[m[6]:m[7]], body[m[4]:m[5]], mdGroup(body, m, 4)
			if m[3] > m[2] {
				x.addImage(m, url, text, title)
			} else {
				x.addLink(m, url, text)
				if IsImageURL(url) {
					x.addImage(m, url, text, title)
				}
			}
		}
	}
	for _, m := range mdHTMLImgRE.FindAllStringIndex(body, -1) {
		if tag := body[m[0]:m[1]]; x.claim(m, false) {
			x.addImage(m, mdAttr(mdSrcRE, tag), mdAttr(mdAltRE, tag), mdAttr(mdTitleRE, tag))
		}
	}
	for _, m := range mdHTMLARE.FindAllStringIndex(body, -1) {
		if tag := body[m[0]:m[1]]; x.claim(m, false) {
			href := mdAttr(mdHrefRE, tag)
			x.addLink(m, href, "")
			if IsImageURL(href) {
				x.addImage(m, href, mdAttr(mdAltRE, tag), mdAttr(mdTitleRE, tag))
			}
		}
	}
	for pos := 0; pos < len(body); {
		loc := mdRefLinkFullRE.FindStringSubmatchIndex(body[pos:])
		if loc == nil {
			break
		}
		m := make([]int, len(loc))
		for i, v := range loc {
			if v >= 0 {
				m[i] = pos + v
			} else {
				m[i] = -1
			}
		}
		text, ref := body[m[4]:m[5]], body[m[6]:m[7]]
		def := defs[mdNormRefLabel(cmp.Or(ref, text))]
		if def == nil || !x.claim(m, false) {
			pos = m[5] + 1
			continue
		}
		def.used = true
		if m[3] > m[2] {
			x.addImage(m, def.url, text, def.title)
		} else {
			x.addLink(m, def.url, text)
			if IsImageURL(def.url) {
				x.addImage(m, def.url, text, def.title)
			}
		}
		pos = m[1]
	}
	for _, m := range mdRefLinkShortRE.FindAllStringSubmatchIndex(body, -1) {
		if m[1] < len(body) && body[m[1]] == '[' {
			continue
		}
		text := body[m[4]:m[5]]
		def := defs[mdNormRefLabel(text)]
		if def != nil && x.claim(m, false) {
			def.used = true
			if m[3] > m[2] {
				x.addImage(m, def.url, text, def.title)
			} else {
				x.addLink(m, def.url, text)
				if IsImageURL(def.url) {
					x.addImage(m, def.url, text, def.title)
				}
			}
		}
	}
	for _, d := range refDefs {
		if !d.used {
			x.addLink(d.span, d.url, d.label)
			if IsImageURL(d.url) {
				x.addImage(d.span, d.url, d.label, d.title)
			}
		}
	}
	for _, m := range mdAutoRE.FindAllStringSubmatchIndex(body, -1) {
		if x.claim(m, false) {
			url := body[m[2]:m[3]]
			x.addLink(m, url, "")
			if IsImageURL(url) {
				x.addImage(m, url, "", "")
			}
		}
	}
	for _, m := range mdBareURLRE.FindAllStringIndex(body, -1) {
		m[1] = m[0] + len(strings.TrimRight(body[m[0]:m[1]], ".,;:!?*_~"))
		if x.claim(m, true) {
			url := body[m[0]:m[1]]
			x.addLink(m, url, "")
			if IsImageURL(url) {
				x.addImage(m, url, "", "")
			}
		}
	}
	slices.SortFunc(x.links, func(a, b MarkdownLink) int { return cmp.Compare(a.Span.StartByte, b.Span.StartByte) })
	slices.SortFunc(x.images, func(a, b MarkdownImage) int { return cmp.Compare(a.Span.StartByte, b.Span.StartByte) })
}

func (x *mdExtractor) claim(m []int, inCode bool) bool {
	if slices.Contains(x.claimed[m[0]:m[1]], true) || (!inCode && x.code[m[0]]) {
		return false
	}
	mdMark(x.claimed, m[0], m[1])
	return true
}

func (x *mdExtractor) addLink(m []int, url, text string) {
	x.links = append(x.links, MarkdownLink{URL: url, Text: text, Span: x.spanFromBytes(m[0], m[1])})
}

func (x *mdExtractor) addImage(m []int, src, alt, title string) {
	x.images = append(x.images, MarkdownImage{Src: src, Alt: alt, Title: title, Span: x.spanFromBytes(m[0], m[1])})
}

func mdMark(mask []bool, start, stop int) {
	for i := start; i < stop; i++ {
		mask[i] = true
	}
}

func indentWidth(line string) int {
	w := 0
	for _, r := range line {
		switch r {
		case ' ':
			w++
		case '\t':
			w += 4 - w%4
		default:
			return w
		}
	}
	return w
}

func mdStripIndent(line string, maxCols int) string {
	w := 0
	for i, r := range line {
		if w >= maxCols {
			return line[i:]
		}
		switch r {
		case ' ':
			w++
		case '\t':
			w += 4 - w%4
		default:
			return line[i:]
		}
	}
	return ""
}

// firstLineIndent returns the indentation width of the first non-blank line of s.
func firstLineIndent(s string) int {
	for line := range strings.SplitSeq(s, "\n") {
		if strings.TrimSpace(line) != "" {
			return indentWidth(line)
		}
	}
	return 0
}

func mdGroup(s string, m []int, n int) string {
	if i := 2 * n; i+1 < len(m) && m[i] >= 0 {
		return s[m[i]:m[i+1]]
	}
	return ""
}

func mdAttr(re *regexp.Regexp, tag string) string {
	if m := re.FindStringSubmatch(tag); m != nil {
		for _, v := range m[1:] {
			if v != "" {
				return v
			}
		}
	}
	return ""
}
