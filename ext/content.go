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
	"fmt"
	"slices"
	"sort"
	"strings"
	"unicode/utf8"

	"cel.dev/cel-go/cel"
	"cel.dev/cel-go/common/types"
)

// Section kinds partitioning Content.Body.
const (
	SectionText       = "text"
	SectionHeading    = "heading"
	SectionBlockquote = "blockquote"
	SectionCodeBlock  = "code_block"
)

// CEL object types registered by ContentTypes.
var (
	// ContentType is the CEL type of structured document content.
	ContentType = cel.ObjectType("content.Content")
	// TextSpanType is the CEL type of a half-open character and byte interval within a body.
	TextSpanType = cel.ObjectType("content.TextSpan")
	// LinkType is the CEL type of an extracted hyperlink.
	LinkType = cel.ObjectType("content.Link")
	// ImageType is the CEL type of an extracted image reference.
	ImageType = cel.ObjectType("content.Image")
	// CodeBlockType is the CEL type of an extracted fenced or indented code block.
	CodeBlockType = cel.ObjectType("content.CodeBlock")
	// SectionType is the CEL type of a structural section of a document body.
	SectionType = cel.ObjectType("content.Section")
)

// TextSpan is a half-open interval [Start, Stop) within a document body.
//
// Start and Stop are 0-indexed Unicode code point (rune) offsets, matching the semantics of the
// CEL strings extension's substring(start, stop). StartByte and StopByte are the equivalent
// UTF-8 byte offsets. Line and Column are the 1-indexed coordinates of Start, where Column
// counts runes.
type TextSpan struct {
	Start     int64 `json:"start" cel:"start"`
	Stop      int64 `json:"stop" cel:"stop"`
	StartByte int64 `json:"start_byte" cel:"start_byte"`
	StopByte  int64 `json:"stop_byte" cel:"stop_byte"`
	Line      int64 `json:"line,omitempty" cel:"line"`
	Column    int64 `json:"column,omitempty" cel:"column"`
}

// Len returns the length of the span in runes.
func (s TextSpan) Len() int64 { return s.Stop - s.Start }

// Contains reports whether o lies entirely within s.
func (s TextSpan) Contains(o TextSpan) bool { return s.Start <= o.Start && o.Stop <= s.Stop }

// Overlaps reports whether s and o share at least one rune.
func (s TextSpan) Overlaps(o TextSpan) bool { return s.Start < o.Stop && o.Start < s.Stop }

// Link is a hyperlink extracted from Content.Body. Text is empty for bare URLs and autolinks.
type Link struct {
	URL  string   `json:"url" cel:"url"`
	Text string   `json:"text" cel:"text"`
	Span TextSpan `json:"span" cel:"span"`
}

// IsRelative reports whether the link URL is a relative file reference rather than an external URI
// or in-document anchor.
func (l Link) IsRelative() bool {
	return IsRelativeRef(l.URL)
}

// Image is an embedded markdown, HTML, or structured image reference extracted from Content.Body.
type Image struct {
	Src   string   `json:"src" cel:"src"`
	Alt   string   `json:"alt" cel:"alt"`
	Title string   `json:"title,omitempty" cel:"title"`
	Span  TextSpan `json:"span" cel:"span"`
}

// IsRelative reports whether the image source is a relative file reference rather than an external
// or inline data URI.
func (i Image) IsRelative() bool {
	return IsRelativeRef(i.Src)
}

// CodeBlock is a fenced or indented code block extracted from Content.Body.
// For fenced blocks, Span covers the fences and CodeSpan covers only the payload; an unterminated
// fence extends to the end of Body. For indented blocks, Indented is true, Language and Info are
// empty, and Span and CodeSpan both cover the indented lines.
type CodeBlock struct {
	ID       string   `json:"id" cel:"id"`
	Language string   `json:"language" cel:"language"`
	Info     string   `json:"info,omitempty" cel:"info"`
	Span     TextSpan `json:"span" cel:"span"`
	CodeSpan TextSpan `json:"code_span" cel:"code_span"`
	Indented bool     `json:"indented,omitempty" cel:"indented"`
}

// Section is a contiguous structural region of Content.Body. Title is the nearest heading text.
type Section struct {
	ID    string   `json:"id" cel:"id"`
	Kind  string   `json:"kind" cel:"kind"`
	Title string   `json:"title,omitempty" cel:"title"`
	Span  TextSpan `json:"span" cel:"span"`
}

// Content holds a document body along with its optional source identifier and extracted structural
// elements (links, images, code blocks, and sections). Format-specific document types such as
// MarkdownContent embed Content.
type Content struct {
	Annotated  `cel:"-" json:"-"`
	Source     string      `json:"source,omitempty" cel:"source"`
	Body       string      `json:"body" cel:"body"`
	Links      []Link      `json:"links,omitempty" cel:"links"`
	Images     []Image     `json:"images,omitempty" cel:"images"`
	CodeBlocks []CodeBlock `json:"code_blocks,omitempty" cel:"code_blocks"`
	Sections   []Section   `json:"sections,omitempty" cel:"sections"`
}

// RuneLen returns the length of Body in Unicode code points (runes).
func (c *Content) RuneLen() int {
	if c == nil {
		return 0
	}
	return utf8.RuneCountInString(c.Body)
}

// SpanFromBytes converts a half-open byte range [startByte, stopByte) in Body into a TextSpan.
// It returns an error if the range is out of bounds or splits a UTF-8 rune.
func (c *Content) SpanFromBytes(startByte, stopByte int) (TextSpan, error) {
	if c == nil {
		return NewTextIndex("").SpanFromBytes(startByte, stopByte)
	}
	return NewTextIndex(c.Body).SpanFromBytes(startByte, stopByte)
}

// SpanFromRunes converts a half-open rune range [startRune, stopRune) in Body into a TextSpan.
// It returns an error if the range is out of bounds.
func (c *Content) SpanFromRunes(startRune, stopRune int) (TextSpan, error) {
	if c == nil {
		return NewTextIndex("").SpanFromRunes(startRune, stopRune)
	}
	return NewTextIndex(c.Body).SpanFromRunes(startRune, stopRune)
}

// Clone returns a shallow copy of c with cloned structural slices.
func (c Content) Clone() Content {
	c.Links = slices.Clone(c.Links)
	c.Images = slices.Clone(c.Images)
	c.CodeBlocks = slices.Clone(c.CodeBlocks)
	c.Sections = slices.Clone(c.Sections)
	return c
}

// CodeBlockText returns the source text inside cb, safely bounded to c.Body.
func (c *Content) CodeBlockText(cb CodeBlock) string {
	if c == nil {
		return ""
	}
	start := int(cb.CodeSpan.StartByte)
	stop := int(cb.CodeSpan.StopByte)
	if start < 0 {
		start = 0
	}
	if stop > len(c.Body) {
		stop = len(c.Body)
	}
	if start >= stop {
		return ""
	}
	return c.Body[start:stop]
}

// IsRelativeRef reports whether rawURL is a relative file reference rather than an external URI
// (http, https, mailto, tel, data, javascript, ftp), an absolute path, or an in-document anchor.
func IsRelativeRef(rawURL string) bool {
	u := strings.TrimSpace(rawURL)
	if u == "" || strings.HasPrefix(u, "#") || strings.HasPrefix(u, "/") {
		return false
	}
	lower := strings.ToLower(u)
	for _, scheme := range []string{"http://", "https://", "mailto:", "tel:", "data:", "javascript:", "ftp://"} {
		if strings.HasPrefix(lower, scheme) {
			return false
		}
	}
	return true
}

// IsImageURL reports whether u points to an image by data URI prefix or file extension.
func IsImageURL(u string) bool {
	lower := strings.ToLower(strings.TrimSpace(u))
	if strings.HasPrefix(lower, "data:image/") {
		return true
	}
	if i := strings.IndexAny(lower, "?#"); i >= 0 {
		lower = lower[:i]
	}
	dot := strings.LastIndexByte(lower, '.')
	if dot <= 0 {
		return false
	}
	switch lower[dot:] {
	case ".png", ".jpg", ".jpeg", ".gif", ".webp", ".svg", ".ico", ".bmp", ".avif", ".tiff", ".tif", ".apng", ".jfif":
		return true
	}
	return false
}

// ContentOption configures the ContentTypes CEL extension library.
type ContentOption func(*contentTypesLib) *contentTypesLib

// ContentVersion sets the library version for ContentTypes.
func ContentVersion(version uint32) ContentOption {
	return func(lib *contentTypesLib) *contentTypesLib {
		lib.version = version
		return lib
	}
}

// ContentTypes returns a cel.EnvOption that registers the canonical content.* CEL object types:
// content.Content, content.TextSpan, content.Link, content.Image, content.CodeBlock, and
// content.Section.
func ContentTypes(options ...ContentOption) cel.EnvOption {
	l := &contentTypesLib{version: ^uint32(0)}
	for _, o := range options {
		if o != nil {
			l = o(l)
		}
	}
	return cel.Lib(l)
}

type contentTypesLib struct {
	version uint32
}

// LibraryName implements the cel.SingletonLibrary interface method.
func (*contentTypesLib) LibraryName() string {
	return "cel.lib.ext.content"
}

// LibraryVersion implements the cel.LibraryVersioner interface method.
func (l *contentTypesLib) LibraryVersion() uint32 {
	return l.version
}

// CompileOptions implements the cel.Library interface method.
func (*contentTypesLib) CompileOptions() []cel.EnvOption {
	return []cel.EnvOption{
		func(env *cel.Env) (*cel.Env, error) {
			p, a, err := types.ComposeTypes(env.CELTypeProvider(), env.CELTypeAdapter(),
				types.ParseStructTags(true),
				types.NativeTypeFor[TextSpan](types.NativeTypeAlias("content.TextSpan"), types.ParseStructTags(true)),
				types.NativeTypeFor[Link](types.NativeTypeAlias("content.Link"), types.ParseStructTags(true)),
				types.NativeTypeFor[Image](types.NativeTypeAlias("content.Image"), types.ParseStructTags(true)),
				types.NativeTypeFor[CodeBlock](types.NativeTypeAlias("content.CodeBlock"), types.ParseStructTags(true)),
				types.NativeTypeFor[Section](types.NativeTypeAlias("content.Section"), types.ParseStructTags(true)),
				types.NativeTypeFor[Content](types.NativeTypeAlias("content.Content"), types.ParseStructTags(true)),
			)
			if err != nil {
				return nil, err
			}
			if env, err = cel.CustomTypeAdapter(a)(env); err != nil {
				return nil, err
			}
			return cel.CustomTypeProvider(p)(env)
		},
	}
}

// ProgramOptions implements the cel.Library interface method.
func (*contentTypesLib) ProgramOptions() []cel.ProgramOption {
	return nil
}

// textIndexStride is the byte distance between rune-offset checkpoints in a TextIndex.
// Checkpoints bound each conversion independently of line length so long single-line documents
// cannot make span computation quadratic.
const textIndexStride = 256

// TextIndex converts between UTF-8 byte offsets, Unicode code point (rune) offsets, and 1-indexed
// line/column coordinates in O(log lines + textIndexStride) time without storing a per-byte table.
type TextIndex struct {
	text       string
	lineBytes  []int
	lineRunes  []int
	cpBytes    []int
	cpRunes    []int
	totalRunes int
}

// NewTextIndex builds a TextIndex over text.
func NewTextIndex(text string) *TextIndex {
	ix := &TextIndex{
		text:      text,
		lineBytes: []int{0},
		lineRunes: []int{0},
		cpBytes:   []int{0},
		cpRunes:   []int{0},
	}
	runes := 0
	for i, r := range text {
		for len(ix.cpBytes)*textIndexStride <= i {
			ix.cpBytes = append(ix.cpBytes, i)
			ix.cpRunes = append(ix.cpRunes, runes)
		}
		runes++
		if r == '\n' {
			ix.lineBytes = append(ix.lineBytes, i+1)
			ix.lineRunes = append(ix.lineRunes, runes)
		}
	}
	ix.totalRunes = runes
	return ix
}

// RuneLen returns the total number of Unicode code points in the indexed text.
func (ix *TextIndex) RuneLen() int {
	if ix == nil {
		return 0
	}
	return ix.totalRunes
}

// LineCount returns the number of lines in the indexed text.
func (ix *TextIndex) LineCount() int {
	if ix == nil {
		return 0
	}
	return len(ix.lineRunes)
}

// LineStartRune returns the 0-indexed rune offset of the 1-indexed line, or -1 if out of range.
func (ix *TextIndex) LineStartRune(line int) int {
	if ix == nil || line <= 0 || line > len(ix.lineRunes) {
		return -1
	}
	return ix.lineRunes[line-1]
}

// ByteOfRune converts a 0-indexed rune offset r (0 <= r <= RuneLen) into its UTF-8 byte offset.
func (ix *TextIndex) ByteOfRune(r int) int {
	if ix == nil || r <= 0 {
		return 0
	}
	if r >= ix.totalRunes {
		return len(ix.text)
	}
	k := sort.Search(len(ix.cpRunes), func(i int) bool { return ix.cpRunes[i] > r }) - 1
	b := ix.cpBytes[k]
	for n := ix.cpRunes[k]; n < r; n++ {
		_, size := utf8.DecodeRuneInString(ix.text[b:])
		b += size
	}
	return b
}

func (ix *TextIndex) lineOfByte(b int) int {
	return sort.Search(len(ix.lineBytes), func(i int) bool { return ix.lineBytes[i] > b }) - 1
}

func (ix *TextIndex) runeOf(b int) (runeOffset, line, col int) {
	k := min(b/textIndexStride, len(ix.cpBytes)-1)
	runeOffset = ix.cpRunes[k] + utf8.RuneCountInString(ix.text[ix.cpBytes[k]:b])
	l := ix.lineOfByte(b)
	return runeOffset, l + 1, runeOffset - ix.lineRunes[l] + 1
}

func (ix *TextIndex) validByte(b int) bool {
	return b >= 0 && b <= len(ix.text) && (b == len(ix.text) || utf8.RuneStart(ix.text[b]))
}

// SpanFromBytes converts a half-open byte range [start, stop) on rune boundaries into a TextSpan.
func (ix *TextIndex) SpanFromBytes(start, stop int) (TextSpan, error) {
	if ix == nil {
		return TextSpan{}, fmt.Errorf("nil text index")
	}
	if start > stop || !ix.validByte(start) || !ix.validByte(stop) {
		return TextSpan{}, fmt.Errorf("invalid byte span [%d, %d) for text of %d bytes", start, stop, len(ix.text))
	}
	rs, line, col := ix.runeOf(start)
	re, _, _ := ix.runeOf(stop)
	return TextSpan{
		Start:     int64(rs),
		Stop:      int64(re),
		StartByte: int64(start),
		StopByte:  int64(stop),
		Line:      int64(line),
		Column:    int64(col),
	}, nil
}

// SpanFromRunes converts a half-open rune range [start, stop) into a TextSpan.
func (ix *TextIndex) SpanFromRunes(start, stop int) (TextSpan, error) {
	if ix == nil {
		return TextSpan{}, fmt.Errorf("nil text index")
	}
	if start < 0 || start > stop || stop > ix.totalRunes {
		return TextSpan{}, fmt.Errorf("invalid rune span [%d, %d) for text of %d runes", start, stop, ix.totalRunes)
	}
	return ix.SpanFromBytes(ix.ByteOfRune(start), ix.ByteOfRune(stop))
}
