//go:build !ios_extension && !sidecar_http

// The extractor's markdown (fetch_extract.go's html row; DESIGN-COMPUTE §22.3's text): the main content's elements as
// markdown, blocks apart by a blank line. Headings are #-headings, h1-h3 entering the outline at the character they
// start at; paragraphs are their text, whitespace collapsed; lists are "- " or "1. " items, nested ones indented;
// quotes are "> " lines; preformatted text is fenced as it was written; tables are pipe tables; links are
// [text](absolute URL), http and https alone, any other a link's text alone; emphasis, strong and code keep their
// marks; an image is its alt text, "[image: alt]", never a link that would load it. What is never read (scripts,
// styles, templates, hidden elements) and what is unlikely content (navigation, ads, cookie banners, footers, forms)
// is dropped wherever it sits in the main content.

package sidecar

import (
	"strconv"
	"strings"
	"unicode/utf8"

	"golang.org/x/net/html"
	"golang.org/x/net/html/atom"
)

// One rendering's state: the text so far, its characters, and the outline.
type fetchMarkdown struct {
	doc     *fetchHtmlDoc
	out     strings.Builder
	chars   int
	outline []*FetchHeading
	// the inline text of the paragraph open now, flushed as one block
	paragraph strings.Builder
}

// A rendering over doc, empty.
func newFetchMarkdown(doc *fetchHtmlDoc) *fetchMarkdown {
	return &fetchMarkdown{doc: doc}
}

// The text and its outline, the outline held to the text's cap.
func (self *fetchMarkdown) result() (string, []*FetchHeading) {
	self.flush()
	outline := []*FetchHeading{}
	for _, heading := range self.outline {
		if heading.Offset < self.doc.settings.TextMaxChars {
			outline = append(outline, heading)
		}
	}
	if len(outline) == 0 {
		outline = nil
	}
	return self.out.String(), outline
}

// Whether the text is past its cap, so nothing more is rendered.
func (self *fetchMarkdown) full() bool {
	if self.doc.settings.TextMaxChars < self.chars {
		self.doc.truncated = true
		return true
	}
	return false
}

// Writes block as the next block, a blank line before it, answering the character it starts at.
func (self *fetchMarkdown) emit(block string) int {
	block = strings.TrimRight(block, " \n")
	if strings.TrimSpace(block) == "" || self.full() {
		return -1
	}
	if 0 < self.out.Len() {
		self.out.WriteString("\n\n")
		self.chars += 2
	}
	start := self.chars
	self.out.WriteString(block)
	self.chars += fetchChars(block)
	return start
}

// The open paragraph as a block.
func (self *fetchMarkdown) flush() {
	text := fetchCollapse(self.paragraph.String(), self.doc.settings.TextMaxChars)
	self.paragraph.Reset()
	self.emit(text)
}

// Whether node is dropped from the main text: never read, or unlikely content.
func (self *fetchMarkdown) dropped(node *html.Node) bool {
	return fetchNeverRead(node) || self.doc.unlikely(node)
}

// node as blocks: a block element rendered as its kind, anything else as a container of blocks.
func (self *fetchMarkdown) blocks(node *html.Node) {
	if node.Type == html.ElementNode && node.DataAtom != atom.Body && node.DataAtom != atom.Html {
		if self.dropped(node) {
			return
		}
		if fetchBlockAtom(node.DataAtom) {
			self.block(node)
			return
		}
	}
	self.container(node)
}

// node's children as blocks: its inline children gathered into paragraphs, each block child rendered as its kind.
func (self *fetchMarkdown) container(node *html.Node) {
	for child := node.FirstChild; child != nil; child = child.NextSibling {
		if self.full() {
			return
		}
		if child.Type == html.ElementNode && fetchBlockAtom(child.DataAtom) {
			if !self.dropped(child) {
				self.block(child)
			}
			continue
		}
		self.paragraph.WriteString(self.inline(child))
	}
	self.flush()
}

// One block element as markdown.
func (self *fetchMarkdown) block(node *html.Node) {
	settings := self.doc.settings
	switch node.DataAtom {
	case atom.H1, atom.H2, atom.H3, atom.H4, atom.H5, atom.H6:
		self.flush()
		level := int(node.Data[1] - '0')
		text := fetchCollapse(self.inlineChildren(node), settings.HeadingMaxChars)
		if start := self.emit(strings.Repeat("#", level) + " " + text); 0 <= start && level <= settings.OutlineLevelMax {
			if len(self.outline) < settings.OutlineMaxCount {
				self.outline = append(self.outline, &FetchHeading{Level: level, Text: text, Offset: start})
			} else {
				self.doc.truncated = true
			}
		}
	case atom.P:
		self.flush()
		self.paragraph.WriteString(self.inlineChildren(node))
		self.flush()
	case atom.Ul, atom.Ol:
		self.flush()
		self.emit(self.list(node, 0))
	case atom.Pre:
		self.flush()
		self.emit("```\n" + strings.Trim(self.rawText(node), "\n") + "\n```")
	case atom.Blockquote:
		self.flush()
		inner := &fetchMarkdown{doc: self.doc}
		inner.container(node)
		text, _ := inner.result()
		lines := strings.Split(text, "\n")
		for index, line := range lines {
			lines[index] = strings.TrimRight("> "+line, " ")
		}
		self.emit(strings.Join(lines, "\n"))
	case atom.Table:
		self.flush()
		self.emit(fetchMarkdownTable(self.doc.tableOf(node)))
	case atom.Hr:
		self.flush()
		self.emit("---")
	default:
		// a container: div, section, article, figure, details, a definition list and the rest
		self.flush()
		self.container(node)
	}
}

// A list's items as lines, "- " or "1. ", nested lists indented two spaces a level.
func (self *fetchMarkdown) list(node *html.Node, depth int) string {
	lines := []string{}
	ordered := node.DataAtom == atom.Ol
	number := 1
	if start, err := strconv.Atoi(self.doc.attr(node, "start")); err == nil && ordered && 0 <= start && start <= self.doc.settings.ListStartMax {
		number = start
	}
	indent := strings.Repeat("  ", depth)
	for item := node.FirstChild; item != nil; item = item.NextSibling {
		if item.Type != html.ElementNode || item.DataAtom != atom.Li || self.dropped(item) {
			continue
		}
		var text strings.Builder
		nested := []string{}
		for child := item.FirstChild; child != nil; child = child.NextSibling {
			if child.Type == html.ElementNode && (child.DataAtom == atom.Ul || child.DataAtom == atom.Ol) {
				if !self.dropped(child) && depth+1 < self.doc.settings.DepthMax {
					nested = append(nested, self.list(child, depth+1))
				}
				continue
			}
			if child.Type == html.ElementNode && fetchBlockAtom(child.DataAtom) {
				if !self.dropped(child) {
					text.WriteString(" " + self.inlineChildren(child) + " ")
				}
				continue
			}
			text.WriteString(self.inline(child))
		}
		marker := "- "
		if ordered {
			marker = strconv.Itoa(number) + ". "
			number += 1
		}
		line := indent + marker + fetchCollapse(text.String(), self.doc.settings.TextMaxChars)
		lines = append(lines, strings.TrimRight(line, " "))
		lines = append(lines, nested...)
	}
	return strings.Join(lines, "\n")
}

// A node's children as inline markdown.
func (self *fetchMarkdown) inlineChildren(node *html.Node) string {
	var builder strings.Builder
	for child := node.FirstChild; child != nil; child = child.NextSibling {
		builder.WriteString(self.inline(child))
	}
	return builder.String()
}

// One node as inline markdown, its whitespace left for the block to collapse.
func (self *fetchMarkdown) inline(node *html.Node) string {
	switch node.Type {
	case html.TextNode:
		return node.Data
	case html.ElementNode:
	default:
		return ""
	}
	if self.dropped(node) {
		return ""
	}
	switch node.DataAtom {
	case atom.Br:
		return " "
	case atom.Img:
		if alt := fetchCollapse(self.doc.attr(node, "alt"), self.doc.settings.MetaMaxChars); alt != "" {
			return "[image: " + alt + "]"
		}
		return ""
	case atom.A:
		inner := strings.TrimSpace(fetchCollapse(self.inlineChildren(node), self.doc.settings.TextMaxChars))
		href := fetchAbsoluteUrl(self.doc.base, self.doc.attr(node, "href"), self.doc.settings.AttributeMaxByteCount)
		if inner == "" || href == "" {
			return inner
		}
		return "[" + inner + "](" + href + ")"
	case atom.Em, atom.I, atom.Cite:
		return fetchMarkdownWrap(self.inlineChildren(node), "*")
	case atom.Strong, atom.B:
		return fetchMarkdownWrap(self.inlineChildren(node), "**")
	case atom.Code, atom.Kbd, atom.Samp, atom.Tt:
		return fetchMarkdownWrap(self.rawText(node), "`")
	}
	inner := self.inlineChildren(node)
	if fetchBlockAtom(node.DataAtom) {
		return " " + inner + " "
	}
	return inner
}

// text wrapped in mark, its surrounding spaces kept outside it; nothing for blank text.
func fetchMarkdownWrap(text string, mark string) string {
	trimmed := strings.TrimSpace(text)
	if trimmed == "" {
		return text
	}
	leading := text[:len(text)-len(strings.TrimLeft(text, " \t\n\r"))]
	trailing := text[len(strings.TrimRight(text, " \t\n\r")):]
	return leading + mark + fetchCollapse(trimmed, len(trimmed)) + mark + trailing
}

// A node's text as written, whitespace kept: what a pre or code element shows.
func (self *fetchMarkdown) rawText(node *html.Node) string {
	var builder strings.Builder
	limit := self.doc.settings.TextMaxChars * utf8.UTFMax
	self.doc.walk(node, func(child *html.Node) bool {
		if limit < builder.Len() || (child != node && fetchNeverRead(child)) {
			return false
		}
		switch {
		case child.Type == html.TextNode:
			builder.WriteString(child.Data)
		case child.Type == html.ElementNode && child.DataAtom == atom.Br:
			builder.WriteByte('\n')
		}
		return true
	})
	text, _ := fetchCutChars(builder.String(), self.doc.settings.TextMaxChars, &self.doc.truncated)
	return text
}

// A table as a pipe table: its header, or its first row standing as one, a separator, then the rows; its caption on
// the line before. A cell's pipes are escaped.
func fetchMarkdownTable(table *FetchTable) string {
	header := table.Header
	rows := table.Rows
	if header == nil && 0 < len(rows) {
		header, rows = rows[0], rows[1:]
	}
	if header == nil {
		return ""
	}
	width := len(header)
	for _, row := range rows {
		width = max(width, len(row))
	}
	line := func(cells []string) string {
		escaped := make([]string, width)
		for index := range escaped {
			if index < len(cells) {
				escaped[index] = strings.ReplaceAll(cells[index], "|", `\|`)
			}
		}
		return "| " + strings.Join(escaped, " | ") + " |"
	}
	lines := []string{}
	if table.Caption != "" {
		lines = append(lines, table.Caption)
	}
	lines = append(lines, line(header))
	separator := make([]string, width)
	for index := range separator {
		separator[index] = "---"
	}
	lines = append(lines, "| "+strings.Join(separator, " | ")+" |")
	for _, row := range rows {
		lines = append(lines, line(row))
	}
	return strings.Join(lines, "\n")
}
