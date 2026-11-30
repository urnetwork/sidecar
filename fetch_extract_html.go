//go:build !ios_extension && !sidecar_http

// The extractor's HTML (fetch_extract.go's html row; DESIGN-COMPUTE §22.3, §22.6): the body decoded by its declared and
// sniffed charset, parsed with scripting off, the tree held to the node and depth caps, then the metadata, links,
// media, tables, structured data and the main text read off it. Nothing in the tree runs or loads: a script's, a
// style's or a template's text never reaches the text, and hidden elements are not read.

package sidecar

import (
	"bytes"
	"encoding/json"
	"net/url"
	"strings"
	"unicode/utf8"

	"golang.org/x/net/html"
	"golang.org/x/net/html/atom"
	"golang.org/x/net/html/charset"
)

// A tree's walk state: the base links resolve against, the caps and whether one cut, and the nodes text has visited.
type fetchHtmlDoc struct {
	root      *html.Node
	base      *url.URL
	settings  *FetchExtractSettings
	truncated bool
	visits    int
}

// page from an HTML body.
func fetchExtractHtml(page *FetchedPage, body []byte, contentType string, base *url.URL, settings *FetchExtractSettings) {
	encoding, _, _ := charset.DetermineEncoding(body, contentType)
	decoded, err := encoding.NewDecoder().Bytes(body)
	if err != nil {
		decoded = body
	}
	root, err := html.ParseWithOptions(bytes.NewReader(decoded), html.ParseOptionEnableScripting(false))
	if err != nil || root == nil {
		// a body that does not parse: its raw text, truncated
		page.Text, _ = fetchCutChars(strings.ToValidUTF8(string(decoded), "�"), settings.RawTextMaxChars, &page.Truncated)
		return
	}
	doc := &fetchHtmlDoc{root: root, base: base, settings: settings}
	doc.prune()
	if baseHref := doc.first(func(node *html.Node) bool { return node.DataAtom == atom.Base && doc.attr(node, "href") != "" }); baseHref != nil {
		if resolved := fetchAbsoluteUrl(base, doc.attr(baseHref, "href"), settings.AttributeMaxByteCount); resolved != "" {
			doc.base, _ = url.Parse(resolved)
		}
	}
	data := doc.data()
	doc.metadata(page, data)
	if data.JsonLd != nil || data.Microdata != nil || data.OpenGraph != nil || data.Twitter != nil {
		page.Data = data
	}
	page.Links = doc.links()
	page.Media = doc.media()
	page.Tables = doc.tables()
	page.Text, page.Outline = doc.mainText()
	scripts := 0
	doc.walk(doc.root, func(node *html.Node) bool {
		if node.Type == html.ElementNode && node.DataAtom == atom.Script && !fetchDataScript(doc.attr(node, "type")) {
			scripts += 1
		}
		return true
	})
	if settings.ScriptBuiltScriptMinCount <= scripts && fetchChars(page.Text) < settings.ScriptBuiltTextMaxChars {
		page.ScriptBuilt = true
		site := page.SiteName
		if site == "" && base != nil {
			site = base.Hostname()
		}
		page.Notice = "This page builds its content with script, which a fetch does not run (render: static), so little of " +
			"it came back. Try web_search with an objective naming " + site + ", whose excerpts come from the page as a " +
			"browser renders it."
	}
	page.Truncated = page.Truncated || doc.truncated
}

// Holds the tree to the caps: a node past DepthMax below the root loses its children, and once NodeMaxCount nodes are
// walked every later one is removed, each cut setting truncated. Iterative, so a hostile depth costs no stack.
func (self *fetchHtmlDoc) prune() {
	type item struct {
		node  *html.Node
		depth int
	}
	stack := []item{{node: self.root, depth: 0}}
	count := 0
	for 0 < len(stack) {
		top := stack[len(stack)-1]
		stack = stack[:len(stack)-1]
		count += 1
		if self.settings.NodeMaxCount < count {
			if top.node.Parent != nil {
				top.node.Parent.RemoveChild(top.node)
			}
			self.truncated = true
			continue
		}
		if self.settings.DepthMax <= top.depth {
			if top.node.FirstChild != nil {
				for child := top.node.FirstChild; child != nil; {
					next := child.NextSibling
					top.node.RemoveChild(child)
					child = next
				}
				self.truncated = true
			}
			continue
		}
		// children pushed last first, so they pop in document order
		for child := top.node.LastChild; child != nil; child = child.PrevSibling {
			stack = append(stack, item{node: child, depth: top.depth + 1})
		}
	}
}

// Calls visit on node and its descendants in document order, the pruned tree's, descending where visit answers true.
func (self *fetchHtmlDoc) walk(node *html.Node, visit func(node *html.Node) bool) {
	if !visit(node) {
		return
	}
	for child := node.FirstChild; child != nil; child = child.NextSibling {
		self.walk(child, visit)
	}
}

// The first element in document order matching, the head's included, outside code (fetchCodeElement); nil for none.
func (self *fetchHtmlDoc) first(matches func(node *html.Node) bool) *html.Node {
	var found *html.Node
	self.walk(self.root, func(node *html.Node) bool {
		if found != nil {
			return false
		}
		if node.Type == html.ElementNode && matches(node) {
			found = node
			return false
		}
		return !fetchCodeElement(node)
	})
	return found
}

// Whether an element holds code or markup that is not the page's: a script, a style or a template, or SVG and MathML.
func fetchCodeElement(node *html.Node) bool {
	if node.Type != html.ElementNode {
		return false
	}
	switch node.DataAtom {
	case atom.Script, atom.Style, atom.Template, atom.Noembed, atom.Noframes:
		return true
	}
	return node.Namespace == "svg" || node.Namespace == "math"
}

// An attribute's value by its name, lowercase in the tree; empty for none and for one past AttributeMaxByteCount.
func (self *fetchHtmlDoc) attr(node *html.Node, key string) string {
	for _, attribute := range node.Attr {
		if attribute.Namespace == "" && attribute.Key == key {
			if self.settings.AttributeMaxByteCount < len(attribute.Val) {
				return ""
			}
			return attribute.Val
		}
	}
	return ""
}

// Whether node has the attribute at all.
func fetchHasAttr(node *html.Node, key string) bool {
	for _, attribute := range node.Attr {
		if attribute.Namespace == "" && attribute.Key == key {
			return true
		}
	}
	return false
}

// Whether an element and what it holds are never read as the page's content: scripts, styles, templates and the other
// elements that hold code or nothing a person reads, and a hidden element (the hidden attribute, aria-hidden, or an
// inline display or visibility that hides it).
func fetchNeverRead(node *html.Node) bool {
	if node.Type != html.ElementNode {
		return node.Type == html.CommentNode
	}
	switch node.DataAtom {
	case atom.Script, atom.Style, atom.Template, atom.Noembed, atom.Noframes, atom.Iframe, atom.Frame, atom.Frameset,
		atom.Object, atom.Embed, atom.Applet, atom.Canvas, atom.Svg, atom.Math, atom.Head, atom.Title, atom.Meta, atom.Link,
		atom.Base, atom.Input, atom.Select, atom.Textarea, atom.Button, atom.Option, atom.Datalist, atom.Dialog:
		return true
	}
	if node.Namespace == "svg" || node.Namespace == "math" {
		return true
	}
	if fetchHasAttr(node, "hidden") {
		return true
	}
	for _, attribute := range node.Attr {
		switch {
		case attribute.Key == "aria-hidden" && strings.EqualFold(strings.TrimSpace(attribute.Val), "true"):
			return true
		case attribute.Key == "style":
			style := strings.ToLower(strings.ReplaceAll(attribute.Val, " ", ""))
			if strings.Contains(style, "display:none") || strings.Contains(style, "visibility:hidden") {
				return true
			}
		}
	}
	return false
}

// A script element's type that holds data, not code: JSON-LD and JSON islands.
func fetchDataScript(scriptType string) bool {
	scriptType = strings.ToLower(strings.TrimSpace(scriptType))
	return scriptType == "application/ld+json" || scriptType == "application/json"
}

// The text node holds and its descendants hold, outside what is never read, cut to maxChars characters, whitespace
// collapsed. stop, where it is not nil, keeps the walk out of a descendant it answers true for.
func (self *fetchHtmlDoc) text(node *html.Node, maxChars int, stop func(node *html.Node) bool) string {
	var builder strings.Builder
	limit := maxChars * utf8.UTFMax
	self.walk(node, func(child *html.Node) bool {
		self.visits += 1
		if limit < builder.Len() {
			return false
		}
		if child != node && (fetchNeverRead(child) || (stop != nil && stop(child))) {
			return false
		}
		switch {
		case child.Type == html.TextNode:
			builder.WriteString(child.Data)
		case child.Type == html.ElementNode && child.DataAtom == atom.Br:
			builder.WriteByte(' ')
		case child.Type == html.ElementNode && child.DataAtom == atom.Img:
			if alt := self.attr(child, "alt"); alt != "" {
				builder.WriteString(" " + alt + " ")
			}
		case child.Type == html.ElementNode && fetchBlockAtom(child.DataAtom):
			builder.WriteByte(' ')
		}
		return true
	})
	return fetchCollapse(builder.String(), maxChars)
}

// The page's links (fetch_extract.go's links row): every a and area with an href, absolute and http or https,
// deduplicated by URL, in page order, at most LinkMaxCount, outside what is never read.
func (self *fetchHtmlDoc) links() []*FetchLink {
	links := []*FetchLink{}
	seen := map[string]bool{}
	self.walk(self.root, func(node *html.Node) bool {
		if fetchNeverRead(node) {
			return false
		}
		if node.Type != html.ElementNode || (node.DataAtom != atom.A && node.DataAtom != atom.Area) {
			return true
		}
		href := fetchAbsoluteUrl(self.base, self.attr(node, "href"), self.settings.AttributeMaxByteCount)
		if href == "" || seen[href] {
			return true
		}
		if self.settings.LinkMaxCount <= len(links) {
			self.truncated = true
			return false
		}
		seen[href] = true
		text := self.text(node, self.settings.LinkTextMaxChars, nil)
		if text == "" {
			text = fetchCollapse(self.attr(node, "aria-label"), self.settings.LinkTextMaxChars)
		}
		links = append(links, &FetchLink{Text: text, Url: href})
		return true
	})
	if len(links) == 0 {
		return nil
	}
	return links
}

// The page's images and video (fetch_extract.go's media row), listed by URL once each, in page order, never fetched.
func (self *fetchHtmlDoc) media() []*FetchMedia {
	media := []*FetchMedia{}
	seen := map[string]bool{}
	add := func(kind string, alt string, src string) bool {
		resolved := fetchAbsoluteUrl(self.base, src, self.settings.AttributeMaxByteCount)
		if resolved == "" || seen[resolved] {
			return true
		}
		if self.settings.MediaMaxCount <= len(media) {
			self.truncated = true
			return false
		}
		seen[resolved] = true
		media = append(media, &FetchMedia{Kind: kind, Alt: fetchCollapse(alt, self.settings.MetaMaxChars), Url: resolved})
		return true
	}
	self.walk(self.root, func(node *html.Node) bool {
		if fetchNeverRead(node) {
			return false
		}
		if node.Type != html.ElementNode {
			return true
		}
		switch node.DataAtom {
		case atom.Img:
			src := self.attr(node, "src")
			if src == "" {
				src = self.attr(node, "data-src")
			}
			return add(FetchMediaImage, self.attr(node, "alt"), src)
		case atom.Video:
			if src := self.attr(node, "src"); src != "" {
				return add(FetchMediaVideo, self.attr(node, "title"), src)
			}
			for child := node.FirstChild; child != nil; child = child.NextSibling {
				if child.Type == html.ElementNode && child.DataAtom == atom.Source {
					if !add(FetchMediaVideo, self.attr(node, "title"), self.attr(child, "src")) {
						return false
					}
				}
			}
		}
		return true
	})
	if len(media) == 0 {
		return nil
	}
	return media
}

// The page's tables (fetch_extract.go's tables row): at most TableMaxCount, in page order, each its caption, its header
// row and at most TableRowMaxCount rows of at most TableColumnMaxCount cells, a nested table read as its own table and
// not as its cell's text.
func (self *fetchHtmlDoc) tables() []*FetchTable {
	tables := []*FetchTable{}
	self.walk(self.root, func(node *html.Node) bool {
		if fetchNeverRead(node) {
			return false
		}
		if node.Type != html.ElementNode || node.DataAtom != atom.Table {
			return true
		}
		if self.settings.TableMaxCount <= len(tables) {
			self.truncated = true
			return false
		}
		tables = append(tables, self.tableOf(node))
		// a nested table is read as a table of its own, in page order
		return true
	})
	if len(tables) == 0 {
		return nil
	}
	return tables
}

// One table element's caption, header and rows, held to the caps.
func (self *fetchHtmlDoc) tableOf(node *html.Node) *FetchTable {
	nested := func(child *html.Node) bool {
		return child.Type == html.ElementNode && child.DataAtom == atom.Table
	}
	table := &FetchTable{}
	rows := [][]string{}
	headerFromHead := false
	var visitRows func(parent *html.Node, inHead bool)
	visitRows = func(parent *html.Node, inHead bool) {
		for child := parent.FirstChild; child != nil; child = child.NextSibling {
			if child.Type != html.ElementNode || fetchNeverRead(child) {
				continue
			}
			switch child.DataAtom {
			case atom.Caption:
				if table.Caption == "" {
					table.Caption = self.text(child, self.settings.CellMaxChars, nested)
				}
			case atom.Thead:
				visitRows(child, true)
			case atom.Tbody, atom.Tfoot:
				visitRows(child, false)
			case atom.Tr:
				cells := []string{}
				allHeaders := true
				for cell := child.FirstChild; cell != nil; cell = cell.NextSibling {
					if cell.Type != html.ElementNode || (cell.DataAtom != atom.Td && cell.DataAtom != atom.Th) {
						continue
					}
					if self.settings.TableColumnMaxCount <= len(cells) {
						self.truncated = true
						break
					}
					allHeaders = allHeaders && cell.DataAtom == atom.Th
					cells = append(cells, self.text(cell, self.settings.CellMaxChars, nested))
				}
				if len(cells) == 0 {
					continue
				}
				switch {
				case table.Header == nil && inHead:
					table.Header = cells
					headerFromHead = true
				case table.Header == nil && !headerFromHead && len(rows) == 0 && allHeaders:
					table.Header = cells
				default:
					rows = append(rows, cells)
				}
			}
		}
	}
	visitRows(node, false)
	if self.settings.TableRowMaxCount < len(rows) {
		rows = rows[:self.settings.TableRowMaxCount]
		self.truncated = true
	}
	table.Rows = rows
	return table
}

// The metadata (fetch_extract.go's html row): each field from the first source that gives it, among <title>, <meta>,
// OpenGraph, Twitter cards and JSON-LD, in that order.
func (self *fetchHtmlDoc) metadata(page *FetchedPage, data *FetchData) {
	maxChars := self.settings.MetaMaxChars
	set := func(field *string, value string) {
		if *field == "" {
			*field = fetchCollapse(value, maxChars)
		}
	}
	// <title>
	if title := self.first(func(node *html.Node) bool { return node.DataAtom == atom.Title && node.Namespace == "" }); title != nil {
		var builder strings.Builder
		for child := title.FirstChild; child != nil; child = child.NextSibling {
			if child.Type == html.TextNode {
				builder.WriteString(child.Data)
			}
		}
		set(&page.Title, builder.String())
	}
	// <meta>, with the document's lang and its canonical link
	if root := self.first(func(node *html.Node) bool { return node.DataAtom == atom.Html }); root != nil {
		set(&page.Language, self.attr(root, "lang"))
	}
	metas := []*html.Node{}
	self.walk(self.root, func(node *html.Node) bool {
		if node.Type == html.ElementNode && node.DataAtom == atom.Meta {
			metas = append(metas, node)
		}
		return !fetchCodeElement(node)
	})
	for _, meta := range metas {
		name := strings.ToLower(strings.TrimSpace(self.attr(meta, "name")))
		content := self.attr(meta, "content")
		if equiv := strings.ToLower(strings.TrimSpace(self.attr(meta, "http-equiv"))); equiv == "content-language" {
			set(&page.Language, content)
		}
		switch name {
		case "title", "dc.title":
			set(&page.Title, content)
		case "description", "dc.description":
			set(&page.Description, content)
		case "application-name":
			set(&page.SiteName, content)
		case "author", "dc.creator", "byl":
			set(&page.Byline, content)
		case "date", "dc.date", "dc.date.issued", "pubdate", "publishdate", "publish_date":
			set(&page.Published, content)
		case "last-modified", "dc.date.modified", "revised":
			set(&page.Modified, content)
		case "language", "dc.language":
			set(&page.Language, content)
		}
	}
	if canonical := self.first(func(node *html.Node) bool {
		return node.DataAtom == atom.Link && strings.EqualFold(strings.TrimSpace(self.attr(node, "rel")), "canonical")
	}); canonical != nil {
		set(&page.Canonical, fetchAbsoluteUrl(self.base, self.attr(canonical, "href"), self.settings.AttributeMaxByteCount))
	}
	// OpenGraph
	if graph := data.OpenGraph; graph != nil {
		set(&page.Title, graph["og:title"])
		set(&page.Description, graph["og:description"])
		set(&page.SiteName, graph["og:site_name"])
		set(&page.Byline, graph["article:author"])
		set(&page.Published, graph["article:published_time"])
		set(&page.Modified, graph["article:modified_time"])
		set(&page.Modified, graph["og:updated_time"])
		set(&page.Language, graph["og:locale"])
		set(&page.Canonical, fetchAbsoluteUrl(self.base, graph["og:url"], self.settings.AttributeMaxByteCount))
	}
	// Twitter cards
	if twitter := data.Twitter; twitter != nil {
		set(&page.Title, twitter["twitter:title"])
		set(&page.Description, twitter["twitter:description"])
		set(&page.SiteName, twitter["twitter:site"])
		set(&page.Byline, twitter["twitter:creator"])
	}
	// JSON-LD, each object in order
	for _, object := range data.JsonLd {
		fields, ok := object.(map[string]any)
		if !ok {
			continue
		}
		set(&page.Title, fetchJsonText(fields["headline"]))
		set(&page.Title, fetchJsonText(fields["name"]))
		set(&page.Description, fetchJsonText(fields["description"]))
		set(&page.SiteName, fetchJsonName(fields["publisher"]))
		set(&page.Byline, fetchJsonName(fields["author"]))
		set(&page.Published, fetchJsonText(fields["datePublished"]))
		set(&page.Modified, fetchJsonText(fields["dateModified"]))
		set(&page.Language, fetchJsonText(fields["inLanguage"]))
		canonical := fetchJsonText(fields["url"])
		if canonical == "" {
			canonical = fetchJsonName(fields["mainEntityOfPage"])
		}
		set(&page.Canonical, fetchAbsoluteUrl(self.base, canonical, self.settings.AttributeMaxByteCount))
	}
}

// A JSON-LD value as text: a string, a number, or the first of an array that is one.
func fetchJsonText(value any) string {
	switch typed := value.(type) {
	case string:
		return typed
	case json.Number:
		return typed.String()
	case []any:
		for _, element := range typed {
			if text := fetchJsonText(element); text != "" {
				return text
			}
		}
	}
	return ""
}

// A JSON-LD thing's name: a string, an object's name or @id, or the first of an array that has one.
func fetchJsonName(value any) string {
	switch typed := value.(type) {
	case string:
		return typed
	case map[string]any:
		if name := fetchJsonText(typed["name"]); name != "" {
			return name
		}
		return fetchJsonText(typed["@id"])
	case []any:
		for _, element := range typed {
			if name := fetchJsonName(element); name != "" {
				return name
			}
		}
	}
	return ""
}
