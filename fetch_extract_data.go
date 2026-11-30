//go:build !ios_extension && !sidecar_http

// The extractor's structured data (fetch_extract.go's html and other rows; DESIGN-COMPUTE §22.3's data): JSON-LD and
// microdata objects (schema.org), OpenGraph and Twitter card fields, and a JSON page's value. JSON is parsed as data,
// numbers kept as written, and never evaluated; every value is held to the data's byte, item and depth caps, and the
// output is deterministic, an object's keys in order whatever order the page wrote them in.

package sidecar

import (
	"bytes"
	"encoding/json"
	"strings"

	"golang.org/x/net/html"
	"golang.org/x/net/html/atom"
)

// value decoded as JSON, numbers as json.Number, or false for text that is no JSON value, holds more than one, or
// nests past maxDepth.
func fetchDecodeJson(text []byte, maxDepth int) (any, bool) {
	decoder := json.NewDecoder(bytes.NewReader(text))
	decoder.UseNumber()
	var value any
	if err := decoder.Decode(&value); err != nil {
		return nil, false
	}
	if _, err := decoder.Token(); err == nil {
		return nil, false
	}
	if !fetchJsonWithin(value, maxDepth) {
		return nil, false
	}
	return value, true
}

// Whether value nests no deeper than depth.
func fetchJsonWithin(value any, depth int) bool {
	if depth < 0 {
		return false
	}
	switch typed := value.(type) {
	case map[string]any:
		for _, element := range typed {
			if !fetchJsonWithin(element, depth-1) {
				return false
			}
		}
	case []any:
		for _, element := range typed {
			if !fetchJsonWithin(element, depth-1) {
				return false
			}
		}
	}
	return true
}

// A JSON page: its value as data, pretty-printed as its text; text that is no JSON value, or is past JsonMaxByteCount,
// is its raw text, cut to RawTextMaxChars.
func fetchExtractJson(page *FetchedPage, text string, settings *FetchExtractSettings) {
	if len(text) <= settings.JsonMaxByteCount {
		if value, ok := fetchDecodeJson([]byte(text), settings.DataDepthMax); ok {
			var buffer bytes.Buffer
			encoder := json.NewEncoder(&buffer)
			encoder.SetEscapeHTML(false)
			encoder.SetIndent("", "  ")
			if err := encoder.Encode(value); err == nil {
				page.Data = &FetchData{Json: value}
				page.Text = strings.TrimSuffix(buffer.String(), "\n")
				return
			}
		}
	}
	page.Text, _ = fetchCutChars(text, settings.RawTextMaxChars, &page.Truncated)
}

// The page's structured data: its JSON-LD objects, microdata items, OpenGraph and Twitter fields, each part nil where
// the page holds none.
func (self *fetchHtmlDoc) data() *FetchData {
	data := &FetchData{}
	jsonByteCount := 0
	itemCount := 0
	addItem := func() bool {
		if self.settings.DataItemMaxCount <= itemCount {
			self.truncated = true
			return false
		}
		itemCount += 1
		return true
	}
	fieldCount := 0
	self.walk(self.root, func(node *html.Node) bool {
		if node.Type != html.ElementNode {
			return true
		}
		switch {
		case node.DataAtom == atom.Script:
			if strings.EqualFold(strings.TrimSpace(self.attr(node, "type")), "application/ld+json") {
				var builder strings.Builder
				for child := node.FirstChild; child != nil; child = child.NextSibling {
					if child.Type == html.TextNode {
						builder.WriteString(child.Data)
					}
				}
				script := builder.String()
				if self.settings.DataMaxByteCount < jsonByteCount+len(script) {
					self.truncated = true
					return false
				}
				jsonByteCount += len(script)
				if value, ok := fetchDecodeJson([]byte(script), self.settings.DataDepthMax); ok {
					for _, object := range fetchJsonLdObjects(value) {
						if !addItem() {
							break
						}
						data.JsonLd = append(data.JsonLd, object)
					}
				}
			}
			return false
		case fetchCodeElement(node):
			return false
		case node.DataAtom == atom.Meta:
			property := strings.ToLower(strings.TrimSpace(self.attr(node, "property")))
			if property == "" {
				property = strings.ToLower(strings.TrimSpace(self.attr(node, "name")))
			}
			content := fetchCollapse(self.attr(node, "content"), self.settings.MetaMaxChars)
			if content == "" {
				return true
			}
			var fields *map[string]string
			switch {
			case strings.HasPrefix(property, "og:"), strings.HasPrefix(property, "article:"):
				fields = &data.OpenGraph
			case strings.HasPrefix(property, "twitter:"):
				fields = &data.Twitter
			default:
				return true
			}
			if *fields == nil {
				*fields = map[string]string{}
			}
			if _, held := (*fields)[property]; held {
				return true
			}
			if self.settings.MetaFieldMaxCount <= fieldCount {
				self.truncated = true
				return true
			}
			fieldCount += 1
			(*fields)[property] = content
			return true
		case fetchHasAttr(node, "itemscope") && !fetchHasAttr(node, "itemprop"):
			if addItem() {
				data.Microdata = append(data.Microdata, self.microdataItem(node, 0, addItem))
			}
			// the item's own properties are its; an item nested in it without itemprop is still a top-level item
			return true
		}
		return true
	})
	return data
}

// A JSON-LD script's objects: a @graph's members one by one, an array's elements, or the object itself.
func fetchJsonLdObjects(value any) []any {
	switch typed := value.(type) {
	case map[string]any:
		if graph, ok := typed["@graph"].([]any); ok {
			objects := []any{}
			for _, member := range graph {
				if _, ok := member.(map[string]any); ok {
					objects = append(objects, member)
				}
			}
			return objects
		}
		return []any{typed}
	case []any:
		objects := []any{}
		for _, element := range typed {
			objects = append(objects, fetchJsonLdObjects(element)...)
		}
		return objects
	}
	return nil
}

// The microdata item node scopes (WHATWG HTML's microdata, without itemref): its types, its id, and each property its
// descendants name up to a nested item, which is the property's value; at most DataDepthMax deep, each nested item one
// of the data's items.
func (self *fetchHtmlDoc) microdataItem(node *html.Node, depth int, addItem func() bool) *FetchMicrodataItem {
	item := &FetchMicrodataItem{
		Type: strings.Fields(self.attr(node, "itemtype")),
		Id:   self.attr(node, "itemid"),
	}
	properties := map[string][]any{}
	var visit func(parent *html.Node)
	visit = func(parent *html.Node) {
		for child := parent.FirstChild; child != nil; child = child.NextSibling {
			if child.Type != html.ElementNode || fetchCodeElement(child) {
				continue
			}
			names := strings.Fields(self.attr(child, "itemprop"))
			scoped := fetchHasAttr(child, "itemscope")
			if 0 < len(names) {
				var value any
				if scoped {
					if self.settings.DataDepthMax <= depth+1 || !addItem() {
						self.truncated = true
						continue
					}
					value = self.microdataItem(child, depth+1, addItem)
				} else {
					value = self.microdataValue(child)
				}
				for _, name := range names {
					properties[name] = append(properties[name], value)
				}
			}
			if !scoped {
				visit(child)
			}
		}
	}
	visit(node)
	if 0 < len(properties) {
		item.Properties = properties
	}
	return item
}

// A microdata property's value by its element (WHATWG HTML's "property value"): an attribute for the elements that
// carry it, absolute where it is a URL, else the element's text.
func (self *fetchHtmlDoc) microdataValue(node *html.Node) string {
	maxBytes := self.settings.AttributeMaxByteCount
	switch node.DataAtom {
	case atom.Meta:
		return fetchCollapse(self.attr(node, "content"), self.settings.MetaMaxChars)
	case atom.Audio, atom.Embed, atom.Iframe, atom.Img, atom.Source, atom.Track, atom.Video:
		return fetchAbsoluteUrl(self.base, self.attr(node, "src"), maxBytes)
	case atom.A, atom.Area, atom.Link:
		return fetchAbsoluteUrl(self.base, self.attr(node, "href"), maxBytes)
	case atom.Object:
		return fetchAbsoluteUrl(self.base, self.attr(node, "data"), maxBytes)
	case atom.Data, atom.Meter:
		return fetchCollapse(self.attr(node, "value"), self.settings.MetaMaxChars)
	case atom.Time:
		if datetime := self.attr(node, "datetime"); datetime != "" {
			return fetchCollapse(datetime, self.settings.MetaMaxChars)
		}
	}
	return self.text(node, self.settings.MetaMaxChars, nil)
}
