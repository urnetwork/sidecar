//go:build !js && (!ios || macos) && !android && (!sdk_mobile_bind || macos || (darwin && !ios)) && !ios_extension && !sidecar_http

// The writer behind the pages that this device serves itself (program_share_graph.go, assistant_pages.go). A Mac's app
// serves them from its own binding, and html/template looks methods up by names that the linker can't read, so linking
// it would keep every exported method of that binding (§18.10's pruning). What it would do for these pages is little:
// escape a text where it goes in, which is an element's content or a quoted attribute and nowhere else.

package sidecar

import (
	"html"
	"strings"
)

// Markup of this program's own, which a page holds as it stands. A literal is markup by itself; anybody's text would
// need a conversion, so it goes in through htmlPage's text.
type htmlMarkup string

// One page or a part of one, written from its start to its end.
type htmlPage struct {
	content strings.Builder
}

// Adds markup.
func (self *htmlPage) markup(markup htmlMarkup) {
	self.content.WriteString(string(markup))
}

// Adds a text, escaped both for an element's content and for a quoted attribute's value. A NUL, which a page can't
// hold, becomes the replacement character.
func (self *htmlPage) text(text string) {
	self.content.WriteString(html.EscapeString(strings.ReplaceAll(text, "\x00", "\uFFFD")))
}

// Adds a text between two pieces of markup, and nothing at all where there is no text.
func (self *htmlPage) textIn(before htmlMarkup, text string, after htmlMarkup) {
	if text == "" {
		return
	}
	self.markup(before)
	self.text(text)
	self.markup(after)
}

// What was written so far.
func (self *htmlPage) String() string {
	return self.content.String()
}
