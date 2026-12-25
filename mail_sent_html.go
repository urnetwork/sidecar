//go:build !ios_extension && !sidecar_http

// A message's HTML as plain blocks (mail_sent.go): one pass of x/net/html's tokenizer, never its tree, with a stack of
// the elements open. The pass is linear in the bytes, holds the text it gives and the stack alone, and looks nothing up.
//
//	kept      the words, in reading order, as blocks; bold, italic, struck and code; quotes and lists by their depth;
//	          a table's cells in order, plain ones of a row on one line, a wide space between them
//	dropped   scripts, styles, forms' fields, frames, drawings, sound, and every attribute but the few read here: a
//	          link's href, a picture's src, alt and size, a list's start, an item's value, hidden, and of a style
//	          display, visibility, opacity, font-size, white-space and the height of what overflows unseen
//	hidden    what the sender hid is not shown, by the element's own style; a style sheet is not read, so what one
//	          hides shows
//	cleaned   the text as mailCleanText cleans it: no control, direction mark or broken UTF-8, and white space as a
//	          page collapses it. A block of nothing but space is none
//	bounds    past a count or size of MailSentSettings the rest is left out (LeftOut.End). Nesting past DepthMaxCount
//	          and time past the context's end are broken: the caller shows the text
//
// One builder is for one goroutine.

package sidecar

import (
	"bytes"
	"context"
	"strconv"
	"strings"
	"unicode"
	"unicode/utf8"

	"golang.org/x/net/html"
	"golang.org/x/net/html/atom"
)

// The deepest quote and list a block names, and the highest number of an item: past them it keeps the highest.
const (
	mailSentQuoteMaxCount  = 8
	mailSentListMaxCount   = 8
	mailSentNumberMaxCount = 1000000
)

// How many tokens are read between two looks at the time.
const mailSentTimeTokenCount = 64

// The most bytes of the words that stand for a picture.
const mailSentPictureTextMaxByteCount = 256

// The most bytes of a link's words kept to see whether they name a host: a domain name's 253 and an address's start.
const mailSentLinkWordsMaxByteCount = 512

// The most a size a message gives a picture is believed.
const mailSentPictureSideMaxCount = 10000

// Between two plain cells of one row.
const mailSentCellSpace = "\u2003"

// How the text at a place is shown, which an element changes for what is inside it.
type mailSentState struct {
	bold   bool
	italic bool
	strike bool
	code   bool
	pre    bool
	// its spaces and line breaks stand as sent
	spaces bool
	level  int
	quote  int
	list   int
	link   int
	// the sender hid it, and whether an element inside may show itself again
	hidden    bool
	invisible bool
	noSize    bool
	// a field's or a drawing's own content, already counted
	dropped bool
	// inside a drawing or a formula, whose elements close themselves, as HTML's own never do
	drawing bool
}

// Whether text at this place shows.
func (self *mailSentState) shows() bool {
	return !self.hidden && !self.invisible && !self.noSize && !self.dropped
}

// One element open.
type mailSentElement struct {
	tag atom.Atom
	// a name HTML does not know, such as a word processor's o:p, "" for any other
	name string
	// the state it stands in, which its end brings back
	outside mailSentState
	// a numbered list's next number, 0 for any other element
	number int
}

// One message in the making.
type mailSentBuilder struct {
	ctx      context.Context
	settings *MailSentSettings
	parts    map[string]*mailSentPart
	message  *MailSentMessage
	// a bound was passed that leaves no message: the caller shows the text
	broken bool
	// the counts are full: nothing more is added
	full bool

	open  []mailSentElement
	state mailSentState
	// the block being written, nil between blocks, and its text's bytes
	block          *MailSentBlock
	blockByteCount int
	// a space or a cell's end stands before the next word, and how the words are drawn where it stands
	space     string
	spaceSpan MailSentSpan
	// the block's last line is empty so far
	lineStart bool
	// an item's mark waits for its first block
	item       bool
	itemNumber int
	// a hidden element's text was counted
	hiddenCounted bool
	// the words of the link open, for the host they name
	linkWords strings.Builder
	// the links' places by address
	linkNumbers   map[string]int
	spanCount     int
	textByteCount int
}

// Starts an empty message to build from HTML, under the settings' limits.
func newMailSentBuilder(ctx context.Context, settings *MailSentSettings, parts map[string]*mailSentPart) *mailSentBuilder {
	return &mailSentBuilder{
		ctx: ctx, settings: settings, parts: parts, message: newMailSentMessage(), linkNumbers: map[string]int{},
	}
}

// Whether the blocks show anything at all.
func (self *mailSentBuilder) shows() bool {
	for _, block := range self.message.Blocks {
		if block.Kind != MailSentBlockRule {
			return true
		}
	}
	return false
}

// Ends the message: the block open, and a rule with nothing after it.
func (self *mailSentBuilder) end() {
	self.flush()
	blocks := self.message.Blocks
	for 0 < len(blocks) && blocks[len(blocks)-1].Kind == MailSentBlockRule {
		blocks = blocks[:len(blocks)-1]
	}
	self.message.Blocks = blocks
}

// A text part's words, its line breaks as sent.
func (self *mailSentBuilder) plain(data []byte) {
	if self.broken || self.full {
		return
	}
	self.flush()
	self.state = mailSentState{spaces: true}
	self.words(data)
	self.flush()
	self.state = mailSentState{}
}

// One HTML part.
func (self *mailSentBuilder) html(data []byte) {
	self.flush()
	self.open = self.open[:0]
	self.state = mailSentState{}
	tokenizer := html.NewTokenizer(bytes.NewReader(data))
	for count := 0; !self.broken && !self.full; count += 1 {
		if count%mailSentTimeTokenCount == 0 && self.ctx.Err() != nil {
			self.broken = true
			break
		}
		switch token := tokenizer.Next(); token {
		case html.ErrorToken:
			// the end: a tokenizer over bytes in memory has no other error
			self.closeAll()
			return
		case html.TextToken:
			self.words(tokenizer.Text())
		case html.StartTagToken, html.SelfClosingTagToken:
			name, hasAttributes := tokenizer.TagName()
			tag := atom.Lookup(name)
			unknownName := mailSentUnknownName(tag, name)
			if tag == atom.Noscript {
				// nothing runs a script here, so this is what is shown instead
				tokenizer.NextIsNotRawText()
			}
			attributes := mailSentAttributes{}
			if hasAttributes {
				attributes.read(tokenizer)
			}
			if token == html.SelfClosingTagToken && (tag == atom.Svg || tag == atom.Math || self.state.drawing) {
				// it has no content, not even the raw text that a title's or a style's name begins
				tokenizer.NextIsNotRawText()
				self.drawing()
				continue
			}
			self.start(tag, unknownName, &attributes)
		case html.EndTagToken:
			name, _ := tokenizer.TagName()
			tag := atom.Lookup(name)
			self.stop(tag, mailSentUnknownName(tag, name))
		}
	}
	self.closeAll()
}

// Counts a drawing or a formula that shows here. One inside another is part of it.
func (self *mailSentBuilder) drawing() {
	if self.state.shows() {
		self.message.LeftOut.Embeds += 1
	}
}

// The name of an element HTML does not know, "" for one it does.
func mailSentUnknownName(tag atom.Atom, name []byte) string {
	if tag != 0 {
		return ""
	}
	return string(name)
}

// Ends every element open.
func (self *mailSentBuilder) closeAll() {
	self.flush()
	self.closeLink(self.state.link)
	self.open = self.open[:0]
	self.state = mailSentState{}
	self.item = false
	self.space = ""
}

// The attributes read of an element.
type mailSentAttributes struct {
	href   string
	src    string
	alt    string
	width  string
	height string
	start  string
	value  string
	style  string
	hidden bool
}

// Reads them; each once, as the tokenizer gives the first of a name alone.
func (self *mailSentAttributes) read(tokenizer *html.Tokenizer) {
	for more := true; more; {
		var key, value []byte
		key, value, more = tokenizer.TagAttr()
		switch string(key) {
		case "href":
			self.href = string(value)
		case "src":
			self.src = string(value)
		case "alt":
			self.alt = string(value)
		case "width":
			self.width = string(value)
		case "height":
			self.height = string(value)
		case "start":
			self.start = string(value)
		case "value":
			self.value = string(value)
		case "style":
			self.style = string(value)
		case "hidden":
			self.hidden = true
		}
	}
}

// What an element does to the block around it.
var mailSentBlockTags = map[atom.Atom]bool{
	atom.Address: true, atom.Article: true, atom.Aside: true, atom.Blockquote: true, atom.Body: true, atom.Caption: true, atom.Center: true,
	atom.Dd: true, atom.Details: true, atom.Dialog: true, atom.Dir: true, atom.Div: true, atom.Dl: true, atom.Dt: true, atom.Fieldset: true,
	atom.Figcaption: true, atom.Figure: true, atom.Footer: true, atom.Form: true, atom.H1: true, atom.H2: true, atom.H3: true, atom.H4: true,
	atom.H5: true, atom.H6: true, atom.Header: true, atom.Hgroup: true, atom.Html: true, atom.Legend: true, atom.Li: true, atom.Main: true,
	atom.Menu: true, atom.Nav: true, atom.Ol: true, atom.P: true, atom.Pre: true, atom.Section: true, atom.Summary: true, atom.Table: true,
	atom.Tbody: true, atom.Tfoot: true, atom.Thead: true, atom.Tr: true, atom.Ul: true, atom.Listing: true, atom.Xmp: true,
}

// The elements with no content, which are never open.
var mailSentVoidTags = map[atom.Atom]bool{
	atom.Area: true, atom.Base: true, atom.Basefont: true, atom.Bgsound: true, atom.Br: true, atom.Col: true, atom.Embed: true, atom.Frame: true,
	atom.Hr: true, atom.Img: true, atom.Input: true, atom.Keygen: true, atom.Link: true, atom.Meta: true, atom.Param: true, atom.Source: true,
	atom.Track: true, atom.Wbr: true, atom.Image: true,
}

// The elements an element ends that were left open, and where the look for them ends.
type mailSentImplied struct {
	ends  []atom.Atom
	until []atom.Atom
}

var mailSentImpliedTags = map[atom.Atom]*mailSentImplied{
	atom.Li: {ends: []atom.Atom{atom.Li}, until: []atom.Atom{atom.Ul, atom.Ol, atom.Menu, atom.Dir, atom.Table}},
	atom.Dt: {ends: []atom.Atom{atom.Dt, atom.Dd}, until: []atom.Atom{atom.Dl, atom.Table}},
	atom.Dd: {ends: []atom.Atom{atom.Dt, atom.Dd}, until: []atom.Atom{atom.Dl, atom.Table}},
	atom.Td: {ends: []atom.Atom{atom.Td, atom.Th}, until: []atom.Atom{atom.Tr, atom.Table}},
	atom.Th: {ends: []atom.Atom{atom.Td, atom.Th}, until: []atom.Atom{atom.Tr, atom.Table}},
	atom.Tr: {ends: []atom.Atom{atom.Tr}, until: []atom.Atom{atom.Table}},
	atom.A:  {ends: []atom.Atom{atom.A}, until: []atom.Atom{atom.Table, atom.Td, atom.Th}},
}

// Every block but these ends a paragraph left open.
var mailSentParagraph = &mailSentImplied{
	ends:  []atom.Atom{atom.P},
	until: []atom.Atom{atom.Table, atom.Td, atom.Th, atom.Caption, atom.Div, atom.Blockquote, atom.Li, atom.Body, atom.Html},
}

// Ends what tag's start ends, by implied.
func (self *mailSentBuilder) imply(implied *mailSentImplied) {
	for index := len(self.open) - 1; 0 <= index; index -= 1 {
		tag := self.open[index].tag
		for _, end := range implied.ends {
			if tag == end {
				self.closeFrom(index)
				return
			}
		}
		for _, until := range implied.until {
			if tag == until {
				return
			}
		}
	}
}

// Ends the element at index and every one inside it.
func (self *mailSentBuilder) closeFrom(index int) {
	for last := len(self.open) - 1; index <= last; last -= 1 {
		element := self.open[last]
		switch {
		case mailSentBlockTags[element.tag]:
			self.flush()
		case element.tag == atom.Td || element.tag == atom.Th:
			self.cell()
		}
		if element.tag == atom.Li {
			self.item = false
		}
		if element.tag == atom.A && element.outside.link != self.state.link {
			self.closeLink(self.state.link)
		}
		self.state = element.outside
	}
	self.open = self.open[:index]
}

// Between two cells: a plain one's words go on in the next, a wide space between.
func (self *mailSentBuilder) cell() {
	if self.block != nil {
		self.space, self.spaceSpan = mailSentCellSpace, self.span()
	}
}

// An element's end.
func (self *mailSentBuilder) stop(tag atom.Atom, name string) {
	if tag == atom.Br {
		self.lineBreak()
		return
	}
	for index := len(self.open) - 1; 0 <= index; index -= 1 {
		if self.open[index].tag == tag && self.open[index].name == name {
			self.closeFrom(index)
			return
		}
		if self.open[index].tag == atom.Table && tag != atom.Table && (tag == atom.Td || tag == atom.Th || tag == atom.Tr) {
			// an end that belongs to a table around this one
			return
		}
	}
	if mailSentBlockTags[tag] {
		self.flush()
	}
}

// An element's start.
func (self *mailSentBuilder) start(tag atom.Atom, name string, attributes *mailSentAttributes) {
	if implied := mailSentImpliedTags[tag]; implied != nil {
		self.imply(implied)
	}
	if mailSentBlockTags[tag] || tag == atom.Hr {
		self.imply(mailSentParagraph)
		self.flush()
	}
	switch tag {
	case atom.Br:
		self.lineBreak()
	case atom.Wbr:
	case atom.Hr:
		self.rule()
	case atom.Img, atom.Image:
		self.picture(attributes)
	case atom.Input, atom.Keygen:
		if self.state.shows() {
			self.message.LeftOut.Forms += 1
		}
	case atom.Embed, atom.Frame:
		if self.state.shows() {
			self.message.LeftOut.Embeds += 1
		}
	}
	if mailSentVoidTags[tag] {
		return
	}
	if self.settings.DepthMaxCount <= len(self.open) {
		self.broken = true
		return
	}
	element := mailSentElement{tag: tag, name: name, outside: self.state}
	self.style(attributes)
	switch tag {
	case atom.B, atom.Strong:
		self.state.bold = true
	case atom.Th:
		self.state.bold = true
	case atom.I, atom.Em, atom.Cite, atom.Dfn, atom.Var:
		self.state.italic = true
	case atom.S, atom.Strike, atom.Del:
		self.state.strike = true
	case atom.Code, atom.Tt, atom.Kbd, atom.Samp:
		self.state.code = true
	case atom.Pre, atom.Listing, atom.Xmp, atom.Plaintext:
		self.state.pre, self.state.spaces = true, true
	case atom.H1, atom.H2, atom.H3, atom.H4, atom.H5, atom.H6:
		self.state.level = int(tag.String()[1] - '0')
	case atom.Blockquote:
		self.state.quote = min(self.state.quote+1, mailSentQuoteMaxCount)
	case atom.Ul, atom.Ol, atom.Menu, atom.Dir:
		self.state.list = min(self.state.list+1, mailSentListMaxCount)
		// an item with nothing of its own before the list inside it
		self.item = false
		if tag == atom.Ol {
			element.number = mailSentNumber(attributes.start, 1)
		}
	case atom.Li:
		self.startItem(attributes)
	case atom.A:
		if attributes.href != "" {
			self.openLink(attributes.href)
		}
	case atom.Script, atom.Style, atom.Title, atom.Template, atom.Noframes, atom.Noembed:
		self.state.dropped = true
	case atom.Select, atom.Textarea, atom.Datalist, atom.Button, atom.Progress, atom.Meter:
		if self.state.shows() {
			self.message.LeftOut.Forms += 1
		}
		// a button's words stand, since some mail draws its links as buttons
		self.state.dropped = self.state.dropped || tag != atom.Button
	case atom.Svg, atom.Math:
		self.drawing()
		self.state.dropped, self.state.drawing = true, true
	case atom.Object, atom.Applet, atom.Iframe, atom.Frameset, atom.Audio, atom.Video, atom.Canvas:
		if self.state.shows() {
			self.message.LeftOut.Embeds += 1
		}
		self.state.dropped = true
	}
	self.open = append(self.open, element)
}

// A list's item: its mark waits for its first words.
func (self *mailSentBuilder) startItem(attributes *mailSentAttributes) {
	self.item = true
	self.itemNumber = 0
	if self.state.list == 0 {
		// an item outside a list, as browsers show it
		self.state.list = 1
	}
	for index := len(self.open) - 1; 0 <= index; index -= 1 {
		switch self.open[index].tag {
		case atom.Ul, atom.Menu, atom.Dir, atom.Table:
			return
		case atom.Ol:
			list := &self.open[index]
			self.itemNumber = mailSentNumber(attributes.value, list.number)
			list.number = min(self.itemNumber+1, mailSentNumberMaxCount)
			return
		}
	}
}

// A number of a list, otherwise where value is none.
func mailSentNumber(value string, otherwise int) int {
	number, err := strconv.Atoi(strings.TrimSpace(value))
	if err != nil || number < 1 || mailSentNumberMaxCount < number {
		return max(otherwise, 1)
	}
	return number
}

// What an element's own style hides.
func (self *mailSentBuilder) style(attributes *mailSentAttributes) {
	wasShown := self.state.shows()
	if attributes.hidden {
		self.state.hidden = true
	}
	noHeight, clipped := false, false
	for rest := attributes.style; rest != ""; {
		var declaration string
		declaration, rest, _ = strings.Cut(rest, ";")
		name, value, found := strings.Cut(declaration, ":")
		if !found {
			continue
		}
		value = strings.ToLower(strings.TrimSpace(strings.TrimSuffix(strings.TrimSpace(strings.ToLower(value)), "!important")))
		switch strings.ToLower(strings.TrimSpace(name)) {
		case "display":
			if value == "none" {
				self.state.hidden = true
			}
		case "visibility":
			self.state.invisible = value == "hidden" || value == "collapse"
		case "opacity":
			if mailSentZero(value) {
				self.state.hidden = true
			}
		case "font-size":
			self.state.noSize = mailSentZero(value)
		case "height", "max-height":
			noHeight = noHeight || mailSentZero(value)
		case "overflow":
			clipped = value == "hidden"
		case "white-space":
			self.state.spaces = strings.HasPrefix(value, "pre") || value == "break-spaces"
		}
	}
	if noHeight && clipped {
		self.state.hidden = true
	}
	if wasShown && !self.state.shows() {
		self.hiddenCounted = false
	}
}

// Whether a style's value is nothing: 0, 0px, 0.0em.
func mailSentZero(value string) bool {
	number := strings.TrimRight(value, "abcdefghijklmnopqrstuvwxyz%")
	return number != "" && strings.Trim(number, "0.") == "" && strings.Contains(number, "0")
}

// Whether text of character alone is a place that looks empty.
func mailSentBlank(character rune) bool {
	switch character {
	case '\u00ad', '\u034f', '\u061c', '\u115f', '\u1160', '\u17b4', '\u17b5', '\u180e', '\u2800', '\u3164', '\ufeff', '\uffa0':
		return true
	}
	return unicode.IsSpace(character) || unicode.In(character, unicode.Cf, unicode.Zs)
}

// A piece of the message's text.
func (self *mailSentBuilder) words(data []byte) {
	if !self.state.shows() {
		if !self.state.dropped && !self.hiddenCounted && bytes.ContainsFunc(data, func(character rune) bool { return !mailSentBlank(character) }) {
			self.hiddenCounted = true
			self.message.LeftOut.Hidden += 1
		}
		return
	}
	// a byte that is no character becomes three
	text := mailCleanText(data, utf8.UTFMax*len(data))
	if self.state.spaces {
		for text != "" && !self.full {
			// the line that brings a block to its bound ends it
			end := len(text)
			if room := max(self.settings.BlockMaxByteCount-self.blockByteCount, utf8.UTFMax); room < end {
				end = len(mailCutUtf8(text, room))
				if line := strings.LastIndexByte(text[:end], '\n'); 0 <= line {
					end = line + 1
				} else if 0 < self.blockByteCount {
					self.flush()
					continue
				}
			}
			self.write(text[:end])
			text = text[end:]
			if text != "" {
				self.flush()
			}
		}
		return
	}
	for text != "" && !self.full {
		start := strings.IndexFunc(text, func(character rune) bool { return !mailSentSpace(character) })
		if start != 0 {
			if self.block != nil && self.space == "" && !self.lineStart {
				self.space, self.spaceSpan = " ", self.span()
			}
			if start < 0 {
				return
			}
			text = text[start:]
		}
		end := strings.IndexFunc(text, mailSentSpace)
		if end < 0 {
			end = len(text)
		}
		if self.settings.BlockMaxByteCount < end {
			end = len(mailCutUtf8(text, max(self.settings.BlockMaxByteCount, utf8.UTFMax)))
		}
		if 0 < self.blockByteCount && self.settings.BlockMaxByteCount < self.blockByteCount+len(self.space)+end {
			self.flush()
		}
		self.write(text[:end])
		text = text[end:]
	}
}

// White space a page collapses: a no-break space is none of it.
func mailSentSpace(character rune) bool {
	return character == ' ' || character == '\n' || character == '\t'
}

// Adds text to the block, beginning one where none is open.
func (self *mailSentBuilder) write(text string) {
	if text == "" {
		return
	}
	if self.settings.TextMaxByteCount < self.textByteCount+len(self.space)+len(text) {
		self.stopFull()
		return
	}
	if self.block == nil {
		self.begin()
		if self.full {
			return
		}
	}
	span := self.span()
	if last := len(self.block.Spans) - 1; self.space != "" && 0 <= last {
		before := *self.block.Spans[last]
		before.Text = ""
		if !self.put(self.space, mailSentSpaceSpan(before, self.spaceSpan, span)) {
			return
		}
	}
	if self.state.link != 0 && self.linkWords.Len()+len(self.space)+len(text) <= mailSentLinkWordsMaxByteCount {
		self.linkWords.WriteString(self.space)
		self.linkWords.WriteString(text)
	}
	self.space, self.lineStart = "", false
	self.put(text, span)
}

// How words are drawn at the place it is at, without any.
func (self *mailSentBuilder) span() MailSentSpan {
	return MailSentSpan{
		Bold: self.state.bold, Italic: self.state.italic, Strike: self.state.strike, Code: self.state.code, Link: self.state.link,
	}
}

// Adds text drawn as span to the block open; false where the counts are full.
func (self *mailSentBuilder) put(text string, span MailSentSpan) bool {
	if last := len(self.block.Spans) - 1; 0 <= last {
		same := *self.block.Spans[last]
		same.Text = ""
		if same == span {
			self.block.Spans[last].Text += text
			self.textByteCount += len(text)
			self.blockByteCount += len(text)
			return true
		}
	}
	if self.settings.SpanMaxCount <= self.spanCount {
		self.stopFull()
		return false
	}
	self.spanCount += 1
	self.textByteCount += len(text)
	self.blockByteCount += len(text)
	span.Text = text
	self.block.Spans = append(self.block.Spans, &span)
	return true
}

// How the space between two words is drawn, which stands at a place drawn as at: as both words are where they are
// alike, and plain where one of them is, so no bold word begins or ends with one; between two links it is in neither.
func mailSentSpaceSpan(before MailSentSpan, at MailSentSpan, after MailSentSpan) MailSentSpan {
	plain := MailSentSpan{}
	if before == after {
		return before
	}
	if before == plain || after == plain {
		return plain
	}
	if before.Link != after.Link {
		at.Link = 0
	}
	return at
}

// The counts are full: what is written stays, and the rest is left out.
func (self *mailSentBuilder) stopFull() {
	self.full = true
	self.message.LeftOut.End = true
}

// Begins a block as the place it is at says.
func (self *mailSentBuilder) begin() {
	if self.settings.BlockMaxCount <= len(self.message.Blocks) {
		self.stopFull()
		return
	}
	self.space, self.lineStart, self.blockByteCount = "", false, 0
	block := &MailSentBlock{Kind: MailSentBlockParagraph, Quote: self.state.quote, List: self.state.list}
	switch {
	case self.state.level != 0:
		block.Kind, block.Level = MailSentBlockHeading, self.state.level
	case self.item:
		block.Kind, block.Number = MailSentBlockItem, self.itemNumber
		self.item = false
	case self.state.pre:
		block.Kind = MailSentBlockPre
	}
	self.block = block
}

// Ends the block open. One of nothing but blank characters is none, and an item's mark waits on.
func (self *mailSentBuilder) flush() {
	block := self.block
	self.block, self.blockByteCount, self.space = nil, 0, ""
	if block == nil {
		return
	}
	// the breaks at its end, and in preformatted text the empty lines at its start
	for 0 < len(block.Spans) {
		last := block.Spans[len(block.Spans)-1]
		last.Text = strings.TrimRight(last.Text, " \n\t")
		if last.Text != "" {
			break
		}
		block.Spans = block.Spans[:len(block.Spans)-1]
	}
	if 0 < len(block.Spans) {
		block.Spans[0].Text = strings.TrimLeft(block.Spans[0].Text, "\n")
	}
	for _, span := range block.Spans {
		if strings.ContainsFunc(span.Text, func(character rune) bool { return !mailSentBlank(character) }) {
			self.message.Blocks = append(self.message.Blocks, block)
			return
		}
	}
	if block.Kind == MailSentBlockItem {
		self.item, self.itemNumber = true, block.Number
	}
}

// A line's end: a second one ends the paragraph.
func (self *mailSentBuilder) lineBreak() {
	if !self.state.shows() || self.block == nil {
		return
	}
	if self.lineStart {
		self.flush()
		return
	}
	self.space = ""
	self.write("\n")
	self.lineStart = !self.state.spaces
}

// A rule between blocks, one for several in a row.
func (self *mailSentBuilder) rule() {
	blocks := self.message.Blocks
	if !self.state.shows() || len(blocks) == 0 || blocks[len(blocks)-1].Kind == MailSentBlockRule {
		return
	}
	if self.settings.BlockMaxCount <= len(blocks) {
		self.stopFull()
		return
	}
	self.message.Blocks = append(blocks, &MailSentBlock{Kind: MailSentBlockRule, Quote: self.state.quote})
}

// Begins a link's words.
func (self *mailSentBuilder) openLink(href string) {
	link := mailSentLinkOf(href, self.settings)
	if link == nil {
		if self.state.shows() && !strings.HasPrefix(strings.TrimSpace(href), "#") {
			self.message.LeftOut.Links += 1
		}
		self.state.link = 0
		return
	}
	self.linkWords.Reset()
	if link.Url != "" {
		// a link of the same address and words that say the same is one, once its words are read (closeLink)
		if number := self.linkNumbers[link.Url]; number != 0 {
			self.state.link = number
			return
		}
	}
	if self.settings.LinkMaxCount <= len(self.message.Links) {
		self.message.LeftOut.Links += 1
		self.state.link = 0
		return
	}
	self.message.Links = append(self.message.Links, link)
	self.state.link = len(self.message.Links)
	if link.Url != "" {
		self.linkNumbers[link.Url] = self.state.link
	}
}

// Ends a link's words: where they name another host than the link's, the link says which.
func (self *mailSentBuilder) closeLink(number int) {
	if number == 0 {
		return
	}
	link := self.message.Links[number-1]
	if link.Host == "" || link.OtherHost != "" {
		return
	}
	if named := mailSentNamedHost(self.linkWords.String()); named != "" && !mailSentSameHost(named, link.Host) {
		link.OtherHost = named
	}
}

// One picture's place.
func (self *mailSentBuilder) picture(attributes *mailSentAttributes) {
	if self.state.hidden || self.state.invisible || self.state.dropped || attributes.hidden {
		return
	}
	width, height := mailSentSize(attributes.width), mailSentSize(attributes.height)
	for rest := attributes.style; rest != ""; {
		var declaration string
		declaration, rest, _ = strings.Cut(rest, ";")
		name, value, _ := strings.Cut(declaration, ":")
		switch strings.ToLower(strings.TrimSpace(name)) {
		case "display":
			if strings.HasPrefix(strings.ToLower(strings.TrimSpace(value)), "none") {
				return
			}
		case "width":
			if size := mailSentSize(value); 0 <= size {
				width = size
			}
		case "height":
			if size := mailSentSize(value); 0 <= size {
				height = size
			}
		}
	}
	if (0 <= width && width <= 2) || (0 <= height && height <= 2) {
		self.message.LeftOut.Trackers += 1
		return
	}
	picture := &MailSentPicture{
		Text:  mailSentLine(attributes.alt, mailSentPictureTextMaxByteCount),
		Width: max(width, 0), Height: max(height, 0),
	}
	source := mailSentAddress(attributes.src)
	scheme, rest, _ := strings.Cut(source, ":")
	switch strings.ToLower(scheme) {
	case "cid":
		name := mailSentPartName(rest)
		if part := self.parts[name]; part != nil {
			picture.Inside, picture.leafNumber, picture.Attachment = true, part.leafNumber, part.attachment
		}
	case "data":
		picture.Inside, picture.data = true, source
	default:
		picture.address, picture.Host, _ = mailSentWebAddress(source, self.settings.HtmlMaxByteCount)
	}
	if !picture.Inside && picture.Host == "" {
		self.message.LeftOut.Pictures += 1
		// its words stand for it
		self.words([]byte(picture.Text))
		return
	}
	if self.settings.PictureMaxCount <= len(self.message.Pictures) || self.settings.BlockMaxCount <= len(self.message.Blocks)+1 {
		self.message.LeftOut.End = true
		return
	}
	self.flush()
	self.message.Pictures = append(self.message.Pictures, picture)
	self.message.Blocks = append(self.message.Blocks, &MailSentBlock{
		Kind: MailSentBlockPicture, Quote: self.state.quote, List: self.state.list, Picture: len(self.message.Pictures), Link: self.state.link,
	})
}

// The Content-ID a cid: address names, its escapes undone.
func mailSentPartName(value string) string {
	if !strings.Contains(value, "%") {
		return value
	}
	builder := strings.Builder{}
	for index := 0; index < len(value); index += 1 {
		if value[index] == '%' && index+2 < len(value) {
			if code, err := strconv.ParseUint(value[index+1:index+3], 16, 8); err == nil {
				builder.WriteByte(byte(code))
				index += 2
				continue
			}
		}
		builder.WriteByte(value[index])
	}
	return builder.String()
}

// A size in pixels, -1 where value is none, such as auto or a share of the page.
func mailSentSize(value string) int {
	value = strings.TrimSpace(strings.TrimSuffix(strings.TrimSpace(strings.ToLower(value)), "!important"))
	value = strings.TrimSpace(strings.TrimSuffix(value, "px"))
	number, err := strconv.ParseFloat(value, 64)
	if err != nil || !(0 <= number) || mailSentPictureSideMaxCount < number {
		return -1
	}
	return int(number)
}
