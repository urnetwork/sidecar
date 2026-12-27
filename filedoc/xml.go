package filedoc

// xml.go -- the XML inside office files, read as places in the bytes rather than as values, so that a change replaces the
// bytes of one element and leaves all others as they were. encoding/xml can't give a file back as it was.
//
// There is no document type, no entity but XML's own five and numbers, and nothing is fetched.

import (
	"bytes"
	"errors"
	"strconv"
	"strings"
	"unicode/utf8"
)

var errXml = errors.New("the file's XML is damaged")

type xmlKind byte

const (
	xmlOpen xmlKind = iota + 1
	xmlClose
	// an element without content, <a/>
	xmlEmpty
	xmlText
	xmlCdata
	// a comment or an instruction
	xmlOther
)

// One piece of the text, from start up to end.
type xmlToken struct {
	kind  xmlKind
	start int
	end   int
	// of an element: its prefix, "" for none, and its name, as views of the text
	prefix []byte
	name   []byte
}

// Whether the token is an element of that name, with the prefix of the part's own names.
func (self *xmlToken) is(prefix []byte, name string) bool {
	return string(self.name) == name && bytes.Equal(self.prefix, prefix)
}

type xmlScanner struct {
	data []byte
	at   int
	// where the names of the open elements stand
	open     []xmlSpan
	maxDepth int
	err      error
}

type xmlSpan struct{ start, end int }

func newXmlScanner(data []byte, maxDepth int) *xmlScanner {
	scanner := &xmlScanner{data: data, maxDepth: maxDepth}
	if bytes.HasPrefix(data, []byte{0xef, 0xbb, 0xbf}) {
		scanner.at = 3
	}
	return scanner
}

func (self *xmlScanner) fail() (xmlToken, bool) {
	self.err = errXml
	return xmlToken{}, false
}

// The next piece, false at the end and for a damaged text, where err says so.
func (self *xmlScanner) next() (xmlToken, bool) {
	if self.err != nil {
		return xmlToken{}, false
	}
	if self.at >= len(self.data) {
		if len(self.open) > 0 {
			return self.fail()
		}
		return xmlToken{}, false
	}
	start := self.at
	if self.data[start] != '<' {
		end := bytes.IndexByte(self.data[start:], '<')
		if end < 0 {
			end = len(self.data) - start
		}
		self.at = start + end
		return xmlToken{kind: xmlText, start: start, end: self.at}, true
	}
	rest := self.data[start:]
	until := func(kind xmlKind, mark string) (xmlToken, bool) {
		end := bytes.Index(rest, []byte(mark))
		if end < 0 {
			return self.fail()
		}
		self.at = start + end + len(mark)
		return xmlToken{kind: kind, start: start, end: self.at}, true
	}
	switch {
	case bytes.HasPrefix(rest, []byte("<!--")):
		return until(xmlOther, "-->")
	case bytes.HasPrefix(rest, []byte("<![CDATA[")):
		return until(xmlCdata, "]]>")
	case bytes.HasPrefix(rest, []byte("<!")):
		// a document type, and the entities it would bring
		return self.fail()
	case bytes.HasPrefix(rest, []byte("<?")):
		return until(xmlOther, "?>")
	}
	quote := byte(0)
	end := -1
	for i := 1; i < len(rest); i += 1 {
		c := rest[i]
		if quote != 0 {
			if c == quote {
				quote = 0
			}
		} else if c == '"' || c == '\'' {
			quote = c
		} else if c == '>' {
			end = i + 1
			break
		} else if c == '<' {
			return self.fail()
		}
	}
	if end < 0 {
		return self.fail()
	}
	self.at = start + end
	token := xmlToken{kind: xmlOpen, start: start, end: self.at}
	nameStart := 1
	if rest[1] == '/' {
		token.kind = xmlClose
		nameStart = 2
	} else if rest[end-2] == '/' {
		token.kind = xmlEmpty
	}
	nameEnd := nameStart
	for nameEnd < end-1 && !xmlSpace(rest[nameEnd]) && rest[nameEnd] != '/' {
		nameEnd += 1
	}
	whole := rest[nameStart:nameEnd]
	if len(whole) == 0 {
		return self.fail()
	}
	token.name = whole
	if colon := bytes.IndexByte(whole, ':'); colon >= 0 {
		token.prefix, token.name = whole[:colon], whole[colon+1:]
	}
	switch token.kind {
	case xmlOpen:
		if len(self.open) >= self.maxDepth {
			return self.fail()
		}
		self.open = append(self.open, xmlSpan{start: start + nameStart, end: start + nameEnd})
	case xmlClose:
		count := len(self.open)
		if count == 0 || !bytes.Equal(self.data[self.open[count-1].start:self.open[count-1].end], whole) {
			return self.fail()
		}
		self.open = self.open[:count-1]
	}
	return token, true
}

// Goes past the content of an element that was just opened. The end is the token that closes it.
func (self *xmlScanner) skip() (xmlToken, bool) {
	depth := len(self.open)
	for {
		token, ok := self.next()
		if !ok {
			return self.fail()
		}
		if token.kind == xmlClose && len(self.open) < depth {
			return token, true
		}
	}
}

func xmlSpace(c byte) bool {
	return c == ' ' || c == '\t' || c == '\n' || c == '\r'
}

// The next attribute of a tag from at on: its whole name, its value as written, where that stands in the tag, and where to
// go on. False for none.
func xmlNextAttribute(tag []byte, at int) (name []byte, value xmlSpan, next int, ok bool) {
	for at < len(tag) && !xmlSpace(tag[at]) {
		at += 1
	}
	for at < len(tag) && xmlSpace(tag[at]) {
		at += 1
	}
	start := at
	for at < len(tag) && tag[at] != '=' && !xmlSpace(tag[at]) && tag[at] != '>' && tag[at] != '/' {
		at += 1
	}
	name = tag[start:at]
	for at < len(tag) && xmlSpace(tag[at]) {
		at += 1
	}
	if len(name) == 0 || at >= len(tag) || tag[at] != '=' {
		return nil, xmlSpan{}, 0, false
	}
	at += 1
	for at < len(tag) && xmlSpace(tag[at]) {
		at += 1
	}
	if at >= len(tag) || tag[at] != '"' && tag[at] != '\'' {
		return nil, xmlSpan{}, 0, false
	}
	quote := tag[at]
	end := bytes.IndexByte(tag[at+1:], quote)
	if end < 0 {
		return nil, xmlSpan{}, 0, false
	}
	return name, xmlSpan{start: at + 1, end: at + 1 + end}, at + 1 + end + 1, true
}

// Where the value of the attribute name stands in tag, whatever its prefix.
func xmlAttributeSpan(tag []byte, name string) (xmlSpan, bool) {
	at := 0
	for {
		whole, value, next, ok := xmlNextAttribute(tag, at)
		if !ok {
			return xmlSpan{}, false
		}
		local := whole
		if colon := bytes.LastIndexByte(whole, ':'); colon >= 0 {
			local = whole[colon+1:]
		}
		if string(local) == name && !bytes.HasPrefix(whole, []byte("xmlns:")) {
			return value, true
		}
		// xmlNextAttribute starts by going past what it stands on
		at = next - 1
	}
}

// The attribute name of tag, "" for none.
func xmlAttribute(tag []byte, name string) string {
	span, ok := xmlAttributeSpan(tag, name)
	if !ok {
		return ""
	}
	return xmlPlain(tag[span.start:span.end])
}

func xmlNumber(tag []byte, name string, none int) int {
	value, err := strconv.Atoi(xmlAttribute(tag, name))
	if err != nil {
		return none
	}
	return value
}

// Whether a switch such as <w:b/> or hidden="1" is on: there without a value, or with one that isn't an off.
func xmlIsOn(value string) bool {
	return value != "0" && value != "false" && value != "off" && value != "none"
}

// A text as it is meant, with its entities read.
func xmlPlain(raw []byte) string {
	if bytes.IndexByte(raw, '&') < 0 {
		return string(raw)
	}
	plain := strings.Builder{}
	for len(raw) > 0 {
		at := bytes.IndexByte(raw, '&')
		if at < 0 {
			plain.Write(raw)
			break
		}
		plain.Write(raw[:at])
		raw = raw[at:]
		r, size := xmlEntity(raw)
		if size == 0 {
			plain.WriteByte('&')
			raw = raw[1:]
			continue
		}
		plain.WriteRune(r)
		raw = raw[size:]
	}
	return plain.String()
}

// The letter that an entity at the start of raw means, and how long it is, 0 for no entity.
func xmlEntity(raw []byte) (rune, int) {
	end := bytes.IndexByte(raw[:min(len(raw), 12)], ';')
	if end < 2 {
		return 0, 0
	}
	switch name := string(raw[1:end]); name {
	case "amp":
		return '&', end + 1
	case "lt":
		return '<', end + 1
	case "gt":
		return '>', end + 1
	case "quot":
		return '"', end + 1
	case "apos":
		return '\'', end + 1
	default:
		digits, isNumber := strings.CutPrefix(name, "#")
		base := 10
		if hex, isHex := strings.CutPrefix(digits, "x"); isHex {
			digits, base = hex, 16
		}
		value, err := strconv.ParseUint(digits, base, 32)
		if !isNumber || err != nil || value == 0 || value > utf8.MaxRune || !utf8.ValidRune(rune(value)) {
			return 0, 0
		}
		return rune(value), end + 1
	}
}

var xmlEscaper = strings.NewReplacer("&", "&amp;", "<", "&lt;", ">", "&gt;", `"`, "&quot;", "\r", "&#13;")

// A text as it is written in XML, between tags and in an attribute.
func xmlEscape(text string) string {
	return xmlEscaper.Replace(text)
}

// One replacement in a text's bytes.
type splice struct {
	start int
	end   int
	text  string
}

// data with the replacements made. They stand in their order and don't overlap.
func applySplices(data []byte, splices []splice) []byte {
	size := len(data)
	for _, one := range splices {
		size += len(one.text) - (one.end - one.start)
	}
	out := make([]byte, 0, size)
	at := 0
	for _, one := range splices {
		out = append(out, data[at:one.start]...)
		out = append(out, one.text...)
		at = one.end
	}
	return append(out, data[at:]...)
}

// Whether the whole text is well formed, with one element around it.
func xmlIsWhole(data []byte, maxDepth int) bool {
	scanner := newXmlScanner(data, maxDepth)
	roots := 0
	for {
		token, ok := scanner.next()
		if !ok {
			return scanner.err == nil && roots == 1
		}
		if len(scanner.open) == 1 && token.kind == xmlOpen || len(scanner.open) == 0 && token.kind == xmlEmpty {
			roots += 1
		}
	}
}

// An element with what is inside it, for the small pieces that are looked at as a whole: a paragraph, a style.
type xmlNode struct {
	prefix string
	name   string
	// the whole element, and what is between its tags. Both of the text it was read from
	start, end           int
	innerStart, innerEnd int
	isEmpty              bool
	// of a text, whose name is ""
	isText   bool
	parent   *xmlNode
	children []*xmlNode
}

// The elements and texts of data from start up to end, which hold whole elements only.
func xmlTree(data []byte, start int, end int, maxDepth int) (*xmlNode, error) {
	scanner := newXmlScanner(data[:end], maxDepth)
	scanner.at = start
	root := &xmlNode{start: start, end: end, innerStart: start, innerEnd: end}
	at := root
	for {
		token, ok := scanner.next()
		if !ok {
			if scanner.err != nil {
				return nil, scanner.err
			}
			return root, nil
		}
		switch token.kind {
		case xmlText, xmlCdata:
			at.children = append(at.children, &xmlNode{isText: true, start: token.start, end: token.end, parent: at, isEmpty: token.kind == xmlCdata})
		case xmlEmpty, xmlOpen:
			node := &xmlNode{prefix: string(token.prefix), name: string(token.name), start: token.start, end: token.end, innerStart: token.end, innerEnd: token.end, isEmpty: token.kind == xmlEmpty, parent: at}
			at.children = append(at.children, node)
			if token.kind == xmlOpen {
				at = node
			}
		case xmlClose:
			at.innerEnd, at.end = token.start, token.end
			at = at.parent
		}
	}
}

// The first child of that name, nil for none.
func (self *xmlNode) child(name string) *xmlNode {
	if self == nil {
		return nil
	}
	for _, one := range self.children {
		if one.name == name {
			return one
		}
	}
	return nil
}

// The first element of that name anywhere inside, nil for none.
func (self *xmlNode) find(name string) *xmlNode {
	if self == nil {
		return nil
	}
	for _, one := range self.children {
		if one.name == name {
			return one
		}
		if held := one.find(name); held != nil {
			return held
		}
	}
	return nil
}

// The opening tag.
func (self *xmlNode) tag(data []byte) []byte {
	if self.isEmpty {
		return data[self.start:self.end]
	}
	return data[self.start:self.innerStart]
}

func (self *xmlNode) attribute(data []byte, name string) string {
	return xmlAttribute(self.tag(data), name)
}

// All text inside.
func (self *xmlNode) text(data []byte) string {
	if self.isText {
		if self.isEmpty {
			return string(data[self.start+len("<![CDATA[") : self.end-len("]]>")])
		}
		return xmlPlain(data[self.start:self.end])
	}
	text := strings.Builder{}
	for _, one := range self.children {
		text.WriteString(one.text(data))
	}
	return text.String()
}

// Gives each element of data to change, which may answer with the element's new opening tag or the new text inside it, and
// writes the text again. All else is the same bytes. inner is the raw text of an element that holds only text, else nil.
func xmlRewrite(data []byte, maxDepth int, change func(token *xmlToken, tag []byte, inner []byte) (newTag []byte, newInner []byte)) ([]byte, error) {
	scanner := newXmlScanner(data, maxDepth)
	splices := []splice{}
	for {
		token, ok := scanner.next()
		if !ok {
			if scanner.err != nil {
				return nil, scanner.err
			}
			if len(splices) == 0 {
				return data, nil
			}
			return applySplices(data, splices), nil
		}
		if token.kind != xmlOpen && token.kind != xmlEmpty {
			continue
		}
		var inner []byte
		if token.kind == xmlOpen {
			if end := bytes.IndexByte(data[token.end:], '<'); end > 0 && token.end+end+1 < len(data) && data[token.end+end+1] == '/' {
				inner = data[token.end : token.end+end]
			}
		}
		newTag, newInner := change(&token, data[token.start:token.end], inner)
		if newTag != nil {
			splices = append(splices, splice{start: token.start, end: token.end, text: string(newTag)})
		}
		if newInner != nil && inner != nil {
			splices = append(splices, splice{start: token.end, end: token.end + len(inner), text: string(newInner)})
		}
	}
}

// tag with value as the attribute name, put at its end where it has none.
func xmlWithAttribute(tag []byte, name string, value string) []byte {
	if span, ok := xmlAttributeSpan(tag, name); ok {
		return applySplices(tag, []splice{{start: span.start, end: span.end, text: xmlEscape(value)}})
	}
	end := len(tag) - 1
	if tag[end-1] == '/' {
		end -= 1
	}
	return applySplices(tag, []splice{{start: end, end: end, text: " " + name + `="` + xmlEscape(value) + `"`}})
}

// tag without the attribute name.
func xmlWithoutAttribute(tag []byte, name string) []byte {
	at := 0
	for {
		whole, value, next, ok := xmlNextAttribute(tag, at)
		if !ok {
			return tag
		}
		if string(whole) == name {
			start := value.start - 1
			for start > 0 && !xmlSpace(tag[start-1]) {
				start -= 1
			}
			if !bytes.HasPrefix(tag[start:], whole) {
				// spaces around the =
				return tag
			}
			for start > 1 && xmlSpace(tag[start-1]) {
				start -= 1
			}
			return applySplices(tag, []splice{{start: start, end: value.end + 1}})
		}
		at = next - 1
	}
}
