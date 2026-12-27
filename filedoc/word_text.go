package filedoc

// word_text.go -- the text of one paragraph of a document (DOCX). A paragraph is a line of pieces: text in one form, and
// what is kept as it is. A change cuts the pieces that it touches and writes only those anew.

import (
	"slices"
	"strconv"
	"strings"
)

// A link around some pieces of a paragraph. Two pieces are in the same one when they have the same pointer.
type wordLink struct {
	// its opening tag, as it is written
	open   string
	target string
}

type wordPiece struct {
	// the elements as they stand in the file, "" for a text that is written anew
	raw string
	// the form of the text, a whole rPr element or ""
	props string
	// what is shown of it. A piece that isn't shown, a bookmark or a deleted text, stays where it is
	text string
	// a person can change it
	isText bool
	// of what a person can't change: MarkKept or MarkPicture
	kind   string
	target string
	link   *wordLink
	// a picture's words and size in pixels
	words         string
	width, height int
}

type wordParagraph struct {
	book *WordDocument
	// the opening tag, and the paragraph's own form, a whole pPr element or ""
	open   string
	props  string
	pieces []*wordPiece
	// a field goes on over the paragraph's end
	isFixed bool
	// how many fields are open after it
	depth int
}

// The order that the format asks for inside of a text's and of a paragraph's form.
var (
	textPropOrder = strings.Fields("rStyle rFonts b bCs i iCs caps smallCaps strike dstrike outline shadow emboss imprint noProof snapToGrid vanish webHidden color spacing w kern position sz szCs highlight u effect bdr shd fitText vertAlign rtl cs em lang eastAsianLayout specVanish oMath rPrChange")
	rowPropOrder  = strings.Fields("pStyle keepNext keepLines pageBreakBefore framePr widowControl numPr suppressLineNumbers pBdr shd tabs suppressAutoHyphens kinsoku wordWrap overflowPunct topLinePunct autoSpaceDE autoSpaceDN bidi adjustRightInd snapToGrid spacing ind contextualSpacing mirrorIndents suppressOverlap jc textDirection textAlignment textboxTightWrap outlineLvl divId cnfStyle rPr sectPr pPrChange")
)

// props, a whole element or "", with child in the place of the child of that name, "" to take it out. outer is the
// element's own name.
func withProp(props string, outer string, prefix string, order []string, name string, child string) string {
	data := []byte(props)
	children := []*xmlNode{}
	open := "<" + prefix + outer + ">"
	if props != "" {
		tree, err := xmlTree(data, 0, len(data), 64)
		if err != nil || len(tree.children) != 1 {
			return props
		}
		children = tree.children[0].children
		if open = string(tree.children[0].tag(data)); strings.HasSuffix(open, "/>") {
			open = strings.TrimRight(open[:len(open)-2], " ") + ">"
		}
	}
	rank := slices.Index(order, name)
	inner := strings.Builder{}
	isPut := child == ""
	for _, one := range children {
		if one.isText {
			continue
		}
		if one.name == name {
			if !isPut {
				inner.WriteString(child)
				isPut = true
			}
			continue
		}
		if place := slices.Index(order, one.name); !isPut && (place > rank || place < 0) {
			inner.WriteString(child)
			isPut = true
		}
		inner.Write(data[one.start:one.end])
	}
	if !isPut {
		inner.WriteString(child)
	}
	if inner.Len() == 0 {
		return ""
	}
	return open + inner.String() + "</" + prefix + outer + ">"
}

// The child of that name of a form, "" for none.
func propOf(props string, name string) string {
	if props == "" {
		return ""
	}
	data := []byte(props)
	tree, err := xmlTree(data, 0, len(data), 64)
	if err != nil || len(tree.children) != 1 {
		return ""
	}
	if one := tree.children[0].child(name); one != nil {
		return string(data[one.start:one.end])
	}
	return ""
}

func propValue(prop string) string {
	return xmlAttribute([]byte(prop[:strings.IndexByte(prop, '>')+1]), "val")
}

// Whether a switch of a text's form is on: by itself, else by its style's.
func (self *WordDocument) hasStyle(props string, kind string) bool {
	style := self.styles[propValueOf(props, "rStyle")]
	switch kind {
	case MarkBold, MarkItalic:
		name := map[string]string{MarkBold: "b", MarkItalic: "i"}[kind]
		if own := propOf(props, name); own != "" {
			return xmlIsOn(propValue(own))
		}
	case MarkStrike:
		if own := propOf(props, "strike"); own != "" && xmlIsOn(propValue(own)) {
			return true
		} else if double := propOf(props, "dstrike"); double != "" && xmlIsOn(propValue(double)) {
			return true
		} else if own != "" {
			return false
		}
	case MarkUnderline:
		if own := propOf(props, "u"); own != "" {
			return propValue(own) != "none"
		}
		if style != nil && style.isLink {
			// a link is drawn as one
			return false
		}
	}
	return style != nil && style.has(self.styles, kind)
}

func propValueOf(props string, name string) string {
	if own := propOf(props, name); own != "" {
		return propValue(own)
	}
	return ""
}

// The form with a style switched.
func (self *WordDocument) withStyle(props string, kind string, on bool) string {
	if self.hasStyle(props, kind) == on {
		return props
	}
	w := self.w
	set := func(name string, value string) { props = withProp(props, "rPr", w, textPropOrder, name, value) }
	names := map[string][]string{MarkBold: {"b", "bCs"}, MarkItalic: {"i", "iCs"}, MarkStrike: {"strike", "dstrike"}, MarkUnderline: {"u"}}[kind]
	for _, name := range names {
		set(name, "")
	}
	if self.hasStyle(props, kind) == on {
		return props
	}
	for _, name := range names {
		switch {
		case kind == MarkUnderline && on:
			set(name, "<"+w+"u "+w+`val="single"/>`)
		case kind == MarkUnderline:
			set(name, "<"+w+"u "+w+`val="none"/>`)
		case on && name != "dstrike":
			set(name, "<"+w+name+"/>")
		case !on:
			set(name, "<"+w+name+" "+w+`val="0"/>`)
		}
	}
	return props
}

// Reads a paragraph. depth is how many fields are open before it.
func (self *WordDocument) paragraph(raw string, depth int) (*wordParagraph, error) {
	data := []byte(raw)
	tree, err := xmlTree(data, 0, len(data), self.limits.XmlDepth)
	if err != nil {
		return nil, err
	}
	if len(tree.children) != 1 || tree.children[0].name != "p" {
		return nil, errXml
	}
	node := tree.children[0]
	read := &wordParagraph{book: self, open: string(node.tag(data)), isFixed: depth > 0, depth: depth}
	if node.isEmpty {
		read.open = strings.TrimRight(read.open[:len(read.open)-2], " ") + ">"
	}
	read.read(node, data, nil)
	if read.depth != depth {
		read.isFixed = true
	}
	return read, nil
}

func (self *wordParagraph) add(piece *wordPiece) { self.pieces = append(self.pieces, piece) }

// How many fields a piece of the file opens, and closes.
func fieldDepth(node *xmlNode, data []byte) int {
	depth := 0
	if node.name == "fldChar" {
		switch node.attribute(data, "fldCharType") {
		case "begin":
			return 1
		case "end":
			return -1
		}
	}
	for _, one := range node.children {
		depth += fieldDepth(one, data)
	}
	return depth
}

func (self *wordParagraph) read(node *xmlNode, data []byte, link *wordLink) {
	for i := 0; i < len(node.children); i += 1 {
		one := node.children[i]
		raw := func() string { return string(data[one.start:one.end]) }
		if one.isText {
			continue
		}
		switch one.name {
		case "pPr":
			self.props = raw()
			if one.child("rPr").child("ins") != nil || one.child("rPr").child("del") != nil || one.child("pPrChange") != nil {
				self.book.keep(KeptChanges)
			}
		case "proofErr":
			// where a program found a misspelled word: it looks again
		case "r":
			depth := fieldDepth(one, data)
			if depth == 0 && one.find("fldChar") == nil {
				self.readRun(one, data, link)
				continue
			}
			// a field, from its beginning to its end
			last := i
			for depth > 0 && last+1 < len(node.children) {
				last += 1
				depth += fieldDepth(node.children[last], data)
			}
			self.depth += depth
			if depth != 0 {
				last = i
			}
			self.book.keep(KeptFields)
			piece := &wordPiece{raw: string(data[one.start:node.children[last].end]), kind: MarkKept, link: link}
			text, address := strings.Builder{}, strings.Builder{}
			state := 0
			for _, part := range node.children[i : last+1] {
				fieldText(part, data, &state, &text, &address)
			}
			piece.text = text.String()
			if words := strings.Fields(address.String()); len(words) > 1 && strings.EqualFold(words[0], "HYPERLINK") && link == nil {
				piece.link = &wordLink{target: LinkTarget(strings.Trim(words[1], `"`))}
			}
			self.add(piece)
			i = last
		case "hyperlink":
			target := ""
			if id := one.attribute(data, "id"); id != "" {
				if relation := self.book.relations[id]; relation != nil && relation.isExternal {
					target = LinkTarget(relation.target)
				}
			} else if anchor := one.attribute(data, "anchor"); anchor != "" {
				target = LinkTarget("#" + anchor)
			}
			open := string(one.tag(data))
			if one.isEmpty {
				self.add(&wordPiece{raw: raw()})
				continue
			}
			self.read(one, data, &wordLink{open: open, target: target})
		case "ins", "moveTo":
			self.book.keep(KeptChanges)
			self.addKept(one, data, link)
		case "del", "moveFrom":
			self.book.keep(KeptChanges)
			self.add(&wordPiece{raw: raw(), link: link})
		case "bookmarkStart", "bookmarkEnd", "commentRangeStart", "commentRangeEnd", "permStart", "permEnd":
			self.add(&wordPiece{raw: raw(), link: link})
		default:
			self.depth += fieldDepth(one, data)
			self.addKept(one, data, link)
		}
	}
}

// A part that stays as it is, with its text where it has one.
func (self *wordParagraph) addKept(node *xmlNode, data []byte, link *wordLink) {
	text := strings.Builder{}
	shownText(node, data, &text)
	piece := &wordPiece{raw: string(data[node.start:node.end]), text: text.String(), kind: MarkKept, link: link}
	if piece.text == "" && (node.find("drawing") != nil || node.find("pict") != nil || node.name == "oMath" || node.name == "oMathPara") {
		piece.text = Object
	}
	self.add(piece)
}

func shownText(node *xmlNode, data []byte, text *strings.Builder) {
	for _, one := range node.children {
		switch one.name {
		case "t":
			text.WriteString(strings.ReplaceAll(one.text(data), Object, ""))
		case "tab":
			text.WriteString("\t")
		case "br", "cr":
			if kind := one.attribute(data, "type"); kind == "" || kind == "textWrapping" {
				text.WriteString("\n")
			}
		case "del", "moveFrom", "rPr", "pPr", "drawing", "pict", "object", "instrText", "delText", "sdtPr", "rt":
		default:
			if !one.isText {
				shownText(one, data, text)
			}
		}
	}
}

// What a field shows, and what it is. state is 1 between its beginning and its result, and 2 in the result; fields inside
// of it count by twos.
func fieldText(node *xmlNode, data []byte, state *int, text *strings.Builder, address *strings.Builder) {
	switch node.name {
	case "fldChar":
		switch node.attribute(data, "fldCharType") {
		case "begin":
			*state = *state*4 + 1
		case "separate":
			*state += 1
		case "end":
			*state /= 4
		}
		return
	case "instrText":
		if *state == 1 {
			address.WriteString(node.text(data))
		}
		return
	case "t", "tab", "br", "cr":
		isShown := true
		for held := *state; held > 0; held /= 4 {
			isShown = isShown && held%4 == 2
		}
		if isShown {
			shownText(&xmlNode{children: []*xmlNode{node}}, data, text)
		}
		return
	case "del", "moveFrom", "rPr", "pPr", "drawing", "pict", "object":
		return
	}
	for _, one := range node.children {
		fieldText(one, data, state, text, address)
	}
}

const (
	hyphenHard = "\u2011"
	hyphenSoft = "\u00ad"
)

func (self *wordParagraph) readRun(run *xmlNode, data []byte, link *wordLink) {
	props := ""
	type group struct {
		piece    *wordPiece
		from, to int
	}
	groups := []group{}
	put := func(node *xmlNode, piece *wordPiece) {
		if count := len(groups); piece.isText && count > 0 && groups[count-1].piece.isText {
			groups[count-1].piece.text += piece.text
			groups[count-1].to = node.end
			return
		}
		groups = append(groups, group{piece: piece, from: node.start, to: node.end})
	}
	for _, one := range run.children {
		if one.isText {
			continue
		}
		text := func(shown string) { put(one, &wordPiece{text: shown, isText: true}) }
		switch one.name {
		case "rPr":
			props = string(data[one.start:one.end])
			if one.child("rPrChange") != nil {
				self.book.keep(KeptChanges)
			}
		case "t":
			shown := one.text(data)
			if strings.ContainsAny(shown, Object+"\r\n") {
				// a line break in the XML is a space
				shown = strings.NewReplacer(Object, "", "\r\n", " ", "\n", " ", "\r", " ").Replace(shown)
			}
			text(shown)
		case "tab":
			text("\t")
		case "noBreakHyphen":
			text(hyphenHard)
		case "softHyphen":
			text(hyphenSoft)
		case "br", "cr":
			if kind := one.attribute(data, "type"); kind == "" || kind == "textWrapping" {
				text("\n")
			} else {
				put(one, &wordPiece{})
			}
		case "lastRenderedPageBreak":
			// where the last program ended a page
		case "drawing", "pict", "object", "AlternateContent":
			put(one, self.picture(one, data))
		case "sym":
			put(one, &wordPiece{text: Object, kind: MarkKept})
		case "footnoteReference", "endnoteReference":
			self.book.keep(KeptNotes)
			put(one, &wordPiece{text: Object, kind: MarkKept})
		default:
			put(one, &wordPiece{})
		}
	}
	if hidden := propOf(props, "vanish"); hidden != "" && xmlIsOn(propValue(hidden)) {
		self.add(&wordPiece{raw: string(data[run.start:run.end]), link: link})
		return
	}
	open := string(run.tag(data))
	for _, one := range groups {
		one.piece.link, one.piece.props = link, props
		if len(groups) == 1 {
			one.piece.raw = string(data[run.start:run.end])
		} else {
			one.piece.raw = open + props + string(data[one.from:one.to]) + "</" + strings.TrimLeft(open[:nameEnd([]byte(open[1:]))+1], "<") + ">"
		}
		self.add(one.piece)
	}
}

// A picture, or a drawing that is only kept.
func (self *wordParagraph) picture(node *xmlNode, data []byte) *wordPiece {
	piece := &wordPiece{text: Object, kind: MarkKept}
	if node.find("chart") != nil {
		self.book.keep(KeptCharts)
		return piece
	}
	embedded, linked := "", ""
	if blip := node.find("blip"); blip != nil {
		embedded, linked = blip.attribute(data, "embed"), blip.attribute(data, "link")
	} else if image := node.find("imagedata"); image != nil && node.name == "pict" {
		embedded = image.attribute(data, "id")
	}
	if node.find("txbxContent") != nil || embedded == "" && linked == "" || node.name == "AlternateContent" && node.find("pic") == nil {
		self.book.keep(KeptDrawings)
		return piece
	}
	if words := node.find("docPr"); words != nil {
		piece.words = strings.Join(strings.Fields(words.attribute(data, "descr")), " ")
	}
	if size := node.find("extent"); size != nil {
		across, _ := strconv.ParseInt(size.attribute(data, "cx"), 10, 64)
		down, _ := strconv.ParseInt(size.attribute(data, "cy"), 10, 64)
		// 9525 to a pixel
		piece.width, piece.height = int(min(max(across/9525, 0), 100000)), int(min(max(down/9525, 0), 100000))
	}
	relation := self.book.relations[embedded]
	if relation == nil {
		relation = self.book.relations[linked]
	}
	switch {
	case relation == nil:
		self.book.keep(KeptDrawings)
	case relation.isExternal:
		// it isn't in the file, and nothing loads it
		piece.kind = MarkPicture
	case self.book.canShow(relation.target):
		piece.kind, piece.target = MarkPicture, relation.target
	default:
		self.book.keep(KeptDrawings)
	}
	return piece
}

// The text as it is shown.
func (self *wordParagraph) styled() styled {
	text := strings.Builder{}
	marks := []Mark{}
	for _, one := range self.pieces {
		start, end := text.Len(), text.Len()+len(one.text)
		text.WriteString(one.text)
		if one.text == "" {
			continue
		}
		if one.link != nil && one.link.target != "" {
			marks = append(marks, Mark{Kind: MarkLink, Start: start, End: end, Target: one.link.target})
		}
		if !one.isText {
			marks = append(marks, Mark{Kind: one.kind, Start: start, End: end, Target: one.target})
			continue
		}
		for _, kind := range []string{MarkBold, MarkItalic, MarkStrike, MarkUnderline} {
			if one.props != "" && self.book.hasStyle(one.props, kind) {
				marks = append(marks, Mark{Kind: kind, Start: start, End: end})
			}
		}
	}
	return styled{text: text.String(), marks: marks}.normal()
}

// The paragraph's XML.
func (self *wordParagraph) written() string {
	w := self.book.w
	out := strings.Builder{}
	out.WriteString(self.open + self.props)
	link := (*wordLink)(nil)
	closeLink := func() {
		if link != nil && link.open != "" {
			out.WriteString("</" + link.open[1:1+nameEnd([]byte(link.open[1:]))] + ">")
		}
	}
	for _, one := range self.pieces {
		if one.link != link {
			closeLink()
			if link = one.link; link != nil {
				out.WriteString(link.open)
			}
		}
		if one.raw != "" {
			out.WriteString(one.raw)
			continue
		}
		if !one.isText || one.text == "" {
			continue
		}
		out.WriteString("<" + w + "r>" + one.props)
		start := 0
		flush := func(end int) {
			if start < end {
				out.WriteString("<" + w + `t xml:space="preserve">` + xmlEscape(one.text[start:end]) + "</" + w + "t>")
			}
		}
		for i, letter := range one.text {
			name := ""
			switch string(letter) {
			case "\t":
				name = "tab"
			case "\n":
				name = "br"
			case hyphenHard:
				name = "noBreakHyphen"
			case hyphenSoft:
				name = "softHyphen"
			default:
				continue
			}
			flush(i)
			out.WriteString("<" + w + name + "/>")
			start = i + len(string(letter))
		}
		flush(len(one.text))
		out.WriteString("</" + w + "r>")
	}
	closeLink()
	out.WriteString("</" + self.open[1:1+nameEnd([]byte(self.open[1:]))] + ">")
	return out.String()
}

// Cuts the text that a place is inside of in two.
func (self *wordParagraph) cut(at int) {
	start := 0
	for i, one := range self.pieces {
		if end := start + len(one.text); start < at && at < end {
			if !one.isText {
				return
			}
			left, right := *one, *one
			left.raw, right.raw = "", ""
			left.text, right.text = one.text[:at-start], one.text[at-start:]
			self.pieces = slices.Replace(self.pieces, i, i+1, &left, &right)
			return
		}
		start += len(one.text)
	}
}

func hasMark(marks []Mark, kind string, start int, end int) bool {
	return slices.ContainsFunc(marks, func(one Mark) bool { return one.Kind == kind && one.Start <= start && end <= one.End })
}

// Puts text in the place of start to end, so that the paragraph reads as expected.
func (self *wordParagraph) edit(start int, end int, text string, expected styled) error {
	self.cut(start)
	self.cut(end)
	model, place := (*wordPiece)(nil), -1
	kept := []*wordPiece{}
	at := 0
	for _, one := range self.pieces {
		next := at + len(one.text)
		if one.isText && one.text != "" && at >= start && next <= end && start < end {
			if model == nil {
				model, place = one, len(kept)
			}
		} else {
			kept = append(kept, one)
		}
		at = next
	}
	self.pieces = kept
	if text != "" {
		isAfter := false
		if model == nil {
			at = 0
			for i, one := range self.pieces {
				next := at + len(one.text)
				if one.isText && one.text != "" {
					if next == start {
						model, place, isAfter = one, i+1, true
					} else if at == start && model == nil {
						model, place = one, i
					}
				}
				at = next
			}
		}
		if place < 0 {
			// beside what is only kept
			at, place = 0, len(self.pieces)
			for i, one := range self.pieces {
				if at >= start && one.text != "" {
					place = i
					break
				}
				at += len(one.text)
			}
		}
		fresh := &wordPiece{isText: true, text: text}
		if model != nil {
			fresh.props, fresh.link = model.props, model.link
		} else {
			fresh.props = self.markProps()
		}
		if fresh.link != nil && !hasMark(expected.marks, MarkLink, start, start+len(text)) {
			fresh.link = nil
			fresh.props = self.book.withoutLink(fresh.props)
		}
		for _, kind := range []string{MarkBold, MarkItalic, MarkStrike, MarkUnderline} {
			fresh.props = self.book.withStyle(fresh.props, kind, hasMark(expected.marks, kind, start, start+len(text)))
		}
		if isAfter && model.link == fresh.link && model.props == fresh.props {
			joined := *model
			joined.raw, joined.text = "", model.text+text
			self.pieces[place-1] = &joined
		} else {
			self.pieces = slices.Insert(self.pieces, place, fresh)
		}
	}
	return self.check(expected)
}

// Reads what will be written, which has to be what is expected.
func (self *wordParagraph) check(expected styled) error {
	again, err := self.book.paragraph(self.written(), 0)
	if err != nil || !again.styled().equal(expected) {
		return refused(RefusedKept)
	}
	return nil
}

// The form that the paragraph's own end has, which an empty one gives to its first letter.
func (self *wordParagraph) markProps() string {
	props := propOf(self.props, "rPr")
	for _, name := range []string{"ins", "del", "moveFrom", "moveTo", "rPrChange"} {
		if props != "" {
			props = withProp(props, "rPr", self.book.w, textPropOrder, name, "")
		}
	}
	return props
}

func (self *WordDocument) withoutLink(props string) string {
	if style := self.styles[propValueOf(props, "rStyle")]; style != nil && style.isLink {
		return withProp(props, "rPr", self.w, textPropOrder, "rStyle", "")
	}
	return props
}

// Switches a style from start to end.
func (self *wordParagraph) setStyle(kind string, start int, end int, on bool) error {
	self.cut(start)
	self.cut(end)
	at := 0
	for i, one := range self.pieces {
		if one.isText && one.text != "" && at >= start && at+len(one.text) <= end {
			if props := self.book.withStyle(one.props, kind, on); props != one.props {
				changed := *one
				changed.raw, changed.props = "", props
				self.pieces[i] = &changed
			}
		}
		at += len(one.text)
	}
	return self.check(self.styled())
}

// Puts a link around start to end, or takes away what is there for nil.
func (self *wordParagraph) setLink(link *wordLink, start int, end int) error {
	self.cut(start)
	self.cut(end)
	style := self.book.linkStyle()
	at := 0
	for i, one := range self.pieces {
		next := at + len(one.text)
		isInside := at >= start && next <= end && (one.text != "" || at > start && next < end)
		if isInside && one.link != nil && one.link.open == "" {
			// a link that a field makes
			return refused(RefusedKept)
		}
		if isInside {
			changed := *one
			changed.link = link
			if changed.isText {
				props := self.book.withoutLink(changed.props)
				if link != nil && style != "" && propOf(props, "rStyle") == "" {
					props = withProp(props, "rPr", self.book.w, textPropOrder, "rStyle", "<"+self.book.w+"rStyle "+self.book.w+`val="`+xmlEscape(style)+`"/>`)
				}
				if props != changed.props {
					changed.raw, changed.props = "", props
				}
			}
			self.pieces[i] = &changed
		}
		at = next
	}
	return self.check(self.styled())
}

// Cuts the paragraph in two. The second has what stands after at.
func (self *wordParagraph) split(at int) (*wordParagraph, *wordParagraph) {
	self.cut(at)
	first, second := *self, *self
	first.pieces, second.pieces = nil, nil
	place := 0
	for _, one := range self.pieces {
		// what isn't shown stays with the text before it
		if place < at || one.text == "" && place == at {
			first.pieces = append(first.pieces, one)
		} else {
			second.pieces = append(second.pieces, one)
		}
		place += len(one.text)
	}
	second.open = "<" + self.book.w + "p>"
	return &first, &second
}
