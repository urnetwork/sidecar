package filedoc

// word.go -- a document (DOCX) that is open for changes, as the rows of a page. The document's body is a line of blocks,
// a paragraph or a table each, that are kept as their XML; a change writes the XML of the blocks it touches anew and
// leaves all others. How a paragraph's text is read and written is in word_text.go, styles and lists in word_styles.go,
// tables in word_table.go.
//
// There is no layout: no pages, no fonts, no columns. Changes that others tracked, comments, footnotes, fields, headers
// and drawings stay in the file.

import (
	"bytes"
	"path"
	"slices"
	"strconv"
	"strings"
)

type wordBlockKind byte

const (
	// XML between the rows that nobody sees: the tags around some of them, a bookmark, the form of the last pages
	wordHidden wordBlockKind = iota
	wordRow
	wordTable
	// a part that is shown only as being there
	wordKept
)

// Nothing in it changes: a change puts another in its place.
type wordBlock struct {
	id   int64
	kind wordBlockKind
	raw  string
	// how many fields are open before it
	depth int
	// it stands in a frame of the file, which has to keep a row
	isInside bool
	// nobody may change it
	isLocked bool
	// the form of its pages ends with it
	hasSection bool
	row        *PageRow
	// its list, 0 for none
	list int
}

// What a change may put another thing in the place of, beside the blocks.
type wordState struct {
	styles    map[string]*wordStyle
	numbering *wordNumbering
	relations map[string]*officeRelation
	nextId    int64
	focusId   int64
	focusAt   int
	typing    *typingStyles
	kept      map[string]bool
}

type WordDocument struct {
	stepLog
	wordState
	original []byte
	pack     *officePackage
	// the document's own part, and what stands before and after its blocks
	main       string
	head, tail string
	stylesPart string
	// "w:", what stands before the names of its elements, and how the names are told, for a new part
	w     string
	space string
	// what stands before the ids of relations, "r:", "" where the document doesn't say
	r      string
	blocks []*wordBlock
	rows   []*PageRow
	// the ways back of the change that is being made
	undos     []func()
	byteCount int
}

func OpenWord(content []byte, limits *Limits) (File, error) {
	pack, err := openOffice(content, limits)
	if err != nil {
		return nil, err
	}
	document := &WordDocument{stepLog: stepLog{limits: limits}, original: content, pack: pack}
	document.kept, document.numbering = map[string]bool{}, &wordNumbering{}
	if err := document.read(); err != nil {
		return nil, openErrorOf(err)
	}
	return document, nil
}

func (self *WordDocument) keep(id string) {
	if !self.kept[id] {
		self.kept[id] = true
	}
}

func (self *WordDocument) folder() string { return path.Dir(self.main) + "/" }

func (self *WordDocument) read() error {
	main, err := self.pack.mainPart()
	if err != nil {
		return err
	}
	self.main = main
	for _, one := range self.pack.keptIds() {
		self.keep(one)
	}
	if self.relations, err = self.pack.relations(main); err != nil {
		return err
	}
	settings := ""
	for _, one := range self.relations {
		if one.isExternal {
			continue
		}
		switch one.kind {
		case "styles":
			self.stylesPart = one.target
		case "numbering":
			self.numbering.part = one.target
		case "settings":
			settings = one.target
		}
	}
	if err := self.readStyles(); err != nil {
		return err
	}
	if err := self.readNumbering(); err != nil {
		return err
	}
	if settings != "" {
		data, err := self.pack.part(settings)
		if err != nil {
			return err
		}
		scanner := newXmlScanner(data, self.limits.XmlDepth)
		for {
			token, ok := scanner.next()
			if !ok {
				break
			}
			if string(token.name) == "documentProtection" && token.kind != xmlClose {
				tag := data[token.start:token.end]
				if held := xmlAttribute(tag, "enforcement"); held != "" && xmlIsOn(held) && xmlAttribute(tag, "edit") != "none" {
					return openError(ReadOnlyPassword)
				}
			}
		}
	}
	data, err := self.pack.part(main)
	if err != nil {
		return err
	}
	if !xmlIsWhole(data, self.limits.XmlDepth) {
		return errXml
	}
	scanner := newXmlScanner(data, self.limits.XmlDepth)
	for {
		token, ok := scanner.next()
		if !ok {
			return errXml
		}
		if token.kind != xmlOpen {
			continue
		}
		tag := data[token.start:token.end]
		if string(token.name) == "document" && len(scanner.open) == 1 {
			own := "xmlns"
			if len(token.prefix) > 0 {
				self.w = string(token.prefix) + ":"
				own = "xmlns:" + string(token.prefix)
			}
			for at := 0; ; {
				name, value, next, ok := xmlNextAttribute(tag, at)
				if !ok {
					break
				}
				at = next - 1
				held := string(tag[value.start:value.end])
				if string(name) == own {
					self.space = " " + own + `="` + held + `"`
				}
				if bytes.HasPrefix(name, []byte("xmlns:")) && strings.HasSuffix(held, "/officeDocument/2006/relationships") || strings.HasSuffix(held, "/officeDocument/relationships") && bytes.HasPrefix(name, []byte("xmlns:")) {
					self.r = string(name[len("xmlns:"):]) + ":"
				}
			}
			if self.w == "" {
				// an attribute has no names of its own without a prefix, so nothing new could be written
				return openError(ReadOnlyDamaged)
			}
		}
		if string(token.name) == "body" && len(scanner.open) == 2 {
			self.head = string(data[:token.end])
			break
		}
	}
	depth := 0
	if err := self.readBlocks(scanner, data, &depth, false, false); err != nil {
		return err
	}
	self.show()
	return nil
}

// The blocks up to the tag that closes what the scanner is in.
func (self *WordDocument) readBlocks(scanner *xmlScanner, data []byte, depth *int, isInside bool, isLocked bool) error {
	add := func(kind wordBlockKind, start int, end int) *wordBlock {
		block := &wordBlock{id: self.nextId + 1, kind: kind, raw: string(data[start:end]), depth: *depth, isInside: isInside, isLocked: isLocked}
		self.nextId += 1
		self.blocks = append(self.blocks, block)
		return block
	}
	for {
		token, ok := scanner.next()
		if !ok {
			return errXml
		}
		if token.kind == xmlClose {
			if !isInside {
				self.tail = string(data[token.start:])
			}
			return nil
		}
		if len(self.blocks) > 4*self.limits.RowCount {
			return openError(ReadOnlyTooLarge)
		}
		if token.kind != xmlOpen && token.kind != xmlEmpty {
			if token.kind != xmlText || strings.TrimSpace(string(data[token.start:token.end])) != "" {
				add(wordHidden, token.start, token.end)
			}
			continue
		}
		name := string(token.name)
		if (name == "sdt" || name == "customXml") && token.kind == xmlOpen {
			// a frame around rows: its beginning and its end are blocks of their own
			start := token.start
			isFixed := isLocked
			for isFound := name == "customXml"; !isFound; {
				part, ok := scanner.next()
				if !ok || part.kind == xmlClose {
					return errXml
				}
				if part.kind == xmlOpen && string(part.name) == "sdtContent" {
					isFound = true
				} else if part.kind == xmlOpen || part.kind == xmlEmpty {
					end := part
					if part.kind == xmlOpen {
						if end, ok = scanner.skip(); !ok {
							return errXml
						}
					}
					inside := data[part.start:end.end]
					// a table of contents, which its program fills, and what is locked
					isFixed = isFixed || bytes.Contains(inside, []byte("docPartGallery")) || bytes.Contains(inside, []byte("ontentLocked"))
					if string(part.name) == "sdtContent" {
						return errXml
					}
				}
			}
			add(wordHidden, start, scanner.at)
			if err := self.readBlocks(scanner, data, depth, true, isFixed); err != nil {
				return err
			}
			end := scanner.at
			if name == "sdt" {
				closing := bytes.LastIndex(data[:end], []byte("</"))
				if _, ok := scanner.skip(); !ok {
					return errXml
				}
				add(wordHidden, closing, scanner.at)
			} else {
				add(wordHidden, bytes.LastIndex(data[:end], []byte("</")), end)
			}
			continue
		}
		start, end := token.start, token.end
		if token.kind == xmlOpen {
			if _, ok := scanner.skip(); !ok {
				return errXml
			}
			end = scanner.at
		}
		switch name {
		case "p":
			block := add(wordRow, start, end)
			after, err := self.readRow(block)
			if err != nil {
				return err
			}
			*depth = after
		case "tbl":
			block := add(wordTable, start, end)
			after, err := self.readTable(block)
			if err != nil {
				return err
			}
			*depth = after
		case "sectPr", "bookmarkStart", "bookmarkEnd", "commentRangeStart", "commentRangeEnd", "proofErr", "permStart", "permEnd", "moveFromRangeStart", "moveFromRangeEnd", "moveToRangeStart", "moveToRangeEnd":
			add(wordHidden, start, end)
		default:
			block := add(wordKept, start, end)
			block.row = &PageRow{Id: block.id, Kind: RowKept, KeptId: KeptOther, Revision: self.revision}
			self.keep(KeptOther)
		}
	}
}

// Reads a paragraph's row, and says how many fields are open after it.
func (self *WordDocument) readRow(block *wordBlock) (int, error) {
	paragraph, err := self.paragraph(block.raw, block.depth)
	if err != nil {
		return 0, err
	}
	text := paragraph.styled()
	row := &PageRow{Id: block.id, Kind: RowText, Text: text.text, Marks: text.marks, CanEdit: !paragraph.isFixed && !block.isLocked, Revision: self.revision}
	block.hasSection = propOf(paragraph.props, "sectPr") != ""
	block.list = 0
	level, list, listLevel := self.formOf(paragraph.props)
	switch align := propValueOf(paragraph.props, "jc"); align {
	case "center":
		row.Align = "center"
	case "right", "end":
		row.Align = "right"
	}
	if held := self.numbering.level(list, listLevel); held != nil && held.format != "none" {
		block.list = list
		row.Indent = listLevel
		if row.Kind = RowNumber; held.format == "bullet" {
			row.Kind = RowBullet
		}
	}
	if level > 0 {
		row.Kind, row.Level, row.Indent = RowHeading, min(level, 6), 0
	}
	if row.Kind == RowText {
		shown := slices.DeleteFunc(slices.Clone(paragraph.pieces), func(one *wordPiece) bool { return one.text == "" })
		if len(shown) == 1 && shown[0].kind == MarkPicture {
			row.Kind, row.Picture, row.Words, row.Width, row.Height, row.CanEdit = RowPicture, shown[0].target, shown[0].words, shown[0].width, shown[0].height, false
			row.Text, row.Marks = "", nil
		} else if text.text == "" && propOf(propOf(paragraph.props, "pBdr"), "bottom") != "" {
			row.Kind, row.CanEdit = RowLine, false
		}
	}
	block.row = row
	return paragraph.depth, nil
}

// What a paragraph's form makes of it: a heading's level, and its list with the level in it.
func (self *WordDocument) formOf(props string) (level int, list int, listLevel int) {
	list = -1
	level = -1
	if outline := propOf(props, "outlineLvl"); outline != "" {
		if held, err := strconv.Atoi(propValue(outline)); err == nil && held >= 0 && held < 9 {
			level = held + 1
		} else {
			level = 0
		}
	}
	if own := propOf(props, "numPr"); own != "" {
		if id := propOf(own, "numId"); id != "" {
			list, _ = strconv.Atoi(propValue(id))
		}
		listLevel, _ = strconv.Atoi(propValueOf(own, "ilvl"))
	}
	name := propValueOf(props, "pStyle")
	if name == "" {
		name = self.defaultStyle()
	}
	for style, depth := self.styles[name], 0; style != nil && depth < 12; style, depth = self.styles[style.basedOn], depth+1 {
		if level < 0 && style.level > 0 {
			level = style.level
		}
		if list < 0 && style.list >= 0 {
			list = style.list
			listLevel = max(listLevel, style.listLevel)
		}
	}
	return max(level, 0), max(list, 0), min(max(listLevel, 0), 8)
}

// Pictures that every app can draw.
func (self *WordDocument) canShow(part string) bool {
	switch strings.ToLower(path.Ext(part)) {
	case ".png", ".jpg", ".jpeg", ".gif", ".webp", ".bmp":
		return true
	}
	return false
}

// The bytes of a picture that a row or a mark names.
func (self *WordDocument) PagePicture(name string) ([]byte, error) {
	if !self.canShow(name) {
		return nil, openError(ReadOnlyPicture)
	}
	return self.pack.media(name, self.limits.PartByteCount)
}

// Makes the rows of the blocks, with the numbers that their lists show now.
func (self *WordDocument) show() {
	counter := &wordCounter{numbering: self.numbering, counts: map[int]*[9]int{}, begun: map[int]bool{}}
	self.rows = make([]*PageRow, 0, len(self.blocks))
	for _, block := range self.blocks {
		if block.row == nil {
			continue
		}
		if block.list > 0 {
			label := counter.next(block.list, max(self.listLevel(block), block.row.Indent))
			if block.row.Kind == RowBullet {
				label = ""
			}
			if label != block.row.Label {
				held := *block.row
				held.Label, held.Revision = label, self.revision
				block.row = &held
			}
		}
		self.rows = append(self.rows, block.row)
	}
}

// A heading's place in its list, which its row doesn't have.
func (self *WordDocument) listLevel(block *wordBlock) int {
	if block.row.Kind != RowHeading {
		return 0
	}
	paragraph, err := self.paragraph(block.raw, block.depth)
	if err != nil {
		return 0
	}
	_, _, level := self.formOf(paragraph.props)
	return level
}

func (self *WordDocument) Kind() Kind { return KindWord }

func (self *WordDocument) KeptIds() []string {
	ids := []string{}
	for id := range self.kept {
		ids = append(ids, id)
	}
	slices.Sort(ids)
	return ids
}

func (self *WordDocument) Rows() []*PageRow    { return self.rows }
func (self *WordDocument) Focus() (int64, int) { return self.focusId, self.focusAt }
func (self *WordDocument) Redo() bool          { return self.redo(self.Do) }

func (self *WordDocument) Content() (content []byte, err error) {
	defer mend(&err)
	if !self.IsChanged() {
		return self.original, nil
	}
	size := len(self.head) + len(self.tail)
	for _, block := range self.blocks {
		size += len(block.raw)
	}
	out := bytes.Buffer{}
	out.Grow(size)
	out.WriteString(self.head)
	for _, block := range self.blocks {
		out.WriteString(block.raw)
	}
	out.WriteString(self.tail)
	undo := self.pack.set(self.main, out.Bytes())
	defer undo()
	return self.pack.content()
}

func (self *WordDocument) Do(step *Step) (err error) {
	defer mend(&err)
	if !textFits(step.Text) {
		return refused(RefusedValue)
	}
	if err := self.fits(step); err != nil {
		return err
	}
	if step.Op == OpStyle && step.Start == step.End {
		return self.switchTyping(step)
	}
	if step.Op == OpText && step.Styles == nil && self.typing != nil && self.typing.place == step.place() && self.typing.at == step.Start && step.Start == step.End {
		// the styles that were switched are a part of what is typed
		held := *step
		held.Styles = []string{}
		for _, kind := range []string{MarkBold, MarkItalic, MarkStrike, MarkUnderline} {
			if self.typing.styles[kind] {
				held.Styles = append(held.Styles, kind)
			}
		}
		step = &held
	}
	before := self.wordState
	kept := map[string]bool{}
	for id := range self.kept {
		kept[id] = true
	}
	self.kept = kept
	self.undos, self.byteCount = nil, 0
	// what the change makes of a row is newer than the row that is shown
	self.revision += 1
	err = self.do(step)
	undos := self.undos
	self.undos = nil
	size := 0
	if err == nil {
		// a file past the limit would be saved and never opened again
		for _, block := range self.blocks {
			size += len(block.raw)
		}
		if int64(size) > self.limits.PartByteCount || len(self.blocks) > 4*self.limits.RowCount {
			err = refused(RefusedTooLarge)
		}
	}
	undo := func() {
		undoAll(undos)
		self.wordState = before
		self.show()
	}
	if err != nil {
		undo()
		if RefusedId(err) == "" {
			return refused(RefusedKept)
		}
		return err
	}
	self.push(step, undo, self.byteCount+256)
	self.show()
	return nil
}

func (self *WordDocument) do(step *Step) error {
	if step.Op != OpText {
		self.typing = nil
	}
	switch step.Op {
	case OpText:
		return self.edit(step)
	case OpReplace:
		acts := &rowActs{rows: func() []*PageRow { self.show(); return self.rows }, focus: self.Focus, do: self.do}
		id, at, err := acts.replace(step)
		self.focusId, self.focusAt = id, at
		return err
	case OpStyle:
		if !isStyle(step.Kind) || step.Kind == MarkCode {
			return refused(RefusedKept)
		}
		return self.change(step, func(paragraph *wordParagraph, start int, end int) error {
			return paragraph.setStyle(step.Kind, start, end, step.On)
		})
	case OpLink:
		return self.setLink(step)
	case OpKind:
		return self.setKind(step.Id, step.Kind, step.Level)
	case OpIndent:
		return self.indent(step.Id, step.On)
	case OpJoin:
		return self.join(step.Id)
	case OpAddRow:
		return self.addRow(step.Id, step.Kind, step.Level)
	case OpRemoveRow:
		return self.removeRow(step.Id)
	case OpTableRow, OpTableColumn:
		return self.changeTable(step)
	}
	return refused(RefusedKept)
}

func (self *WordDocument) block(id int64) (*wordBlock, int) {
	for i, block := range self.blocks {
		if block.id == id && block.row != nil {
			return block, i
		}
	}
	return nil, -1
}

// Puts blocks in the place of count blocks from at on.
func (self *WordDocument) put(at int, count int, blocks ...*wordBlock) {
	before := slices.Clone(self.blocks[at : at+count])
	for _, one := range before {
		self.byteCount += len(one.raw)
	}
	size := len(blocks)
	self.blocks = slices.Replace(self.blocks, at, at+count, blocks...)
	self.undos = append(self.undos, func() {
		// they come back as they were, and newer than what stood in their place
		for i, one := range before {
			if one.row != nil {
				held, row := *one, *one.row
				row.Revision = self.revision
				held.row = &row
				before[i] = &held
			}
		}
		self.blocks = slices.Replace(self.blocks, at, at+size, before...)
	})
}

// block with another XML.
func (self *WordDocument) rewritten(block *wordBlock, raw string) (*wordBlock, error) {
	changed := *block
	changed.raw = raw
	var depth int
	var err error
	if block.kind == wordTable {
		depth, err = self.readTable(&changed)
	} else {
		depth, err = self.readRow(&changed)
	}
	if err != nil {
		return nil, err
	}
	if block.row != nil {
		if was, err := self.depthAfter(block); err != nil || was != depth {
			return nil, refused(RefusedKept)
		}
	}
	return &changed, nil
}

func (self *WordDocument) depthAfter(block *wordBlock) (int, error) {
	if block.kind != wordRow {
		return block.depth, nil
	}
	paragraph, err := self.paragraph(block.raw, block.depth)
	if err != nil {
		return 0, err
	}
	return paragraph.depth, nil
}

func (self *WordDocument) newBlock(raw string, beside *wordBlock) (*wordBlock, error) {
	self.nextId += 1
	block := &wordBlock{id: self.nextId, kind: wordRow, raw: raw}
	if beside != nil {
		block.isInside, block.isLocked = beside.isInside, beside.isLocked
	}
	if _, err := self.readRow(block); err != nil {
		return nil, err
	}
	return block, nil
}

// Changes a paragraph's text, that of a row or in a table's cell. start and end are places in it.
func (self *WordDocument) change(step *Step, change func(paragraph *wordParagraph, start int, end int) error) error {
	block, at := self.block(step.Id)
	if block == nil {
		return refused(RefusedGone)
	}
	if step.Cell {
		return self.changeCell(block, at, step, change)
	}
	if !block.row.CanEdit || block.kind != wordRow {
		return refused(RefusedKept)
	}
	if !block.row.styled().fits(step.Start, step.End) {
		return refused(RefusedGone)
	}
	paragraph, err := self.paragraph(block.raw, block.depth)
	if err != nil {
		return err
	}
	if err := change(paragraph, step.Start, step.End); err != nil {
		return err
	}
	changed, err := self.rewritten(block, paragraph.written())
	if err != nil {
		return err
	}
	self.put(at, 1, changed)
	self.focusId, self.focusAt = step.Id, step.End
	return nil
}

func (self *WordDocument) edit(step *Step) error {
	typing := (*typingStyles)(nil)
	if step.Styles != nil {
		typing = &typingStyles{place: step.place(), at: step.Start, styles: map[string]bool{}}
		for _, kind := range []string{MarkBold, MarkItalic, MarkStrike, MarkUnderline} {
			typing.styles[kind] = slices.Contains(step.Styles, kind)
		}
	}
	if !step.Cell && strings.Contains(step.Text, "\n") {
		return self.editLines(step)
	}
	text := strings.ReplaceAll(step.Text, "\u2028", "\n")
	if err := self.change(step, func(paragraph *wordParagraph, start int, end int) error {
		shown := paragraph.styled()
		if shown.touchesKept(start, end) {
			return refused(RefusedKept)
		}
		where := step.place()
		expected := shown.edited(start, end, text)
		if typing != nil {
			held := *typing
			held.at = start
			expected = held.apply(expected, where, start, end, text)
		}
		return paragraph.edit(start, end, text, expected)
	}); err != nil {
		return err
	}
	self.focusAt = step.Start + len(text)
	self.typing = nil
	if typing != nil && text != "" {
		typing.at = self.focusAt
		self.typing = typing
	}
	return nil
}

// A text with line breaks: each makes a row.
func (self *WordDocument) editLines(step *Step) error {
	id, start, end := step.Id, step.Start, step.End
	for i, line := range strings.Split(step.Text, "\n") {
		if i > 0 {
			if err := self.split(id, start); err != nil {
				return err
			}
			id, start = self.focusId, self.focusAt
			end = start
		}
		if line == "" && start == end {
			continue
		}
		if err := self.edit(&Step{Op: OpText, Id: id, Start: start, End: end, Text: line, Styles: step.Styles}); err != nil {
			return err
		}
		id, start = self.focusId, self.focusAt
		end = start
	}
	return nil
}

func (self *WordDocument) split(id int64, place int) error {
	block, at := self.block(id)
	if block == nil {
		return refused(RefusedGone)
	}
	if !block.row.CanEdit || block.kind != wordRow {
		return refused(RefusedKept)
	}
	if block.list > 0 && block.row.Text == "" {
		// the return key in an empty item ends the list
		return self.join(id)
	}
	paragraph, err := self.paragraph(block.raw, block.depth)
	if err != nil {
		return err
	}
	shown := paragraph.styled()
	if slices.ContainsFunc(shown.marks, func(one Mark) bool { return one.Kind == MarkKept && one.Start < place && place < one.End }) {
		return refused(RefusedKept)
	}
	isEnd := place == len(shown.text)
	first, second := paragraph.split(place)
	w := self.w
	// the end of a part of the document stays its end
	first.props = withProp(first.props, "pPr", w, rowPropOrder, "sectPr", "")
	second.props = withProp(second.props, "pPr", w, rowPropOrder, "pageBreakBefore", "")
	if block.row.Kind == RowHeading && isEnd {
		// after a heading comes text
		props := ""
		if section := propOf(paragraph.props, "sectPr"); section != "" {
			props = withProp(props, "pPr", w, rowPropOrder, "sectPr", section)
		}
		second.props = props
	}
	if text, rest := first.styled(), second.styled(); !text.equal(shown.part(0, place)) || !rest.equal(shown.part(place, len(shown.text))) {
		return refused(RefusedKept)
	}
	changed, err := self.rewritten(&wordBlock{id: block.id, kind: wordRow, depth: block.depth, isInside: block.isInside, isLocked: block.isLocked}, first.written())
	if err != nil {
		return err
	}
	added, err := self.newBlock(second.written(), block)
	if err != nil {
		return err
	}
	self.put(at, 1, changed, added)
	self.focusId, self.focusAt = added.id, 0
	return nil
}

func (self *WordDocument) setLink(step *Step) error {
	link := (*wordLink)(nil)
	if step.Start == step.End {
		return refused(RefusedValue)
	}
	if step.Text != "" {
		scheme, _, _ := strings.Cut(strings.ToLower(step.Text), ":")
		place, isPlace := strings.CutPrefix(step.Text, "#")
		w, r := self.w, self.r
		switch {
		case !linkFits(step.Text):
			return refused(RefusedValue)
		case isPlace && place != "":
			link = &wordLink{open: "<" + w + "hyperlink " + w + `anchor="` + xmlEscape(place) + `">`, target: step.Text}
		case scheme == "http" || scheme == "https" || scheme == "mailto":
			id, undo, err := self.pack.addRelation(self.main, "hyperlink", step.Text, true)
			if err != nil {
				return err
			}
			self.undos = append(self.undos, undo)
			if self.relations, err = self.pack.relations(self.main); err != nil {
				return err
			}
			space := ""
			if r == "" {
				r, space = "r:", ` xmlns:r="`+strings.TrimSuffix(relationKinds, "/")+`"`
			}
			link = &wordLink{open: "<" + w + "hyperlink" + space + " " + r + `id="` + id + `">`, target: step.Text}
		default:
			return refused(RefusedValue)
		}
	}
	return self.change(step, func(paragraph *wordParagraph, start int, end int) error { return paragraph.setLink(link, start, end) })
}

// Gives a paragraph another form.
func (self *WordDocument) reform(id int64, change func(props string) (string, error)) error {
	block, at := self.block(id)
	if block == nil {
		return refused(RefusedGone)
	}
	if block.kind != wordRow || block.isLocked || !block.row.isWritten() {
		return refused(RefusedKept)
	}
	paragraph, err := self.paragraph(block.raw, block.depth)
	if err != nil {
		return err
	}
	if paragraph.props, err = change(paragraph.props); err != nil {
		return err
	}
	changed, err := self.rewritten(block, paragraph.written())
	if err != nil {
		return err
	}
	if changed.row.Text != block.row.Text {
		return refused(RefusedKept)
	}
	self.put(at, 1, changed)
	return nil
}

func (self *WordDocument) listProp(list int, level int) string {
	w := self.w
	return "<" + w + "numPr><" + w + "ilvl " + w + `val="` + formatInt(level) + `"/><` + w + "numId " + w + `val="` + formatInt(list) + `"/></` + w + "numPr>"
}

func (self *WordDocument) setKind(id int64, kind string, level int) error {
	block, at := self.block(id)
	if block == nil {
		return refused(RefusedGone)
	}
	w := self.w
	set := func(props string, name string, value string) string {
		return withProp(props, "pPr", w, rowPropOrder, name, value)
	}
	// what the row was by its style or by itself goes
	plain := func(props string) string {
		for style, depth := self.styles[propValueOf(props, "pStyle")], 0; style != nil && depth < 12; style, depth = self.styles[style.basedOn], depth+1 {
			if style.level > 0 || style.list > 0 {
				props = set(props, "pStyle", "")
				break
			}
		}
		return set(set(props, "outlineLvl", ""), "numPr", "")
	}
	err := error(nil)
	switch kind {
	case RowText:
		err = self.reform(id, func(props string) (string, error) { return plain(props), nil })
	case RowHeading:
		if level < 1 || level > 6 {
			return refused(RefusedValue)
		}
		style, err := self.headingStyle(level)
		if err != nil {
			return err
		}
		return self.focusOn(id, self.reform(id, func(props string) (string, error) {
			props = set(plain(props), "ind", "")
			if style == "" {
				return set(props, "outlineLvl", "<"+w+"outlineLvl "+w+`val="`+formatInt(level-1)+`"/>`), nil
			}
			return set(props, "pStyle", "<"+w+"pStyle "+w+`val="`+xmlEscape(style)+`"/>`), nil
		}))
	case RowBullet, RowNumber:
		if block.list > 0 && block.row.Kind == kind {
			return nil
		}
		// an item beside others of its kind goes on in their list
		list, indent := 0, 0
		if block.row.isWritten() && block.list > 0 {
			indent = block.row.Indent
		}
		for _, beside := range []int{at - 1, at + 1} {
			if beside >= 0 && beside < len(self.blocks) && list == 0 && self.blocks[beside].list > 0 && self.blocks[beside].row.Kind == kind {
				list, indent = self.blocks[beside].list, self.blocks[beside].row.Indent
			}
		}
		if list == 0 {
			if list, err = self.listOf(kind, true); err != nil {
				return err
			}
		}
		err = self.reform(id, func(props string) (string, error) {
			return set(set(plain(props), "ind", ""), "numPr", self.listProp(list, indent)), nil
		})
	default:
		return refused(RefusedKept)
	}
	if err != nil {
		return err
	}
	if held, _ := self.block(id); held == nil || held.row.Kind != kind {
		return refused(RefusedKept)
	}
	return self.focusOn(id, nil)
}

func (self *WordDocument) focusOn(id int64, err error) error {
	if block, _ := self.block(id); err == nil && block != nil {
		self.focusId, self.focusAt = id, len(block.row.Text)
	}
	return err
}

func (self *WordDocument) indent(id int64, isDeeper bool) error {
	block, _ := self.block(id)
	if block == nil {
		return refused(RefusedGone)
	}
	level := block.row.Indent - 1
	if isDeeper {
		level += 2
	}
	if block.list == 0 || block.row.Kind == RowHeading || level < 0 || level > 8 {
		return refused(RefusedShape)
	}
	list := block.list
	return self.focusOn(id, self.reform(id, func(props string) (string, error) {
		return withProp(withProp(props, "pPr", self.w, rowPropOrder, "ind", ""), "pPr", self.w, rowPropOrder, "numPr", self.listProp(list, level)), nil
	}))
}

// The row above a row, nil where something else is between them.
func (self *WordDocument) rowBefore(at int) (*wordBlock, int) {
	for i := at - 1; i >= 0; i -= 1 {
		block := self.blocks[i]
		if block.row != nil {
			return block, i
		}
		if block.kind == wordHidden && (strings.HasPrefix(block.raw, "</") || !strings.HasSuffix(block.raw, "/>")) {
			// the edge of a frame
			return nil, -1
		}
	}
	return nil, -1
}

func (self *WordDocument) join(id int64) error {
	block, at := self.block(id)
	if block == nil {
		return refused(RefusedGone)
	}
	switch {
	case block.list > 0 && block.row.Kind != RowHeading && block.row.Indent > 0:
		if err := self.indent(id, false); err != nil {
			return err
		}
		self.focusAt = 0
		return nil
	case block.list > 0 || block.row.Kind == RowHeading:
		if err := self.setKind(id, RowText, 0); err != nil {
			return err
		}
		self.focusAt = 0
		return nil
	case block.row.Kind != RowText || !block.row.CanEdit:
		return refused(RefusedKept)
	}
	before, place := self.rowBefore(at)
	if before == nil {
		if at == 0 || self.rows[0].Id == id {
			return nil
		}
		return refused(RefusedKept)
	}
	if before.row.Kind == RowLine {
		if err := self.removeRow(before.id); err != nil {
			return err
		}
		self.focusId, self.focusAt = id, 0
		return nil
	}
	if !before.row.isWritten() || !before.row.CanEdit || before.hasSection {
		return refused(RefusedKept)
	}
	one, err := self.paragraph(before.raw, before.depth)
	if err != nil {
		return err
	}
	two, err := self.paragraph(block.raw, block.depth)
	if err != nil {
		return err
	}
	expected := one.styled().joined(two.styled())
	length := len(before.row.Text)
	if length == 0 {
		// an empty row goes, and this one stays what it is
		if len(two.pieces) > 0 || block.hasSection {
			two.pieces = slices.Concat(one.pieces, two.pieces)
			one = two
		}
	} else {
		one.pieces = slices.Concat(one.pieces, two.pieces)
		if section := propOf(two.props, "sectPr"); section != "" {
			one.props = withProp(one.props, "pPr", self.w, rowPropOrder, "sectPr", section)
		}
	}
	changed, err := self.rewritten(before, one.written())
	if err != nil {
		return err
	}
	if !changed.row.styled().equal(expected) && changed.row.Kind != RowPicture {
		return refused(RefusedKept)
	}
	between := slices.Clone(self.blocks[place+1 : at])
	self.put(place, at+1-place, append([]*wordBlock{changed}, between...)...)
	self.focusId, self.focusAt = before.id, length
	return nil
}

func (self *WordDocument) addRow(afterId int64, kind string, level int) error {
	w := self.w
	raw := ""
	switch kind {
	case RowText, RowHeading, RowBullet, RowNumber:
		raw = "<" + w + "p></" + w + "p>"
	case RowLine:
		raw = "<" + w + "p><" + w + "pPr><" + w + "pBdr><" + w + "bottom " + w + `val="single" ` + w + `sz="6" ` + w + `space="1" ` + w + `color="auto"/></` + w + "pBdr></" + w + "pPr></" + w + "p>"
	case RowTable:
		raw = self.newTable()
	default:
		return refused(RefusedKept)
	}
	at := 0
	beside := (*wordBlock)(nil)
	if afterId != 0 {
		block, place := self.block(afterId)
		if block == nil {
			return refused(RefusedGone)
		}
		if block.hasSection {
			return refused(RefusedKept)
		}
		if after, err := self.depthAfter(block); err != nil || after > 0 {
			return refused(RefusedKept)
		}
		at, beside = place+1, block
		// after the last row of a frame that nobody may change comes what stands behind the frame
		for beside != nil && beside.isLocked {
			if at >= len(self.blocks) || self.blocks[at].kind != wordHidden || !strings.HasPrefix(self.blocks[at].raw, "</") {
				return refused(RefusedKept)
			}
			if at += 1; !self.blocks[at-1].isLocked {
				beside = &wordBlock{isInside: self.blocks[at-1].isInside}
			}
		}
	} else if len(self.blocks) > 0 {
		// the form of the pages stands last
		first := slices.IndexFunc(self.blocks, func(one *wordBlock) bool { return one.row != nil })
		if at = max(first, 0); first >= 0 && self.blocks[first].isInside {
			at = 0
		}
	}
	var block *wordBlock
	var err error
	if kind == RowTable {
		self.nextId += 1
		block = &wordBlock{id: self.nextId, kind: wordTable, raw: raw}
		if beside != nil {
			block.isInside = beside.isInside
		}
		if _, err := self.readTable(block); err != nil {
			return err
		}
	} else if block, err = self.newBlock(raw, beside); err != nil {
		return err
	}
	self.put(at, 0, block)
	self.focusId, self.focusAt = block.id, 0
	if kind == RowHeading || kind == RowBullet || kind == RowNumber {
		return self.setKind(block.id, kind, level)
	}
	return nil
}

func (self *WordDocument) removeRow(id int64) error {
	block, at := self.block(id)
	if block == nil {
		return refused(RefusedGone)
	}
	if block.kind == wordKept || block.isLocked || block.hasSection {
		return refused(RefusedKept)
	}
	if after, err := self.depthAfter(block); err != nil || after != 0 || block.depth != 0 {
		// a part of a field that goes on in other rows
		return refused(RefusedKept)
	}
	if block.isInside {
		isRow := func(at int) bool { return at >= 0 && at < len(self.blocks) && self.blocks[at].row != nil }
		if !isRow(at-1) && !isRow(at+1) {
			return refused(RefusedKept)
		}
	}
	// the ends of bookmarks and comments whose other end is elsewhere stay
	kept := []*wordBlock{}
	data := []byte(block.raw)
	tree, err := xmlTree(data, 0, len(data), self.limits.XmlDepth)
	if err != nil {
		return err
	}
	ends := map[string][]*xmlNode{}
	var find func(node *xmlNode)
	find = func(node *xmlNode) {
		for _, one := range node.children {
			switch one.name {
			case "bookmarkStart", "bookmarkEnd":
				key := "b" + one.attribute(data, "id")
				ends[key] = append(ends[key], one)
			case "commentRangeStart", "commentRangeEnd":
				key := "c" + one.attribute(data, "id")
				ends[key] = append(ends[key], one)
			default:
				find(one)
			}
		}
	}
	find(tree)
	alone := []*xmlNode{}
	for _, nodes := range ends {
		if len(nodes) == 1 {
			alone = append(alone, nodes[0])
		}
	}
	slices.SortFunc(alone, func(a *xmlNode, b *xmlNode) int { return a.start - b.start })
	for _, one := range alone {
		self.nextId += 1
		kept = append(kept, &wordBlock{id: self.nextId, raw: string(data[one.start:one.end]), isInside: block.isInside})
	}
	before, _ := self.rowBefore(at)
	self.put(at, 1, kept...)
	self.focusId, self.focusAt = 0, 0
	if before != nil {
		self.focusId, self.focusAt = before.id, len(before.row.Text)
	}
	if !slices.ContainsFunc(self.blocks, func(one *wordBlock) bool { return one.row != nil }) {
		// something to write in
		return self.addRow(0, RowText, 0)
	}
	return nil
}

// The styles that a letter typed at a place gets, or that all of start to end has.
func (self *WordDocument) Styles(step *Step) []string {
	held := styled{}
	if block, _ := self.block(step.Id); block != nil && !step.Cell {
		held = block.row.styled()
	} else if block != nil && step.Row >= 0 && step.Row < len(block.row.Cells) && step.Column >= 0 && step.Column < len(block.row.Cells[step.Row]) {
		cell := block.row.Cells[step.Row][step.Column]
		held = styled{text: cell.Text, marks: cell.Marks}
	}
	return stylesAt(held, self.typing, step)
}

// Remembers a style for what is typed next. It is no change of the file: the step of the typed text has it.
func (self *WordDocument) switchTyping(step *Step) error {
	block, _ := self.block(step.Id)
	if block == nil {
		return refused(RefusedGone)
	}
	if !isStyle(step.Kind) || step.Kind == MarkCode {
		return refused(RefusedKept)
	}
	held := block.row.styled()
	if step.Cell {
		if step.Row < 0 || step.Row >= len(block.row.Cells) || step.Column < 0 || step.Column >= len(block.row.Cells[step.Row]) {
			return refused(RefusedGone)
		}
		cell := block.row.Cells[step.Row][step.Column]
		held = styled{text: cell.Text, marks: cell.Marks}
	}
	self.typing = switchedTyping(self.typing, step.place(), step.Start, held, step.Kind, step.On)
	return nil
}
