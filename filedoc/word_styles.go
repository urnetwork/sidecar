package filedoc

// word_styles.go -- what a document's rows are by its styles and its lists: headings, bullets and numbers, read from
// styles.xml and numbering.xml, and made there where a person asks for one that the document has none of.

import (
	"slices"
	"strconv"
	"strings"
)

type wordStyle struct {
	id   string
	name string
	// the style that it goes on from
	basedOn     string
	isParagraph bool
	isDefault   bool
	// Hyperlink
	isLink bool
	// 1 to 9, 0 for no heading of its own
	level int
	// its list, 0 for none, -1 where it doesn't say
	list      int
	listLevel int
	// styles that it switches, by Mark
	marks map[string]bool
}

func (self *wordStyle) has(styles map[string]*wordStyle, kind string) bool {
	for style, depth := self, 0; style != nil && depth < 12; style, depth = styles[style.basedOn], depth+1 {
		if on, ok := style.marks[kind]; ok {
			return on
		}
	}
	return false
}

// A list's level: how its items are counted and shown.
type wordLevel struct {
	format string
	// "%1.%2"
	text  string
	start int
}

type wordList struct {
	abstract int
	// levels that begin anew in this list, and with what
	starts map[int]int
}

type wordNumbering struct {
	part      string
	lists     map[int]*wordList
	abstracts map[int]*[9]wordLevel
}

func (self *WordDocument) readStyles() error {
	self.styles = map[string]*wordStyle{}
	if self.stylesPart == "" {
		return nil
	}
	data, err := self.pack.part(self.stylesPart)
	if err != nil || data == nil {
		return err
	}
	tree, err := xmlTree(data, 0, len(data), self.limits.XmlDepth)
	if err != nil {
		return err
	}
	for _, node := range tree.child("styles").childrenOf("style") {
		style := &wordStyle{id: node.attribute(data, "styleId"), basedOn: valueOf(node.child("basedOn"), data), name: strings.ToLower(valueOf(node.child("name"), data)), list: -1, marks: map[string]bool{}}
		style.isParagraph = node.attribute(data, "type") == "paragraph"
		isDefault := node.attribute(data, "default")
		style.isDefault = isDefault != "" && xmlIsOn(isDefault)
		style.isLink = style.name == "hyperlink" || style.name == "followedhyperlink"
		form := node.child("pPr")
		if outline := form.child("outlineLvl"); outline != nil {
			if level, err := strconv.Atoi(outline.attribute(data, "val")); err == nil && level >= 0 && level < 9 {
				style.level = level + 1
			}
		}
		if rest, ok := strings.CutPrefix(style.name, "heading "); ok {
			if level, err := strconv.Atoi(rest); err == nil && level > 0 && level < 10 {
				style.level = level
			}
		} else if style.name == "title" {
			style.level = 1
		}
		if list := form.child("numPr"); list != nil {
			style.list, _ = strconv.Atoi(valueOf(list.child("numId"), data))
			style.listLevel, _ = strconv.Atoi(valueOf(list.child("ilvl"), data))
		}
		run := node.child("rPr")
		for name, kind := range map[string]string{"b": MarkBold, "i": MarkItalic, "strike": MarkStrike, "u": MarkUnderline} {
			if own := run.child(name); own != nil {
				value := own.attribute(data, "val")
				style.marks[kind] = xmlIsOn(value)
			}
		}
		if _, isTwice := self.styles[style.id]; !isTwice {
			self.styles[style.id] = style
		}
	}
	return nil
}

func (self *xmlNode) childrenOf(name string) []*xmlNode {
	if self == nil {
		return nil
	}
	return slices.DeleteFunc(slices.Clone(self.children), func(one *xmlNode) bool { return one.name != name })
}

func valueOf(node *xmlNode, data []byte) string {
	if node == nil {
		return ""
	}
	return node.attribute(data, "val")
}

func (self *WordDocument) readNumbering() error {
	self.numbering = &wordNumbering{part: self.numbering.part, lists: map[int]*wordList{}, abstracts: map[int]*[9]wordLevel{}}
	if self.numbering.part == "" {
		return nil
	}
	data, err := self.pack.part(self.numbering.part)
	if err != nil || data == nil {
		return err
	}
	tree, err := xmlTree(data, 0, len(data), self.limits.XmlDepth)
	if err != nil {
		return err
	}
	root := tree.child("numbering")
	readLevel := func(node *xmlNode, levels *[9]wordLevel) {
		at, err := strconv.Atoi(node.attribute(data, "ilvl"))
		if err != nil || at < 0 || at > 8 {
			return
		}
		start, err := strconv.Atoi(valueOf(node.child("start"), data))
		if err != nil {
			start = 1
		}
		levels[at] = wordLevel{format: valueOf(node.child("numFmt"), data), text: valueOf(node.child("lvlText"), data), start: start}
		if levels[at].format == "" {
			levels[at].format = "decimal"
		}
	}
	links, linked := map[string]int{}, map[int]string{}
	for _, node := range root.childrenOf("abstractNum") {
		id, err := strconv.Atoi(node.attribute(data, "abstractNumId"))
		if err != nil {
			continue
		}
		levels := &[9]wordLevel{}
		for _, one := range node.childrenOf("lvl") {
			readLevel(one, levels)
		}
		self.numbering.abstracts[id] = levels
		if name := valueOf(node.child("styleLink"), data); name != "" {
			links[name] = id
		}
		if name := valueOf(node.child("numStyleLink"), data); name != "" {
			linked[id] = name
		}
	}
	for id, name := range linked {
		if other, ok := links[name]; ok && other != id {
			self.numbering.abstracts[id] = self.numbering.abstracts[other]
		}
	}
	for _, node := range root.childrenOf("num") {
		id, err := strconv.Atoi(node.attribute(data, "numId"))
		if err != nil || id == 0 {
			continue
		}
		abstract, _ := strconv.Atoi(valueOf(node.child("abstractNumId"), data))
		list := &wordList{abstract: abstract, starts: map[int]int{}}
		for _, one := range node.childrenOf("lvlOverride") {
			at, _ := strconv.Atoi(one.attribute(data, "ilvl"))
			if start, err := strconv.Atoi(valueOf(one.child("startOverride"), data)); err == nil && at >= 0 && at < 9 {
				list.starts[at] = start
			}
		}
		self.numbering.lists[id] = list
	}
	return nil
}

func (self *wordNumbering) level(list int, level int) *wordLevel {
	held := self.lists[list]
	if held == nil || level < 0 || level > 8 || self.abstracts[held.abstract] == nil {
		return nil
	}
	return &self.abstracts[held.abstract][level]
}

// The numbers of a document's lists, counted from its first row.
type wordCounter struct {
	numbering *wordNumbering
	counts    map[int]*[9]int
	begun     map[int]bool
}

// The number that the next item of a list shows.
func (self *wordCounter) next(list int, level int) string {
	held := self.numbering.lists[list]
	if held == nil || level < 0 || level > 8 {
		return ""
	}
	levels := self.numbering.abstracts[held.abstract]
	counts := self.counts[held.abstract]
	if levels == nil {
		return ""
	}
	if counts == nil {
		counts = &[9]int{}
		for i := range counts {
			counts[i] = levels[i].start - 1
		}
		self.counts[held.abstract] = counts
	}
	if !self.begun[list] {
		self.begun[list] = true
		for at, start := range held.starts {
			counts[at] = start - 1
		}
	}
	counts[level] += 1
	for i := level + 1; i < 9; i += 1 {
		counts[i] = levels[i].start - 1
	}
	text := levels[level].text
	for i := range 9 {
		if mark := "%" + formatInt(i+1); strings.Contains(text, mark) {
			count := counts[i]
			if i < level {
				count = max(count, levels[i].start)
			}
			text = strings.ReplaceAll(text, mark, countText(count, levels[i].format))
		}
	}
	return text
}

func countText(count int, format string) string {
	if count < 1 || count > 5000 {
		return formatInt(count)
	}
	switch format {
	case "lowerLetter", "upperLetter":
		// a, b, … z, aa, bb
		text := strings.Repeat(string(rune('a'+(count-1)%26)), (count-1)/26+1)
		if format == "upperLetter" {
			return strings.ToUpper(text)
		}
		return text
	case "lowerRoman", "upperRoman":
		text := strings.Builder{}
		for _, one := range []struct {
			value int
			sign  string
		}{{1000, "m"}, {900, "cm"}, {500, "d"}, {400, "cd"}, {100, "c"}, {90, "xc"}, {50, "l"}, {40, "xl"}, {10, "x"}, {9, "ix"}, {5, "v"}, {4, "iv"}, {1, "i"}} {
			for count >= one.value {
				text.WriteString(one.sign)
				count -= one.value
			}
		}
		if format == "upperRoman" {
			return strings.ToUpper(text.String())
		}
		return text.String()
	case "decimalZero":
		if count < 10 {
			return "0" + formatInt(count)
		}
	case "none":
		return ""
	}
	return formatInt(count)
}

// The id of a style that is as is says, "" for none. Of several always the same one.
func (self *WordDocument) styleThat(is func(style *wordStyle) bool) string {
	found := ""
	for id, style := range self.styles {
		if is(style) {
			found = max(found, id)
		}
	}
	return found
}

func (self *WordDocument) defaultStyle() string {
	return self.styleThat(func(style *wordStyle) bool { return style.isParagraph && style.isDefault })
}

func (self *WordDocument) linkStyle() string {
	return self.styleThat(func(style *wordStyle) bool { return style.name == "hyperlink" })
}

// The style of a heading, made where the document has none. "" where it has no styles at all.
func (self *WordDocument) headingStyle(level int) (string, error) {
	found := self.styleThat(func(style *wordStyle) bool { return style.isParagraph && style.name == "heading "+formatInt(level) })
	if found != "" || self.stylesPart == "" {
		return found, nil
	}
	data, err := self.pack.part(self.stylesPart)
	if err != nil {
		return "", err
	}
	w := self.w
	id := "Heading" + formatInt(level)
	for self.styles[id] != nil {
		id += "u"
	}
	size := []int{32, 28, 26, 24, 22, 22}[min(level, 6)-1]
	based := ""
	if name := xmlEscape(self.defaultStyle()); name != "" {
		based = "<" + w + "basedOn " + w + `val="` + name + `"/><` + w + "next " + w + `val="` + name + `"/>`
	}
	tag := func(name string, value string) string { return "<" + w + name + " " + w + `val="` + value + `"/>` }
	line := "<" + w + "style " + w + `type="paragraph" ` + w + `styleId="` + id + `">` + tag("name", "heading "+formatInt(level)) + based + tag("uiPriority", "9") + "<" + w + "qFormat/>" +
		"<" + w + "pPr><" + w + "keepNext/><" + w + "spacing " + w + `before="240" ` + w + `after="80"/>` + tag("outlineLvl", formatInt(level-1)) + "</" + w + "pPr>" +
		"<" + w + "rPr><" + w + "b/>" + tag("sz", formatInt(size)) + "</" + w + "rPr></" + w + "style>"
	changed, ok := insertBeforeEnd(data, line)
	if !ok {
		return "", errXml
	}
	self.undos = append(self.undos, self.pack.set(self.stylesPart, changed))
	if err := self.readStyles(); err != nil {
		return "", err
	}
	return id, nil
}

// A list whose outermost items are of kind. isNew asks for one that counts from 1.
func (self *WordDocument) listOf(kind string, isNew bool) (int, error) {
	abstract, found, most := -1, 0, 0
	for id, list := range self.numbering.lists {
		most = max(most, id)
		level := self.numbering.level(id, 0)
		if level == nil || (level.format == "bullet") != (kind == RowBullet) || level.format == "none" || kind == RowNumber && !strings.Contains(level.text, "%1") {
			continue
		}
		if found == 0 || id < found {
			found, abstract = id, list.abstract
		}
	}
	if found > 0 && (kind == RowBullet || !isNew) {
		return found, nil
	}
	w := self.w
	attribute := func(name string, value string) string { return " " + w + name + `="` + value + `"` }
	if self.numbering.part == "" {
		folder := self.folder()
		name := folder + "numbering.xml"
		for i := 1; self.pack.has(name); i += 1 {
			name = folder + "numbering" + formatInt(i) + ".xml"
		}
		_, undo, err := self.pack.addRelation(self.main, "numbering", strings.TrimPrefix(name, folder), false)
		if err != nil {
			return 0, err
		}
		self.undos = append(self.undos, undo)
		if undo, err = self.pack.addContentType(name, "application/vnd.openxmlformats-officedocument.wordprocessingml.numbering+xml"); err != nil {
			return 0, err
		}
		root := xmlHead + "<" + w + "numbering" + self.space + "></" + w + "numbering>"
		self.undos = append(self.undos, undo, self.pack.set(name, []byte(root)))
		self.numbering = &wordNumbering{part: name, lists: map[int]*wordList{}, abstracts: map[int]*[9]wordLevel{}}
	}
	data, err := self.pack.part(self.numbering.part)
	if err != nil {
		return 0, err
	}
	splices := []splice{}
	if abstract < 0 {
		for id := range self.numbering.abstracts {
			abstract = max(abstract, id)
		}
		abstract += 1
		lines := strings.Builder{}
		lines.WriteString("<" + w + "abstractNum" + attribute("abstractNumId", formatInt(abstract)) + "><" + w + "multiLevelType" + attribute("val", "hybridMultilevel") + "/>")
		for i := range 9 {
			format, text := "bullet", []string{"•", "◦", "▪"}[i%3]
			if kind == RowNumber {
				format, text = []string{"decimal", "lowerLetter", "lowerRoman"}[i%3], "%"+formatInt(i+1)+"."
			}
			lines.WriteString("<" + w + "lvl" + attribute("ilvl", formatInt(i)) + "><" + w + "start" + attribute("val", "1") + "/><" + w + "numFmt" + attribute("val", format) + "/><" + w + "lvlText" + attribute("val", text) + "/><" + w + "lvlJc" + attribute("val", "left") + "/>")
			lines.WriteString("<" + w + "pPr><" + w + "ind" + attribute("left", formatInt(720*(i+1))) + attribute("hanging", "360") + "/></" + w + "pPr></" + w + "lvl>")
		}
		lines.WriteString("</" + w + "abstractNum>")
		// the lists stand after all of their kinds
		tree, err := xmlTree(data, 0, len(data), self.limits.XmlDepth)
		if err != nil {
			return 0, err
		}
		root := tree.child("numbering")
		if root == nil || root.isEmpty {
			return 0, errXml
		}
		at := root.innerEnd
		if first := root.child("num"); first != nil {
			at = first.start
		}
		splices = append(splices, splice{start: at, end: at, text: lines.String()})
		data = applySplices(data, splices)
	}
	most += 1
	line := "<" + w + "num" + attribute("numId", formatInt(most)) + "><" + w + "abstractNumId" + attribute("val", formatInt(abstract)) + "/>"
	if found > 0 {
		line += "<" + w + "lvlOverride" + attribute("ilvl", "0") + "><" + w + "startOverride" + attribute("val", "1") + "/></" + w + "lvlOverride>"
	}
	line += "</" + w + "num>"
	tree, err := xmlTree(data, 0, len(data), self.limits.XmlDepth)
	if err != nil {
		return 0, err
	}
	root := tree.child("numbering")
	if root == nil || root.isEmpty {
		return 0, errXml
	}
	at := root.innerEnd
	if lists := root.childrenOf("num"); len(lists) > 0 {
		at = lists[len(lists)-1].end
	} else if kinds := root.childrenOf("abstractNum"); len(kinds) > 0 {
		at = kinds[len(kinds)-1].end
	}
	self.undos = append(self.undos, self.pack.set(self.numbering.part, applySplices(data, []splice{{start: at, end: at, text: line}})))
	return most, self.readNumbering()
}
