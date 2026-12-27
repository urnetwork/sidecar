package filedoc

// word_table.go -- a table in a document. A cell's text is its paragraphs, one under the other; a change is made in one
// of them.

import (
	"slices"
	"strings"
)

// A cell of a table as it stands in the table's XML.
type wordCell struct {
	node *xmlNode
	rows []*xmlNode
	// where its text begins in the cell's text, one for each paragraph
	starts []int
	// how many columns it stands over
	span int
	// it goes on from the cell above it
	isBelow bool
}

type wordGrid struct {
	data  []byte
	table *xmlNode
	lines []*xmlNode
	// by row and column; nil where the cell before stands over it
	cells [][]*wordCell
	// rows or cells stand in a frame of their own, which only is shown
	isFixed bool
}

func (self *WordDocument) grid(raw string) (*wordGrid, error) {
	data := []byte(raw)
	tree, err := xmlTree(data, 0, len(data), self.limits.XmlDepth)
	if err != nil {
		return nil, err
	}
	if len(tree.children) != 1 || tree.children[0].name != "tbl" {
		return nil, errXml
	}
	grid := &wordGrid{data: data, table: tree.children[0]}
	for _, line := range grid.table.children {
		switch line.name {
		case "tr":
		case "sdt", "customXml", "ins", "del":
			grid.isFixed = true
			continue
		default:
			continue
		}
		cells := []*wordCell{}
		if form := line.child("trPr"); form.child("ins") != nil || form.child("del") != nil {
			grid.isFixed = true
			self.keep(KeptChanges)
		}
		for _, node := range line.children {
			switch node.name {
			case "tc":
				cell := &wordCell{node: node, span: 1}
				form := node.child("tcPr")
				if held := valueOf(form.child("gridSpan"), data); held != "" {
					cell.span = min(max(xmlNumber(form.child("gridSpan").tag(data), "val", 1), 1), 64)
				}
				if below := form.child("vMerge"); below != nil && below.attribute(data, "val") != "restart" {
					cell.isBelow = true
				}
				cell.rows = node.childrenOf("p")
				if slices.ContainsFunc(node.children, func(one *xmlNode) bool { return !one.isText && one.name != "p" && one.name != "tcPr" }) {
					self.keep(KeptOther)
				}
				cells = append(cells, cell)
				for range cell.span - 1 {
					cells = append(cells, nil)
				}
			case "sdt", "customXml", "ins", "del":
				grid.isFixed = true
			}
		}
		grid.lines = append(grid.lines, line)
		grid.cells = append(grid.cells, cells)
	}
	return grid, nil
}

// The text of a cell, and whether a person can change it.
func (self *WordDocument) cellText(grid *wordGrid, cell *wordCell) (styled, bool, error) {
	text := styled{}
	canEdit := !grid.isFixed && !cell.isBelow && len(cell.rows) > 0
	cell.starts = nil
	for i, one := range cell.rows {
		paragraph, err := self.paragraph(string(grid.data[one.start:one.end]), 0)
		if err != nil {
			return text, false, err
		}
		if paragraph.isFixed {
			canEdit = false
		}
		if i > 0 {
			text.text += "\n"
		}
		cell.starts = append(cell.starts, len(text.text))
		text = text.joined(paragraph.styled())
	}
	return text, canEdit, nil
}

func (self *WordDocument) readTable(block *wordBlock) (int, error) {
	grid, err := self.grid(block.raw)
	if err != nil {
		return 0, err
	}
	row := &PageRow{Id: block.id, Kind: RowTable, CanEdit: !grid.isFixed && !block.isLocked && block.depth == 0, Revision: self.revision}
	columns, count := 0, 0
	for _, line := range grid.cells {
		columns = max(columns, len(line))
	}
	for _, line := range grid.cells {
		cells := make([]PageCell, columns)
		if count += columns; count > self.limits.CellCount {
			return 0, openError(ReadOnlyTooLarge)
		}
		for i, cell := range line {
			if cell == nil {
				continue
			}
			text, canEdit, err := self.cellText(grid, cell)
			if err != nil {
				return 0, err
			}
			cells[i] = PageCell{Text: text.text, Marks: text.marks, ColumnCount: cell.span, CanEdit: canEdit && row.CanEdit}
		}
		for i := len(line); i < columns; i += 1 {
			// a row that ends early
			cells[i] = PageCell{ColumnCount: 1}
		}
		row.Cells = append(row.Cells, cells)
	}
	if len(row.Cells) == 0 || columns == 0 {
		row = &PageRow{Id: block.id, Kind: RowKept, KeptId: KeptOther, Revision: self.revision}
	}
	block.row = row
	return block.depth, nil
}

func (self *WordDocument) changeCell(block *wordBlock, at int, step *Step, change func(paragraph *wordParagraph, start int, end int) error) error {
	if block.kind != wordTable || step.Row < 0 || step.Row >= len(block.row.Cells) || step.Column < 0 || step.Column >= len(block.row.Cells[step.Row]) {
		return refused(RefusedGone)
	}
	held := block.row.Cells[step.Row][step.Column]
	if !held.CanEdit {
		return refused(RefusedKept)
	}
	if !(styled{text: held.Text}).fits(step.Start, step.End) {
		return refused(RefusedGone)
	}
	grid, err := self.grid(block.raw)
	if err != nil {
		return err
	}
	cell := grid.cells[step.Row][step.Column]
	if _, _, err := self.cellText(grid, cell); err != nil {
		return err
	}
	for i, one := range cell.rows {
		start, end := cell.starts[i], len(held.Text)
		if i+1 < len(cell.rows) {
			end = cell.starts[i+1] - 1
		}
		if step.Start < start || step.Start > end {
			continue
		}
		if step.End > end {
			// two paragraphs of the cell would become one
			return refused(RefusedShape)
		}
		paragraph, err := self.paragraph(string(grid.data[one.start:one.end]), 0)
		if err != nil {
			return err
		}
		if err := change(paragraph, step.Start-start, step.End-start); err != nil {
			return err
		}
		changed, err := self.rewritten(block, string(applySplices(grid.data, []splice{{start: one.start, end: one.end, text: paragraph.written()}})))
		if err != nil {
			return err
		}
		self.put(at, 1, changed)
		self.focusId, self.focusAt = step.Id, step.End
		return nil
	}
	return refused(RefusedGone)
}

func (self *WordDocument) newTable() string {
	w := self.w
	line := "<" + w + "tr>" + strings.Repeat("<"+w+"tc><"+w+"tcPr><"+w+"tcW "+w+`w="4500" `+w+`type="dxa"/></`+w+"tcPr><"+w+"p></"+w+"p></"+w+"tc>", 2) + "</" + w + "tr>"
	borders := ""
	for _, side := range []string{"top", "left", "bottom", "right", "insideH", "insideV"} {
		borders += "<" + w + side + " " + w + `val="single" ` + w + `sz="4" ` + w + `space="0" ` + w + `color="auto"/>`
	}
	return "<" + w + "tbl><" + w + "tblPr><" + w + "tblW " + w + `w="0" ` + w + `type="auto"/><` + w + "tblBorders>" + borders + "</" + w + "tblBorders></" + w + "tblPr><" + w + "tblGrid>" +
		strings.Repeat("<"+w+"gridCol "+w+`w="4500"/>`, 2) + "</" + w + "tblGrid>" + line + line + "</" + w + "tbl>"
}

// Puts a row or a column into a table, or takes one out.
func (self *WordDocument) changeTable(step *Step) error {
	block, at := self.block(step.Id)
	if block == nil || block.kind != wordTable {
		return refused(RefusedGone)
	}
	if !block.row.CanEdit {
		return refused(RefusedKept)
	}
	grid, err := self.grid(block.raw)
	if err != nil {
		return err
	}
	data, w := grid.data, self.w
	columns := len(block.row.Cells[0])
	// an empty cell like another
	empty := func(cell *wordCell) string {
		out := string(cell.node.tag(data))
		if form := cell.node.child("tcPr"); form != nil {
			out += withProp(string(data[form.start:form.end]), "tcPr", w, []string{"vMerge"}, "vMerge", "")
		}
		props := ""
		if len(cell.rows) > 0 {
			if form := cell.rows[0].child("pPr"); form != nil {
				props = withProp(string(data[form.start:form.end]), "pPr", w, rowPropOrder, "sectPr", "")
			}
		}
		return out + "<" + w + "p>" + props + "</" + w + "p></" + w + "tc>"
	}
	isBelow := func(row int) bool {
		return row < len(grid.cells) && slices.ContainsFunc(grid.cells[row], func(cell *wordCell) bool { return cell != nil && cell.isBelow })
	}
	splices := []splice{}
	switch {
	case step.Op == OpTableRow && step.On:
		if step.Row < 0 || step.Row > len(grid.lines) || isBelow(step.Row) || (len(grid.lines)+1)*columns > self.limits.CellCount {
			return refused(RefusedShape)
		}
		like := max(step.Row-1, 0)
		line := "<" + w + "tr>"
		if form := grid.lines[like].child("trPr"); form != nil {
			// a second row that stands over each page would be one too many
			line += withProp(string(data[form.start:form.end]), "trPr", w, []string{"tblHeader"}, "tblHeader", "")
		}
		for _, cell := range grid.cells[like] {
			if cell != nil {
				line += empty(cell)
			}
		}
		place := grid.lines[len(grid.lines)-1].end
		if step.Row < len(grid.lines) {
			place = grid.lines[step.Row].start
		}
		splices = append(splices, splice{start: place, end: place, text: line + "</" + w + "tr>"})
	case step.Op == OpTableRow:
		if step.Row < 0 || step.Row >= len(grid.lines) || len(grid.lines) == 1 || isBelow(step.Row+1) {
			return refused(RefusedShape)
		}
		splices = append(splices, splice{start: grid.lines[step.Row].start, end: grid.lines[step.Row].end})
	default:
		// a cell over several columns belongs to none of them
		for _, line := range grid.cells {
			if len(line) != columns || slices.Contains(line, nil) {
				return refused(RefusedShape)
			}
		}
		if step.Column < 0 || step.On && step.Column > columns || !step.On && (step.Column >= columns || columns == 1) || step.On && columns >= 63 {
			return refused(RefusedShape)
		}
		like := step.Column
		if step.On {
			like = max(step.Column-1, 0)
		}
		if names := grid.table.child("tblGrid").childrenOf("gridCol"); len(names) == columns {
			raw := string(data[names[like].start:names[like].end])
			switch {
			case !step.On:
				splices = append(splices, splice{start: names[like].start, end: names[like].end})
			case step.Column < columns:
				splices = append(splices, splice{start: names[step.Column].start, end: names[step.Column].start, text: raw})
			default:
				splices = append(splices, splice{start: names[columns-1].end, end: names[columns-1].end, text: raw})
			}
		}
		for _, line := range grid.cells {
			switch {
			case !step.On:
				splices = append(splices, splice{start: line[like].node.start, end: line[like].node.end})
			case step.Column < columns:
				splices = append(splices, splice{start: line[step.Column].node.start, end: line[step.Column].node.start, text: empty(line[like])})
			default:
				splices = append(splices, splice{start: line[columns-1].node.end, end: line[columns-1].node.end, text: empty(line[like])})
			}
		}
	}
	changed, err := self.rewritten(block, string(applySplices(data, splices)))
	if err != nil {
		return err
	}
	if changed.row.Kind != RowTable {
		return refused(RefusedShape)
	}
	self.put(at, 1, changed)
	self.focusId, self.focusAt = step.Id, 0
	return nil
}
