package filedoc

// filedoc_steps.go -- one change of a binary file, and the changes that stand. A draft keeps the steps and the bytes that
// they start from, and never the changed file, which for a workbook or a photo would be written whole every few seconds.

import (
	"bytes"
	"encoding/json"
	"errors"
	"slices"
	"strings"
	"unicode/utf8"
)

// What a Step does.
const (
	// a page's row: Id, and Row and Column for a cell of a table in it, from 0; Cell says that they are meant
	OpText        = "text"         // Text in place of Start to End. A line break splits the row
	OpReplace     = "replace"      // Text in place of what is from Start in the row Id to End in the row To (EndOfRows)
	OpStyle       = "style"        // Kind, a Mark value, on or off from Start to End
	OpLink        = "link"         // Start to End lead to Text, or nowhere for ""
	OpKind        = "kind"         // the row becomes Kind, a Row value, with Level for a heading
	OpIndent      = "indent"       // deeper (On) or less deep in its list
	OpCheck       = "check"        // On
	OpJoin        = "join"         // the row joins the one before it, or stops being an item of a list
	OpAddRow      = "add_row"      // a new row of Kind after Id, 0 for before the first
	OpRemoveRow   = "remove_row"   // the row Id
	OpTableRow    = "table_row"    // On puts a row in before Row, off takes it out
	OpTableColumn = "table_column" // the same for Column

	// a workbook: Sheet is the sheet's id
	OpCell        = "cell"         // Text is what the person typed in Row and Column
	OpCells       = "cells"        // Text is lines of cells apart by tabs, from Row and Column on
	OpClear       = "clear"        // Rows and Columns from Row and Column on
	OpRows        = "rows"         // On puts Rows in before Row, off takes them out
	OpColumns     = "columns"      // the same for Columns before Column
	OpAddSheet    = "add_sheet"    // named Text
	OpRenameSheet = "rename_sheet" // to Text
	OpRemoveSheet = "remove_sheet"

	// a picture, in the pixels of the picture as it is shown before the step
	OpTurn = "turn" // a quarter to the right (On) or to the left
	OpCrop = "crop" // Points: left, top, right, bottom
	OpMark = "mark" // Kind, a PictureMark value, along Points, Color and Width
	OpBlur = "blur" // Points: left, top, right, bottom

	// a PDF file, in hundredths of a point from the top left of the page Page as it is shown
	OpField  = "field"  // the form's field Name gets Text
	OpNote   = "note"   // Text at Points: left, top
	OpDraw   = "draw"   // strokes in Points, apart by -1, -1
	OpRemove = "remove" // what the step Id added here
)

// One change. Places in a text are bytes of the text that is shown.
type Step struct {
	Op      string `json:"op"`
	Id      int64  `json:"id,omitempty"`
	To      int64  `json:"to,omitempty"`
	Sheet   int    `json:"sheet,omitempty"`
	Cell    bool   `json:"cell,omitempty"`
	Row     int    `json:"row,omitempty"`
	Column  int    `json:"column,omitempty"`
	Rows    int    `json:"rows,omitempty"`
	Columns int    `json:"columns,omitempty"`
	Start   int    `json:"start,omitempty"`
	End     int    `json:"end,omitempty"`
	Text    string `json:"text,omitempty"`
	Name    string `json:"name,omitempty"`
	Kind    string `json:"kind,omitempty"`
	// Mark values that Text gets, for styles that were switched before it was typed; nil for those of its place
	Styles []string `json:"styles,omitzero"`
	Level  int      `json:"level,omitempty"`
	On     bool     `json:"on,omitempty"`
	Page   int      `json:"page,omitempty"`
	Points []int    `json:"points,omitempty"`
	Color  string   `json:"color,omitempty"`
	Width  int      `json:"width,omitempty"`
	// a picture of the text, for letters that no font of the file has: a PNG file, black where the letters are
	Drawn []byte `json:"drawn,omitempty"`
}

// A row and, in a table, a cell of it.
type place struct {
	id     int64
	inCell bool
	row    int
	column int
}

func (self *Step) place() place {
	if !self.Cell {
		return place{id: self.Id}
	}
	return place{id: self.Id, inCell: true, row: self.Row, column: self.Column}
}

func (self *Step) byteCount() int {
	return len(self.Text) + len(self.Name) + len(self.Drawn) + 8*len(self.Points) + 64
}

// A letter typed right after the one before it is the same change, up to the end of a word, so that undo takes back what a
// person thinks of as one.
func (self *Step) continues(before *Step) bool {
	if self.Op != OpText || before.Op != OpText || self.place() != before.place() || self.Start != self.End ||
		before.Start+len(before.Text) != self.Start || len(before.Text) > 64 || strings.ContainsAny(self.Text, "\n") || strings.ContainsAny(before.Text, "\n") ||
		(self.Styles == nil) != (before.Styles == nil) || !slices.Equal(self.Styles, before.Styles) {
		return false
	}
	return !strings.HasSuffix(before.Text, " ") || strings.HasPrefix(self.Text, " ")
}

// A change that stands or was taken back.
type stepDone struct {
	step *Step
	// in the order they were made; undo runs them from the last
	undos     []func()
	byteCount int
}

// The changes of one file. A file's Do makes its change and gives the way back to push.
type stepLog struct {
	limits    *Limits
	done      []*stepDone
	undone    []*stepDone
	byteCount int
	stepBytes int
	// steps whose way back is no longer held
	settled  []*Step
	revision int64
}

func (self *stepLog) CanUndo() bool   { return len(self.done) > 0 }
func (self *stepLog) CanRedo() bool   { return len(self.undone) > 0 }
func (self *stepLog) IsChanged() bool { return len(self.done)+len(self.settled) > 0 }
func (self *stepLog) Revision() int64 { return self.revision }

// Forgets what was taken back, for a change made beside the file: a whole one from another app.
func (self *stepLog) DropRedo() { self.undone = nil }

// Whether another step fits a draft.
func (self *stepLog) fits(step *Step) error {
	if self.stepBytes+step.byteCount() > self.limits.StepByteCount {
		return refused(RefusedTooLarge)
	}
	return nil
}

// byteCount is what undo holds.
func (self *stepLog) push(step *Step, undo func(), byteCount int) {
	self.revision += 1
	self.undone = nil
	self.byteCount += byteCount
	if count := len(self.done); count > 0 && step.continues(self.done[count-1].step) {
		last := self.done[count-1]
		joined := *last.step
		joined.Text += step.Text
		last.step = &joined
		last.undos = append(last.undos, undo)
		last.byteCount += byteCount
		self.stepBytes += len(step.Text)
		return
	}
	self.stepBytes += step.byteCount()
	held := *step
	held.Points, held.Styles = slices.Clone(step.Points), slices.Clone(step.Styles)
	self.done = append(self.done, &stepDone{step: &held, undos: []func(){undo}, byteCount: byteCount})
	for self.byteCount > self.limits.HistoryByteCount && len(self.done) > 1 {
		self.byteCount -= self.done[0].byteCount
		self.settled = append(self.settled, self.done[0].step)
		self.done[0] = nil
		self.done = self.done[1:]
	}
}

func (self *stepLog) Undo() bool {
	count := len(self.done)
	if count == 0 {
		return false
	}
	last := self.done[count-1]
	self.done[count-1] = nil
	self.done = self.done[:count-1]
	// before the way back, whose rows are newer than those that are shown
	self.revision += 1
	for _, undo := range slices.Backward(last.undos) {
		undo()
	}
	self.byteCount -= last.byteCount
	self.stepBytes -= last.step.byteCount()
	last.undos = nil
	self.undone = append(self.undone, last)
	return true
}

// Makes the last step that was taken back again, with do, the file's own Do.
func (self *stepLog) redo(do func(*Step) error) bool {
	count := len(self.undone)
	if count == 0 {
		return false
	}
	rest, step := self.undone[:count-1], self.undone[count-1].step
	if do(step) != nil {
		return false
	}
	self.undone = rest
	return true
}

func (self *stepLog) Steps() []byte {
	steps := slices.Clone(self.settled)
	for _, one := range self.done {
		steps = append(steps, one.step)
	}
	data, _ := json.Marshal(steps)
	return data
}

var errSteps = errors.New("the draft's changes can't be read")

// Makes the steps of a draft again over the file that it started from. An error means that the file isn't the one.
func Replay(file File, steps []byte, limits *Limits) error {
	if len(steps) == 0 {
		return nil
	}
	if len(steps) > 2*limits.StepByteCount || !utf8.Valid(steps) {
		return errSteps
	}
	var held []*Step
	decoder := json.NewDecoder(bytes.NewReader(steps))
	decoder.DisallowUnknownFields()
	if decoder.Decode(&held) != nil || decoder.More() {
		return errSteps
	}
	for _, step := range held {
		if step == nil {
			return errSteps
		}
		if err := file.Do(step); err != nil {
			return err
		}
	}
	return nil
}

// Text of a step that a file can hold: UTF-8 without the control characters that XML and a form can't have.
func textFits(text string) bool {
	return utf8.ValidString(text) && !strings.ContainsFunc(text, func(r rune) bool {
		return r < ' ' && r != '\t' && r != '\n' || r == 0xfffe || r == 0xffff
	})
}
