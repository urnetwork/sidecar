package filedoc

// page.go -- a page that is read from top to bottom, Markdown or a document, as rows: a heading, a paragraph, an item of
// a list, a table. A row has its text as it is shown and the marks on it; how the file writes them is its own.
//
// A change of a row's text is made in the file's own words, then the row is read again and compared with what the person
// should see now. A change that doesn't read back as that is made in another way or refused, so what stands in the file
// is always what is on the screen.

import (
	"slices"
	"strings"
	"unicode/utf8"
)

// What a row is.
const (
	RowText    = "text"
	RowHeading = "heading"
	RowBullet  = "bullet"
	RowNumber  = "number"
	RowCheck   = "check"
	RowCode    = "code"
	RowTable   = "table"
	RowPicture = "picture"
	RowLine    = "line"
	// a part of the file that is shown as it is written: HTML, notes about the file
	RowSource = "source"
	// a part of the file that isn't shown and stays as it is
	RowKept = "kept"
)

// What a mark says of a piece of a row's text.
const (
	MarkBold      = "bold"
	MarkItalic    = "italic"
	MarkStrike    = "strike"
	MarkUnderline = "underline"
	MarkCode      = "code"
	MarkLink      = "link"
	// one letter, Object, that stands for a picture inside the text
	MarkPicture = "picture"
	// text that can't be changed, or one Object for what isn't shown
	MarkKept = "kept"
)

// Stands in a text for what isn't text.
const Object = "\ufffc"

// Styles that a person switches on and off.
func isStyle(kind string) bool {
	switch kind {
	case MarkBold, MarkItalic, MarkStrike, MarkUnderline, MarkCode:
		return true
	}
	return false
}

// From Start up to End, in bytes of the text.
type Mark struct {
	Kind  string
	Start int
	End   int
	// where a link leads, or a picture's name in the file. Untrusted
	Target string
}

// A cell of a table in a page.
type PageCell struct {
	Text  string
	Marks []Mark
	// cells that this one stands over, 1 for itself alone; 0 columns for one that another stands over
	ColumnCount int
	CanEdit     bool
}

type PageRow struct {
	// the same as long as the row is there
	Id   int64
	Kind string
	// a heading's, 1 to 6
	Level int
	// how deep in lists, 0 for the outermost, and in quotes
	Indent int
	Quote  int
	// a numbered item's number as it is shown, "3."
	Label     string
	IsChecked bool
	Text      string
	Marks     []Mark
	// a code block's
	Language string
	Cells    [][]PageCell
	// a picture's name for PagePicture, "" for one that isn't in the file, whose address is Target; its words and its size
	// in pixels, 0 when not known
	Picture       string
	Target        string
	Words         string
	Width, Height int
	// center, right or ""
	Align   string
	CanEdit bool
	// a Kept value for a row that isn't shown
	KeptId string
	// rises when the row is another than it was
	Revision int64
}

// A page as its screen changes it.
type Page interface {
	Rows() []*PageRow
	// Where the person writes on after the last change, 0 for where they were
	Focus() (id int64, at int)
}

// The row of that id and where it stands, nil for none.
func rowOf(rows []*PageRow, id int64) (*PageRow, int) {
	for i, row := range rows {
		if row.Id == id {
			return row, i
		}
	}
	return nil, -1
}

// A piece of text with its marks, apart from any file.
type styled struct {
	text  string
	marks []Mark
}

// Joins marks that touch and are the same, drops empty ones, and puts them in one order, so that two readings of the same
// thing compare equal.
func normalMarks(marks []Mark) []Mark {
	kept := []Mark{}
	for _, one := range marks {
		if one.Start < one.End {
			kept = append(kept, one)
		}
	}
	slices.SortFunc(kept, func(a Mark, b Mark) int {
		if a.Kind != b.Kind {
			return strings.Compare(a.Kind, b.Kind)
		}
		if a.Target != b.Target {
			return strings.Compare(a.Target, b.Target)
		}
		return a.Start - b.Start
	})
	out := kept[:0]
	for _, one := range kept {
		if last := len(out) - 1; last >= 0 && out[last].Kind == one.Kind && out[last].Target == one.Target && one.Kind != MarkPicture && one.Kind != MarkKept && one.Start <= out[last].End {
			out[last].End = max(out[last].End, one.End)
			continue
		}
		out = append(out, one)
	}
	slices.SortStableFunc(out, func(a Mark, b Mark) int { return a.Start - b.Start })
	return out
}

func (self styled) normal() styled {
	return styled{text: self.text, marks: normalMarks(self.marks)}
}

func (self styled) equal(other styled) bool {
	one, two := self.normal(), other.normal()
	return one.text == two.text && slices.Equal(one.marks, two.marks)
}

// Whether start to end are places between letters of the text.
func (self styled) fits(start int, end int) bool {
	at := func(i int) bool { return i == len(self.text) || i < len(self.text) && utf8.RuneStart(self.text[i]) }
	return start >= 0 && start <= end && end <= len(self.text) && at(start) && at(end)
}

// Whether a change from start to end would touch what is kept as it is.
func (self styled) touchesKept(start int, end int) bool {
	for _, one := range self.marks {
		if (one.Kind == MarkKept || one.Kind == MarkPicture) && one.Start < end && start < one.End || one.Kind == MarkKept && one.Start < start && start < one.End {
			return true
		}
	}
	return false
}

// The text with text in place of start to end. What is typed at the end of a style goes on in it, and at the end of a
// link doesn't.
func (self styled) edited(start int, end int, text string) styled {
	delta := len(text) - (end - start)
	marks := []Mark{}
	for _, one := range self.marks {
		switch {
		case one.End < start || one.End == start && (start < end || !isStyle(one.Kind) || one.Kind == MarkCode):
			// before it
		case one.Start >= end:
			one.Start += delta
			one.End += delta
		case one.Start < start || one.Start == start && end > start:
			// it holds the place, or its beginning is replaced
			if one.End >= end {
				one.End += delta
			} else {
				one.End = start + len(text)
				if !isStyle(one.Kind) {
					one.End = start
				}
			}
		default:
			// it starts inside of what is replaced
			one.Start = start + len(text)
			one.End += delta
		}
		if one.Start < one.End {
			marks = append(marks, one)
		}
	}
	return styled{text: self.text[:start] + text + self.text[end:], marks: marks}.normal()
}

// The text with a style on or off from start to end.
func (self styled) withStyle(kind string, target string, start int, end int, on bool) styled {
	marks := []Mark{}
	for _, one := range self.marks {
		if one.Kind != kind || one.End <= start || end <= one.Start {
			marks = append(marks, one)
			continue
		}
		if one.Start < start {
			marks = append(marks, Mark{Kind: kind, Start: one.Start, End: start, Target: one.Target})
		}
		if end < one.End {
			marks = append(marks, Mark{Kind: kind, Start: end, End: one.End, Target: one.Target})
		}
	}
	if on {
		marks = append(marks, Mark{Kind: kind, Start: start, End: end, Target: target})
	}
	return styled{text: self.text, marks: marks}.normal()
}

// The part from start up to end on its own.
func (self styled) part(start int, end int) styled {
	marks := []Mark{}
	for _, one := range self.marks {
		one.Start, one.End = max(one.Start, start)-start, min(one.End, end)-start
		if one.Start < one.End {
			marks = append(marks, one)
		}
	}
	return styled{text: self.text[start:end], marks: marks}.normal()
}

func (self styled) joined(other styled) styled {
	marks := slices.Clone(self.marks)
	for _, one := range other.marks {
		one.Start += len(self.text)
		one.End += len(self.text)
		marks = append(marks, one)
	}
	return styled{text: self.text + other.text, marks: marks}.normal()
}

// Whether all of start to end has the style, for a switch that shows it.
func HasStyle(marks []Mark, kind string, start int, end int) bool {
	for _, one := range normalMarks(marks) {
		if one.Kind == kind && one.Start <= start && end <= one.End && start < one.End {
			return true
		}
	}
	return false
}

// An address that a link may lead to: the web, a letter, or a place in the file. Any other is a program's to abuse.
func linkFits(target string) bool {
	if target == "" || len(target) > 2048 || !textFits(target) || strings.ContainsAny(target, " \t\n<>\"") {
		return false
	}
	scheme, _, has := strings.Cut(target, ":")
	if !has || strings.ContainsAny(scheme, "/?#") {
		// a file beside this one, or a place in it
		return !strings.HasPrefix(target, "//")
	}
	switch strings.ToLower(scheme) {
	case "http", "https", "mailto", "ur":
		return true
	}
	return false
}

// Where a link that a file holds leads, "" for one that isn't followed from here.
func LinkTarget(target string) string {
	if linkFits(target) {
		return target
	}
	return ""
}
