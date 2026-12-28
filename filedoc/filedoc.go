// The files that a person and their agents change here beyond plain text: Markdown, tables (CSV and TSV), workbooks
// (XLSX), documents (DOCX), pictures and PDF files.
//
// The package knows nothing of sidecar's stores, screens or agents. A file comes in as bytes and goes out as bytes. What
// it doesn't know it keeps: a change touches the bytes of the thing changed and no other.
//
//	text     Markdown and tables are text. They have no copy of their own: Markdown and Table read the editor's text and
//	         answer a change as one replacement in it, so undo, drafts and merging are those of any text file
//	binary   Workbook, WordDocument, Picture and PdfDocument are File. Do makes one Step, or refuses it and changes
//	         nothing. The steps that stand are the draft: made again over the same bytes they give the same file
//	agents   Text shows a binary file as lines, and WithText makes a changed text into steps on the file
//	         (filedoc_text.go)
//	two      Merge joins two people's changes of one file where that can't go wrong (filedoc_merge.go)
//
// Every file is untrusted. Nothing in it is run, no address in it is opened, an entity or a document type in its XML is
// refused, and Limits bounds what is unpacked, held and calculated. Nothing here is safe for concurrent use.
package filedoc

import (
	"bytes"
	"errors"
	"fmt"
	"path"
	"runtime"
	"strings"
	"unicode/utf8"
)

// What a file is, for how it is shown and changed.
type Kind string

const (
	// text that is none of the below
	KindText     Kind = "text"
	KindMarkdown Kind = "markdown"
	KindTable    Kind = "table"
	KindWorkbook Kind = "workbook"
	KindWord     Kind = "word"
	KindPicture  Kind = "picture"
	KindPdf      Kind = "pdf"
	// anything else: it can be opened in another app, and what comes back is saved whole
	KindOther Kind = "other"
)

// Whether the file is kept as text by the editor.
func (self Kind) IsText() bool {
	return self == KindText || self == KindMarkdown || self == KindTable
}

// Why a file can be read here and not changed. "" is a file that can be changed.
const (
	ReadOnlyTooLarge = "too_large"
	// it opens with a password, or its rights are locked by one
	ReadOnlyPassword = "password"
	// a signature in it would no longer hold
	ReadOnlySigned = "signed"
	// it can't be read as what its name says
	ReadOnlyDamaged = "damaged"
	// a form that only Adobe's own program fills
	ReadOnlyForm = "form"
	// a picture of a kind that this device can't open
	ReadOnlyPicture = "picture"
)

// Why a change was refused (Refused).
const (
	// that part of the file is kept as it is
	RefusedKept = "kept"
	// rows or columns can't be put in or taken out there: a pivot table, a table's own columns, an array
	RefusedShape = "shape"
	// it isn't a value that the field takes
	RefusedValue = "value"
	// the file would grow past what can be changed here
	RefusedTooLarge = "too_large"
	// a sheet's name is taken or can't be one
	RefusedName = "name"
	// the letters can't be drawn in the form
	RefusedLetters = "letters"
	// the thing changed is no longer there
	RefusedGone = "gone"
)

// What stays in the file and isn't shown (KeptIds).
const (
	KeptCharts      = "charts"
	KeptPivots      = "pivots"
	KeptMacros      = "macros"
	KeptComments    = "comments"
	KeptChanges     = "changes"
	KeptConditional = "conditional"
	KeptValidation  = "validation"
	KeptDrawings    = "drawings"
	KeptHeaders     = "headers"
	KeptNotes       = "notes"
	KeptFields      = "fields"
	KeptScripts     = "scripts"
	KeptOther       = "other"
)

// A change that can't be made. The file is as it was.
type Refused struct{ Id string }

func (self *Refused) Error() string { return "the change was refused: " + self.Id }

func refused(id string) error { return &Refused{Id: id} }

// Why err refused a change, "" for another error.
func RefusedId(err error) string {
	var refusal *Refused
	if errors.As(err, &refusal) {
		return refusal.Id
	}
	return ""
}

// A file that can't be opened for changes, with the reason, a ReadOnly value.
type OpenError struct {
	Id string
	// what a parser stumbled over, "" where it said itself what is wrong
	fault string
}

func (self *OpenError) Error() string {
	if self.fault != "" {
		return "the file can't be changed here: " + self.Id + " (" + self.fault + ")"
	}
	return "the file can't be changed here: " + self.Id
}

func openError(id string) error { return &OpenError{Id: id} }

// Told of each panic that mend and mended end. The package's tests go on with it, so that they find a parser's mistake.
var onPanic = func(fault any) {}

// Deferred where bytes that a stranger made are read: a parser's panic ends there as a damaged file, and not the app.
func mend(err *error) {
	if fault := recover(); fault != nil {
		*err = mended(fault)
	}
}

func mended(fault any) error {
	onPanic(fault)
	return &OpenError{Id: ReadOnlyDamaged, fault: fmt.Sprint(fault)}
}

// Why err kept a file from being opened, ReadOnlyDamaged for an error that doesn't say.
func ReadOnlyId(err error) string {
	var open *OpenError
	if errors.As(err, &open) {
		return open.Id
	}
	return ReadOnlyDamaged
}

// What one file may take. A file past a limit isn't opened, and a change past one is refused.
type Limits struct {
	// one unpacked part that is read, and all of them together. A picture inside a document is unpacked only to be shown
	PartByteCount  int64
	TotalByteCount int64
	EntryCount     int
	// how much larger than its packed size a part may be, once it is past 1 MiB
	PackRatio int64
	XmlDepth  int
	// rows of a page, cells of the table a page has, and the formulas that are calculated
	RowCount     int
	CellCount    int
	FormulaCount int
	// the steps of one calculation, about as many as half a second takes
	WorkCount int
	// a picture's pixels
	PixelCount int64
	// a PDF file's objects and pages
	ObjectCount int
	PageCount   int
	// what undo holds
	HistoryByteCount int
	// the steps of a draft
	StepByteCount int
}

// A phone's app is ended by the system when it holds too much, so it gets less.
func DefaultLimits() *Limits {
	limits := &Limits{
		PartByteCount: 64 * 1024 * 1024, TotalByteCount: 160 * 1024 * 1024, EntryCount: 10000, PackRatio: 200, XmlDepth: 256,
		RowCount: 200000, CellCount: 400000, FormulaCount: 200000, WorkCount: 5000000, PixelCount: 100 * 1000 * 1000, ObjectCount: 500000, PageCount: 10000,
		HistoryByteCount: 32 * 1024 * 1024, StepByteCount: 4 * 1024 * 1024,
	}
	switch runtime.GOOS {
	case "android", "ios", "js":
		limits.PartByteCount, limits.TotalByteCount = 24*1024*1024, 48*1024*1024
		limits.RowCount, limits.CellCount, limits.FormulaCount, limits.WorkCount = 60000, 120000, 50000, 1500000
		limits.PixelCount, limits.ObjectCount, limits.PageCount = 50*1000*1000, 200000, 3000
		limits.HistoryByteCount = 8 * 1024 * 1024
	}
	return limits
}

// What the names' endings say.
var extensionKinds = map[string]Kind{
	".md": KindMarkdown, ".markdown": KindMarkdown, ".mdown": KindMarkdown,
	".csv": KindTable, ".tsv": KindTable, ".tab": KindTable,
	".xlsx": KindWorkbook, ".xlsm": KindWorkbook, ".xltx": KindWorkbook, ".xltm": KindWorkbook,
	".docx": KindWord, ".docm": KindWord, ".dotx": KindWord, ".dotm": KindWord,
	".png": KindPicture, ".jpg": KindPicture, ".jpeg": KindPicture, ".webp": KindPicture, ".heic": KindPicture, ".heif": KindPicture,
	".pdf": KindPdf,
}

// What a file is by its name and its bytes. The bytes win: a name can't make a file what it isn't, and only what both say
// is changed as it.
func KindOf(name string, content []byte) Kind {
	named := extensionKinds[strings.ToLower(path.Ext(name))]
	switch {
	case bytes.HasPrefix(content, []byte("PK\x03\x04")):
		if named == KindWorkbook || named == KindWord {
			return named
		}
		return KindOther
	case bytes.HasPrefix(content, []byte{0xd0, 0xcf, 0x11, 0xe0}):
		// a file of before 2007, or a newer one behind a password
		return KindOther
	case PictureFormat(content) != "":
		return KindPicture
	case pdfHeader(content) >= 0:
		return KindPdf
	case !isText(content):
		return KindOther
	case named == KindMarkdown || named == KindTable:
		return named
	}
	return KindText
}

// Whether content is an office file behind a password, which only its own program opens.
func HasPassword(name string, content []byte) bool {
	named := extensionKinds[strings.ToLower(path.Ext(name))]
	return (named == KindWorkbook || named == KindWord) && bytes.HasPrefix(content, []byte{0xd0, 0xcf, 0x11, 0xe0})
}

// UTF-8, or UTF-16 with its mark, which the editor shows and doesn't change.
func isText(content []byte) bool {
	if bytes.HasPrefix(content, []byte{0xfe, 0xff}) || bytes.HasPrefix(content, []byte{0xff, 0xfe}) {
		return len(content)%2 == 0
	}
	return bytes.IndexByte(content, 0) < 0 && utf8.Valid(content)
}

// A binary file that is open for changes.
type File interface {
	Kind() Kind
	// Makes one change. An error, a *Refused where the file is why, leaves everything as it was
	Do(step *Step) error
	// Takes back the last change that stands, and makes the last one taken back again. False for none
	Undo() bool
	Redo() bool
	CanUndo() bool
	CanRedo() bool
	// What was taken back can't be made again
	DropRedo()
	// Whether a change stands
	IsChanged() bool
	// The changes that stand, for Replay
	Steps() []byte
	// The file with its changes
	Content() ([]byte, error)
	// What the file has that isn't shown, Kept values
	KeptIds() []string
	// Rises with each change, undo and redo
	Revision() int64
}

// Opens a binary file for changes. name says no more than its ending. The error is an *OpenError where the file is why.
func Open(name string, content []byte, limits *Limits) (file File, err error) {
	defer mend(&err)
	switch KindOf(name, content) {
	case KindWorkbook:
		return OpenWorkbook(content, limits)
	case KindWord:
		return OpenWord(content, limits)
	case KindPicture:
		return OpenPicture(content, limits)
	case KindPdf:
		return OpenPdf(content, limits)
	}
	if HasPassword(name, content) {
		return nil, openError(ReadOnlyPassword)
	}
	return nil, openError(ReadOnlyDamaged)
}
