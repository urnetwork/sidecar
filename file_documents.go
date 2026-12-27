package sidecar

// What Sidecar asks about files that aren't plain text: Markdown, tables, workbooks, documents, pictures and PDF files.
// filedoc's Tools answers it. That package stands below this one, which may not import it, so whoever makes a Sidecar
// hands it in (SidecarSettings.FileDocuments). Without it only plain text can be changed, as if there were no others.
//
// Every file comes from strangers: an implementation bounds what it unpacks and runs nothing.
type FileDocuments interface {
	// What a file is, one of the FileKind values. Reads only the beginning and the end of content
	KindOf(name string, content []byte) string
	// The file with a person's steps on it, which their app made with the same package
	Apply(name string, content []byte, steps []byte) ([]byte, error)
	// theirs with the steps that a person made on base. ok is false where both changed the same place or it isn't sure
	Merge(name string, base []byte, steps []byte, theirs []byte) (merged []byte, ok bool)
	// The file as lines for whoever works with text, an agent or a preview. ok is false for one that has none, a picture
	Text(name string, content []byte) (text string, ok bool, err error)
	// The file changed so that its lines are text. The error's words are for whoever wrote them
	WithText(name string, content []byte, text string) ([]byte, error)
	// A picture without the place where it was taken. isFound is false for a file that doesn't say one
	WithoutLocation(content []byte) (out []byte, isFound bool)
}

// What a file is for the editor. FileKindOther is every file that only another app can change.
const (
	FileKindText     = "text"
	FileKindMarkdown = "markdown"
	FileKindTable    = "table"
	FileKindWorkbook = "workbook"
	FileKindWord     = "word"
	FileKindPicture  = "picture"
	FileKindPdf      = "pdf"
	FileKindOther    = "other"
)

// Whether a file of the kind is kept as its bytes, with steps on them, and not as text. "" is a kind that nobody told.
func fileKindIsBinary(kind string) bool {
	switch kind {
	case FileKindWorkbook, FileKindWord, FileKindPicture, FileKindPdf, FileKindOther:
		return true
	}
	return false
}
