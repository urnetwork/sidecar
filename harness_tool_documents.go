//go:build !ios_extension && !sidecar_http

// An agent's read, edit and write of a workbook, a document or a form: the tools work with the file's lines
// (FileDocuments.Text), and a change of the lines becomes a change of the file. What the lines don't show, a chart or a
// comment, stays. The app's editor makes its changes with the same package.
package sidecar

import (
	"bytes"
	"fmt"
	"io"
	"path"
	"strings"
)

// The lines of the file in data. isDocument is false for a file that is text, or that has none.
func harnessDocumentLines(documents FileDocuments, name string, data []byte) (text string, isDocument bool, err error) {
	if documents == nil || len(data) > fileDocumentByteCount {
		return "", false, nil
	}
	kind := documents.KindOf(path.Base(name), data)
	if !fileKindIsBinary(kind) || kind == FileKindOther || kind == FileKindPicture {
		return "", false, nil
	}
	text, isDocument, err = documents.Text(path.Base(name), data)
	if err != nil {
		return "", false, fmt.Errorf("%s: %w", name, err)
	}
	return text, isDocument, nil
}

// What a read of the lines tells of them, so that an edit of them is one that the file can take.
func harnessDocumentNote(documents FileDocuments, name string, data []byte) string {
	switch documents.KindOf(path.Base(name), data) {
	case FileKindWorkbook:
		return "[Shown as lines: \"# \" and a sheet's name, then each row's number and its cells apart by tabs. \"=A1*2 → 84\" is a formula and its result; write the formula. edit changes the cells and keeps everything else.]"
	case FileKindWord:
		return "[Shown as lines: each line is a paragraph, written as Markdown. edit changes the paragraphs and keeps everything else, also what isn't shown.]"
	}
	return "[Shown as lines: each line is a field of the form and what stands in it. edit fills the fields in.]"
}

// Reads a file for a tool as text: its own bytes, or its lines and a note about them.
func harnessReadableFile(documents FileDocuments, name string, file io.Reader) (reader io.Reader, note string, err error) {
	if documents == nil {
		return file, "", nil
	}
	switch strings.ToLower(path.Ext(name)) {
	case ".xlsx", ".xlsm", ".xltx", ".xltm", ".docx", ".docm", ".dotx", ".dotm", ".pdf":
	default:
		// the kinds that have lines go by these names
		return file, "", nil
	}
	data, err := io.ReadAll(io.LimitReader(file, fileDocumentByteCount+1))
	if err != nil {
		return nil, "", harnessWorkspaceError(err)
	}
	text, isDocument, err := harnessDocumentLines(documents, name, data)
	if err != nil {
		return nil, "", err
	}
	if !isDocument {
		return io.MultiReader(bytes.NewReader(data), file), "", nil
	}
	return strings.NewReader(text), harnessDocumentNote(documents, name, data), nil
}

// The file with its lines changed to text.
func harnessDocumentWith(documents FileDocuments, name string, data []byte, text string) ([]byte, error) {
	changed, err := documents.WithText(path.Base(name), data, text)
	if err != nil {
		return nil, fmt.Errorf("%s: %w", name, err)
	}
	return changed, nil
}
