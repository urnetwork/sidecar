//go:build !ios_extension && !sidecar_http

// The editor's sessions for files that aren't plain text. An app has the file's bytes and makes steps on them with the
// same package that answers FileDocuments here; what crosses is the steps, or the whole file after another app changed
// it. A draft holds them in the place where a text file has its text.
package sidecar

import (
	"bytes"
	"encoding/base64"
	"fmt"
	"path"
	"strings"
	"time"
	"unicode/utf8"
)

// Largest file that isn't text and can be changed. Steps and the changed file are bounded by it too.
const fileDocumentByteCount = 16 * 1024 * 1024

// One change that a person's app hands over, for a draft or for Save.
type fileEditorChange struct {
	text string
	// a list of the steps on the version that was opened, JSON
	steps []byte
	// the whole file, from another app
	content []byte
	// a new file beside the open one, for a kind that can't be written: "Photo (edited).jpg"
	name string
}

// The defaults, with what this Sidecar knows of files that aren't text.
func (self *Sidecar) fileEditorSettings() *FileEditorSettings {
	settings := DefaultFileEditorSettings()
	if self.settings != nil {
		settings.Documents = self.settings.FileDocuments
	}
	return settings
}

// "" where nobody tells kinds apart: every file is text then.
func (self *FileEditorSettings) kind(name string, content []byte) string {
	if self.Documents == nil {
		return ""
	}
	return self.Documents.KindOf(path.Base(name), content)
}

// Why a file's bytes can't be a version that a person saves, "" where they can.
func (self *FileEditorSettings) refusal(name string, content []byte) string {
	if fileKindIsBinary(self.kind(name, content)) {
		if len(content) > fileDocumentByteCount {
			return fileTooLargeReason
		}
		return ""
	}
	return fileEditorDecode(content, self).reason
}

// How the file reads as text for a card, a notice or an agent, "" for one that has no text.
func (self *FileEditorSettings) projection(name string, content []byte) string {
	if !fileKindIsBinary(self.kind(name, content)) {
		return string(content)
	}
	text, ok, err := self.Documents.Text(path.Base(name), content)
	if err != nil || !ok {
		return ""
	}
	return text
}

// The same as bytes: a text's own, not a second copy.
func (self *FileEditorSettings) projected(name string, content []byte) []byte {
	if !fileKindIsBinary(self.kind(name, content)) {
		return content
	}
	return []byte(self.projection(name, content))
}

// What the record holds of a version, its text for whoever is told of it, and whether that covers a secret. One in a
// packed file is found in the file's text, and then the record holds that text without it.
func (self *FileEditorSettings) recorded(redactor *Redactor, version *fileEditorVersion) (held []byte, text []byte, isRedacted bool) {
	held, isRedacted = recordedFileText(redactor, version.data)
	if !fileKindIsBinary(self.kind(version.path, version.data)) {
		return held, held, isRedacted
	}
	text, isFound := recordedFileText(redactor, self.projected(version.path, version.data))
	if isFound {
		return text, text, true
	}
	return held, text, isRedacted
}

// A card's first lines. A large file isn't unpacked for them.
func (self *FileEditorSettings) preview(name string, content []byte) string {
	if !fileKindIsBinary(self.kind(name, content)) {
		return fileEditorDecode(content, self).preview(self)
	}
	const most = 2 * 1024 * 1024
	if len(content) > most {
		return ""
	}
	return fileEditorDecode([]byte(self.projection(name, content)), self).preview(self)
}

// Whether a draft's edit of a file is steps on it. No workbook, document, picture or PDF file begins as a list does.
func fileEditIsSteps(kind string, edit []byte) bool {
	return fileKindIsBinary(kind) && kind != FileKindOther && bytes.HasPrefix(edit, []byte("["))
}

// Whether a draft may hold edit for a file.
func (self *FileEditorSettings) draftFits(name string, base []byte, edit []byte) bool {
	kind := self.kind(name, base)
	if !fileKindIsBinary(kind) {
		return len(base) <= self.EditByteCount && self.refusal(name, base) == "" && self.refusal(name, edit) == ""
	}
	return len(base) <= fileDocumentByteCount && len(edit) <= fileDocumentByteCount && (fileEditIsSteps(kind, edit) || self.refusal(name, edit) == "")
}

// A draft of a large file is written less often: it holds the file that it starts from.
func (self *FileEditorSettings) draftInterval(base []byte) time.Duration {
	return self.DraftInterval + time.Duration(len(base)/(1024*1024))*time.Second
}

// What a draft keeps of a change on base.
func (self *fileEditorSession) editOf(base *fileEditorVersion, change *fileEditorChange) ([]byte, error) {
	kind := self.settings.kind(base.path, base.data)
	switch {
	case change.content != nil:
		if self.settings.refusal(base.path, change.content) != "" {
			return nil, ErrFileEditorReadOnly
		}
		return change.content, nil
	case change.steps != nil:
		if !fileEditIsSteps(kind, change.steps) || len(change.steps) > fileDocumentByteCount || !utf8.Valid(change.steps) {
			return nil, ErrFileEditorReadOnly
		}
		return change.steps, nil
	case fileKindIsBinary(kind):
		return nil, ErrFileEditorReadOnly
	}
	return fileEditorDecode(base.data, self.settings).encode(change.text)
}

// The file that edit makes of base.
func (self *fileEditorSession) fileOf(base *fileEditorVersion, edit []byte) ([]byte, error) {
	if !fileEditIsSteps(self.settings.kind(base.path, base.data), edit) {
		return edit, nil
	}
	content, err := self.settings.Documents.Apply(path.Base(base.path), base.data, edit)
	if err != nil {
		return nil, fmt.Errorf("%w: %w", ErrFileEditorReadOnly, err)
	}
	return content, nil
}

// Both changed a file that isn't text. ok is false where the person has to choose.
func (self *fileEditorSession) mergeDocument(edit []byte, current *fileEditorVersion) (merged []byte, ok bool) {
	kind := self.settings.kind(self.base.path, self.base.data)
	if !fileEditIsSteps(kind, edit) || self.settings.kind(current.path, current.data) != kind {
		return nil, false
	}
	return self.settings.Documents.Merge(path.Base(self.base.path), self.base.data, edit, current.data)
}

// The file that a save of edit writes, where the open file or the current one isn't text. No output where the person has
// to choose.
func (self *fileEditorSession) documentOutput(edit []byte, choice string, current *fileEditorVersion) (output []byte, state string, err error) {
	isSteps := fileEditIsSteps(self.settings.kind(self.base.path, self.base.data), edit)
	// their own steps made the current version of base, and these are the same ones and more
	isBase := self.base.token == current.token || self.own != "" && self.own == current.token
	if choice != "" || isBase || !isSteps {
		if output, err = self.fileOf(self.base, edit); err != nil || choice != "" || isBase || bytes.Equal(output, current.data) {
			return output, "saved", err
		}
	}
	// steps on a file that changed since are made on that one
	merged, ok := self.mergeDocument(edit, current)
	if !ok {
		return nil, "", nil
	}
	return merged, "merged", nil
}

// The bytes that an app needs of a file that isn't text: the version itself and what isn't saved of it.
func (self *fileEditorSession) documentResult(out *FileEditorResult, version *fileEditorVersion, edit []byte) {
	out.Text, out.ReadOnly = "", version.viewOnly
	out.Content = version.data
	out.DraftIntervalMillis = self.settings.draftInterval(version.data).Milliseconds()
	if fileEditIsSteps(out.Kind, edit) {
		out.Steps = edit
	} else if !bytes.Equal(edit, version.data) {
		out.Edited = edit
	}
}

// Whoever can only show text, a terminal, gets the file's lines to read in the place of its bytes.
func (self *FileEditorResult) withoutDocument(settings *FileEditorSettings) {
	if fileKindIsBinary(self.Kind) {
		if self.ReadOnly == "" {
			self.ReadOnly = fileNotEditableReason
			if text := fileEditorDecode(self.Content, settings); text.foreign {
				self.ReadOnly = text.reason
			}
		}
		if self.Content != nil {
			self.Text = settings.projection(self.Path, self.Content)
		}
		self.Content, self.Steps, self.Edited = nil, nil, nil
	}
}

// A terminal shows no picture and no other file without text, so it hands that over from the card, which says why.
func (self *FileCard) withoutDocument() {
	if self.NoText != "" {
		self.HandOver, self.ReadOnly, self.NoText = true, self.NoText, ""
	}
}

// The names of new files beside name, in the order they are tried: "Photo (edited).jpg", "Photo (edited 2).jpg".
func fileEditorNamesBeside(name string, beside string) ([]string, error) {
	stem, ok := strings.CutSuffix(strings.TrimSuffix(beside, path.Ext(beside)), " (edited)")
	base := path.Base(name)
	if !ok || path.Base(beside) != beside || stem != strings.TrimSuffix(base, path.Ext(base)) || path.Ext(beside) != ".jpg" && path.Ext(beside) != ".png" {
		return nil, ErrFileEditorReadOnly
	}
	if extension := strings.ToLower(path.Ext(name)); extension != ".heic" && extension != ".heif" && extension != ".webp" {
		// others are saved under their own name
		return nil, ErrFileEditorReadOnly
	}
	names := []string{path.Join(path.Dir(name), beside)}
	for i := 2; i <= 20; i += 1 {
		names = append(names, path.Join(path.Dir(name), fmt.Sprintf("%s (edited %d)%s", stem, i, path.Ext(beside))))
	}
	return names, nil
}

// Every file that whoever has the picture name open may make of it, none for a file that is saved under its own name.
func fileEditorPicturesBeside(name string) []string {
	if extension := strings.ToLower(path.Ext(name)); extension != ".heic" && extension != ".heif" && extension != ".webp" {
		return nil
	}
	all := []string{}
	for _, extension := range []string{".jpg", ".png"} {
		names, _ := fileEditorNamesBeside(name, strings.TrimSuffix(path.Base(name), path.Ext(name))+" (edited)"+extension)
		all = append(all, names...)
	}
	return all
}

// How a version crosses to a host: bytes that aren't text only as base64, since JSON would change them.
func fileSessionSaveFields(base string, content []byte) map[string]any {
	if utf8.Valid(content) {
		return map[string]any{"base": base, "text": string(content)}
	}
	return map[string]any{"base": base, "text": base64.StdEncoding.EncodeToString(content), "text_encoding": "base64"}
}

// A file that isn't text and wouldn't fit the line that a save is.
func (self *FileEditorSettings) isPastLine(name string, content []byte) bool {
	const envelope = 256 * 1024
	return fileKindIsBinary(self.kind(name, content)) && base64.StdEncoding.EncodedLen(len(content)) > self.SessionLineByteCount-envelope
}
