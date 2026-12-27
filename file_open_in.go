//go:build !ios_extension && !sidecar_http

// The person's own editor that has a file open, as the file's card says it (DESIGN-COMPUTE §39.14: "Open in vim on
// dana-laptop"). A terminal names the editor as it gives it the file, in place or as a private copy, and the line goes
// when the editor returns, the session is left, or the terminal ended without a word. It is what this device's core
// knows of its own terminals: a card another device draws of a file here is made here (§39.18), so it says it too. An
// EVS file that another device's editor holds is known there alone, since nothing of it is written anywhere.
package sidecar

import (
	"path"
	"slices"
	"strings"
	"unicode"
)

// The name to show for an editor: its program's name, in one line and at most the settings' bytes. A command's
// directory and arguments may name what the person keeps, so none of them is kept.
func fileOpenInName(name string, settings *FileEditorSettings) string {
	name = strings.Map(func(char rune) rune {
		if unicode.IsPrint(char) {
			return char
		}
		return ' '
	}, name)
	name = path.Base(strings.ReplaceAll(strings.Join(strings.Fields(name), " "), `\`, "/"))
	if name == "." || name == "/" {
		return ""
	}
	return indexCutUtf8(name, settings.OpenInByteCount)
}

// Says which of the person's editors has the file, "" once none does.
func (self *fileEditors) openIn(editor *fileOpenSession, name string, exited func() bool) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	editor.openIn, editor.exited = name, exited
}

// A terminal gave the file of the editor id names to the person's own editor.
func (self *Sidecar) fileOpenedIn(id, name string, exited func() bool) {
	editor, err := self.editor(id)
	if err != nil {
		return
	}
	self.editors().openIn(editor, fileOpenInName(name, editor.session.settings), exited)
}

// Puts on a card the editor of this device's terminals that has its file.
func (self *Sidecar) fileCardOpenIn(card *FileCard, same func(editor *fileOpenSession) bool) {
	identity := self.Identity()
	if identity == nil {
		return
	}
	active := self.editors()
	var names []string
	active.stateLock.Lock()
	for _, editor := range active.sessions {
		if editor.device == identity.SidecarId && editor.openIn != "" && same(editor) && (editor.exited == nil || !editor.exited()) {
			names = append(names, editor.openIn)
		}
	}
	active.stateLock.Unlock()
	if len(names) == 0 {
		return
	}
	// two terminals may hold it, and a card says one of them, the same each time
	card.OpenIn, card.OpenOn = slices.Min(names), "this device"
	if label := agentsHostNames(self)(identity.SidecarId); label != "" {
		card.OpenOn = label
	}
}
