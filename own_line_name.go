//go:build !ios_extension && !sidecar_http

package sidecar

import "github.com/urnetwork/sidecar/ownline"

// Somebody's name in a sentence of ours: a file's, a repository's, a branch's, a column's or a device's. It is one line that
// begins none as ours do, whatever the name holds (package ownline). Text that is shown as text, as a line of a file is, goes
// through harnessNoteLine or HarnessSanitizeLine.
func harnessShownName(name string) string { return ownline.Name(name) }

// The same as a word of a command: in quotes where a shell would read it as more than a word.
func harnessNoteWord(name string) string { return ownline.Word(name) }

// A name between the marks that git's own messages put around it, or as it is typed where it can't stand as it is.
func gitQuotedName(name string) string {
	if shown := harnessShownName(name); shown != name {
		return shown
	}
	return "'" + name + "'"
}
