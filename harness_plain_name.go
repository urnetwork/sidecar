//go:build !ios_extension && !sidecar_http

package sidecar

import (
	"strings"
	"unicode"
	"unicode/utf8"
)

// The longest name that a line of the Harness's own shows, in characters.
const harnessPlainNameCharCount = 96

// Whether a line of the Harness's own may show name as it is. A file's or a repository's name is somebody's text, and a line
// that begins with [sidecar] is read as sidecar's word: one that holds a space or a mark of a sentence could say something
// there, so it is counted and not shown. Letters of every script are plain.
func harnessPlainName(name string) bool {
	if name == "" || harnessPlainNameCharCount < utf8.RuneCountInString(name) || !utf8.ValidString(name) {
		return false
	}
	// a repository that nobody named goes by its id
	unnamed, isUnnamed := strings.CutPrefix(name, evsPlaceRoot+"/"+repoIdPrefix)
	if !isUnnamed {
		unnamed = name
	}
	for _, c := range unnamed {
		if !unicode.IsLetter(c) && !unicode.IsMark(c) && !unicode.IsDigit(c) && !strings.ContainsRune("/._-+@~", c) {
			return false
		}
	}
	return HarnessSanitizeLine(name) == name
}

// name as a line of the Harness's own may show it to the model in this run, false for one that is only counted: not plain,
// or a value that the person keeps from models.
func (self *HarnessRun) plainName(name string) bool {
	return harnessPlainName(name) && self.checkedText(name) == name
}
