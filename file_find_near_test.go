//go:build !ios_extension && !sidecar_http

package sidecar

import (
	"strings"
	"testing"
)

// A search of names in vain says which names have some of its words or words like them, and neither tells nor counts one
// that the search itself withholds.
func TestNearFileNames(t *testing.T) {
	now := testHarnessTime
	sets := func() []*fileNameSet {
		rows := []*fileCandidate{}
		for name, file := range map[string]*FileName{
			"shed/Lamp list.md": {}, "shed/lamps/porch.md": {}, "shed/washing.csv": {}, "shed/loans 2026.csv": {},
			"mail/lamp offer.md": {Tainted: true}, "keys/lamp code.md": {},
		} {
			file.Path, file.Kind, file.FileId = name, "file", NewId()
			rows = append(rows, &fileCandidate{file: file, folded: fileFoldName(name)})
		}
		set := newFileNameSet(fileScope{where: 1}, "/evs/house/", rows...)
		set.deny = func(name string) bool { return strings.HasPrefix(name, "/evs/house/keys/") }
		return []*fileNameSet{set}
	}()
	for _, one := range [][2]string{
		{"*lamp loan*", `No name fits "*lamp loan*". The nearest:
  /evs/house/shed/Lamp list.md  1 of 2 words: lamp
  /evs/house/shed/loans 2026.csv  1 of 2 words: loan
Names that hold each word: lamp 1, loan 1`},
		{"washer*", `No name fits "washer*". The nearest:
  washing  in 1 name, as /evs/house/shed/washing.csv`},
		{"*zeppelin*", ""},
		{"*.py", ""},
		{"*code*", ""},
	} {
		if got := nearFileNames(t.Context(), FileFindArgs{Pattern: one[0]}, DefaultFileFindSettings(), now, sets); got != one[1] {
			t.Errorf("%s: got\n%s\nwant\n%s", one[0], got, one[1])
		}
	}
}
