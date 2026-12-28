//go:build !sidecar_http && !ios_extension

// Names that every system can hold, for the files of a takeout: Windows' and a memory stick's rules are the strictest, and
// the person may open the copy anywhere. A name that keeps to them stays as it is. Any other is changed as little as it
// takes and gets a mark of six letters and digits from the whole name, so two that become alike stay two, and the same name
// is the same at every run. index.csv has both.

package sidecar

import (
	"crypto/sha256"
	"encoding/hex"
	"strings"
	"unicode/utf8"
)

const (
	// The longest part of a path, in bytes and so in no system too long, its mark and ending in it.
	takeoutNamePartByteCount = 180
	// The longest ending that a shortened name keeps.
	takeoutNameEndingByteCount = 16
)

// Names that Windows keeps for devices, whatever their ending.
var takeoutReservedNames = map[string]bool{
	"con": true, "prn": true, "aux": true, "nul": true,
	"com1": true, "com2": true, "com3": true, "com4": true, "com5": true, "com6": true, "com7": true, "com8": true, "com9": true,
	"lpt1": true, "lpt2": true, "lpt3": true, "lpt4": true, "lpt5": true, "lpt6": true, "lpt7": true, "lpt8": true, "lpt9": true,
}

// One part of a path as every system can hold it.
func takeoutNamePart(name string) string {
	built := strings.Builder{}
	for index := 0; index < len(name); {
		char, size := utf8.DecodeRuneInString(name[index:])
		index += size
		switch {
		case char == utf8.RuneError && size <= 1, char < 0x20, 0x7f <= char && char < 0xa0, strings.ContainsRune(`<>:"/\|?*`, char),
			0x202a <= char && char <= 0x202e, 0x2066 <= char && char <= 0x2069:
			// the last two turn the text's direction, and so an ending into another
			built.WriteByte('_')
		default:
			built.WriteRune(char)
		}
	}
	portable := strings.TrimRight(built.String(), ". ")
	portable = strings.TrimLeft(portable, " ")
	stem, _, _ := strings.Cut(portable, ".")
	switch {
	case portable == "":
		portable = "_"
	case takeoutReservedNames[strings.ToLower(strings.TrimRight(stem, " "))]:
		portable = "_" + portable
	case strings.HasPrefix(portable, storageDirFolderTempPrefix):
		// what a file on its way in is called
		portable = "_" + portable
	}
	if portable == name && len(portable) <= takeoutNamePartByteCount {
		return portable
	}
	return takeoutNameMarked(portable, name)
}

// name with a mark of original before its ending, at most takeoutNamePartByteCount long.
func takeoutNameMarked(name string, original string) string {
	stem, ending := name, ""
	if at := strings.LastIndexByte(name, '.'); 0 < at && len(name)-at <= takeoutNameEndingByteCount {
		stem, ending = name[:at], name[at:]
	}
	sum := sha256.Sum256([]byte(original))
	mark := "~" + hex.EncodeToString(sum[:3])
	if limit := takeoutNamePartByteCount - len(ending) - len(mark); limit < len(stem) {
		stem = strings.ToValidUTF8(stem[:limit], "")
	}
	return strings.TrimRight(stem, " ") + mark + ending
}

// The names of one folder of a copy and what is below it: two paths that differ in the case of their letters alone, which
// Windows and macOS take for one, stay two. Paths come in one order at every run. Not safe for concurrent use.
type takeoutNames struct {
	// the first original path of each portable one, by the hash of the letters in one case
	taken map[[16]byte][16]byte
}

// The names of a copy that has none yet.
func newTakeoutNames() *takeoutNames {
	return &takeoutNames{taken: map[[16]byte][16]byte{}}
}

// The portable path for path, whose parts '/' separates. A folder keeps its portable name for all that is in it.
func (self *takeoutNames) path(path string) string {
	portable, original := "", ""
	for part := range strings.SplitSeq(path, "/") {
		original += "/" + part
		name := takeoutNamePart(part)
		if !self.take(portable+"/"+name, original) {
			name = takeoutNameMarked(name, original)
			self.take(portable+"/"+name, original)
		}
		portable += "/" + name
	}
	return portable[1:]
}

// Whether portable is original's: nobody had it, or original does.
func (self *takeoutNames) take(portable string, original string) bool {
	hash := func(text string) [16]byte {
		sum := sha256.Sum256([]byte(text))
		return [16]byte(sum[:16])
	}
	key, holder := hash(strings.ToLower(portable)), hash(original)
	if held, ok := self.taken[key]; ok {
		return held == holder
	}
	self.taken[key] = holder
	return true
}
