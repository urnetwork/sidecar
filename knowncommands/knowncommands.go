// Package knowncommands is the list of command names that are public already: those of Debian's and Homebrew's packages, as
// tools/knowncommands took them. A report of the commands that ur bash is missing (DESIGN-COMPUTE §61.4) names only these.
// The device asks before it sends a name, and the api again before it keeps one. A device with an older list than the api's
// sends "other" for a newer name.
package knowncommands

import (
	"bytes"
	"compress/gzip"
	_ "embed"
	"io"
	"slices"
	"strings"
	"sync"
)

//go:embed names.gz
var packed []byte

var sortedNames = sync.OnceValue(func() []string {
	reader, err := gzip.NewReader(bytes.NewReader(packed))
	if err != nil {
		return nil
	}
	names, err := io.ReadAll(reader)
	if err != nil {
		return nil
	}
	return strings.Split(string(names), "\n")
})

// Whether a command of this very name is public. Without the list none is.
func IsKnown(name string) bool {
	_, ok := slices.BinarySearch(sortedNames(), name)
	return ok
}
