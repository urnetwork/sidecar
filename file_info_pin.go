//go:build !js && !sidecar_http && !ios_extension

package sidecar

import (
	"io/fs"
	"os"
)

// Reads now which file info is of, for an info that is kept and compared later. On Windows the os package reads that only
// at the info's first comparison, by its path, where another file may stand by then. False where it isn't there any more.
func PinFileInfo(info fs.FileInfo) bool {
	return os.SameFile(info, info)
}
