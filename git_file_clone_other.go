//go:build !ios_extension && !sidecar_http && !linux && !darwin

package sidecar

import (
	"io/fs"
	"os"
)

// Nothing here shares blocks between files.
func gitCloneFile(source *os.File, root *os.Root, name string, perm fs.FileMode) (bool, error) {
	return false, nil
}
