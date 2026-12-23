//go:build !ios_extension && !sidecar_http && !unix && !windows

package sidecar

import (
	"errors"
	"os"
)

// No lock between processes here, so no store: its commands keep their own objects.
func gitLockFile(file *os.File, exclusive bool) (bool, error) {
	return false, errors.ErrUnsupported
}
