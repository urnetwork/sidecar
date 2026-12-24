//go:build !ios_extension && !sidecar_http && !js && !unix

package sidecar

import "io/fs"

// Always: the directory for temporary files is each user's own here.
func harnessFolderOurs(info fs.FileInfo) bool {
	return true
}
