//go:build !ios_extension && !sidecar_http && (!js || sidecar_page)

package sidecar

import (
	"os"
)

// The files of one scratch repository, and how they go: a directory of its own on the device's disk, or a page's memory,
// where directory is empty.
func programImportScratchFiles() (fileSystem GitFileSystem, directory string, close func(), err error) {
	fileSystem, directory, closeFiles, err := gitScratchFiles("", "ur-import-branch-")
	if err != nil {
		return nil, "", nil, err
	}
	return fileSystem, directory, func() { closeFiles() }, nil
}

// Where a pack that goes to the repository's host is made, beside the repository.
func (self *programImportScratch) packSpool() (EvsGitPackSpool, func(), error) {
	if self.directory == "" {
		return &templatePackSpool{}, func() {}, nil
	}
	spool, err := os.CreateTemp(self.directory, "pack-")
	if err != nil {
		return nil, nil, err
	}
	return spool, func() { spool.Close() }, nil
}
