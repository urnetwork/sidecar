//go:build !js && !ios_extension && !sidecar_http

// Native record journals have exactly two levels, the log and then its numbered files.
package sidecar

import (
	"errors"
	"io"
	"io/fs"
	"math"
	"os"
	"path/filepath"
)

// Count one bounded batch of encrypted file sizes at a time. Concurrent acknowledgments can
// remove a file between its directory read and stat. A deeper directory or a link is not a journal.
func (self *osStoreBackend) CountJournalBytes(directory string, batch int) (int64, error) {
	path, err := self.osPath(directory)
	if err != nil {
		return 0, err
	}
	if batch <= 0 {
		return 0, ErrSidecarStoreFailed
	}
	var total int64
	err = sessionJournalDirectory(path, batch, func(log fs.DirEntry) error {
		if !log.IsDir() {
			return ErrSidecarStoreFailed
		}
		return sessionJournalDirectory(filepath.Join(path, log.Name()), batch, func(file fs.DirEntry) error {
			info, err := file.Info()
			if errors.Is(err, fs.ErrNotExist) {
				return nil
			}
			if err != nil {
				return storeFault(err)
			}
			if !info.Mode().IsRegular() || info.Size() < 0 {
				return ErrSidecarStoreFailed
			}
			total += min(info.Size(), math.MaxInt64-total)
			return nil
		})
	})
	return total, err
}

// Visit a directory in filesystem order and hold only one page. A missing log has no pending entries.
func sessionJournalDirectory(path string, batch int, visit func(fs.DirEntry) error) error {
	dir, err := os.Open(path)
	if errors.Is(err, fs.ErrNotExist) {
		return nil
	}
	if err != nil {
		return storeFault(err)
	}
	defer dir.Close()
	for {
		entries, err := dir.ReadDir(batch)
		for _, entry := range entries {
			if err := visit(entry); err != nil {
				return err
			}
		}
		if err == io.EOF {
			return nil
		}
		if err != nil {
			return storeFault(err)
		}
	}
}
