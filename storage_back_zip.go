//go:build !sidecar_http && !ios_extension

// The .zip files of a takeout read as the one folder they hold together (storage_bring_back.go). Whoever hands a person an
// archive may have made it to do harm, so it is judged by what its own list says before a byte of it is unpacked, and no
// file of it is ever written under a name it chose:
//
//	names    as a folder's (storageFolderNameValid). One that climbs out, a link, or two of one name: the archive is refused
//	         whole, since a takeout has none of them
//	sizes    a file gives the bytes its list says and no more: one that unpacks to more, or to fewer, or to other bytes than
//	         its checksum, fails as damaged. A list that promises more than its bytes can hold is refused at once
//	bounds   the files of all archives, and the bytes of their lists, are counted while they are read
//
// The archives stay open until Close. Nothing is written.

package sidecar

import (
	"archive/zip"
	"context"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"path"
	"strings"
	"sync"
)

const (
	// The end of an archive's name.
	storageBackZipSuffix = ".zip"
	// 2,097,152: the most files the archives of one takeout hold together.
	storageBackZipFileMaxCount = 2 * 1024 * 1024
	// 1 GiB: the most bytes their lists take together.
	storageBackZipListMaxByteCount = 1024 * 1024 * 1024
	// The most that DEFLATE packs into a byte is 1,032 to 1.
	storageBackZipRatio = 1040
)

// The archives as a folder: see the file header. Safe for concurrent use.
type storageBackZips struct {
	storageImportReadOnly
	names   map[string]*zip.File
	closers []io.Closer
}

// The .zip files at picked's top, as the folder they hold; nil where there are none.
func openStorageBackZips(ctx context.Context, picked StorageFolder) (*storageBackZips, error) {
	archiveNames := []string{}
	if err := picked.ListFiles("", func(name string, byteCount int64) error {
		if !strings.Contains(name, "/") && strings.EqualFold(path.Ext(name), storageBackZipSuffix) {
			archiveNames = append(archiveNames, name)
		}
		return ctx.Err()
	}); err != nil {
		return nil, err
	}
	if len(archiveNames) == 0 {
		return nil, nil
	}
	zips := &storageBackZips{names: map[string]*zip.File{}}
	listByteCount := int64(storageBackZipListMaxByteCount)
	for _, name := range archiveNames {
		if err := zips.add(ctx, picked, name, &listByteCount); err != nil {
			zips.Close()
			return nil, err
		}
	}
	return zips, nil
}

// Takes the files of the archive at name, whose list may take listByteCount bytes.
func (self *storageBackZips) add(ctx context.Context, picked StorageFolder, name string, listByteCount *int64) error {
	file, byteCount, err := picked.OpenFile(name)
	if err != nil {
		return err
	}
	self.closers = append(self.closers, file)
	at, ok := file.(io.ReaderAt)
	if !ok {
		seeker, ok := file.(io.ReadSeeker)
		if !ok {
			return fmt.Errorf("%w: an archive that is read only in order", fs.ErrPermission)
		}
		at = &storageBackSeekerAt{seeker: seeker}
	}
	listing := &storageBackListReader{reader: at, remaining: listByteCount}
	archive, err := zip.NewReader(listing, byteCount)
	if err != nil {
		if listing.err != nil {
			return listing.err
		}
		return fmt.Errorf("%w: %s: %w", ErrStorageExportInvalid, "an archive that does not open", err)
	}
	listing.end()
	for _, entry := range archive.File {
		if err := ctx.Err(); err != nil {
			return err
		}
		if strings.HasSuffix(entry.Name, "/") && entry.UncompressedSize64 == 0 && storageFolderNameValid(strings.TrimSuffix(entry.Name, "/")) {
			continue
		}
		if err := storageBackZipJudge(entry); err != nil {
			return err
		}
		if _, held := self.names[entry.Name]; held {
			return fmt.Errorf("%w: an archive with two files of one name", ErrStorageExportInvalid)
		}
		if storageBackZipFileMaxCount <= len(self.names) {
			return fmt.Errorf("%w: archives of more than %d files", ErrStorageExportInvalid, storageBackZipFileMaxCount)
		}
		self.names[entry.Name] = entry
	}
	return nil
}

// Refuses a file by what its archive's list says of it.
func storageBackZipJudge(entry *zip.File) error {
	invalid := func(what string) error { return fmt.Errorf("%w: an archive with %s", ErrStorageExportInvalid, what) }
	size, packed := entry.UncompressedSize64, entry.CompressedSize64
	switch {
	case !storageFolderNameValid(entry.Name):
		return invalid("a file outside its folder")
	case !entry.Mode().IsRegular():
		return invalid("a link or a device")
	case entry.Flags&1 != 0:
		return invalid("a locked file")
	case 1<<62 < size || 1<<62 < packed:
		return invalid("a file of no size")
	case entry.Method == zip.Store && size != packed, entry.Method == zip.Deflate && storageBackZipRatio*(packed+1) < size:
		return invalid("a file larger than it can be")
	case entry.Method != zip.Store && entry.Method != zip.Deflate:
		return invalid("a file packed in another way")
	}
	return nil
}

// The file at name: see StorageFolder.
func (self *storageBackZips) OpenFile(name string) (io.ReadCloser, int64, error) {
	entry, ok := self.names[name]
	if !ok {
		return nil, 0, fs.ErrNotExist
	}
	body, err := entry.Open()
	if err != nil {
		return nil, 0, fmt.Errorf("%w: %w", ErrStorageExportInvalid, err)
	}
	return &storageBackZipBody{body: body, remaining: int64(entry.UncompressedSize64)}, int64(entry.UncompressedSize64), nil
}

// Every file under prefix: see StorageFolder.
func (self *storageBackZips) ListFiles(prefix string, visit func(name string, byteCount int64) error) error {
	for name, entry := range self.names {
		if prefix != "" && !strings.HasPrefix(name, prefix+"/") {
			continue
		}
		if err := visit(name, int64(entry.UncompressedSize64)); err != nil {
			return err
		}
	}
	return nil
}

// Closes the archives. Nothing reads them afterwards.
func (self *storageBackZips) Close() error {
	errs := []error{}
	for _, closer := range self.closers {
		errs = append(errs, closer.Close())
	}
	self.closers = nil
	return errors.Join(errs...)
}

// One file of an archive as it unpacks: the bytes its list says, then its end only where they were its bytes.
type storageBackZipBody struct {
	body      io.ReadCloser
	remaining int64
}

// Reads a file of the archive and fails where it unpacks to more or less than the archive's list says.
func (self *storageBackZipBody) Read(p []byte) (int, error) {
	if len(p) == 0 {
		return 0, nil
	}
	if self.remaining == 0 {
		// one byte past the end asks for the checksum, and finds a file that goes on
		extra := [1]byte{}
		for {
			count, err := self.body.Read(extra[:])
			switch {
			case 0 < count:
				return 0, fmt.Errorf("%w: a file that unpacks to more than it says", ErrStorageExportInvalid)
			case err == io.EOF:
				return 0, io.EOF
			case err != nil:
				return 0, fmt.Errorf("%w: %w", ErrStorageExportInvalid, err)
			}
		}
	}
	count, err := self.body.Read(p[:min(int64(len(p)), self.remaining)])
	self.remaining -= int64(count)
	switch {
	case err == io.EOF && 0 < self.remaining:
		return count, fmt.Errorf("%w: a file that is cut short", ErrStorageExportInvalid)
	case err == io.EOF:
		// its end is said once the next read has seen it
		return count, nil
	case err != nil:
		return count, fmt.Errorf("%w: %w", ErrStorageExportInvalid, err)
	}
	return count, nil
}

// Closes the file inside the archive.
func (self *storageBackZipBody) Close() error {
	return self.body.Close()
}

// An archive's bytes while its list is read, at most remaining of them.
type storageBackListReader struct {
	reader io.ReaderAt

	stateLock sync.Mutex
	// nil once the list is read
	remaining *int64
	err       error
}

// Reads the archives' lists within a limit on their size, so that a harmful archive can't make it read without end.
func (self *storageBackListReader) ReadAt(p []byte, offset int64) (int, error) {
	self.stateLock.Lock()
	if self.remaining != nil {
		if *self.remaining -= int64(len(p)); *self.remaining < 0 {
			self.err = fmt.Errorf("%w: archives with a list of more than %d bytes", ErrStorageExportInvalid, storageBackZipListMaxByteCount)
			self.stateLock.Unlock()
			return 0, self.err
		}
	}
	self.stateLock.Unlock()
	return self.reader.ReadAt(p, offset)
}

// The list is read: what follows are the files.
func (self *storageBackListReader) end() {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.remaining = nil
}

// A file that seeks, read at any offset, one read at a time.
type storageBackSeekerAt struct {
	lock   sync.Mutex
	seeker io.ReadSeeker
}

// Reads at an offset from a source that can only seek, one reader at a time.
func (self *storageBackSeekerAt) ReadAt(p []byte, offset int64) (int, error) {
	self.lock.Lock()
	defer self.lock.Unlock()
	if _, err := self.seeker.Seek(offset, io.SeekStart); err != nil {
		return 0, err
	}
	count, err := io.ReadFull(self.seeker, p)
	if err == io.ErrUnexpectedEOF {
		err = io.EOF
	}
	return count, err
}
