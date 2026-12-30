//go:build !sidecar_http && !ios_extension

// Where a takeout's things go (takeout_run.go): files in a folder, or ZIP files of a bounded size for a phone's picked
// folder and for a browser, where a folder of many files can't be had.
//
//	folder    each thing a file, there whole or not at all, with the time it has in Sidecar
//	archives  each a ZIP file that opens by itself, all with the same folders, so that unpacking them into one place gives
//	          the folder's copy. One is written at a time, and what it is to have is read into this device's sealed scratch
//	          space first, since a ZIP file that is being written can't take anything back. What is larger than
//	          takeoutAloneByteCount goes straight into an archive of its own
//
// An error of the place is a *TakeoutError; every other one is the thing's own, and the next thing goes on.

package sidecar

import (
	"archive/zip"
	"compress/flate"
	"context"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"time"
)

const (
	// The most things of one archive, whose names are in memory until it is whole.
	takeoutArchiveCount = 8192
	// What goes into an archive of its own, unread before.
	takeoutAloneByteCount = 64 * 1024 * 1024
	// What a thing read before it is written takes of memory; the rest is in the sealed scratch space.
	takeoutSpoolByteCount = 1024 * 1024
	// The room that a file takes beside its bytes.
	takeoutFileOverheadByteCount = 4 * 1024
	// The files beside the parts' folders.
	takeoutReadmeName = "README.txt"
	takeoutIndexName  = "index.csv"
	// In a folder copy that isn't whole.
	takeoutUnfinishedName = "UNFINISHED.txt"
)

// A folder's writer that can give its file a time (StorageFolderWriter). Commit sets it.
type takeoutTimedWriter interface {
	SetTime(modified time.Time)
}

// The place isn't there any more, a disk that was taken out among them.
var errTakeoutPlaceGone = errors.New("takeout: the place is gone")

// An error of the place the copy goes to.
func takeoutPlaceError(err error) error {
	if err == nil {
		return nil
	}
	if refused := (*TakeoutError)(nil); errors.As(err, &refused) {
		return err
	}
	if gitDiskFull(err) || errors.Is(err, ErrStorageDiskFull) {
		return &TakeoutError{Problem: TakeoutProblemNoRoom, Err: err}
	}
	if errors.Is(err, errTakeoutPlaceGone) {
		return &TakeoutError{Problem: TakeoutProblemFolderGone, Err: err}
	}
	return &TakeoutError{Problem: TakeoutProblemFolder, Err: err}
}

// Tells the place's errors from those of what is read, and counts.
type takeoutWriter struct {
	ctx   context.Context
	out   io.Writer
	count int64
	// the place's
	err error
	// each write's bytes, nil for nobody
	told func(byteCount int64)
}

// Writes on while the takeout goes on, counting the bytes and keeping the first error.
func (self *takeoutWriter) Write(p []byte) (int, error) {
	if self.err == nil && self.ctx.Err() != nil {
		return 0, self.ctx.Err()
	}
	if self.err != nil {
		return 0, self.err
	}
	count, err := self.out.Write(p)
	self.count += int64(count)
	if self.told != nil {
		self.told(int64(count))
	}
	if err != nil {
		self.err = takeoutPlaceError(err)
	}
	return count, self.err
}

// Writes a file of its own at name, whole or not at all.
func takeoutWriteFile(ctx context.Context, folder StorageFolder, name string, modified time.Time, told func(byteCount int64), write func(ctx context.Context, out io.Writer) error) (int64, error) {
	file, err := folder.CreateFile(name)
	if err != nil {
		return 0, takeoutPlaceError(err)
	}
	defer file.Abort()
	if timed, ok := file.(takeoutTimedWriter); ok && !modified.IsZero() {
		timed.SetTime(modified)
	}
	out := &takeoutWriter{ctx: ctx, out: file, told: told}
	if err := write(ctx, out); err != nil {
		if out.err != nil {
			return 0, out.err
		}
		return 0, err
	}
	if out.err != nil {
		return 0, out.err
	}
	if err := ctx.Err(); err != nil {
		return 0, err
	}
	return out.count, takeoutPlaceError(file.Commit())
}

// Whether the folder has a file of that size at name.
func takeoutFileStands(folder StorageFolder, name string, byteCount int64) bool {
	file, size, err := folder.OpenFile(name)
	if err != nil {
		return false
	}
	file.Close()
	return byteCount < 0 || size == byteCount
}

// Removes the file at name where the folder can. fs.ErrNotExist is nil.
func takeoutRemoveFile(folder StorageFolder, name string) error {
	remover, ok := folder.(StorageFolderRemover)
	if !ok {
		return &TakeoutError{Problem: TakeoutProblemFolder, Err: errors.New("the folder can't remove a file")}
	}
	if err := remover.RemoveFile(name); err != nil && !errors.Is(err, fs.ErrNotExist) {
		return takeoutPlaceError(err)
	}
	return nil
}

// The ZIP file being written.
type takeoutArchive struct {
	folder StorageFolder
	name   string
	number int
	file   StorageFolderWriter
	out    *takeoutWriter
	zip    *zip.Writer
	count  int
}

// The name of an archive: prefix, which names the copy, and its number.
func takeoutArchiveName(prefix string, number int) string {
	return fmt.Sprintf("%s-%03d.zip", prefix, number)
}

// Creates the next ZIP file of the takeout, with fast compression.
func newTakeoutArchive(ctx context.Context, folder StorageFolder, prefix string, number int) (*takeoutArchive, error) {
	name := takeoutArchiveName(prefix, number)
	file, err := folder.CreateFile(name)
	if err != nil {
		return nil, takeoutPlaceError(err)
	}
	out := &takeoutWriter{ctx: ctx, out: file}
	archive := &takeoutArchive{folder: folder, name: name, number: number, file: file, out: out, zip: zip.NewWriter(out)}
	archive.zip.RegisterCompressor(zip.Deflate, func(out io.Writer) (io.WriteCloser, error) {
		return flate.NewWriter(out, flate.BestSpeed)
	})
	return archive, nil
}

// Adds one thing. After an error of any kind the archive is only to be aborted.
func (self *takeoutArchive) add(name string, modified time.Time, packed bool, write func(out io.Writer) error) (int64, error) {
	header := &zip.FileHeader{Name: name, Method: zip.Deflate, Modified: modified}
	if packed {
		header.Method = zip.Store
	}
	entry, err := self.zip.CreateHeader(header)
	if err != nil {
		return 0, takeoutPlaceError(err)
	}
	counted := &evsCountingWriter{writer: entry}
	if err := write(counted); err != nil {
		if self.out.err != nil {
			return 0, self.out.err
		}
		return 0, err
	}
	self.count += 1
	return counted.count, self.out.err
}

// What it has so far, without what the compressor holds.
func (self *takeoutArchive) byteCount() int64 {
	return self.out.count
}

// Puts it in its place whole.
func (self *takeoutArchive) commit() error {
	if err := self.zip.Close(); err != nil {
		return takeoutPlaceError(err)
	}
	return takeoutPlaceError(self.file.Commit())
}

// Throws the unfinished ZIP file away.
func (self *takeoutArchive) abort() {
	self.file.Abort()
}
