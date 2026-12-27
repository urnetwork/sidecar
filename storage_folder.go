//go:build !sidecar_http && !ios_extension

// The folder an export is written to and an import reads (D-EVS-79; §11.13.1's export): three calls over names, which
// the sdk adapts to what a phone hands an app (a document tree, a security-scoped folder), and NewStorageDirFolder
// for a directory of this system's.
//
//	names   relative, '/' between parts, no part empty, "." or "..", and no backslash or NUL
//	create  a file appears under its name whole or not at all: its writer's Commit puts it there in place of any
//	        before it. What a killed writer leaves is listed like any file, under a name no object has, and a resumed
//	        export removes it
//	read    an import opens and lists, and calls nothing else, so it never changes the export it reads
//	remove  optional (StorageFolderRemover): a folder that cannot remove gives a killed export no resume, since the
//	        rerun could not clear what the store no longer holds, and the export starts a new directory instead

package sidecar

import (
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path"
	"path/filepath"
	"strings"
	"time"
)

// A name a folder cannot hold.
var ErrStorageFolderName = errors.New("storage folder: a name it cannot hold")

// A file being written to a folder.
type StorageFolderWriter interface {
	io.Writer
	// Puts the file under its name whole, in place of any before it, as durable as the folder can make it.
	Commit() error
	// Discards the file. After Commit it does nothing.
	Abort()
}

// A folder: see the file header. Safe for concurrent use.
type StorageFolder interface {
	// A new file at name, its directories made as needed.
	CreateFile(name string) (StorageFolderWriter, error)
	// The file at name and its size; fs.ErrNotExist for none.
	OpenFile(name string) (io.ReadCloser, int64, error)
	// Every file under the directory prefix, "" for the whole folder, in no order, with its size. visit's error ends
	// the walk and is answered. A prefix that is not there holds none.
	ListFiles(prefix string, visit func(name string, byteCount int64) error) error
}

// A folder that removes files too.
type StorageFolderRemover interface {
	// Removes the file at name, and each directory it leaves empty; none there is nil.
	RemoveFile(name string) error
}

// How many entries of a directory a listing reads at a time.
const storageDirFolderReadCount = 256

// What a file being written is named until its Commit, beside its own name.
const storageDirFolderTempPrefix = ".part-"

// Whether name is one a folder holds.
func storageFolderNameValid(name string) bool {
	if name == "" || strings.ContainsAny(name, "\\\x00") {
		return false
	}
	for part := range strings.SplitSeq(name, "/") {
		if part == "" || part == "." || part == ".." {
			return false
		}
	}
	return true
}

// A directory of this system's as a folder. Every name is opened under the directory, a part at a time, so no name
// leaves it and none is too long for the system. The directory is open only while a call or a file being written
// needs it, so a folder kept between exports keeps no disk from being ejected.
type storageDirFolder struct {
	path string
}

// The directory at path as a folder. It is made at the first file created in it, so reading one that is not there
// makes nothing.
func NewStorageDirFolder(path string) (StorageFolder, error) {
	if path == "" {
		return nil, fmt.Errorf("%w: no directory", ErrStorageFolderName)
	}
	absolute, err := filepath.Abs(path)
	if err != nil {
		return nil, err
	}
	return &storageDirFolder{path: absolute}, nil
}

// The directory, opened for one use, which closes it; made first where create asks. fs.ErrNotExist where it is not
// there.
func (self *storageDirFolder) open(create bool) (*os.Root, error) {
	if create {
		if err := os.MkdirAll(self.path, 0o700); err != nil {
			return nil, err
		}
	}
	return os.OpenRoot(self.path)
}

// A new file at name: see StorageFolder.
func (self *storageDirFolder) CreateFile(name string) (StorageFolderWriter, error) {
	if !storageFolderNameValid(name) {
		return nil, fmt.Errorf("%w: %q", ErrStorageFolderName, name)
	}
	root, err := self.open(true)
	if err != nil {
		return nil, err
	}
	writer, err := createStorageDirFolderFile(root, name)
	if err != nil {
		root.Close()
		return nil, err
	}
	return writer, nil
}

// A new file at name under root, which the writer closes at its Commit or Abort.
func createStorageDirFolderFile(root *os.Root, name string) (*storageDirFolderWriter, error) {
	directory := path.Dir(name)
	if directory != "." {
		if err := root.MkdirAll(filepath.FromSlash(directory), 0o700); err != nil {
			return nil, err
		}
	}
	random := make([]byte, 8)
	if _, err := rand.Read(random); err != nil {
		return nil, err
	}
	temp := path.Join(directory, storageDirFolderTempPrefix+hex.EncodeToString(random))
	file, err := root.OpenFile(filepath.FromSlash(temp), os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		return nil, err
	}
	return &storageDirFolderWriter{root: root, file: file, temp: temp, name: name}, nil
}

// A file of a directory being written under its temp name. It holds the directory open until its Commit or Abort.
type storageDirFolderWriter struct {
	root *os.Root
	file *os.File
	temp string
	name string
	done bool
	// the file's time once it is committed, zero for when it was written
	modified time.Time
}

// Gives the file a time, which Commit sets as well as the file system can.
func (self *storageDirFolderWriter) SetTime(modified time.Time) {
	self.modified = modified
}

// Appends p.
func (self *storageDirFolderWriter) Write(p []byte) (int, error) {
	if self.done {
		return 0, fs.ErrClosed
	}
	return self.file.Write(p)
}

// Syncs the file and gives it its name. A sync that fails fails the file; its directory's sync is best effort, since
// not every file system a person exports to takes one.
func (self *storageDirFolderWriter) Commit() error {
	if self.done {
		return fs.ErrClosed
	}
	self.done = true
	defer self.root.Close()
	err := self.file.Sync()
	if closeErr := self.file.Close(); err == nil {
		err = closeErr
	}
	if err == nil && !self.modified.IsZero() {
		self.root.Chtimes(filepath.FromSlash(self.temp), self.modified, self.modified)
	}
	if err == nil {
		err = self.root.Rename(filepath.FromSlash(self.temp), filepath.FromSlash(self.name))
	}
	if err != nil {
		self.root.Remove(filepath.FromSlash(self.temp))
		return err
	}
	if directory, err := self.root.Open(filepath.FromSlash(path.Dir(self.name))); err == nil {
		directory.Sync()
		directory.Close()
	}
	return nil
}

// Discards the file unless it was committed.
func (self *storageDirFolderWriter) Abort() {
	if self.done {
		return
	}
	self.done = true
	self.file.Close()
	self.root.Remove(filepath.FromSlash(self.temp))
	self.root.Close()
}

// The file at name: see StorageFolder.
func (self *storageDirFolder) OpenFile(name string) (io.ReadCloser, int64, error) {
	if !storageFolderNameValid(name) {
		return nil, 0, fmt.Errorf("%w: %q", ErrStorageFolderName, name)
	}
	root, err := self.open(false)
	if err != nil {
		return nil, 0, err
	}
	// the file stays open once the directory is closed
	defer root.Close()
	file, err := root.Open(filepath.FromSlash(name))
	if err != nil {
		return nil, 0, err
	}
	info, err := file.Stat()
	if err != nil {
		file.Close()
		return nil, 0, err
	}
	if !info.Mode().IsRegular() {
		file.Close()
		return nil, 0, fmt.Errorf("%w: %s is no file", fs.ErrNotExist, name)
	}
	return file, info.Size(), nil
}

// Every file under prefix: see StorageFolder. It holds storageDirFolderReadCount entries of a directory at a time.
func (self *storageDirFolder) ListFiles(prefix string, visit func(name string, byteCount int64) error) error {
	if prefix != "" && !storageFolderNameValid(prefix) {
		return fmt.Errorf("%w: %q", ErrStorageFolderName, prefix)
	}
	root, err := self.open(false)
	if errors.Is(err, fs.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	defer root.Close()
	return self.list(root, prefix, visit)
}

// Visits the files under one directory, "" for the folder's own.
func (self *storageDirFolder) list(root *os.Root, directory string, visit func(name string, byteCount int64) error) error {
	opened := "."
	if directory != "" {
		opened = filepath.FromSlash(directory)
	}
	file, err := root.Open(opened)
	if errors.Is(err, fs.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	defer file.Close()
	for {
		entries, err := file.ReadDir(storageDirFolderReadCount)
		for _, entry := range entries {
			name := entry.Name()
			if directory != "" {
				name = directory + "/" + name
			}
			switch {
			case entry.IsDir():
				if err := self.list(root, name, visit); err != nil {
					return err
				}
			case entry.Type().IsRegular():
				info, err := entry.Info()
				if errors.Is(err, fs.ErrNotExist) {
					continue
				}
				if err != nil {
					return err
				}
				if err := visit(name, info.Size()); err != nil {
					return err
				}
			}
		}
		if err == io.EOF {
			return nil
		}
		if err != nil {
			return err
		}
	}
}

// Removes the file at name: see StorageFolderRemover.
func (self *storageDirFolder) RemoveFile(name string) error {
	if !storageFolderNameValid(name) {
		return fmt.Errorf("%w: %q", ErrStorageFolderName, name)
	}
	root, err := self.open(false)
	if errors.Is(err, fs.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	defer root.Close()
	if err := root.Remove(filepath.FromSlash(name)); err != nil && !errors.Is(err, fs.ErrNotExist) {
		return err
	}
	// a directory left empty goes too; one that is not stays, which ends the climb
	for directory := path.Dir(name); directory != "."; directory = path.Dir(directory) {
		if err := root.Remove(filepath.FromSlash(directory)); err != nil {
			break
		}
	}
	return nil
}
