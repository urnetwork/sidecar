package goapp

import (
	"bytes"
	"context"
	"crypto/sha256"
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
)

// Compiled packages in a folder of the device, so a second build compiles only what changed. Its files hold no secret
// and can go at any time. It keeps the newest maxByteCount bytes. Safe for concurrent use, also by several processes:
// each file is written beside its place and moved there, and one that doesn't match its own hash isn't used.
type DirectoryCompileCache struct {
	directory    string
	maxByteCount int64

	stateLock sync.Mutex
}

func NewDirectoryCompileCache(directory string, maxByteCount int64) *DirectoryCompileCache {
	return &DirectoryCompileCache{directory: directory, maxByteCount: maxByteCount}
}

const compiledSuffix = ".compiled"

func (self *DirectoryCompileCache) GetCompiled(key string) ([]byte, bool) {
	content, err := os.ReadFile(filepath.Join(self.directory, key+compiledSuffix))
	if err != nil || len(content) < sha256.Size {
		return nil, false
	}
	archive := content[sha256.Size:]
	hash := sha256.Sum256(archive)
	return archive, bytes.Equal(hash[:], content[:sha256.Size])
}

// Keeps the archive, or leaves it out where the folder can't be written: a build doesn't need its cache.
func (self *DirectoryCompileCache) PutCompiled(key string, archive []byte) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	hash := sha256.Sum256(archive)
	if err := writeFileWhole(filepath.Join(self.directory, key+compiledSuffix), hash[:], archive); err != nil {
		return
	}
	entries, err := os.ReadDir(self.directory)
	if err != nil {
		return
	}
	infos := []fs.FileInfo{}
	byteCount := int64(0)
	for _, entry := range entries {
		info, err := entry.Info()
		if err != nil || !strings.HasSuffix(entry.Name(), compiledSuffix) {
			continue
		}
		infos = append(infos, info)
		byteCount += info.Size()
	}
	slices.SortFunc(infos, func(a fs.FileInfo, b fs.FileInfo) int { return a.ModTime().Compare(b.ModTime()) })
	for _, info := range infos {
		if byteCount <= self.maxByteCount {
			return
		}
		if os.Remove(filepath.Join(self.directory, info.Name())) == nil {
			byteCount -= info.Size()
		}
	}
}

// Writes the parts as one file that is there whole or not at all.
func writeFileWhole(path string, parts ...[]byte) error {
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return err
	}
	file, err := os.CreateTemp(filepath.Dir(path), ".partial-")
	if err != nil {
		return err
	}
	defer os.Remove(file.Name())
	for _, part := range parts {
		if _, err := file.Write(part); err != nil {
			return errors.Join(err, file.Close())
		}
	}
	if err := file.Close(); err != nil {
		return err
	}
	return os.Rename(file.Name(), path)
}

// Downloaded modules in a folder of the device, for a person whose build reaches no EVS.
type DirectoryModuleStore struct {
	directory string
}

func NewDirectoryModuleStore(directory string) *DirectoryModuleStore {
	return &DirectoryModuleStore{directory: directory}
}

func (self *DirectoryModuleStore) path(name string) (string, error) {
	local, err := filepath.Localize(name)
	if err != nil {
		return "", err
	}
	return filepath.Join(self.directory, local), nil
}

func (self *DirectoryModuleStore) ReadModuleFile(ctx context.Context, name string) ([]byte, error) {
	path, err := self.path(name)
	if err != nil {
		return nil, err
	}
	return os.ReadFile(path)
}

func (self *DirectoryModuleStore) WriteModuleFile(ctx context.Context, name string, content []byte) error {
	path, err := self.path(name)
	if err != nil {
		return err
	}
	return writeFileWhole(path, content)
}
