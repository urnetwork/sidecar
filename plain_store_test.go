// A SidecarStore of files in memory, unsealed, on every leg, whose writes a test can fail while its reads go on.

package sidecar

import (
	"bytes"
	"errors"
	"io"
	"slices"
	"strings"
	"sync"
)

// What a write of a testPlainStore answers while its writes fail.
var errTestPlainStoreWrite = errors.New("test store: write failed")

// One network's files in memory, shared by every directory taken from it.
type testPlainStore struct {
	shared *testPlainStoreFiles
	prefix string
}

type testPlainStoreFiles struct {
	stateLock    sync.Mutex
	pathContents map[string][]byte
	writesFail   bool
}

func newTestPlainStore() *testPlainStore {
	return &testPlainStore{shared: &testPlainStoreFiles{pathContents: map[string][]byte{}}}
}

// Has every write fail from now on, as a full disk has it, or succeed again.
func (self *testPlainStore) failWrites(fail bool) {
	self.shared.stateLock.Lock()
	defer self.shared.stateLock.Unlock()
	self.shared.writesFail = fail
}

func (self *testPlainStore) Open(name string) (io.ReadCloser, error) {
	self.shared.stateLock.Lock()
	defer self.shared.stateLock.Unlock()
	content, ok := self.shared.pathContents[self.prefix+name]
	if !ok {
		return nil, ErrSidecarStoreAbsent
	}
	return io.NopCloser(bytes.NewReader(bytes.Clone(content))), nil
}

func (self *testPlainStore) Create(name string) (SidecarStoreWriter, error) {
	if !isStoreName(name) {
		return nil, ErrSidecarStoreName
	}
	return &testPlainStoreWriter{shared: self.shared, path: self.prefix + name}, nil
}

func (self *testPlainStore) Remove(name string) error {
	self.shared.stateLock.Lock()
	defer self.shared.stateLock.Unlock()
	if _, ok := self.shared.pathContents[self.prefix+name]; !ok {
		return nil
	}
	if self.shared.writesFail {
		return errTestPlainStoreWrite
	}
	delete(self.shared.pathContents, self.prefix+name)
	return nil
}

func (self *testPlainStore) List(prefix string) ([]SidecarStoreEntry, error) {
	self.shared.stateLock.Lock()
	defer self.shared.stateLock.Unlock()
	entries := []SidecarStoreEntry{}
	for path, content := range self.shared.pathContents {
		if name, ok := strings.CutPrefix(path, self.prefix); ok && strings.HasPrefix(name, prefix) {
			entries = append(entries, SidecarStoreEntry{Name: name, ByteCount: int64(len(content))})
		}
	}
	slices.SortFunc(entries, func(first SidecarStoreEntry, second SidecarStoreEntry) int {
		return strings.Compare(first.Name, second.Name)
	})
	return entries, nil
}

func (self *testPlainStore) Directory(name string, class string) (SidecarStore, error) {
	if name == "" {
		return self, nil
	}
	return &testPlainStore{shared: self.shared, prefix: self.prefix + name + "/"}, nil
}

type testPlainStoreWriter struct {
	shared  *testPlainStoreFiles
	path    string
	content bytes.Buffer
}

func (self *testPlainStoreWriter) Write(data []byte) (int, error) {
	return self.content.Write(data)
}

func (self *testPlainStoreWriter) Commit() error {
	self.shared.stateLock.Lock()
	defer self.shared.stateLock.Unlock()
	if self.shared.writesFail {
		return errTestPlainStoreWrite
	}
	self.shared.pathContents[self.path] = bytes.Clone(self.content.Bytes())
	return nil
}

func (self *testPlainStoreWriter) Close() error {
	return nil
}
