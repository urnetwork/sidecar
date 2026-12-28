//go:build !sidecar_http

package sidecar

import (
	"bytes"
	"io"
	"slices"
	"strings"
	"sync"
)

// A SidecarStore in memory, one map for a store and every directory under it. failing makes every call
// answer ErrSidecarStoreFailed, as a medium that broke does.
type testMemoryStore struct {
	prefix string
	shared *testMemoryStoreFiles
}

type testMemoryStoreFiles struct {
	stateLock sync.Mutex
	files     map[string][]byte
	failing   bool
}

func newTestMemoryStore() *testMemoryStore {
	return &testMemoryStore{shared: &testMemoryStoreFiles{files: map[string][]byte{}}}
}

func (self *testMemoryStore) fail() bool {
	self.shared.stateLock.Lock()
	defer self.shared.stateLock.Unlock()
	return self.shared.failing
}

func (self *testMemoryStore) Open(name string) (io.ReadCloser, error) {
	if self.fail() {
		return nil, ErrSidecarStoreFailed
	}
	self.shared.stateLock.Lock()
	defer self.shared.stateLock.Unlock()
	value, ok := self.shared.files[self.prefix+name]
	if !ok {
		return nil, ErrSidecarStoreAbsent
	}
	return io.NopCloser(bytes.NewReader(bytes.Clone(value))), nil
}

type testMemoryStoreWriter struct {
	store  *testMemoryStore
	name   string
	buffer bytes.Buffer
}

func (self *testMemoryStoreWriter) Write(data []byte) (int, error) {
	return self.buffer.Write(data)
}

func (self *testMemoryStoreWriter) Commit() error {
	if self.store.fail() {
		return ErrSidecarStoreFailed
	}
	self.store.shared.stateLock.Lock()
	defer self.store.shared.stateLock.Unlock()
	self.store.shared.files[self.store.prefix+self.name] = bytes.Clone(self.buffer.Bytes())
	return nil
}

func (self *testMemoryStoreWriter) Close() error {
	return nil
}

func (self *testMemoryStore) Create(name string) (SidecarStoreWriter, error) {
	if self.fail() {
		return nil, ErrSidecarStoreFailed
	}
	return &testMemoryStoreWriter{store: self, name: name}, nil
}

func (self *testMemoryStore) Remove(name string) error {
	self.shared.stateLock.Lock()
	defer self.shared.stateLock.Unlock()
	delete(self.shared.files, self.prefix+name)
	return nil
}

func (self *testMemoryStore) List(prefix string) ([]SidecarStoreEntry, error) {
	self.shared.stateLock.Lock()
	defer self.shared.stateLock.Unlock()
	entries := []SidecarStoreEntry{}
	for name, value := range self.shared.files {
		if relative, found := strings.CutPrefix(name, self.prefix); found && strings.HasPrefix(relative, prefix) {
			entries = append(entries, SidecarStoreEntry{Name: relative, ByteCount: int64(len(value))})
		}
	}
	slices.SortFunc(entries, func(a SidecarStoreEntry, b SidecarStoreEntry) int {
		return strings.Compare(a.Name, b.Name)
	})
	return entries, nil
}

func (self *testMemoryStore) Directory(name string, class string) (SidecarStore, error) {
	return &testMemoryStore{prefix: self.prefix + name + "/", shared: self.shared}, nil
}
