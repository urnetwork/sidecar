//go:build !ios_extension && !sidecar_http

// Local sealed copies of authenticated names. A cached ref is only
// usable under the same content pin, companion pin and authorization.
// The remote is always tried first, even immediately after a local hit.
package sidecar

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"io"
	"runtime"
	"slices"
)

// Content and index may live on different refs in git mode.
type fileNamesCache struct {
	Names        *FileNames
	Auth         []byte
	Chain        [sha256.Size]byte
	IndexId      Id
	IndexVersion uint64
	IndexChain   [sha256.Size]byte
}

// Use an opaque locator even in the outer directory of the sealed store.
func fileNamesCacheKey(repoId, refId Id) string {
	key := sha256.Sum256(append(repoId.Bytes(), refId[:]...))
	return hex.EncodeToString(key[:])
}

// A nil or mismatching binding cannot authorize even a path count.
func (self *fileNamesCache) matches(pin, index *EvsPin, auth []byte) bool {
	return self != nil && self.Names != nil && pin != nil && index != nil && len(auth) > 0 && bytes.Equal(auth, self.Auth) &&
		self.Names.RepoId == pin.RepoId && self.Names.RefId == pin.RefId && self.Names.HeadVersion == pin.Version && self.Chain == pin.Chain &&
		index.RepoId == pin.RepoId && self.IndexId == index.RefId && self.IndexVersion == index.Version && self.IndexChain == index.Chain
}

// Read all authenticated chunks through EOF before consulting the rows.
func (self *EvsRepo) cachedFileNames(pin *EvsPin, auth []byte) *FileNames {
	if self.client.args.Store == nil {
		return nil
	}
	store, err := self.client.args.Store.Directory("file-names", "search")
	if err != nil {
		return nil
	}
	key := fileNamesCacheKey(self.repoId, pin.RefId)
	reader, err := store.Open(key)
	if err != nil {
		return nil
	}
	defer reader.Close()
	decoder := json.NewDecoder(reader)
	cached := &fileNamesCache{}
	if decoder.Decode(cached) != nil || decoder.Decode(new(any)) != io.EOF {
		return nil
	}
	index, found, err := self.client.pins.Pin(self.repoId, cached.IndexId)
	if err != nil || !found || !cached.matches(pin, index, auth) {
		return nil
	}
	for _, row := range cached.Names.Files {
		if row == nil || row.FileId == (Id{}) || !indexNameAllowed(row.Path) {
			return nil
		}
	}
	return cached.Names
}

// Snapshot replacement is optional. A locked or full cache must not
// change the verified online answer or publish a partial offline result.
func (self *EvsRepo) cacheFileNames(names *FileNames, head *indexRefHead, indexId Id, index *indexRefHead, auth []byte) {
	if self.client.args.Store == nil {
		return
	}
	store, err := self.client.args.Store.Directory("file-names", "search")
	if err != nil {
		return
	}
	key := fileNamesCacheKey(self.repoId, names.RefId)
	cache := &fileNamesCache{Names: names, Auth: auth, Chain: head.chain, IndexId: indexId, IndexVersion: index.version, IndexChain: index.chain}
	self.client.namesCacheLock.Lock()
	defer self.client.namesCacheLock.Unlock()
	writer, err := store.Create(key)
	if err != nil {
		return
	}
	defer writer.Close()
	if json.NewEncoder(writer).Encode(cache) != nil || writer.Commit() != nil {
		return
	}
	switch runtime.GOOS {
	case "ios", "android", "js":
		trimFileNamesCache(store, key, DefaultFileFindSettings().MobileCacheByteCount)
	}
}

// Retain complete partitions, most recently searched first. A single
// partition past the cap stays available online only.
func trimFileNamesCache(store SidecarStore, key string, limit int64) {
	entries, err := store.List("")
	if err != nil {
		return
	}
	sizes := map[string]int64{}
	for _, entry := range entries {
		if len(entry.Name) == sha256.Size*2 {
			sizes[entry.Name] = entry.ByteCount
		}
	}
	prior, _ := evsCacheReadJson[[]string](store, "recent")
	order := []string{key}
	if prior != nil {
		order = append(order, (*prior)...)
	}
	kept := []string{}
	for _, name := range order {
		size, ok := sizes[name]
		if !ok || size <= 0 || size > limit || slices.Contains(kept, name) {
			continue
		}
		kept = append(kept, name)
		limit -= size
		delete(sizes, name)
	}
	for name := range sizes {
		_ = store.Remove(name)
	}
	_ = evsCacheWriteJson(store, "recent", kept)
}
