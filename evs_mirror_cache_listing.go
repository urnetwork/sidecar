//go:build !ios_extension

// The cache's listings (evs_mirror_cache.go's dir/ row; §11.11's offline row, D-EVS-76; QD-1886): a directory's
// listing as a List verified it online at the newest head, kept so that a List away from the holder answers it
// (evs_list_offline.go). One file a directory, replaced at each listing, its name keyed as a version's is, so no name
// or index entry shows the path (I-13). What it holds is what evs's folded table gave once each row opened and checked
// against its token: the names and kinds, in the cache's sealed store as every cached file is; and what binds it to
// this device's pins as a cached version is bound: the head it was listed at, the erasure ref's pin before it was
// listed, the directory's entry and commit version its read record names, and the store whose holder served it. A path
// the ref never wrote is kept too, as absent, with neither rows nor an entry.
//
// A listing is clean content: it takes the repo's own pins (a control repo's, a repo the person keeps offline) and
// nothing else, so past the cap it goes as any, and a List away from the holder then answers EVS_HOLDER_OFFLINE.

package sidecar

import (
	"bytes"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"time"
)

// A directory's listing as the cache keeps it.
type evsCachedListing struct {
	RefId string `json:"ref_id"`
	Path  string `json:"path"`
	// the directory's entry as its read record names it
	EntryVersion  uint64 `json:"entry_version"`
	CommitVersion uint64 `json:"commit_version"`
	// the head it was listed at, and the incident a reseed of that history names, none for none
	HeadVersion uint64            `json:"head_version"`
	HeadChain   [sha256.Size]byte `json:"head_chain"`
	ReseedId    []byte            `json:"reseed_id,omitempty"`
	Store       evsCacheStoreRef  `json:"store"`
	// the erasure ref's pin before it was listed: missing chain for a listing made before any erasure pin
	ErasureVersion uint64             `json:"erasure_version"`
	ErasureChain   *[sha256.Size]byte `json:"erasure_chain,omitempty"`
	// every row of evs's folded table, the index files' root among them
	Rows       []*evsCachedListRow `json:"rows"`
	CachedAtMs int64               `json:"cached_at_ms"`
	// the ref never wrote the path: there is no directory, no entry and no read record of one
	Absent bool `json:"absent,omitempty"`
	// how far the repo's ERASEs were applied to the cache before this was looked up, nil for none
	erased *evsCacheErased
}

// One row of a cached listing.
type evsCachedListRow struct {
	Name         []byte `json:"name"`
	Kind         int32  `json:"kind"`
	CarriedEpoch uint64 `json:"carried_epoch,omitempty"`
}

// The cached version whose pins a listing is held to: its head, reseed and erasure pin (cachedPinsMatch).
func (self *evsCachedListing) pinView() *evsCachedVersion {
	return &evsCachedVersion{
		path: self.Path, version: self.EntryVersion, commitVersion: self.CommitVersion, headVersion: self.HeadVersion,
		headChain: self.HeadChain, reseedId: self.ReseedId, erasureVersion: self.ErasureVersion,
		erasureChain: self.ErasureChain, erased: self.erased,
	}
}

// The read record a listing was made under: the directory's entry and commit version, both 0 for an absent one, which
// cachedPinsMatch takes as a path this device has read no entry of.
func (self *evsCachedListing) readRecord() *EvsReadRecord {
	return &EvsReadRecord{Path: self.Path, EntryVersion: self.EntryVersion, CommitVersion: self.CommitVersion}
}

// When it was listed.
func (self *evsCachedListing) cachedAt() time.Time {
	return time.UnixMilli(self.CachedAtMs).UTC()
}

// A directory's listing's name in its repo's cache.
func (self *evsMirrorCache) listingName(pathKey [16]byte) string {
	mac := hmac.New(sha256.New, self.key)
	mac.Write([]byte("evs cache listing"))
	mac.Write(pathKey[:])
	return evsCacheListingDirectory + hex.EncodeToString(mac.Sum(nil)[:16])
}

// Keeps a directory's listing in place of the one held, unless the one held was listed at a later head, which a
// slower List finishing after a faster one would otherwise replace.
func (self *evsMirrorCache) putListingWithLock(repoId Id, refId Id, listing *evsCachedListing, pins EvsCachePin, now time.Time) error {
	held, _, err := self.listingWithLock(repoId, refId, listing.Path)
	if err != nil {
		return err
	}
	if held != nil && listing.HeadVersion < held.HeadVersion {
		return nil
	}
	if held != nil && held.saysAbsentAs(listing) {
		// a file read for each call, which is not there, is written to the cache once a head
		return nil
	}
	data, err := json.Marshal(listing)
	if err != nil {
		return err
	}
	name := self.listingName(self.pathKeyOf(repoId, refId, listing.Path))
	entry := &evsCacheEntry{kind: evsCacheListing, name: name, byteCount: int64(len(data)), pins: pins}
	return self.putWithLock(repoId, entry, now, func(writer io.Writer) error {
		_, err := writer.Write(data)
		return err
	})
}

// The listing of path the cache holds and its name, nil where it holds none. A listing whose file is gone, a kill's
// or a Forget's, has its entry dropped.
func (self *evsMirrorCache) listingWithLock(repoId Id, refId Id, path string) (*evsCachedListing, string, error) {
	name := self.listingName(self.pathKeyOf(repoId, refId, path))
	page := self.objectPage(repoId, name)
	entries, err := self.readPage(page)
	if err != nil {
		return nil, "", err
	}
	if evsCacheFind(entries, repoId, name) < 0 {
		return nil, "", nil
	}
	store, err := self.repoStore(repoId)
	if err != nil {
		return nil, "", err
	}
	reader, err := store.Open(name)
	if errors.Is(err, ErrSidecarStoreAbsent) {
		return nil, "", self.removeWithLock(repoId, name, page)
	}
	if err != nil {
		return nil, "", err
	}
	defer reader.Close()
	data, err := io.ReadAll(reader)
	if err != nil {
		return nil, "", err
	}
	listing := &evsCachedListing{}
	if err := json.Unmarshal(data, listing); err != nil {
		return nil, "", fmt.Errorf("%w: a cached listing that does not parse", ErrSidecarStoreFailed)
	}
	if listing.RefId != refId.String() || listing.Path != path {
		return nil, "", fmt.Errorf("%w: a cached listing under another's name", ErrSidecarStoreFailed)
	}
	return listing, name, nil
}

// Whether both listings say of one head of one store that the path was never written.
func (self *evsCachedListing) saysAbsentAs(other *evsCachedListing) bool {
	return self.Absent && other.Absent && self.Store == other.Store && self.HeadVersion == other.HeadVersion && self.HeadChain == other.HeadChain &&
		bytes.Equal(self.ReseedId, other.ReseedId) && self.ErasureVersion == other.ErasureVersion &&
		(self.ErasureChain == nil) == (other.ErasureChain == nil) && (self.ErasureChain == nil || *self.ErasureChain == *other.ErasureChain)
}
