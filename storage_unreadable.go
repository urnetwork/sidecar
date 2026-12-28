//go:build !sidecar_http && !ios_extension

// An object of a store that a disk doesn't give any more: its header doesn't read, or its bytes aren't those that the header
// names. An export and a pass of a full copy leave it out by its name and go on, since a disk that begins to fail takes one
// object first, and both are what a person has left then. Everything else that lists or reads a store ends there, as a move of a
// storage does: what it frees afterwards has to be whole.
//
//	list     a list that comes to such a header answers what comes before it, the object's key as where the next page starts,
//	         and storageUnreadableError. Only who asks by storageListWithUnreadable goes on from there
//	bytes    whoever reads an object hears at its end that the bytes are others. Over a connection that is one word of two: the
//	         holder may have broken off because its disk did, or the connection broke. So its device is asked to read the object
//	         whole by itself (storageObjectChecker), and only that word counts
//	said     what was left out is counted by what it is and by the repository it belongs to, and by nothing of its content
//
// The network's log is never left out: without it nothing in the store can be judged.

package sidecar

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"strings"
)

// The object at key is there, and its header doesn't read. The words have no key: they may be logged.
type storageUnreadableError struct {
	key string
	err error
}

// Names the object's family alone.
func (self *storageUnreadableError) Error() string {
	return fmt.Sprintf("an object of %s doesn't read: %s", storageCopyFamily(self.key), self.err)
}

// The damage.
func (self *storageUnreadableError) Unwrap() error {
	return self.err
}

// A page of objects, as List answers it, with an object whose header doesn't read in its place, marked Damaged: it has its key
// and nothing else.
func storageListWithUnreadable(ctx context.Context, objects StorageExportObjects, keyPrefix string, after string, limit int) ([]*StorageObject, string, bool, error) {
	return StoragePageWithUnreadable(objects.List(ctx, keyPrefix, after, limit))
}

// The same of a page that List answered.
func StoragePageWithUnreadable(page []*StorageObject, next string, more bool, err error) ([]*StorageObject, string, bool, error) {
	var unreadable *storageUnreadableError
	if !errors.As(err, &unreadable) || unreadable.key != next {
		return page, next, more, err
	}
	return append(slices.Clone(page), &StorageObject{Key: unreadable.key, Damaged: true}), next, true, nil
}

// A snapshot whose holder can be asked whether an object reads there.
type storageObjectChecker interface {
	// Whether the holder's own disk gives the object at key whole.
	Reads(ctx context.Context, key string) (bool, error)
}

// Whether objects' own disk doesn't give object, after err ended a read of it.
func storageObjectUnreadable(ctx context.Context, objects StorageExportObjects, object *StorageObject, err error) bool {
	if err == nil || ctx.Err() != nil || errors.Is(err, ErrStorageExportHoldLost) {
		return false
	}
	if snapshot, ok := objects.(*StorageExportSnapshot); ok {
		objects = snapshot.StorageExportFrozen
	}
	if checker, ok := objects.(storageObjectChecker); ok {
		reads, checkErr := checker.Reads(ctx, object.Key)
		return checkErr == nil && !reads
	}
	return errors.Is(err, ErrStorageDamaged)
}

// How many keys of what didn't read a record names. Its count counts them all.
const storageUnreadNamedMaxCount = 2_000

// Whether nothing is made of a store without the object at key: the network's log.
func storageObjectNeeded(networkId Id, key string) bool {
	return strings.HasPrefix(key, ConfigEntryKeyPrefix(networkId)) || strings.HasPrefix(key, "projrows/"+networkId.String()+"/")
}

// What an object is to a person (StorageLeftOut.Kind).
const (
	// the bytes of files
	StorageLeftOutContent = "content"
	// a branch, or a part of its history
	StorageLeftOutHistory = "history"
	// which files a branch has
	StorageLeftOutIndex = "index"
	// messages, settings and other records
	StorageLeftOutRecord = "record"
	// what the storage knows of the repository itself
	StorageLeftOutRepo = "repo"
	// keys to what it holds
	StorageLeftOutKeys  = "keys"
	StorageLeftOutOther = "other"
)

// How many objects of one kind and one repository didn't read and were left out.
type StorageLeftOut struct {
	Kind string `json:"kind"`
	// nil where the object belongs to none, or to several
	RepoId *Id `json:"repo_id,omitempty"`
	// the repository's name, as far as this device knows it
	Name  string `json:"name,omitempty"`
	Count int64  `json:"count"`
}

// What the object at key is.
func storageLeftOutKind(key string) string {
	switch storageCopyFamily(key) {
	case "seg", "pack", "hp":
		return StorageLeftOutContent
	case "head", "log", "pidx", "stmt":
		return StorageLeftOutHistory
	case "idx", "spidx", "pmap":
		return StorageLeftOutIndex
	case "slot", "rec":
		return StorageLeftOutRecord
	case "repo":
		return StorageLeftOutRepo
	case "gkm":
		return StorageLeftOutKeys
	}
	return StorageLeftOutOther
}

// The objects at keys, counted by kind and repository, in the keys' order.
func storageLeftOutOf(keys []string) []*StorageLeftOut {
	leftOut := []*StorageLeftOut{}
	for _, key := range keys {
		kind, repoId := storageLeftOutKind(key), (*Id)(nil)
		if id, ok := storageCopyKeyRepo(key); ok {
			repoId = &id
		}
		index := slices.IndexFunc(leftOut, func(each *StorageLeftOut) bool {
			return each.Kind == kind && (each.RepoId == nil) == (repoId == nil) && (repoId == nil || *each.RepoId == *repoId)
		})
		if index < 0 {
			index, leftOut = len(leftOut), append(leftOut, &StorageLeftOut{Kind: kind, RepoId: repoId})
		}
		leftOut[index].Count += 1
	}
	return leftOut
}

// Gives each of leftOut the name that this device has for its repository.
func (self *Sidecar) nameStorageLeftOut(leftOut []*StorageLeftOut) {
	names, _ := self.RepoNames()
	for _, each := range leftOut {
		if each.RepoId != nil {
			each.Name = names[*each.RepoId]
		}
	}
}
