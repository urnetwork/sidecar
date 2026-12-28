//go:build !sidecar_http && !ios_extension

// What a full copy has and the network's storage doesn't. Two copies of one storage are of two moments. Once the older one took
// the lost holder's place (storage_take_over.go), the newer one is a copy of what was lost: a pass that made it the same as the
// storage in use would delete the last of it. So a pass asks first, and so does everything that deletes a copy:
//
//	repo     each repo the copy holds that stands in the network's log is in the storage
//	head     each ref's head of the copy is in the storage's history of that ref: at the same version with the same chain, or
//	         at a later one whose history has the copy's newest pushes at their versions. The window in the later head names
//	         them, and where it begins after them the ref's log page does, at log/ or in a container that pidx/ names
//	else     anything that can't be found there counts as missing
//	unread   of a repo with an object that the storage's disk doesn't give and the copy lacks, the copy has everything still
//	         that the storage has: the storage may have put into that object what is gone there (storageCopyUnreadKeys)
//
// A repo that the log deleted is nobody's loss, and the listeners' is every device's own to write again. A repo that the log at
// the storage never heard of is another matter: the log's own newest entries were lost with it, so it counts. A copy that is ahead
// stays as it is (storageCopyState.Ahead) until a pass finds all of it in the storage, or it takes the holder's place itself.

package sidecar

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"slices"
	"strings"

	"github.com/urnetwork/sidecar/protocol"
	"google.golang.org/protobuf/proto"
)

// The copy holds something that the network's storage doesn't have, and stays as it is.
var ErrStorageCopyAhead = errors.New("storage: the copy holds what the network's storage does not have")

const (
	storageCopyLogKeyPrefix  = "log/"
	storageCopyPidxKeyPrefix = "pidx/"
	// a page's versions (evsservice's logpage.go)
	storageCopyLogPageVersionCount = 64
	// the longest pidx/ entry, which is past every head and page
	storageCopyIndexMaxByteCount = 4 << 20
)

// Whether state counts repoId among the repos that a storage of its network must have, if a copy of that storage does.
func storageCopyRepoStands(state *ConfigState, repoId Id) bool {
	return storageCopyRepoRowStands(state.Repo(repoId))
}

// nil is a repo that the log never heard of, or a log whose repos don't read: a deleted repo's row stays in the log's state.
func storageCopyRepoRowStands(row *protocol.AclRepo) bool {
	return row == nil || aclRepoRowStands(row) && row.GetKind() != protocol.RepoKind_REPO_KIND_LISTENERS
}

// ErrStorageCopyAhead where the copy, whose record is last, holds what source doesn't have. stands says which repos the log at
// source counts. Nothing is written. An object that source's disk doesn't give (storage_unreadable.go) and the copy has is one
// that source doesn't have.
func (self *storageCopy) ahead(ctx context.Context, source StorageExportObjects, last *storageCopyState, stands func(repoId Id) bool) error {
	unread, gone := newStorageCopyUnreadKeys(last), &storageCopyGone{repoIds: map[Id]bool{}}
	visit, err := self.aheadVisit(ctx, source, stands, func(object *StorageObject, held *StorageObject) error {
		if held == nil || held.Sha256 == nil {
			unread.lack(object.Key)
			return nil
		}
		if repoId, ok := storageCopyKeyRepo(object.Key); !ok || !stands(repoId) {
			return nil
		}
		return fmt.Errorf("%w: an object that no longer reads there", ErrStorageCopyAhead)
	})
	if err != nil {
		return err
	}
	if err := self.walk(ctx, source, last, func(object *StorageObject, held *StorageObject) error {
		if object == nil && held.Sha256 != nil {
			if repoId, ok := storageCopyKeyRepo(held.Key); !ok || stands(repoId) {
				gone.add(held.Key)
			}
		}
		return visit(object, held)
	}); err != nil {
		return err
	}
	if unread.needs(gone) {
		return fmt.Errorf("%w: what an object that no longer reads there may have been made of", ErrStorageCopyAhead)
	}
	return nil
}

// What ahead does with each pair of a walk. unread gets each object that source's disk doesn't give, with the one that the copy
// holds in its place.
func (self *storageCopy) aheadVisit(ctx context.Context, source StorageExportObjects, stands func(repoId Id) bool, unread func(object *StorageObject, held *StorageObject) error) (func(object *StorageObject, held *StorageObject) error, error) {
	cluster, err := self.backend.BlobStore().FirstCluster()
	if err != nil {
		return nil, err
	}
	return func(object *StorageObject, held *StorageObject) error {
		if object != nil && object.Damaged {
			return unread(object, held)
		}
		if held == nil || object != nil && storageCopySame(object, held) {
			return nil
		}
		_, isRepo := strings.CutPrefix(held.Key, EvsRepoObjectKeyPrefix)
		refKey, isHead := strings.CutPrefix(held.Key, storageExportHeadKeyPrefix)
		repoId, ok := storageCopyKeyRepo(held.Key)
		if !isRepo && !isHead || !ok || !stands(repoId) {
			return nil
		}
		if object == nil {
			return fmt.Errorf("%w: a repo or a ref", ErrStorageCopyAhead)
		}
		if isRepo {
			// its state changes in place, and its refs' heads say what it holds
			return nil
		}
		opened, err := cluster.Get(ctx, held.Key)
		if errors.Is(err, ErrBlobNotFound) || errors.Is(err, ErrStorageDamaged) {
			// nothing of it reads here, so nothing is lost with it
			return nil
		}
		if err != nil {
			return err
		}
		heldHead, err := readStorageCopyHead(opened.Body)
		if err != nil {
			if ctx.Err() != nil {
				return ctx.Err()
			}
			return nil
		}
		head, err := func() (*protocol.EvsHead, error) {
			body, err := source.Open(ctx, object)
			if err != nil {
				return nil, err
			}
			return readStorageCopyHead(body)
		}()
		if storageObjectUnreadable(ctx, source, object, err) {
			return unread(object, held)
		}
		if err != nil {
			return err
		}
		goesOn, err := storageCopyHeadGoesOn(heldHead, head, func(page uint64) (*protocol.EvsLogPage, error) {
			return storageCopyLogPage(ctx, source, refKey, page)
		})
		var pageUnread *storageUnreadableError
		if errors.As(err, &pageUnread) {
			// what would show it doesn't read there, so the head counts as one that doesn't
			return unread(object, held)
		}
		if err == nil && !goesOn {
			err = fmt.Errorf("%w: a ref's newest pushes", ErrStorageCopyAhead)
		}
		return err
	}, nil
}

// Reads a ref's head from a copy, within the size that an export allows for one.
func readStorageCopyHead(body io.ReadCloser) (*protocol.EvsHead, error) {
	defer body.Close()
	limit := DefaultStorageExportSettings().HeadMaxByteCount
	content, err := io.ReadAll(io.LimitReader(body, int64(limit)+1))
	if err != nil {
		return nil, err
	}
	head := &protocol.EvsHead{}
	if limit < len(content) || proto.Unmarshal(content, head) != nil {
		return nil, fmt.Errorf("%w: a ref's head", ErrStorageExportInvalid)
	}
	return head, nil
}

// Whether head's history has held's newest pushes, each at its version. page reads one of the ref's log pages, nil for one that
// the storage hasn't.
func storageCopyHeadGoesOn(held *protocol.EvsHead, head *protocol.EvsHead, page func(page uint64) (*protocol.EvsLogPage, error)) (bool, error) {
	version := held.GetVersion()
	switch {
	case version == 0:
		return true, nil
	case head.GetVersion() < version:
		return false, nil
	case head.GetVersion() == version:
		return bytes.Equal(head.GetChain(), held.GetChain()), nil
	}
	heldEntries, err := DecodeEvsWindow(held.GetWindow())
	if err != nil || len(heldEntries) == 0 || version < uint64(len(heldEntries)) {
		return false, nil
	}
	entries, err := DecodeEvsWindow(head.GetWindow())
	if err != nil || head.GetVersion() < uint64(len(entries)) {
		return false, nil
	}
	heldFirst, first := version+1-uint64(len(heldEntries)), head.GetVersion()+1-uint64(len(entries))
	if version < first {
		number := version / storageCopyLogPageVersionCount
		logPage, err := page(number)
		if err != nil || logPage == nil {
			return false, err
		}
		if entries, err = DecodeEvsWindow(logPage.GetWindow()); err != nil || logPage.GetPage() != number {
			return false, nil
		}
		// page 0 begins at version 1, since there is no version 0
		first = max(1, number*storageCopyLogPageVersionCount)
	}
	for at := max(first, heldFirst); at <= version; at += 1 {
		index := at - first
		if uint64(len(entries)) <= index {
			return false, nil
		}
		// where a push's bytes lie may differ, and which push it is may not
		if there, here := entries[index], heldEntries[at-heldFirst]; there.PushId != here.PushId || there.StatementPrefix != here.StatementPrefix {
			return false, nil
		}
	}
	return true, nil
}

// The log page number of the ref at refKey ("<repo>/<ref>"), as source has it: its own object, or its part of a container. nil
// for none.
func storageCopyLogPage(ctx context.Context, source StorageExportObjects, refKey string, number uint64) (*protocol.EvsLogPage, error) {
	parse := func(content []byte) (*protocol.EvsLogPage, error) {
		page := &protocol.EvsLogPage{}
		if proto.Unmarshal(content, page) != nil || page.GetPage() != number {
			return nil, nil
		}
		return page, nil
	}
	object, err := source.Stat(ctx, storageCopyLogKeyPrefix+refKey+"/"+fmt.Sprintf("%020d", number))
	if err != nil {
		return nil, err
	}
	if object != nil {
		content, err := storageCopyObjectPart(ctx, source, object, 0, object.ByteCount)
		if err != nil {
			return nil, err
		}
		return parse(content)
	}
	repoPart, _, _ := strings.Cut(refKey, "/")
	containers := newStorageObjectPager(ctx, func(ctx context.Context, after string) ([]*StorageObject, string, bool, error) {
		return source.List(ctx, storageCopyPidxKeyPrefix+refKey+"/", after, DefaultStorageCopySettings().PageCount)
	})
	for {
		index, err := containers.next()
		if err != nil || index == nil {
			return nil, err
		}
		content, err := storageCopyObjectPart(ctx, source, index, 0, index.ByteCount)
		if err != nil {
			return nil, err
		}
		entry := &protocol.EvsPidxEntry{}
		if proto.Unmarshal(content, entry) != nil {
			continue
		}
		at := slices.IndexFunc(entry.GetLogPages(), func(logPage *protocol.EvsPidxLogPage) bool { return logPage.GetPage() == number })
		containerId, idErr := IdFromBytes(entry.GetContainerId())
		if at < 0 || idErr != nil {
			continue
		}
		family := "hp/"
		if entry.GetContainerKind() == protocol.EvsContainerKind_EVS_CONTAINER_PACK {
			family = "pack/"
		}
		container, err := source.Stat(ctx, family+repoPart+"/"+EvsKeyId(containerId))
		if err != nil {
			return nil, err
		}
		if container == nil {
			// a container that the storage has no more: a newer one names the page too, or none does
			continue
		}
		logPage := entry.GetLogPages()[at]
		if content, err = storageCopyObjectPart(ctx, source, container, int64(logPage.GetOffset()), int64(logPage.GetLength())); err != nil {
			return nil, err
		}
		return parse(content)
	}
}

// byteCount bytes of object from offset on. A storageUnreadableError where source's disk doesn't give them.
func storageCopyObjectPart(ctx context.Context, source StorageExportObjects, object *StorageObject, offset int64, byteCount int64) (_ []byte, partErr error) {
	defer func() {
		if storageObjectUnreadable(ctx, source, object, partErr) {
			partErr = &storageUnreadableError{key: object.Key, err: partErr}
		}
	}()
	if storageCopyIndexMaxByteCount < byteCount || object.ByteCount < offset+byteCount || offset < 0 || byteCount < 0 {
		return nil, fmt.Errorf("%w: %d bytes of a %s object", ErrStorageExportInvalid, byteCount, storageCopyFamily(object.Key))
	}
	body, err := source.Open(ctx, object)
	if err != nil {
		return nil, err
	}
	defer body.Close()
	if _, err := io.CopyN(io.Discard, body, offset); err != nil {
		return nil, err
	}
	content := make([]byte, byteCount)
	if _, err := io.ReadFull(body, content); err != nil {
		return nil, err
	}
	return content, nil
}
