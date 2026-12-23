//go:build !ios_extension

package sidecar

import (
	"context"
	"io"
	"sync"

	"github.com/urnetwork/sidecar/protocol"
)

// Several small files read together, for a reader of hundreds of them (a mail app's FETCH of a folder,
// mail_imap_session.go): two round trips, one head, one raise of the read records and one look at the erasures for them
// all, where ReadHead takes as many for each. The files of one push share a key slot, which holds a key for each of
// them: a mailbox filled 667 messages at a time has slots of 128 KiB, and a message by itself fetches its slot whole.
// Each file is verified and released as ReadHead's one is, its erasure looked for after its keys were fetched. It answers
// the plain case alone, a small kept version read online in a repo with no listeners and no prefix rule; whatever else a
// path answers, the reader asks ReadHead for it, which gives the answer or the refusal its own.

// The newest versions of paths of refName, at most ReadMaxPathCount of them. visit is given each file it can release,
// with a function that writes its content to a writer once it is whole and checked, called at most once and only
// within visit; it is not called for a path to read alone.
func (self *EvsRepo) readTogether(ctx context.Context, refName []byte, paths []string, maxByteCount int64, visit func(index int, release func(out io.Writer) (*EvsFileInfo, error))) error {
	plain := func() (bool, error) {
		if view, err := self.listenersRepoState(); err != nil || view != nil {
			return false, err
		}
		ruled, err := self.prefixRuled()
		return ruled == nil, err
	}
	if ok, err := plain(); err != nil || !ok || len(paths) == 0 {
		return err
	}
	refId, err := self.resolveRefId(ctx, refName, nil)
	if err != nil {
		return err
	}
	ctx, _ = self.client.http.withQueueEndpoint(ctx)
	var keep evsReadCacheFunction
	if evsReadCache != nil {
		keep = evsReadCache(self)
	}
	result, err := self.read(ctx, refId, paths, 0, false)
	if err != nil {
		return err
	}
	defer result.objects.close()
	// a config change during the read may have given the repo listeners or a rule
	if ok, err := plain(); err != nil || !ok {
		return err
	}
	missing := &evsReadMissing{}
	for _, verified := range result.replies {
		if evsReadsTogether(verified) {
			if err := missing.add(result.objects, verified.Entry); err != nil {
				return err
			}
		}
	}
	if err := self.fetchObjects(ctx, result, missing, nil, nil, nil); err != nil {
		return err
	}
	erasures := sync.OnceValues(func() ([]*EvsErasure, error) { return self.ReadErasures(ctx, 0) })
	keptSlots := map[string]bool{}
	for index, verified := range result.replies {
		if !evsReadsTogether(verified) {
			continue
		}
		visit(index, func(out io.Writer) (*EvsFileInfo, error) {
			args := &EvsReadArgs{RefName: refName, Path: paths[index], MaxByteCount: maxByteCount}
			observe := self.searchReadObserver(args)
			out, opened := self.searchOpenedReader(refId, args, out)
			// the one file's own result, so the cache keeps none of the others' objects with it
			one := &evsReadResult{
				refId: result.refId, head: result.head, keys: result.keys, paths: result.paths[index : index+1],
				replies: result.replies[index : index+1], objects: result.objects.of(verified.Entry), maxByteCount: maxByteCount,
				erasures: func(context.Context, uint64) ([]*EvsErasure, error) { return erasures() }, keptSlots: keptSlots,
			}
			defer one.objects.closeBeside(result.objects)
			info, err := self.reconstruct(ctx, one, verified, out)
			if err != nil {
				return nil, err
			}
			info.Path = paths[index]
			if keep != nil {
				keep(ctx, one, verified, args, info)
			}
			if observe != nil {
				observe(info)
			}
			if opened != nil {
				opened(info)
			}
			return info, nil
		})
	}
	return nil
}

// Whether a verified path is a kept version of a file whose records are small, as many bytes as an entry may carry
// inline at most.
func evsReadsTogether(verified *EvsVerifiedPath) bool {
	if verified.Base != nil || verified.Removal != nil || verified.Absent || verified.Collected || verified.Drop != nil ||
		verified.Statement == nil || verified.Entry.GetKind() != uint32(protocol.EvsEntryKind_EVS_ENTRY_FILE) ||
		verified.Entry.GetVersioning() != 0 || len(verified.Entry.GetChain()) == 0 {
		return false
	}
	byteCount := uint64(0)
	for _, locator := range verified.Entry.GetChain() {
		byteCount += uint64(locator.GetLength()) + uint64(len(locator.GetInline()))
	}
	return byteCount <= EvsInlineMaxByteCount
}
