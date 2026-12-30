//go:build !ios_extension

// Several small files read together, for a reader of hundreds of them (a mail app's FETCH of a folder,
// mail_imap_session.go; an index's builder, evs_index_evs_content.go): two round trips, one head, one raise of the read
// records and one look at the erasures for them all, where ReadHead takes as many for each. The files of one push share a segment, of which evs sends a block of
// 64 KiB at least for any record in it, so what one read brought of it is kept for the reader's next: a segment's bytes
// never change, while a slot is read again by each read, since an erasure takes a key out of it. Each file is verified
// and released as ReadHead's one is, its erasure looked for after its key was fetched. It answers the plain case alone,
// a small kept version read online in a repo with no listeners and no prefix rule; whatever else a path answers, the
// reader asks ReadHead for it, which gives the answer or the refusal its own.

package sidecar

import (
	"context"
	"io"
	"sync"

	"github.com/urnetwork/sidecar/protocol"
)

// One reader's reads of small files, one after another. Not for concurrent use.
type evsTogether struct {
	repo    *EvsRepo
	refName []byte
	// the ref itself, for a reader that knows it by its id; nil goes by refName
	refId *Id
	// whether each file comes with its push's provenance, each push's read once a read
	provenance bool
	// the segments the last read's files lie in, as far as reads brought them, nil before the first
	segments *evsReadObjects
	// the names of the segment ranges the cache kept for this reader
	keptRanges map[string]bool
}

// A reader of refName's small files, which the caller closes.
func (self *EvsRepo) together(refName []byte) *evsTogether {
	return &evsTogether{repo: self, refName: refName, keptRanges: map[string]bool{}}
}

// A reader of refId's small files and their provenance, which the caller closes.
func (self *EvsRepo) togetherOf(refId Id) *evsTogether {
	return &evsTogether{repo: self, refId: &refId, provenance: true, keptRanges: map[string]bool{}}
}

// Lets go of the segments held between reads.
func (self *evsTogether) close() {
	self.segments.close()
	self.segments = nil
}

// The newest versions of paths, at most ReadMaxPathCount of them. visit is given each file it can release, with a
// function that writes its content to a writer once it is whole and checked, called at most once and only within visit;
// it is not called for a path to read alone.
func (self *evsTogether) read(ctx context.Context, paths []string, maxByteCount int64, visit func(index int, release func(out io.Writer) (*EvsFileInfo, error))) error {
	repo := self.repo
	plain := func() (bool, error) {
		if view, err := repo.listenersRepoState(); err != nil || view != nil {
			return false, err
		}
		ruled, err := repo.prefixRuled()
		return ruled == nil, err
	}
	if ok, err := plain(); err != nil || !ok || len(paths) == 0 {
		return err
	}
	refId, err := repo.resolveRefId(ctx, self.refName, self.refId)
	if err != nil {
		return err
	}
	ctx, _ = repo.client.http.withQueueEndpoint(ctx)
	var keep evsReadCacheFunction
	if evsReadCache != nil {
		keep = evsReadCache(repo)
	}
	keepTexts := make([]func(version uint64, content *Blob), len(paths))
	for index, path := range paths {
		keepTexts[index] = repo.searchTextKeeper(refId, path)
	}
	result, err := repo.readWithin(ctx, refId, paths, 0, false, self.segments.blobBudget())
	if err != nil {
		return err
	}
	if self.segments != nil {
		result.objects.merge(self.segments)
	}
	self.segments = result.objects
	// a config change during the read may have given the repo listeners or a rule
	if ok, err := plain(); err != nil || !ok {
		return err
	}
	missing, chains := &evsReadMissing{}, []*protocol.EvsLocator{}
	for _, verified := range result.replies {
		if evsReadsTogether(verified) {
			chains = append(chains, verified.Entry.GetChain()...)
			if err := missing.add(result.objects, verified.Entry); err != nil {
				return err
			}
		}
	}
	missing.join(repo.client.settings.ReadJoinGapByteCount)
	defer func() { result.objects.keepSegments(chains) }()
	if err := repo.fetchObjects(ctx, result, missing, nil, nil, nil); err != nil {
		return err
	}
	erasures := sync.OnceValues(func() ([]*EvsErasure, error) { return repo.ReadErasures(ctx, 0) })
	keptSlots := map[string]bool{}
	var provenances *evsProvenanceReads
	if self.provenance {
		provenances = newEvsProvenanceReads(repo, result.refId, result.head, result.keys)
	}
	observe, shown := repo.searchReadsObserver(), []*evsSearchRead{}
	for index, verified := range result.replies {
		if !evsReadsTogether(verified) {
			continue
		}
		visit(index, func(out io.Writer) (*EvsFileInfo, error) {
			args := &EvsReadArgs{RefName: self.refName, RefId: self.refId, Path: paths[index], MaxByteCount: maxByteCount}
			out, opened := repo.searchOpenedReader(refId, args, out)
			// the one file's own result, so the cache keeps none of the others' objects with it
			one := &evsReadResult{
				refId: result.refId, head: result.head, keys: result.keys, paths: result.paths[index : index+1],
				replies: result.replies[index : index+1], objects: result.objects.of(verified.Entry), maxByteCount: maxByteCount,
				erasures: func(context.Context, uint64) ([]*EvsErasure, error) { return erasures() }, keptRanges: self.keptRanges, keptSlots: keptSlots,
				searchText: keepTexts[index],
			}
			defer one.objects.closeBeside(result.objects)
			info, err := repo.reconstruct(ctx, one, verified, out)
			if err != nil {
				return nil, err
			}
			info.Path = paths[index]
			if provenances != nil {
				if info.Provenance, err = provenances.of(ctx, &EvsVerifiedStatement{Version: verified.CommitVersion, Statement: verified.Statement}); err != nil {
					return nil, err
				}
			}
			if keep != nil {
				keep(ctx, one, verified, args, info)
			}
			shown = append(shown, &evsSearchRead{args: args, info: info})
			if opened != nil {
				opened(info)
			}
			return info, nil
		})
	}
	if observe != nil && len(shown) != 0 {
		observe(shown)
	}
	return nil
}

// Whether a verified path is a kept version of a file whose records are small, as many bytes as an entry may carry
// inline at most.
func evsReadsTogether(verified *EvsVerifiedPath) bool {
	if verified.Base != nil || verified.Removal != nil || verified.Absent || verified.Collected || verified.Drop != nil || verified.Lacking != nil ||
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
