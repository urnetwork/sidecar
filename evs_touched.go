//go:build !ios_extension

// What a ref's pushes touched since a head this device verified, for a reader that keeps a directory's files between
// its reads and wants to read again only those that moved (mail_block_store.go's decisions).
//
// The statements between the two heads are read from evs's log, verified and chained from the one to the other as a
// subscription's are (evsSubscriber.walkLog), so evs can leave no push out. A path counts as touched where a push, in
// its own path epoch, wrote it or a path below it, or removed it or a path above it. A push that adds a name writes
// each directory above it too, the root's table among them (evs_plan.go), and says nothing by that of the other files
// there. Where this device cannot tell, its caller is given nothing and reads everything: a log past the catch-up
// budget or one that does not chain, a re-seeded ref, a change of path epoch, an ERASE this device has since learned
// of, whose keys may be a held file's, and a repo whose reads a rule or a listener's slots judge.
//
// A file that was read at the first head and that no push touched up to the second needs no second look at the pushes
// between: its read record is raised to the second head (raiseUntouched), as a read there would raise it, so its next
// read asks for the pushes after that alone. Nothing else raises it: neither a head without the walk to it, nor a walk
// this device could not check whole, nor one whose pushes may have touched the file.

package sidecar

import (
	"context"
	"crypto/sha256"

	"github.com/urnetwork/sidecar/protocol"
)

// A verified head of one ref, which a later read asks from.
type evsHeadMark struct {
	refId   Id
	version uint64
	chain   [sha256.Size]byte
	// the newest version of the repo's erasure ref this device had verified
	erasureVersion uint64
}

// What the pushes after a mark touched, by the path epoch each push names its paths in.
type evsTouched struct {
	epochs map[uint64]*evsTouchedEpoch
}

// One path epoch's touched paths, each its tokens' bytes.
type evsTouchedEpoch struct {
	pathKey *EvsPathKey
	// every path a push named and every directory above one
	named map[string]bool
	// the paths whose files all count: one a push removed, and one it names in place of the changes below it
	whole map[string]bool
}

// The head listing was read at, nil where what a path shows depends on more than the ref's own pushes, or where the
// holder was away and the cache answered.
func (self *EvsRepo) headMark(listing *EvsListing) *evsHeadMark {
	if listing.Offline != nil {
		return nil
	}
	return self.headMarkAt(listing.RefId, listing.HeadVersion, listing.headChain)
}

// headMark of a ref's verified head itself.
func (self *EvsRepo) headMarkAt(refId Id, version uint64, chain [sha256.Size]byte) *evsHeadMark {
	if version == 0 {
		return nil
	}
	if ruled, err := self.prefixRuled(); err != nil || ruled != nil {
		return nil
	}
	if view, err := self.listenersRepoState(); err != nil || view != nil {
		return nil
	}
	erasures, _, err := self.client.pins.Pin(self.repoId, EvsErasureRefId(self.repoId))
	if err != nil {
		return nil
	}
	mark := &evsHeadMark{refId: refId, version: version, chain: chain}
	if erasures != nil {
		mark.erasureVersion = erasures.Version
	}
	return mark
}

// What the pushes after since touched, up to head, those own names by their version aside: the caller made them and
// kept what they wrote. nil where this device cannot tell.
func (self *EvsRepo) touchedSince(ctx context.Context, since *evsHeadMark, head *evsHeadMark, own func(version uint64) bool) *evsTouched {
	if since == nil || head == nil || since.refId != head.refId || since.erasureVersion != head.erasureVersion || head.version < since.version {
		return nil
	}
	touched := &evsTouched{epochs: map[uint64]*evsTouchedEpoch{}}
	if since.version == head.version {
		if since.chain != head.chain {
			return nil
		}
		return touched
	}
	key := evsRefKey{repoId: self.repoId, refId: since.refId}
	walked, gap, err := self.client.subscriber.walkLog(ctx, key, since.version, since.chain, head.version)
	if err != nil || gap || len(walked) == 0 || walked[len(walked)-1].Chain != head.chain {
		return nil
	}
	keys := newEvsReadKeys(self)
	for _, verified := range walked {
		push := verified.Statement.Push
		if push.GetFlags()&uint32(protocol.EvsPushFlag_EVS_PUSH_PATH_EPOCH) != 0 {
			return nil
		}
		if own != nil && own(verified.Version) {
			continue
		}
		number := max(1, push.GetPathEpoch())
		epoch := touched.epochs[number]
		if epoch == nil {
			pathKey, err := keys.path(ctx, number)
			if err != nil {
				return nil
			}
			epoch = &evsTouchedEpoch{pathKey: pathKey, named: map[string]bool{}, whole: map[string]bool{}}
			touched.epochs[number] = epoch
		}
		for _, tokenPath := range evsStatementTokenPaths(verified.Statement) {
			tokens := string(tokenPath.Bytes())
			for length := range len(tokenPath) + 1 {
				epoch.named[tokens[:length*EvsTokenByteCount]] = true
			}
		}
		for _, change := range verified.Statement.Changes {
			if !change.WritesEntry() {
				epoch.whole[string(change.TokenPath.Bytes())] = true
			}
		}
		for _, prefix := range verified.Statement.ChangedPrefixes {
			epoch.whole[string(prefix.Bytes())] = true
		}
	}
	return touched
}

// Whether a push touched path or, where it is a directory, anything in it.
func (self *evsTouched) touches(path string) bool {
	if self == nil {
		return true
	}
	names, err := evsPathNames(path)
	if err != nil {
		return true
	}
	for _, epoch := range self.epochs {
		tokenPath, err := EvsPathTokens(epoch.pathKey, names)
		if err != nil {
			return true
		}
		tokens := string(tokenPath.Bytes())
		if epoch.named[tokens] {
			return true
		}
		for length := range len(tokenPath) + 1 {
			if epoch.whole[tokens[:length*EvsTokenByteCount]] {
				return true
			}
		}
	}
	return false
}

// Raises path's read record from read, the head it was read at, to head, and answers whether it stands there. The caller
// holds head of the walks from read that touchedSince checked, none of which touched path, and reseedCount from before
// head was read. The record keeps its entry, floor and epoch, as no push of the walks gave the file another version or
// the ref another epoch. One that another read, an eviction or a reseed moved from read since is left as it is.
func (self *EvsRepo) raiseUntouched(path string, read *evsHeadMark, head *evsHeadMark, reseedCount uint64) bool {
	pins := self.client.pins
	record, ok, err := pins.ReadRecord(self.repoId, read.refId, path)
	if err != nil || !ok || record.PinVersion != read.version || record.PinChain == nil || *record.PinChain != read.chain {
		return false
	}
	if head == nil || head.refId != read.refId || pins.reseedCount(self.repoId, read.refId) != reseedCount {
		return false
	}
	if head.version == read.version {
		return head.chain == read.chain
	}
	chain := head.chain
	record.PinVersion, record.PinChain, record.UsedAt, record.search = head.version, &chain, self.client.clock.Now(), nil
	if err := pins.RaiseReadRecords(self.repoId, []*EvsReadRecord{record}); err != nil {
		return false
	}
	// nothing is raised above the ref's pin, nor over what another read raised meanwhile
	record, ok, err = pins.ReadRecord(self.repoId, read.refId, path)
	return err == nil && ok && record.PinVersion == head.version && record.PinChain != nil && *record.PinChain == chain
}
