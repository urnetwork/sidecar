// What this device saw removed from a group's tree as stale (§10.9's stale Remove): one keychain record a repo,
// <repo_id>/stale, written when a commit is adopted. A record is a leaf that the last commit this device adopted for it
// removed as stale: a Remove of a leaf that was still a key holder, leaf-entitled where the group seats by rank, at the
// commit's own pin, neither a resync's own old leaf nor a re-add. Any later commit that adds it, or its own resync, takes
// the record away, and so does a Remove of it for any other input.

package sidecar

import (
	"cmp"
	"encoding/binary"
	"errors"
	"fmt"
	"slices"
	"time"

	"github.com/urnetwork/sidecar/protocol"
)

// The most stale removals a repo's record keeps, the newest by epoch: a group holds at most 1,000 leaves, and a
// member's weekly Workers leave about one a week each.
const gkmStaleRemovalMaxCount = 4096

// One leaf this device saw removed as stale.
type gkmStaleRemoval struct {
	sidecarId Id
	// the epoch its Remove made
	epoch uint64
	// the removed leaf's last change, by its credential; zero where it did not parse
	lastChange time.Time
}

const gkmStaleRemovalByteCount = gkmIdByteCount + 8 + 8

// version | u16 count | { sidecar_id | u64 epoch | u64 last_change_ms }.
func encodeGkmStaleRemovals(removals []*gkmStaleRemoval) []byte {
	encoded := []byte{gkmRecordVersion}
	encoded = binary.BigEndian.AppendUint16(encoded, uint16(len(removals)))
	for _, removal := range removals {
		encoded = append(encoded, removal.sidecarId.Bytes()...)
		encoded = binary.BigEndian.AppendUint64(encoded, removal.epoch)
		lastChangeMs := uint64(0)
		if !removal.lastChange.IsZero() {
			lastChangeMs = uint64(removal.lastChange.UnixMilli())
		}
		encoded = binary.BigEndian.AppendUint64(encoded, lastChangeMs)
	}
	return encoded
}

// A stale record's removals.
func decodeGkmStaleRemovals(encoded []byte) ([]*gkmStaleRemoval, error) {
	malformed := fmt.Errorf("%w: a stale record", ErrGkmMalformed)
	if len(encoded) < 3 || encoded[0] != gkmRecordVersion {
		return nil, malformed
	}
	count := int(binary.BigEndian.Uint16(encoded[1:3]))
	rest := encoded[3:]
	if len(rest) != count*gkmStaleRemovalByteCount {
		return nil, malformed
	}
	removals := []*gkmStaleRemoval{}
	for ; 0 < len(rest); rest = rest[gkmStaleRemovalByteCount:] {
		sidecarId, err := IdFromBytes(rest[:gkmIdByteCount])
		if err != nil {
			return nil, malformed
		}
		removal := &gkmStaleRemoval{sidecarId: sidecarId, epoch: binary.BigEndian.Uint64(rest[gkmIdByteCount : gkmIdByteCount+8])}
		if lastChangeMs := binary.BigEndian.Uint64(rest[gkmIdByteCount+8 : gkmStaleRemovalByteCount]); lastChangeMs != 0 {
			removal.lastChange = time.UnixMilli(int64(lastChangeMs))
		}
		removals = append(removals, removal)
	}
	return removals, nil
}

// The repo's stale removals, none for no record.
func (self *gkmGroupManager) staleRemovals() ([]*gkmStaleRemoval, error) {
	encoded, err := self.client.getRecord(gkmRepoRecordName(self.repoId, "stale"))
	if errors.Is(err, ErrGkmKeyMissing) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	return decodeGkmStaleRemovals(encoded)
}

// Keeps the repo's stale removals, the newest gkmStaleRemovalMaxCount by epoch, or no record for none.
func (self *gkmGroupManager) putStaleRemovals(removals []*gkmStaleRemoval) error {
	name := gkmRepoRecordName(self.repoId, "stale")
	if len(removals) == 0 {
		return self.client.args.Secrets.Delete(name)
	}
	slices.SortFunc(removals, func(a *gkmStaleRemoval, b *gkmStaleRemoval) int { return cmp.Compare(a.epoch, b.epoch) })
	if gkmStaleRemovalMaxCount < len(removals) {
		removals = removals[len(removals)-gkmStaleRemovalMaxCount:]
	}
	return self.client.args.Secrets.Put(name, encodeGkmStaleRemovals(removals))
}

// A commit this device adopted, its own or another's: the leaves it removed as stale are recorded, and a record of
// any sidecar that holds a leaf of the new epoch, or was removed for another input, is taken away. removed is the
// commit's Removes as they stood in the old epoch, roster the new epoch's leaves, header the commit's own, and at
// the time its roster was judged at. A record that cannot be written is dropped whole, so a failed write never leaves
// a Worker that came back recorded as removed.
func (self *gkmGroupManager) noteRosterChange(state GkmAuthView, header *protocol.GkmCommitHeader, removed []MlsMember, roster []MlsMember, epoch uint64, at time.Time) {
	client := self.client
	removals, err := self.staleRemovals()
	if err == nil && len(removals) == 0 && len(removed) == 0 {
		return
	}
	if err == nil {
		err = self.putStaleRemovals(self.staleRemovalsAfter(state, header, removals, removed, roster, epoch, at))
	}
	if err != nil {
		if client.log.V(1).Enabled() {
			client.log.Infof("[gkm]the stale removals were not kept, and are dropped: %v", err)
		}
		if err := client.args.Secrets.Delete(gkmRepoRecordName(self.repoId, "stale")); err != nil && client.log.V(1).Enabled() {
			client.log.Infof("[gkm]the stale removals were not dropped: %v", err)
		}
	}
}

// removals as one more adopted commit leaves them.
func (self *gkmGroupManager) staleRemovalsAfter(state GkmAuthView, header *protocol.GkmCommitHeader, removals []*gkmStaleRemoval, removed []MlsMember, roster []MlsMember, epoch uint64, at time.Time) []*gkmStaleRemoval {
	seated := map[Id]bool{}
	for _, member := range roster {
		seated[member.SidecarId] = true
	}
	// its own pin's state, where this device retains it: a Remove that cannot be judged records nothing
	var judged GkmAuthView
	var holders GkmHolders
	if judgedAt, err := state.At(header.GetAuth()); err == nil {
		judged = judgedAt
	}
	if judged != nil {
		var err error
		holders, err = KeyHolders(judged, self.repoId, at)
		if err != nil {
			judged = nil
		}
	}
	gone := map[Id]bool{}
	next := []*gkmStaleRemoval{}
	for _, member := range removed {
		gone[member.SidecarId] = true
		if seated[member.SidecarId] || judged == nil {
			// a resync's own old leaf or a re-add; or a pin this device no longer retains
			continue
		}
		// CheckCommit passed the Remove, so one of a leaf that still holds the key and its seat is the stale row's
		if !holders.Contains(GkmHolderLeaf, member.SidecarId.Bytes()) {
			continue
		}
		if repo := judged.Repo(self.repoId); gkmGroupLeafRanked(repo) && !GkmLeafEntitled(judged, self.repoId, member.SidecarId, at) {
			continue
		}
		next = append(next, &gkmStaleRemoval{sidecarId: member.SidecarId, epoch: epoch, lastChange: gkmLeafLastChange(member)})
	}
	for _, removal := range removals {
		if !seated[removal.sidecarId] && !gone[removal.sidecarId] {
			next = append(next, removal)
		}
	}
	return next
}
