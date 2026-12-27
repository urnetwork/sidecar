// What the statements this device verified say of each push's index files (§11.14's coverage row; FIND-4; FI-18): a
// push its writer left unindexed is behind the version a search's index is whole at, so nothing else of a synced
// index tells it apart from one that is searchable, until a backfill reaches it (evs_index_coverage.go).
//
//	note      every read of a ref verifies each statement from the pin to the head, so each push passes here once, in
//	          the read that raises the pin past it, and nothing is asked of evs for it. Kept of an ordinary push to a
//	          shared file-mode ref: its version, its signer, and the first component of every path or covering prefix
//	          it names, as evs's own tokens. A push past the catch-up budget passes no statement and leaves no note
//	index     search reads them at each swap of a ref's index (search_unindexed.go), with the keys that name .ur-index
//	bound     the newest SearchNoteMaxCount of each ref, in memory alone and only once the host has a search; a swap
//	          keeps what it found with the index's manifest

package sidecar

import (
	"cmp"
	"slices"

	"github.com/urnetwork/sidecar/protocol"
)

// One push, as far as search counts it.
type evsSearchNote struct {
	version uint64
	signer  Id
	epoch   uint64
	// The first component of each path or covering prefix the statement names.
	tops map[EvsToken]bool
	// A covering prefix is the ref's root, so the statement does not say which directories it changed.
	root bool
}

// Notes the ordinary pushes of a shared file-mode ref that a read's walk verified.
func (self *EvsClient) noteSearchPushes(head *EvsVerifiedHead) {
	noted := []*evsSearchNote{}
	for _, verified := range head.Statements {
		if verified == nil || verified.Statement == nil {
			continue
		}
		push := verified.Statement.Push
		if push.GetFlags()&^uint32(protocol.EvsPushFlag_EVS_PUSH_EXACT_HEAD) != 0 ||
			protocol.EvsRefKind(push.GetRefKind()) != protocol.EvsRefKind_EVS_REF_SHARED ||
			protocol.EvsRefMode(push.GetRefMode()) != protocol.EvsRefMode_EVS_REF_FILE {
			continue
		}
		signer, err := IdFromBytes(push.GetSignerSidecarId())
		if err != nil {
			continue
		}
		note := &evsSearchNote{version: verified.Version, signer: signer, epoch: push.GetPathEpoch(), tops: map[EvsToken]bool{}}
		name := func(tokenPath EvsTokenPath) {
			if len(tokenPath) == 0 {
				note.root = true
				return
			}
			note.tops[tokenPath[0]] = true
		}
		for _, change := range verified.Statement.Changes {
			name(change.TokenPath)
		}
		for _, prefix := range verified.Statement.ChangedPrefixes {
			name(prefix)
		}
		if note.root || 0 < len(note.tops) {
			noted = append(noted, note)
		}
	}
	if len(noted) == 0 {
		return
	}
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	if self.searchHint == nil {
		return
	}
	key := evsRefKey{repoId: head.RepoId, refId: head.RefId}
	held := self.searchNotes[key]
	for _, note := range noted {
		at, found := slices.BinarySearchFunc(held, note.version, func(held *evsSearchNote, version uint64) int {
			return cmp.Compare(held.version, version)
		})
		if !found {
			held = slices.Insert(held, at, note)
		}
	}
	if past := len(held) - max(0, self.settings.SearchNoteMaxCount); 0 < past {
		held = slices.Clone(held[past:])
	}
	self.searchNotes[key] = held
}

// The notes of a ref's pushes at or below throughVersion, oldest first.
func (self *EvsClient) searchNotesThrough(repoId Id, refId Id, throughVersion uint64) []*evsSearchNote {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	notes := []*evsSearchNote{}
	for _, note := range self.searchNotes[evsRefKey{repoId: repoId, refId: refId}] {
		if note.version <= throughVersion {
			notes = append(notes, note)
		}
	}
	return notes
}
