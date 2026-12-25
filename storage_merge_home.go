// What a device's own store at home is while its storage is merged into the hosted store (§11.13; owner decisions 1322
// and 1339; decision 1347): the mark in storage.state, and the judgement of it by the hosted store's log.
//
// A person's second device kept a store, and a log, of its own. Its repos come into the network's hosted store as hidden
// copies while it goes on with its own. One entry in the hosted store's log then gives the store over
// (config_hosted_merge.go). Before that entry home alone takes writes, from it on the hosted store alone.
//
//	sent     on the disk before the entry is signed. From then on home is read alone and its writes wait: an entry that
//	         lands late, after an answer that was lost, finds a home that takes nothing
//	back     to a home in use, only where the log is known to be past the entry's pin and the designation that the entry
//	         stood on is gone from it. The entry can't land on a later designation (checkHostedMerge)
//	given    the entry stands, so home never takes a write again, whatever this disk says. The merge goes on out of it
//	aside    the entry stands and its designation ended: the store is never merged and never used
//	foreign  another device filed the entry for this store, which the log can't check, or one of this device's id with
//	         another key. Home takes no writes either, the person is told, and nothing of it is freed, set aside or deleted
//
// Only the log's state counts, never a refusal. No answer leaves the mark's own word, and neither does a log that ends
// below what this device saw of it, or that has another entry there. A disk brought back from a backup may know nothing of
// "sent" or of the entry: home opens, and the log is asked at the first contact.
//
// A log that this device has not come to trust (storage_merge_log.go) can close home and can't do more: nothing is ever
// carried into it.
//
// On every leg, since storage.state is.

package sidecar

import (
	"bytes"
	"crypto/sha256"

	"github.com/urnetwork/sidecar/protocol/bridge"
)

// What the store at home is, the file header's rows.
type storageMergeHome int

const (
	// It takes writes, as any store in use.
	storageMergeHomeInUse storageMergeHome = iota
	// The entry was sent and is not known to stand.
	storageMergeHomeWaits
	storageMergeHomeGiven
	storageMergeHomeSetAside
	storageMergeHomeForeign
)

// The mark in storage.state: what this device did and what it saw of the merge of the store with this Genesis.
type storageMergeMark struct {
	// The store at home and the hosted store, each by the SHA-256 of its Signed Genesis.
	SourceGenesisSha256 []byte `json:"source_genesis_sha256"`
	HostedGenesisSha256 []byte `json:"hosted_genesis_sha256"`
	// The store at home is a network store.
	Network bool `json:"network,omitempty"`
	// This device came to trust the hosted store's log itself, not by the server's word.
	Trusted     bool `json:"trusted,omitempty"`
	MigrationId Id   `json:"migration_id"`
	// The entry that designates this device, and whether a merge entry on it was sent.
	DesignatedAt uint64 `json:"designated_at,omitempty"`
	Sent         bool   `json:"sent,omitempty"`
	// Where the hosted store's log stood when the entry was signed, or when it last said something of this store.
	SeenAt    uint64 `json:"seen_at,omitempty"`
	SeenChain []byte `json:"seen_chain,omitempty"`
	// The merge entry that the log holds, the entry that ended its designation, and the other device that filed it.
	GivenAt uint64 `json:"given_at,omitempty"`
	EndedAt uint64 `json:"ended_at,omitempty"`
	FiledBy *Id    `json:"filed_by,omitempty"`
}

// Whether the mark is one this build wrote: a storage.state with another is Failed, and no store opens on it.
func (self *storageMergeMark) valid() bool {
	return len(self.SourceGenesisSha256) == sha256.Size && len(self.HostedGenesisSha256) == sha256.Size &&
		!bytes.Equal(self.SourceGenesisSha256, self.HostedGenesisSha256) &&
		(self.SeenAt == 0) == (len(self.SeenChain) == 0) && (len(self.SeenChain) == 0 || len(self.SeenChain) == sha256.Size) &&
		(!self.Sent || self.Trusted && self.DesignatedAt != 0 && self.SeenAt != 0 && self.MigrationId != (Id{})) &&
		(self.GivenAt != 0 || self.EndedAt == 0 && self.FiledBy == nil) && (self.EndedAt == 0 || self.GivenAt < self.EndedAt)
}

// A copy.
func (self *storageMergeMark) clone() *storageMergeMark {
	mark := *self
	mark.SourceGenesisSha256 = bytes.Clone(self.SourceGenesisSha256)
	mark.HostedGenesisSha256 = bytes.Clone(self.HostedGenesisSha256)
	mark.SeenChain = bytes.Clone(self.SeenChain)
	if self.FiledBy != nil {
		filedBy := *self.FiledBy
		mark.FiledBy = &filedBy
	}
	return &mark
}

// Whether the mark is about the store with this Genesis: one that a device made later has nothing to do with it.
func (self *storageMergeMark) of(sourceGenesisSha256 [sha256.Size]byte) bool {
	return self != nil && bytes.Equal(self.SourceGenesisSha256, sourceGenesisSha256[:])
}

// What home is by the mark alone, where the hosted store's log gave no answer.
func (self *storageMergeMark) home() storageMergeHome {
	switch {
	case self == nil:
		return storageMergeHomeInUse
	case self.FiledBy != nil:
		return storageMergeHomeForeign
	case self.EndedAt != 0:
		return storageMergeHomeSetAside
	case self.GivenAt != 0:
		return storageMergeHomeGiven
	case self.Sent:
		return storageMergeHomeWaits
	}
	return storageMergeHomeInUse
}

// Whether the store at home stays open though this device's clients use the hosted store: what it holds isn't all there yet.
func (self *storageMergeMark) keepsHomeOpen() bool {
	return self.home() == storageMergeHomeWaits || self.home() == storageMergeHomeGiven
}

// Where this device saw the hosted store's log, nil for nowhere.
func (self *storageMergeMark) seen() *bridge.AuthPin {
	if self == nil || self.SeenAt == 0 {
		return nil
	}
	return &bridge.AuthPin{Version: self.SeenAt, Chain: self.SeenChain}
}

// Notes that the hosted store's log stood at state.
func (self *storageMergeMark) see(state *ConfigState) {
	self.SeenAt, self.SeenChain = state.n, bytes.Clone(state.chain[:])
}

// Whether state is an answer about the merge: the hosted store's log at or past what this device saw of it, and the same
// one as far as state still holds that place.
func (self *storageMergeMark) answered(state *ConfigState) bool {
	if state == nil {
		return false
	}
	if self == nil || self.SeenAt == 0 {
		return true
	}
	if state.n < self.SeenAt {
		return false
	}
	return self.SeenAt < state.chainsFrom || state.OnChain(self.seen())
}

// What the store with this Genesis on this device is by state, the hosted store's log as it was read now, nil for no
// answer, and the mark to keep, nil for none. The mark is a new one wherever it differs from the one given.
func judgeStorageMergeHome(mark *storageMergeMark, ownId Id, ownKey []byte, sourceGenesisSha256 [sha256.Size]byte, state *ConfigState) (storageMergeHome, *storageMergeMark) {
	if !mark.of(sourceGenesisSha256) {
		mark = nil
	}
	if state != nil && state.genesisChain == sourceGenesisSha256 {
		// this store's own log went to the hosted store: the whole move, and no merge
		return mark.home(), mark
	}
	if mark != nil && state != nil && !bytes.Equal(mark.HostedGenesisSha256, state.genesisChain[:]) {
		if mark.Trusted {
			return mark.home(), mark
		}
		// what a log that nobody here trusts said doesn't outlast it
		mark = nil
	}
	if !mark.answered(state) {
		return mark.home(), mark
	}
	if entry, given := state.HostedStoreMergeOf(sourceGenesisSha256); given {
		next := &storageMergeMark{SourceGenesisSha256: sourceGenesisSha256[:], HostedGenesisSha256: bytes.Clone(state.genesisChain[:])}
		if mark != nil {
			next = mark.clone()
		}
		next.MigrationId, next.GivenAt, next.EndedAt, next.FiledBy = entry.MigrationId, entry.At, entry.EndedAt, nil
		if !entry.GivesOver(ownId) || !state.IdentityKeyMatches(ownId, ownKey) {
			next.FiledBy = &entry.SidecarId
		}
		if mark != nil && mark.GivenAt == next.GivenAt && mark.EndedAt == next.EndedAt {
			return mark.home(), mark
		}
		next.see(state)
		return next.home(), next
	}
	if mark == nil || mark.GivenAt != 0 || !mark.Sent {
		// an entry stays for the network's life, so a log that has lost it is no answer
		return mark.home(), mark
	}
	if designation, standing := state.hostedStorageSourceOf(ownId); standing && designation.At == mark.DesignatedAt {
		return mark.home(), mark
	}
	next := mark.clone()
	next.Sent, next.DesignatedAt = false, 0
	next.see(state)
	return next.home(), next
}
