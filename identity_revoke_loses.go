// What a removal makes unreadable for good (decision 1439). A device that brought its own storage into the network vouches
// for those files with the merge entry it signed (evs_moved_refs.go). Whoever removes it as compromised from that entry on,
// or from an earlier position, takes the entry's word away with everything else the device did since, and nobody else can
// give it again: its projects and vaults open on no device any more. The plan says so before it is signed:
//
//	what     each repo that the entries from since_n on name and that isn't deleted, by kind. An entry that a standing
//	         revocation already took is lost already and isn't named again
//	keeps    the first position after the newest entry of the device's. From there on nothing of it is lost. It may be the one
//	         after the tip: then the removal holds the device back first (Suspend), and the revocation starts from that entry
//	digest   SHA-256("urnetwork-sidecar-v1/revoke-loses" || 0x00 || sidecar_id || u64be(since_n) || each repo_id, in order),
//	         a part of PlanId. The removal is asked for with it (DeviceRevokeChoice.Loses), else it's REVOKE_LOSES_FILES, so
//	         an app that doesn't show it can't remove the device this way
//	browser  a page could show another plan than it has signed. There the removal always takes the passkey, and the key
//	         origin's sheet names the device and counts what is lost (harness_save_facts.go); one it can't say isn't asked for
//	preset   a loss time later than every entry never reaches back to a move
//	alarm    its revoke answer starts at the alarm's own position, always: a device that somebody else let in would else shield
//	         what it did before by signing a merge. The plan names what that loses, and one press without the digest signs
//	         nothing. A surface shows no later time there, which would talk the person into sparing that device
//
// Every leg.

package sidecar

import (
	"bytes"
	"crypto/sha256"
	"encoding/binary"
	"slices"
	"time"

	"github.com/urnetwork/sidecar/protocol"
)

const deviceRevokeLosesLabel = "urnetwork-sidecar-v1/revoke-loses"

// What no device could open any more after a removal.
type DeviceRevokeLoses struct {
	Projects int
	Vaults   int
	// Those of agents, of their programs and of mail.
	Others int
	// The first position that loses nothing, and the first time of loss a person can give that leads there or later: zero
	// where the log no longer holds that entry's time, which no time can reach then.
	KeepsFromN uint64
	KeepsFrom  time.Time
	// What the removal is asked for with.
	Digest [sha256.Size]byte
}

// What the person says about a plan they were shown.
type DeviceRevokeChoice struct {
	// The key items to remove with the device.
	RevokeKeyIds [][]byte
	// Keeps the device's notes and settings as DeviceRevokeKeep showed them.
	Keep bool
	// DeviceRevokeLoses.Digest, once the person was shown what is lost and wants it so. Empty for a plan that loses nothing.
	Loses []byte
}

// The merge entries of an authority's newest state and which of their repos stand. Optional beside SidecarAuthority: one
// without it knows of no entry.
type SidecarAuthorityMerges interface {
	// Every merge entry, the oldest first.
	HostedStoreMerges() []ConfigHostedMerge
	// The repo's kind, false for one that is deleted.
	RepoStands(repoId Id) (protocol.RepoKind, bool)
}

// The entries by which the device brought in its own storage, the oldest first.
func deviceMerges(authority SidecarAuthority, sidecarId Id) []ConfigHostedMerge {
	merges, ok := authority.(SidecarAuthorityMerges)
	if !ok {
		return nil
	}
	return slices.DeleteFunc(merges.HostedStoreMerges(), func(merge ConfigHostedMerge) bool {
		return !merge.GivesOver(sidecarId)
	})
}

// The first position after every entry by which the device brought in its storage, 0 for a device that brought none.
func deviceKeepsFrom(authority SidecarAuthority, sidecarId Id) uint64 {
	keepsFrom := uint64(0)
	for _, merge := range deviceMerges(authority, sidecarId) {
		keepsFrom = max(keepsFrom, merge.At+1)
	}
	return keepsFrom
}

// The first time of loss from which nothing that the device brought in is lost, zero for a device that brought none and
// where the log no longer holds the entry's time.
func deviceKeepsFromTime(authority SidecarAuthority, sidecarId Id) time.Time {
	revokes, ok := authority.(SidecarRevokeAuthority)
	keepsFrom := deviceKeepsFrom(authority, sidecarId)
	if !ok || keepsFrom == 0 {
		return time.Time{}
	}
	at, found := revokes.EntryTime(keepsFrom - 1)
	if !found {
		return time.Time{}
	}
	// a loss time counts from the first entry at or after it, in milliseconds
	return at.Add(time.Millisecond)
}

// What removing target as compromised from sinceN on makes unreadable, nil for nothing.
func deviceRevokeLosesOf(authority SidecarAuthority, target *AclSidecar, sidecarId Id, sinceN uint64) *DeviceRevokeLoses {
	merges, ok := authority.(SidecarAuthorityMerges)
	if !ok || sinceN == 0 {
		return nil
	}
	lostSince, isLost := sidecarRowCompromisedSince(target.Row)
	loses := &DeviceRevokeLoses{}
	repoIds := []Id{}
	for _, merge := range deviceMerges(authority, sidecarId) {
		if merge.At < sinceN || isLost && lostSince <= merge.At {
			continue
		}
		for _, repo := range merge.Repos {
			kind, stands := merges.RepoStands(repo.RepoId)
			if !stands || slices.Contains(repoIds, repo.RepoId) {
				continue
			}
			repoIds = append(repoIds, repo.RepoId)
			switch kind {
			case protocol.RepoKind_REPO_KIND_GENERAL:
				loses.Projects += 1
			case protocol.RepoKind_REPO_KIND_VAULT:
				loses.Vaults += 1
			default:
				loses.Others += 1
			}
		}
	}
	if len(repoIds) == 0 {
		return nil
	}
	loses.KeepsFromN = deviceKeepsFrom(authority, sidecarId)
	loses.KeepsFrom = deviceKeepsFromTime(authority, sidecarId)
	slices.SortFunc(repoIds, Id.Cmp)
	encoded := append([]byte(deviceRevokeLosesLabel), 0)
	encoded = append(encoded, sidecarId.Bytes()...)
	encoded = binary.BigEndian.AppendUint64(encoded, sinceN)
	for _, repoId := range repoIds {
		encoded = append(encoded, repoId.Bytes()...)
	}
	loses.Digest = sha256.Sum256(encoded)
	return loses
}

// The digest's bytes, nil where nothing is lost.
func (self *DeviceRevokeLoses) digest() []byte {
	if self == nil {
		return nil
	}
	return bytes.Clone(self.Digest[:])
}

// Refuses a removal whose person wasn't shown what it loses, or was shown something else.
func (self *DeviceRevokeLoses) accepted(digest []byte) error {
	switch {
	case bytes.Equal(self.digest(), digest):
		return nil
	case self == nil:
		return &DeviceRevokeError{Code: DeviceRevokeCodeStale}
	}
	return &DeviceRevokeError{Code: DeviceRevokeCodeLosesFiles, Position: self.KeepsFromN}
}
