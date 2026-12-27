//go:build !ios_extension

// What a head read found that somebody wrote against a repo's folder rules, kept in the journal beside the mirror's
// (prefix_journal/<repo_id>): a phone and a browser mirror nothing, and their person puts files back from there too
// (owner decision 1595). A mirror that meets the same change later finds its unit there.

package sidecar

import (
	"slices"

	"github.com/urnetwork/sidecar/protocol"
)

// The journal's unit of one ignored version of a path that a head read verified.
func (self *evsPrefixJudge) seenUnit(repoId Id, refId Id, path string, verified *EvsVerifiedPath) *EvsPrefixIgnored {
	unit := &EvsPrefixIgnored{
		RepoId: repoId, RefId: refId, Path: path, Named: true, Version: evsPrefixEventVersion(verified), CommitVersion: verified.CommitVersion,
		AtMs: self.client.clock.Now().UnixMilli(), Kind: EvsPrefixIgnoredWrite,
	}
	unit.PushId, _ = IdFromBytes(verified.Statement.Push.GetPushId())
	unit.SignerSidecarId, _ = IdFromBytes(verified.Statement.Push.GetSignerSidecarId())
	switch entry := verified.Entry; {
	case verified.Removal != nil:
		unit.Kind = EvsPrefixIgnoredRemove
	case entry.GetKind() == uint32(protocol.EvsEntryKind_EVS_ENTRY_DIRECTORY):
		unit.Kind = EvsPrefixIgnoredNames
	default:
		unit.Versionless = entry.GetVersioning() != uint32(protocol.EvsVersioning_EVS_VERSIONING_KEPT)
		if len(entry.GetPrevPushId()) == 0 || entry.GetVersion() <= 1 {
			unit.Kind = EvsPrefixIgnoredCreate
		}
	}
	return unit
}

// Notes what a head read ignored. A journal that can't be written costs the read nothing: the next one finds it again.
func (self *evsPrefixJudge) noteSeen(repoId Id, seen []*EvsPrefixIgnored) {
	if err := self.journalAdd(repoId, seen); err != nil {
		self.client.log.Infof("[evs]what a read ignored in repo %s was not noted: %v", repoId, err)
	}
}

// Drops a path's units once a read finds its newest event allowed again, repaired or written over by another device.
func (self *evsPrefixJudge) dropSeen(repoId Id, refId Id, path string) {
	err := func() error {
		self.storeLock.Lock()
		defer self.storeLock.Unlock()
		units, err := self.journal(repoId)
		if err != nil {
			return err
		}
		kept := slices.DeleteFunc(slices.Clone(units), func(unit *EvsPrefixIgnored) bool {
			return unit.RefId == refId && unit.Named && unit.Path == path && unit.Kind != EvsPrefixIgnoredNames
		})
		if len(kept) == len(units) {
			return nil
		}
		return self.journalWrite(repoId, kept)
	}()
	if err != nil {
		self.client.log.Infof("[evs]what was repaired in repo %s stays noted: %v", repoId, err)
	}
}
