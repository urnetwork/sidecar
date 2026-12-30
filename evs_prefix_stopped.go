//go:build !ios_extension

// The branches that somebody stopped by a push against a repo's folder rules, as this device came to know of each
// (DESIGN-DETAILS 16.2.6; owner decision 1595): its mount's replay, the bundled git's, or a read of one file on it. Every
// reader stops such a branch for itself, so what one of them found is kept here, in the evs component's sealed store under
// prefix_stopped/<repo_id>, for the pages that show the branch and set it back (evs_git_reset.go).
//
//	note   at the refusal, once a branch, the first version refused
//	drop   once a replay or a read finds the branch going on
//	again  a branch being set back carries the tip that it is made again with from before its deletion until the push that
//	       makes it again lands: a device that stops in between finishes it at the next asking
//
// A path and a name are this device's own and go into no log (I-13).

package sidecar

import (
	"context"
	"encoding/json"
	"slices"
	"strings"

	"github.com/urnetwork/sidecar/protocol"
)

const evsPrefixStoppedDirectory = "prefix_stopped/"

// One branch that a push against the rules stopped.
type EvsPrefixStop struct {
	RefId Id `json:"ref_id"`
	// The branch's name bytes, nil where whoever found it did not know it.
	Name []byte `json:"name,omitempty"`
	// The version refused, whose signer's push it is, and the first path of it that the rules refuse, "" for none known.
	Version         uint64 `json:"version"`
	SignerSidecarId Id     `json:"signer_sidecar_id"`
	Path            string `json:"path,omitempty"`
	// When this device found it, ms since the epoch.
	AtMs int64 `json:"at_ms"`
	// The tip in hex that the branch is made again with, once it was deleted for that; "" while nobody set it back.
	Again string `json:"again,omitempty"`
}

// The stopped branches of a repo that this device knows of, oldest first.
func (self *EvsClient) PrefixStopped(repoId Id) ([]*EvsPrefixStop, error) {
	judge := self.prefixJudge()
	if judge == nil {
		return []*EvsPrefixStop{}, nil
	}
	judge.storeLock.Lock()
	defer judge.storeLock.Unlock()
	return judge.stops(repoId)
}

// Under storeLock, as are the writes.
func (self *evsPrefixJudge) stops(repoId Id) ([]*EvsPrefixStop, error) {
	stops := []*EvsPrefixStop{}
	_, err := aclPrefixReadStoreJson(self.client.args.Store, evsPrefixStoppedDirectory+repoId.String(), &stops)
	return stops, err
}

// Applies a change to the list of a repo's stopped branches and writes it back, under the store's lock.
func (self *evsPrefixJudge) changeStops(repoId Id, change func(stops []*EvsPrefixStop) ([]*EvsPrefixStop, bool)) error {
	self.storeLock.Lock()
	defer self.storeLock.Unlock()
	stops, err := self.stops(repoId)
	if err != nil {
		return err
	}
	stops, changed := change(stops)
	if !changed {
		return nil
	}
	name := evsPrefixStoppedDirectory + repoId.String()
	if len(stops) == 0 {
		return self.client.args.Store.Remove(name)
	}
	data, err := json.Marshal(stops)
	if err != nil {
		return err
	}
	return aclPrefixWriteStoreFile(self.client.args.Store, name, data)
}

// Notes a stopped branch, once. What can't be written is found again by the next reader.
func (self *evsPrefixJudge) noteStop(repoId Id, stop *EvsPrefixStop) {
	stop.AtMs = self.client.clock.Now().UnixMilli()
	err := self.changeStops(repoId, func(stops []*EvsPrefixStop) ([]*EvsPrefixStop, bool) {
		i := slices.IndexFunc(stops, func(held *EvsPrefixStop) bool { return held.RefId == stop.RefId })
		if i < 0 {
			return append(stops, stop), true
		}
		held := stops[i]
		if stop.Version < held.Version || held.Path == "" && stop.Path != "" || len(held.Name) == 0 && len(stop.Name) != 0 {
			stop.Again, stop.AtMs = held.Again, held.AtMs
			stops[i] = stop
			return stops, true
		}
		return stops, false
	})
	if err != nil {
		self.client.log.Infof("[evs]a stopped ref of repo %s was not noted: %v", repoId, err)
	}
}

// Drops a branch that goes on. One that is being set back stays until it was made again.
func (self *evsPrefixJudge) dropStop(repoId Id, refId Id, madeAgain bool) {
	err := self.changeStops(repoId, func(stops []*EvsPrefixStop) ([]*EvsPrefixStop, bool) {
		kept := slices.DeleteFunc(slices.Clone(stops), func(stop *EvsPrefixStop) bool { return stop.RefId == refId && (madeAgain || stop.Again == "") })
		return kept, len(kept) != len(stops)
	})
	if err != nil {
		self.client.log.Infof("[evs]a ref of repo %s that goes on stays noted as stopped: %v", repoId, err)
	}
}

// Notes the tip that a branch is made again with, before its deletion is sent.
func (self *evsPrefixJudge) noteAgain(repoId Id, refId Id, tip EvsGitOid) error {
	return self.changeStops(repoId, func(stops []*EvsPrefixStop) ([]*EvsPrefixStop, bool) {
		i := slices.IndexFunc(stops, func(stop *EvsPrefixStop) bool { return stop.RefId == refId })
		if i < 0 {
			stops = append(stops, &EvsPrefixStop{RefId: refId, AtMs: self.client.clock.Now().UnixMilli()})
			i = len(stops) - 1
		}
		stops[i].Again = tip.String()
		return stops, true
	})
}

// The bundled git's replay reached a branch's head with nothing refused.
func (self *evsGitExport) noteStanding(ref *evsGitExportRef) {
	if ref.stoppedAt != 0 || !ref.exists || ref.passed < ref.head.Version {
		return
	}
	if judge, err := self.repo.prefixJudge(); err == nil && judge != nil {
		judge.dropStop(self.repo.repoId, ref.refId, true)
	}
}

// Whether a ref's name is a branch's, as a page shows one: not the index's, a tag's or an owned ref's.
func evsPrefixBranchName(name []byte) bool {
	return len(name) != 0 && !strings.HasPrefix(string(name), "refs/") && !strings.HasPrefix(string(name), "ur/")
}

// What a stopped version changed, kept for the push that makes the branch again. One whose content doesn't read says
// nothing, as on a mount.
func (self *evsGitExport) noteTaints(ctx context.Context, ref *evsGitExportRef, statement *EvsVerifiedStatement) error {
	if self.options == nil || !self.options.keepsTaints || ref.stoppedAt == 0 || statement.Statement.Push.GetFlags()&uint32(protocol.EvsPushFlag_EVS_PUSH_PATH_EPOCH) != 0 {
		return nil
	}
	payload, err := self.repo.pushContent(ctx, ref.head, statement)
	if err != nil {
		if evsExportRefusesVersion(err) {
			return nil
		}
		return err
	}
	for _, change := range payload.Changes {
		epoch, key, found := statement.Statement.Push.GetPathEpoch(), change.TokenPath.KeyString(), false
		for i := range ref.tainted {
			if ref.tainted[i].Epoch == epoch && ref.tainted[i].Key == key {
				ref.tainted[i].Removed, found = !change.WritesEntry(), true
			}
		}
		if !found {
			ref.tainted = append(ref.tainted, EvsTaintedPath{Epoch: epoch, Key: key, Removed: !change.WritesEntry()})
		}
	}
	return nil
}
