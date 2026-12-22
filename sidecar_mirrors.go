//go:build !sidecar_http && !ios_extension

// The Sidecar's part of the full mirrors (§11.13; evs_mirror_host.go): what the newest verified config state asks of
// this device, read at each round, the fate of a mirror it asks for no longer, `ur status`'s coverage lines, and the
// record's view of the same mirrors (record_mirror_evs.go). ur's daemon binds one host a network: an indexer is an
// always-on daemon (§3.6), so no app, page or enclave does.
//
// A mirror this device keeps of a repo its designation covers no longer:
//
//	paused   no verified state stands, this device is suspended or parked, it holds no key to read what its designation
//	         names, or the repo is deleted and can still be restored, or no longer in the state at all, as after a
//	         restore of api's store, when the mirror may be what brings the repo back (§19.10)
//	ended    the designation is retired or names mirror no longer, the repo went to a member the designation does not
//	         cover, or this device took the network's store itself
//	gone     this device reads the repo no longer, or its deletion can no longer be undone (§11.13's erasure row:
//	         mirrors drop the repo; §5.9's delete row)

package sidecar

import (
	"context"
	"errors"
	"slices"
	"time"

	"github.com/urnetwork/sidecar/protocol"
)

// What `ur status` answers where no host keeps this network's mirrors.
var errSidecarNoMirrors = errors.New("this process keeps no mirrors for the network")

// One network's mirror host with what it reads. Safe for concurrent use.
type sidecarMirrors struct {
	running *Sidecar
	host    *EvsMirrorHost
	// The record has its view of the mirrors; the host's goroutine alone reads and sets it.
	recordBound bool
}

// Keeps the full mirrors this device's designations ask for, on the network's own evs client, until ctx ends. A device
// no designation names for mirror keeps none, and asks evs for nothing.
func (self *Sidecar) BindMirrors(ctx context.Context, clients func() (*EvsClient, error)) error {
	mirrors := &sidecarMirrors{running: self}
	host, err := NewEvsMirrorHost(ctx, &EvsMirrorHostArgs{
		Client: clients, Plan: mirrors.plan, Clock: self.clock, Log: self.log, Settings: self.settings.EvsMirrors,
	})
	if err != nil {
		return err
	}
	mirrors.host = host
	self.mirrors.Store(mirrors)
	host.Start()
	context.AfterFunc(ctx, func() {
		host.Close()
		self.mirrors.CompareAndSwap(mirrors, (*sidecarMirrors)(nil))
	})
	return nil
}

// The bound mirrors, nil for none.
func (self *Sidecar) mirrorsOf() *sidecarMirrors {
	mirrors, _ := self.mirrors.Load().(*sidecarMirrors)
	return mirrors
}

// The enrolled network's config and the keys this device holds of it, nil before it has an identity.
func (self *sidecarMirrors) authorityNow() *searchRemoteHostAuthority {
	identity := self.running.currentIdentity()
	if identity == nil {
		return nil
	}
	return newSearchRemoteHostAuthority(self.running, identity.NetworkId)
}

// The newest verified state of the enrolled network, with what reads its designations; false while none stands.
func (self *sidecarMirrors) stateNow() (*ConfigState, *searchRemoteHostAuthority, Id, bool) {
	authority := self.authorityNow()
	if authority == nil {
		return nil, nil, Id{}, false
	}
	state, err := authority.config()
	if err != nil {
		return nil, nil, Id{}, false
	}
	selfId, ok := authority.selfId()
	return state, authority, selfId, ok
}

// The device whose disk holds the network's store now, nil on the hosted service.
func (self *sidecarMirrors) storeHolderId() *Id {
	ref := self.running.CurrentStore().Ref()
	if ref.Mode == StorageModeHosted {
		return nil
	}
	return ref.HolderId
}

// What the newest verified state asks of this device, nil while none stands or this device is not admitted by it.
func (self *sidecarMirrors) plan() *EvsMirrorHostPlan {
	state, authority, selfId, ok := self.stateNow()
	if !ok || !self.running.Admitted() {
		return nil
	}
	self.bindRecord()
	holderId := self.storeHolderId()
	holds := holderId != nil && *holderId == selfId
	plan := &EvsMirrorHostPlan{Fate: func(repoId Id) EvsMirrorFate {
		return evsMirrorFateAt(state, selfId, repoId, authority.services, holds, self.running.clock.Now())
	}}
	if !holds {
		plan.RepoIds = EvsMirrorPlan(state, selfId, authority.services)
	}
	return plan
}

// The fate at state of the mirror sidecarId keeps of repoId, which its designations cover no longer (the file's
// table). now is what a deletion's window is measured to.
func evsMirrorFateAt(state *ConfigState, sidecarId Id, repoId Id, services EvsMirrorServicesFunction, holdsStore bool, now time.Time) EvsMirrorFate {
	acl, err := state.Acl()
	row := state.SidecarRow(sidecarId)
	if err != nil || row == nil || row.GetRevokedAt() != 0 || row.GetParkedAt() != 0 || acl.Suspended(sidecarId) {
		return EvsMirrorPaused
	}
	repo := acl.Repo(repoId)
	if repo == nil {
		return EvsMirrorPaused
	}
	if !aclRepoRowStands(repo) {
		deletion := repo.GetDeletion()
		if deletion.GetNow() || DefaultAclAccessLogSettings().RepoRestoreWindow < now.Sub(time.UnixMilli(deletion.GetDeletedTimeMs())) {
			return EvsMirrorGone
		}
		return EvsMirrorPaused
	}
	if !slices.Contains(state.RepoReaders(repoId), sidecarId) {
		return EvsMirrorGone
	}
	unreadable := slices.ContainsFunc(state.Indexers(), func(indexer ConfigIndexer) bool {
		if indexer.SidecarId != sidecarId {
			return false
		}
		if services == nil {
			return true
		}
		_, opened := services(indexer)
		return !opened
	})
	if unreadable && !holdsStore {
		return EvsMirrorPaused
	}
	return EvsMirrorEnded
}

// Gives this device's record the mirrors, once it opens: its reader then keeps every body a mirrored log's sessions
// name (DESIGN-COMPUTE §24.5).
func (self *sidecarMirrors) bindRecord() {
	if self.recordBound {
		return
	}
	record, err := self.running.Record()
	if err != nil {
		return
	}
	view := NewRecordEvsMirrorView(&RecordEvsMirrorViewArgs{
		State: func() *ConfigState {
			state, _, _, _ := self.stateNow()
			return state
		},
		Services: func(indexer ConfigIndexer) ([]protocol.IndexerService, bool) {
			authority := self.authorityNow()
			if authority == nil {
				return nil, false
			}
			return authority.services(indexer)
		},
		Mirror: self.host.Mirror,
	})
	record.Mirrors().Bind(view, nil)
	record.SetFetchEveryBody(view.KeepsMirror)
	self.recordBound = true
}

// The newest statement or witness of sidecarId this device holds: itself now, another by its last HeadCheck exchange
// with this device or the last change this device read that it signed, since this process started.
func (self *sidecarMirrors) newestSign(selfId Id, sidecarId Id) (time.Time, bool) {
	if sidecarId == selfId {
		return self.running.clock.Now(), true
	}
	newest, known := self.host.SeenAt(sidecarId)
	self.running.headCheckStatuses.stateLock.Lock()
	status := self.running.headCheckStatuses.status
	self.running.headCheckStatuses.stateLock.Unlock()
	if peers, ok := status.(interface {
		PeerSeenAt(peerId Id) (time.Time, bool)
	}); ok {
		if at, seen := peers.PeerSeenAt(sidecarId); seen && (!known || newest.Before(at)) {
			newest, known = at, true
		}
	}
	return newest, known
}

// `ur status`'s coverage lines for the enrolled network (EvsMirrorStatusLines).
func (self *Sidecar) MirrorStatusLines(ctx context.Context) ([]string, error) {
	mirrors := self.mirrorsOf()
	if mirrors == nil {
		return nil, errSidecarNoMirrors
	}
	state, authority, selfId, ok := mirrors.stateNow()
	if !ok {
		return nil, errors.New("no verified config state stands yet")
	}
	return EvsMirrorStatusLines(ctx, &EvsMirrorStatusArgs{
		State: state, SidecarId: selfId, StoreHolderId: mirrors.storeHolderId(), Services: authority.services,
		NewestSign: func(sidecarId Id) (time.Time, bool) { return mirrors.newestSign(selfId, sidecarId) },
		Mirror:     mirrors.host.Mirror,
	})
}
