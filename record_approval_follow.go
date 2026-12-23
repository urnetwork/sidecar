//go:build !ios_extension

// The host's side of a phone's approval part (record_approval_app.go's phone row; §16.6's flow, §18.7; owner decision
// 573's remedy): its leases over the app's evs client, and the loop that binds the part and resyncs it.
//
//	bind    once the app's member replica stands. Each replica has an evs client of its own, so the part is bound again
//	        with each, over the leases the last one left
//	resync  at the open, which after a wake is the resync that reads what woke the app; at each hint; at each entry of
//	        the network's log, since one makes the vault whose notices the part leases and another admits this device; at
//	        each change of the replica's readiness, since its evs client is held back while a joined store takes over;
//	        ApprovalPhoneRetryWait after a lease evs did not give; and every ApprovalPhoneResyncInterval
//	end     the part closes with the app and releases nothing, so evs goes on hinting the closed app and the wake sender
//	        wakes it
//
// Nothing here creates, derives or unwraps a key. Safe for concurrent use. On every leg but the ios_extension legs.

package sidecar

import (
	"context"
	"slices"
	"strings"
)

// A phone's approval leases as subscriptions of one evs client, whose store keeps each across processes.
type approvalPhoneSubscriptions struct {
	ctx context.Context
	evs *EvsClient
}

var _ ApprovalPhoneLeaser = (*approvalPhoneSubscriptions)(nil)

// See ApprovalPhoneLeaser. The subscription an earlier process made for the same lease ends once this one's stands, so
// the client's store holds one record of it however often the app opens.
func (self *approvalPhoneSubscriptions) Lease(lease ApprovalPhoneLease, callback func(lease ApprovalPhoneLease)) (func(), error) {
	if err := self.evs.StartSubscriptions(); err != nil {
		return nil, err
	}
	args := &EvsSubscribeArgs{Changes: func(*EvsRepoChange) { callback(lease) }}
	if !lease.EveryRef {
		args.RefName = EvsMainRefName
		if lease.Ref != "" {
			args.RefName = []byte(lease.Ref)
		}
		if lease.Prefix != "" {
			args.Paths = []string{strings.TrimSuffix(lease.Prefix, "/")}
		}
	}
	subscription, err := self.evs.Repo(lease.RepoId).Subscribe(self.ctx, args)
	if err != nil {
		return nil, err
	}
	// one that stays costs a record, never a hint
	self.Drop(lease)
	return subscription.Close, nil
}

// See ApprovalPhoneLeaser. A subscription no lease of this part spells, such as one of a ref whose name the store does
// not keep, is another feature's and is left alone.
func (self *approvalPhoneSubscriptions) Standing(repoId Id) ([]ApprovalPhoneLease, error) {
	leases := []ApprovalPhoneLease{}
	err := self.eachStored(repoId, func(id Id, lease ApprovalPhoneLease) {
		if !slices.Contains(leases, lease) {
			leases = append(leases, lease)
		}
	})
	return leases, err
}

// See ApprovalPhoneLeaser. evs keeps what a subscription of this process leases too.
func (self *approvalPhoneSubscriptions) Drop(lease ApprovalPhoneLease) error {
	return self.eachStored(lease.RepoId, func(id Id, stored ApprovalPhoneLease) {
		if stored == lease {
			self.evs.subscriber.unsubscribe(id)
		}
	})
}

// Calls visit with each stored subscription of repoId a lease of this part spells.
func (self *approvalPhoneSubscriptions) eachStored(repoId Id, visit func(id Id, lease ApprovalPhoneLease)) error {
	stored, err := self.evs.subscriber.storedOf(repoId)
	if err != nil || len(stored) == 0 {
		return err
	}
	mainRefId, err := self.evs.Repo(repoId).resolveRefId(self.ctx, EvsMainRefName, nil)
	if err != nil {
		return err
	}
	for _, subscription := range stored {
		lease := ApprovalPhoneLease{RepoId: repoId}
		path := ""
		switch len(subscription.paths) {
		case 0:
		case 1:
			path = subscription.paths[0]
		default:
			continue
		}
		switch {
		case subscription.refId == nil && path == "":
			lease.EveryRef = true
		case subscription.refId != nil && *subscription.refId == mainRefId:
			if path != "" {
				lease.Prefix = path + "/"
			}
		default:
			continue
		}
		visit(subscription.id, lease)
	}
	return nil
}

// Runs this sidecar's phone part for approvals until ctx or the sidecar ends (see the file's comment), which an app host
// in local mode calls once. A desktop in remote mode calls nothing: its daemon's requests reach it by the control
// methods.
func (self *Sidecar) FollowApprovalNotices(ctx context.Context) {
	for ctx.Err() == nil && self.ctx.Err() == nil {
		replica, moved := self.WatchMemberReplica()
		if replica != nil {
			if config := replica.Config(); config != nil {
				self.followApprovalNotices(ctx, replica, config)
				continue
			}
		}
		select {
		case <-moved:
		case <-ctx.Done():
		case <-self.ctx.Done():
		}
	}
}

// The loop over one replica, until it closes.
func (self *Sidecar) followApprovalNotices(ctx context.Context, replica *MemberReplica, config *ConfigClient) {
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	settings := self.settings.Mcp
	cue := make(chan struct{}, 1)
	resync := func() {
		select {
		case cue <- struct{}{}:
		default:
		}
	}
	defer config.AddEntryCallback(func(*SidecarAuthorityEntry) { resync() })()
	var phone *ApprovalPhone
	defer func() {
		if phone != nil {
			phone.Close()
		}
	}()
	retryWait := settings.ApprovalPhoneRetryWait
	for {
		wait := settings.ApprovalPhoneResyncInterval
		// taken before the look below, so no change between them is missed
		_, moved := self.WatchMemberReplica()
		// nil until the network admits this device, whose entry cues the next pass, and while a store it joined takes
		// over, whose end moves the replica
		if evs := replica.Evs(); evs != nil {
			owed := true
			var err error
			if phone == nil {
				phone, err = self.BindApprovalPhone(&ApprovalPhoneArgs{Leaser: &approvalPhoneSubscriptions{ctx: ctx, evs: evs}, Hinted: resync})
			}
			if err == nil {
				var resynced *ApprovalPhoneResynced
				if resynced, err = phone.Resync(ctx); err == nil {
					owed = 0 < resynced.LeasesOwed
				}
			}
			if err != nil && ctx.Err() == nil && self.log.V(1).Enabled() {
				self.log.Infof("[approval]the app's approval logs did not read: %v", err)
			}
			if owed {
				wait = min(retryWait, wait)
				retryWait += min(retryWait, settings.ApprovalPhoneResyncInterval-retryWait)
			} else {
				retryWait = settings.ApprovalPhoneRetryWait
			}
		}
		select {
		case <-cue:
		case <-moved:
		case <-self.clock.After(wait):
		case <-replica.Done():
			return
		case <-ctx.Done():
			return
		}
	}
}
