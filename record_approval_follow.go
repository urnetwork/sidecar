//go:build !ios_extension && !sidecar_http

// The open app's side of a phone's approval part (record_approval_app.go's phone row; §16.6's flow, §18.7; owner decision
// 573's remedy): the loop that binds the part and resyncs it. Its leases are the ones that wake the closed app
// (approvalPhoneEvsLeaser, sidecar_wake_leases.go).
//
//	bind    once the app's member replica stands. Each replica has an evs client of its own, so the part is bound again
//	        with each, over the leases the last one left
//	resync  at the open, which after a wake is the resync that reads what woke the app; at each hint; at each entry of
//	        the network's log, since one makes the vault whose notices the part leases and another admits this device; at
//	        each change of the replica's readiness, since its evs client is held back while a joined store takes over;
//	        ApprovalPhoneRetryWait after a lease evs did not give; and every ApprovalPhoneResyncInterval
//	off     while the person wants no approval on this phone (HoldWakeLeases) it binds none, since each lease wakes the
//	        closed app
//	end     the part closes with the app and releases nothing, so evs goes on hinting the closed app and the wake sender
//	        wakes it
//
// Nothing here creates, derives or unwraps a key. Safe for concurrent use. On every leg but the ios_extension and
// sidecar_http legs.

package sidecar

import "context"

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
	self.wakeLeasesState().resync.Store(&resync)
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
			if phone == nil || phone.isClosed() {
				phone, err = self.bindOpenApprovalPhone(ctx, evs, resync)
			}
			if err == nil && phone == nil {
				owed = false
			} else if err == nil {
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

// The part of the open app, its leases through evs and its hints to resync; nil while the person wants no approval on
// this phone (HoldWakeLeases), whose turning them on again cues resync.
func (self *Sidecar) bindOpenApprovalPhone(ctx context.Context, evs *EvsClient, resync func()) (*ApprovalPhone, error) {
	leases := self.wakeLeasesState()
	if leases.approvalsOff.Load() {
		return nil, nil
	}
	if err := evs.StartSubscriptions(); err != nil {
		return nil, err
	}
	phone, err := self.BindApprovalPhone(&ApprovalPhoneArgs{Leaser: newApprovalPhoneEvsLeaser(ctx, evs), Hinted: resync})
	if err == nil && leases.approvalsOff.Load() {
		// turned off meanwhile
		phone.Close()
		return nil, nil
	}
	return phone, err
}
