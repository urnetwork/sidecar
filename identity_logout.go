//go:build !ios_extension

// Sidecar.Logout, `ur logout` (§5.6, CORE-M2-07): the sidecar signs SidecarRevoke{removed} for its own sidecar_id and
// posts it (identity_revoke_self.go), removes its client (POST /network/remove-client, which on Community the signed
// sign-out has done already, identity_remove_api.go), and then ends the network here as a deleted account's erase does
// (identity_erase.go): one mark in sidecar.json, and from it on the next start of the instance finishes what a kill or a
// failure cut short. So the instance holds nothing of the network and a later enrollment is a first one.
//
// Storage this device holds is asked about before anything is signed (identity_logout_storage.go): a store that only
// this device uses goes with the network once the person said yes to that, and one that can't be read stays if they said
// so (identity_left_storage.go). Any other store refuses the sign-out.
//
// Each step waits for the one before. A sign-out api does not answer stays pending in keychain.ur and nothing is
// removed or wiped, since a wipe first would strand the statement there: the person runs ur logout again, which posts
// the same bytes. A failed removal wipes nothing, so a person can try again: wiping first would leave a live client
// nobody holds the keys of. The removal of a client an enrollment here replaced (identity_remove_api.go's replaced row)
// goes once more, and holds nothing up, an api that never answers it included: a device that waited for that one
// token's answer could keep its keys for as long as api has none for it. What ends such a client without it is the
// sign-out: api ends every client the device was ever bound to, on hosted by the log's entry and on Community by the
// signed removal. Where neither reached api, nobody holds a token of it any more, and it goes by the network's list of
// clients or by the reaper. A generation a confirmed rejection already ended has no client of its own to remove, and no
// token to post with, so its state is wiped once a replaced client's removal has gone, by that one's own token, and its
// devices see it revoked only when another device revokes it as lost. The client of a re-enrollment whose binding never
// finished (identity_binding_retry.go) goes the same way, last: until the sign-out landed, a retry could still bind it.
// Such a binding also leaves the Sidecar no identity and no token while no generation runs, though the device is still
// admitted, so the logout takes both from the keychain to sign and post with.
// Nor has a device the log holds removed, by another device or by a sign-out whose answer was lost: on hosted api ended
// its client on that entry and refuses its token, or answers that it holds no such client, so nothing more is posted, and
// the refusal ends the removal. Off hosted api reads no log, and the signed removal may not have reached it, so a refusal
// ends the removal there only where api refuses the token's refresh too (ownClientEnded).
// Nothing here names a connect type, so it builds on every leg.

package sidecar

import (
	"context"
	"errors"
	"fmt"
	"slices"
)

// What the person agreed to beyond signing out. The zero value is a sign-out alone.
type SidecarLogoutArgs struct {
	// The person's yes to losing the store on this device, where only this device uses it.
	DeleteStorage bool
	// The person's yes to leaving a store here that can't be read. Neither yes stands for the other.
	KeepUnreadableStorage bool
	// The network that the person's sign-in is in, the zero Id where the caller doesn't know it. Where nothing is enrolled,
	// what an enrollment there that was cut off left on this device goes.
	NetworkId Id
	// The review the person confirmed (SidecarLogoutReview.ReviewSha256), empty for a sign-out with none. BeginLogout and
	// LogoutWith don't read it.
	ReviewSha256 string
	// How a yes was given, and whether below an agent: only the person's own confirmation counts.
	Origin          SidecarActOrigin
	HarnessAncestor bool
}

// Signs this sidecar out of its network, removes its client and wipes this network's state. ErrSidecarNoIdentity when
// nothing is enrolled; the instance's own errors while it is locked, failed or lost; ErrSidecarLogoutStorageOwn,
// ErrSidecarLogoutStorageShared and ErrSidecarLogoutStorageUnknown while this device holds storage; ErrSidecarLogoutPending
// and ErrSidecarLogoutUnverified while the sign-out cannot land; api's refusal of the sign-out or the removal. Each of
// these wipes nothing. ErrSidecarErasePending once this device is signed out and something of the network is still here,
// which the next start goes on with: there is no more to sign out of then.
func (self *Sidecar) Logout(ctx context.Context) error {
	return self.LogoutWith(ctx, &SidecarLogoutArgs{})
}

// See Logout. With what the person agreed to about the storage here, ErrSidecarActMode where a yes isn't their own.
func (self *Sidecar) LogoutWith(ctx context.Context, args *SidecarLogoutArgs) error {
	networkId, err := self.BeginLogout(ctx, args)
	if err != nil {
		return err
	}
	return self.instance.FinishNetworkErase(networkId)
}

// LogoutWith up to the network's end in this Sidecar, for a host that runs more of the network, as ur daemon its bridge:
// the host ends that, and then calls SidecarInstance.FinishNetworkErase with the network answered. ErrSidecarErasePending
// answers the network too: it is marked, and the wait for its end was cut short.
func (self *Sidecar) BeginLogout(ctx context.Context, args *SidecarLogoutArgs) (Id, error) {
	if (args.DeleteStorage || args.KeepUnreadableStorage) && (args.Origin != SidecarActConfirmed || args.HarnessAncestor) {
		return Id{}, ErrSidecarActMode
	}
	if self.instance == nil || self.sidecarApi == nil {
		return Id{}, ErrSidecarClosed
	}
	// a device that still reads as Locked signs nothing, its sign-out included
	if err := self.awaitUnlockReconciled(ctx); err != nil {
		return Id{}, err
	}
	self.enrollLock.Lock()
	defer self.enrollLock.Unlock()
	networkId := self.enrolledNetworkId()
	if networkId == nil {
		return args.NetworkId, self.endCutOffEnrollment(ctx, args)
	}
	if err := self.instance.stateError(); err != nil {
		return Id{}, err
	}
	if self.instance.startOverPending(*networkId) {
		return Id{}, ErrSidecarStartOverPending
	}
	secrets := self.instance.secrets(*networkId, sidecarCoreSecretsNamespace)
	record, err := loadSidecarIdentity(secrets)
	switch {
	case err == nil:
		defer record.keys.erase()
	case errors.Is(err, ErrSidecarNoIdentity):
	default:
		return Id{}, err
	}
	// before anything is signed, so a refusal leaves this device as it was
	storage, release, err := self.agreedLogoutStorage(ctx, *networkId, args)
	if err != nil {
		return Id{}, err
	}
	defer release()
	if record != nil {
		// also where api refused this device's own token: no sign-out ends a replaced client then
		self.postReplacedRemovesBeforeWipe(ctx, secrets)
	}
	if record != nil && self.clientLive() {
		defer self.holdForSignOut(*networkId, secrets, record.identity)()
		// what wakes a phone goes first: nothing here can end a lease once the sign-out has landed
		signedOut := false
		if evs := self.EvsClient(); evs != nil {
			restore := evs.releaseLeases(ctx)
			defer func() {
				if !signedOut {
					restore()
				}
			}()
		}
		// the sign-out lands before the client goes, and it needs that client's token to post
		removed, err := self.signOut(ctx, record.identity)
		if err != nil {
			return Id{}, err
		}
		signedOut = true
		// the removal of a sign-out an earlier logout signed, whose statement landed just now
		if _, err := self.postKeptRemoves(ctx, self.pendingRemoves); err != nil {
			self.log.Infof("[identity]a signed removal did not reach api: %s", err)
		}
		byJwt, err := loadSidecarByJwt(secrets)
		if err != nil && !errors.Is(err, ErrSidecarStoreAbsent) {
			return Id{}, err
		}
		// on Community api removed the client on the sign-out itself, and answers its token with a 401 from then on
		if byJwt != "" && !self.ownClientRemoved(record.identity.ClientId) {
			testHookBarrier("identity.logout.remove.before", record.identity.SidecarId.String())
			err := self.sidecarApi.withByJwt(byJwt).RemoveClient(ctx, record.identity.ClientId)
			testHookBarrier("identity.logout.remove.after", record.identity.SidecarId.String())
			if apiErr := (*SidecarApiError)(nil); err != nil && !errors.As(err, &apiErr) {
				// no answer: the next sign-out goes on from here, whether or not the client is gone
				return Id{}, fmt.Errorf("%w: %w", ErrSidecarLogoutPending, err)
			}
			// with its removal in the log, a client whose token or removal api refuses may be gone already, as after a
			// sign-out that was cut short before this device's mark
			if err != nil && !(removed && sidecarOwnRemoveRefused(err) && self.ownClientEnded(ctx, record.keys, byJwt)) {
				return Id{}, err
			}
		}
	}
	if record != nil {
		// only once nothing keeps the device signed in: until then a retry may still bind it
		self.removePendingBindingClient(ctx, secrets)
	}
	// from here on nothing of the network stays but storage the person left, unsaved work in its agents' folders gone too,
	// whatever cuts this short
	return *networkId, self.endNetwork(ctx, *networkId, storage.State == SidecarLogoutStorageUnknown)
}

// Marks for erasing what an enrollment that was cut off left of args.NetworkId: its keys, and no device that sidecar.json
// records. The storage that an earlier sign-out left there stays. A sign-out whose wait was cut short goes on here, once
// nothing of the network runs. ErrSidecarNoIdentity where the caller names no network, or another Sidecar here is in it.
func (self *Sidecar) endCutOffEnrollment(ctx context.Context, args *SidecarLogoutArgs) error {
	if args.NetworkId == (Id{}) {
		return ErrSidecarNoIdentity
	}
	if args.Origin != SidecarActConfirmed || args.HarnessAncestor {
		return ErrSidecarActMode
	}
	if err := self.instance.stateError(); err != nil {
		return err
	}
	if err := self.instance.markCutOffEnrollment(args.NetworkId); err != nil {
		return err
	}
	if !self.awaitRunLoop(ctx, self.wakes.Value()) {
		return ErrSidecarErasePending
	}
	self.forgetEndedClient()
	return nil
}

// Takes back what an ended network's client left in this Sidecar, once no pass of the run loop runs it any more: a token
// that a logout installed, and the word of how the client ended. api refuses the token of a client that is gone, a
// logout's own included, and that refusal can end the generation first. So can the sign-out itself, a SidecarRevoke that
// the device reads in the log, as Revoked. The person ended it, so the device keeps no reason. A later enrollment is a
// first one, whose generations count from 1 again, as after a start over.
func (self *Sidecar) forgetEndedClient() {
	if self.sidecarApi != nil {
		self.sidecarApi.SetByJwt("")
	}
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	switch self.lifecycle.state {
	case SidecarStateUnenrolled, SidecarStateRevoked:
		self.lifecycle.state, self.lifecycle.reason = SidecarStateUnenrolled, ""
		self.state.Set(SidecarStateUnenrolled)
	}
	self.lifecycle.generation = 0
	self.endedGeneration = 0
}

// Waits until no generation runs, which the run loop sees to.
func (self *Sidecar) awaitGenerationStopped(ctx context.Context) error {
	for {
		running, changed := self.runningGenerationNumber.Get()
		if running == 0 {
			return nil
		}
		select {
		case <-changed:
		case <-ctx.Done():
			return ctx.Err()
		}
	}
}

// Has the Sidecar hold what signs and posts its sign-out, the keychain's identity and that client's token. It holds no
// identity where a pending binding does not finish: the run loop takes it away at each such pass, which can be every one
// for as long as api takes no bind. It holds no token where no client runs, that one included and one that does not start,
// as over a damaged subprotocol store. A pass that tries to start that one has the token in for as long as it tries, so
// only a client that runs is relied on for it. The answer ends the hold with the logout. Where the sign-out does not
// land, the identity stays until the loop's next pass, and the token until the next generation brings its own. A network
// restored from another machine's copy signs nothing: the sidecar it names lives there. Called with enrollLock held,
// under which that pass takes the identity away.
func (self *Sidecar) holdForSignOut(networkId Id, secrets SidecarSecrets, identity *SidecarIdentity) func() {
	none := func() {}
	if self.instance.networkRestored(&networkId) || self.currentIdentity() == nil && !self.setIdentityOf(networkId, secrets, identity) {
		return none
	}
	held := func() bool {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		self.signingOut = self.generation == nil || self.sidecarApi.currentByJwt() == ""
		return self.signingOut
	}()
	if !held {
		return none
	}
	release := func() {
		func() {
			self.stateLock.Lock()
			defer self.stateLock.Unlock()
			self.signingOut = false
		}()
		self.wake()
	}
	// from here on no start that fails takes a token away (dropStartToken), so the one that is in stays
	if self.sidecarApi.currentByJwt() == "" {
		byJwt, err := loadSidecarByJwt(secrets)
		if err != nil {
			self.log.Infof("[identity]no client token to post a sign-out with: %s", err)
			release()
			return none
		}
		self.sidecarApi.SetByJwt(byJwt)
	}
	return release
}

// Whether a logout holds the token it posts with itself, no client running.
func (self *Sidecar) isSigningOut() bool {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	return self.signingOut
}

// Whether this sidecar's client may still be live at api: anything but a generation a confirmed rejection ended.
func (self *Sidecar) clientLive() bool {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	if self.lifecycle.state != SidecarStateUnenrolled {
		return true
	}
	switch self.lifecycle.reason {
	case SidecarReasonRefused, SidecarReasonExpired, SidecarReasonSessionEnded, SidecarReasonParentLost,
		SidecarReasonNetworkDeleted:
		return false
	}
	return true
}

// A backend that removes a network's whole directory, empty subdirectories included, and syncs its parent. A file
// listing omits empty directories, so a backend without this leaves them behind.
type sidecarLogoutDirectoryBackend interface {
	removeLogoutNetworkDirectory(networkId Id) error
}

// Wipes network networkId from this instance: its open keychain closed, what its start overs kept removed, then
// net/<network_id>/ (the whole directory where the backend can, else every file in it), and its sidecar.json record and
// receipts dropped, so a later enrollment there is a first one (§5.9). What was kept of a lost U goes with the last file
// that names it. The folders its agents worked in go too (state_workspaces.go), which only an act the person confirmed
// here may do. The erase of a network that ended here (identity_erase.go) does this part by forgetNetworkWithLock.
func (self *SidecarInstance) forgetNetwork(networkId Id) error {
	self.operationLock.Lock()
	defer self.operationLock.Unlock()
	if err := self.stateError(); err != nil {
		return err
	}
	return self.forgetNetworkWithLock(networkId)
}

// See forgetNetwork. An erase of a deleted account's network goes on with it at a start too, before anything is unlocked.
func (self *SidecarInstance) forgetNetworkWithLock(networkId Id) error {
	if err := self.eraseWorkspacesWithLock(networkId); err != nil {
		return err
	}
	self.closeNetworkFilesWithLock(networkId)
	// first, so a wipe that stops here still has the live keychain to go on from
	if err := self.removeRetainedTreesWithLock(func(retained sidecarRetainedNetwork) bool { return retained.NetworkId == networkId }); err != nil {
		return err
	}
	if backend, ok := self.backend.(sidecarLogoutDirectoryBackend); ok {
		self.forgetWrap(keychainWrapPath(networkId))
		if err := backend.removeLogoutNetworkDirectory(networkId); err != nil {
			return err
		}
	} else {
		if err := self.removeTreeWithLock(networkDirectoryPath(networkId) + "/"); err != nil {
			return err
		}
	}
	if err := self.editDocumentWithLock(func(document *sidecarStateDocument) error {
		document.NetworkRecords = slices.DeleteFunc(document.NetworkRecords, func(record SidecarNetworkRecord) bool {
			return record.NetworkId == networkId
		})
		document.dropRetained(networkId)
		return nil
	}); err != nil {
		return err
	}
	if self.state.Value() == SidecarInstanceOpen {
		// at a start the unlock does it, for only then is the U in use known
		self.forgetLostUnlocksWithLock()
	}
	return nil
}
