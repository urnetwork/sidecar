//go:build !sidecar_http && !sidecar_page && !ios_extension

// A pre-approved auth key on Community (identity_bundle.go; D-TEAM-37, §7.9's join and scoped rows): api holds no log
// there, so the device admits itself on the log of the network store its key names, as its join finds it.
//
//	name     the enrollment recorded the bundle's Genesis and head as the device's anchor. A listed store whose log
//	         verified, chains to that Genesis and holds that head is the one the key names, so it needs no person's
//	         comparison (StorageJoinConfirmedAuthKey): the anchor is what the safety number stands in for on a device
//	         that brought none. An invite's anchor confirms nothing here, and a store the person declined stays declined
//	sign     the held bundle signs the device's SidecarAdmit on that verified state and its signing seed is erased,
//	         whatever comes of it; the signed bytes are kept as a pending statement before they are posted
//	post     to that store's holder on its pre-admission route, which takes a device's own admission and nothing else
//	         (storage_log_routes.go), then the log is read again and the join goes on as any other
//
// The bundle is held in memory alone, for SidecarBundleSettings.StoreTimeout and no longer than the Sidecar runs. A
// device whose bundle was erased before it signed stays enrolled and unadmitted, for a person to admit.

package sidecar

import (
	"bytes"
	"context"
	"errors"
	"net/http"
	"time"
)

// Its Genesis and head are the ones this device's pre-approved auth key named.
const StorageJoinConfirmedAuthKey = "auth_key"

func init() {
	holdStoreBundleAdmission = (*Sidecar).holdStoreBundle
	bundleAdmissionAwaitsStore = func(self *Sidecar, pending *sidecarPendingStatement) bool {
		return self.storageJoinHoldsIsland() && ownBundleAdmission(pending, self.currentIdentity())
	}
	resumeBundleStoreJoin = func(self *Sidecar) {
		if anchor, err := self.Anchor(); err == nil && anchor.Source == SidecarAnchorAuthKey {
			self.RefreshStoreJoin()
		}
	}
}

// Holds the admission for the join and starts it. One an earlier enrollment left is erased.
func (self *Sidecar) holdStoreBundle(admission *sidecarBundleAdmission) bool {
	if self.ctx == nil || self.ctx.Err() != nil {
		return false
	}
	join := self.storageJoin()
	drop := func() {
		if join.takeBundle(admission) != nil {
			admission.erase()
			self.log.Warningf("[storage]the auth key's admission was not signed: no store it names was found in time")
		}
	}
	stopTimer := clockOrReal(self.clock).AfterFunc(self.bundleSettings().StoreTimeout, drop)
	stopClose := context.AfterFunc(self.ctx, drop)
	earlier := func() *sidecarBundleAdmission {
		join.stateLock.Lock()
		defer join.stateLock.Unlock()
		earlier := join.bundle
		if join.stopBundle != nil {
			join.stopBundle()
		}
		join.bundle = admission
		join.stopBundle = func() {
			stopTimer()
			stopClose()
		}
		return earlier
	}()
	if earlier != nil {
		earlier.erase()
	}
	self.RefreshStoreJoin()
	return true
}

// Takes the held admission from the join, which then holds none: only expected where one is given. Nil for none.
func (self *storageJoin) takeBundle(expected *sidecarBundleAdmission) *sidecarBundleAdmission {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	if self.bundle == nil || (expected != nil && self.bundle != expected) {
		return nil
	}
	admission := self.bundle
	self.stopBundle()
	self.bundle, self.stopBundle = nil, nil
	return admission
}

// Whether a verified store is the one this device's auth key names: the recorded anchor's Genesis, at or past its head.
func (self *Sidecar) storageJoinKeyNames(verified *storageJoinVerified, networkId Id) bool {
	anchor, err := self.Anchor()
	return err == nil && anchor.Source == SidecarAnchorAuthKey && anchor.Head != nil && checkBundleLog(verified.log, networkId, anchor) == nil
}

// The wait before the join's next pass, no longer than HolderRetryInterval while an auth key's admission waits for its
// store.
func (self *Sidecar) storageJoinBundleWait(wait time.Duration) time.Duration {
	join := self.storageJoin()
	join.stateLock.Lock()
	held := join.bundle != nil
	join.stateLock.Unlock()
	if !held && self.pendingBundleAdmission() == nil {
		return wait
	}
	settings, _ := self.storageJoinSettings()
	if settings.HolderRetryInterval <= 0 {
		return min(wait, DefaultSidecarStorageSettings().HolderRetryInterval)
	}
	return min(wait, settings.HolderRetryInterval)
}

// The kept admission this device signed by its auth key and has not landed, nil for none.
func (self *Sidecar) pendingBundleAdmission() *sidecarPendingStatement {
	identity := self.currentIdentity()
	if identity == nil {
		return nil
	}
	pendings, err := self.pendingStatements()
	if err != nil {
		return nil
	}
	for _, pending := range pendings {
		if ownBundleAdmission(pending, identity) {
			return pending
		}
	}
	return nil
}

// Admits this device on the store its auth key names: signs with the held bundle, or takes the admission it signed
// before, and posts it to the store's holder. Answers the store as it stands after, nil where nothing landed, and the
// words of a definite refusal, "" for none.
func (self *Sidecar) admitByStoreBundle(ctx context.Context, networkId Id, entry *SocketListenerInfo, verified *storageJoinVerified,
	settings *SidecarStorageSettings, device *SidecarStorageDeviceSettings) (*storageJoinVerified, string) {
	pending := self.pendingBundleAdmission()
	if pending == nil {
		admission := self.storageJoin().takeBundle(nil)
		if admission == nil {
			return nil, ""
		}
		defer admission.erase()
		identity := self.currentIdentity()
		if identity == nil || identity.SidecarId != admission.identity.SidecarId || !bytes.Equal(identity.IdentityPublicKey, admission.identity.IdentityPublicKey) {
			return nil, "the auth key was another device's"
		}
		var err error
		if pending, err = self.signBundleAdmission(admission, verified.log); err != nil {
			self.log.Warningf("[storage]the auth key signs no admission: %s", err)
			return nil, "the auth key does not admit this device"
		}
		if err := self.keepPendingStatement(pending); err != nil {
			self.log.Warningf("[storage]the auth key's admission was not kept: %s", err)
			return nil, "the auth key's admission could not be kept"
		}
	}
	ctx, cancel := context.WithTimeout(ctx, device.JoinReadTimeout)
	defer cancel()
	client, closeClient, err := self.storageJoinLogClient(entry, settings, device)
	if err != nil {
		return nil, ""
	}
	defer closeClient()
	if _, err := client.PostConfigDelta(ctx, pending.signed); err != nil {
		apiErr := &SidecarApiError{}
		if !errors.As(err, &apiErr) || apiErr.localStoreMoved() || apiErr.localStore() ||
			(apiErr.Status != http.StatusForbidden && apiErr.Status != http.StatusConflict && apiErr.Status != http.StatusBadRequest) {
			self.log.Infof("[storage]the auth key's admission stays pending: %s", err)
			return nil, ""
		}
		self.log.Warningf("[storage]the store refused the auth key's admission: %s", err)
		if err := self.dropPendingStatement(pending); err != nil {
			self.log.Warningf("[storage]the refused admission was not dropped: %s", err)
		}
		return nil, "the store refused the auth key's admission"
	}
	if err := self.dropPendingStatement(pending); err != nil {
		self.log.Warningf("[storage]the landed admission was not dropped: %s", err)
	}
	admitted, err := self.storageJoinRead(ctx, networkId, entry, settings, device)
	if err != nil {
		return nil, ""
	}
	return admitted, ""
}
