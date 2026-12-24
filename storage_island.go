//go:build !ios_extension && !sidecar_http

// Islands (STORAGE-814 T14; D-EVS-73, D-TEAM-34, D-CORE-25; DESIGN §7.9's Local stores, island and TOFU rows, and
// Bootstrap's local row; owner decision 816):
//
//	first use     On Community (tier free) with no store indexer listed, StorageMode reads island and this device
//	              holds the island. The config follower's first-use bootstrap (sidecar_config_bootstrap.go) then makes
//	              the island's own Genesis, naming this device as its owner's first, and posts it and base 1 through
//	              the island's handle.Log(): this device's own storage service in process, which sequences the log.
//	              Never api: a Community bootstrap whose handle is not this device's own peer-authenticated service is
//	              refused (ErrStorageIslandNotOwn), so no Genesis, entry, proj/ object or token of an island reaches api.
//	              A device enrolled later reads its own island, empty, and makes a Genesis of its own; an invite or
//	              auth key whose bundle names a store anchors the device to that store's Genesis, so its follower never
//	              runs first use and no island Genesis is drawn. A repo named notes on two islands is two repos: each
//	              Genesis draws its own config repo id and each island's evs knows only its own repos.
//	genesis       Once an island's Genesis is the device's, its chain A_0 is the store's (SetCurrentStoreGenesis), so
//	              the store ref names it and its listeners hear the new store.
//	recovery      D-CORE-25: an island's first device, finding its member with no binding in the island's log, is
//	              offered to bind the member's existing code (IslandRecoveryBindOffer): `ur keychain recovery-bind`
//	              reads the 12 words from /dev/tty, derives the same keys, signs the island's genesis_sig in ur, and
//	              hands the daemon only the public half (keychain.recovery_bind, BindRecovery's RecoveryBind).
//
// Pro and Team are unchanged: StorageMode reads hosted on them whatever else holds, and every rule here is conditioned
// on the island mode.
package sidecar

import (
	"errors"
	"fmt"
)

var (
	// A Community first use whose log handle is not this device's own storage service: the island's Genesis goes only
	// to its own service, never api.
	ErrStorageIslandNotOwn = errors.New("an island's genesis goes only to this device's own storage service")
)

// Whether this device's first use makes its island's Genesis: the mode is island and this device holds it. A
// Community device with a store indexer listed reads network, and Pro and Team read hosted.
func (self *Sidecar) StorageIslandFirstUse() bool {
	mode, holderId, _ := self.storageModeAndHolder()
	if mode != StorageModeIsland || holderId == nil {
		return false
	}
	identity := self.currentIdentity()
	return identity != nil && *holderId == identity.SidecarId
}

// Whether this device holds its own island, designated as the network's store or not: a confirmed policy, as START-1's
// address needs, is saved on it (MemberReplica.ConfirmedAclConfigRef). A designation promotes the island in place, log
// and Genesis unchanged (D-TEAM-37), so its owner's app writes the config it wrote before.
func (self *Sidecar) holdsOwnIsland() bool {
	mode, holderId, _ := self.storageModeAndHolder()
	if mode != StorageModeIsland && mode != StorageModeNetwork || holderId == nil {
		return false
	}
	identity := self.currentIdentity()
	return identity != nil && *holderId == identity.SidecarId
}

// Whether this device may make a network's Genesis at first use (§7.9's Bootstrap). At api the network owner's first
// device may, an app's sidecar among them (START-1), and api checks whose it is; a race's loser is admitted like any
// device. On its own island it is that device: the local row has each untagged member device make its own, and no other
// could. A device client's child never makes one in a store another device holds, nor before it knows which store it is.
func (self *Sidecar) firstUseMakesGenesis() bool {
	if !self.Paired() || self.StorageIslandFirstUse() {
		return true
	}
	mode, _, _ := self.knownStorageModeAndHolder()
	return mode == StorageModeHosted
}

// The handle a first-use bootstrap posts its Genesis and base 1 through, with whether the store is an island. On
// hosted it is today's (api); on Community it must be this device's own island, peer-authenticated in process, and
// anything else is refused: a Community Genesis never goes to api. A mode not known yet is refused too, though
// StorageMode reads it hosted.
func (self *Sidecar) storageBootstrapIsIsland(handle *StorageStoreHandle) (bool, error) {
	if _, active := self.storeTracker().activeSelection(handle.selection, false); !active {
		return false, ErrStorageMoveUnnamed
	}
	ref := handle.Ref()
	if ref.Mode == StorageModeHosted || ref.Mode == "" {
		if mode, _, _ := self.knownStorageModeAndHolder(); mode != StorageModeHosted {
			return false, ErrStorageIslandNotOwn
		}
		return false, nil
	}
	if ref.Mode != StorageModeIsland || !self.StorageIslandFirstUse() && !self.beginsOwnIsland(ref) {
		// the network store's Genesis is its holder's, migrated or adopted, never a first use of this device
		return false, fmt.Errorf("%w: the store is %s", ErrStorageIslandNotOwn, ref.Mode)
	}
	if err := handle.Err(); err != nil {
		return false, fmt.Errorf("%w: %w", ErrStorageIslandNotOwn, err)
	}
	if log := handle.Log(); !log.PeerAuthenticated || log.Token != nil {
		return false, ErrStorageIslandNotOwn
	}
	if _, isApi := handle.logClient.(*SidecarApi); isApi {
		return false, ErrStorageIslandNotOwn
	}
	return true, nil
}

// D-CORE-25's offer: true where this device is an island's first device (it holds the island), recovery bindings are
// on, the island's log has admitted this device's member and holds no binding for it. Then `ur login` and
// `ur keychain recovery-bind` offer to bind the member's existing code before any new one is drawn. False on Pro,
// Team and a network store, whose one log already carries the member's binding or its first code.
func (self *Sidecar) IslandRecoveryBindOffer() (bool, error) {
	if !self.settings.RecoveryBindings || !self.StorageIslandFirstUse() {
		return false, nil
	}
	if _, _, err := self.RecoveryAnchor(); err != nil {
		return false, err
	}
	authority := self.authority()
	if authority == nil {
		return false, ErrSidecarActNoAuthority
	}
	own, ok := self.approvalCapableAdmission(authority)
	if !ok {
		return false, nil
	}
	return authority.CurrentBinding(own.MemberId) == nil, nil
}
