//go:build !sidecar_http && !ios_extension

// The person's storage acts on this device (§18.5's Storage(); owner decision 816; D-CORE-22, D-SDK-33, D-SDK-34),
// which `ur storage` reaches through the daemon's storage methods (daemon_storage.go, daemon_storage_pair.go,
// daemon_storage_migrate.go) and an app reaches in process through the sdk's Storage(), so a phone's sidecar, which
// links no daemon file, runs the same act and answers the same refusals:
//
//	SetStorageCache      the cache cap of a store another device holds: bytes, none or default, at once, since a
//	                     cache only evicts clean content; kept in storage.state over Storage.CacheByteCount, and the
//	                     running evs client's cache is held to it before the act answers (applyStorageCache)
//	SetStorageKeepOffline
//	                     a repository whose cached files no cap takes, on a device whose store another device holds: at
//	                     once, kept in the cache itself (EvsClient.SetCacheKeepOffline). It fetches nothing: what this
//	                     device read of the repository, and reads from then on, stays
//	SetStorageCap        the held store's cap: bytes or none, the person's confirmed act on the store's holder alone
//	DesignateStoreHolder the network's store indexer, an Owner's act (§7.9's store indexer): a daemon its store admits
//	                     or the network's indexer enclave, by an IndexerSet with store (storage.designate's act)
//	SetStorageBackup     a phone's switch for its island in the OS backup, sealed objects only, on by default: the
//	                     person's confirmed act, kept in storage.state over Storage.OsBackup; the app applies it to
//	                     the island's directory at each start and change (the sdk's SidecarStorageBackupHost, QD-1563)
//	StorageActRefusal    a storage act's error as its refusal: the cap's and the backup's, a migration's, an
//	                     export's and an import's
//	StoragePairingRefusal
//	                     a pairing act's error as its refusal, its message this code's own words
//
// The refusals are STORAGE-814.md section 3's codes, answers rather than faults: STORAGE_REFUSED where the act is not
// this host's, this store's or this tier's, STORAGE_NOT_DRIVER where only the store's holder acts. A choice the acts do
// not take is ErrStorageChoice, which the daemon answers as a params error.

package sidecar

import (
	"context"
	"errors"
	"io/fs"
	"strings"
	"syscall"

	"github.com/urnetwork/sidecar/protocol"
)

// The storage refusal codes (STORAGE-814.md section 3).
const (
	StorageRefusalRefused       = "STORAGE_REFUSED"
	StorageRefusalNotDriver     = "STORAGE_NOT_DRIVER"
	StorageRefusalClashOpen     = "STORAGE_CLASH_OPEN"
	StorageRefusalNoRoom        = "STORAGE_NO_ROOM"
	StorageRefusalExportInvalid = "STORAGE_EXPORT_INVALID"
	StorageRefusalFolder        = "STORAGE_FOLDER"
	StorageRefusalPairOffline   = "STORAGE_PAIR_OFFLINE"
	StorageRefusalPairMismatch  = "STORAGE_PAIR_MISMATCH"
	// Nothing was done: the act asks for the person's unlock, which this computer can't ask for, or which they didn't give.
	StorageRefusalNoUnlock    = "no_unlock"
	StorageRefusalNotUnlocked = "not_unlocked"
)

// The choices storage.cache and storage.cap take.
const (
	daemonStorageChoiceBytes   = "bytes"
	daemonStorageChoiceNone    = "none"
	daemonStorageChoiceDefault = "default"
)

// The refusals' messages. None names an id or a path (I-13).
const (
	daemonStorageRefusedHosted    = "a hosted network's storage is URnetwork's: there is no cap to set here"
	daemonStorageRefusedNotHolder = "only the device that holds the store sets its cap"
	storageRefusedOfflineHosted   = "a hosted network's storage is URnetwork's: a device keeps no repository offline there"
	storageRefusedOfflineHolder   = "this device holds the store, so everything in it is here already"
	storageRefusedOfflineRepo     = "this network has no such repository"
	storageRefusedBackupHost      = "only a phone's island goes into its OS backup"
	storageRefusedBackupIsland    = "only the island this phone holds goes into its OS backup"
)

// A choice of bytes, none or default that the act does not take, or a count out of its range. The text names no
// value.
var ErrStorageChoice = errors.New("the params are not a storage method's")

// A storage refusal as an error, for the root's own callers and the sdk's.
type StorageRefusalError struct {
	Code    string
	Message string
}

// The refusal's code and message.
func (self *StorageRefusalError) Error() string {
	if self.Message == "" {
		return self.Code
	}
	return self.Code + ": " + self.Message
}

// The largest count a cap or a cache cap takes, from settings.
func (self *Sidecar) storageChoiceMaxByteCount() int64 {
	if device := self.storageSettings().Device; device != nil && 0 < device.ChoiceMaxByteCount {
		return device.ChoiceMaxByteCount
	}
	return DefaultSidecarStorageSettings().Device.ChoiceMaxByteCount
}

// A choice of bytes, none or (where allowed) default, with its count, at most maxByteCount.
func checkDaemonStorageChoice(choice string, byteCount int64, allowDefault bool, maxByteCount int64) error {
	switch choice {
	case daemonStorageChoiceBytes:
		if byteCount <= 0 || maxByteCount < byteCount {
			return ErrStorageChoice
		}
	case daemonStorageChoiceNone:
		if byteCount != 0 {
			return ErrStorageChoice
		}
	case daemonStorageChoiceDefault:
		if !allowDefault || byteCount != 0 {
			return ErrStorageChoice
		}
	default:
		return ErrStorageChoice
	}
	return nil
}

// Sets this device's cache cap: choice bytes, none or default (storage.cache), kept in storage.state, at once. An error
// after the choice is kept says that the cache didn't make all the room yet; the same act again goes on with it.
func (self *Sidecar) SetStorageCache(choice string, byteCount int64) error {
	if err := checkDaemonStorageChoice(choice, byteCount, true, self.storageChoiceMaxByteCount()); err != nil {
		return err
	}
	if err := self.updateStorageStateRecord(func(record *StorageStateRecord) {
		record.Cache = choice
		record.CacheByteCount = byteCount
		if choice != daemonStorageChoiceBytes {
			record.CacheByteCount = 0
		}
	}); err != nil {
		return err
	}
	err := self.applyStorageCache()
	self.StorageChanged()
	return err
}

// Keeps a repository offline on this device, or stops (storage.keep_offline; DESIGN-UI.md's Keep offline, D-UI-7): the
// files of it that this device has read, and those it reads from then on, stay in its cache whatever the cap, so they open
// while the store's holder is away. Nothing is fetched for it. Stopping lets the cap take them at once. Refused, as a
// *StorageRefusalError, on a hosted network, on the store's holder, and for a repository the network does not have.
func (self *Sidecar) SetStorageKeepOffline(repoId Id, keep bool) error {
	state := self.StorageStatus()
	switch {
	case state.Mode == string(StorageModeHosted):
		return &StorageRefusalError{Code: StorageRefusalRefused, Message: storageRefusedOfflineHosted}
	case state.HolderThis:
		return &StorageRefusalError{Code: StorageRefusalRefused, Message: storageRefusedOfflineHolder}
	}
	client := self.EvsClient()
	if client == nil {
		return ErrEvsNoConfig
	}
	if keep {
		config, err := self.configState()
		if err != nil {
			return err
		}
		if config.Repo(repoId) == nil {
			return &StorageRefusalError{Code: StorageRefusalRefused, Message: storageRefusedOfflineRepo}
		}
	}
	if err := client.SetCacheKeepOffline(repoId, keep); err != nil {
		return err
	}
	self.StorageChanged()
	return nil
}

// The repositories this device keeps offline, in id order: none on a hosted network, on the store's holder and before
// this device's client runs.
func (self *Sidecar) StorageKeptOffline() ([]Id, error) {
	state := self.StorageStatus()
	client := self.EvsClient()
	if state.Mode == string(StorageModeHosted) || state.HolderThis || client == nil {
		return []Id{}, nil
	}
	return client.CacheKeptOfflineRepos()
}

// Sets the held store's cap: choice bytes or none (storage.cap), kept in storage.state and applied at once. A person's
// confirmed act alone: origin must be SidecarActConfirmed. Refused, as a *StorageRefusalError, on a hosted network and
// on a device that does not hold the store.
func (self *Sidecar) SetStorageCap(choice string, byteCount int64, origin SidecarActOrigin) error {
	if origin != SidecarActConfirmed {
		return ErrSidecarActRefused
	}
	if err := checkDaemonStorageChoice(choice, byteCount, false, self.storageChoiceMaxByteCount()); err != nil {
		return err
	}
	state := self.StorageStatus()
	switch {
	case state.Mode == string(StorageModeHosted):
		return &StorageRefusalError{Code: StorageRefusalRefused, Message: daemonStorageRefusedHosted}
	case !state.HolderThis:
		return &StorageRefusalError{Code: StorageRefusalNotDriver, Message: daemonStorageRefusedNotHolder}
	}
	if choice == daemonStorageChoiceNone {
		byteCount = 0
	}
	if err := self.updateStorageStateRecord(func(record *StorageStateRecord) {
		record.CapSet = true
		record.CapByteCount = byteCount
	}); err != nil {
		return err
	}
	if err := self.applyStorageCap(byteCount); err != nil {
		return err
	}
	self.StorageChanged()
	return nil
}

// Sets a phone's switch for its island in its iCloud or Google backup (§18.5's SetBackup; §18.7's storage hosts): a
// person's confirmed act alone, kept in storage.state over Storage.OsBackup, a storage event carrying the new Backup.
// Refused, as a *StorageRefusalError, on any host but a phone and on a phone whose network's store is not its own
// island. The app applies the switch to the island's directory; nothing here moves a file.
func (self *Sidecar) SetStorageBackup(enabled bool, origin SidecarActOrigin) error {
	return self.setStorageBackup(enabled, origin, sidecarPhoneLeg)
}

// SetStorageBackup, phone saying whether this host is a phone (a test's leg in place of this build's).
func (self *Sidecar) setStorageBackup(enabled bool, origin SidecarActOrigin, phone bool) error {
	if origin != SidecarActConfirmed {
		return ErrSidecarActRefused
	}
	if !phone {
		return &StorageRefusalError{Code: StorageRefusalRefused, Message: storageRefusedBackupHost}
	}
	if state := self.StorageStatus(); state.Mode != string(StorageModeIsland) || !state.HolderThis {
		return &StorageRefusalError{Code: StorageRefusalRefused, Message: storageRefusedBackupIsland}
	}
	if err := self.updateStorageStateRecord(func(record *StorageStateRecord) {
		backup := enabled
		record.Backup = &backup
	}); err != nil {
		return err
	}
	self.StorageChanged()
	return nil
}

// Designates the Community network's store indexer as the person confirmed it (origin), by an IndexerSet with store
// signed by this device (DesignateIndexerSidecar): subjectId a sidecar_id this network's verified state admits, or
// enclaveId the network's indexer enclave, or neither for this device itself, which only a daemon may be. check is the
// person's presence check where the log covers the act; nil where none is at hand. Refused, as a *StorageRefusalError
// with STORAGE_REFUSED, where the signer refuses the designation before anything is signed (config_indexer.go's
// ErrIndexerStoreRefused); both ids set is ErrStorageChoice. Nothing here moves content, so while this device's migrations
// can't bring one device's store into another's (bringsIslands) any holder but this device is refused too: a pair would
// end by it, and each device that holds something would stay with its own store (owner decision 1473).
func (self *Sidecar) DesignateStoreHolder(ctx context.Context, subjectId *Id, enclaveId *Id, origin SidecarActOrigin, check SidecarPresenceCheck) error {
	if origin != SidecarActConfirmed {
		return ErrSidecarActRefused
	}
	if subjectId != nil && enclaveId != nil {
		return ErrStorageChoice
	}
	designation := &IndexerDesignation{
		Scope: protocol.IndexerScope_INDEXER_SCOPE_NETWORK, Store: true, thisDeviceAlone: !self.StorageMigrations().bringsIslands(),
	}
	if subjectId != nil {
		designation.SidecarId = *subjectId
	}
	if enclaveId != nil {
		id := *enclaveId
		designation.EnclaveId = &id
	}
	if follower := self.ConfigFollower(); follower != nil {
		designation.ConfigKey = follower.CurrentConfigKey
	}
	if err := self.DesignateIndexerSidecar(ctx, designation, origin, check); err != nil {
		if refusal := storageDesignateRefusal(err); refusal != nil {
			return refusal
		}
		return err
	}
	return nil
}

// A store designation the signer refused, as its refusal: the signer's reason without the sentinel's own words.
func storageDesignateRefusal(err error) *StorageRefusalError {
	if !errors.Is(err, ErrIndexerStoreRefused) {
		return nil
	}
	if elsewhere := (*IndexerStoreElsewhereError)(nil); errors.As(err, &elsewhere) && !elsewhere.paired() {
		// nobody was shown those devices here, so the answer says where the person is
		return &StorageRefusalError{Code: StorageRefusalRefused, Message: indexerStoreRefusedUnasked}
	}
	message := err.Error()
	if prefix := ErrIndexerStoreRefused.Error() + ": "; len(prefix) < len(message) && strings.HasPrefix(message, prefix) {
		message = message[len(prefix):]
	}
	return &StorageRefusalError{Code: StorageRefusalRefused, Message: message}
}

// A storage act's error as its refusal, nil for any other error, which is the caller's to surface as a fault: the
// cap's and the backup's own refusals, a migration's, an export's and an import's, by section 3's codes.
func StorageActRefusal(err error) *StorageRefusalError {
	var refusal *StorageRefusalError
	if errors.As(err, &refusal) {
		return &StorageRefusalError{Code: refusal.Code, Message: refusal.Message}
	}
	var unlock *PersonUnlockRefusal
	if errors.As(err, &unlock) {
		switch unlock.Reason {
		case PersonUnlockDeclined, PersonUnlockTimedOut, PersonUnlockEnded:
			return &StorageRefusalError{Code: StorageRefusalNotUnlocked, Message: "the person didn't unlock this computer for it"}
		}
		if unlock.Reason.Unavailable() {
			return &StorageRefusalError{Code: StorageRefusalNoUnlock, Message: "this computer can't ask for its unlock"}
		}
		return &StorageRefusalError{Code: StorageRefusalRefused, Message: "this computer asks for its unlock no more now: try again in a few minutes"}
	}
	code := ""
	switch {
	case errors.Is(err, ErrStorageClashOpen):
		code = StorageRefusalClashOpen
	case errors.Is(err, ErrStorageExportInvalid):
		code = StorageRefusalExportInvalid
	case errors.Is(err, ErrStorageExportIncomplete):
		code = StorageRefusalNotDriver
	case errors.Is(err, ErrStorageFolderName), errors.Is(err, fs.ErrPermission), errors.Is(err, syscall.ENOSPC):
		code = StorageRefusalFolder
	case errors.Is(err, ErrStorageMigrationUnknown), errors.Is(err, ErrStorageMigrationState),
		errors.Is(err, ErrStorageClashChoice), errors.Is(err, ErrStorageMigrationIncomplete), errors.Is(err, ErrStorageRefused):
		code = StorageRefusalRefused
	default:
		return nil
	}
	return &StorageRefusalError{Code: code, Message: err.Error()}
}

// A pairing act's error as its refusal, nil for any other error: STORAGE_PAIR_MISMATCH where either person said the
// numbers differ, STORAGE_REFUSED where this island does not pair with the device or knows no such pairing, and
// STORAGE_PAIR_OFFLINE where the other device is not listed, did not answer or has pairing closed. The message is this
// code's own words, never a peer's or a server's text.
func StoragePairingRefusal(err error) *StorageRefusalError {
	code := ""
	switch {
	case errors.Is(err, ErrIslandPairingMismatch):
		code = StorageRefusalPairMismatch
	case errors.Is(err, ErrIslandPairingRefused), errors.Is(err, ErrIslandPairingUnknown):
		code = StorageRefusalRefused
	case errors.Is(err, ErrIslandPairingOffline), errors.Is(err, ErrIslandPairingClosed):
		code = StorageRefusalPairOffline
	default:
		return nil
	}
	message := ""
	var pairingErr *islandPairingError
	switch {
	case errors.As(err, &pairingErr):
		// this code's own words, without the cause
		message = pairingErr.Error()
	case errors.Is(err, ErrIslandPairingMismatch):
		message = ErrIslandPairingMismatch.Error()
	case errors.Is(err, ErrIslandPairingUnknown):
		message = ErrIslandPairingUnknown.Error()
	case errors.Is(err, ErrIslandPairingClosed):
		message = ErrIslandPairingClosed.Error() + " on this device: open it first (ur pair add)"
	case errors.Is(err, ErrIslandPairingOffline):
		message = ErrIslandPairingOffline.Error()
	}
	return &StorageRefusalError{Code: code, Message: message}
}
