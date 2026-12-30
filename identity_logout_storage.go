//go:build !ios_extension

// What a sign-out says about the storage this device holds (owner decision 1187). The storage's own half, which reads the
// store, is storage_logout.go; the sign-out is identity_logout.go. LogoutStorage reads and changes nothing. A sign-out
// takes a store that only this device uses with the person's yes to losing it, leaves one that can't be read with their
// yes to that, and is refused otherwise. It never removes a store that others use. A session that api ended signs nobody
// out: identity, keys and store stay, and the next sign-in here finds them.

package sidecar

import (
	"context"
	"errors"
)

// Whose the storage on this device is, as a sign-out needs it.
type SidecarLogoutStorageState string

const (
	// This device holds no store, or one with nothing in it.
	SidecarLogoutStorageNone SidecarLogoutStorageState = "none"
	// Only this device uses the store it holds, or it was removed from the network, and then nobody else can: a sign-out
	// removes it for good.
	SidecarLogoutStorageOwn SidecarLogoutStorageState = "own"
	// Other devices or people use it: no sign-out until it is moved, or they are removed.
	SidecarLogoutStorageShared SidecarLogoutStorageState = "shared"
	// This device can't read who uses it: no sign-out, unless the person leaves it here.
	SidecarLogoutStorageUnknown SidecarLogoutStorageState = "unknown"
)

var (
	// Only this device uses the store it holds, and nobody has said yes to losing it.
	ErrSidecarLogoutStorageOwn = errors.New("this device holds the network's only storage, and signing out deletes it for good: nothing was changed")
	// Another device or person uses the store this device holds.
	ErrSidecarLogoutStorageShared = errors.New("others use the storage on this device, so it has to stay signed in while they do; remove the devices that are gone; nothing was changed")
	// Who uses the store this device holds can't be read.
	ErrSidecarLogoutStorageUnknown = errors.New("this device can't read who else uses the storage on it, so it can't sign out yet; nothing was changed")
)

// A device or a person that uses the store too.
type SidecarLogoutOther struct {
	// Zero for a person who has no device in it.
	SidecarId Id `json:"sidecar_id"`
	// Zero for a device that is no person's, as a job's.
	MemberId Id `json:"member_id"`
	// The device's name where this device knows it.
	Name string `json:"name,omitempty"`
	// The device is this person's own.
	Mine bool `json:"mine,omitempty"`
}

// What a sign-out would mean for the storage on this device. The counts are what the store's own log names, and are
// zero unless State is own or shared.
type SidecarLogoutStorage struct {
	State SidecarLogoutStorageState `json:"state"`
	// Folders of files, mailboxes, and vaults of saved logins.
	FolderCount  int `json:"folder_count,omitempty"`
	MailboxCount int `json:"mailbox_count,omitempty"`
	VaultCount   int `json:"vault_count,omitempty"`
	// The bytes on this device.
	StoreByteCount int64 `json:"store_byte_count,omitempty"`
	// How many of the storages counted here are an old device's, which a start over left beside this one's.
	OlderCount int `json:"older_count,omitempty"`
	// Who else uses it, for shared, and for own who else the log names, where this device was removed.
	Others []SidecarLogoutOther `json:"others,omitempty"`
	// Unknown because the storage is being moved, which the person can finish first.
	Moving bool `json:"moving,omitempty"`
	// This device was removed from the network, so nobody else can use the storage here any more, whoever its log names. What was
	// saved only here goes with it, the others' too: the page says so, names them, and offers the export first.
	Removed bool `json:"removed,omitempty"`
	// Only our servers say that it was removed, by refusing its sign-in, and its own log doesn't: they may be wrong, so the page
	// says whose word it is.
	RemovedByServers bool `json:"removed_by_servers,omitempty"`
}

// The refusal of a sign-out that would do more to the storage than args agrees to, nil for none.
func (self *SidecarLogoutStorage) refusal(args *SidecarLogoutArgs) error {
	switch self.State {
	case SidecarLogoutStorageNone:
		return nil
	case SidecarLogoutStorageOwn:
		if args.DeleteStorage {
			return nil
		}
		return ErrSidecarLogoutStorageOwn
	case SidecarLogoutStorageShared:
		return ErrSidecarLogoutStorageShared
	}
	if args.KeepUnreadableStorage {
		return nil
	}
	return ErrSidecarLogoutStorageUnknown
}

// Reads what networkId's stores on this device hold and who uses them. Nil on a leg that can hold none.
var sidecarLogoutStorage func(ctx context.Context, sidecar *Sidecar, networkId Id) (*SidecarLogoutStorage, error)

// Ends the restore of an export that runs on sidecar and lets none begin until release (storage_recover_alone_run.go).
// ended says whether one ran. Nil on a leg that can hold no store.
var sidecarLogoutStorageStill func(sidecar *Sidecar) (release func(), ended bool)

// The storage of a sign-out that args agrees to, with no restore beside it until release. One that finished while the
// sign-out lands would leave a store that waits for this device, which is gone then. A restore that ends here goes on
// after the next sign-in, or is given up. A sign-out that is refused before that ends none.
func (self *Sidecar) agreedLogoutStorage(ctx context.Context, networkId Id, args *SidecarLogoutArgs) (storage *SidecarLogoutStorage, release func(), err error) {
	read := func() error {
		if storage, err = self.logoutStorage(ctx, networkId); err != nil {
			return err
		}
		return storage.refusal(args)
	}
	if err := read(); err != nil {
		return nil, nil, err
	}
	if sidecarLogoutStorageStill == nil {
		return storage, func() {}, nil
	}
	release, ended := sidecarLogoutStorageStill(self)
	if ended || storage.State == SidecarLogoutStorageUnknown {
		// one may have finished just before
		if err := read(); err != nil {
			release()
			return nil, nil, err
		}
	}
	return storage, release, nil
}

// What a sign-out would mean for the storage on this device, to show before the person decides. ErrSidecarNoIdentity
// when nothing is enrolled, and ErrSidecarStartOverPending while the network waits for its new device, when a sign-out is
// refused whatever the person says of the storage.
func (self *Sidecar) LogoutStorage(ctx context.Context) (*SidecarLogoutStorage, error) {
	if self.instance == nil {
		return nil, ErrSidecarClosed
	}
	networkId := self.enrolledNetworkId()
	if networkId == nil {
		return nil, ErrSidecarNoIdentity
	}
	if self.instance.startOverPending(*networkId) {
		return nil, ErrSidecarStartOverPending
	}
	return self.logoutStorage(ctx, *networkId)
}

// What the network's stores on this device hold, or none where a build can hold none.
func (self *Sidecar) logoutStorage(ctx context.Context, networkId Id) (*SidecarLogoutStorage, error) {
	if sidecarLogoutStorage == nil {
		return &SidecarLogoutStorage{State: SidecarLogoutStorageNone}, nil
	}
	return sidecarLogoutStorage(ctx, self, networkId)
}
