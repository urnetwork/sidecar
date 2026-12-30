//go:build !ios_extension

// Full copies of the network's storage on further devices, as a person sees and sets them (§11.13's durability rows,
// D-EVS-17; owner decision 1593): who keeps one, how far each is, and what happens once the storage's holder is lost.
//
//	add      an Owner's device names another one, or itself, for mirror (IndexerSet). That device's own host copies
//	         every repo it may read (evs_mirror_host.go) and keeps up
//	far      each copy says how far it is: its device writes a sealed line of counts and times into its row
//	         (storage_copies_state.go), which every device of the network reads. No name and no path
//	lost     the holder was removed, or isn't heard of. The person has a copy take its place (storage_take_over.go)
//	remove   the designation retired: the copy is deleted there once the storage answers that it holds everything
//
// Every sentence and order is the sdk's (sidecar_storage_copies_view_controller.go).

package sidecar

// How a copy stands (StorageCopy.State).
const (
	// the device keeps none
	StorageCopyNone = ""
	// named, and nothing was heard of it since
	StorageCopyAsked = "asked"
	// the first pass is under way
	StorageCopyCopying = "copying"
	// it holds everything as of CurrentAtMs
	StorageCopyCurrent = "current"
	// it holds what the holder had at CurrentAtMs, but for what the holder's own disk didn't give (StorageCopy.HolderUnreadCount)
	StorageCopyPartial = "partial"
	// it holds an older state and goes on
	StorageCopyBehind = "behind"
	// its device has no room left
	StorageCopyFull = "full"
	// a check found something that doesn't read; it is fetched again
	StorageCopyDamaged = "damaged"
	// it holds what the network's storage doesn't have, and stays as it is
	StorageCopyAhead = "ahead"
	// it is deleted there
	StorageCopyLeaving = "leaving"
	// no copy: the device had the storage before, and has all of it that hasn't arrived at the new place. It can go on with it
	// once that place is lost (storage_take_left.go)
	StorageCopyLeft = "left"
)

// What an object is to a person (StorageLeftOut.Kind).
const (
	// the bytes of files
	StorageLeftOutContent = "content"
	// a branch, or a part of its history
	StorageLeftOutHistory = "history"
	// which files a branch has
	StorageLeftOutIndex = "index"
	// messages, settings and other records
	StorageLeftOutRecord = "record"
	// what the storage knows of the repository itself
	StorageLeftOutRepo = "repo"
	// keys to what it holds
	StorageLeftOutKeys  = "keys"
	StorageLeftOutOther = "other"
)

// How many objects of one kind and one repository didn't read and were left out.
type StorageLeftOut struct {
	Kind string `json:"kind"`
	// nil where the object belongs to none, or to several
	RepoId *Id `json:"repo_id,omitempty"`
	// the repository's name, as far as this device knows it
	Name  string `json:"name,omitempty"`
	Count int64  `json:"count"`
}

// One device and the copy it keeps, or could.
type StorageCopy struct {
	SidecarId  Id     `json:"sidecar_id"`
	Name       string `json:"name"`
	ThisDevice bool   `json:"this_device"`
	// a StorageHolder* value
	Kind  string `json:"kind"`
	State string `json:"state"`
	// what it holds of what it is to hold
	DoneByteCount int64 `json:"done_byte_count"`
	ByteCount     int64 `json:"byte_count"`
	RepoCount     int64 `json:"repo_count"`
	// what it may not read, which it doesn't hold
	UnreadCount int64 `json:"unread_count"`
	// every repository of the network's that the copy doesn't hold whole, those it may not read and those it hasn't copied to
	// their end: what is missing of them stays with the holder alone where the copy takes its place. MissingNames are the names this device knows of them, at most
	// StorageCopyMissingNameMaxCount. Without MissingKnown nobody can say it now, and the copy takes no place
	MissingKnown bool     `json:"missing_known"`
	MissingCount int64    `json:"missing_count"`
	MissingNames []string `json:"missing_names,omitempty"`
	// names what is missing and CurrentAtMs together (StorageCopiesAct.MissingMark)
	MissingMark string `json:"missing_mark,omitempty"`
	// how many objects the holder's own disk didn't give when the copy was last brought up to date, and what they are, at most
	// StorageCopyMissingNameMaxCount lines. The copy keeps what it had of them, and asks for them again each time
	HolderUnreadCount int64             `json:"holder_unread_count,omitempty"`
	HolderUnread      []*StorageLeftOut `json:"holder_unread,omitempty"`
	// when it last held everything, when it last checked it whole, and when it was last heard; 0 for never
	CurrentAtMs int64 `json:"current_at_ms"`
	CheckedAtMs int64 `json:"checked_at_ms"`
	HeardAtMs   int64 `json:"heard_at_ms"`
	// this device's person may add, remove, and have it take the holder's place
	CanAdd      bool `json:"can_add"`
	CanRemove   bool `json:"can_remove"`
	CanTakeOver bool `json:"can_take_over"`
	// this device's own copy, which has what the storage in use doesn't: only its person deletes it
	CanDelete bool `json:"can_delete,omitempty"`
}

// How taking the holder's place goes (StorageCopies.TakeOver).
const (
	StorageTakeOverNone    = ""
	StorageTakeOverRunning = "running"
	// the copy took over, and the lost device is still in the network: StorageCopiesActTakeOver of the same device once more
	// removes it, with the person's key
	StorageTakeOverWaits = "waits"
	StorageTakeOverDone  = "done"
)

// The network's storage and its copies, now.
type StorageCopies struct {
	// the network keeps its own storage, so its copies are the person's matter
	Offered    bool   `json:"offered"`
	HolderId   *Id    `json:"holder_id,omitempty"`
	HolderName string `json:"holder_name"`
	HolderKind string `json:"holder_kind"`
	HolderThis bool   `json:"holder_this"`
	// when the holder last answered this device, 0 while it does, and whether it was removed from the network
	AwaySinceMs   int64 `json:"away_since_ms"`
	HolderRemoved bool  `json:"holder_removed"`
	// the holder is an enclave that is silent, and nobody said here that it is gone: it may only be locked, and has everything.
	// Nothing takes its place until then
	HolderLocked bool           `json:"holder_locked,omitempty"`
	Copies       []*StorageCopy `json:"copies"`
	TakeOver     string         `json:"take_over"`
	TakeOverId   *Id            `json:"take_over_id,omitempty"`
	// within waits, the lost device's name
	TakeOverOldName string `json:"take_over_old_name,omitempty"`
	// what the lost device's removal, which goes with a copy taking its place, does to its app: a DeviceSignOut* value. Where
	// a copy can take the holder's place, and within waits
	OldSignOut string               `json:"old_sign_out,omitempty"`
	Progress   StorageBringProgress `json:"progress"`
	// SidecarStorageState.OtherHolderId, nil for none, and what is known of that device
	OtherHolderId      *Id    `json:"other_holder_id,omitempty"`
	OtherHolderName    string `json:"other_holder_name,omitempty"`
	OtherHolderSinceMs int64  `json:"other_holder_since_ms,omitempty"`
}

// What a person does on the page (StorageCopiesAct.Act).
const (
	StorageCopiesActAdd      = "add"
	StorageCopiesActRemove   = "remove"
	StorageCopiesActTakeOver = "take_over"
	// StorageCopy.CanDelete's
	StorageCopiesActDelete = "delete"
	// the device of SidecarStorageState.OtherHolderId is lost too: it is signed out for good, and what was refused for it goes
	// again. In every mode, and from the pages of a restore and of an enclave too
	StorageCopiesActHolderLost = "holder_lost"
)

// The refusal's code where SidecarStorageState.OtherHolderId has the storage by our servers: the person is asked about that device.
const StorageRefusalOtherHolder = "STORAGE_OTHER_HOLDER"

// The refusal's code where the person said that this device is lost too, and our servers didn't let this one sign it out, as they
// let none that came by ur login. The person removes it at ur.io and does the same again.
const StorageRefusalOtherHolderStands = "STORAGE_OTHER_HOLDER_STANDS"

// One act of the page (Sidecar.ActOnStorageCopies). It is the person's alone, confirmed, and signed by this device; with a
// presence key where the network's rules ask for one.
type StorageCopiesAct struct {
	Act       string `json:"act"`
	SidecarId *Id    `json:"sidecar_id"`
	// take_over: the StorageCopy.MissingMark of what the person was shown and said yes to. With any other than the copy has
	// now, nothing is taken over
	MissingMark string `json:"missing_mark,omitempty"`
}

// How many names of missing repositories a copy's row carries. MissingCount counts them all.
const StorageCopyMissingNameMaxCount = 100
