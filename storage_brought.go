//go:build !ios_extension

// What comes into a storage that is in use, as a person reads it: this device's own files at its join
// (storage_join_page.go), and an export or a takeout that is brought back (storage_bring_back.go). Counts, sizes and
// display names alone: no id, no path and no content.

package sidecar

// What a part holds (StorageBroughtPart.Kind).
const (
	StorageBroughtRepositories = "repositories"
	StorageBroughtMail         = "mail"
	StorageBroughtAddresses    = "addresses"
	// logins, passkeys, secrets and the sessions with their record: one repo holds them
	StorageBroughtVault    = "vault"
	StorageBroughtAgents   = "agents"
	StorageBroughtSettings = "settings"
)

// Why something stays where it is (StorageStayed.Reason). It is whole there, and nothing deletes it.
const (
	// another member's, whose own device brings it
	StorageStaysOtherMember = "other_member"
	// this device may not administer it
	StorageStaysNotAdmin = "not_admin"
	// people could read it there who couldn't here, and the person hasn't said yes to that
	StorageStaysReaders = "readers"
	// somebody could read it here who couldn't before, or of whom nobody can tell: brought back, it stays out unasked
	StorageStaysNewReaders = "new_readers"
	// the network's rules let this device make none of its kind
	StorageStaysRules = "rules"
	// it couldn't be put together with the one that is there
	StorageStaysDiffers = "differs"
	// a rule or a tag of this device's own, which says who may do what: the person adds it in the network's rules
	StorageStaysAccess = "access"
	// the person left it out
	StorageStaysLeftOut = "left_out"
	// another device never finished it here
	StorageStaysUnfinished = "unfinished"
	// git's history doesn't come over yet (storageMergeGitCheck; owner decision 1744)
	StorageStaysGit = "git"
	// the same of a takeout's, whose git file git clone opens
	StorageStaysGitFile = "git_file"
)

// What the bringing waits for (Waits). It goes on by itself.
const (
	StorageBringWaitsNone = ""
	// the device that holds the storage is away
	StorageBringWaitsHolder = "holder"
	// the storage there is full, or this device's disk
	StorageBringWaitsRoom     = "room"
	StorageBringWaitsRoomHere = "room_here"
	// the app has to be open
	StorageBringWaitsApp = "app"
	// a connection that costs by the byte
	StorageBringWaitsUnmetered = "unmetered"
	// the person says who may read (StorageBroughtReader)
	StorageBringWaitsReaders = "readers"
	// anything else: it is tried again
	StorageBringWaitsRetry = "retry"
)

// One kind of what comes along.
type StorageBroughtPart struct {
	Kind string `json:"kind"`
	// how many repositories, and for any other kind how many boxes of it, which no page shows
	Count     int64 `json:"count"`
	ByteCount int64 `json:"byte_count"`
}

// Two things of one name, both kept.
type StorageBroughtName struct {
	Kind string `json:"kind"`
	Name string `json:"name"`
	// what the one that came is called there: "notes (Pixel)"
	As string `json:"as"`
}

// What didn't come along, still on this device.
type StorageStayed struct {
	// what StorageJoinActBring names, nil for a rule or a tag, which nothing brings
	RepoId *Id    `json:"repo_id,omitempty"`
	Kind   string `json:"kind"`
	Name   string `json:"name"`
	// a StorageStays* value
	Reason string `json:"reason"`
}

// A repository, or another part of what comes along, that somebody could read in the network's storage who can't read it
// here. It isn't copied before the person says yes to each.
type StorageBroughtReader struct {
	RepoId Id     `json:"repo_id"`
	Kind   string `json:"kind"`
	// "" for what has no name, which Kind says
	Name string `json:"name"`
	// the people's names, and how many there are
	People      []string `json:"people"`
	PeopleCount int64    `json:"people_count"`
	// names those people, and no others: the yes carries it (StorageJoinAct.ReadersMark)
	Mark string `json:"mark"`
}

// How far the bringing is.
type StorageBringProgress struct {
	DoneByteCount int64 `json:"done_byte_count"`
	ByteCount     int64 `json:"byte_count"`
	DoneCount     int64 `json:"done_count"`
	Count         int64 `json:"count"`
	// a StorageBringWaits* value
	Waits string `json:"waits"`
}
