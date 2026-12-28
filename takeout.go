//go:build !sidecar_http && !ios_extension

// Take everything out (owner decision 1497; od-1172): a readable, whole copy of what a person has in Sidecar, for every
// network, wherever its storage is, and also after its plan ended: files as files, repositories as git bundles, mail as
// .eml, sessions, programs, notes and settings, and saved logins as CSV where the person asks for them. It is something
// else than an export (storage_export.go), which is sealed and restores a network.
//
//	who      the person alone, by this device's own unlock (TakeoutConsent): never an agent, a program or a tool. The
//	         daemon's methods hold their caller to that (daemon_takeout.go); an app asks its device's lock before it
//	         calls. A computer without an unlock to ask takes a word that the person typed, and then gives no logins
//	         (owner decision 1500)
//	what     what this person may read, by the same reads that show it to them. A Team's shared things go into an
//	         Owner's copy. What isn't in it is said, with why (TakeoutLeft)
//	one      copy at a time, for as long as this network is open here, whatever page or command asked for it. It goes on
//	         where it stopped, also after the process ended (takeout_journal.go)
//	changes  nothing in the network, and removes nothing but what an unfinished copy of its own holds and the network no
//	         longer does
//
// Everything a page or a command shows of it is in TakeoutStanding, which the daemon answers as it is.

package sidecar

import (
	"errors"
)

// Where the copy stands.
type TakeoutState string

const (
	// Nothing goes on, and nothing is counted yet.
	TakeoutIdle     TakeoutState = "idle"
	TakeoutCounting TakeoutState = "counting"
	TakeoutReady    TakeoutState = "ready"
	TakeoutRunning  TakeoutState = "running"
	// It runs, and nothing can be reached: it goes on by itself.
	TakeoutWaiting TakeoutState = "waiting"
	// One that was begun isn't whole: GoOn or ClearStopped.
	TakeoutStopped TakeoutState = "stopped"
	TakeoutDone    TakeoutState = "done"
)

// The parts of a copy, in its order.
type TakeoutPartKind string

const (
	TakeoutPartFiles        TakeoutPartKind = "files"
	TakeoutPartRepositories TakeoutPartKind = "repositories"
	TakeoutPartMail         TakeoutPartKind = "mail"
	TakeoutPartLogins       TakeoutPartKind = "logins"
	TakeoutPartSessions     TakeoutPartKind = "sessions"
	TakeoutPartPrograms     TakeoutPartKind = "programs"
	TakeoutPartSettings     TakeoutPartKind = "settings"
)

// What a copy leaves out.
type TakeoutLeftKind string

const (
	// Older versions of files. The copy has each file as it is now.
	TakeoutLeftOldVersions TakeoutLeftKind = "old_versions"
	// Folders that this device can't open.
	TakeoutLeftElsewhere TakeoutLeftKind = "elsewhere"
	// Mail that another device of the person's receives and keeps.
	TakeoutLeftMailElsewhere TakeoutLeftKind = "mail_elsewhere"
	// Calendars, which are only linked.
	TakeoutLeftCalendars TakeoutLeftKind = "calendars"
	// Passkeys, whose keys never leave.
	TakeoutLeftPasskeys TakeoutLeftKind = "passkeys"
	// Saved logins: not asked for, or not to be had here.
	TakeoutLeftLogins     TakeoutLeftKind = "logins"
	TakeoutLeftLoginsHere TakeoutLeftKind = "logins_here"
	// The Team's things that this member can open and that go into an Owner's copy.
	TakeoutLeftTeam TakeoutLeftKind = "team"
	// What other members of the Team keep to themselves, where this member could open it.
	TakeoutLeftMembers TakeoutLeftKind = "members"
	// The Team's things that no Owner can open, or this one can't. Whoever made them has them in their copy.
	TakeoutLeftTeamClosed TakeoutLeftKind = "team_closed"
	// The mail of a Team's groups that this person isn't in, which goes into its members' copies.
	TakeoutLeftGroups TakeoutLeftKind = "groups"
	// Branches that single devices keep to themselves, with work that may not be on a shared one.
	TakeoutLeftDrafts TakeoutLeftKind = "drafts"
	// Single things that can't be read now. More than one at once is a TakeoutMissing.
	TakeoutLeftUnread TakeoutLeftKind = "unread"
)

// Why an act was refused, or why a copy stopped before its end.
type TakeoutProblem string

const (
	TakeoutProblemNone TakeoutProblem = ""
	// The place can't be written.
	TakeoutProblemFolder TakeoutProblem = "folder"
	// The stopped copy's place isn't there.
	TakeoutProblemFolderGone TakeoutProblem = "folder_gone"
	// Another place than the stopped copy's.
	TakeoutProblemFolderOther TakeoutProblem = "folder_other"
	TakeoutProblemNoRoom      TakeoutProblem = "no_room"
	TakeoutProblemNetwork     TakeoutProblem = "network"
	TakeoutProblemLocked      TakeoutProblem = "locked"
	TakeoutProblemBusy        TakeoutProblem = "busy"
	// This computer can't ask for its unlock: the person types the word (TakeoutStanding.AsksWord).
	TakeoutProblemWord TakeoutProblem = "word"
	// Another word than the one asked for.
	TakeoutProblemTyped TakeoutProblem = "typed"
	// The person didn't unlock. A computer's own reason is beside it (DaemonTakeoutReply.UnlockReason).
	TakeoutProblemUnlock TakeoutProblem = "unlock"
	// Not the person's own app or terminal.
	TakeoutProblemPersonOnly  TakeoutProblem = "person_only"
	TakeoutProblemUnavailable TakeoutProblem = "unavailable"
	TakeoutProblemFailed      TakeoutProblem = "failed"
)

// A refusal, or the end of a copy that didn't finish, by its reason. errors.As finds it.
type TakeoutError struct {
	Problem TakeoutProblem
	// what it came from, nil for nothing
	Err error
}

// Names what went wrong with a takeout, with the cause where there is one.
func (self *TakeoutError) Error() string {
	if self.Err != nil {
		return "takeout: " + string(self.Problem) + ": " + self.Err.Error()
	}
	return "takeout: " + string(self.Problem)
}

// The cause underneath, for errors.Is.
func (self *TakeoutError) Unwrap() error {
	return self.Err
}

// The reason err carries: TakeoutProblemFailed for one that carries none, TakeoutProblemNone for nil.
func TakeoutProblemOf(err error) TakeoutProblem {
	if err == nil {
		return TakeoutProblemNone
	}
	if refused := (*TakeoutError)(nil); errors.As(err, &refused) {
		return refused.Problem
	}
	return TakeoutProblemFailed
}

// The word that a person types where a computer has no unlock to ask for, in every language.
const TakeoutWord = "takeout"

// How the person said yes. Its caller has asked them right before the call: a copy that begins keeps nothing of it, and
// GoOn needs another.
type TakeoutConsent string

const (
	// They unlocked this device, or this browser's key origin asked for their key.
	TakeoutConsentUnlock TakeoutConsent = "unlock"
	// They typed TakeoutWord on a computer that has no unlock to ask for. No logins.
	TakeoutConsentWord TakeoutConsent = "word"
)

// Where a copy goes.
type TakeoutPlace struct {
	Folder StorageFolder
	// What finds Folder again after this process ended: a path, or a picked folder in the app's own terms. Kept sealed.
	Id string
	// As a person reads it.
	Name string
	// The whole path of Folder on a computer, "" elsewhere.
	Path string
	// The copy is ZIP files of at most this many bytes, for a phone's folder and a browser. 0 is a folder of files.
	ArchiveByteCount int64
	// What Folder has free, -1 where nobody can say. Nil is that too.
	FreeByteCount func() int64
}

// A place's Folder whose Commit waits for somebody, as a browser's page: optional. A sign-out and a lock wait for the copy
// to end, so without it they would wait for them too.
type TakeoutFolderEnder interface {
	// The copy is cancelled: a Commit that waits returns now, and nothing more is written. It can be called during any other
	// call, and again.
	CancelCopy()
	// The copy has ended, however it did, and has no writer open. The place may be copied into again.
	EndCopy()
}

// One part of the copy.
type TakeoutPart struct {
	Kind      TakeoutPartKind `json:"kind"`
	Count     int64           `json:"count"`
	ByteCount int64           `json:"byte_count"`
	// Its size is an estimate.
	About bool `json:"about,omitempty"`
	// The copy that runs or stopped has it whole.
	Done bool `json:"done,omitempty"`
	// It can't be read whole now, so Count and ByteCount are of what could be.
	Unread bool `json:"unread,omitempty"`
}

// What was looked for and can't be read whole: a part, or a folder or a repository in one. A copy goes on without it and
// says so.
type TakeoutMissing struct {
	PartKind TakeoutPartKind `json:"part_kind"`
	// As the person knows it, "" for the part itself.
	Name string `json:"name,omitempty"`
	// About how much of it isn't there, 0 where that was never known.
	Count     int64 `json:"count,omitempty"`
	ByteCount int64 `json:"byte_count,omitempty"`
}

// One line of what isn't in the copy.
type TakeoutLeft struct {
	Kind  TakeoutLeftKind `json:"kind"`
	Count int64           `json:"count,omitempty"`
}

// The copy that runs or stopped.
type TakeoutCopy struct {
	CopyId Id `json:"copy_id"`
	// TakeoutPlace's Id and Name, and the name of the copy's own folder in it, for ZIP files too
	PlaceId     string `json:"place_id"`
	PlaceName   string `json:"place_name"`
	FolderName  string `json:"folder_name"`
	Logins      bool   `json:"logins,omitempty"`
	BegunMillis int64  `json:"begun_ms"`
	// How far it is. The total grows and shrinks with what the network holds.
	DoneByteCount  int64 `json:"done_byte_count"`
	TotalByteCount int64 `json:"total_byte_count"`
	DoneCount      int64 `json:"done_count"`
	TotalCount     int64 `json:"total_count"`
	// What is copied now, "" between two parts and while it is stopped
	PartKind TakeoutPartKind `json:"part_kind,omitempty"`
}

// A copy that is whole, but for Missing and what couldn't be read of it.
type TakeoutFinished struct {
	CopyId    Id     `json:"copy_id"`
	PlaceName string `json:"place_name"`
	// The whole path of the copy's folder on a computer, "" elsewhere.
	Path        string `json:"path,omitempty"`
	ByteCount   int64  `json:"byte_count"`
	FileCount   int64  `json:"file_count"`
	UnreadCount int64  `json:"unread_count,omitempty"`
	// Whole parts first. The first ones where there are very many: MissingCount says how many there are, and index.csv has
	// them all.
	Missing      []*TakeoutMissing `json:"missing,omitempty"`
	MissingCount int64             `json:"missing_count,omitempty"`
	EndedMillis  int64             `json:"ended_ms"`
}

// All that a page or a command shows. Read-only.
type TakeoutStanding struct {
	State TakeoutState `json:"state"`
	// The network's plan has ended or isn't paid, and it can only be read.
	ReadOnly bool `json:"read_only,omitempty"`
	// What was counted, none before it was. While it is counted they come one after another. The logins are among them
	// where there are any, also for a copy that leaves them out.
	Parts []*TakeoutPart `json:"parts,omitempty"`
	Left  []*TakeoutLeft `json:"left,omitempty"`
	// What can't be read whole now, as far as it was counted: as TakeoutFinished has it.
	Missing    []*TakeoutMissing `json:"missing,omitempty"`
	LoginCount int64             `json:"login_count,omitempty"`
	// Whether a copy made here can have the saved logins.
	CanLogins bool `json:"can_logins,omitempty"`
	// The word to type, TakeoutWord, once this computer was found without an unlock to ask for. "" for none.
	AsksWord string `json:"asks_word,omitempty"`
	// With running, waiting and stopped.
	Copy *TakeoutCopy `json:"copy,omitempty"`
	// With done.
	Finished *TakeoutFinished `json:"finished,omitempty"`
	// Why the last copy stopped or the last count failed, "" for a cancelled one.
	Problem TakeoutProblem `json:"problem,omitempty"`
}

// The room of a place.
type TakeoutRoom struct {
	// What a copy that begins or goes on there still writes.
	NeedByteCount int64 `json:"need_byte_count"`
	// -1 where nobody can say
	FreeByteCount int64 `json:"free_byte_count"`
}

// Whether it fits, as far as anybody can say.
func (self *TakeoutRoom) Fits() bool {
	return self.FreeByteCount < 0 || self.NeedByteCount <= self.FreeByteCount
}

// What Begin and GoOn take.
type TakeoutArgs struct {
	// GoOn: nil is the stopped copy's own place, which its caller has opened again as Place of the copy's PlaceId.
	Place   *TakeoutPlace
	Consent TakeoutConsent
	// Begin's alone. A copy that goes on has what it began with.
	Logins bool
}

// This network's copy on this device, nil on a host that has no Sidecar of its own to read with.
func (self *Sidecar) Takeout() *Takeout {
	storage := self.storageComponent()
	if storage == nil {
		return nil
	}
	return storage.takeout
}
