//go:build !ios_extension && !sidecar_http

// The ways of a storage that the person chooses themselves (owner decision 1593): home from our servers to this device,
// and from one of their devices to another or to their enclave. The person says yes once, on a phone too, and from then
// on the runner goes on by itself:
//
//	fetch    everything is copied to this device while the source stays in use. Nothing has changed for anybody, and
//	         Cancel takes all of it back
//	arrive   the change-over: the source stops the log, this device goes on with it, and repo after repo stops at the
//	         source, gets its last changes and stands here, closed
//	check    this device reads back from its own disk every object that it holds of every repo, and the source compares
//	         them with its own (evs_move_proof.go). A repo that isn't the same is copied again
//	clear    only once every repo was proven: each opens here, and the source's copy goes
//
// Up to the source's stop of the log the move can be cancelled or can end by itself, and the source goes on as before.
// From then on it only goes on. Every step stands in the record, so an end at any instruction is a cut that the next run
// goes on from.
//
// When it runs is as for a move to our servers (storage_move_run.go): on a phone while the app is in front, over a
// connection that costs by the byte only once the person allowed it for this move, and not while this device's disk is
// full or the source doesn't answer. From the change-over on it waits for no other connection, since the repos are closed
// for everybody until it ends.
//
// A device that takes no store itself names the one that does (StorageHomeToDevice with a place elsewhere): that device
// moves it, and this one shows how far it is.

package sidecar

import (
	"context"
	"errors"
	"time"
)

// Which way a storage goes that the person chose to move.
type StorageHomeDirection string

const (
	// From our servers to this device.
	StorageHomeFromServers StorageHomeDirection = "home"
	// From the device that holds the network's store to another one of the person's.
	StorageHomeToDevice StorageHomeDirection = "device"
	// The same, to an enclave of the network's own.
	StorageHomeToEnclave StorageHomeDirection = "enclave"
	// What a person's own device brings to where the network's storage went, since the device that has it could not move it
	// (storage_own_part.go).
	StorageHomeOwnPart StorageHomeDirection = "part"
)

// Where such a move is (SidecarMigrationHome.Stage).
type StorageHomeStage string

const (
	StorageHomeStageFetch  StorageHomeStage = "fetch"
	StorageHomeStageArrive StorageHomeStage = "arrive"
	StorageHomeStageCheck  StorageHomeStage = "check"
	StorageHomeStageClear  StorageHomeStage = "clear"
)

// Why it can't be made now, beside StorageMoveBlocked's values.
const (
	// The plan keeps the storage with our servers.
	StorageHomeBlockedPlan = "plan"
	// No device of the person's can take it.
	StorageHomeBlockedNoDevice = "no_device"
	// The chosen device wasn't heard from lately.
	StorageHomeBlockedAway = "away"
)

// What such a move's record holds beside the engine's own (SidecarMigration.Home).
type SidecarMigrationHome struct {
	Direction StorageHomeDirection `json:"direction"`
	Stage     StorageHomeStage     `json:"stage"`
	// Set before the source is asked to stop the log: from then on the move only goes on.
	Committed bool `json:"committed,omitempty"`
	// Another device does the moving, which this one named.
	Elsewhere bool `json:"elsewhere,omitempty"`
	// With Elsewhere, the log was read naming that device: a naming of another one since ends this move.
	Named bool `json:"named,omitempty"`
	// The log's naming of this device began the move, with no yes given here (proposeStoreTake): a naming of another one
	// before the change-over takes it back, since nobody here waits to hear of it.
	ByLog bool `json:"by_log,omitempty"`
	// The enclave that the storage goes into (storage_push_enclave.go), nil for any other move.
	Enclave *SidecarMigrationEnclave `json:"enclave,omitempty"`
	// A member's own part whose repos open at their source again, since it can't go on (storage_part_stores.go).
	GivesBack bool `json:"gives_back,omitempty"`
	// The person's yes was to our servers, and this device is only on the way there: the move up follows by itself.
	ThenUp bool `json:"then_up,omitempty"`
	// What this device fetched of each repo and what it proved, by repo.
	Repos []*SidecarMigrationHomeRepo `json:"repos,omitempty"`
}

// One repo of such a move.
type SidecarMigrationHomeRepo struct {
	RepoId Id `json:"repo_id"`
	// Copied whole while the source was in use. What came after that is fetched in the change-over.
	Fetched          bool  `json:"fetched,omitempty"`
	FetchedByteCount int64 `json:"fetched_byte_count,omitempty"`
	// The source took this device's word, key by key, that it holds the repo whole (storage_home_engine.go).
	Proven bool `json:"proven,omitempty"`
	// The copy here isn't the same as the source's and is given up, for a new one.
	GivenUp bool `json:"given_up,omitempty"`
	// How often it was copied again since it wasn't the same here.
	CopyAgainCount int `json:"copy_again_count,omitempty"`
}

// A copy of a move's progress that shares nothing that can change with the original.
func (self *SidecarMigrationHome) clone() *SidecarMigrationHome {
	if self == nil {
		return nil
	}
	copied := *self
	copied.Repos = make([]*SidecarMigrationHomeRepo, 0, len(self.Repos))
	for _, repo := range self.Repos {
		repoCopy := *repo
		copied.Repos = append(copied.Repos, &repoCopy)
	}
	copied.Enclave = self.Enclave.clone()
	return &copied
}

// The row of repoId, made where there is none.
func (self *SidecarMigrationHome) repo(repoId Id) *SidecarMigrationHomeRepo {
	for _, repo := range self.Repos {
		if repo.RepoId == repoId {
			return repo
		}
	}
	repo := &SidecarMigrationHomeRepo{RepoId: repoId}
	self.Repos = append(self.Repos, repo)
	return repo
}

// What of the move is done, for the person: what was fetched, then what was proven, then what is open here.
func (self *SidecarMigration) HomeProgress() (repoCount int64, byteCount int64) {
	for _, repo := range self.MovingRepos() {
		row := self.Home.repo(repo.RepoId)
		switch {
		case repo.Finished():
		case self.Home.Stage == StorageHomeStageFetch:
			byteCount += min(row.FetchedByteCount, repo.ByteCount)
			if row.Fetched {
				repoCount += 1
			}
			continue
		case self.Home.Stage == StorageHomeStageClear, row.Proven, repo.Step == SidecarMigrationStepActivated:
		default:
			continue
		}
		repoCount, byteCount = repoCount+1, byteCount+repo.ByteCount
	}
	return
}

// Whether Cancel takes the move back with nothing changed for anybody.
func (self *SidecarMigration) HomeCancels() bool {
	return self.Home != nil && !self.Home.Committed && self.State != SidecarMigrationDone && !self.pushedInto().opens()
}

// Whether the person can still call the move off, whichever way it goes: one to our servers only while it waits for a
// plan with everything as it was.
func (self *SidecarMigration) Cancels() bool {
	return self.HomeCancels() || self.Upgrade != nil && self.Upgrade.WaitsForPlan && self.Stage == StorageMoveStageLog &&
		self.State == SidecarMigrationRunning
}

// The ClientId of the place that is our servers: no device has it, and it isn't empty, so that a yes that names no place is
// never one to it.
var StorageHomeServersId = Id{0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff}

// A device that can hold the storage.
type StorageHomePlace struct {
	// How the network's log names it.
	sidecarId Id
	// What an enclave's every start is admitted with, zero for any other device.
	enclaveTagId Id
	ClientId     Id
	Name         string
	This         bool
	Phone        bool
	Browser      bool
	Enclave      bool
	// When an enclave's image is no longer allowed, ms since the epoch, where nothing brings its computer to a newer one:
	// a storage that is still there then is lost for good. The person confirms that day (StorageHomeYes). 0 for no such day.
	EndsMs int64
	// Our servers, by way of this device: an enclave gives its storage to a device alone. ClientId is StorageHomeServersId.
	Servers bool
	// The move makes it an admin of repos that only the person's other devices administer, for good. The person is told
	// before the yes.
	JoinsAdmins bool
	// Whose folders stay where the storage is, since this device may not move them. Their own devices do that.
	Stays []*StorageStaysMember
	// Why it can't be chosen now, "" for it can.
	Blocked string
	// The space that it is short of (Blocked room), 0 for not known.
	NeedByteCount int64
	// When it was last heard from, zero for not known and for this device.
	HeardAt time.Time
}

// What would move, or why it can't.
type StorageHomeLook struct {
	Direction StorageHomeDirection
	// The id that the move gets when the person agrees.
	MigrationId Id
	Source      StorageStoreRef
	Repos       []*SidecarMigrationRepo
	ByteCount   int64
	// Of the copy over this device's connection.
	Estimate time.Duration
	// The devices that can take it: this one alone from our servers.
	Places []*StorageHomePlace
	// What was deleted and can be restored until the storage moves (storageRestorableRepos).
	DeletedRepoIds []Id
	// Another admin has to sign too.
	NeedsSecond   bool
	NeedByteCount int64
	// "" where it can be made, else StorageHomeBlocked's or StorageMoveBlocked's value and the device that it is about.
	Blocked     string
	BlockedName string
}

// The place among those offered that has this client id, or nil.
func (self *StorageHomeLook) place(clientId Id) *StorageHomePlace {
	for _, place := range self.Places {
		if place.ClientId == clientId {
			return place
		}
	}
	return nil
}

// The move itself, by the engine that owns the record. As StorageTeamMover: a call ends soon after ctx does, wherever it
// is, and can be made again, and what a person's act signs is signed under the ctx that it gets.
type StorageHomeMover interface {
	// What would move in direction; nil where there is nothing. It writes nothing.
	Look(ctx context.Context, direction StorageHomeDirection) (*StorageHomeLook, error)
	// Records the person's yes to look and to place, and answers the record, running. Nothing has moved. Where place is
	// another device, the network's log names it the holder, and the record says Elsewhere.
	Agree(ctx context.Context, look *StorageHomeLook, place *StorageHomePlace, origin SidecarActOrigin) (*SidecarMigration, error)
	// Goes on from the record by one stage, or to done. It ends early with an error that says what is missing, as
	// StorageTeamMover's GoOn does. Any other error ends the move as failed.
	GoOn(ctx context.Context, migrationId Id) error
	// Takes the move back that has not been committed, with what was fetched, and forgets the record. Safe to call again.
	Cancel(ctx context.Context, migrationId Id) error
}

// Makes a Sidecar's mover, nil where no store is held.
var newStorageHomeMover func(sidecar *Sidecar) StorageHomeMover

// The move was committed: it only goes on.
var ErrStorageHomeCommitted = errors.New("storage: the change-over has begun, so the move goes on to its end")

// A step that is tried again as it stands: a source that settles between two states, or one that was read while it changed.
var errStorageHomeAgain = errors.New("storage: the move tries this step again")

// Whether the record is of a move that this file's mover makes.
func (self *SidecarMigration) home() bool {
	return self != nil && self.Home != nil
}

// Whether the source has stopped for everybody and this device alone can open it again: the run goes on after a failure
// too, as it does for a repo that a move up has closed here (owner decision 1396).
func (self *SidecarMigration) homeStopped() bool {
	return self.home() && (self.Home.Committed || self.pushedInto().stopped()) && !self.Home.Elsewhere && !self.Home.GivesBack &&
		self.State != SidecarMigrationDone
}
