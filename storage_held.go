//go:build !sidecar_http && !ios_extension

// The seam between the Sidecar and the stores of this device (§5.4's storage component): what the rest of the Sidecar
// asks of a store that is open here (StorageHeld), of what opens one (StorageKeeper), of a closed store's disk
// (StorageAloneDisk) and of an export (StorageAloneOffer). Everything behind it is keyless (I-1): an export's manifest is
// signed on this side, and of a recovery code's 12 words only the hash of the key that they derive crosses.
//
// It is there for ur.io's page, whose program is too large with the store in it. Behind the seam (storage_held_local.go) are
// the engines, the store's log, and an export's write, check and restore. The rest of the Sidecar names nothing of them, so
// the linker drops them from a program that doesn't import storageengines, whose import links them (LinkStorageService).
// Such a program keeps a store only by what its host sets (SidecarConnectSettings.StorageKeeper).

package sidecar

import (
	"context"
	"net"
	"net/http"

	"github.com/urnetwork/sidecar/protocol"
	"github.com/urnetwork/sidecar/protocol/bridge"
)

// A store that is open on this device: StorageService.
type StorageHeld interface {
	StorageListenService
	NetworkId() Id
	// The store's directory name under <state>/store/.
	Directory() string
	// Ends as the store closes.
	Context() context.Context
	// What the store was opened with.
	StorageSettings() *SidecarStorageSettings
	StorageClock() Clock
	// Whether the store may still be used: an enclave's volume can lose its grant.
	Standing() bool

	DialStream(ctx context.Context, peer *StoragePeer, kind protocol.StoreOpenKind) (net.Conn, error)
	Transport(peer *StoragePeer) http.RoundTripper

	Status() (*StorageServiceStatus, error)
	SetCap(capByteCount int64) error
	SetAppOpen(open bool)
	// The limits or this device's identity may have changed, for a store that keeps its host's last word.
	HostChanged()

	// The verified state of the store's own log, nil before it has one.
	LogState(ctx context.Context) (*ConfigState, error)
	// Whether the store has a ref of repoId: false where nothing was ever saved in the repo here, or all of it was freed.
	RepoHasRefs(ctx context.Context, repoId Id) (bool, error)
	// Files a paired device's removal, which holderId signed, in the store's log, and makes sure that it stands there. A
	// repeat is no error.
	FilePairingRevoke(ctx context.Context, holderId Id, peerId Id, signed []byte) error

	// Reads on where the store's log went once that is the hosted store (storage_log_hosted_follow.go): whether it went
	// there, the question where it is, one read, and what wakes the reader, WakeHosted or the store itself.
	LogAtHosted() bool
	AskHostedLog(ctx context.Context) error
	FollowHostedLog(ctx context.Context, args *ConfigLogFollowArgs) error
	HostedWoken() <-chan struct{}
	WakeHosted()
	// Notes that the store judges by the newest log there is now.
	HostedLogHeard()

	// What the store's merge into the hosted store asks of it (storage_merge_judge.go): whether it takes writes and its log
	// answers an append itself (storage_merge_gate.go), the move that its log stopped for, that stop, and the log's going on.
	JudgeWrites(held bool, logStopped bool)
	HostedLogMove(ctx context.Context) (migrationId Id, stopped bool, err error)
	StopLogForMerge(ctx context.Context, migrationId Id, tip *bridge.AuthPin) error
	TakeBackLog(ctx context.Context, migrationId Id) error
	// Has the store take no new repo from now on (storage_service_new_repos.go).
	CloseToNewRepos(ctx context.Context) error

	// Which device the store's lock-down waits for, nil where none stands (storage_recover_alone.go).
	AloneWaitsFor(ctx context.Context) (*StorageRecoverAlone, error)
	AloneStatus(ctx context.Context) (*StorageAloneStatus, error)

	// Exports one consistent snapshot of the store (storage_export.go).
	Export(ctx context.Context, args *StorageHeldExportArgs) (*StorageExportResult, error)

	// Hints paired devices that a topic of theirs moved, and has api wake those that sleep while needed says so.
	// ErrMailRemoteWakeNoIsland where the store hints nobody.
	HintPaired(ctx context.Context, sidecarIds []Id, topic string, version uint64, needed func(sidecarId Id, version uint64) bool) error

	Close() error
}

// A network store as its holder lists it for the other devices (storage_join.go). A browser never holds one.
type storageHeldNetwork interface {
	StorageHeld
	// The store's verified log, and the gate that its engines judge by. An error until both engines are ready.
	networkListenState(ctx context.Context) (state *ConfigState, gate *AclGateSnapshot, err error)
}

// A store that a whole move copies the raw GKM objects of (storage_migrate_gkm_whole.go). A browser's is none.
type storageHeldGkmSource interface {
	StorageHeld
	ExportSnapshot(ctx context.Context) (*StorageExportSnapshot, error)
	freezeGkmWrites(ctx context.Context) (func(), error)
}

// What an export of a held store is given: see StorageExportArgs.
type StorageHeldExportArgs struct {
	Folder StorageFolder
	// See StorageExportArgs.ExporterId.
	ExporterId Id
	Sign       func(body []byte) (*bridge.Signed, error)
	Progress   func(progress StorageExportProgress)
}

// What opens this device's stores and works on their disk.
type StorageKeeper interface {
	// ErrStorageHeld while anything else has the store, and ErrStorageRecoveryUnfinished where a restore stopped in it.
	OpenHeld(ctx context.Context, args *StorageHeldArgs) (StorageHeld, error)
	// The disk of the closed store at directory, until Close. ErrStorageHeld while anything has it open.
	OpenAloneDisk(ctx context.Context, directory string) (StorageAloneDisk, error)
	// Finds the export of check's network in folder and checks it whole. Nothing is written.
	CheckExport(ctx context.Context, folder StorageFolder, check *StorageExportCheck) (StorageAloneOffer, error)
	// What the offer still needs in the store at directory, writtenByteCount of it being there already. Nothing is written.
	AloneRoom(ctx context.Context, directory string, offer StorageAloneOffer, writtenByteCount int64) (*StorageRestoreAloneRoom, error)
}

// What a keeper opens a store with.
type StorageHeldArgs struct {
	NetworkId Id
	// Where the store is (storePlaceName), zero for the network's first place. Not with GenesisSha256.
	PlaceId Id
	// Names the directory of a store that has one of its own. See StorageServiceArgs.GenesisSha256.
	GenesisSha256 []byte
	Settings      *SidecarStorageSettings
	// See StorageServiceArgs.AppHost.
	AppHost bool
	// It is the network store.
	Network bool
	// It was this device's full copy, and the devices still bring what the copy lacked: the taking over's id, zero for none.
	// Its re-seed gate is on before any job runs (storage_take_over.go).
	TakeOverId Id
	// Opened to read its log alone: it serves nobody, runs no job and asks its host nothing but the limits.
	ReadOnly bool
	// See StorageServiceArgs.SupportLog. nil for none.
	SupportLog SupportLogWriter
	Host       StorageHeldHost
}

// What a held store asks of its Sidecar.
type StorageHeldHost interface {
	StorageLimitsSource
	// This device, zero before it has an identity.
	HolderId() Id
	// See StorageServiceArgs.verifyPairedJoin.
	VerifyPairedJoin(ctx context.Context, peer *StoragePeer) bool
	// See StorageLogClientsGone.
	ClientsGone(ctx context.Context, sidecarId Id) (bool, error)
	// Where the network's log is by api. ErrConfigHostedNotConnected before this device reached it.
	HostedLog(ctx context.Context, genesisSha256 []byte) (ConfigHostedLog, error)
	// See StorageServiceArgs.HostedRepos.
	HostedRepos(ctx context.Context, configRepoId Id, repoIds []Id) (map[Id]bool, error)
	// Asks api to wake items' devices, on this Sidecar's token. See StorageWakeSend.
	SendWakes(ctx context.Context, items []*SidecarHintItem) ([]*SidecarHintItemResult, error)
	// See StorageServiceArgs.AloneEnded.
	AloneEnded()
	// See StorageServiceArgs.released.
	LogReleased()
}

// A closed store's disk, for a restore alone and for what a stopped one left (storage_recover_alone_stopped.go).
type StorageAloneDisk interface {
	// Writes the offer into the store, and the lock-down for alone with it. A run that the same words began goes on.
	// ErrStorageDiskFull, with nothing written, where the disk has no room for it.
	Restore(ctx context.Context, offer StorageAloneOffer, alone *StorageRecoverAlone, origin SidecarActOrigin) error
	// Puts alone in the place of the device that networkId's restored store waits for.
	TakeOver(ctx context.Context, networkId Id, alone *StorageRecoverAlone) error
	// What a stopped restore of networkId left. ErrStorageRecoveryAbsent where none stopped.
	Unfinished(ctx context.Context, networkId Id) (*StorageRestoreAloneUnfinished, error)
	// Removes what a stopped restore of networkId left.
	GiveUp(ctx context.Context, networkId Id) error
	Close() error
}

// An export that was checked: StorageImportOffer.
type StorageAloneOffer interface {
	// What it says of itself, nil for one not checked whole. Read-only.
	Export() *StorageAloneExport
	// See StorageImportOffer.CheckAlone.
	CheckAlone(alone *StorageRecoverAlone) error
	// Who hears how far a restore of it is, nil for nobody. Not while one runs.
	SetProgress(progress func(progress StorageImportProgress))
	// Lets go of the export's files.
	Close()
}

// What a checked export says of itself.
type StorageAloneExport struct {
	ExportId  Id
	NetworkId Id
	// The network's log is known by it (ConfigState.GenesisSha256).
	GenesisSha256 []byte
	// The members of its log.
	MemberIds []Id
	ByteCount int64
	Summary   *StorageImportAloneSummary
}

// What keeps the stores of a host that sets StorageEngines, nil in a program that links no storage service
// (LinkStorageService).
var storageLocalKeeperOf func(sidecar *Sidecar, engines SidecarStorageEngines, storageFs StorageFs) StorageKeeper

// This Sidecar, as its stores ask it.
type storageHeldHost struct {
	sidecar *Sidecar
}

var _ StorageHeldHost = storageHeldHost{}

// See StorageLimitsSource.
func (self storageHeldHost) StorageLimits() (*QuotaLimits, bool) {
	return self.sidecar.StorageLimits()
}

// See StorageHeldHost.
func (self storageHeldHost) HolderId() Id {
	if identity := self.sidecar.currentIdentity(); identity != nil {
		return identity.SidecarId
	}
	return Id{}
}

// See StorageHeldHost.
func (self storageHeldHost) VerifyPairedJoin(ctx context.Context, peer *StoragePeer) bool {
	return self.sidecar.verifyStoragePairedJoin(ctx, peer)
}

// See StorageHeldHost.
func (self storageHeldHost) ClientsGone(ctx context.Context, sidecarId Id) (bool, error) {
	return self.sidecar.sidecarClientsGone(ctx, sidecarId)
}

// See StorageHeldHost.
func (self storageHeldHost) HostedLog(ctx context.Context, genesisSha256 []byte) (ConfigHostedLog, error) {
	component := self.sidecar.storageComponent()
	if component == nil {
		return ConfigHostedLog{}, ErrConfigHostedNotConnected
	}
	component.stateLock.Lock()
	api := component.api
	component.stateLock.Unlock()
	if api == nil {
		return ConfigHostedLog{}, ErrConfigHostedNotConnected
	}
	return api.HostedConfigLog(ctx, genesisSha256)
}

// See StorageHeldHost.
func (self storageHeldHost) HostedRepos(ctx context.Context, configRepoId Id, repoIds []Id) (map[Id]bool, error) {
	return self.sidecar.hostedRepos().args.Ask(ctx, configRepoId, repoIds)
}

// See StorageHeldHost. Whoever hears the event reads the store, so it is raised beside the caller.
func (self storageHeldHost) AloneEnded() {
	go self.sidecar.tellStorageAloneEnded()
}

// See StorageHeldHost. The pass that this wakes has this device's own clients follow the store (leaveHeldStore); the next
// one by itself is ListenersListInterval away.
func (self storageHeldHost) LogReleased() {
	self.sidecar.storageJoin().signal(false)
}

// See StorageHeldHost.
func (self storageHeldHost) SendWakes(ctx context.Context, items []*SidecarHintItem) ([]*SidecarHintItemResult, error) {
	if self.sidecar.sidecarApi == nil {
		return nil, ErrSidecarApiNoToken
	}
	return self.sidecar.sidecarApi.SidecarHint(ctx, items)
}
