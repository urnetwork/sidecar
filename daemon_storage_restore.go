//go:build !js && !ios && !android && !sdk_mobile_bind

// The daemon's restore of a network's storage from an export, for a person with no other device left (§18.8's Islands
// row, D-EVS-81; storage_recover_alone_act.go), which `ur storage restore` calls:
//
//	storage.restore.state      plain: how far the restore is, what is being done, why the last act did nothing, and what
//	                           the checked export says of itself
//	storage.restore.check      Confirm: {dir}. Begins to check the network's export in dir whole, writing nothing
//	storage.restore.begin      Confirm: {export_id, words}. Begins the restore of the export that was checked last, which
//	                           export_id names, so that a person's yes counts for the export they were shown
//	storage.restore.go_on      Confirm: {words}. Begins the words' second entry: it files what a stop left unfiled, or,
//	                           once this device is let in, opens the storage and ends every other device's access
//	storage.restore.start_new  Confirm: gives the restore up before one began, so that this device starts new storage
//
// An act reads or writes the whole export, so it runs as a job under the daemon's context and each call answers at once
// with the state; the caller asks for it again until act is empty. A daemon that ends stops the job, and the same export
// goes on with a restore that was cut. The words become a code here and are cleared with the request that carried them;
// no error, reply or log line holds one, and an error never says which word was wrong.

package sidecar

import (
	"context"
	"errors"
	"slices"
)

// The methods.
const (
	DaemonMethodStorageRestoreState    = "storage.restore.state"
	DaemonMethodStorageRestoreCheck    = "storage.restore.check"
	DaemonMethodStorageRestoreBegin    = "storage.restore.begin"
	DaemonMethodStorageRestoreGoOn     = "storage.restore.go_on"
	DaemonMethodStorageRestoreStartNew = "storage.restore.start_new"
)

// Where a restore stands (DaemonStorageRestoreReply.State).
const (
	// This device's storage isn't read yet: the caller asks again.
	DaemonStorageRestoreUnknown = ""
	// This device holds no empty store of its own, so there is nothing to restore into.
	DaemonStorageRestoreNone = "none"
	// An export may be restored.
	DaemonStorageRestoreReady = "ready"
	// A restore stopped on the way: the same export goes on with it.
	DaemonStorageRestoreStopped = "stopped"
	// Restored, and the words are entered again to begin the wait.
	DaemonStorageRestoreUnfiled = "unfiled"
	// The store wasn't open in the days the request stood: the words ask again, and the wait starts over.
	DaemonStorageRestoreLapsed = "lapsed"
	// Restored, and this device waits to be let in: AdmitsAtMs.
	DaemonStorageRestoreWaiting = "waiting"
	// This device is let in, and the words open what was restored.
	DaemonStorageRestoreAdmitted = "admitted"
)

// What is being done, and what the last act was (DaemonStorageRestoreReply.Act and ErrorAct).
const (
	DaemonStorageRestoreActCheck = "check"
	DaemonStorageRestoreActBegin = "begin"
	DaemonStorageRestoreActGoOn  = "go_on"
)

// Why the last act did nothing (DaemonStorageRestoreReply.Error).
const (
	// Words the export does not know: another person's, or got after it was made.
	DaemonStorageRestoreErrorWordsOther = "words_other"
	// Words that were replaced before the export was made.
	DaemonStorageRestoreErrorWordsReplaced = "words_replaced"
	// The export binds no recovery code.
	DaemonStorageRestoreErrorNoWords = "no_words"
	// Other members are in the network: one of their devices lets this one in.
	DaemonStorageRestoreErrorMembers = "members"
	// The store of the export was held by an indexer.
	DaemonStorageRestoreErrorIndexer = "indexer"
	// This device is in the export already.
	DaemonStorageRestoreErrorKnown = "known"
	// The store holds something, or another program has it open.
	DaemonStorageRestoreErrorInUse = "in_use"
	// No export of this network, or a damaged one.
	DaemonStorageRestoreErrorFiles = "files"
	// The store has no room for it.
	DaemonStorageRestoreErrorNoRoom = "no_room"
	// The export was not checked by this daemon, or another one was since.
	DaemonStorageRestoreErrorUnchecked = "unchecked"
	// Anything else: it may be tried again.
	DaemonStorageRestoreErrorRetry = "retry"
)

// storage.restore.begin's params and storage.restore.go_on's, which names no export.
type DaemonStorageRestoreParams struct {
	Network  string `json:"network,omitempty"`
	ExportId *Id    `json:"export_id,omitempty"`
	// the 12 words, as the person typed them
	Words []byte `json:"words"`
}

func (self *DaemonStorageRestoreParams) daemonSecret() {}

// One device the export knows. Its name is sealed until this device is let in.
type DaemonStorageRestoreDevice struct {
	SidecarId  Id    `json:"sidecar_id"`
	AdmittedMs int64 `json:"admitted_ms"`
	Ephemeral  bool  `json:"ephemeral,omitempty"`
	Tagged     bool  `json:"tagged,omitempty"`
}

// What the checked export says of itself. Nothing here can know what came after it.
type DaemonStorageRestoreExport struct {
	ExportId    Id                            `json:"export_id"`
	TimeMs      int64                         `json:"time_ms"`
	Devices     []*DaemonStorageRestoreDevice `json:"devices"`
	MemberCount int                           `json:"member_count"`
	HasCode     bool                          `json:"has_code"`
	// If it is restored now: from when this device may be let in, and the time by which its storage has to have been
	// open once after that.
	AdmitsAtMs int64 `json:"admits_at_ms"`
	LapsesAtMs int64 `json:"lapses_at_ms"`
}

// The answer of every method here.
type DaemonStorageRestoreReply struct {
	State string `json:"state"`
	// While waiting, else 0.
	AdmitsAtMs int64 `json:"admits_at_ms,omitempty"`
	LapsesAtMs int64 `json:"lapses_at_ms,omitempty"`
	// What is being done, "" for nothing, and why the act before it did nothing.
	Act      string `json:"act,omitempty"`
	Error    string `json:"error,omitempty"`
	ErrorAct string `json:"error_act,omitempty"`
	// The export that was checked last, until it is restored.
	Export *DaemonStorageRestoreExport `json:"export,omitempty"`
}

// One network's restore as a daemon runs it. Its fields are under daemonStorageJobs.stateLock.
type daemonStorageRestore struct {
	running  *Sidecar
	act      string
	errorId  string
	errorAct string
	offer    *StorageImportOffer
	export   *DaemonStorageRestoreExport
}

// The daemon's restore methods, registered beside DaemonStorageMigrateMethods. See the file header.
func DaemonStorageRestoreMethods(daemon *Daemon) []*DaemonMethod {
	jobs := daemonStorageJobsOf(daemon)
	return []*DaemonMethod{
		{
			Name:    DaemonMethodStorageRestoreState,
			Network: true,
			Handler: func(ctx context.Context, call *DaemonCall) (any, error) {
				if err := decodeDaemonStorageParams(call, &DaemonStorageStatusParams{}); err != nil {
					return nil, err
				}
				return jobs.restoreReply(ctx, call)
			},
		},
		{
			Name:    DaemonMethodStorageRestoreCheck,
			Network: true,
			Confirm: true,
			Handler: jobs.checkRestore,
		},
		{
			Name:    DaemonMethodStorageRestoreBegin,
			Network: true,
			Confirm: true,
			Handler: jobs.beginRestore,
		},
		{
			Name:    DaemonMethodStorageRestoreGoOn,
			Network: true,
			Confirm: true,
			Handler: func(ctx context.Context, call *DaemonCall) (any, error) {
				return jobs.goOnRestore(ctx, call, daemon.PresenceProvider())
			},
		},
		{
			Name:    DaemonMethodStorageRestoreStartNew,
			Network: true,
			Confirm: true,
			Handler: func(ctx context.Context, call *DaemonCall) (any, error) {
				if err := decodeDaemonStorageParams(call, &DaemonStorageStatusParams{}); err != nil {
					return nil, err
				}
				if call.Sidecar == nil {
					return nil, ErrSidecarNoIdentity
				}
				if err := call.Sidecar.ReleaseNetworkStart(daemonStorageOrigin(call)); err != nil {
					return nil, err
				}
				return jobs.restoreReply(ctx, call)
			},
		},
	}
}

// storage.restore.check.
func (self *daemonStorageJobs) checkRestore(ctx context.Context, call *DaemonCall) (any, error) {
	params := &DaemonStorageFolderParams{}
	if err := decodeDaemonStorageParams(call, params); err != nil {
		return nil, err
	}
	dir, err := daemonStorageDir(params.Dir)
	if err != nil {
		return nil, err
	}
	origin := daemonStorageOrigin(call)
	return self.runRestore(ctx, call, DaemonStorageRestoreActCheck, func(ctx context.Context, running *Sidecar, restore *daemonStorageRestore) error {
		folder, err := self.newFolder(dir)
		if err != nil {
			return errors.Join(ErrStorageExportInvalid, err)
		}
		offer, err := running.StorageImport(ctx, folder, origin)
		if err != nil {
			return err
		}
		// the offer is read again from its folder: nothing stays open between two acts
		offer.Reader.Close()
		export, err := newDaemonStorageRestoreExport(running, offer)
		if err != nil {
			return err
		}
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		restore.offer, restore.export = offer, export
		return nil
	})
}

// storage.restore.begin.
func (self *daemonStorageJobs) beginRestore(ctx context.Context, call *DaemonCall) (any, error) {
	params, code, err := daemonStorageRestoreCode(call)
	if err != nil {
		return nil, err
	}
	if params.ExportId == nil {
		code.Erase()
		return nil, errDaemonStorageParams
	}
	exportId, origin := *params.ExportId, daemonStorageOrigin(call)
	return self.runRestore(ctx, call, DaemonStorageRestoreActBegin, func(ctx context.Context, running *Sidecar, restore *daemonStorageRestore) error {
		defer code.Erase()
		self.stateLock.Lock()
		offer, export := restore.offer, restore.export
		self.stateLock.Unlock()
		if offer == nil || export.ExportId != exportId {
			return errDaemonStorageRestoreUnchecked
		}
		defer offer.Reader.Close()
		_, err := running.StorageRestoreAlone(ctx, offer, code, origin)
		if err != nil && !errors.Is(err, ErrStorageRecoverUnfiled) {
			return err
		}
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		restore.offer, restore.export = nil, nil
		return err
	}, code.Erase)
}

// storage.restore.go_on. provider answers a presence key's part, nil for a host with none.
func (self *daemonStorageJobs) goOnRestore(ctx context.Context, call *DaemonCall, provider PresenceProvider) (any, error) {
	_, code, err := daemonStorageRestoreCode(call)
	if err != nil {
		return nil, err
	}
	origin := daemonStorageOrigin(call)
	return self.runRestore(ctx, call, DaemonStorageRestoreActGoOn, func(ctx context.Context, running *Sidecar, restore *daemonStorageRestore) error {
		defer code.Erase()
		var check SidecarPresenceCheck
		if provider != nil {
			check = newPresencePromptWithin(ctx, running, provider)
		}
		_, err := running.StorageRestoreAloneGoOn(ctx, code, origin, check)
		return err
	}, code.Erase)
}

// The code of call's words, which are cleared.
func daemonStorageRestoreCode(call *DaemonCall) (*DaemonStorageRestoreParams, *RecoveryCode, error) {
	defer clear(call.Params)
	params := &DaemonStorageRestoreParams{}
	defer func() { clear(params.Words) }()
	if err := decodeDaemonStorageParams(call, params); err != nil {
		return nil, nil, err
	}
	code, err := ParseRecoveryCode(string(params.Words))
	return params, code, err
}

// Runs act for call's network as a job and answers the state. While another act runs nothing begins, and dropped, which
// may be nothing, lets go of what act would have used.
func (self *daemonStorageJobs) runRestore(ctx context.Context, call *DaemonCall, act string,
	run func(ctx context.Context, running *Sidecar, restore *daemonStorageRestore) error, dropped ...func()) (any, error) {
	running := call.Sidecar
	begins := func() (*daemonStorageRestore, bool) {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		if running == nil {
			return nil, false
		}
		if self.restores == nil {
			self.restores = map[Id]*daemonStorageRestore{}
		}
		restore := self.restores[call.NetworkId]
		if restore == nil || restore.running != running {
			restore = &daemonStorageRestore{running: running}
			self.restores[call.NetworkId] = restore
		}
		if restore.act != "" {
			return restore, false
		}
		restore.act, restore.errorId, restore.errorAct = act, "", ""
		if act == DaemonStorageRestoreActCheck {
			restore.offer, restore.export = nil, nil
		}
		self.group.Add(1)
		return restore, true
	}
	restore, begun := begins()
	if !begun {
		for _, drop := range dropped {
			drop()
		}
		return self.restoreReply(ctx, call)
	}
	go func() {
		defer self.group.Done()
		err := run(self.ctx, running, restore)
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		restore.act = ""
		if err != nil {
			restore.errorId, restore.errorAct = daemonStorageRestoreError(err), act
			if restore.errorId == DaemonStorageRestoreErrorRetry {
				running.log.Warningf("[storage]the restore's %s did not finish: %s", act, err)
			}
		}
	}()
	return self.restoreReply(ctx, call)
}

// How far the restore of call's network is.
func (self *daemonStorageJobs) restoreReply(ctx context.Context, call *DaemonCall) (*DaemonStorageRestoreReply, error) {
	if call.Sidecar == nil {
		return nil, ErrSidecarNoIdentity
	}
	reply := &DaemonStorageRestoreReply{}
	func() {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		restore := self.restores[call.NetworkId]
		if restore == nil || restore.running != call.Sidecar {
			return
		}
		reply.Act, reply.Error, reply.ErrorAct = restore.act, restore.errorId, restore.errorAct
		if restore.export != nil {
			export := *restore.export
			export.Devices = slices.Clone(export.Devices)
			reply.Export = &export
		}
	}()
	phase, status, err := call.Sidecar.StorageRestoreAloneStatus(ctx)
	if err != nil && !errors.Is(err, ErrStorageStoreUnreachable) {
		return nil, err
	}
	switch {
	case phase == StorageRestoreAloneNone:
		// the store opens a while after the sign-in, and an act closes it for its time
		if call.Sidecar.holdsNoEmptyStore() {
			reply.State = DaemonStorageRestoreNone
		}
	case phase == StorageRestoreAloneReady:
		reply.State = DaemonStorageRestoreReady
	case phase == StorageRestoreAloneStopped:
		reply.State = DaemonStorageRestoreStopped
	case status.Admitted:
		reply.State = DaemonStorageRestoreAdmitted
	case status.Lapsed:
		reply.State = DaemonStorageRestoreLapsed
	case status.AdmitsAt == nil || status.LapsesAt == nil:
		reply.State = DaemonStorageRestoreUnfiled
	default:
		reply.State = DaemonStorageRestoreWaiting
		reply.AdmitsAtMs, reply.LapsesAtMs = status.AdmitsAt.UnixMilli(), status.LapsesAt.UnixMilli()
	}
	return reply, nil
}

// Whether it is known that this device has no empty store of its own: the network keeps its storage elsewhere, or its log
// stands or was asked for here. False while the plan, the store or the log isn't read yet.
func (self *Sidecar) holdsNoEmptyStore() bool {
	mode, holderId, _ := self.knownStorageModeAndHolder()
	identity := self.currentIdentity()
	switch {
	case mode == "" || identity == nil:
		return false
	case mode != StorageModeIsland, holderId != nil && *holderId != identity.SidecarId, self.NetworkStart() == SidecarNetworkStartAsked:
		return true
	}
	_, err := self.Anchor()
	return err == nil
}

func newDaemonStorageRestoreExport(running *Sidecar, offer *StorageImportOffer) (*DaemonStorageRestoreExport, error) {
	summary := offer.AloneSummary()
	exportId, err := IdFromBytes(offer.Reader.Manifest().GetExportId())
	if summary == nil || err != nil {
		return nil, errors.Join(ErrStorageExportInvalid, err)
	}
	admitsAt, lapsesAt := running.StorageRestoreAloneTimes()
	export := &DaemonStorageRestoreExport{
		ExportId: exportId, TimeMs: summary.Time.UnixMilli(), Devices: []*DaemonStorageRestoreDevice{},
		MemberCount: summary.MemberCount, HasCode: summary.HasCode,
		AdmitsAtMs: admitsAt.UnixMilli(), LapsesAtMs: lapsesAt.UnixMilli(),
	}
	for _, device := range summary.Devices {
		export.Devices = append(export.Devices, &DaemonStorageRestoreDevice{
			SidecarId: device.SidecarId, AdmittedMs: device.AdmittedTime.UnixMilli(), Ephemeral: device.Ephemeral, Tagged: device.Tagged,
		})
	}
	return export, nil
}

var errDaemonStorageRestoreUnchecked = errors.New("storage: this export is not the one that was checked")

// Why an act did nothing, as DaemonStorageRestoreError* names it. Which files were damaged is not said.
func daemonStorageRestoreError(err error) string {
	for _, known := range []struct {
		errorId string
		errs    []error
	}{
		{DaemonStorageRestoreErrorUnchecked, []error{errDaemonStorageRestoreUnchecked}},
		{DaemonStorageRestoreErrorWordsOther, []error{ErrStorageRecoverCodeUnknown, ErrSidecarRecoveryUnbound, ErrSidecarRecoveryOtherCode}},
		{DaemonStorageRestoreErrorWordsReplaced, []error{ErrStorageRecoverCodeReplaced}},
		{DaemonStorageRestoreErrorNoWords, []error{ErrStorageRecoverNoCode}},
		{DaemonStorageRestoreErrorMembers, []error{ErrStorageRecoverMembers}},
		{DaemonStorageRestoreErrorIndexer, []error{ErrStorageRecoverIndexer}},
		{DaemonStorageRestoreErrorKnown, []error{ErrStorageRecoverKnown}},
		{DaemonStorageRestoreErrorInUse, []error{ErrStorageRecoverInUse, ErrStorageHeld, ErrStorageRecoveryOther}},
		{DaemonStorageRestoreErrorFiles, []error{ErrStorageExportInvalid}},
		{DaemonStorageRestoreErrorNoRoom, []error{ErrStorageDiskFull}},
	} {
		if slices.ContainsFunc(known.errs, func(each error) bool { return errors.Is(err, each) }) {
			return known.errorId
		}
	}
	return DaemonStorageRestoreErrorRetry
}
