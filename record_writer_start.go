//go:build !ios_extension

// A direct writer reconciles its verified stream before it gives a new capture a sequence. Its capture entry point
// never waits for the network. Until startup finishes, drafts stay in capture order in the local spool.

package sidecar

import (
	"bytes"
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"slices"
)

// Opens the record and reconciles its writable streams, for hosts that need immediate signed references. An offline
// host can construct the record with NewSidecarRecord and let Run prepare it while captures accumulate in its spool.
func OpenSidecarRecord(ctx context.Context, args *SidecarRecordArgs) (*SidecarRecord, error) {
	record, err := NewSidecarRecord(args)
	if err != nil {
		return nil, err
	}
	if err := record.PrepareDirectWrites(ctx); err != nil {
		return nil, err
	}
	return record, nil
}

// Replays pending direct writes and reconciles verified heads before fresh signatures. A depositor reads no log.
func (self *SidecarRecord) PrepareDirectWrites(ctx context.Context) error {
	writer := self.writer
	logIds := recordDirectLogs(writer.auth(), writer.sidecarId)
	func() {
		writer.stateLock.Lock()
		defer writer.stateLock.Unlock()
		for id, ready := range writer.adoptedLogs {
			if !ready {
				logIds = append(logIds, id)
			}
		}
	}()
	slices.SortFunc(logIds, Id.Cmp)
	var errs []error
	for _, logId := range slices.Compact(logIds) {
		if err := writer.prepareLog(ctx, logId); err != nil {
			writer.noteHold(ctx, RecordHoldPush, logId, err)
			errs = append(errs, err)
		}
	}
	return errors.Join(errs...)
}

// The logs a sidecar may write a stream of its own in: its vault, unless it deposits there, the vault of a program it
// runs, and each log of its network. recordLogMode says which of them it writes.
func recordDirectLogs(auth RecordAuthView, sidecarId Id) []Id {
	logIds := []Id{}
	if vault, err := recordVaultRoute(auth, sidecarId); err == nil && !vault.deposit {
		logIds = append(logIds, vault.logId)
	}
	if _, vault, ok := recordProgramRunnerVault(auth, sidecarId); ok {
		// the claim of its first due time is signed here, and must not wait for a stream nothing else reads
		logIds = append(logIds, vault)
	}
	if logs := auth.Logs(); logs != nil {
		for _, id := range []*Id{logs.TeamRecordId, logs.DirectoryId} {
			if id != nil {
				logIds = append(logIds, *id)
			}
		}
		logIds = append(logIds, logs.LedgerIds...)
	}
	return logIds
}

// Whether each log this sidecar writes directly has passed startup, so that a draft for it seals at once.
func (self *recordWriter) directLogsReady() bool {
	auth := self.auth()
	return !slices.ContainsFunc(recordDirectLogs(auth, self.sidecarId), func(logId Id) bool {
		if deposit, ok := recordLogMode(auth, self.sidecarId, logId); deposit || !ok {
			return false
		}
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		return !self.adoptedLogs[logId]
	})
}

// Prepares one log while serialized with its push loop. Only a sidecar with a direct write right may read the stream.
func (self *recordWriter) prepareLog(ctx context.Context, logId Id) error {
	if deposit, ok := recordLogMode(self.auth(), self.sidecarId, logId); deposit || !ok {
		return nil
	}
	// under the pump's lock no key is waited for, as in the pump
	ctx = withoutGkmPinWait(ctx)
	self.pumpLock.Lock()
	defer self.pumpLock.Unlock()
	if deposit, ok := recordLogMode(self.auth(), self.sidecarId, logId); deposit || !ok {
		return nil
	}
	if err := self.load(); err != nil {
		return err
	}
	return self.adopt(ctx, logId)
}

// Refuses a fresh seal until every direct destination has passed startup. The caller holds sealLock, so a rebind
// cannot reset the heads between this check and signing.
func (self *recordWriter) readyToSeal(routes *recordRoutes) error {
	all := []*recordRoute{routes.vault, routes.team, routes.directory}
	all = append(all, routes.ledgers...)
	auth := self.auth()
	for _, route := range all {
		if route == nil {
			continue
		}
		if route.deposit {
			if deposit, ok := recordLogMode(auth, self.sidecarId, route.logId); deposit || !ok {
				continue
			}
		}
		if err := self.readyLog(route.logId); err != nil {
			return err
		}
	}
	return nil
}

// Records a cold direct log for the startup loop. Only the pump can mark it ready.
func (self *recordWriter) readyLog(logId Id) error {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	ready, known := self.adoptedLogs[logId]
	if ready {
		return nil
	}
	if !known {
		self.adoptedLogs[logId] = false
		self.signal()
	}
	return fmt.Errorf("%w: %s", errRecordHeadPending, logId)
}

// A restored journal may predate a push plan that another life of this device already committed. Rebuilding a plan
// for those entries would append them after newer entries on different paths. Settle each only on its original
// signed header and sealed body in the verified stream. Existing plans keep their original push ids for their retry.
func (self *recordWriter) settleRestoredEntries(ctx context.Context, logId Id, through uint64) error {
	waiting := map[uint64]*RecordSealedEntry{}
	func() {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		for seq, entry := range self.queueWithLock(logId).waitingSeqEntries {
			if seq <= through {
				waiting[seq] = entry
			}
		}
	}()
	if len(waiting) == 0 {
		return nil
	}
	// Repeat the fresh read. No entry is acknowledged until that complete read succeeds and still belongs
	// to the selected source. Keep only matches against this writer's waiting journal.
	found := map[uint64]bool{}
	var mismatch error
	read := &recordWriterStreamRead{logId: logId, writerSidecarId: self.sidecarId, identityKey: self.identityPublicKey}
	read.restored = func(seq uint64, leaf [sha256.Size]byte, storedBytes []byte) {
		if mismatch != nil {
			return
		}
		if through < seq {
			mismatch = fmt.Errorf("%w: record stream advanced from sequence %d to %d during journal recovery", ErrRecordStreamsUnavailable, through, seq)
			return
		}
		entry := waiting[seq]
		if entry == nil {
			return
		}
		if leaf != entry.Leaf {
			mismatch = fmt.Errorf("%w: restored sequence %d", ErrRecordChainForked, seq)
			return
		}
		// A separately journaled body still needs to go. Only byte-identical inline entries settle here.
		signed, body, err := recordEntrySplit(storedBytes)
		if err == nil && entry.bodyFile == nil && bytes.Equal(signed, entry.Signed) && bytes.Equal(body, entry.SealedBody) {
			found[seq] = true
		}
	}
	if err := read.read(ctx, self.boundStreams()); err != nil {
		return err
	}
	if mismatch != nil {
		return mismatch
	}
	// The surviving stream may not hold every journaled entry. An unknown outcome still replays its original bytes.
	seqs := make([]uint64, 0, len(found))
	for seq := range found {
		seqs = append(seqs, seq)
	}
	if len(seqs) == 0 {
		return nil
	}
	slices.Sort(seqs)
	if err := self.chain.Acknowledge(logId, seqs); err != nil {
		return err
	}
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	queue := self.queueWithLock(logId)
	for _, seq := range seqs {
		waiting[seq].Clear()
		delete(queue.waitingSeqEntries, seq)
	}
	return nil
}

// A record over args. Nothing is read until the first Append or Run.
func NewSidecarRecord(args *SidecarRecordArgs) (*SidecarRecord, error) {
	return newSidecarRecord(args, newResidentRecordReader)
}

// A factory constructs one fresh reader. On failure it retains responsibility
// for any resources it acquired. No consumer sees an unsuccessful result.
type recordReaderFactory func(*RecordReaderArgs) (*RecordReader, error)

// The resident reader factory: a reader over args, never an error.
func newResidentRecordReader(args *RecordReaderArgs) (*RecordReader, error) {
	return NewRecordReader(args), nil
}

// Construct the reader once, after validating args and before giving it
// to any consumer. The writer owns the current streams and auth bindings.
func newSidecarRecord(args *SidecarRecordArgs, newReader recordReaderFactory) (*SidecarRecord, error) {
	if args == nil || args.Store == nil || args.Sign == nil || args.Settings == nil {
		return nil, fmt.Errorf("%w: a record needs a store, a signer and settings", ErrRecordDraftInvalid)
	}
	writer := newRecordWriter(args)
	reader, err := newReader(&RecordReaderArgs{
		SidecarId:    args.SidecarId,
		Store:        args.Store,
		Streams:      writer.boundStreams,
		Auth:         writer.auth,
		Alarm:        args.Alarm,
		Clock:        args.Clock,
		Settings:     args.Settings,
		Log:          args.Log,
		AgentSubkeys: args.AgentSubkeys,
		// a restarted phone or a new device holds no state from before its log's base (HOME-10)
		UnretainedAtHead: true,
	})
	if err != nil {
		return nil, err
	}
	self := &SidecarRecord{
		writer:     writer,
		reader:     reader,
		ingester:   newRecordIngester(writer, reader),
		receipts:   newRecordReceipts(writer),
		approvals:  &RecordApprovals{writer: writer, reader: reader},
		accounting: &RecordAccounting{writer: writer, reader: reader},
		ingestDue:  true,
	}
	writer.addCommitHook(func(logId Id) { self.markIngestDue() })
	writer.setDrained(self.approvals.noteDrained)
	self.log = newRecordLog(self, args.Witness)
	reader.addSyncHook(self.log.monitor)
	self.export = newRecordExport(self)
	if binding, ok := args.Streams.(recordQueueBinding); ok {
		binding.bindRecordQueue(writer)
	}
	return self, nil
}

// Installed by the session component on compute legs. A recovered plan can run before the
// first call to SessionJournal, so the writer needs a gate from the moment it is created.
var recordSidecarHistoryRoom func(*Sidecar, Id) int64

// Has the session component check soon whether the bodies that an earlier process held back may leave; nil on a leg that
// has none.
var recordSidecarBodiesHeld func(*Sidecar)

// Installed on compute legs by the pass that shares the person's redactions with their other devices (scrub_share.go):
// what SidecarRecord.sharing holds.
var recordSidecarSharing func(*Sidecar, *SidecarRecord) any

// The network's record, one per Sidecar, built once its network and identity are known. Its streams stay unavailable
// until RECORD-M3-12 binds evs, and its authorization state until TEAM's and ACL's states bind (SidecarRecord.Bind), so
// until then every draft spools, as an unrouted one does. ErrSidecarStoreLocked before enrollment, and
// ErrSidecarNoIdentity before an identity. The record component (record_component.go) runs its push loop.
func (self *Sidecar) Record() (*SidecarRecord, error) {
	return self.enrolledRecord(newResidentRecordReader)
}

// Installs what applies a taint the spool took while Locked (§16.7), for this Sidecar's record and for each one a later
// enrollment opens. The host of its hooks and MCP server gives it, since they alone write such records and can read
// them. Until then the record's drain stops at the first of them, and nothing captured is sealed.
func (self *Sidecar) SetSpoolTaintHandler(handler func(id SpoolRecordId, record *SpoolRecord) error) {
	self.spoolTaintHandler.Store(&handler)
}

// The record's taint handler: the one SetSpoolTaintHandler installed, read at each record, since a host may install it
// after the record's first drain, which then goes on at its next try.
func (self *Sidecar) applySpoolTaint(id SpoolRecordId, record *SpoolRecord) error {
	handler := self.spoolTaintHandler.Load()
	if handler == nil || *handler == nil {
		return fmt.Errorf("%w: a taint record with no handler", errRecordSpoolUnhandled)
	}
	return (*handler)(id, record)
}

// The follower and public accessors share the enrollment cache. Only the
// first construction invokes the factory, under the records lock. It must
// not call back into the host or use the live binding before publication.
func (self *Sidecar) enrolledRecord(newReader recordReaderFactory) (*SidecarRecord, error) {
	enrollment := self.recordEnrollment()
	networkId := self.knownNetworkId()
	if self.instance == nil || networkId == nil {
		return nil, ErrSidecarStoreLocked
	}
	identity := self.Identity()
	if identity == nil {
		return nil, ErrSidecarNoIdentity
	}
	store, err := self.LocalStore().Directory(recordComponentName, recordComponentName)
	if err != nil {
		return nil, err
	}
	// each takes the records' lock itself, so before it is taken here
	var spool RecordSpool
	var kept *Spool
	if built, err := self.Spool(); err == nil {
		spool = built
		kept = built
	}
	runs, runsErr := self.Runs()
	self.records.stateLock.Lock()
	defer self.records.stateLock.Unlock()
	// The store may have been opened just as logout detached this enrollment.
	if self.done != nil && recordPinsOnDisk(store) && (enrollment == nil || self.recordEnrollment() != enrollment) {
		return nil, ErrSidecarClosed
	}
	if self.records.recordAttempt != nil {
		return nil, errRecordPayloadMode
	}
	// A private enrollment owns the only reader. It never publishes a
	// concrete record through this cache, even while it is retiring.
	if owner, ok := self.records.pinSession.(interface{ ownsRecordPayload() bool }); ok && owner.ownsRecordPayload() {
		return nil, errRecordPayloadMode
	}
	self.records.forNetworkWithLock(*networkId)
	if self.records.record != nil {
		return self.records.record, nil
	}
	args := &SidecarRecordArgs{
		SupportLog:        self.settings.SupportLog,
		SidecarId:         identity.SidecarId,
		IdentityPublicKey: identity.IdentityPublicKey,
		Store:             store,
		Sign:              self.Sign,
		Spool:             spool,
		// taint read at sealing, true whenever the run store cannot answer (D-MCP-16)
		Runs: self,
		Alarm: func(alarm *RecordAlarm) {
			logId := alarm.LogId
			if alarm.WordSidecarId != nil {
				self.log.Warningf("[record]%s in log %s: what device %s says it judged of %s is not on its chain", alarm.Reason, logId, alarm.WordSidecarId, alarm.SidecarId)
			}
			self.emitEvent(SidecarEvent{Kind: SidecarEventRecordAlarm, RepoId: &logId, SidecarId: alarm.SidecarId, RecordAlarm: alarm.Reason})
		},
		Clock:    self.settings.ClockOrReal(),
		Settings: self.settings.Record,
		Log:      self.log,
		holds:    &recordHolds{},
	}
	args.AgentSubkeys = self.settings.AgentSubkeys
	if recordSidecarAgentSigner != nil && self.settings.AgentSubkeys != nil {
		args.SignProvenance = recordSidecarAgentSigner(self)
	}
	if runsErr == nil {
		args.Gap = func(runId Id, code string) {
			if err := runs.AddGap(context.Background(), runId, code); err != nil {
				self.log.Warningf("[record]a coverage gap was not counted: %s", err)
			}
		}
	}
	// Enrollment and the cache were checked under records.stateLock.
	// Install the host's pin session before sharing this reader.
	record, err := newSidecarRecord(args, func(readerArgs *RecordReaderArgs) (*RecordReader, error) {
		reader, err := newReader(readerArgs)
		if err != nil {
			return nil, err
		}
		if self.records.pinSession == nil {
			self.records.pinSession = newRecordPinSession(self, *networkId, readerArgs.Store)
		}
		reader.pinSession = self.records.pinSession
		return reader, nil
	})
	if err != nil {
		return nil, err
	}
	record.SetSpoolHandlers(self.applySpoolTaint, nil)
	if recordSidecarHistoryRoom != nil {
		record.writer.historyRoom = func(logId Id) int64 { return recordSidecarHistoryRoom(self, logId) }
	}
	// where a follow job's lines go: a file on this device, on a leg that has files
	record.SetExportSink(recordExportFileSink())
	if kept != nil {
		record.kept = kept
	}
	// §5's membership and key events, mirrored into the member's vault (RECORD-M3-08); Queue never blocks. A Sidecar
	// NewSidecar did not build raises no events to mirror.
	if self.eventCallbacks != nil {
		self.AddEventCallback(func(event SidecarEvent) {
			if mirrored, ok := RecordAccountingEventOf(event); ok {
				record.Accounting().Queue(mirrored)
			}
		})
	}
	// Only this enrolled host scans its locally verified history. The
	// writer's ordinary background passes process one held page at a time.
	review := &scrubRuleReview{owner: self, record: record}
	if recordSidecarFlags != nil {
		review.route = recordSidecarFlags(self, record)
	}
	record.tendHooks = append(record.tendHooks, review.step, self.stepRevokeAnswers)
	record.reader.addSyncHook(record.wakeHistory())
	record.keepInventory(func() []byte {
		state, err := self.configState()
		if err != nil {
			return nil
		}
		return bytes.Clone(state.SidecarRow(identity.SidecarId).GetDelegationId())
	})
	if recordSidecarSharing != nil {
		record.sharing = recordSidecarSharing(self, record)
	}
	self.records.recordPublished = true
	self.records.record = record
	self.recordHolds.Store(args.holds)
	if recordSidecarBodiesHeld != nil {
		held, err := record.writer.holdsBodies()
		if err != nil {
			self.log.Warningf("[record]the bodies held back did not list: %s", err)
		}
		if held {
			// beside this call, which the session component makes in turn as it is built
			go recordSidecarBodiesHeld(self)
		}
	}
	return record, nil
}
