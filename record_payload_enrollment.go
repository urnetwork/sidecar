//go:build !js && !ios_extension && !sidecar_http

package sidecar

import (
	"bytes"
	"context"
	"errors"
	"time"
)

// Set only during private assembly, before publication. The owner stays
// attached through the host's final pin cleanup.
func (self *recordPinHost) ownsRecordPayload() bool {
	return self.payload != nil
}

// A single unpublished record. Its release is the removeRecord callback
// that a future component attachment must carry through stand.
type recordPayloadEnrollment struct {
	follower   *SidecarConfigFollower
	config     *ConfigClient
	record     *SidecarRecord
	owner      *recordPayloadGeneration
	done       <-chan struct{}
	configDone <-chan struct{}
}

// The caller holds the follower lock. Client and phase change under
// that lock. State is the immutable published projection, read atomically.
func (self *recordPayloadEnrollment) snapshotWithLock() (*ConfigState, bool) {
	select {
	case <-self.done:
		return nil, false
	case <-self.configDone:
		return nil, false
	default:
	}
	follower := self.follower
	phase := follower.state.Value()
	if (phase != SidecarConfigFollowerCatchingUp && phase != SidecarConfigFollowerStanding) ||
		follower.sidecar.configFollower.Load() != follower || follower.client != self.config {
		return nil, false
	}
	return self.config.State(), phase == SidecarConfigFollowerStanding
}

// Reserve a fresh, unbound writer's own vault. This is a construction
// step only. Keep the incomplete component out of the public cache and
// discard the private record on any failure.
func (self *SidecarConfigFollower) reserveRecordPayload(enrollment *Id, config *ConfigClient, evs *EvsClient,
	record *SidecarRecord, limits recordPayloadArchiveLimits) (*recordPayloadEnrollment, error) {
	return self.reserveRecordPayloadFor(enrollment, config, evs, record, limits, nil)
}

// Only the constructing attempt may use its own host reservation. Check
// before touching the queue and again at pin publication under the lock.
func (self *SidecarConfigFollower) reserveRecordPayloadFor(enrollment *Id, config *ConfigClient, evs *EvsClient,
	record *SidecarRecord, limits recordPayloadArchiveLimits, attempt <-chan struct{}) (reservation *recordPayloadEnrollment, err error) {
	host := self.sidecar
	if enrollment == nil || host.recordEnrollment() != enrollment || self.ctx.Err() != nil {
		return nil, ErrSidecarClosed
	}
	if config == nil || config.args == nil || self.followingClient() != config ||
		self.state.Value() == SidecarConfigFollowerRefused || config.NetworkId() != *enrollment ||
		(config.ctx != nil && config.ctx.Err() != nil) {
		return nil, ErrEvsNoConfig
	}
	state := config.State()
	if state == nil || state.NetworkId() != *enrollment {
		return nil, ErrEvsNoConfig
	}
	if record == nil || record.writer == nil || record.writer.authFunc != nil ||
		record.receipts != nil || record.approvals != nil || record.ingester != nil || record.erasing != nil {
		return nil, errRecordPayloadMode
	}
	writer := record.writer
	identity := host.Identity()
	if identity == nil || identity.NetworkId != *enrollment || identity.SidecarId != writer.sidecarId ||
		len(writer.identityPublicKey) == 0 || !bytes.Equal(identity.IdentityPublicKey, writer.identityPublicKey) ||
		!bytes.Equal(state.IdentityKey(writer.sidecarId), writer.identityPublicKey) {
		return nil, errRecordPayloadMode
	}
	host.records.stateLock.Lock()
	matched := host.records.recordAttempt == attempt
	host.records.stateLock.Unlock()
	if !matched {
		return nil, errRecordPayloadMode
	}
	// Fence the first binding before a clock or replica callback can
	// reenter. Invalid clients keep the original bind error path.
	var queue *evsRecordQueueOwner
	if evs != nil && evs.args != nil && evs.args.Identity != nil && evs.NetworkId() == config.NetworkId() {
		queue, err = evs.writeQueue().reserveRecordWriter(writer)
		if err != nil {
			return nil, err
		}
		defer func() {
			if reservation == nil {
				queue.stop()
			}
		}()
	}
	auth := newConfigRecordAuth(state, writer.clock.Now())
	member, ok := auth.Member(writer.sidecarId)
	if !ok {
		return nil, ErrRecordNotReader
	}
	vault, ok := auth.Vault(member)
	if !ok || !auth.Reads(vault, writer.sidecarId) {
		return nil, ErrRecordNotReader
	}

	binding := &recordPayloadEnrollment{follower: self, config: config, record: record, done: self.ctx.Done()}
	if config.ctx != nil {
		binding.configDone = config.ctx.Done()
	}
	// Serialize with resident creation and retirement. Finish every host
	// lock operation before taking the follower lock. Directory only
	// narrows the sealed store. Binding and cleanup run outside both locks.
	var session recordPinSession
	err = func() error {
		host.records.stateLock.Lock()
		defer host.records.stateLock.Unlock()
		if host.recordEnrollment() != enrollment {
			return ErrSidecarClosed
		}
		if host.records.recordAttempt != attempt || host.records.record != nil || host.records.pinSession != nil {
			return errRecordPayloadMode
		}
		var err error
		binding.owner, err = newRecordPayloadRetention(record, vault, limits, host.settings.AgentSubkeys)
		if err != nil {
			return err
		}
		session, err = binding.owner.newPinSessionWithLock(host, enrollment)
		if err != nil {
			return err
		}
		binding.owner.writerQueue = queue
		record.ingester = newRecordIngester(writer, &recordPayloadIngestReader{binding: binding})
		retention := binding.owner.archive.retention
		retention.start.refresh = binding.startRetention
		// The selected vault has its own archive observer. Only ordinary
		// logs admit the team monitor and resident policy reader. Install
		// the erasure loop hook between retention and approval notices.
		record.log = newRecordLog(record, nil)
		record.installErasureHooks(func(erasing *recordErasing) {
			record.reader.ordinarySync = func(ctx context.Context, logId Id) {
				record.log.monitor(ctx, logId)
				retention.mark(logId)
				erasing.markSynced(logId)
			}
		})
		record.receipts = newRecordReceipts(writer)
		record.approvals = &RecordApprovals{writer: writer, reader: record.reader}
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		if current, _ := binding.snapshotWithLock(); current != state {
			return ErrEvsNoConfig
		}
		host.records.pinSession = session
		return nil
	}()
	if err != nil {
		var cleanup error
		if session != nil {
			cleanup = session.close()
		} else if binding.owner != nil {
			cleanup = binding.owner.close()
		}
		if cleanup != nil {
			err = errors.Join(err, cleanup)
		}
		return nil, err
	}
	defer func() {
		if reservation == nil {
			binding.release()
		}
	}()
	// Bind the private notice reader before the streams install the
	// vault factory. Never replace a published notices part.
	source := &approvalNoticeSource{
		reader: record.reader, logId: vault,
		beforeList: func() error { return binding.checkVault(true) },
		snapshot:   binding.approvalNoticeRequests,
	}
	if record.approvalNotices(source).source != source {
		return nil, errRecordPayloadMode
	}
	// This reservation never owns the shared receipt gate. Full attachment
	// needs a separate installation with the record component's lifetime.
	if err := record.bindRecordStreams(config, evs, self.recordClientActive(config), nil); err != nil {
		return nil, err
	}
	if err := session.check(); err != nil {
		return nil, err
	}
	if current, _ := binding.snapshot(); current != state {
		return nil, ErrEvsNoConfig
	}
	if err := binding.owner.writerQueue.preparedFor(writer); err != nil {
		return nil, err
	}
	// Bind only the read side of Format 2 before this private record
	// escapes. Leave the erase index and its open function unchanged.
	erasing := record.erasingState()
	erasing.stateLock.Lock()
	erasing.cardStream = binding.cardStream
	erasing.privateReads = &recordPrivateEraseReads{
		logId: vault, plan: binding.previewPlan, reread: binding.rereadJournalPoints,
		documents: binding.journalDocuments, late: binding.lateJournalRead,
	}
	erasing.stateLock.Unlock()
	return binding, nil
}

// Release may race host shutdown or a later binding. The exact session
// retires once. Never join an outstanding visitor on its own callback.
func (self *recordPayloadEnrollment) release() {
	self.follower.sidecar.retireRecordPinSession(self.owner.pinHost)
}

// The follower's current config state, and whether it has one, read under the follower's state lock.
func (self *recordPayloadEnrollment) snapshot() (*ConfigState, bool) {
	follower := self.follower
	follower.stateLock.Lock()
	defer follower.stateLock.Unlock()
	return self.snapshotWithLock()
}

// Capture the requested ID once. A journal names its exact log, even
// if the device's role changed. Ingestion retains its existing scope.
type recordPayloadReadTarget struct {
	logId   Id
	journal bool
}

// Resolve the live route against a stable publication. An unrelated
// update during authorization needs another lookup, never another sync.
func (self *recordPayloadEnrollment) checkVault(pending bool) error {
	return self.checkLog(pending, recordPayloadReadTarget{logId: self.owner.logId})
}

// The reservation always needs the same readable vault. Check the
// requested log and the selected vault in one live publication.
func (self *recordPayloadEnrollment) checkLog(pending bool, target recordPayloadReadTarget) error {
	logId := target.logId
	for range 2 {
		state, standing := self.snapshot()
		if state == nil || !standing {
			if state == nil || !pending {
				self.release()
			}
			return ErrEvsNoConfig
		}
		writer := self.record.writer
		auth := writer.auth()
		member, known := auth.Member(writer.sidecarId)
		vault, ok := auth.Vault(member)
		readable := known && ok && vault == self.owner.logId && auth.Reads(vault, writer.sidecarId)
		var targetErr error
		if readable && logId != self.owner.logId {
			if !target.journal && !recordIsTeamLog(auth, logId) {
				targetErr = errRecordPayloadMode
			} else if !auth.Reads(logId, writer.sidecarId) {
				targetErr = ErrRecordNotReader
			}
		}
		current, live := self.snapshot()
		if current == nil || !live {
			self.release()
			return ErrEvsNoConfig
		}
		if err := self.owner.pinHost.check(); err != nil {
			self.release()
			return err
		}
		if current != state {
			continue
		}
		if !readable {
			self.release()
			return ErrRecordNotReader
		}
		if logId != self.owner.logId {
			// Ordinary Sync does not acquire this owner. A callback can
			// retire it before the binding releases its host session.
			self.owner.lock.Lock()
			retired := self.owner.retired
			self.owner.lock.Unlock()
			if retired {
				self.release()
				return ErrSidecarClosed
			}
		}
		return targetErr
	}
	// Two consecutive advances left no stable view. Let a new bind retry.
	self.release()
	return ErrEvsNoConfig
}

// A stream, alarm or clock can withdraw the route. Check even after
// retryable failures, without replacing the original error. The reader
// can notice a withdrawal during its read, and then says only that it
// doesn't read the log. The check says what was withdrawn: a missing
// config is no lost right.
func (self *recordPayloadEnrollment) refreshLog(target recordPayloadReadTarget, run func() error) error {
	if err := self.checkLog(true, target); err != nil {
		return err
	}
	// A committed observer can retire the owner on success. A failed
	// refresh can also retire it while unwinding a callback panic.
	defer func() {
		self.owner.lock.Lock()
		retired := self.owner.retired
		self.owner.lock.Unlock()
		if retired {
			self.release()
		}
	}()
	err := run()
	current := self.checkLog(false, target)
	if err != nil && (current == nil || !errors.Is(err, ErrRecordNotReader)) {
		return err
	}
	return current
}

// A successful archive publication, even an incomplete prefix, owes the
// same later look as an ordinary sync. Only mark after the publication,
// its retention observer and the final check of the live route.
func (self *recordPayloadEnrollment) refresh(run func() error) error {
	if err := self.refreshLog(recordPayloadReadTarget{logId: self.owner.logId}, run); err != nil {
		return err
	}
	self.owner.lock.Lock()
	mark := self.owner.published && !self.owner.retired
	self.owner.lock.Unlock()
	if mark {
		self.record.erasingState().markSynced(self.owner.logId)
	}
	return nil
}

// One reader and one pin session. A selected refresh never falls back
// to a resident read, even when busy or when the route changes.
func (self *recordPayloadEnrollment) syncLog(ctx context.Context, logId Id) error {
	if logId == self.owner.logId {
		return self.sync(ctx)
	}
	return self.refreshLog(recordPayloadReadTarget{logId: logId}, func() error {
		return self.record.reader.Sync(ctx, logId)
	})
}

// Syncs the private owner through the enrollment's refresh gate.
func (self *recordPayloadEnrollment) sync(ctx context.Context) error {
	return self.refresh(func() error { return self.owner.sync(ctx) })
}

// Keep the private retention slot on the same gate as explicit refreshes.
func (self *recordPayloadEnrollment) startRetention(ctx context.Context, now time.Time) (time.Time, error) {
	var due time.Time
	err := self.refresh(func() error {
		var err error
		due, err = self.owner.startRetention(ctx, now)
		return err
	})
	if err != nil {
		return time.Time{}, err
	}
	return due, nil
}
