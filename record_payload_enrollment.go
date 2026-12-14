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
		record.receipts != nil || record.approvals != nil || record.ingester != nil {
		return nil, errRecordPayloadMode
	}
	writer := record.writer
	identity := host.Identity()
	if identity == nil || identity.NetworkId != *enrollment || identity.SidecarId != writer.sidecarId ||
		len(writer.identityPublicKey) == 0 || !bytes.Equal(identity.IdentityPublicKey, writer.identityPublicKey) ||
		!bytes.Equal(state.IdentityKey(writer.sidecarId), writer.identityPublicKey) {
		return nil, errRecordPayloadMode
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
	err := func() error {
		host.records.stateLock.Lock()
		defer host.records.stateLock.Unlock()
		if host.recordEnrollment() != enrollment {
			return ErrSidecarClosed
		}
		if host.records.record != nil || host.records.pinSession != nil {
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
		record.ingester = newRecordIngester(writer, &recordPayloadIngestReader{binding: binding})
		binding.owner.archive.retention.start.refresh = binding.startRetention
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
	// Bind the private notice reader before the streams install the
	// vault factory. Never replace a published notices part.
	source := &approvalNoticeSource{
		reader: record.reader, logId: vault,
		beforeList: func() error { return binding.checkVault(true) },
		snapshot:   binding.approvalNoticeRequests,
	}
	if record.approvalNotices(source).source != source {
		binding.release()
		return nil, errRecordPayloadMode
	}
	// This reservation never owns the shared receipt gate. Full attachment
	// needs a separate installation with the record component's lifetime.
	if err := record.bindRecordStreams(config, evs, self.recordClientActive(config), nil); err != nil {
		binding.release()
		return nil, err
	}
	if err := session.check(); err != nil {
		binding.release()
		return nil, err
	}
	if current, _ := binding.snapshot(); current != state {
		binding.release()
		return nil, ErrEvsNoConfig
	}
	return binding, nil
}

// Release may race host shutdown or a later binding. The exact session
// retires once. Never join an outstanding visitor on its own callback.
func (self *recordPayloadEnrollment) release() {
	self.follower.sidecar.retireRecordPinSession(self.owner.pinHost)
}

func (self *recordPayloadEnrollment) snapshot() (*ConfigState, bool) {
	follower := self.follower
	follower.stateLock.Lock()
	defer follower.stateLock.Unlock()
	return self.snapshotWithLock()
}

// Resolve the live route against a stable publication. An unrelated
// update during authorization needs another lookup, never another sync.
func (self *recordPayloadEnrollment) checkVault(pending bool) error {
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
		return nil
	}
	// Two consecutive advances left no stable view. Let a new bind retry.
	self.release()
	return ErrEvsNoConfig
}

// A stream, alarm or clock can withdraw the route. Check even after
// retryable failures, without replacing the original error.
func (self *recordPayloadEnrollment) refresh(run func() error) error {
	if err := self.checkVault(true); err != nil {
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
	current := self.checkVault(false)
	if err != nil {
		return err
	}
	return current
}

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
