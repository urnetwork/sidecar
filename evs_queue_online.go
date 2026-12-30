//go:build !ios_extension

// The foreground side of the write queue. A caller owns its durable SENT record until it gets an answer or
// publishes the record for delivery. A restarted queue has no foreground owners and resolves the same record.
package sidecar

import (
	"bytes"
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"io"
	"strings"

	"google.golang.org/protobuf/proto"

	"github.com/urnetwork/sidecar/protocol"
)

const evsQueueSentPrefix = "sent/"

var (
	errEvsQueueOnline       = errors.New("evs: the foreground caller still owns the queued attempt")
	errEvsQueueNoReplay     = errors.New("evs: a FILE attempt needs verified history before resending")
	errEvsQueueEnqueued     = errors.New("evs: the edit joined an existing queue before its first POST")
	ErrEvsQueueEffectExists = errors.New("evs: the effect key already has a durable queue record")
)

// The durable queue record held by a foreground caller until it finishes or yields to delivery.
type evsQueueOnline struct {
	record *evsQueueRecord
}

// A source that is moving or moved leaves the queued authorization intact, for the store's next holder where it moved whole.
func evsQueueStoreCutover(err error) bool {
	return IsEvsRefusal(err, protocol.EvsRefusalCode_EVS_REFUSAL_MOVING) ||
		IsEvsRefusal(err, protocol.EvsRefusalCode_EVS_REFUSAL_MOVED)
}

// Whether err says this device's log has yet to come as far as a write needs: to its end since the start, or to the entry
// that a key or a statement the write rests on was made at (gkm_pin_wait.go). Nothing is wrong with the change, which
// goes once the log is read, however long that takes.
func evsQueueLogUnread(err error) bool {
	return errors.Is(err, ErrConfigStartUnread) || errors.Is(err, ErrGkmAuthAhead)
}

// Takes the durable identity from the same endpoint snapshot that the HTTP operation uses: another holder's store, or this
// device's own, which takes what this device made for it while another device held it.
func (self *EvsClient) queueSource(endpoint *evsHttpEndpoint) (evsCacheStoreRef, error) {
	holder, ok := self.cacheHolderOf(endpoint)
	if !ok {
		holder, ok = self.ownHolderOf(endpoint)
	}
	transport, hasGenesis := endpoint.transport.(interface{ StorageGenesisSha256() [sha256.Size]byte })
	if !ok || !hasGenesis {
		return evsCacheStoreRef{}, errEvsQueueStoreChanged
	}
	genesis := transport.StorageGenesisSha256()
	if genesis == ([sha256.Size]byte{}) {
		return evsCacheStoreRef{}, errEvsQueueStoreChanged
	}
	return evsCacheStoreRef{HolderId: holder, GenesisSha256: genesis}, nil
}

// This device's own sidecar where endpoint is the store it holds itself, false for any other.
func (self *EvsClient) ownHolderOf(endpoint *evsHttpEndpoint) (Id, bool) {
	source, ok := endpoint.transport.(StorageHintSource)
	identity := self.args.Identity()
	if !ok || !endpoint.peerAuthenticated || identity == nil || identity.SidecarId == (Id{}) || source.HintHolderId() != identity.SidecarId {
		return Id{}, false
	}
	return identity.SidecarId, true
}

// Whether a change made at endpoint goes through the write queue: one for a store another device holds, and one for this
// device's own while a change made before it still waits for that store, from when another device held it.
func (self *EvsClient) queuesAt(endpoint *evsHttpEndpoint) bool {
	if _, remote := self.cacheHolderOf(endpoint); remote {
		return true
	}
	if _, own := self.ownHolderOf(endpoint); !own || !self.writeQueue().waits() {
		return false
	}
	source, err := self.queueSource(endpoint)
	return err == nil && self.writeQueue().waitsForStore(source.GenesisSha256)
}

// Whether a change still waits for the store in use, which its delivery sends to wherever the change's repo is by now
// (evsHttp.sendOnce). An error where the queue does not load. Nothing waits for a store that queues nothing.
func (self *EvsClient) queueWaitsHere() (bool, error) {
	source, err := self.queueSource(self.http.currentEndpoint())
	if err != nil {
		return false, nil
	}
	queue := self.writeQueue()
	err = func() error {
		queue.lock.Lock()
		defer queue.lock.Unlock()
		return queue.loadWithLock()
	}()
	return err == nil && queue.waitsForStore(source.GenesisSha256), err
}

// Whether any change waits, one whose caller still waits for its answer among them. A queue that does not load yet tells of
// none.
func (self *evsQueue) waits() bool {
	if !self.loadedOnce.Load() {
		self.lock.Lock()
		err := self.loadWithLock()
		self.lock.Unlock()
		if err != nil {
			return false
		}
	}
	if 0 < self.waitingCount.Load() {
		return true
	}
	if sources := self.waitingBySource.Load(); sources != nil {
		for _, count := range *sources {
			if 0 < count {
				return true
			}
		}
	}
	return false
}

// Whether a change waits for the store with genesis, once the queue has loaded.
func (self *evsQueue) waitsForStore(genesis [sha256.Size]byte) bool {
	sources := self.waitingBySource.Load()
	return sources != nil && 0 < (*sources)[genesis]
}

// An effect-key retry must resolve its existing record through QueueLookup before making another change.
func (self *evsQueue) checkNewEffectWithLock(effectKey string) error {
	if effectKey == "" || self.key == nil {
		return nil
	}
	store, err := self.store()
	if err != nil {
		return err
	}
	note, err := evsCacheReadJson[evsQueueEffectNote](store, self.effectName(effectKey))
	if err != nil || note == nil {
		return err
	}
	record, err := self.recordWithLock(store, note.QueueId, note.Seq)
	if err == nil && record != nil {
		return ErrEvsQueueEffectExists
	}
	return err
}

// Gives ownership of an unresolved foreground attempt to the delivery loop without making a second sequence number.
func (self *evsQueue) releaseOnline(record *evsQueueRecord, offline *EvsHolderOfflineError) (*EvsQueued, error) {
	queued, err := func() (*EvsQueued, error) {
		self.lock.Lock()
		defer self.lock.Unlock()
		owned := self.foreground[record.QueueId]
		delete(self.foreground, record.QueueId)
		if offline != nil && record.Source.HolderId == offline.HolderId {
			record.Holder = offline.Holder
			self.holder = offline.Holder
		}
		store, err := self.store()
		if err != nil {
			self.loaded = false
			return nil, err
		}
		if err := self.writeRecord(store, record); err != nil {
			self.loaded = false
			return nil, err
		}
		if owned {
			self.waitingCount.Add(1)
		}
		return &EvsQueued{QueueId: record.QueueId, Count: int(self.waitingCount.Load())}, nil
	}()
	self.wakeDelivery()
	if err == nil {
		self.changed()
	}
	return queued, err
}

// Whether err is a conflict a queued write ends in: PATH_CONFLICT, evs's or the planner's, a base_version the path
// moved past, and a removal of a path another removed meanwhile. One that names other paths alone is none of its own
// (evsQueueOvertaken).
func evsQueueConflictOf(err error) bool {
	if evsQueueOvertaken(err) {
		return false
	}
	var conflict *EvsPathConflictError
	return errors.As(err, &conflict) || errors.Is(err, ErrEvsPathMoved) || errors.Is(err, ErrEvsPathAbsent) ||
		IsEvsRefusal(err, protocol.EvsRefusalCode_EVS_REFUSAL_PATH_CONFLICT)
}

// Whether the ref's other writers overtook every plan of a queued write (evsWriteOvertaken): an index file or a parent
// directory moved under each, and none of the paths it writes, or a read that a plan is made of was overtaken each time
// (evsReadOvertaken). evs took nothing of it and refused nothing of it, so the change waits and is planned again. A path
// check's 409 names the paths that moved; one that names none refuses the push itself, and stands.
func evsQueueOvertaken(err error) bool {
	var conflict *EvsPathConflictError
	if errors.As(err, &conflict) && len(conflict.Refusal.Paths) == 0 {
		return false
	}
	return evsWriteOvertaken(err) || evsReadOvertaken(err)
}

// Ends a definitive refusal or gives a recoverable change and its existing sequence to delivery. On a device that knows
// it is out of the network a change of which nothing was sent ends too: only an answer that was lost is kept.
func (self *evsQueue) finishOnlineFailure(record *evsQueueRecord, failure error) (*EvsQueued, error) {
	if errors.Is(failure, errEvsQueueKilled) {
		return nil, failure
	}
	refusal, refused := EvsErrorOf(failure)
	var pushId *Id
	if len(record.Attempts) == 1 {
		pushId = &record.Attempts[0].PushId
	} else if record.Deposit != nil {
		pushId = &record.Deposit.PushId
	}
	offline, away := EvsHolderOfflineOf(failure)
	unapplied := evsQueueFileUnapplied(record, failure)
	// A holder that has just gone is silent before it is known to be away, and the caller's time may run out in that
	// silence. A deposit, which nobody's later write contradicts, waits for the holder as it does once that is known.
	silent := record.Kind == EvsQueueKindDeposit && errors.Is(failure, context.DeadlineExceeded)
	overtaken := evsQueueOvertaken(failure)
	if overtaken {
		// evs answered each push of it, so none is open: delivery plans the change again at once
		record.Attempts = nil
	}
	wait := away || silent || unapplied || overtaken || evsQueueStoreCutover(failure) || errors.Is(failure, errEvsQueueFirst) ||
		errors.Is(failure, errEvsQueueStoreChanged)
	var unsent *evsUnsentPushError
	if err := self.client.checkNotOut(); err != nil && wait && (pushId == nil || errors.As(failure, &unsent)) {
		// a holder that is away can be this device's own removal, learned as it sent: it delivers nothing it keeps, so the
		// caller hears what its next write does, and not that the change waits
		record.State, record.Code = EvsQueueRefused, EvsQueueCodeInvalid
		return nil, errors.Join(err, self.end(record))
	}
	definitive := refused && pushId != nil && !refusal.OutcomeUnknown && !refusal.RefusesNothing() &&
		refusal.Code != protocol.EvsRefusalCode_EVS_REFUSAL_CODE_UNSPECIFIED &&
		(refusal.PushId == nil || *refusal.PushId == *pushId)
	if !wait && (pushId == nil || definitive) {
		record.State, record.Code = EvsQueueRefused, EvsQueueCodeInvalid
		if refused && refusal.Code != protocol.EvsRefusalCode_EVS_REFUSAL_CODE_UNSPECIFIED {
			record.Code = strings.TrimPrefix(refusal.Code.String(), "EVS_REFUSAL_")
		}
		if evsQueueConflictOf(failure) {
			record.State, record.Code = EvsQueueConflict, evsQueueCodePathConflict
		}
		return nil, errors.Join(failure, self.end(record))
	}
	// only an attempt with no answer waits for the history: delivery plans the change again at once where evs refused its
	// push and the write failed as it was built again, or answered each send that it applied nothing, as in failed
	record.closeRefused()
	if refused && !unapplied && refusal.RefusesNothing() && (refusal.PushId == nil || pushId != nil && *refusal.PushId == *pushId) {
		record.Attempts = nil
	}
	queued, err := self.releaseOnline(record, offline)
	if err != nil {
		return nil, errors.Join(failure, err)
	}
	if 0 < len(record.Attempts) && !unapplied {
		// the change may now wait for as long as its statement could still land
		self.client.log.Infof("[evs]a queued change's push lost its answer; the history will show whether it landed (%s)", evsQueueLostReason(failure))
	}
	return queued, nil
}

// Why a push has no answer, in evs's own code or a word of the transport's: never a path, an id or a holder's name.
func evsQueueLostReason(err error) string {
	var refusal *EvsError
	switch {
	case errors.As(err, &refusal):
		return refusal.Error()
	case errors.Is(err, ErrEvsHolderOffline):
		return "the holder is away"
	case errors.Is(err, context.DeadlineExceeded), errors.Is(err, context.Canceled):
		return "the caller's time ran out"
	}
	return "no answer"
}

// Replaces the pending attempt only after the new exact wire requests are durable.
func (self *evsQueue) keepFileAttempt(
	record *evsQueueRecord, plan *EvsWritePlan, attempt *evsPushAttempt, writes []*EvsPathWrite,
) error {
	store, err := self.store()
	if err != nil {
		return err
	}
	if err := self.keepFileRequests(store, record, attempt); err != nil {
		return err
	}
	record.Attempts = []*evsQueueAttempt{evsQueueAttemptOf(plan, attempt, writes)}
	if err := self.keep(record); err != nil {
		return err
	}
	return self.dropOtherRequests(record.QueueId, &attempt.pushId)
}

// Removes the saved requests of a waiting change's attempts but pushId's, all with nil: a change may wait for room for
// days, and each try saves its own.
func (self *evsQueue) dropOtherRequests(queueId Id, pushId *Id) error {
	store, err := self.store()
	if err != nil {
		return err
	}
	entries, err := store.List(evsQueueSentName(queueId))
	if err != nil {
		return err
	}
	for _, entry := range entries {
		if pushId != nil && strings.HasPrefix(entry.Name, evsQueueFileAttemptName(queueId, *pushId)) {
			continue
		}
		if err := store.Remove(entry.Name); err != nil {
			return err
		}
	}
	return nil
}

// The directory holding all saved requests for one queue entry.
func evsQueueSentName(queueId Id) string {
	return evsQueueSentPrefix + queueId.String() + "/"
}

// The journal of one signed FILE attempt. Sizes let an authenticated SidecarStore stream the exact saved body.
type evsQueueFileRequests struct {
	StatementSha256 [sha256.Size]byte
	Push            *evsQueueWireFile
	PartSizes       []int64
	SealTemplate    *evsQueueWireFile
}

// The digest and exact length of a saved request body.
type evsQueueWireFile struct {
	Sha256    [sha256.Size]byte
	ByteCount int64
}

// The directory for one signed push attempt within a queue entry.
func evsQueueFileAttemptName(queueId, pushId Id) string {
	return evsQueueSentName(queueId) + pushId.String() + "/"
}

// Saves all requests and seal-only slots before a part may be posted. The seal's places are learned later.
func (self *evsQueue) keepFileRequests(store SidecarStore, record *evsQueueRecord, attempt *evsPushAttempt) error {
	prefix := evsQueueFileAttemptName(record.QueueId, attempt.pushId)
	built := attempt.built
	requests := &evsQueueFileRequests{StatementSha256: built.Statement.Sha256}
	if len(built.Parts) == 0 {
		push, err := evsQueueKeepPushRequest(store, prefix+"push-", attempt.pushRequest())
		if err != nil {
			return err
		}
		requests.Push = push
		return evsCacheWriteJson(store, prefix+"requests", requests)
	}
	template, err := evsQueueKeepPushRequest(store, prefix+"template-", &protocol.EvsPushRequest{
		Statement: built.Statement.Bytes, SlotBodies: built.SlotBodies,
	})
	if err != nil {
		return err
	}
	requests.SealTemplate = template
	for index := range built.Parts {
		body, err := evsPartRequestBody(
			built.Statement.Bytes, built.PartSource(index), attempt.partReceipts[index], attempt.partStaged[index],
		)
		if err != nil {
			return err
		}
		source, err := body.open()
		if err != nil {
			return err
		}
		err = evsQueueKeepRequest(store, evsQueuePartName(prefix, index), source, body.byteCount)
		if closeErr := source.Close(); err != nil || closeErr != nil {
			return errors.Join(err, closeErr)
		}
		requests.PartSizes = append(requests.PartSizes, body.byteCount)
	}
	if err := evsCacheWriteJson(store, prefix+"requests", requests); err != nil {
		return err
	}
	attempt.beforeSeal = func(request *protocol.EvsPushRequest) error {
		_, err := evsQueueKeepSeal(store, prefix, request)
		return err
	}
	return nil
}

// The saved part body at a zero-based index within the attempt.
func evsQueuePartName(prefix string, index int) string {
	return fmt.Sprintf("%spart-%d", prefix, index)
}

// The presence of the seal record means the holder may have received its request, even after a lost answer.
func evsQueueKeepSeal(store SidecarStore, prefix string, seal *protocol.EvsPushRequest) (*evsQueueWireFile, error) {
	wire, err := evsQueueKeepPushRequest(store, prefix+"seal-", seal)
	if err != nil {
		return nil, err
	}
	if err := evsCacheWriteJson(store, prefix+"seal", wire); err != nil {
		return nil, err
	}
	return wire, nil
}

// Saves the deterministic request bytes under their digest and returns their replay metadata.
func evsQueueKeepPushRequest(store SidecarStore, prefix string, request *protocol.EvsPushRequest) (*evsQueueWireFile, error) {
	data, err := proto.MarshalOptions{Deterministic: true}.Marshal(request)
	if err != nil {
		return nil, err
	}
	wire := &evsQueueWireFile{Sha256: sha256.Sum256(data), ByteCount: int64(len(data))}
	if err := evsQueueKeepRequest(store, wire.name(prefix), bytes.NewReader(data), wire.ByteCount); err != nil {
		return nil, err
	}
	return wire, nil
}

// Appends the request digest to the caller's storage prefix.
func (self *evsQueueWireFile) name(prefix string) string {
	return fmt.Sprintf("%s%x", prefix, self.Sha256)
}

// Reopens the saved body for each send and supplies its original content length.
func evsQueueRawFileBody(store SidecarStore, name string, byteCount int64) *evsRawBody {
	return &evsRawBody{
		byteCount: byteCount, contentType: evsHttpContentType,
		open: func() (io.ReadCloser, error) { return store.Open(name) },
	}
}

// Restores the signed statement and slots saved before the first part. Only the holder's part places are added.
func evsQueueSealTemplate(store SidecarStore, prefix string, wire *evsQueueWireFile, statement []byte) (*protocol.EvsPushRequest, error) {
	format := DefaultEvsFormatSettings()
	limit := int64(format.StatementMaxByteCount) + int64(format.SealSlotBodiesMaxByteCount) + 32
	if wire == nil || wire.ByteCount <= 0 || limit < wire.ByteCount {
		return nil, fmt.Errorf("%w: a seal template size", ErrEvsQueueInvalid)
	}
	reader, err := store.Open(wire.name(prefix + "template-"))
	if err != nil {
		return nil, err
	}
	defer reader.Close()
	data, err := io.ReadAll(io.LimitReader(reader, wire.ByteCount+1))
	if err != nil {
		return nil, err
	}
	template := &protocol.EvsPushRequest{}
	if int64(len(data)) != wire.ByteCount || sha256.Sum256(data) != wire.Sha256 ||
		proto.Unmarshal(data, template) != nil || !bytes.Equal(template.GetStatement(), statement) || len(template.GetPartPlaces()) != 0 {
		return nil, fmt.Errorf("%w: a seal template changed", ErrEvsQueueInvalid)
	}
	return template, nil
}

// These unrecorded refusals, and a push that never reached the source, prove that it did not commit this particular send:
// the change goes again as it is, where an answer that was lost waits for the history (the resolve row).
func evsQueueFileUnapplied(record *evsQueueRecord, err error) bool {
	if record.Kind != EvsQueueKindFile || len(record.Attempts) != 1 {
		return false
	}
	attempt := record.Attempts[0]
	var unsent *evsUnsentPushError
	if errors.As(err, &unsent) {
		attempt.ReplayUnapplied = true
		return true
	}
	refusal, ok := EvsErrorOf(err)
	if !ok || refusal.OutcomeUnknown || refusal.Recorded || refusal.PushId != nil && *refusal.PushId != attempt.PushId {
		return false
	}
	if !evsQueueStoreCutover(err) &&
		!(attempt.Parts && refusal.Code == protocol.EvsRefusalCode_EVS_REFUSAL_PARTS_MISSING) {
		return false
	}
	attempt.ReplayUnapplied = true
	return true
}

// Sends only an explicitly refused attempt, or one whose seal was never prepared. The caller first checks history.
func (self *evsQueue) replayFileAttempt(
	ctx context.Context, repo *EvsRepo, record *evsQueueRecord, attempt *evsQueueAttempt,
) (*protocol.EvsPushReply, error) {
	ctx, endpoint := self.client.http.withQueueEndpoint(ctx)
	source, err := self.client.queueSource(endpoint)
	if err != nil || record.Source == nil || !record.Source.sameStore(source) {
		return nil, errEvsQueueStoreChanged
	}
	store, err := self.store()
	if err != nil {
		return nil, err
	}
	prefix := evsQueueFileAttemptName(record.QueueId, attempt.PushId)
	requests, err := evsCacheReadJson[evsQueueFileRequests](store, prefix+"requests")
	if err != nil {
		return nil, err
	}
	if requests == nil {
		return nil, errEvsQueueNoReplay
	}
	seal, err := evsCacheReadJson[evsQueueWireFile](store, prefix+"seal")
	if err != nil {
		return nil, err
	}
	if !attempt.ReplayUnapplied && (!attempt.Parts || seal != nil) {
		return nil, errEvsQueueNoReplay
	}
	statement, err := self.client.verifier.VerifyStatement(ctx, attempt.Statement, repo.repoId, attempt.RefId)
	if err != nil {
		return nil, err
	}
	identity := self.client.args.Identity()
	if identity == nil || !bytes.Equal(statement.Push.GetSignerSidecarId(), identity.SidecarId[:]) ||
		!bytes.Equal(statement.Push.GetPushId(), attempt.PushId[:]) || requests.StatementSha256 != statement.Sha256 ||
		statement.Push.GetRefMode() != uint32(protocol.EvsRefMode_EVS_REF_FILE) ||
		int(statement.Push.GetPartCount()) != len(requests.PartSizes) || attempt.Parts != (len(requests.PartSizes) != 0) {
		return nil, fmt.Errorf("%w: a FILE wire journal belongs to another attempt", ErrEvsQueueInvalid)
	}
	if attempt.ReplayUnapplied {
		// Consume the refusal before retrying. A crash after another send needs a fresh proof of what happened.
		attempt.ReplayUnapplied = false
		if err := self.keep(record); err != nil {
			return nil, err
		}
	}
	if !attempt.Parts {
		if requests.Push == nil || requests.Push.ByteCount <= 0 {
			return nil, fmt.Errorf("%w: a FILE attempt has no saved request", ErrEvsQueueInvalid)
		}
		return repo.postPushBody(ctx, attempt.PushId, nil, evsQueueRawFileBody(store, requests.Push.name(prefix+"push-"), requests.Push.ByteCount), evsScopeWrite, nil)
	}
	return repo.replayFileParts(ctx, store, prefix, statement, requests, seal)
}

// Reuses the saved seal when available and resends parts if the holder reports them missing.
func (self *EvsRepo) replayFileParts(
	ctx context.Context, store SidecarStore, prefix string, statement *EvsStatement, requests *evsQueueFileRequests, seal *evsQueueWireFile,
) (*protocol.EvsPushReply, error) {
	pushId, err := IdFromBytes(statement.Push.GetPushId())
	if err != nil {
		return nil, err
	}
	for tries := 0; ; tries++ {
		if seal == nil {
			template, err := evsQueueSealTemplate(store, prefix, requests.SealTemplate, statement.Bytes)
			if err != nil {
				return nil, err
			}
			places, err := self.postPartRequests(ctx, len(requests.PartSizes), func(ctx context.Context, index int) (*protocol.EvsPlace, error) {
				byteCount := requests.PartSizes[index]
				if byteCount <= 0 {
					return nil, fmt.Errorf("%w: a saved part size", ErrEvsQueueInvalid)
				}
				return self.postPartBody(ctx, pushId, index, evsScopeWrite, evsQueueRawFileBody(store, evsQueuePartName(prefix, index), byteCount), nil)
			})
			if err != nil {
				return nil, err
			}
			template.PartPlaces = places
			seal, err = evsQueueKeepSeal(store, prefix, template)
			if err != nil {
				return nil, err
			}
		}
		if seal.ByteCount <= 0 {
			return nil, fmt.Errorf("%w: a saved seal size", ErrEvsQueueInvalid)
		}
		reply, err := self.postPushBody(ctx, pushId, nil, evsQueueRawFileBody(store, seal.name(prefix+"seal-"), seal.ByteCount), evsScopeWrite, nil)
		if !IsEvsRefusal(err, protocol.EvsRefusalCode_EVS_REFUSAL_PARTS_MISSING) || self.client.settings.PartsMissingRetryCount <= tries {
			return reply, err
		}
		seal = nil
	}
}

// Commits the request only if the source yields exactly the declared byte count.
func evsQueueKeepRequest(store SidecarStore, name string, source io.Reader, byteCount int64) error {
	writer, err := store.Create(name)
	if err != nil {
		return err
	}
	defer writer.Close()
	written, err := io.Copy(writer, io.LimitReader(source, byteCount+1))
	if err != nil {
		return err
	}
	if written != byteCount {
		return fmt.Errorf("%w: a prepared queue request changed length", ErrEvsQueueInvalid)
	}
	return writer.Commit()
}

// Removes the saved requests for every attempt of this queue entry.
func (self *evsQueue) dropFileRequests(store SidecarStore, queueId Id) error {
	entries, err := store.List(evsQueueSentName(queueId))
	if err != nil {
		return err
	}
	for _, entry := range entries {
		if err := store.Remove(entry.Name); err != nil {
			return err
		}
	}
	return nil
}
