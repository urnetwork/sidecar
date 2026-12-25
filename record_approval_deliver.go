//go:build !ios_extension && !sidecar_http

// §16.8's return of an answer to a requester that reads no log it is in (owner decision 447; R-MCP-7, R-MCP-9,
// D-MCP-12): a denial, a cancel, and an approval that activates no grant, answered in the team record, which a member's
// device does not read, or in the vault of the person a tagged sidecar works for, which it does not read either.
//
//	seal      the approver's device files ApprovalDelivery (acl_statement_delivery.go) once its answer is in its log:
//	          the answer's Signed as filed, padded, HPKE-XWing to the requester's current ReaderKey, which gkm serves and
//	          the requester's identity key signs. The aad binds the statement's network, nonce, signer and requester and
//	          the key, so a sealed answer copied into another statement opens to nothing
//	left out  an answer its requester reads in the log it is in, one on this device's own request, an approval of a grant
//	          its approvers' devices activate, which carries it (acl_grant_deliver.go), and one whose request expired
//	in line   a person's call waits for the delivery no longer than ApprovalDeliverTimeout: the answer is in the log
//	          already, and the rounds below file what gkm or api did not take
//	again     approvalDeliveryWatch: a requester that has no ReaderKey yet, gkm or api away, a day's statements used up,
//	          this device suspended, its log held or its store locked, or a stop before the filing leaves the answer
//	          owed. This device files it again after ApprovalActivateRetryWait, doubled each time up to
//	          ApprovalActivateRetryLimit, until the request expires. A note beside each answer keeps it from being filed
//	          twice: written before its post, marked once it landed
//
// scrub_flag_deliver.go files the flags of a Team's record as such deliveries too (DESIGN-COMPUTE §37.21), under an info of
// their own.
//
// It authorizes nothing: what the requester does with one is record_approval_delivered.go's. A person's answer stands
// whether or not it is delivered, so a failure here is logged and never theirs. The seal takes a public key, and nothing
// here creates, derives or unwraps one. Safe for concurrent use.

package sidecar

import (
	"bytes"
	"context"
	"crypto/hpke"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"slices"
	"sync"
	"time"

	"google.golang.org/protobuf/proto"

	"github.com/urnetwork/sidecar/protocol"
	"github.com/urnetwork/sidecar/protocol/bridge"
)

const (
	// The info of ApprovalDelivery.sealed's HPKE.
	approvalDeliveryInfo = "urnetwork-sidecar-v1/approval-delivery"
	// What ends the answer in its padded plaintext, zeros after it.
	approvalDeliveryPadByte = 0x80
	// The notes of the answers this device filed deliveries of, and of those it took copies of, in the core's secrets.
	approvalDeliveryFiledPrefix = "approval-delivery/filed/"
)

var (
	// gkm serves no ReaderKey of the requester that its identity key signs and that is current.
	errApprovalDeliveryKey = errors.New("the requester has no current reader key")
	// The delivery is signed and kept, and its post has not landed.
	errApprovalDeliveryPending = errors.New("the approval delivery waits for its post")
)

// Where an approver's device reads the key it seals an answer to. A test's, or the sidecar's own.
type approvalDeliveryKeys interface {
	// requesterId's current ReaderKey, checked under its identity key. logId is the log the answer is in.
	requesterKey(ctx context.Context, logId Id, requesterId Id) (*GkmReaderKey, error)
}

// gkm's, through a client of this device's.
type approvalDeliveryGkmKeys struct {
	sidecar *Sidecar
}

// See approvalDeliveryKeys.
func (self *approvalDeliveryGkmKeys) requesterKey(ctx context.Context, logId Id, requesterId Id) (*GkmReaderKey, error) {
	host := &deviceSealSidecarHost{sidecar: self.sidecar, gkmSettings: self.sidecar.settings.Gkm}
	identityKey, err := host.identityKey(requesterId)
	if err != nil || len(identityKey) == 0 {
		return nil, fmt.Errorf("%w: no identity key: %v", errApprovalDeliveryKey, err)
	}
	served, err := host.servedReaderKeys(ctx, logId, []Id{requesterId})
	if err != nil {
		return nil, fmt.Errorf("%w: %w", errApprovalDeliveryKey, err)
	}
	if len(served) != 1 || served[0] == nil || len(served[0].GetBody()) == 0 {
		return nil, errApprovalDeliveryKey
	}
	key, err := CheckGkmReaderKey(served[0], requesterId, identityKey, clockOrReal(self.sidecar.clock).Now().UnixMilli())
	if err != nil {
		return nil, fmt.Errorf("%w: %w", errApprovalDeliveryKey, err)
	}
	return key, nil
}

// What a sealed answer is bound to.
func approvalDeliveryAad(header *bridge.StatementHeader, signerId Id, requesterId Id, keySha256 []byte) []byte {
	aad := binary.BigEndian.AppendUint32(nil, uint32(bridge.SignedType_SIGNED_APPROVAL_DELIVERY))
	aad = append(aad, header.GetNetworkId()...)
	aad = append(aad, header.GetNonce()...)
	aad = append(aad, signerId.Bytes()...)
	aad = append(aad, requesterId.Bytes()...)
	return append(aad, keySha256...)
}

// ApprovalDelivery.sealed of an answer, its Signed as stored, in the statement of header by signerId for requesterId.
func sealApprovalDelivery(settings *AclApprovalDeliverySettings, header *bridge.StatementHeader, signerId Id, requesterId Id, key *GkmReaderKey, storedSigned []byte) ([]byte, error) {
	return sealDelivery(settings, approvalDeliveryInfo, header, signerId, requesterId, key, storedSigned)
}

// ApprovalDelivery.sealed of any text one device has for another: info, HPKE's, says what the text is, so one sealed as
// one thing never opens as another.
func sealDelivery(settings *AclApprovalDeliverySettings, info string, header *bridge.StatementHeader, signerId Id, requesterId Id, key *GkmReaderKey, text []byte) ([]byte, error) {
	padded := append(bytes.Clone(text), approvalDeliveryPadByte)
	if over := len(padded) % settings.SealedPadByteCount; over != 0 {
		padded = append(padded, make([]byte, settings.SealedPadByteCount-over)...)
	}
	encapsulation, sender, err := hpke.NewSender(key.PublicKey, hpke.HKDFSHA256(), hpke.AES128GCM(), []byte(info))
	if err != nil {
		return nil, fmt.Errorf("approval delivery: hpke setup: %w", err)
	}
	ciphertext, err := sender.Seal(approvalDeliveryAad(header, signerId, requesterId, key.KeySha256), padded)
	if err != nil {
		return nil, fmt.Errorf("approval delivery: hpke seal: %w", err)
	}
	sealed := append(encapsulation, ciphertext...)
	if !settings.SealedByteCountFits(len(sealed)) {
		return nil, fmt.Errorf("approval delivery: a sealed answer of %d bytes, past %d", len(sealed), settings.SealedMaxByteCount)
	}
	return sealed, nil
}

// One answer this device signed, in the logs it reads.
type approvalOwnAnswer struct {
	request      *StoredApprovalRequest
	storedSigned []byte
	// every log it is in
	logIds []Id
}

// Whether the answer approves, false for a denial and a cancel.
func (self *approvalOwnAnswer) approves() bool {
	decision, err := ParseStoredApprovalDecision(self.storedSigned)
	return err == nil && protocol.ApprovalVerdict(decision.Decision.GetDecision()) == protocol.ApprovalVerdict_APPROVAL_VERDICT_APPROVE
}

// What an ApproverLog may also do: name the answers one device signed, so that one whose delivery failed is filed again.
type approverOwnAnswers interface {
	// The request of approvalId in logId that storedSigned, an answer of this device's, answers, the first under the id
	// where none is that one, nil for none.
	storedRequest(logId Id, approvalId Id, storedSigned []byte) *StoredApprovalRequest
	// Each answer signerId signed on a request that has not expired, once, as this device last read the logs.
	answersOf(signerId Id) ([]*approvalOwnAnswer, error)
}

var _ approverOwnAnswers = (*RecordApprovals)(nil)

// See approverOwnAnswers.
func (self *RecordApprovals) storedRequest(logId Id, approvalId Id, storedSigned []byte) *StoredApprovalRequest {
	kind := RecordKindApprovalDecision
	if _, err := ParseStoredApprovalDecision(storedSigned); err != nil {
		kind = RecordKindApprovalCancel
	}
	entry, _, ok := self.answeredRequestEntry(logId, approvalId, kind, storedSigned)
	if !ok {
		entry, _, ok = self.requestEntry(logId, approvalId)
	}
	if !ok {
		return nil
	}
	request, err := ParseStoredApprovalRequest(entry.Body)
	if err != nil {
		return nil
	}
	return request
}

// See approverOwnAnswers.
func (self *RecordApprovals) answersOf(signerId Id) ([]*approvalOwnAnswer, error) {
	logIds, err := self.approvalLogs()
	if err != nil {
		return nil, err
	}
	nowMs := self.writer.clock.Now().UnixMilli()
	answers := []*approvalOwnAnswer{}
	for _, logId := range logIds {
		entries, _ := self.reader.EntriesOfKinds(logId, 0, RecordKindApprovalDecision, RecordKindApprovalCancel)
		for _, entry := range entries {
			approvalId, ok := recordAnswerApprovalId(entry)
			if !ok || !approvalSignedBy(entry.Body, signerId) {
				continue
			}
			if i := slices.IndexFunc(answers, func(answer *approvalOwnAnswer) bool { return bytes.Equal(answer.storedSigned, entry.Body) }); 0 <= i {
				answers[i].logIds = append(answers[i].logIds, logId)
				continue
			}
			request := self.storedRequest(logId, approvalId, entry.Body)
			if request == nil || request.Request.GetNotAfterMillis() <= nowMs {
				continue
			}
			answers = append(answers, &approvalOwnAnswer{request: request, storedSigned: bytes.Clone(entry.Body), logIds: []Id{logId}})
		}
	}
	return answers, nil
}

// Whether an answer's Signed names signerId, its signature unchecked.
func approvalSignedBy(storedSigned []byte, signerId Id) bool {
	signed := &bridge.Signed{}
	return proto.Unmarshal(storedSigned, signed) == nil && bytes.Equal(signed.GetSignerId(), signerId.Bytes())
}

// Whether answer's requester is another sidecar that finds it in none of its logs, and nothing else brings it there (the
// file header's left out row).
func (self *ApprovalApprover) owesDelivery(authority SidecarAuthority, identity *SidecarIdentity, answer *approvalOwnAnswer) bool {
	request := answer.request
	requesterId := recordIdOf(request.Request.GetRequesterSidecarId())
	requester := authority.Admission(requesterId)
	if requesterId == identity.SidecarId || requester == nil || requester.Row.GetRevokedAt() != 0 || len(answer.logIds) == 0 ||
		request.Request.GetNotAfterMillis() <= self.sidecar.clock.Now().UnixMilli() {
		return false
	}
	if log, ok := self.log.(approverApprovals); ok {
		if slices.ContainsFunc(answer.logIds, func(logId Id) bool { return log.reads(logId, requesterId) }) {
			return false
		}
	} else if !approvalDepositOnly(authority, requesterId, requester) {
		return false
	}
	return !answer.approves() || self.activatedAsk(authority, answer.logIds[0], request) == nil
}

// Files answer's delivery where its requester is owed one and this device has not filed it: nil once it landed, or where
// none is owed. errApprovalDeliveryPending while its post waits, and any other error where it is to be filed again.
func (self *ApprovalApprover) deliver(ctx context.Context, authority SidecarAuthority, answer *approvalOwnAnswer) error {
	identity := self.sidecar.currentIdentity()
	if identity == nil || !self.owesDelivery(authority, identity, answer) {
		return nil
	}
	return self.sidecar.fileDelivery(ctx, self.deliveryKeys, &sealedDelivery{
		requesterId: recordIdOf(answer.request.Request.GetRequesterSidecarId()),
		logId:       answer.logIds[0],
		info:        approvalDeliveryInfo,
		text:        answer.storedSigned,
		notePrefix:  approvalDeliveryFiledPrefix,
		noteName:    approvalDeliveryNoteName(approvalDeliveryFiledPrefix, answer.request.ApprovalId(), answer.storedSigned),
		notAfterMs:  answer.request.Request.GetNotAfterMillis(),
	})
}

// One text this device has for another, to file sealed as an ApprovalDelivery.
type sealedDelivery struct {
	requesterId Id
	// a log whose gkm serves the requester's ReaderKey
	logId Id
	info  string
	text  []byte
	// the note that keeps the text from being filed twice, until notAfterMs, and the prefix whose past notes go
	notePrefix string
	noteName   string
	notAfterMs int64
}

// Files delivery where no note says that it was filed: nil once it landed. errApprovalDeliveryPending while its post
// waits, and any other error where it is to be filed again. keys nil takes gkm's.
func (self *Sidecar) fileDelivery(ctx context.Context, keys approvalDeliveryKeys, delivery *sealedDelivery) error {
	identity, secrets := self.currentIdentity(), self.currentCoreSecrets()
	if identity == nil || secrets == nil {
		return ErrSidecarNoIdentity
	}
	// one filing at a time: an answer's own, and a round's, would each find no note of the other. Nobody waits for one
	// that hangs on the network: the watch comes back to what is left here
	if !self.approvalDeliveryLock.TryLock() {
		return errApprovalDeliveryPending
	}
	defer self.approvalDeliveryLock.Unlock()
	if note := readApprovalDeliveryNote(secrets, delivery.noteName); note != nil {
		if note.done {
			return nil
		}
		if self.statementApplied(note.statementId) {
			note.done = true
			return writeApprovalDeliveryNote(secrets, delivery.noteName, note)
		}
		if pending, err := self.statementPending(note.statementId); err != nil || pending {
			return errors.Join(errApprovalDeliveryPending, err)
		}
		// refused, or landed where this device has not read it: a second one changes nothing for its requester
	}
	if keys == nil {
		keys = &approvalDeliveryGkmKeys{sidecar: self}
	}
	key, err := keys.requesterKey(ctx, delivery.logId, delivery.requesterId)
	if err != nil {
		return err
	}
	act, err := self.newAct(SidecarActUnconfirmed)
	if err != nil {
		return err
	}
	message := &protocol.ApprovalDelivery{RequesterSidecarId: delivery.requesterId.Bytes()}
	err = act.AddSealed(bridge.SignedType_SIGNED_APPROVAL_DELIVERY, message, func(header *bridge.StatementHeader, statement proto.Message) error {
		sealed, err := sealDelivery(DefaultAclApprovalDeliverySettings(), delivery.info, header, identity.SidecarId, delivery.requesterId, key, delivery.text)
		if err != nil {
			return err
		}
		statement.(*protocol.ApprovalDelivery).Sealed = sealed
		return nil
	})
	if err != nil {
		return err
	}
	held, err := act.Hold(ctx, nil)
	if err != nil {
		return err
	}
	statementId, err := StatementId(held.Signed()[0])
	if err != nil {
		return err
	}
	note := &approvalDeliveryNote{notAfterMs: delivery.notAfterMs, statementId: statementId}
	if err := pruneApprovalDeliveryNotes(secrets, delivery.notePrefix, self.clock.Now().UnixMilli()); err != nil {
		return err
	}
	if err := writeApprovalDeliveryNote(secrets, delivery.noteName, note); err != nil {
		return err
	}
	if _, err := held.File(ctx); errors.Is(err, ErrSidecarActPending) {
		return errors.Join(errApprovalDeliveryPending, err)
	} else if err != nil {
		return err
	}
	note.done = true
	return writeApprovalDeliveryNote(secrets, delivery.noteName, note)
}

// Delivers the answer this device just filed as ref, which the watch files again where this fails or takes longer than
// ApprovalDeliverTimeout. Nothing for one that waits in the spool, which no log holds yet.
func (self *ApprovalApprover) deliverFiled(ctx context.Context, authority SidecarAuthority, ref *RecordEntryRef, request *StoredApprovalRequest, storedSigned []byte) {
	if ref == nil || ref.Spooled || request == nil {
		return
	}
	answer := &approvalOwnAnswer{request: request, storedSigned: storedSigned, logIds: []Id{ref.LogId}}
	ctx, cancel := clockContextUntil(ctx, self.sidecar.clock.After(self.sidecar.settings.Mcp.ApprovalDeliverTimeout))
	defer cancel()
	if err := self.deliver(ctx, authority, answer); err != nil && !errors.Is(err, errApprovalDeliveryPending) {
		self.sidecar.log.Warningf("[approval]the answer on approval %s is not delivered yet: %s", request.ApprovalId(), err)
	}
}

// deliverFiled for a cancel, whose request its log holds.
func (self *ApprovalApprover) deliverCancel(ctx context.Context, authority SidecarAuthority, ref *RecordEntryRef, approvalId Id, storedSigned []byte) {
	if log, ok := self.log.(approverOwnAnswers); ok && ref != nil && !ref.Spooled {
		self.deliverFiled(ctx, authority, ref, log.storedRequest(ref.LogId, approvalId, storedSigned), storedSigned)
	}
}

// Whether the statement took effect in the state this device last verified, as far back as its applied ids go.
func (self *Sidecar) statementApplied(statementId [sha256.Size]byte) bool {
	follower := self.ConfigFollower()
	if follower == nil || follower.Client() == nil {
		return false
	}
	state := follower.Client().State()
	return state != nil && state.ringHolds(state.Pin().GetVersion()+1, statementId)
}

// Whether the statement is signed here and has not landed yet.
func (self *Sidecar) statementPending(statementId [sha256.Size]byte) (bool, error) {
	pendings, err := self.pendingStatements()
	if err != nil {
		return false, err
	}
	for _, pending := range pendings {
		if id, err := StatementId(pending.signed); err == nil && id == statementId {
			return true, nil
		}
	}
	return false, nil
}

// What a device keeps of one answer it delivered, or took a copy of, until its request expires.
type approvalDeliveryNote struct {
	notAfterMs int64
	// the statement this device filed last, zero for a copy
	statementId [sha256.Size]byte
	done        bool
}

const approvalDeliveryNoteByteCount = 8 + sha256.Size + 1

// The note's name of one answer: its approval, and the first 16 bytes of its SHA-256, since several answer one request.
func approvalDeliveryNoteName(prefix string, approvalId Id, storedSigned []byte) string {
	digest := sha256.Sum256(storedSigned)
	return prefix + hex.EncodeToString(approvalId.Bytes()) + "/" + hex.EncodeToString(digest[:16])
}

// The note under name, nil for none that reads.
func readApprovalDeliveryNote(secrets SidecarSecrets, name string) *approvalDeliveryNote {
	encoded, err := secrets.Get(name)
	if err != nil || len(encoded) != approvalDeliveryNoteByteCount {
		return nil
	}
	note := &approvalDeliveryNote{notAfterMs: int64(binary.BigEndian.Uint64(encoded)), done: encoded[approvalDeliveryNoteByteCount-1] != 0}
	copy(note.statementId[:], encoded[8:])
	return note
}

// Keeps note under name: its deadline, its statement's id and whether it is done.
func writeApprovalDeliveryNote(secrets SidecarSecrets, name string, note *approvalDeliveryNote) error {
	encoded := binary.BigEndian.AppendUint64(make([]byte, 0, approvalDeliveryNoteByteCount), uint64(note.notAfterMs))
	encoded = append(encoded, note.statementId[:]...)
	done := byte(0)
	if note.done {
		done = 1
	}
	return secrets.Put(name, append(encoded, done))
}

// Takes away the notes under prefix whose requests expired by nowMs, and any that does not read.
func pruneApprovalDeliveryNotes(secrets SidecarSecrets, prefix string, nowMs int64) error {
	names, err := secrets.List(prefix)
	if err != nil {
		return err
	}
	for _, name := range names {
		if note := readApprovalDeliveryNote(secrets, name); note == nil || note.notAfterMs <= nowMs {
			if err := secrets.Delete(name); err != nil {
				return err
			}
		}
	}
	return nil
}

// Files again what this device still owes (the file header's again row). One per record; safe for concurrent use.
type approvalDeliveryWatch struct {
	sidecar  *Sidecar
	reader   *RecordReader
	approver func() (*ApprovalApprover, error)
	retry    sidecarRetryLoop

	stateLock sync.Mutex
	// how far each log was read
	logIdRead map[Id]int
	// the wait before the next filing, zero while nothing is owed
	wait time.Duration
	// ends that wait, nil while there is none
	stopWake func() bool
}

// The watch of sidecar's approvals that wait to be delivered, before its first look.
func newApprovalDeliveryWatch(sidecar *Sidecar, reader *RecordReader, approver func() (*ApprovalApprover, error)) *approvalDeliveryWatch {
	return &approvalDeliveryWatch{sidecar: sidecar, reader: reader, approver: approver, logIdRead: map[Id]int{}}
}

// Watches this record's logs for the answers of sidecar's that a requester is owed, from now for the record's life; a
// second call changes nothing.
func (self *SidecarRecord) watchApprovalDeliveries(sidecar *Sidecar) {
	watch := func() *approvalDeliveryWatch {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		if self.delivering != nil {
			return nil
		}
		watch := newApprovalDeliveryWatch(sidecar, self.reader, sidecar.ApprovalApprover)
		self.delivering = watch
		return watch
	}()
	if watch != nil {
		self.reader.addSyncHook(func(ctx context.Context, logId Id) { watch.read(logId) })
	}
}

// Has a round run where a sync brought an answer this device signed.
func (self *approvalDeliveryWatch) read(logId Id) {
	identity := self.sidecar.currentIdentity()
	if identity == nil {
		return
	}
	gained := func() bool {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		entries, read := self.reader.EntriesOfKinds(logId, self.logIdRead[logId], RecordKindApprovalDecision, RecordKindApprovalCancel)
		self.logIdRead[logId] = read
		return slices.ContainsFunc(entries, func(entry *RecordReadEntry) bool {
			return entry.Body != nil && approvalSignedBy(entry.Body, identity.SidecarId)
		})
	}()
	if gained {
		self.start()
	}
}

// Has a round run, a poll interval from now.
func (self *approvalDeliveryWatch) start() {
	self.retry.start(self.sidecar, self.sidecar.settings.Mcp.ApprovalPollInterval, self.round)
}

// One round: files each delivery that is owed, and has the next run after the wait where one still is.
func (self *approvalDeliveryWatch) round(ctx context.Context) (bool, error) {
	approver, err := self.approver()
	if err != nil {
		// no record to read, as while the store is locked, says nothing of what is owed
		self.again(!errors.Is(err, ErrSidecarNoIdentity))
		return false, nil
	}
	authority, identity, _, err := approver.standing()
	if errors.Is(err, ErrSidecarActNoAuthority) {
		// a start that has not verified the authorization log yet
		return true, nil
	}
	if authority == nil {
		// a held log names no identity either (standing)
		identity = self.sidecar.currentIdentity()
	}
	log, ok := approver.log.(approverOwnAnswers)
	if identity == nil || !ok {
		return false, nil
	}
	answers, answersErr := log.answersOf(identity.SidecarId)
	if err != nil || answersErr != nil {
		// a suspension or a consent that is missing now may end, as a hold does with an update or the network's next
		// base, and a log that does not read now may later, while the requester still waits
		self.again(answersErr != nil || slices.ContainsFunc(answers, func(answer *approvalOwnAnswer) bool {
			return authority == nil || approver.owesDelivery(authority, identity, answer)
		}))
		return false, nil
	}
	owed := false
	for _, answer := range answers {
		if err := approver.deliver(ctx, authority, answer); err != nil {
			owed = true
			if !errors.Is(err, errApprovalDeliveryPending) {
				self.sidecar.log.Warningf("[approval]the answer on approval %s is not delivered yet: %s", answer.request.ApprovalId(), err)
			}
		}
	}
	self.again(owed)
	return false, nil
}

// Has a round run once the wait is over, twice as long as the one before, where something is owed.
func (self *approvalDeliveryWatch) again(owed bool) {
	settings := self.sidecar.settings.Mcp
	stopBefore := func() func() bool {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		stopBefore := self.stopWake
		self.stopWake = nil
		if !owed {
			self.wait = 0
			return stopBefore
		}
		self.wait = max(settings.ApprovalActivateRetryWait, min(2*self.wait, settings.ApprovalActivateRetryLimit))
		self.stopWake = ClockAfterFuncAt(self.sidecar.clock, self.sidecar.clock.Now().Add(self.wait), self.start)
		return stopBefore
	}()
	if stopBefore != nil {
		stopBefore()
	}
}
