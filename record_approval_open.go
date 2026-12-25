//go:build !ios_extension && !sidecar_http

// What the network's log carries sealed to this sidecar (§8.8's ApprovalDelivery; owner decision 447): each delivery
// that names it, opened with its own ReaderKeys, for the inbox to judge (record_approval_delivered.go).
//
//	read      from the entries this device's log client keeps, and once from the records its base's head folded, for what
//	          came while it was off. Each is opened once; one that waits for the keychain is opened at a later poll
//	keys      a ReaderKey's private half stays 30 days past its not_after (§10.5), longer than any request lives, so an
//	          answer sealed to the key before this one opens too
//	opens     the plaintext must be a Signed ApprovalDecision or ApprovalCancel that the statement's own signer signed: a
//	          sidecar cannot pass on what another answered. Anything else is dropped, and changes nothing
//	forget    an answer older than the longest request it can answer lives: a delivery review waits for its person for
//	          DeliveryReviewTimeout, longer than ApprovalRequestTimeout, and its requester may be off for most of it
//
// It uses the private halves gkm's upkeep keeps and creates, derives or keeps none. An answer is no secret of this
// device's, so nothing calls testHookSecret. Safe for concurrent use.

package sidecar

import (
	"bytes"
	"context"
	"crypto/hpke"
	"errors"
	"fmt"
	"slices"
	"sync"
	"time"

	"google.golang.org/protobuf/proto"

	"github.com/urnetwork/sidecar/protocol"
	"github.com/urnetwork/sidecar/protocol/bridge"
)

const approvalDeliveryCopiedPrefix = "approval-delivery/copied/"

// A delivery that this sidecar's keys do not open, or that holds no answer of its signer's.
var errApprovalDeliveryUnopened = errors.New("an approval delivery that holds no answer of its signer's")

// One ApprovalDelivery as the log holds it.
type configApprovalDelivery struct {
	n        uint64
	timeMs   int64
	signerId Id
	delivery *protocol.ApprovalDelivery
}

// The deliveries to requesterId past position after, in the log's order, and the position they reach: the entries this
// client keeps and, where its base folded some past after, its head's records. A head holds every entry of the log and no
// verdict, one that was refused among them, so a folded delivery is held to its signer again (foldedDeliveryStands).
// It waits for no follow and reads what the client kept (KeptState): none yet, and after, where the page a follow is
// applying dropped entries not read here for a base that is not kept. Beside an error, what was read, and after.
func (self *ConfigClient) approvalDeliveries(ctx context.Context, requesterId Id, after uint64) ([]*configApprovalDelivery, uint64, error) {
	deliveries := []*configApprovalDelivery{}
	parse := func(n uint64, timeMs int64, signed *bridge.Signed) *configApprovalDelivery {
		delivery := &protocol.ApprovalDelivery{}
		if signed.GetType() != uint32(bridge.SignedType_SIGNED_APPROVAL_DELIVERY) || proto.Unmarshal(signed.GetBody(), delivery) != nil ||
			!bytes.Equal(delivery.GetRequesterSidecarId(), requesterId.Bytes()) {
			return nil
		}
		return &configApprovalDelivery{n: n, timeMs: timeMs, signerId: recordIdOf(signed.GetSignerId()), delivery: delivery}
	}
	state, log := self.KeptState(), self.configLog.Load()
	if state == nil || log == nil {
		return nil, after, nil
	}
	base, through := state.Base(), state.Pin().GetVersion()
	entries, first := log.keptEntries(), max(after, base.GetFoldedThrough())+1
	if first <= through && (len(entries) == 0 || first < entries[0].n) {
		// in the head of the base that dropped them at the next read, once that is kept
		return nil, after, nil
	}
	for _, kept := range entries {
		if statement := kept.statement; statement != nil && after < statement.n && statement.n <= through && statement.signed != nil && kept.verdict.Accepted() {
			if delivery := parse(statement.n, statement.timeMs, statement.signed); delivery != nil {
				deliveries = append(deliveries, delivery)
			}
		}
	}
	if base == nil || base.GetFoldedThrough() <= after || self.args.Heads == nil {
		return deliveries, through, nil
	}
	head, err := self.args.Heads.ReadConfigHead(ctx, base.GetConfigVersion(), base.GetConfigHeadSha256())
	if err != nil {
		return deliveries, after, err
	}
	keptDeliveries := deliveries
	deliveries = []*configApprovalDelivery{}
	var waits error
	err = head.eachRecord(func(record *protocol.ConfigRecord) bool {
		signed := &bridge.Signed{}
		if record.GetN() <= after || base.GetFoldedThrough() < record.GetN() || record.GetKind() != bridge.AuthEntryKindStatement ||
			proto.Unmarshal(record.GetBody(), signed) != nil {
			return true
		}
		delivery := parse(record.GetN(), record.GetTimeMs(), signed)
		if delivery == nil {
			return true
		}
		if stands, err := state.foldedDeliveryStands(delivery, signed); err != nil {
			waits = err
		} else if stands {
			deliveries = append(deliveries, delivery)
		}
		return true
	})
	err = errors.Join(err, waits)
	for _, kept := range keptDeliveries {
		if base.GetFoldedThrough() < kept.n {
			deliveries = append(deliveries, kept)
		}
	}
	if err != nil {
		return deliveries, after, err
	}
	return deliveries, through, nil
}

// Whether delivery, which a head holds as signed, is its signer's statement, filed while the signer stood as far as the
// rows still tell: before its revocation, before the park it is under and before each Suspend of it in force, past any of
// which the log refused it. An error where this reader cannot tell the signer's key yet.
func (self *ConfigState) foldedDeliveryStands(delivery *configApprovalDelivery, signed *bridge.Signed) (bool, error) {
	signer, err := self.verifySigner(signed, bridge.SignedPurposeAcl, bridge.SignedType_SIGNED_APPROVAL_DELIVERY, delivery.timeMs)
	if errors.Is(err, ErrConfigSignerKeyWaits) {
		return false, err
	}
	if err != nil || signer.Kind != ConfigSignerSidecar {
		return false, nil
	}
	row := self.SidecarRow(signer.SidecarId)
	heldFrom := []uint64{row.GetRevokedAt(), row.GetParkedAt()}
	for _, suspension := range self.aclRows.GetSuspensions() {
		if bytes.Equal(suspension.GetSubject(), signer.SidecarId.Bytes()) {
			heldFrom = append(heldFrom, suspension.GetAt())
		}
	}
	return !slices.ContainsFunc(heldFrom, func(at uint64) bool { return at != 0 && at < delivery.n }), nil
}

// Where the deliveries to a sidecar are read: *ConfigClient, or a test's.
type approvalDeliverySource interface {
	approvalDeliveries(ctx context.Context, requesterId Id, after uint64) ([]*configApprovalDelivery, uint64, error)
}

var _ approvalDeliverySource = (*ConfigClient)(nil)

// One answer kept until its request has expired.
type openedApprovalAnswer struct {
	timeMs int64
	answer *ApprovalDeliveredAnswer
}

// See ApprovalDeliveries, for this sidecar.
type sidecarApprovalDeliveries struct {
	sidecarId Id
	// how long an answer is kept: the longest any request lives, since what it answers is sealed
	timeout time.Duration
	clock   Clock
	// the network's log now, nil before one is followed
	source func() approvalDeliverySource
	// this sidecar's ReaderKeys, the newest first
	keys func() ([]*approvalDeliveryKey, error)
	// where the notes of the copies filed are, nil before an identity
	secrets func() SidecarSecrets

	stateLock sync.Mutex
	// how far the log was read whole
	read uint64
	// the deliveries past it that were opened, or dropped, by position
	taken map[uint64]bool
	// in the log's order
	approvalIdAnswers map[Id][]*openedApprovalAnswer
}

// One of this sidecar's ReaderKeys, its private half read as a delivery needs it.
type approvalDeliveryKey struct {
	keySha256  []byte
	privateKey func() (hpke.PrivateKey, error)
}

var _ ApprovalDeliveries = (*sidecarApprovalDeliveries)(nil)

// The deliveries to this sidecar, nil before an identity.
func (self *Sidecar) approvalDeliveries() ApprovalDeliveries {
	identity := self.currentIdentity()
	if identity == nil {
		return nil
	}
	host := &deviceSealSidecarHost{sidecar: self, gkmSettings: self.settings.Gkm}
	return &sidecarApprovalDeliveries{
		sidecarId: identity.SidecarId,
		timeout:   max(self.settings.Mcp.ApprovalRequestTimeout, DefaultDeliveryReviewSettings().DeliveryReviewTimeout),
		clock:     self.settings.ClockOrReal(),
		source: func() approvalDeliverySource {
			follower := self.ConfigFollower()
			if follower == nil || follower.Client() == nil {
				return nil
			}
			return follower.Client()
		},
		keys: func() ([]*approvalDeliveryKey, error) {
			owned, err := host.ownReaderKeys()
			if err != nil {
				return nil, err
			}
			slices.SortStableFunc(owned, func(a *deviceSealOwnKey, b *deviceSealOwnKey) int { return b.SignedAt.Compare(a.SignedAt) })
			keys := []*approvalDeliveryKey{}
			for _, own := range owned {
				keys = append(keys, &approvalDeliveryKey{keySha256: own.KeySha256, privateKey: func() (hpke.PrivateKey, error) { return host.ownPrivateKey(own.KeySha256) }})
			}
			return keys, nil
		},
		secrets:           self.currentCoreSecrets,
		taken:             map[uint64]bool{},
		approvalIdAnswers: map[Id][]*openedApprovalAnswer{},
	}
}

// See ApprovalDeliveries.
func (self *sidecarApprovalDeliveries) DeliveredAnswers(ctx context.Context, approvalId Id) ([]*ApprovalDeliveredAnswer, error) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	err := self.readWithLock(ctx)
	answers := []*ApprovalDeliveredAnswer{}
	for _, opened := range self.approvalIdAnswers[approvalId] {
		answers = append(answers, opened.answer)
	}
	return answers, err
}

// Opens what the log carries past the last read, and forgets what has expired.
func (self *sidecarApprovalDeliveries) readWithLock(ctx context.Context) error {
	source := self.source()
	if source == nil {
		return nil
	}
	oldestMs := self.clock.Now().Add(-self.timeout).UnixMilli()
	for approvalId, opened := range self.approvalIdAnswers {
		opened = slices.DeleteFunc(opened, func(answer *openedApprovalAnswer) bool { return answer.timeMs < oldestMs })
		if len(opened) == 0 {
			delete(self.approvalIdAnswers, approvalId)
		} else {
			self.approvalIdAnswers[approvalId] = opened
		}
	}
	deliveries, through, err := source.approvalDeliveries(ctx, self.sidecarId, self.read)
	var keys []*approvalDeliveryKey
	for _, delivery := range deliveries {
		if self.taken[delivery.n] {
			continue
		}
		if delivery.timeMs < oldestMs {
			self.taken[delivery.n] = true
			continue
		}
		if keys == nil {
			owned, keysErr := self.keys()
			if keysErr != nil {
				// a locked keychain: the log is read again from here once it opens
				return errors.Join(err, keysErr)
			}
			keys = owned
		}
		approvalId, answer, openErr := openApprovalDelivery(delivery, self.sidecarId, keys)
		if openErr != nil && !errors.Is(openErr, errApprovalDeliveryUnopened) {
			return errors.Join(err, openErr)
		}
		self.taken[delivery.n] = true
		if openErr != nil {
			if _, flagErr := openDelivery(scrubFlagDeliveryInfo, delivery, self.sidecarId, keys); flagErr != nil {
				err = errors.Join(err, openErr)
			}
			// else a flag of the Team's record, which is the redaction list's (scrub_flag_deliver.go)
			continue
		}
		held := self.approvalIdAnswers[approvalId]
		if !slices.ContainsFunc(held, func(opened *openedApprovalAnswer) bool {
			return bytes.Equal(opened.answer.StoredSigned, answer.StoredSigned)
		}) {
			self.approvalIdAnswers[approvalId] = append(held, &openedApprovalAnswer{timeMs: delivery.timeMs, answer: answer})
		}
	}
	self.read = max(self.read, through)
	for n := range self.taken {
		if n <= self.read {
			delete(self.taken, n)
		}
	}
	return err
}

// The answer delivery holds for sidecarId and the approval it is on, opened by the first of keys that opens it.
// errApprovalDeliveryUnopened where none does or it holds something else; any other error is of a key that did not read.
func openApprovalDelivery(delivery *configApprovalDelivery, sidecarId Id, keys []*approvalDeliveryKey) (Id, *ApprovalDeliveredAnswer, error) {
	storedSigned, err := openDelivery(approvalDeliveryInfo, delivery, sidecarId, keys)
	if err != nil {
		return Id{}, nil, err
	}
	signed := &bridge.Signed{}
	if proto.Unmarshal(storedSigned, signed) != nil || !bytes.Equal(signed.GetSignerId(), delivery.signerId.Bytes()) {
		return Id{}, nil, fmt.Errorf("%w: another signer's", errApprovalDeliveryUnopened)
	}
	kind := RecordKindApprovalDecision
	switch bridge.SignedType(signed.GetType()) {
	case bridge.SignedType_SIGNED_APPROVAL_DECISION:
	case bridge.SignedType_SIGNED_APPROVAL_CANCEL:
		kind = RecordKindApprovalCancel
	default:
		return Id{}, nil, fmt.Errorf("%w: type %#x", errApprovalDeliveryUnopened, signed.GetType())
	}
	approvalId, ok := recordAnswerApprovalIdOf(kind, storedSigned)
	if !ok {
		return Id{}, nil, fmt.Errorf("%w: its body", errApprovalDeliveryUnopened)
	}
	return approvalId, &ApprovalDeliveredAnswer{StoredSigned: storedSigned, Cancel: kind == RecordKindApprovalCancel}, nil
}

// The text that delivery holds for sidecarId, sealed under info, opened by the first of keys that opens it.
// errApprovalDeliveryUnopened where none does; any other error is of a key that did not read.
func openDelivery(info string, delivery *configApprovalDelivery, sidecarId Id, keys []*approvalDeliveryKey) ([]byte, error) {
	sealed := delivery.delivery.GetSealed()
	if !DefaultAclApprovalDeliverySettings().SealedByteCountFits(len(sealed)) {
		return nil, fmt.Errorf("%w: %d bytes sealed", errApprovalDeliveryUnopened, len(sealed))
	}
	var padded []byte
	for _, key := range keys {
		privateKey, err := key.privateKey()
		if errors.Is(err, ErrSidecarStoreAbsent) {
			// upkeep erased it since the list was read
			continue
		}
		if err != nil {
			return nil, err
		}
		recipient, err := hpke.NewRecipient(sealed[:gkmXWingEncapsulationByteCount], privateKey, hpke.HKDFSHA256(), hpke.AES128GCM(), []byte(info))
		if err != nil {
			continue
		}
		aad := approvalDeliveryAad(delivery.delivery.GetHeader(), delivery.signerId, sidecarId, key.keySha256)
		if padded, err = recipient.Open(aad, sealed[gkmXWingEncapsulationByteCount:]); err == nil {
			break
		}
	}
	end := bytes.LastIndexByte(padded, approvalDeliveryPadByte)
	if end < 0 || slices.ContainsFunc(padded[end+1:], func(b byte) bool { return b != 0 }) {
		return nil, errApprovalDeliveryUnopened
	}
	return bytes.Clone(padded[:end]), nil
}

// See ApprovalDeliveries.
func (self *sidecarApprovalDeliveries) Copied(approvalId Id, answer *ApprovalDeliveredAnswer) bool {
	secrets := self.secrets()
	return secrets != nil && readApprovalDeliveryNote(secrets, approvalDeliveryNoteName(approvalDeliveryCopiedPrefix, approvalId, answer.StoredSigned)) != nil
}

// See ApprovalDeliveries.
func (self *sidecarApprovalDeliveries) NoteCopied(approvalId Id, answer *ApprovalDeliveredAnswer, notAfterMs int64) error {
	secrets := self.secrets()
	if secrets == nil {
		return ErrSidecarNoIdentity
	}
	if err := pruneApprovalDeliveryNotes(secrets, approvalDeliveryCopiedPrefix, self.clock.Now().UnixMilli()); err != nil {
		return err
	}
	name := approvalDeliveryNoteName(approvalDeliveryCopiedPrefix, approvalId, answer.StoredSigned)
	return writeApprovalDeliveryNote(secrets, name, &approvalDeliveryNote{notAfterMs: notAfterMs, done: true})
}
