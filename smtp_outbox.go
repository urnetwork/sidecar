//go:build !sidecar_http && !ios_extension

// The outbox on a prover host (D-SMTP-18, D-SMTP-20, R-SMTP-6, I-8, I-11; SMTP-M9-09): internet mail waits at
// o/<h>/<effect_key>, signed by its composer's identity key (§15.7, plan-SMTP-wire-gaps#4), until one of the member's
// consented prover hosts, the composer first, sends it through SmtpSender. A phone, a page and a computer all take
// this path, so one runner serves them.
//
//	take      only a consented device of the mailbox's member that proves takes an entry (§8.5, owner decision
//	          126); an agent sidecar holding a wrap, or a device whose consent is not given, takes none
//	verify    each entry's Signed is SIGNED_SMTP_OUTBOX under purpose smtp-outbox, by the identity key of an
//	          admitted device of the member, over a SmtpOutboxEntry naming this entry's effect key and its
//	          message's SHA-256; anything else is skipped, never sent, and counted as refused
//	pick      the device that composed a message sends it, since it is awake and every device proves (owner decision
//	          1214); for an entry of a device that records no p/, the rendezvous hash of the effect key over the
//	          member's consented hosts in p/ picks one (plan-SMTP-small-readings#10), so two hosts rarely collide.
//	          Another takes over only once the picked one has shown no progress in or/ for OutboxTakeoverTimeout, or
//	          none at all that long after the entry's creation. Two that send at once cannot both give the message to
//	          an MX whole (smtp_sender.go's once row)
//	cap       a domain past the sending host's DATA cap is left, as deferred with its bytes, to a consented host whose
//	          recorded DATA cap fits, which takes it over by the same hash among the hosts that fit, and nothing tells
//	          the person of it; too_large, with its DSN, stands only when none fits (§14.5): none did as the send found
//	          it, none records such a cap any more, or none sent it by the message's give-up time (§14.4's 5 days),
//	          when the ordinary pick takes the entry again to end it. The message's other domains do not wait that long
//	          for a host that is away: once they are due and those hosts have let their time pass, one whose cap does
//	          not fit sends them, and leaves the domain as it stands (takesBeside)
//	end       an entry past its send_before_ms is never sent: an automatic unsubscribe reply waits 7 days for a host,
//	          then its decision fails and removes it (D-BW-9), which a device back after them would else race
//	hold      a SmtpStatus hint on topic mail holds the whole queue until its retry_after_ms (SmtpStatusHold). A hold
//	          outlasts no message's give-up time (§14.4: held mail still ends at 5 days): once a RetryFirstTimeout a
//	          held pass ends each entry past it with its DSN, nothing dialed, and removes what has ended
//	remove    o/ goes once every domain's outcome is an end and the approval's retry window, its not_after, has
//	          passed (§15.7, D-MCP-11); or/ stays its 30 days
//	holder    on Community, where another device holds the member's store (D-SMTP-24; owner decision 816), the mailbox is
//	          an SmtpHolderMailbox: a host starts an entry, or takes one over, only once its queued or/ record has
//	          committed at the holder, the send's first write made there over the record the holder has, never judged
//	          from the cache, which cannot show another host's progress while the holder is away. While the holder is
//	          away the host reads only the entries its own write queue holds and sends those it signed itself, its or/
//	          writes queued (a desktop sending its own mail); any other entry, a phone's, waits for the holder
//	grace     while a chosen downgrade's or a lapse's grace holds the member's hosted mail repos read-only (Waits;
//	          mail_grace.go), the outbox takes no writes, so a pass sends, writes and removes nothing, every entry
//	          waiting for the repos to move or the network to pay (D-SMTP-24, D-MAIL-20, D-MAIL-21)
//
// The TL4 domains an entry names pass only from an entry whose signature verified, for that message alone
// (plan-SMTP-small-readings#11): the runner hands them to Send as the message's own, and never keeps them. The
// message's SendId is the send its Message-ID names (MailOutboxSendIdOf; QD-1122), so the mail_send events this
// host's Send raises name the send the composing device answered, as or/'s send_id does.
//
// Nothing here logs an address, a domain or a byte of a message (I-13). Safe for concurrent use; RunOnce passes do
// not overlap.
//
// Off the sidecar_http leg, whose Worker sends no mail (§18.10).

package sidecar

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"maps"
	"slices"
	"sync"
	"time"

	"google.golang.org/protobuf/proto"

	"github.com/urnetwork/sidecar/protocol"
	"github.com/urnetwork/sidecar/protocol/bridge"
)

// The purpose SIGNED_SMTP_OUTBOX signs under (plan-SMTP-wire-gaps#4). identity_sign.go names it as a literal on
// legs this file is off.
const SmtpOutboxPurpose = "smtp-outbox"

var (
	// An o/ entry this runner will not send: its Signed is not an admitted member device's over this entry.
	ErrSmtpOutboxEntryRefused = errors.New("smtp outbox entry refused")
)

// The host the rendezvous hash of effectKey picks among records' sidecars: the greatest SHA-256 of effectKey and
// the sidecar's id, and false for none.
func smtpRendezvousHost(effectKey []byte, records map[Id]*SmtpProverRecord) (Id, bool) {
	var picked Id
	var pickedScore []byte
	found := false
	for sidecarId := range records {
		score := sha256.Sum256(append(bytes.Clone(effectKey), sidecarId.Bytes()...))
		if !found || 0 < bytes.Compare(score[:], pickedScore) {
			picked, pickedScore, found = sidecarId, score[:], true
		}
	}
	return picked, found
}

// What one o/ entry gives once its signature verifies.
type SmtpOutboxMessage struct {
	Message *SmtpOutboundMessage
	// The composing device, which signed the entry.
	SignerId Id
	// Exactly the authenticated SmtpOutboxEntry, including fields a newer writer may have added.
	signedBody []byte
}

// Verifies one o/ entry: its Signed is SIGNED_SMTP_OUTBOX by signerKey's sidecar, over a SmtpOutboxEntry naming
// file's effect key and its message's SHA-256. memberDeviceKey answers the identity key of an admitted device of
// the mailbox's member, nil for any other sidecar. Everything refused is ErrSmtpOutboxEntryRefused, and a message
// that could not be read is the reader's error. The message's SendId is the send its Message-ID names, the zero Id
// where it names none of MailOutboxMessageId's form, and the message comes whole, as Message: a caller that sends
// it reads it at offsets instead (verifySmtpOutboxEntry).
func VerifySmtpOutboxEntry(file *SmtpOutboxFile, memberDeviceKey func(sidecarId Id) []byte) (*SmtpOutboxMessage, error) {
	verified, err := verifySmtpOutboxEntry(file, memberDeviceKey)
	if err != nil {
		return nil, err
	}
	message, err := file.MessageBytes()
	if err != nil {
		return nil, err
	}
	verified.Message.Message, verified.Message.Source = message, nil
	return verified, nil
}

// VerifySmtpOutboxEntry with the message read at offsets and never held whole (R-EVS-14, owner decision 815): its
// hash taken a chunk at a time, and the verified message's Source file's Message itself, which the caller keeps
// open until it is done with the message.
func verifySmtpOutboxEntry(file *SmtpOutboxFile, memberDeviceKey func(sidecarId Id) []byte) (*SmtpOutboxMessage, error) {
	if file == nil || file.Message == nil || memberDeviceKey == nil {
		return nil, ErrSmtpOutboxEntryRefused
	}
	signed := &bridge.Signed{}
	if err := proto.Unmarshal(file.Signed, signed); err != nil {
		return nil, ErrSmtpOutboxEntryRefused
	}
	signerId, err := IdFromBytes(signed.GetSignerId())
	if err != nil {
		return nil, ErrSmtpOutboxEntryRefused
	}
	key := memberDeviceKey(signerId)
	if len(key) != bridge.SigningPublicKeyByteCount {
		return nil, ErrSmtpOutboxEntryRefused
	}
	if err := bridge.VerifySigned(signed, SmtpOutboxPurpose, bridge.SignedType_SIGNED_SMTP_OUTBOX, bridge.SignedKeyAlgSigning, key); err != nil {
		return nil, ErrSmtpOutboxEntryRefused
	}
	entry := &protocol.SmtpOutboxEntry{}
	if err := proto.Unmarshal(signed.GetBody(), entry); err != nil {
		return nil, ErrSmtpOutboxEntryRefused
	}
	if !bytes.Equal(entry.GetEffectKey(), file.EffectKey) {
		return nil, ErrSmtpOutboxEntryRefused
	}
	messageSha256, err := mailSourceSha256(file.Message)
	if err != nil {
		return nil, err
	}
	if !bytes.Equal(entry.GetMessageSha256(), messageSha256) {
		return nil, ErrSmtpOutboxEntryRefused
	}
	message := &SmtpOutboundMessage{
		EffectKey:  bytes.Clone(file.EffectKey),
		Sender:     entry.GetSender(),
		Recipients: slices.Clone(entry.GetRecipients()),
		Source:     file.Message,
		Flags:      entry.GetFlags(),
		Tl4Domains: slices.Clone(entry.GetTl4Domains()),
		CreateTime: time.UnixMilli(int64(min(entry.GetCreateTimeMs(), uint64(1)<<62))),
	}
	if notAfter := entry.GetApprovalNotAfter(); notAfter != 0 {
		message.ApprovalNotAfter = time.UnixMilli(int64(min(notAfter, uint64(1)<<62)))
	}
	if sendBefore := entry.GetSendBeforeMs(); sendBefore != 0 {
		message.SendBefore = time.UnixMilli(int64(min(sendBefore, uint64(1)<<62)))
	}
	if sendId, ok := mailOutboxSendIdOfSource(file.Message); ok {
		message.SendId = sendId
	}
	return &SmtpOutboxMessage{Message: message, SignerId: signerId, signedBody: signed.GetBody()}, nil
}

// SignSmtpOutboxEntry's signer: Sidecar.Sign, or a test's key.
type SmtpOutboxSigner func(purpose string, signedType bridge.SignedType, body []byte) (*bridge.Signed, error)

// The o/ entry for message as its composing device writes it (§15.10's step 4): the Signed's bytes over its
// SmtpOutboxEntry, which MAIL stores ahead of the message's bytes. MAIL writes o/; this is the form it signs.
func SignSmtpOutboxEntry(message *SmtpOutboundMessage, sign SmtpOutboxSigner) ([]byte, error) {
	if message == nil || len(message.EffectKey) == 0 || sign == nil {
		return nil, ErrSmtpSendInvalid
	}
	body, err := smtpOutboxEntryBody(message)
	if err != nil {
		return nil, err
	}
	signed, err := sign(SmtpOutboxPurpose, bridge.SignedType_SIGNED_SMTP_OUTBOX, body)
	if err != nil {
		return nil, err
	}
	return proto.MarshalOptions{Deterministic: true}.Marshal(signed)
}

// The deterministic bytes signed by the composing device. A sender also binds its encrypted
// per-recipient progress to this envelope when another host takes over. The message's hash is taken a
// chunk at a time, its source never held whole.
func smtpOutboxEntryBody(message *SmtpOutboundMessage) ([]byte, error) {
	messageSha256, err := mailSourceSha256(message.source())
	if err != nil {
		return nil, err
	}
	entry := &protocol.SmtpOutboxEntry{
		EffectKey:     message.EffectKey,
		MessageSha256: messageSha256,
		Sender:        message.Sender,
		Recipients:    message.Recipients,
		Flags:         message.Flags,
		Tl4Domains:    message.Tl4Domains,
		CreateTimeMs:  uint64(max(message.CreateTime.UnixMilli(), 0)),
	}
	if !message.ApprovalNotAfter.IsZero() {
		entry.ApprovalNotAfter = uint64(max(message.ApprovalNotAfter.UnixMilli(), 0))
	}
	if !message.SendBefore.IsZero() {
		entry.SendBeforeMs = uint64(max(message.SendBefore.UnixMilli(), 0))
	}
	return proto.MarshalOptions{Deterministic: true}.Marshal(entry)
}

// What a runner is made of.
type SmtpOutboxRunnerArgs struct {
	Sender  *SmtpSender
	Mailbox SmtpMailbox
	// This host.
	SidecarId Id
	// The identity key of an admitted, consented device of the mailbox's member, nil for any other sidecar: what an
	// entry's signature and a p/ record's host are held to (§8.5, owner decision 126).
	MemberDeviceKey func(sidecarId Id) []byte
	// Whether this host takes the member's mail at all: a consented device of the member, never an agent sidecar
	// holding a wrap. nil takes nothing.
	Consented func() bool
	// The queue's hold on SmtpStatus hints; nil holds nothing.
	Hold *SmtpStatusHold
	// Whether the mailbox is read-only for now, its hosted store in a downgrade's or a lapse's grace (the file header's
	// grace row), read at each pass; nil is never.
	Waits func() bool
	// The DATA cap this host records, its own p/'s, so the cap rule knows whether this host fits; nil is none.
	OwnCap func() uint64
	// Called at each pass where an entry of this host's own waits for its first measure (SmtpProverHost.AskMeasure); nil
	// asks nobody.
	AskMeasure func()
	// Must have passed validate.
	Settings *SmtpSenderSettings
	Clock    Clock
	Log      Logger
}

// What one pass did, counted.
type SmtpOutboxPass struct {
	// Entries sent, each through one Send.
	Sent int
	// Entries left to the host the hash picks, or waiting on a hold or a cap.
	Left int
	// Entries whose signature did not verify, or that named another entry.
	Refused int
	// o/ entries removed: every outcome an end, past the approval's window.
	Removed int
	// The queue was held for this whole pass, which sent nothing.
	Held bool
	// Entries a held pass ended with their DSNs, past their give-up time.
	Ended int
	// The holder of the mailbox's store was away: only the entries this host's write queue holds were read.
	Away bool
	// The mailbox was read-only for this whole pass, its hosted store in a grace (the file header's grace row).
	Waits bool
	// When the first domain that this host put off is due again, zero for none.
	RetryTime time.Time
}

// Keeps the earliest time at which one of outcomes, put off, is due again. One due by now has no time of its own: it was
// left for another host.
func (self *SmtpOutboxPass) noteRetry(outcomes []*SmtpDomainOutcome, now time.Time) {
	for _, outcome := range outcomes {
		if outcome.Outcome != SmtpOutcomeDeferred {
			continue
		}
		retryTime := outcome.UpdateTime.Add(outcome.RetryAfter)
		if now.Before(retryTime) && (self.RetryTime.IsZero() || retryTime.Before(self.RetryTime)) {
			self.RetryTime = retryTime
		}
	}
}

// The claim a send's first write makes at the holder of a mailbox another device may hold (the file header's holder
// row): the mailbox, and whether this host still takes the entry over the record the holder has.
type smtpOutboxClaim struct {
	mailbox SmtpHolderMailbox
	take    func(standing []*SmtpDomainOutcome) bool
}

// The prover host's runner over the member's o/. See the file header.
type SmtpOutboxRunner struct {
	args     *SmtpOutboxRunnerArgs
	settings *SmtpSenderSettings
	clock    Clock
	log      Logger

	// one pass at a time
	passLock sync.Mutex
	// under passLock: from when a held pass looks for entries past their give-up time again
	heldEndTime time.Time

	stateLock sync.Mutex
	// the entries this host still has to hand over, by effect key (Sending)
	sending map[string]bool
}

// A runner over args, whose Sender, Mailbox, MemberDeviceKey, Consented and Settings must be set.
func NewSmtpOutboxRunner(args *SmtpOutboxRunnerArgs) (*SmtpOutboxRunner, error) {
	if args == nil || args.Sender == nil || args.Mailbox == nil || args.MemberDeviceKey == nil || args.Consented == nil || args.Settings == nil {
		return nil, errors.New("smtp outbox runner: missing parts")
	}
	log := args.Log
	if log == nil {
		log = NewNoopLogger()
	}
	return &SmtpOutboxRunner{args: args, settings: args.Settings, clock: clockOrReal(args.Clock), log: log}, nil
}

// Whether this host still has mail to hand over: an entry it takes with a domain that is queued or put off, by its last
// look at the outbox and what was queued here since. From memory, so an app may ask as it is quit
// (Sidecar.EndingStopsMail). False while the outbox takes no writes or this host sends for no member.
func (self *SmtpOutboxRunner) Sending() bool {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	return 0 < len(self.sending)
}

// Notes whether the mail of effectKey still has to go to somebody.
func (self *SmtpOutboxRunner) setSending(effectKey []byte, sending bool) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	if !sending {
		delete(self.sending, string(effectKey))
		return
	}
	if self.sending == nil {
		self.sending = map[string]bool{}
	}
	self.sending[string(effectKey)] = true
}

// The entries that count as a pass begins: what is queued here meanwhile is not the pass's to forget.
func (self *SmtpOutboxRunner) sendingKeys() []string {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	return slices.Collect(maps.Keys(self.sending))
}

// Forgets those of sending that a whole listing does not hold.
func (self *SmtpOutboxRunner) forgetSending(sending []string, listed [][]byte) {
	for _, effectKey := range sending {
		if !slices.ContainsFunc(listed, func(key []byte) bool { return string(key) == effectKey }) {
			self.setSending([]byte(effectKey), false)
		}
	}
}

// The member's consented hosts' p/ records.
func (self *SmtpOutboxRunner) memberRecords(ctx context.Context) (map[Id]*SmtpProverRecord, error) {
	records, err := self.args.Mailbox.ListProverRecords(ctx)
	if err != nil {
		return nil, err
	}
	for sidecarId := range records {
		if len(self.args.MemberDeviceKey(sidecarId)) != bridge.SigningPublicKeyByteCount {
			delete(records, sidecarId)
		}
	}
	return records, nil
}

// Whether the entry's or/ shows a send that is alive: a queued outcome written within OutboxTakeoverTimeout, not by
// this device, whose own sends the Sender knows.
func (self *SmtpOutboxRunner) liveElsewhere(outcomes []*SmtpDomainOutcome, now time.Time) bool {
	for _, outcome := range outcomes {
		if outcome.Outcome == SmtpOutcomeQueued && now.Before(outcome.UpdateTime.Add(self.settings.OutboxTakeoverTimeout)) && !self.args.Sender.leftHere(outcome) {
			return true
		}
	}
	return false
}

// Whether every outcome is an end, so the entry has nothing left to send.
func smtpOutcomesEnded(outcomes []*SmtpDomainOutcome, domainCount int) bool {
	if len(outcomes) < domainCount {
		return false
	}
	for _, outcome := range outcomes {
		switch outcome.Outcome {
		case SmtpOutcomeSent, SmtpOutcomeRefused, SmtpOutcomeTooLarge, SmtpOutcomeTlsRefused, SmtpOutcomeFailed, SmtpOutcomeCancelled,
			SmtpOutcomeUnconfirmed:
		default:
			return false
		}
	}
	return true
}

// The bytes of the largest message a domain of outcomes left deferred to a host whose cap fits, 0 for none.
func smtpCapDeferredByteCount(outcomes []*SmtpDomainOutcome) uint64 {
	byteCount := uint64(0)
	for _, outcome := range outcomes {
		if smtpCapDeferred(outcome) {
			byteCount = max(byteCount, outcome.ByteCount)
		}
	}
	return byteCount
}

// Whether outcome leaves its domain to a host whose cap fits: deferred with its bytes and no cap.
func smtpCapDeferred(outcome *SmtpDomainOutcome) bool {
	return outcome.Outcome == SmtpOutcomeDeferred && outcome.CapByteCount == 0 && outcome.ByteCount != 0
}

// The hosts of records whose recorded DATA cap fits byteCount, this one left out: its own cap is OwnCap's to say.
func (self *SmtpOutboxRunner) otherFittingRecords(records map[Id]*SmtpProverRecord, byteCount uint64) map[Id]*SmtpProverRecord {
	fitting := map[Id]*SmtpProverRecord{}
	for sidecarId, record := range records {
		if sidecarId != self.args.SidecarId && byteCount <= record.Measure.DataProofBytes {
			fitting[sidecarId] = record
		}
	}
	return fitting
}

// Whether the message is past its give-up time, from when a domain no host has sent ends whoever could still prove it.
func (self *SmtpOutboxRunner) pastGiveUp(message *SmtpOutboundMessage, now time.Time) bool {
	return !now.Before(NewSmtpRetryPolicy(self.settings).GiveUpTime(message.CreateTime))
}

// Since when the picked host has been silent on the entry: its last write of or/, or, where every domain left waits for
// its own retry, the first of those retries, before which there is nothing to show. Counted from the write alone, a
// second host would be due with the pick at each retry, and both would send at once.
func smtpOutboxSilentSince(message *SmtpOutboundMessage, outcomes []*SmtpDomainOutcome) time.Time {
	newest, firstRetryTime := message.CreateTime, time.Time{}
	due := false
	for _, outcome := range outcomes {
		if outcome.UpdateTime.After(newest) {
			newest = outcome.UpdateTime
		}
		switch outcome.Outcome {
		case SmtpOutcomeQueued:
			due = true
		case SmtpOutcomeDeferred:
			if retryTime := outcome.UpdateTime.Add(outcome.RetryAfter); firstRetryTime.IsZero() || retryTime.Before(firstRetryTime) {
				firstRetryTime = retryTime
			}
		}
	}
	if !due && firstRetryTime.After(newest) {
		return firstRetryTime
	}
	return newest
}

// Whether this host takes the entry signerId composed now: it is the composer's, or the hash picks it among the hosts
// that fit the entry's needs where the composer is not one of them, or the pick has shown no progress for
// OutboxTakeoverTimeout.
func (self *SmtpOutboxRunner) takes(message *SmtpOutboundMessage, signerId Id, outcomes []*SmtpDomainOutcome, records map[Id]*SmtpProverRecord, now time.Time) bool {
	if self.liveElsewhere(outcomes, now) {
		return false
	}
	candidates := records
	if needed := smtpCapDeferredByteCount(outcomes); needed != 0 && !self.pastGiveUp(message, now) {
		// a domain left for a host whose cap fits: the hash runs over those alone
		fitting := self.otherFittingRecords(records, needed)
		if self.args.OwnCap != nil && needed <= self.args.OwnCap() {
			if own, ok := records[self.args.SidecarId]; ok {
				fitting[self.args.SidecarId] = own
			}
			candidates = fitting
		} else if len(fitting) != 0 {
			return self.takesBeside(message, outcomes, records, fitting, now)
		}
		// no host records a cap that fits any more, a device removed or measured anew: the ordinary pick takes the
		// entry, whose send ends the domain as too_large
	}
	picked, ok := smtpRendezvousHost(message.EffectKey, candidates)
	if candidates[signerId] != nil {
		picked = signerId
	}
	if !ok || picked == self.args.SidecarId || signerId == self.args.SidecarId {
		// no host recorded p/ yet, or this one is the pick or the composer
		return true
	}
	// the pick never started: another host takes over once it has been silent that long
	return !now.Before(smtpOutboxSilentSince(message, outcomes).Add(self.settings.OutboxTakeoverTimeout))
}

// Whether this host, whose cap does not fit a domain of the entry that waits for one of fitting, takes the entry for its
// other domains. Each host of fitting comes before it, the pick as they are due and any other OutboxTakeoverTimeout after,
// and among the hosts that do not fit the hash picks the first one again.
func (self *SmtpOutboxRunner) takesBeside(message *SmtpOutboundMessage, outcomes []*SmtpDomainOutcome, records map[Id]*SmtpProverRecord, fitting map[Id]*SmtpProverRecord, now time.Time) bool {
	due := time.Time{}
	for _, outcome := range outcomes {
		dueTime := outcome.UpdateTime
		switch {
		case outcome.Outcome == SmtpOutcomeQueued:
		case outcome.Outcome == SmtpOutcomeDeferred && !smtpCapDeferred(outcome):
			dueTime = dueTime.Add(outcome.RetryAfter)
		default:
			continue
		}
		if due.IsZero() || dueTime.Before(due) {
			due = dueTime
		}
	}
	if due.IsZero() {
		return false
	}
	wait := self.settings.OutboxTakeoverTimeout
	if 1 < len(fitting) {
		wait += self.settings.OutboxTakeoverTimeout
	}
	others := map[Id]*SmtpProverRecord{}
	for sidecarId, record := range records {
		if fitting[sidecarId] == nil {
			others[sidecarId] = record
		}
	}
	if picked, ok := smtpRendezvousHost(message.EffectKey, others); ok && picked != self.args.SidecarId {
		wait += self.settings.OutboxTakeoverTimeout
	}
	return !now.Before(due.Add(wait))
}

// The send's leavesTooLarge over records: whether a domain of byteCount, past this host's DATA cap, goes to another
// host whose recorded cap fits it. Past the message's give-up time none is waited for, and too_large stands.
func (self *SmtpOutboxRunner) leavesTooLarge(message *SmtpOutboundMessage, records map[Id]*SmtpProverRecord) func(byteCount uint64) bool {
	return func(byteCount uint64) bool {
		return !self.pastGiveUp(message, self.clock.Now()) && len(self.otherFittingRecords(records, byteCount)) != 0
	}
}

// The durable mailbox can bind an older receipt to this verified message in the same write that removes the entry.
func (self *SmtpOutboxRunner) removeCompleted(ctx context.Context, file *SmtpOutboxFile, sendId Id, domainCount int) (bool, error) {
	if mailbox, ok := self.args.Mailbox.(interface {
		removeVerifiedOutbox(context.Context, *SmtpOutboxFile, Id, int) (bool, error)
	}); ok {
		return mailbox.removeVerifiedOutbox(ctx, file, sendId, domainCount)
	}
	err := self.args.Mailbox.RemoveOutbox(ctx, file.EffectKey)
	return err == nil, err
}

// One pass over o/: each entry this host may take now is sent, each that is done and past its window removed. An
// error is the mailbox's, and the pass stops there; an entry that fails alone is counted and skipped.
func (self *SmtpOutboxRunner) RunOnce(ctx context.Context) (*SmtpOutboxPass, error) {
	self.passLock.Lock()
	defer self.passLock.Unlock()
	pass := &SmtpOutboxPass{}
	sending := self.sendingKeys()
	if !self.args.Consented() {
		self.forgetSending(sending, nil)
		return pass, nil
	}
	if self.args.Hold != nil {
		if held, _ := self.args.Hold.Held(); held {
			pass.Held = true
			now := self.clock.Now()
			if now.Before(self.heldEndTime) {
				return pass, nil
			}
			self.heldEndTime = now.Add(self.settings.RetryFirstTimeout)
		}
	}
	if self.args.Waits != nil && self.args.Waits() {
		// the hosted outbox takes no writes in a grace: nothing is sent, written or removed (the file header's grace row)
		pass.Waits = true
		self.forgetSending(sending, nil)
		return pass, nil
	}
	effectKeys, err := self.args.Mailbox.ListOutbox(ctx)
	if err != nil {
		if effectKeys, err = self.queuedWhileAway(ctx, err); err != nil {
			return nil, err
		}
		pass.Away = true
	} else {
		self.forgetSending(sending, effectKeys)
	}
	records, err := self.memberRecords(ctx)
	if err != nil {
		if !pass.Away || !SmtpMailboxHolderAway(err) {
			return nil, err
		}
		// no p/ record reads while the holder is away, and none is asked: this host's own entries alone go
		records = map[Id]*SmtpProverRecord{}
	}
	for _, effectKey := range effectKeys {
		if err := ctx.Err(); err != nil {
			return pass, err
		}
		if err := self.passEntry(ctx, effectKey, records, pass); err != nil {
			return pass, err
		}
	}
	return pass, nil
}

// The o/ entries this host can read while the holder of the mailbox's store is away: those its write queue holds
// (SmtpHolderMailbox.ListQueuedOutbox). listErr itself where the mailbox is no SmtpHolderMailbox or listErr is not the
// holder's absence.
func (self *SmtpOutboxRunner) queuedWhileAway(ctx context.Context, listErr error) ([][]byte, error) {
	mailbox, ok := self.args.Mailbox.(SmtpHolderMailbox)
	if !ok || !SmtpMailboxHolderAway(listErr) {
		return nil, listErr
	}
	return mailbox.ListQueuedOutbox(ctx)
}

// One o/ entry of a pass (RunOnce), counted in pass: its message read at offsets from the blob the mailbox read the
// entry into, verified, then sent, removed or left, the blob given back once the entry is done (owner decision 815).
// An error is the mailbox's, which stops the pass.
func (self *SmtpOutboxRunner) passEntry(ctx context.Context, effectKey []byte, records map[Id]*SmtpProverRecord, pass *SmtpOutboxPass) error {
	file, err := self.args.Mailbox.ReadOutbox(ctx, effectKey)
	if errors.Is(err, ErrSmtpMailboxNotFound) {
		self.setSending(effectKey, false)
		return nil
	}
	if pass.Away && SmtpMailboxHolderAway(err) {
		// what the cache cannot answer while the holder is away waits for it
		pass.Left += 1
		return nil
	}
	if err != nil {
		return err
	}
	defer file.Close()
	verified, err := verifySmtpOutboxEntry(file, self.args.MemberDeviceKey)
	if errors.Is(err, ErrSmtpOutboxEntryRefused) {
		self.setSending(effectKey, false)
		pass.Refused += 1
		return nil
	}
	if err != nil {
		return err
	}
	message := verified.Message
	outcomes, err := self.args.Mailbox.ReadOutcomes(ctx, effectKey)
	if pass.Away && SmtpMailboxHolderAway(err) {
		pass.Left += 1
		return nil
	}
	if err != nil && !errors.Is(err, ErrSmtpMailboxNotFound) {
		return err
	}
	now := self.clock.Now()
	domainCount := smtpDomainCount(message.Recipients)
	if domainCount == 0 {
		// no recipient a transaction carries: the person is told of each before the entry goes, never after
		if pass.Away || !self.takes(message, verified.SignerId, outcomes, records, now) || !self.args.Sender.endUnsendable(ctx, message) {
			pass.Left += 1
			return nil
		}
		if err := self.args.Mailbox.RemoveOutbox(ctx, effectKey); err != nil {
			return err
		}
		pass.Removed += 1
		return nil
	}
	if smtpOutcomesEnded(outcomes, domainCount) {
		self.setSending(effectKey, false)
		if message.ApprovalNotAfter.IsZero() || !now.Before(message.ApprovalNotAfter) {
			removed, err := self.removeCompleted(ctx, file, message.SendId, domainCount)
			if err != nil {
				return err
			}
			if removed {
				pass.Removed += 1
			}
		}
		return nil
	}
	if !message.SendBefore.IsZero() && !now.Before(message.SendBefore) {
		// the file header's end row
		pass.Left += 1
		return nil
	}
	if pass.Held && !self.pastGiveUp(message, now) {
		pass.Left += 1
		return nil
	}
	own := verified.SignerId == self.args.SidecarId
	holderMailbox, community := self.args.Mailbox.(SmtpHolderMailbox)
	var claim *smtpOutboxClaim
	switch {
	case self.args.Sender.localMeasure() == nil:
		// its own goes once this host has measured itself
		self.setSending(effectKey, own)
		if own && self.args.AskMeasure != nil {
			self.args.AskMeasure()
		}
		pass.Left += 1
		return nil
	case pass.Away:
		// the file header's holder row: this host's own entries alone go while the holder is away, their writes queued
		if !own || self.liveElsewhere(outcomes, now) {
			self.setSending(effectKey, false)
			pass.Left += 1
			return nil
		}
	case !self.takes(message, verified.SignerId, outcomes, records, now):
		self.setSending(effectKey, false)
		pass.Left += 1
		return nil
	case community:
		// started, or taken over, only once its queued record commits at the holder, over the record the holder has
		claim = &smtpOutboxClaim{mailbox: holderMailbox, take: func(standing []*SmtpDomainOutcome) bool {
			return !smtpOutcomesEnded(standing, domainCount) && self.takes(message, verified.SignerId, standing, records, now)
		}}
	}
	self.setSending(effectKey, true)
	message.leavesTooLarge = self.leavesTooLarge(message, records)
	message.givenUp = pass.Held
	result, err := self.args.Sender.sendClaimed(ctx, message, verified.signedBody, claim)
	if err != nil && claim != nil && own && SmtpMailboxHolderAway(err) {
		// the holder went away since the listing: this host's own entry goes as it does while the holder is away
		result, err = self.args.Sender.sendClaimed(ctx, message, verified.signedBody, nil)
	}
	if err != nil {
		if self.log.V(1).Enabled() {
			self.log.Infof("[smtp]outbox %s: not sent: %v\n", hex.EncodeToString(effectKey), err)
		}
		// another host may have started it; this one's own is tried again
		self.setSending(effectKey, own)
		pass.Left += 1
		return nil
	}
	// a domain left to a host whose cap fits is that host's from here on
	mine := slices.DeleteFunc(slices.Clone(result.Domains), smtpCapDeferred)
	self.setSending(effectKey, !smtpOutcomesEnded(mine, domainCount-(len(result.Domains)-len(mine))))
	if pass.Held {
		pass.Ended += 1
		return nil
	}
	pass.noteRetry(mine, self.clock.Now())
	pass.Sent += 1
	return nil
}

// The recipient domains of recipients, each once.
func smtpDomainCount(recipients []string) int {
	domains := []string{}
	for _, recipient := range recipients {
		if _, domain, ok := SplitSmtpEnvelopeAddress(recipient); ok && !slices.Contains(domains, domain) {
			domains = append(domains, domain)
		}
	}
	return len(domains)
}

// Runs passes until ctx ends: one at once, then each OutboxPollInterval, at a hold's end, when a mail that this host put
// off is due again (after a lost connection that is sooner than the interval), and at each wake (a push hint on topic
// mail, a new o/ entry). Called once, by the daemon's composition. No pass starts once ctx has ended, a wake or a timer
// taken as it ended included, so nothing due is sent or left on the dead context, and an ended ctx asks the clock for
// nothing.
func (self *SmtpOutboxRunner) Run(ctx context.Context, wake <-chan struct{}) {
	// select takes any of its ready cases at random: a wake or a timer taken as ctx ended reads as the end
	for ctx.Err() == nil {
		pass, err := self.RunOnce(ctx)
		if err != nil && ctx.Err() == nil {
			self.log.Warningf("[smtp]outbox pass: %v\n", err)
		}
		if ctx.Err() != nil {
			// an outbox that ended as the pass ran asks the clock for nothing
			return
		}
		// the next pass at OutboxPollInterval from now, or at a retry's time or a hold's end where that is sooner: a wait
		// for the earlier time itself (QD-1425)
		passAt := self.clock.Now().Add(self.settings.OutboxPollInterval)
		if pass != nil && !pass.RetryTime.IsZero() && pass.RetryTime.Before(passAt) {
			passAt = pass.RetryTime
		}
		if self.args.Hold != nil {
			if held, until := self.args.Hold.Held(); held && until.Before(passAt) {
				passAt = until
			}
		}
		select {
		case <-ctx.Done():
		case <-wake:
		case <-ClockAfterAt(self.clock, passAt):
		}
	}
}
