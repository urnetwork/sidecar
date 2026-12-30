//go:build !sidecar_http && !ios_extension

// SmtpSender: §14.5's send capability, the sidecar's half of outbound internet mail (§14.9's table, D-SMTP-2,
// D-SMTP-20, R-SMTP-6, I-11; SMTP-M9-08). MAIL hands it a finished message (§15.10's step 4), and Send makes one
// connection a recipient domain with all of that domain's recipients, and returns one outcome a domain:
//
//	split     recipients by domain, in the order each domain first appears; a domain's recipients are never
//	          split over connections, since the envelope goes in groups inside the prover (owner decision 434,
//	          DESIGN-DETAILS 3.7); the tier's smtp_recipients_per_message is the edge's to hold, QUOTA past it
//	assembly  once for every domain: Bcc gone from the header block, the relation's normal form, the issued
//	          values' room (AssembleSmtpMessage); a message assembly refuses fails at every domain, with a DSN
//	mode      the domain's pin's post-TLS mode, else BDAT, declares the count (plan-SMTP-preamble-byte-count);
//	          a mismatch reconnects once with the other count and retry_of_send_id, a second is deferred
//	envelope  MAIL FROM is the message's Sender, or what SmtpSenderArgs.Envelope answers at each attempt: the
//	          bounce address at the envelope the edge derives then, which strict mode moves (QD-1129)
//	          One that can't be read is held as a connection lost before the edge answered: soon, then less often
//	outcomes  sent; queued (no ready key set: the host only queues, D-SMTP-18); deferred with retry_after_ms
//	          (HALTED, QUOTA, TRY_LATER, KEYS, a temporary failure, a host whose cap is under the bytes, the day's
//	          retry units spent); too_large with the bytes and the cap; refused with the MX's code; tls_refused
//	          (TL4, below a pin, REQUIRETLS short of TL2); failed; unconfirmed (the once row). A held send never
//	          reports failed while it holds
//	once      a message goes to an MX whole at most once without its answer. Proving, or a connection that ends
//	          before the last of the message's records, starts again from nothing on a new one; just before that
//	          record goes, or/ says so (SmtpProofJob.Offer; MailRecipientProgress.offer_send_id), and a send whose
//	          offer has no answer ends unconfirmed, which the person alone can send again. Two devices that send one
//	          message at once cannot both offer it: the second's write is refused
//	proof     an edge that takes no part for now, the day's proof octets spent or its checks full, holds the mail for
//	          the time it names (SmtpProofHold)
//	keys      KEYS tries the next older key set the prover host reports ready, once, else deferred for
//	          KeysRetryTimeout, leaving an outbox entry for another host (DESIGN-DETAILS 3.7)
//	groups    EnvelopeRetry retries once with EnvelopeGroupMaxCount at EnvelopeRetryGroupCount and
//	          retry_of_send_id, the count kept on the MX host's pin entry beside its mode; a second is failed
//	mixed     a send refused at some RCPTs and taken at others resends at once to the taken ones alone, on a new
//	          connection and a new unit; the refused get a DSN, and a 4xx's recipients wait for the next retry
//	retries   new connections, new units (§14.7), on SmtpRetryPolicy's schedule; at most
//	          RetryUnitsPerMessagePerDay units a UTC day for a message's retries. A connection that was lost is
//	          retried sooner (LostRetryTimeout): an app put away in the middle of a send goes on once it is back
//	DSNs      every end but sent, RFC 3464 (smtp_dsn.go), deposited to the sending mailbox through SmtpMailbox
//	labels    each domain's outcome carries tls_level, its I-11 label, which or/ keeps for the sent copy
//	events    SidecarEvent mail_send, naming the message's send id, for each domain whose outcome changed
//	receipts  a ReachReceipt note for each recipient an MX took, Bcc recipients included (§16.8)
//
// or/ (§15.7) holds the outcomes, under the message's effect key: Send reads it first, keeps a domain's final
// outcome and a deferral not yet due, takes over a queued one that has not changed for OutboxTakeoverTimeout,
// writes queued for each domain as it starts, rewrites it every OutboxProgressInterval while the send runs, and
// writes each result as it comes. A replay after an app that ended in the middle therefore sends that domain again and
// says so in ResentDomains, or ends it as unconfirmed where the MX had the whole message (§22.7). The device whose
// attempt it was starts it again at once, since none of it runs there any more; another waits the takeover time.
//
// Sends prove one at a time on the host by default (ProverConcurrency, 1, for 8 GB hosts), a slot held from the
// dial to the outcome, so the edge's idle timers never run while the send waits for the prover. Close cancels
// every send, which resets each stream under its prover, and joins them.
//
// Copy (§14.5): only too_large cites the DATA cap, naming that domain, the size and the cap, and no outcome or
// DSN names an inbound indexer, receiver or coverage setting. Nothing here logs an address, a domain, a subject or
// a byte of a message (I-13).
//
// Off the sidecar_http leg, whose Worker sends no mail (§18.10). Safe for concurrent use.

package sidecar

import (
	"bytes"
	"context"
	cryptorand "crypto/rand"
	"crypto/sha256"
	"encoding/base32"
	"encoding/hex"
	"errors"
	"fmt"
	"net/mail"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/urnetwork/sidecar/protocol"
)

var (
	// What Send was handed does not hold together: no effect key, a sender or recipient that is no envelope
	// address, unknown flags, or no message. Names no address.
	ErrSmtpSendInvalid = errors.New("smtp send: invalid message")
	// The sender has closed.
	ErrSmtpSenderClosed = errors.New("smtp sender closed")
)

// What a network's sender is made of. Dialer, Policy, Pins, Dkim, Mailbox and Settings are needed; the rest may
// be nil.
type SmtpSenderArgs struct {
	// smtpedge through ur/smtpedge: NewSidecarSmtpEdgeDialer's in a daemon.
	Dialer SmtpEdgeDialer
	// The host's prover (ConnectSettings.SmtpProver); nil only queues (D-SMTP-18).
	Prover SmtpProver
	Policy *SmtpTlsPolicy
	Pins   *SmtpPinStore
	Dkim   *SmtpDkimKeys
	// Nonblocking local selector check after a relevant MX refusal.
	CheckMailRecords func()
	// The member's mailbox: or/ for the outcomes, the DSN deposits, and p/ for Check's caps.
	Mailbox SmtpMailbox
	// This device, which or/ names beside its attempts; the zero Id names none, and then an attempt this device left
	// waits OutboxTakeoverTimeout like another's.
	SidecarId Id
	// Whether a sidecar is one of the mailbox owner's consented devices (§8.5; owner decision 126), whose p/ records
	// alone Check reads; nil counts none.
	MemberDevice func(sidecarId Id) bool
	// The host's current completed measure (SmtpProverHost.Measure). Until it exists Send only queues
	// and Check uses the member's prover hosts. A measured cap of zero still admits BDAT.
	Measure func() *SmtpProverMeasure
	// The key sets the host's last PrepareKeys reported ready, newest first, which KEYS falls back on; nil
	// reads none.
	ReadyKeySets func() [][]byte
	// Taken as a send starts proving and released as it ends, so the prover host stops its idle key checks
	// for the send (SmtpProverHost.HoldForSend); nil holds nothing.
	SendHold func() (release func())
	// §16.8's reach receipts (RecordReach.Note); nil writes none.
	Reach func(note *RecordReachNote) error
	// The mail_send grant a message's receipts name; nil, or a nil answer, writes none.
	ReachGrant func(message *SmtpOutboundMessage) *SmtpReachGrant
	// Where mail_send events go (the Sidecar's emitEvent); nil raises none.
	Events func(event SidecarEvent)
	// The envelope sender a domain's connections take for a message whose header From is in headerFromDomain, asked
	// at each attempt once its proving slot is held: MAIL's bounce address at the envelope the edge derives now from
	// the network's custom domains in strict mode (MailClient.BounceSender; QD-1129), since a strict-mode MX host
	// mapped or unmapped after the message was queued moves it, and MAIL FROM away from the edge's envelope is a cut
	// (§14.7). Nil sends at the message's own Sender. An error holds the domain's send for its next retry.
	Envelope func(ctx context.Context, headerFromDomain string) (string, error)
	// Where a message's assembly writes its body past its budget, made CRLF or 7-bit, never holding it whole
	// (owner decision 815): the sender's sealed directory. Nil keeps such a body in memory, as a test's sender does.
	Store SidecarStore
	// The preamble frames' bound; nil is DefaultSmtpFrameSettings'.
	Frame *SmtpFrameSettings
	// Must have passed validate.
	Settings *SmtpSenderSettings
	// nil is real time.
	Clock Clock
	// nil is silence.
	Log Logger
}

// One domain's send state that outlives a Send in this process: what a retry starts from.
type smtpDomainRetry struct {
	// the last connection's send_id, which the next names as retry_of_send_id
	retryOfSendId []byte
	// when a try first found this device's selector served by no name server of URnetwork's, zero before one did
	unservedTime time.Time
	// connections lost one after another before the edge answered the preamble
	unreachedCount int
	// whether a connection was lost after it answered, and retried soon for it
	brokenRetried bool
	// about what the send uploads (SmtpDomainOutcome.UploadByteCount), under the sender's stateLock: an app's read of a
	// queued send comes while it runs
	uploadByteCount uint64
}

// How soon a send whose connection was lost is tried again: reached when the edge had answered its preamble. false for
// the schedule's next slot.
func (self *smtpDomainRetry) lost(settings *SmtpSenderSettings, reached bool) (time.Duration, bool) {
	if reached {
		self.unreachedCount = 0
		if self.brokenRetried {
			return 0, false
		}
		self.brokenRetried = true
		return settings.LostRetryTimeout, true
	}
	wait := settings.LostRetryTimeout
	for i := 0; i < self.unreachedCount && wait < settings.LostRetryMaxTimeout; i += 1 {
		wait *= 4
	}
	self.unreachedCount += 1
	return min(wait, settings.LostRetryMaxTimeout), true
}

// One network's sender. See the file header.
type SmtpSender struct {
	args       *SmtpSenderArgs
	settings   *SmtpSenderSettings
	clock      Clock
	log        Logger
	connection *smtpConnection
	retry      *SmtpRetryPolicy
	units      *SmtpRetryUnits
	// ProverConcurrency slots
	proving chan struct{}

	ctx     context.Context
	cancel  context.CancelFunc
	workers sync.WaitGroup

	stateLock sync.Mutex
	closed    bool
	// effect keys with a Send running in this process
	sendingEffectKeys map[string]bool
	// by effect key and domain
	domainRetries map[string]*smtpDomainRetry
	// DSNs made or received since the last SmtpOutcome that went, and the hard bounces among them
	dsnCount        uint32
	hardBounceCount uint32
}

// A sender over args. See SmtpSenderArgs for what must be set.
func NewSmtpSender(args *SmtpSenderArgs) (*SmtpSender, error) {
	if args == nil || args.Dialer == nil || args.Policy == nil || args.Pins == nil || args.Dkim == nil ||
		args.Mailbox == nil || args.Settings == nil {
		return nil, errors.New("smtp sender: missing parts")
	}
	if err := args.Settings.validate(); err != nil {
		return nil, err
	}
	clock := clockOrReal(args.Clock)
	log := args.Log
	if log == nil {
		log = NewNoopLogger()
	}
	frame := args.Frame
	if frame == nil {
		frame = DefaultSmtpFrameSettings()
	}
	ctx, cancel := context.WithCancel(context.Background())
	return &SmtpSender{
		args:     args,
		settings: args.Settings,
		clock:    clock,
		log:      log,
		connection: &smtpConnection{
			dialer:   args.Dialer,
			prover:   args.Prover,
			policy:   args.Policy,
			dkim:     args.Dkim,
			frame:    frame,
			settings: args.Settings,
			clock:    clock,
			log:      log,
		},
		retry:             NewSmtpRetryPolicy(args.Settings),
		units:             NewSmtpRetryUnits(args.Settings),
		proving:           make(chan struct{}, args.Settings.ProverConcurrency),
		ctx:               ctx,
		cancel:            cancel,
		sendingEffectKeys: map[string]bool{},
		domainRetries:     map[string]*smtpDomainRetry{},
	}, nil
}

// Cancels every send, each stream reset under its prover, and returns once they have all ended. Send then
// answers ErrSmtpSenderClosed.
func (self *SmtpSender) Close() {
	func() {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		self.closed = true
	}()
	self.cancel()
	self.workers.Wait()
}

// Counts a DSN received for this network's mail, such as a late bounce MAIL deposits (MAIL-M9-05), so the next
// SmtpOutcome reports it (§14.8's self-reports); hard is a 5.x.x.
func (self *SmtpSender) NoteDsn(hard bool) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.dsnCount += 1
	if hard {
		self.hardBounceCount += 1
	}
}

// The DSN counts the next SmtpOutcome carries.
func (self *SmtpSender) dsnCounts() (uint32, uint32) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	return self.dsnCount, self.hardBounceCount
}

// Takes reported counts off once an outcome carrying them went.
func (self *SmtpSender) dsnCountsSent(dsnCount uint32, hardBounceCount uint32) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.dsnCount -= min(dsnCount, self.dsnCount)
	self.hardBounceCount -= min(hardBounceCount, self.hardBounceCount)
}

// One recipient domain of a send.
type smtpDomainPlan struct {
	progress *smtpRecipientProgress
	// This attempt takes over an earlier queued send.
	resend bool
	// lowercase, with no trailing dot
	domain string
	// addr-specs, the domain lowercase, in the order named, each once
	recipients []string
}

// What Send works from, once the message is checked.
type smtpSendPlan struct {
	message *SmtpOutboundMessage
	domains []*smtpDomainPlan
	// the recipients no RCPT carries, each once in the order named: a DSN tells the person of them, and the others go
	unsendable []string
	// nil when assembly refused the message, assembleErr saying why
	wire        *SmtpWireMessage
	assembleErr error
	// the DSN's To: the From's address, else the envelope sender
	dsnTo string
	// the original's header block for DSNs, Bcc gone
	dsnHeaders []byte
	// the envelope sender's domain, b.<net>.<root>
	envelopeDomain string
}

// message's header block alone, read from its first mailHeaderMaxByteCount, through its last field's line end where
// its blank line is within them: what the header's own readers take, the message never read whole.
func smtpOutboundHeader(message *SmtpOutboundMessage) ([]byte, error) {
	source := message.source()
	prefix, err := mailSourcePrefix(source, mailHeaderMaxByteCount+4)
	if err != nil {
		return nil, err
	}
	if header, _, found, _ := mailHeaderSplit(prefix, source.Size()); found {
		return header, nil
	}
	return prefix, nil
}

// The domains of a header block's From and Message-ID, and the From's address, as MAIL wrote them. Assembly
// holds each to its form; this only finds them.
func smtpMessageDomains(message []byte) (fromAddress string, fromDomain string, messageIdDomain string) {
	normalized, err := smtpNormalizeLines(message)
	if err != nil {
		return "", "", ""
	}
	header, _ := smtpSplitMessage(normalized)
	fields, err := smtpParseFields(header)
	if err != nil {
		return "", "", ""
	}
	for _, field := range fields {
		switch {
		case field.is("From") && fromAddress == "":
			if parsed, err := mail.ParseAddress(field.value); err == nil {
				fromAddress = parsed.Address
				if _, domain, ok := strings.Cut(parsed.Address, "@"); ok {
					fromDomain = strings.ToLower(domain)
				}
			}
		case field.is("Message-ID") && messageIdDomain == "":
			value := strings.TrimSuffix(strings.TrimPrefix(strings.TrimSpace(field.value), "<"), ">")
			if _, domain, ok := strings.Cut(value, "@"); ok {
				messageIdDomain = strings.ToLower(domain)
			}
		}
	}
	return fromAddress, fromDomain, messageIdDomain
}

// The header block of message with every Bcc field gone, for a DSN to return.
func smtpDsnHeaders(message []byte) []byte {
	normalized, err := smtpNormalizeLines(message)
	if err != nil {
		return nil
	}
	header, _ := smtpSplitMessage(normalized)
	fields, err := smtpParseFields(header)
	if err != nil {
		return nil
	}
	var out bytes.Buffer
	for _, field := range fields {
		if field.is("Bcc") {
			continue
		}
		folded, err := smtpFoldLine(field.line())
		if err != nil {
			continue
		}
		out.Write(folded)
	}
	return out.Bytes()
}

// Checks message and splits it by domain. An error is ErrSmtpSendInvalid's; a message assembly refuses is a plan
// whose every domain fails. The plan reads the message at offsets and its caller closes its wire message once the
// send is done.
func (self *SmtpSender) plan(message *SmtpOutboundMessage) (*smtpSendPlan, error) {
	if message == nil || len(message.EffectKey) == 0 || message.source().Size() == 0 || message.Flags&^SmtpFlagsKnown != 0 {
		return nil, ErrSmtpSendInvalid
	}
	_, envelopeDomain, ok := SplitSmtpEnvelopeAddress(message.Sender)
	if !ok {
		return nil, fmt.Errorf("%w: the envelope sender", ErrSmtpSendInvalid)
	}
	plan := &smtpSendPlan{message: message, envelopeDomain: envelopeDomain}
	seen := map[string]bool{}
	for _, recipient := range message.Recipients {
		local, domain, ok := SplitSmtpEnvelopeAddress(recipient)
		if !ok {
			if !slices.Contains(plan.unsendable, recipient) {
				plan.unsendable = append(plan.unsendable, recipient)
			}
			continue
		}
		address := local + "@" + domain
		if seen[address] {
			continue
		}
		seen[address] = true
		index := slices.IndexFunc(plan.domains, func(domainPlan *smtpDomainPlan) bool { return domainPlan.domain == domain })
		if index < 0 {
			index = len(plan.domains)
			plan.domains = append(plan.domains, &smtpDomainPlan{domain: domain})
		}
		plan.domains[index].recipients = append(plan.domains[index].recipients, address)
	}
	if len(plan.domains) == 0 && len(plan.unsendable) == 0 {
		return nil, fmt.Errorf("%w: no recipient", ErrSmtpSendInvalid)
	}
	// the header alone, at most mailHeaderMaxByteCount, which is all these read
	header, err := smtpOutboundHeader(message)
	if err != nil {
		return nil, err
	}
	fromAddress, fromDomain, messageIdDomain := smtpMessageDomains(header)
	plan.dsnTo = fromAddress
	if plan.dsnTo == "" {
		plan.dsnTo = message.Sender
	}
	plan.dsnHeaders = smtpDsnHeaders(header)
	if len(plan.domains) == 0 {
		// nothing to assemble for: every recipient's end is a DSN
		plan.assembleErr = fmt.Errorf("%w: no recipient a transaction carries", ErrSmtpSendInvalid)
		return plan, nil
	}
	plan.wire, plan.assembleErr = AssembleSmtpMessage(&SmtpAssembleArgs{
		Source:           message.source(),
		Store:            self.args.Store,
		HeaderFromDomain: fromDomain,
		MessageIdDomain:  messageIdDomain,
		Flags:            message.Flags,
		Now:              self.clock.Now(),
		Settings:         self.settings,
	})
	return plan, nil
}

// Takes one send's place: false once closed, or while another Send of the same effect key runs here.
func (self *SmtpSender) startSend(effectKey []byte) (started bool, closed bool) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	if self.closed {
		return false, true
	}
	if self.sendingEffectKeys[string(effectKey)] {
		return false, false
	}
	self.sendingEffectKeys[string(effectKey)] = true
	self.workers.Add(1)
	return true, false
}

// Gives back startSend's place.
func (self *SmtpSender) endSend(effectKey []byte) {
	func() {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		delete(self.sendingEffectKeys, string(effectKey))
	}()
	self.workers.Done()
}

// What an earlier outcome means for this Send: kept, or sent again, and whether that send repeats an attempt that
// began and wrote no result.
func (self *SmtpSender) replay(earlier *SmtpDomainOutcome, now time.Time) (keep bool, resend bool) {
	if earlier == nil {
		return false, false
	}
	switch earlier.Outcome {
	case SmtpOutcomeSent, SmtpOutcomeRefused, SmtpOutcomeTooLarge, SmtpOutcomeTlsRefused, SmtpOutcomeFailed, SmtpOutcomeCancelled,
		SmtpOutcomeUnconfirmed:
		return true, false
	case SmtpOutcomeDeferred:
		return now.Before(earlier.UpdateTime.Add(earlier.RetryAfter)), false
	case SmtpOutcomeQueued:
		// an attempt that began and stopped writing its progress is taken over; this device's own, at once
		if now.Before(earlier.UpdateTime.Add(self.settings.OutboxTakeoverTimeout)) && !self.leftHere(earlier) {
			return true, false
		}
		return false, true
	}
	return false, false
}

// Whether earlier is an attempt of this device's. Called with the message's place in sendingEffectKeys held, so no
// such attempt runs any more: the app that made it has ended.
func (self *SmtpSender) leftHere(earlier *SmtpDomainOutcome) bool {
	return self.args.SidecarId != (Id{}) && bytes.Equal(earlier.progress.GetSidecarId(), self.args.SidecarId.Bytes())
}

// Whether an earlier outcome that left its domain to a host whose cap fits stands as it is: this host's own cap still does
// not fit it, and another's does, so asking the domain's MX again would only find the same.
func (self *SmtpSender) leavesStanding(message *SmtpOutboundMessage, earlier *SmtpDomainOutcome) bool {
	if earlier == nil || !smtpCapDeferred(earlier) || message.leavesTooLarge == nil {
		return false
	}
	measure := self.localMeasure()
	return measure != nil && measure.DataProofBytes < earlier.ByteCount && message.leavesTooLarge(earlier.ByteCount)
}

// Sends message: see the file header. An error is the whole send's: an invalid message, a mailbox that cannot
// answer (the send is held), or a closed sender. Otherwise every domain has its outcome in the answer, in the
// order each domain first appears among the recipients.
func (self *SmtpSender) Send(ctx context.Context, message *SmtpOutboundMessage) (*SmtpSendResult, error) {
	return self.send(ctx, message, nil)
}

// A member outbox supplies the verified signed body. A direct caller uses the canonical encoding of its message.
func (self *SmtpSender) send(ctx context.Context, message *SmtpOutboundMessage, signedBody []byte) (*SmtpSendResult, error) {
	return self.sendClaimed(ctx, message, signedBody, nil)
}

// send whose first write of or/, the queued outcomes before any connection, is claim's at the holder where claim is not
// nil (smtpOutcomeBoard.claim; D-SMTP-24): its ErrSmtpMailboxHolderAway or ErrSmtpMailboxNotTaken ends the send there,
// nothing sent.
func (self *SmtpSender) sendClaimed(ctx context.Context, message *SmtpOutboundMessage, signedBody []byte, claim *smtpOutboxClaim) (*SmtpSendResult, error) {
	plan, err := self.plan(message)
	if err != nil {
		return nil, err
	}
	if len(plan.domains) == 0 {
		// no transaction for it: endUnsendable ends it
		return nil, plan.assembleErr
	}
	// the wire body's blobs, which every connection of this send reads
	defer plan.wire.Close()
	started, closed := self.startSend(message.EffectKey)
	if closed {
		return nil, ErrSmtpSenderClosed
	}
	if !started {
		// another Send of this message runs here: what or/ says is its answer
		return self.currentResult(ctx, plan)
	}
	defer self.endSend(message.EffectKey)
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	stopClose := context.AfterFunc(self.ctx, cancel)
	defer stopClose()

	if self.localMeasure() == nil {
		// Its outbox entry waits for a host with a ready measured family (D-SMTP-18, QD-483).
		return self.currentResult(ctx, plan)
	}

	earlierOutcomes, err := self.args.Mailbox.ReadOutcomes(ctx, message.EffectKey)
	if err != nil && !errors.Is(err, ErrSmtpMailboxNotFound) {
		return nil, err
	}
	earlierByDomain := map[string]*SmtpDomainOutcome{}
	for _, earlier := range earlierOutcomes {
		earlierByDomain[earlier.Domain] = earlier
	}
	now := self.clock.Now()
	outcomes := &smtpOutcomeBoard{sender: self, effectKey: message.EffectKey, sendId: message.SendId}
	result := &SmtpSendResult{EffectKey: bytes.Clone(message.EffectKey)}
	toSend := []*smtpDomainPlan{}
	if signedBody == nil {
		signedBody, err = smtpOutboxEntryBody(message)
		if err != nil {
			return nil, err
		}
	}
	envelopeHash := sha256.Sum256(signedBody)
	for _, domainPlan := range plan.domains {
		earlier := earlierByDomain[domainPlan.domain]
		keep, resend := self.replay(earlier, now)
		if keep || self.leavesStanding(message, earlier) {
			outcomes.keep(earlier)
			continue
		}
		domainPlan.resend = resend
		var saved *protocol.MailRecipientProgress
		if earlier != nil {
			saved = earlier.progress
		}
		progress, err := newSmtpRecipientProgress(envelopeHash, domainPlan, saved)
		if err != nil {
			return nil, err
		}
		if self.args.SidecarId != (Id{}) {
			progress.record.SidecarId = self.args.SidecarId.Bytes()
		}
		domainPlan.progress = progress
		outcomes.set(&SmtpDomainOutcome{Domain: domainPlan.domain, Outcome: SmtpOutcomeQueued, UpdateTime: now, progress: progress.record}, earlier)
		toSend = append(toSend, domainPlan)
		// a mode that cannot be read is met again, and told, at the domain's own send
		if mode, err := self.args.Pins.DomainMode(domainPlan.domain); err == nil {
			self.keepUpload(message.EffectKey, domainPlan.domain, plan.uploadByteCount(domainPlan, mode))
		}
	}
	// queued as each starts, before any connection, so a crash between MAIL and the result is seen; at the holder where
	// the outbox claims it there
	if len(toSend) != 0 {
		write := outcomes.write
		if claim != nil {
			write = func(ctx context.Context) error { return outcomes.claim(ctx, claim) }
		}
		if err := write(ctx); err != nil {
			return nil, err
		}
	}
	if len(earlierOutcomes) == 0 {
		// told once, by the send that starts the entry, whose record of or/ stands by now
		self.refuseUnsendable(ctx, plan)
	}
	stopProgress := outcomes.progress(ctx)
	for _, domainPlan := range toSend {
		if ctx.Err() != nil {
			// Unstarted domains already have a queued claim for takeover.
			break
		}
		if domainPlan.resend {
			result.ResentDomains = append(result.ResentDomains, domainPlan.domain)
		}
		outcome := self.sendDomain(ctx, plan, domainPlan, earlierByDomain[domainPlan.domain], outcomes)
		outcomes.set(outcome, earlierByDomain[domainPlan.domain])
		if err := outcomes.writeResult(ctx); err != nil {
			stopProgress()
			return nil, err
		}
	}
	stopProgress()
	outcomes.emitChanged()
	for _, domainPlan := range plan.domains {
		result.Domains = append(result.Domains, outcomes.of(domainPlan.domain))
	}
	return result, nil
}

// The outcomes or/ holds for plan, queued for a domain it names none of: what a second Send of a running one
// answers.
func (self *SmtpSender) currentResult(ctx context.Context, plan *smtpSendPlan) (*SmtpSendResult, error) {
	earlierOutcomes, err := self.args.Mailbox.ReadOutcomes(ctx, plan.message.EffectKey)
	if err != nil && !errors.Is(err, ErrSmtpMailboxNotFound) {
		return nil, err
	}
	result := &SmtpSendResult{EffectKey: bytes.Clone(plan.message.EffectKey)}
	for _, domainPlan := range plan.domains {
		index := slices.IndexFunc(earlierOutcomes, func(outcome *SmtpDomainOutcome) bool { return outcome.Domain == domainPlan.domain })
		if index < 0 {
			result.Domains = append(result.Domains, &SmtpDomainOutcome{Domain: domainPlan.domain, Outcome: SmtpOutcomeQueued, UpdateTime: self.clock.Now()})
			continue
		}
		result.Domains = append(result.Domains, earlierOutcomes[index])
	}
	return result, nil
}

// The retry state of one domain of one message.
func (self *SmtpSender) domainRetry(effectKey []byte, domain string) *smtpDomainRetry {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	key := string(effectKey) + "\x00" + domain
	retry := self.domainRetries[key]
	if retry == nil {
		retry = &smtpDomainRetry{}
		self.domainRetries[key] = retry
	}
	return retry
}

// Keeps what one domain's send uploads until its outcome is an end. 0, for not known, leaves what is kept.
func (self *SmtpSender) keepUpload(effectKey []byte, domain string, uploadByteCount uint64) {
	if uploadByteCount == 0 {
		return
	}
	retry := self.domainRetry(effectKey, domain)
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	retry.uploadByteCount = uploadByteCount
}

// Sets the upload of each queued outcome of the send this sender has taken up, and 0 at the rest.
func (self *SmtpSender) fillUploads(effectKey []byte, outcomes []*SmtpDomainOutcome) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	for _, outcome := range outcomes {
		outcome.UploadByteCount = 0
		if retry := self.domainRetries[string(effectKey)+"\x00"+outcome.Domain]; retry != nil && outcome.Outcome == SmtpOutcomeQueued {
			outcome.UploadByteCount = retry.uploadByteCount
		}
	}
}

// Forgets a domain's retry state once its outcome is an end.
func (self *SmtpSender) forgetDomainRetry(effectKey []byte, domain string) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	delete(self.domainRetries, string(effectKey)+"\x00"+domain)
}

// The ready key sets to try, newest first: the prover's own first, then the host's older ones.
func (self *SmtpSender) keySets() [][]byte {
	keySets := [][]byte{}
	if keySet := self.args.Prover.KeySet(); len(keySet) != 0 {
		keySets = append(keySets, keySet)
	}
	if self.args.ReadyKeySets != nil {
		for _, keySet := range self.args.ReadyKeySets() {
			if len(keySet) != 0 && !slices.ContainsFunc(keySets, func(held []byte) bool { return bytes.Equal(held, keySet) }) {
				keySets = append(keySets, keySet)
			}
		}
	}
	return keySets
}

// A local send needs both a ready key set and its measurement. A zero DATA cap is a completed measurement.
func (self *SmtpSender) localMeasure() *SmtpProverMeasure {
	if self.args.Prover == nil || len(self.args.Prover.KeySet()) == 0 || self.args.Measure == nil {
		return nil
	}
	return self.args.Measure()
}

// Waits for a proving slot, and the prover host's hold, until ctx ends.
func (self *SmtpSender) takeProvingSlot(ctx context.Context) (release func(), err error) {
	select {
	case self.proving <- struct{}{}:
	case <-ctx.Done():
		return nil, ctx.Err()
	}
	// Key preparation can advance while a domain waits for its slot. An unmeasured domain must
	// leave the idle measurement running so a later pass can send.
	if self.localMeasure() == nil {
		<-self.proving
		return nil, ErrSmtpProverUnmeasured
	}
	releaseHold := func() {}
	if self.args.SendHold != nil {
		releaseHold = self.args.SendHold()
	}
	return func() {
		releaseHold()
		<-self.proving
	}, nil
}

// One domain's send, from its first connection to its outcome, with every immediate reconnect §14.5 and
// DESIGN-DETAILS 3.7 allow, and the DSN an end gives.
func (self *SmtpSender) sendDomain(ctx context.Context, plan *smtpSendPlan, domainPlan *smtpDomainPlan, earlier *SmtpDomainOutcome, board *smtpOutcomeBoard) *SmtpDomainOutcome {
	message := plan.message
	domain := domainPlan.domain
	progress := domainPlan.progress
	outcome := &SmtpDomainOutcome{Domain: domain, progress: progress.record}
	remaining := func() []string { return progress.remaining(domainPlan.recipients) }
	pending := remaining()
	end := func(kind SmtpOutcomeKind, dsn *SmtpDsn) *SmtpDomainOutcome {
		outcome.Outcome = kind
		if kind != SmtpOutcomeTooLarge {
			outcome.progress = nil
		}
		outcome.UpdateTime = self.clock.Now()
		self.forgetDomainRetry(message.EffectKey, domain)
		if kind == SmtpOutcomeFailed && dsn != nil {
			// a failure's reason is one of this sender's own sentences, which names no address, host or domain
			self.log.Infof("[smtp]send %s: failed for good: %s\n", hex.EncodeToString(message.EffectKey), dsn.Reason)
		}
		if dsn != nil {
			self.depositDsn(ctx, plan, domain, dsn)
		}
		return outcome
	}
	// what the last try failed at, said with its wait at V(1)
	var cause error
	hold := func(next time.Time, held bool, reason string) *SmtpDomainOutcome {
		now := self.clock.Now()
		if !held {
			// past the give-up time: the message ends with a DSN
			return end(SmtpOutcomeFailed, &SmtpDsn{
				Outcome:    SmtpOutcomeFailed,
				Recipients: self.dsnRecipients(remaining(), smtpDsnStatusExpired, 0),
				Reason:     "It could not be delivered within " + smtpDurationText(self.settings.RetryGiveUpTimeout) + ". " + reason,
			})
		}
		outcome.Outcome = SmtpOutcomeDeferred
		outcome.progress = progress.record
		outcome.RetryAfter = max(next.Sub(now), 0)
		outcome.UpdateTime = now
		if cause != nil && self.log.V(1).Enabled() {
			self.log.Infof("[smtp]send %s: held for %s after %s\n", hex.EncodeToString(message.EffectKey), outcome.RetryAfter, cause)
		}
		return outcome
	}
	scheduled := func(reason string) *SmtpDomainOutcome {
		next, held := self.retry.Next(message.CreateTime, self.clock.Now())
		return hold(next, held, reason)
	}
	if plan.wire == nil {
		return end(SmtpOutcomeFailed, &SmtpDsn{
			Outcome:    SmtpOutcomeFailed,
			Recipients: self.dsnRecipients(remaining(), smtpDsnStatusOther, 0),
			Reason:     "The message's headers could not be brought into the form a provable send needs.",
		})
	}
	unconfirmed := func() *SmtpDomainOutcome {
		return end(SmtpOutcomeUnconfirmed, &SmtpDsn{
			Outcome:    SmtpOutcomeUnconfirmed,
			Recipients: self.dsnRecipients(remaining(), smtpDsnStatusUnconfirmed, 0),
			Reason:     "Its mail server had the whole message, and the connection ended before the server answered. Check with the recipient before you send it again.",
		})
	}
	if smtpOfferOpen(progress.record) {
		// an earlier attempt gave an MX the whole message and never wrote its answer
		return unconfirmed()
	}
	retryState := self.domainRetry(message.EffectKey, domain)
	// a lost connection says nothing of the receiving server, so its retry comes sooner than the schedule's
	// the schedule's next try, or one soon: reached says whether the edge had answered
	soonAgain := func(reached bool, reason string) *SmtpDomainOutcome {
		now := self.clock.Now()
		next, held := self.retry.Next(message.CreateTime, now)
		if wait, soon := retryState.lost(self.settings, reached); held && soon && now.Add(wait).Before(next) {
			next = now.Add(wait)
		}
		return hold(next, held, reason)
	}
	lost := func(reached bool) *SmtpDomainOutcome { return soonAgain(reached, "") }
	if len(pending) == 0 {
		if len(progress.record.Delivered) != 0 {
			return end(SmtpOutcomeSent, nil)
		}
		return end(SmtpOutcomeRefused, nil)
	}
	if message.givenUp {
		return hold(time.Time{}, false, "URnetwork held this network's outside mail through that time.")
	}
	// a retry's units: at most RetryUnitsPerMessagePerDay a UTC day
	isRetry := earlier != nil
	if isRetry {
		if allowed, nextDay := self.units.Allows(message.EffectKey, self.clock.Now()); !allowed {
			return hold(nextDay, nextDay.Before(self.retry.GiveUpTime(message.CreateTime)), "")
		}
	}

	mode, err := self.args.Pins.DomainMode(domain)
	if err != nil {
		return scheduled("")
	}
	if mode == SmtpModeUnknown {
		mode = SmtpModeBdat
	}
	groupMaxCount, err := self.args.Pins.EnvelopeGroupMaxCount(domain)
	if err != nil {
		return scheduled("")
	}
	release, err := self.takeProvingSlot(ctx)
	if errors.Is(err, ErrSmtpProverUnmeasured) {
		outcome.Outcome = SmtpOutcomeQueued
		outcome.UpdateTime = self.clock.Now()
		return outcome
	}
	if err != nil {
		cause = err
		return scheduled("")
	}
	defer release()
	keySets := self.keySets()
	if len(keySets) == 0 || self.localMeasure() == nil {
		outcome.Outcome = SmtpOutcomeQueued
		outcome.UpdateTime = self.clock.Now()
		return outcome
	}
	// the envelope as the edge derives it now, read once the slot is held so no wait for it can stale the read
	sender := message.Sender
	if self.args.Envelope != nil {
		sender, err = self.args.Envelope(ctx, plan.wire.HeaderFromDomain())
		if err != nil {
			// nothing has left for the edge: soon again, as a connection lost before it answered is
			cause = err
			return lost(false)
		}
	}

	keySetIndex := 0
	reconnected, envelopeRetried, resent := false, false, false
	retryOfSendId := retryState.retryOfSendId
	for {
		dsnCount, hardBounceCount := self.dsnCounts()
		locals := make([]string, 0, len(pending))
		for _, recipient := range pending {
			local, _, _ := SplitSmtpEnvelopeAddress(recipient)
			locals = append(locals, local)
		}
		connectionResult := self.connection.Run(ctx, &smtpConnectionArgs{
			EffectKey:             message.EffectKey,
			Wire:                  plan.wire,
			SenderAddress:         sender,
			RecipientDomain:       domain,
			RecipientLocals:       locals,
			Flags:                 message.Flags,
			MessageTl4Domains:     message.Tl4Domains,
			Mode:                  mode,
			RetryOfSendId:         retryOfSendId,
			KeySet:                keySets[keySetIndex],
			EnvelopeGroupMaxCount: groupMaxCount,
			Offer: func(ctx context.Context, sendId []byte) error {
				progress.offer(sendId)
				outcome.Outcome, outcome.UpdateTime = SmtpOutcomeQueued, self.clock.Now()
				board.set(outcome, earlier)
				return board.write(ctx)
			},
			DsnCount:        dsnCount,
			HardBounceCount: hardBounceCount,
		})
		cause = connectionResult.Err
		if connectionResult.OutcomeSent {
			self.dsnCountsSent(dsnCount, hardBounceCount)
		}
		if connectionResult.MailMayHaveGone() && (isRetry || reconnected || envelopeRetried || resent) {
			self.units.Spend(message.EffectKey, self.clock.Now())
		}
		if len(connectionResult.SendId) != 0 {
			retryOfSendId = connectionResult.SendId
			retryState.retryOfSendId = connectionResult.SendId
		}
		outcome.TlsLevel = connectionResult.TlsLevel
		outcome.Limit = connectionResult.Limit
		if connectionResult.Proof != nil && connectionResult.Proof.CheckMailRecords && self.args.CheckMailRecords != nil {
			self.args.CheckMailRecords()
		}
		if connectionResult.Proof != nil && connectionResult.Proof.Mode != 0 {
			outcome.Mode = SmtpMode(connectionResult.Proof.Mode)
			self.keepUpload(message.EffectKey, domain, plan.uploadByteCount(domainPlan, outcome.Mode))
		}
		if self.log.V(2).Enabled() {
			self.log.Infof("[smtp]send %s: %s\n", hex.EncodeToString(message.EffectKey), connectionResult.describe())
		}

		if connectionResult.Proof != nil && connectionResult.Proof.Unconfirmed {
			return unconfirmed()
		}
		// any other end is an answer, or came before the message's last record
		progress.answered()

		switch {
		case connectionResult.NoProver:
			outcome.Outcome = SmtpOutcomeQueued
			outcome.UpdateTime = self.clock.Now()
			return outcome
		case connectionResult.KeysRefused:
			if keySetIndex+1 < len(keySets) && keySetIndex == 0 {
				keySetIndex += 1
				continue
			}
			next, held := self.retry.Hold(message.CreateTime, self.clock.Now(), self.settings.KeysRetryTimeout)
			return hold(next, held, "")
		case connectionResult.EnvelopeRefused:
			// the edge's facts and this attempt's strict domains differ: the next attempt reads them again once the
			// edge's refresh has passed (QD-1154)
			next, held := self.retry.Hold(message.CreateTime, self.clock.Now(), self.settings.EnvelopeRetryTimeout)
			return hold(next, held, "")
		}
		switch connectionResult.PreambleCode {
		case protocol.SmtpPreambleCode_SMTP_PREAMBLE_CODE_UNSPECIFIED:
			if errors.Is(connectionResult.Err, ErrSmtpDkimPublishRefused) {
				return end(SmtpOutcomeFailed, &SmtpDsn{
					Outcome:    SmtpOutcomeFailed,
					Recipients: self.dsnRecipients(remaining(), smtpDsnStatusOther, 0),
					Reason:     "This device's signing key for the sender's domain was refused, so the message could not be signed.",
				})
			}
			if errors.Is(connectionResult.Err, ErrSmtpDkimSelectorUnserved) {
				// published, and not loaded by the name servers yet: the next pass finds it served. Past
				// DkimServeHoldTimeout they are not about to load it, and the schedule takes over
				const reason = "URnetwork's name servers do not serve this device's signing key yet."
				now := self.clock.Now()
				if retryState.unservedTime.IsZero() {
					retryState.unservedTime = now
				}
				if self.settings.DkimServeHoldTimeout <= now.Sub(retryState.unservedTime) {
					return scheduled(reason)
				}
				next, held := self.retry.Hold(message.CreateTime, now, self.settings.DkimServeRetryTimeout)
				return hold(next, held, reason)
			}
			if errors.Is(connectionResult.Err, ErrSmtpDkimSelectorUnanswered) {
				// a custom domain's first selector awaits the domain's answer (QD-1130), or our name servers could not
				// be asked: soon again, then less often, and named if it ends. A custom domain is looked up no more
				// often than DkimAnswerRetryInterval however soon the send comes back
				return soonAgain(false, "The sender's domain does not publish this device's signing key yet: a network admin adds the DKIM CNAME the network's DNS settings list.")
			}
			return lost(false)
		case protocol.SmtpPreambleCode_SMTP_PREAMBLE_HALTED, protocol.SmtpPreambleCode_SMTP_PREAMBLE_QUOTA,
			protocol.SmtpPreambleCode_SMTP_PREAMBLE_TRY_LATER:
			next, held := self.retry.Hold(message.CreateTime, self.clock.Now(), time.Duration(connectionResult.RetryAfterMillis)*time.Millisecond)
			return hold(next, held, "")
		case protocol.SmtpPreambleCode_SMTP_PREAMBLE_NO_MX, protocol.SmtpPreambleCode_SMTP_PREAMBLE_NO_TLS,
			protocol.SmtpPreambleCode_SMTP_PREAMBLE_DENIED:
			return end(SmtpOutcomeFailed, &SmtpDsn{
				Outcome:    SmtpOutcomeFailed,
				Recipients: self.dsnRecipients(remaining(), smtpDsnStatusOther, 0),
				Reason:     smtpPreambleEndReason(connectionResult.PreambleCode, message.Flags, plan.wire.HeaderFromDomain()),
			})
		case protocol.SmtpPreambleCode_SMTP_PREAMBLE_OK:
		default:
			return scheduled("")
		}

		if refusal := connectionResult.TlsRefusal; refusal != nil {
			if refusal.PolicyUnfetched {
				// the domain's own rules would have settled it: held until they can be read, as any failed attempt is
				if next, held := self.retry.Next(message.CreateTime, self.clock.Now()); held {
					return hold(next, held, "")
				}
			}
			if refusal.MxUnanswered {
				// this device's own lookup had no answer, which says nothing against the MX: no data, and the schedule's
				// next try asks again, until the message's end gives the DSN (§14.4)
				if next, held := self.retry.Next(message.CreateTime, self.clock.Now()); held {
					return hold(next, held, "")
				}
			}
			if refusal.Kind == SmtpTlsRefusalUnauthenticated && !refusal.PolicyUnfetched && !refusal.MxUnanswered {
				// the one refusal that the person may lift for the domain (MailClient.AllowUnauthenticated)
				outcome.TlsLevel = refusal.Level
			}
			return end(SmtpOutcomeTlsRefused, &SmtpDsn{
				Outcome:    SmtpOutcomeTlsRefused,
				Recipients: self.dsnRecipients(remaining(), SmtpTlsRefusalStatus, 0),
				Reason:     refusal.Reason(),
			})
		}
		if proofHold := connectionResult.ProofHold; proofHold != nil {
			next, held := self.retry.Hold(message.CreateTime, self.clock.Now(), proofHold.RetryAfter)
			return hold(next, held, "")
		}
		proof := connectionResult.Proof
		if proof == nil {
			// failed after the preamble's OK without saying how far: the MX may have seen MAIL
			return lost(true)
		}
		switch {
		case proof.RequireTlsMissing:
			return end(SmtpOutcomeTlsRefused, &SmtpDsn{
				Outcome:    SmtpOutcomeTlsRefused,
				Recipients: self.dsnRecipients(remaining(), smtpDsnStatusRequireTlsMissing, 0),
				Reason:     "The receiving mail server did not advertise REQUIRETLS after TLS was established.",
			})
		case proof.TooLarge:
			byteCount, _ := plan.wire.SignedByteCount(SmtpModeData, connectionResult.DkimSelector)
			outcome.ByteCount = byteCount
			if message.leavesTooLarge != nil && message.leavesTooLarge(byteCount) {
				// another host of the member's proves it: no end, so no DSN, which would have the person send again what
				// arrives. Deferred with its bytes and no cap is what tells the hosts so (smtpCapDeferredByteCount)
				outcome.Outcome = SmtpOutcomeDeferred
				outcome.UpdateTime = self.clock.Now()
				return outcome
			}
			outcome.CapByteCount = proof.DataProofByteCount
			return end(SmtpOutcomeTooLarge, &SmtpDsn{
				Outcome:      SmtpOutcomeTooLarge,
				Recipients:   self.dsnRecipients(remaining(), smtpDsnStatusTooLarge, 0),
				ByteCount:    outcome.ByteCount,
				CapByteCount: outcome.CapByteCount,
			})
		case proof.ReconnectByteCount != 0:
			if reconnected {
				return scheduled("")
			}
			// the other mode's count, once (plan-SMTP-preamble-byte-count)
			reconnected = true
			if mode == SmtpModeBdat {
				mode = SmtpModeData
			} else {
				mode = SmtpModeBdat
			}
			continue
		case proof.EnvelopeRetry:
			if envelopeRetried {
				return end(SmtpOutcomeFailed, &SmtpDsn{
					Outcome:    SmtpOutcomeFailed,
					Recipients: self.dsnRecipients(remaining(), smtpDsnStatusOther, 0),
					Reason:     "The receiving mail server's replies could not be proven, even one command at a time.",
				})
			}
			envelopeRetried = true
			groupMaxCount = self.settings.EnvelopeRetryGroupCount
			if err := self.args.Pins.RecordEnvelopeGroupCount(domain, connectionResult.MxHost, groupMaxCount); err != nil && self.log.V(1).Enabled() {
				self.log.Infof("[smtp]send %s: the envelope group count was not kept: %v\n", hex.EncodeToString(message.EffectKey), err)
			}
			continue
		case proof.Accepted:
			for _, recipient := range pending {
				progress.finish(recipient, true)
			}
			self.noteReach(message, pending, plan.wire, connectionResult)
			if len(remaining()) != 0 {
				return scheduled("")
			}
			return end(SmtpOutcomeSent, nil)
		}

		// An RCPT reply only speaks for that address. Zero means the command was never answered.
		code, _ := strconv.ParseUint(proof.RefusedCode, 10, 32)
		codes := proof.RecipientReplyCodes
		if len(codes) != 0 && len(codes) != len(pending) {
			return scheduled("")
		}
		// A failure before RCPT, or after all RCPT commands succeeded, applies to the attempted transaction.
		// The transcript starts with EHLO and MAIL. Replies to pipelined RCPTs after a refused MAIL
		// describe the failed transaction, even if they carry a separate bad-sequence status.
		mailRefused := len(proof.ReplyCodes) > 1 && (proof.ReplyCodes[1] < 200 || proof.ReplyCodes[1] >= 300)
		transaction := mailRefused || len(codes) == 0 || !slices.ContainsFunc(codes, func(reply uint32) bool { return reply < 200 || 300 <= reply })
		var taken []string
		var refused []*SmtpDsnRecipient
		for i, recipient := range pending {
			reply := uint32(code)
			if !transaction {
				reply = codes[i]
			}
			switch {
			case !transaction && 200 <= reply && reply < 300:
				taken = append(taken, recipient)
			case 500 <= reply && reply < 600:
				progress.finish(recipient, false)
				refused = append(refused, &SmtpDsnRecipient{Address: recipient, Status: smtpDsnStatusOfReply(reply), ReplyCode: reply})
			}
		}
		if len(refused) != 0 {
			self.depositDsn(ctx, plan, domain, &SmtpDsn{Outcome: SmtpOutcomeRefused, Recipients: refused})
		}
		if len(taken) > 0 && !resent {
			// Keep permanent replies before the next connection. A takeover during that connection
			// can still send to the accepted subset and to any address whose reply was temporary.
			if len(refused) > 0 {
				outcome.Outcome, outcome.UpdateTime = SmtpOutcomeQueued, self.clock.Now()
				board.set(outcome, earlier)
				if err := board.write(ctx); err != nil {
					return scheduled("")
				}
			}
			resent = true
			pending = taken
			continue
		}
		if len(remaining()) == 0 {
			if len(progress.record.Delivered) > 0 {
				return end(SmtpOutcomeSent, nil)
			}
			if len(refused) > 0 {
				outcome.ReplyCode = refused[0].ReplyCode
			}
			return end(SmtpOutcomeRefused, nil)
		}
		return scheduled("")
	}
}

// Tells the person of each recipient no RCPT carries, one DSN a domain as it was written: false where one was not
// deposited.
func (self *SmtpSender) refuseUnsendable(ctx context.Context, plan *smtpSendPlan) bool {
	domains := []string{}
	domainRecipients := map[string][]string{}
	for _, recipient := range plan.unsendable {
		domain := strings.ToLower(recipient[strings.LastIndexByte(recipient, '@')+1:])
		if domainRecipients[domain] == nil {
			domains = append(domains, domain)
		}
		domainRecipients[domain] = append(domainRecipients[domain], recipient)
	}
	deposited := true
	for _, domain := range domains {
		if !self.depositDsn(ctx, plan, domain, &SmtpDsn{
			Outcome:    SmtpOutcomeFailed,
			Recipients: self.dsnRecipients(domainRecipients[domain], smtpDsnStatusBadAddress, 0),
			Reason: "Internet mail from URnetwork cannot carry an address of this form: one with a quoted part, a letter outside " +
				"ASCII, a % or a !, or an IP address for its domain.",
		}) {
			deposited = false
		}
	}
	return deposited
}

// Ends a message none of whose recipients a transaction carries: its DSNs deposited. False where they were not, or
// where a recipient of it can still be sent to.
func (self *SmtpSender) endUnsendable(ctx context.Context, message *SmtpOutboundMessage) bool {
	plan, err := self.plan(message)
	if err != nil || len(plan.domains) != 0 {
		return false
	}
	return self.refuseUnsendable(ctx, plan)
}

// One DSN recipient a recipient, all under status.
func (self *SmtpSender) dsnRecipients(recipients []string, status string, replyCode uint32) []*SmtpDsnRecipient {
	dsnRecipients := make([]*SmtpDsnRecipient, 0, len(recipients))
	for _, recipient := range recipients {
		dsnRecipients = append(dsnRecipients, &SmtpDsnRecipient{Address: recipient, Status: status, ReplyCode: replyCode})
	}
	return dsnRecipients
}

// The DSN's account of an edge's refusal that ends the message.
func smtpPreambleEndReason(code protocol.SmtpPreambleCode, flags uint32, headerFromDomain string) string {
	switch code {
	case protocol.SmtpPreambleCode_SMTP_PREAMBLE_NO_MX:
		return "The recipient domain has no mail server that takes mail."
	case protocol.SmtpPreambleCode_SMTP_PREAMBLE_NO_TLS:
		return "None of the recipient domain's mail servers offers STARTTLS, which every send requires."
	}
	if burnerLabel, _, _ := strings.Cut(headerFromDomain, "."); flags&SmtpFlagBurner != 0 && mailBurnerLabelRefused(burnerLabel) {
		return "URnetwork sends no mail from this burner's address: its domain, after the @, starts with a brand's or a reserved word. " +
			"Give the burner a new address, by rotating it in Burner or with ur burner rotate, and send from that one."
	}
	return "URnetwork's sending edge refused this send."
}

// A whole number of days or hours, for a DSN's account.
func smtpDurationText(duration time.Duration) string {
	if duration%(24*time.Hour) == 0 {
		return fmt.Sprintf("%d days", duration/(24*time.Hour))
	}
	return fmt.Sprintf("%d hours", (duration+time.Hour-1)/time.Hour)
}

// Lowercase unpadded base32, the DSN's Message-ID and boundary alphabet.
var smtpDsnBase32 = base32.NewEncoding("abcdefghijklmnopqrstuvwxyz234567").WithPadding(base32.NoPadding)

// Fills dsn's common facts and deposits it to the sending mailbox. A DSN that cannot be made or deposited is
// logged with no name and dropped, and answers false: the outcome in or/ still says what happened.
func (self *SmtpSender) depositDsn(ctx context.Context, plan *smtpSendPlan, domain string, dsn *SmtpDsn) bool {
	random := make([]byte, 32)
	if _, err := cryptorand.Read(random); err != nil {
		return false
	}
	dsn.ReportingDomain = plan.envelopeDomain
	dsn.To = plan.dsnTo
	dsn.RecipientDomain = domain
	dsn.OriginalHeaders = plan.dsnHeaders
	dsn.ArrivalTime = plan.message.CreateTime
	dsn.Now = self.clock.Now()
	dsn.MessageId = smtpDsnBase32.EncodeToString(random[:16]) + "@" + plan.envelopeDomain
	dsn.Boundary = "dsn-" + smtpDsnBase32.EncodeToString(random[16:])
	encoded, err := dsn.Encode()
	if err == nil {
		err = self.args.Mailbox.DepositDsn(ctx, plan.message.EffectKey, encoded)
	}
	if err != nil {
		self.log.Warningf("[smtp]send %s: a dsn was not deposited: %v\n", hex.EncodeToString(plan.message.EffectKey), err)
		return false
	}
	self.NoteDsn(dsn.Outcome != SmtpOutcomeTooLarge && dsn.Outcome != SmtpOutcomeUnconfirmed)
	return true
}

// §16.8's receipt notes for the recipients an MX took. A note the receipts refuse is logged and holds nothing
// back.
func (self *SmtpSender) noteReach(message *SmtpOutboundMessage, recipients []string, wire *SmtpWireMessage, sent *SmtpConnectionResult) {
	if self.args.Reach == nil || self.args.ReachGrant == nil {
		return
	}
	byteCount, _ := wire.SignedByteCount(SmtpModeBdat, sent.DkimSelector)
	for _, note := range smtpReachNotes(self.args.ReachGrant(message), recipients, byteCount, sent.MxHost) {
		if err := self.args.Reach(note); err != nil {
			self.log.Warningf("[smtp]send %s: a reach receipt was refused: %v\n", hex.EncodeToString(message.EffectKey), err)
		}
	}
}
