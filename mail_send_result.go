//go:build !sidecar_http && !ios_extension

// A send's check and its results by send_id, and the mail_send a member's device raises from or/ (§14.5's Check and
// outcomes, §15.7's or/, §15.10's step 4, §18.5's CheckSend, GetSendResult and mail_send; QD-1122, owner decisions 125
// and 288; D-SDK-31, FS-123, I-13):
//
//	check     the message Send would make of a draft: its plan (mail_send.go), so a draft Send refuses is refused
//	          alike; a random send id named in its Message-ID, as internet mail names one; Bcc gone; the internet
//	          recipients alone; a fresh effect key standing for the use's, which only the gate draws; and an envelope
//	          sender of the bounce address's form, which a check reads only for its form, so none is made for it. The
//	          bound sender (MailBinding.Sender) checks it at this host's own cap and measure where it proves. A host
//	          with none checks it with an SmtpSender of its own over the member's mailbox and no prover, which reads
//	          the cap and the pricing measure from the member's consented prover hosts' p/ records and the modes from
//	          or/ alone, since a host that sends nothing has met no MX: its pins are empty, and it dials nothing.
//	          Nothing is signed, kept, deposited or queued, and no gate is asked
//	result    the composing device's pending whole change first (QD-1897), told as failed where the mailbox's holder
//	          refused it (mail_send_copy_refused.go), else the member's or/ record whose
//	          send_id is the send's: the one the watch's last read names, else each
//	          record read until one does; else an o/ entry whose Message-ID names the send, signed by a consented
//	          device of the member as SmtpOutboxRunner holds it, answered by its or/ record where one stands under its
//	          key, naming no send as an older writer's would, and else queued at each of its domains from its
//	          creation, no prover host having started it; else ErrMailSendUnknown. A record or entry that could not be
//	          read leaves the answer untold, its error, never unknown
//	watch     while mail is on, one goroutine a component run reconciles conflicted copies and reads the member's
//	          or/ at once, at each queued o/ conflict, once its subscription to or/ stands and at each change it
//	          hears of, at each Resync and each SendWatchInterval, and raises mail_send {send_id}
//	          once for each domain whose outcome differs from its last read of that record, the outcome's time aside,
//	          as SmtpSender raises one for each outcome it changes; a record that names no send raises none. A read
//	          or a subscription that is refused, as before the device holds the mailbox's key, is asked for again
//	          from SendWatchRetryInterval on
//	last read kept in the component's sealed store within SendWatchStateMaxByteCount, raised first and kept after, so a
//	          restart raises only what changed since and a crash between repeats an event rather than losing one; a
//	          record gone from or/ leaves it, and one that could not be read keeps its last read until it can be. It is
//	          a sorted run on disk, by shard and name, which each read merges with or/ in the same order, a shard's
//	          names and a record at a time, so neither read is held (R-EVS-14, owner decision 815, item D). A read past
//	          the bound is kept for its own process alone; one whose run could not be written leaves the last standing,
//	          and the next read raises again what this one raised, a cue that claims nothing more
//	baseline  with no last read kept, as at a device's first start or once the read outgrew its bound, the first read
//	          is kept and raises nothing, so a member's 30 days of sends do not announce themselves to a new device
//
// Every device of the member that runs the component raises from or/, the composing device among them (§15.10's step
// 4), so a desktop app's daemon follows its phone's sends as the phone does (§18.5). A prover host whose composition
// gives its sender Events also raises from Send for what it writes, so an app there may hear one change twice: a
// mail_send is a cue to read GetSendResult again and claims nothing more. A raw submission keeps its client's
// Message-ID, so its record names no send and nothing here follows it. Nothing here logs an address, a domain or a
// send's id (I-13). Safe for concurrent use.
//
// Off the sidecar_http leg, whose Worker sends no mail (mail_send_result_http.go is its twin).

package sidecar

import (
	"bufio"
	"bytes"
	"context"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"slices"
	"strings"
	"sync"

	"github.com/urnetwork/sidecar/protocol/bridge"
)

var (
	// The dialer of a check's own sender, which dials nothing: a sender with no prover only queues.
	errMailCheckDials = errors.New("mail: a send's check dials no edge")
	// A check's own sender's store, which keeps no pins.
	errMailCheckStoreReadOnly = errors.New("mail: a send's check keeps nothing")
)

// See MailClient.CheckSend and the file header's check row.
func (self *MailClient) checkSend(ctx context.Context, args *MailSendArgs) (*SmtpSendCheck, error) {
	plan, err := self.planSend(ctx, args)
	if err != nil {
		return nil, err
	}
	outside := plan.outsideRecipients()
	if len(outside) == 0 {
		// mail to the network's own addresses alone: nothing of it goes through §14
		return &SmtpSendCheck{Domains: []*SmtpDomainCheck{}}, nil
	}
	now := self.clock.Now()
	sendId := newMailOutboxSendId()
	// the message built in a blob of the check's budget and read at offsets, as a send's is (owner decision 815)
	// without its files, which the check counts by their sizes: a pause in the typing reads none of them again
	draft := mailSendCopyArgs(args)
	draft.Files = nil
	content, err := (&mailSendContent{draft: draft}).message(self, plan, MailOutboxMessageId(sendId, plan.fromDomain), now, self.newBlobBudget())
	if err != nil {
		return nil, fmt.Errorf("%w: %w", ErrMailSendInvalid, err)
	}
	defer content.Close()
	sendable, err := mailSendStripBcc(content)
	if err != nil {
		return nil, fmt.Errorf("%w: %w", ErrMailSendInvalid, err)
	}
	message := &SmtpOutboundMessage{
		EffectKey:  mailSendStandingEffectKey(),
		SendId:     sendId,
		Sender:     MailBounceAddress(MailZone{Root: plan.row.Root, Net: plan.row.Label}, newMailBounceToken()),
		Recipients: outside,
		Source:     sendable,
		CreateTime: now,

		checkByteCount: mailSendFilesByteCount(args.Files),
	}
	if plan.binding.Sender != nil {
		return plan.binding.Sender.Check(ctx, message)
	}
	sender, err := self.checkSender(plan)
	if err != nil {
		return nil, err
	}
	defer sender.Close()
	return sender.Check(ctx, message)
}

// The sender a check runs on where none is bound (the file header's check row): no prover, empty pins, a dialer that
// dials nothing and a policy no check consults, over the member's mailbox, holding p/ to the member's consented
// devices. Close ends it.
func (self *MailClient) checkSender(plan *mailSendPlan) (*SmtpSender, error) {
	mailboxId, err := self.mailboxId()
	if err != nil {
		return nil, err
	}
	state := plan.binding.Engine.State()
	if state == nil {
		return nil, ErrMailUnbound
	}
	memberId, ok := mailMemberOf(state, self.sidecarId)
	if !ok {
		return nil, ErrMailNoMailbox
	}
	settings := self.smtpSenderSettings()
	pins := NewSmtpPinStore(mailCheckStore{}, settings, self.clock, self.log)
	return NewSmtpSender(&SmtpSenderArgs{
		Dialer:  mailCheckDialer{},
		Policy:  NewSmtpTlsPolicy(nil, nil, pins, nil, nil, nil, nil, settings, self.clock),
		Pins:    pins,
		Dkim:    NewSmtpDkimKeys(nil, nil, settings, self.clock, self.log),
		Mailbox: newMailSmtpMailbox(plan.parts.store(mailboxId), nil, nil, self.outboxSettings(), self.clock),
		// where a large check's assembly writes its body, never holding it whole (owner decision 815)
		Store: self.store,
		MemberDevice: func(sidecarId Id) bool {
			return state.ConsentedFor(sidecarId, memberId)
		},
		Settings: settings,
		Clock:    self.clock,
		Log:      self.log,
	})
}

// The sender settings a check runs on: its Sidecar's, for a client made over one, else the one default.
func (self *MailClient) smtpSenderSettings() *SmtpSenderSettings {
	if sidecar := self.sidecar; sidecar != nil && sidecar.settings != nil && sidecar.settings.Connect != nil && sidecar.settings.Connect.SmtpSender != nil {
		return sidecar.settings.Connect.SmtpSender
	}
	return DefaultSmtpSenderSettings()
}

// The dialer of a check's own sender: it dials nothing, since a sender with no prover only queues.
type mailCheckDialer struct{}

// See SmtpEdgeDialer: never a stream.
func (self mailCheckDialer) DialSmtpEdge(ctx context.Context) (SmtpEdgeStream, error) {
	return nil, errMailCheckDials
}

// The pin store's store for a check's own sender: it holds nothing and keeps nothing, so every domain's mode comes
// from or/ (the file header's check row).
type mailCheckStore struct{}

// See SidecarStore: nothing is there.
func (self mailCheckStore) Open(name string) (io.ReadCloser, error) {
	return nil, ErrSidecarStoreAbsent
}

// See SidecarStore: refused, since a check keeps nothing.
func (self mailCheckStore) Create(name string) (SidecarStoreWriter, error) {
	return nil, errMailCheckStoreReadOnly
}

// See SidecarStore: nothing to take away.
func (self mailCheckStore) Remove(name string) error {
	return nil
}

// See SidecarStore: no file.
func (self mailCheckStore) List(prefix string) ([]SidecarStoreEntry, error) {
	return []SidecarStoreEntry{}, nil
}

// See SidecarStore: the same empty store.
func (self mailCheckStore) Directory(name string, class string) (SidecarStore, error) {
	return self, nil
}

// The member's mailbox as or/ and o/ are read here, and the identity key of each consented device of the member,
// which an o/ entry's signature is held to as SmtpOutboxRunner holds it. ErrMailNoMailbox for a device with no mailbox
// of its own.
func (self *MailClient) sendMailbox() (*mailSmtpMailbox, func(sidecarId Id) []byte, error) {
	_, parts, state, err := self.state()
	if err != nil {
		return nil, nil, err
	}
	memberId, ok := mailMemberOf(state, self.sidecarId)
	if !ok {
		return nil, nil, ErrMailNoMailbox
	}
	mailboxId, err := self.mailboxId()
	if err != nil {
		return nil, nil, err
	}
	memberDeviceKey := func(sidecarId Id) []byte {
		return mailMemberDeviceKey(state, sidecarId, memberId)
	}
	return newMailSmtpMailbox(parts.store(mailboxId), nil, nil, self.outboxSettings(), self.clock), memberDeviceKey, nil
}

// The identity key of a consented device of the member, which an o/ entry's signature and a p/ record's host are held
// to; nil for any other sidecar. Asked of the state's view: a verified log's index keeps each row's facts without the
// key (AclState.indexSidecars), which the row names by its hash alone.
func mailMemberDeviceKey(state *AclState, sidecarId Id, memberId Id) []byte {
	if !state.ConsentedFor(sidecarId, memberId) {
		return nil
	}
	admission := state.view.Sidecar(sidecarId)
	if admission == nil || len(admission.IdentityKey) != bridge.SigningPublicKeyByteCount {
		return nil
	}
	return bytes.Clone(admission.IdentityKey)
}

// See MailClient.SendResult and the file header's result row: what the member's mailbox holds, with what a queued one
// uploads where this device's sender has taken it up.
func (self *MailClient) sendResult(ctx context.Context, sendId Id) (*SmtpSendResult, error) {
	result, err := self.readSendResult(ctx, sendId)
	if err != nil {
		return nil, err
	}
	if binding, _, err := self.bound(); err == nil {
		if sender, ok := binding.Sender.(*SmtpSender); ok && sender != nil {
			sender.fillUploads(result.EffectKey, result.Domains)
		}
	}
	return result, nil
}

// The send's outcomes as the member's mailbox holds them.
func (self *MailClient) readSendResult(ctx context.Context, sendId Id) (*SmtpSendResult, error) {
	if sendId == (Id{}) {
		return nil, fmt.Errorf("%w: no send_id", ErrMailSendInvalid)
	}
	mailbox, memberDeviceKey, err := self.sendMailbox()
	if err != nil {
		return nil, err
	}
	if pending, err := self.pendingSentResult(ctx, mailbox, sendId); err != nil || pending != nil {
		return pending, err
	}
	// the record the watch's last read names, at one read
	if effectKey, ok := self.sendWatchState().effectKeyOf(sendId); ok {
		named, outcomes, err := mailbox.ReadSendOutcomes(ctx, effectKey)
		switch {
		case err == nil && named == sendId:
			return &SmtpSendResult{EffectKey: effectKey, Domains: outcomes}, nil
		case err != nil && !errors.Is(err, ErrSmtpMailboxNotFound):
			return nil, err
		}
	}
	// else every record, a read that fails leaving the answer untold rather than unknown
	var unread error
	effectKeys, err := mailbox.ListOutcomes(ctx)
	if err != nil {
		return nil, err
	}
	for _, effectKey := range effectKeys {
		named, outcomes, err := mailbox.ReadSendOutcomes(ctx, effectKey)
		switch {
		case errors.Is(err, ErrSmtpMailboxNotFound):
		case err != nil:
			if unread == nil {
				unread = err
			}
		case named == sendId:
			return &SmtpSendResult{EffectKey: effectKey, Domains: outcomes}, nil
		}
	}
	// else an entry still in o/
	outboxKeys, err := mailbox.ListOutbox(ctx)
	if err != nil {
		return nil, err
	}
	for _, effectKey := range outboxKeys {
		message, err := self.outboxSend(ctx, mailbox, memberDeviceKey, effectKey)
		if err != nil {
			if unread == nil {
				unread = err
			}
			continue
		}
		if message != nil && message.SendId == sendId {
			return outboxSendResult(ctx, mailbox, effectKey, message)
		}
	}
	if unread != nil {
		return nil, unread
	}
	return nil, ErrMailSendUnknown
}

// The message of the o/ entry under effectKey, its envelope alone to read on: nil for an entry that is gone, is not of
// its format, or that no consented device of the member signed, which names none of the member's sends.
func (self *MailClient) outboxSend(ctx context.Context, mailbox *mailSmtpMailbox, memberDeviceKey func(sidecarId Id) []byte, effectKey []byte) (*SmtpOutboundMessage, error) {
	file, err := mailbox.ReadOutbox(ctx, effectKey)
	if errors.Is(err, ErrSmtpMailboxNotFound) || errors.Is(err, ErrMailOutboxFileInvalid) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	// the entry's message hashed from the blob it was read into, which goes back once verified
	verified, err := verifySmtpOutboxEntry(file, memberDeviceKey)
	file.Close()
	if errors.Is(err, ErrSmtpOutboxEntryRefused) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	return verified.Message, nil
}

// The outcomes of the o/ entry under effectKey, whose message outboxSend answered: its or/ record's, which a host may
// have written since the records were read or written naming no send, else queued at each of its domains.
func outboxSendResult(ctx context.Context, mailbox *mailSmtpMailbox, effectKey []byte, message *SmtpOutboundMessage) (*SmtpSendResult, error) {
	_, outcomes, err := mailbox.ReadSendOutcomes(ctx, effectKey)
	if err == nil {
		return &SmtpSendResult{EffectKey: effectKey, Domains: outcomes}, nil
	}
	if !errors.Is(err, ErrSmtpMailboxNotFound) {
		return nil, err
	}
	result := &SmtpSendResult{EffectKey: bytes.Clone(effectKey), Domains: []*SmtpDomainOutcome{}}
	for _, recipient := range message.Recipients {
		_, domain, ok := SplitSmtpEnvelopeAddress(recipient)
		if !ok || slices.ContainsFunc(result.Domains, func(outcome *SmtpDomainOutcome) bool { return outcome.Domain == domain }) {
			continue
		}
		result.Domains = append(result.Domains, &SmtpDomainOutcome{Domain: domain, Outcome: SmtpOutcomeQueued, UpdateTime: message.CreateTime})
	}
	return result, nil
}

// The send watch on a client (the file header's watch, last read and baseline rows). Safe for concurrent use.
type mailSendWatch struct {
	// one read of or/ at a time, so two reads never raise one change twice
	passLock sync.Mutex
	// a read is due at once: buffered 1, so wakes between two reads are one
	wake chan struct{}
	// the client's sealed store, which holds the last read
	store SidecarStore

	stateLock sync.Mutex
	// the component run whose goroutine follows or/
	run *mailComponentRun
	// the file this process's last read is in: mailSendWatchFileName, or mailSendWatchHereFileName past its bound;
	// "" before this process's first read, which takes the one kept for restarts, if any, as its last
	lastName string
	started  bool
}

// One or/ record as the watch last read it: the send it names, and each domain's outcome but its time.
type mailSendWatchRecord struct {
	SendId   Id                      `json:"send_id"`
	Outcomes []*mailSendWatchOutcome `json:"outcomes"`
}

// One domain's outcome but its time: what SmtpSender's smtpOutcomeSame compares.
type mailSendWatchOutcome struct {
	Domain           string `json:"domain"`
	Outcome          uint32 `json:"outcome"`
	Mode             uint32 `json:"mode,omitempty"`
	ByteCount        uint64 `json:"byte_count,omitempty"`
	CapByteCount     uint64 `json:"cap_byte_count,omitempty"`
	ReplyCode        uint32 `json:"reply_code,omitempty"`
	RetryAfterMillis int64  `json:"retry_after_ms,omitempty"`
	TlsLevel         uint32 `json:"tls_level,omitempty"`
	// the plan's limit it is deferred at
	Limit QuotaRefusal `json:"limit,omitzero"`
}

// outcome as the watch compares it.
func mailSendWatchOutcomeOf(outcome *SmtpDomainOutcome) *mailSendWatchOutcome {
	limit := QuotaRefusal{}
	if outcome.Limit != nil {
		limit = *outcome.Limit
	}
	return &mailSendWatchOutcome{
		Limit:            limit,
		Domain:           outcome.Domain,
		Outcome:          uint32(outcome.Outcome),
		Mode:             uint32(outcome.Mode),
		ByteCount:        outcome.ByteCount,
		CapByteCount:     outcome.CapByteCount,
		ReplyCode:        outcome.ReplyCode,
		RetryAfterMillis: outcome.RetryAfter.Milliseconds(),
		TlsLevel:         uint32(outcome.TlsLevel),
	}
}

// How many of this record's domains say something else than last's, a domain last does not hold among them.
func (self *mailSendWatchRecord) changedCount(last *mailSendWatchRecord) int {
	count := 0
	for _, outcome := range self.Outcomes {
		index := -1
		if last != nil && last.SendId == self.SendId {
			index = slices.IndexFunc(last.Outcomes, func(lastOutcome *mailSendWatchOutcome) bool { return lastOutcome.Domain == outcome.Domain })
		}
		if index < 0 || *last.Outcomes[index] != *outcome {
			count += 1
		}
	}
	return count
}

// Whether two records say the same.
func (self *mailSendWatchRecord) same(other *mailSendWatchRecord) bool {
	return other != nil && self.SendId == other.SendId && slices.EqualFunc(self.Outcomes, other.Outcomes, func(a *mailSendWatchOutcome, b *mailSendWatchOutcome) bool {
		return *a == *b
	})
}

// Makes the next read due at once, without waiting.
func (self *mailSendWatch) wakeUp() {
	select {
	case self.wake <- struct{}{}:
	default:
	}
}

// EVS reports every path in a refused change after recording its terminal state. Only the o/ event
// wakes this watch. No work depends on the event surviving a restart or a full event buffer.
func (self *mailSendWatch) onConflict(event SidecarEvent) {
	if event.Kind == SidecarEventEvsConflict && event.RequestId != nil && strings.HasPrefix(event.Path, mailOutboxFamily+"/") {
		self.wakeUp()
	}
}

// The file the last read is in: this process's, else the one kept for restarts; "" for none.
func (self *mailSendWatch) lastReadName() string {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	if self.started {
		return self.lastName
	}
	return mailSendWatchFileName
}

// The effect key of the record the last read names sendId in, false for none: the run read forward until it does.
func (self *mailSendWatch) effectKeyOf(sendId Id) ([]byte, bool) {
	name := self.lastReadName()
	if name == "" {
		return nil, false
	}
	run, err := openMailSendWatchRun(self.store, name)
	if err != nil || run == nil {
		return nil, false
	}
	defer run.close()
	for {
		key, record, ok, err := run.next()
		if err != nil || !ok {
			return nil, false
		}
		if record.SendId != sendId {
			continue
		}
		_, recordName, _ := strings.Cut(key, "/")
		effectKey, err := evsTokenEncoding.DecodeString(recordName)
		if err != nil || len(effectKey) != mailEffectKeyByteCount {
			return nil, false
		}
		return effectKey, true
	}
}

// The client's send watch, made at the first call.
func (self *MailClient) sendWatchState() *mailSendWatch {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	watch, ok := self.sendWatch.(*mailSendWatch)
	if !ok {
		watch = &mailSendWatch{wake: make(chan struct{}, 1), store: self.store}
		self.sendWatch = watch
	}
	return watch
}

// Makes the send watch's next read due at once, where one runs: what Resync and a test's step wake.
func (self *MailClient) wakeSends() {
	self.sendWatchState().wakeUp()
}

// Starts run's send watch, once a run: the component's outcomes step calls it at each pass while mail is on
// (mail_send_queue.go).
func (self *MailClient) followSends(run *mailComponentRun) {
	watch := self.sendWatchState()
	start := func() bool {
		watch.stateLock.Lock()
		defer watch.stateLock.Unlock()
		if watch.run == run {
			return false
		}
		watch.run = run
		return true
	}()
	if start {
		go self.runSendWatch(run, watch)
	}
}

// The watch's goroutine for run (the file header's watch row): a read at once, then one at each wake and each
// SendWatchInterval until run ends, its subscription to the member's or/ following the mailbox each read resolves. A
// read that failed is made again sooner.
func (self *MailClient) runSendWatch(run *mailComponentRun, watch *mailSendWatch) {
	if self.sidecar != nil {
		remove := self.sidecar.AddEventCallback(watch.onConflict)
		defer remove()
	}
	followedRepoId := Id{}
	var stopFollow func()
	defer func() {
		if stopFollow != nil {
			stopFollow()
		}
	}()
	settings := self.outboxSettings()
	retry := settings.SendWatchRetryInterval
	for {
		wait := settings.SendWatchInterval
		if _, err := self.passSendWatch(run.ctx); err == nil {
			retry = settings.SendWatchRetryInterval
		} else {
			wait, retry = min(retry, wait), min(2*retry, wait)
			if run.ctx.Err() == nil && self.log.V(1).Enabled() {
				self.log.Infof("[mail]the send watch did not read or/: %v", err)
			}
		}
		if mailboxId, err := self.mailboxId(); err == nil && mailboxId != followedRepoId {
			if stopFollow != nil {
				stopFollow()
			}
			followedRepoId = mailboxId
			stopFollow = self.followOutcomes(run.ctx, mailboxId, watch.wakeUp)
		}
		select {
		case <-run.ctx.Done():
			return
		case <-watch.wake:
		case <-self.clock.After(wait):
		}
	}
}

// What parts over evs add for the watch: a subscription to paths of a repo's refs, each change a call of changed.
type mailClientFollower interface {
	follow(ctx context.Context, repoId Id, paths []string, changed func()) (func(), error)
}

// See mailClientFollower. changed runs on the subscriber's goroutine, which must not block.
func (self *mailEvsClientParts) follow(ctx context.Context, repoId Id, paths []string, changed func()) (func(), error) {
	subscription, err := self.evs.Repo(repoId).Subscribe(ctx, &EvsSubscribeArgs{
		Paths:   paths,
		Changes: func(change *EvsRepoChange) { changed() },
	})
	if err != nil {
		return nil, err
	}
	return subscription.Close, nil
}

// A subscription to mailboxId's or/ whose changes call wake, leased on a goroutine of its own, since a lease may wait
// on evs, and asked for again while it is refused; nil where the parts follow nothing, as a test's stand-ins. It calls
// wake once it stands, for what changed after the last read and before it. What it answers ends the subscription and
// waits for its goroutine.
func (self *MailClient) followOutcomes(ctx context.Context, mailboxId Id, wake func()) func() {
	_, parts, err := self.bound()
	if err != nil {
		return nil
	}
	follower, ok := parts.(mailClientFollower)
	if !ok {
		return nil
	}
	followCtx, cancel := context.WithCancel(ctx)
	ended := make(chan struct{})
	go func() {
		defer close(ended)
		settings := self.outboxSettings()
		retry := settings.SendWatchRetryInterval
		for {
			stop, err := follower.follow(followCtx, mailboxId, []string{mailOutcomeFamily}, wake)
			if err == nil {
				wake()
				<-followCtx.Done()
				stop()
				return
			}
			if followCtx.Err() == nil && self.log.V(1).Enabled() {
				self.log.Infof("[mail]the send watch follows or/ on its interval alone for now: %v", err)
			}
			select {
			case <-followCtx.Done():
				return
			case <-self.clock.After(retry):
			}
			retry = min(2*retry, settings.SendWatchInterval)
		}
	}()
	return func() {
		cancel()
		<-ended
	}
}

// One read of the member's or/ (the file header's watch row), between its two barriers: each record that names a send
// compared with the last read, one mail_send raised for each domain whose outcome changed, then the read kept. The
// number raised.
func (self *MailClient) passSendWatch(ctx context.Context) (int, error) {
	watch := self.sendWatchState()
	watch.passLock.Lock()
	defer watch.passLock.Unlock()
	testHookBarrier("mail.send.watch.before", "")
	// every wake until now is this read's
	select {
	case <-watch.wake:
	default:
	}
	retryErr := self.followSentChanges(ctx)
	raised, err := self.readSendWatch(ctx, watch)
	testHookBarrier("mail.send.watch.after", "")
	return raised, errors.Join(err, retryErr)
}

// See passSendWatch, under its pass lock. The read merges or/ with the last read, both in their sorted order, shard by
// shard and name by name, raising as it goes and writing the next read as it merges (the file header's last read row),
// so neither read is held: a shard's names at a time and a record at a time are.
func (self *MailClient) readSendWatch(ctx context.Context, watch *mailSendWatch) (int, error) {
	mailbox, _, err := self.sendMailbox()
	if err != nil {
		return 0, err
	}
	lastName := watch.lastReadName()
	if !watch.isStarted() {
		// a restart: a read past its bound was kept for the process that made it alone, and the JSON of before reads
		// as none, so this read is a baseline where nothing else is kept
		self.store.Remove(mailSendWatchHereFileName)
		self.store.Remove(mailSendWatchLegacyFileName)
	}
	var last *mailSendWatchRun
	if lastName != "" {
		if last, err = openMailSendWatchRun(self.store, lastName); errors.Is(err, errMailSendWatchRunLost) {
			last, err = nil, nil
		}
		if err != nil {
			return 0, err
		}
	}
	baseline := last == nil
	defer last.close()
	binding, _, _ := self.bound()
	raised := 0
	changed := baseline
	written := int64(0)
	next, err := self.store.Create(mailSendWatchNextFileName)
	if err != nil {
		return 0, err
	}
	defer next.Close()
	out := bufio.NewWriterSize(&mailSendWatchCounter{writer: next, count: &written}, 32*1024)
	if _, err := out.Write(mailSendWatchFileMagic); err != nil {
		return 0, err
	}
	// the last read's record at lastKey, its keys taken in order as the merge reaches them
	lastKey, lastRecord, lastOk := "", (*mailSendWatchRecord)(nil), false
	advance := func() error {
		if last == nil {
			lastOk = false
			return nil
		}
		var err error
		lastKey, lastRecord, lastOk, err = last.next()
		if errors.Is(err, errMailSendWatchRunLost) {
			// what is left of a run that does not decode is no last read
			lastOk = false
			return nil
		}
		return err
	}
	if err := advance(); err != nil {
		return 0, err
	}
	err = mailbox.eachSharded(ctx, mailOutcomeFamily, mailEffectKeyByteCount, func(shard string, effectKeys [][]byte) error {
		for _, effectKey := range effectKeys {
			key := shard + "/" + mailBinaryName(effectKey)
			var kept *mailSendWatchRecord
			for lastOk && lastKey <= key {
				if lastKey == key {
					kept = lastRecord
				} else {
					// gone from or/: its last read leaves with it
					changed = true
				}
				if err := advance(); err != nil {
					return err
				}
			}
			sendId, outcomes, err := mailbox.ReadSendOutcomes(ctx, effectKey)
			switch {
			case errors.Is(err, ErrSmtpMailboxNotFound):
				changed = changed || kept != nil
				continue
			case err != nil:
				// unread this time: its last read stands until a read can tell
				if kept != nil {
					if err := writeMailSendWatchRecord(out, key, kept); err != nil {
						return err
					}
				}
				continue
			case sendId == (Id{}):
				changed = changed || kept != nil
				continue
			}
			record := &mailSendWatchRecord{SendId: sendId, Outcomes: []*mailSendWatchOutcome{}}
			for _, outcome := range outcomes {
				record.Outcomes = append(record.Outcomes, mailSendWatchOutcomeOf(outcome))
			}
			if !record.same(kept) {
				changed = true
			}
			// raised before the read is kept, so a crash between repeats an event and loses none
			if !baseline {
				for range record.changedCount(kept) {
					raised += 1
					if binding != nil && binding.Event != nil {
						eventSendId := sendId
						binding.Event(SidecarEvent{Kind: SidecarEventMailSend, SendId: &eventSendId})
					}
				}
			}
			if err := writeMailSendWatchRecord(out, key, record); err != nil {
				return err
			}
		}
		return nil
	})
	if err != nil {
		return raised, err
	}
	// what the last read holds past every record of or/ is gone from it
	changed = changed || lastOk
	last.close()
	if !changed {
		return raised, nil
	}
	if err := out.Flush(); err != nil {
		self.log.Warningf("[mail]the send watch's last read was not kept: %v", err)
		return raised, nil
	}
	if err := next.Commit(); err != nil {
		self.log.Warningf("[mail]the send watch's last read was not kept: %v", err)
		return raised, nil
	}
	// kept for restarts within its bound; past it, for this process alone, and a restart takes a baseline
	keptName, dropName := mailSendWatchFileName, mailSendWatchHereFileName
	if int64(self.outboxSettings().SendWatchStateMaxByteCount) < written {
		keptName, dropName = mailSendWatchHereFileName, mailSendWatchFileName
	}
	if err := mailSendWatchReplace(self.store, mailSendWatchNextFileName, keptName); err != nil {
		self.log.Warningf("[mail]the send watch's last read was not kept: %v", err)
		return raised, nil
	}
	self.store.Remove(dropName)
	watch.keep(keptName)
	return raised, nil
}

// Whether this process has made a read.
func (self *mailSendWatch) isStarted() bool {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	return self.started
}

// The file this process's last read is in, from now on.
func (self *mailSendWatch) keep(name string) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.lastName, self.started = name, true
}

// The send watch's last read in the component's sealed store (the file header's last read row): the run kept for
// restarts, the run past its bound that only its own process reads, the next run while it is written, and the JSON
// of before, which a restart removes.
const (
	mailSendWatchFileName       = "sends.run"
	mailSendWatchHereFileName   = "sends.run.here"
	mailSendWatchNextFileName   = "sends.run.next"
	mailSendWatchLegacyFileName = "sends.json"
)

// What leads a last read's run (a format value).
var mailSendWatchFileMagic = []byte("URSWAT01")

// The most bytes of one record's key and of its value in a run: past every key or/ names and every record it holds.
const (
	mailSendWatchKeyMaxByteCount    = 256
	mailSendWatchRecordMaxByteCount = 256 * 1024
)

// A last read's run that does not decode: cut short, out of order or not of its format. It reads as no last read.
var errMailSendWatchRunLost = errors.New("mail: a send watch run that does not decode")

// A writer that counts what passes through it into count.
type mailSendWatchCounter struct {
	writer io.Writer
	count  *int64
}

// Writes p on, adding what passed to count.
func (self *mailSendWatchCounter) Write(p []byte) (int, error) {
	n, err := self.writer.Write(p)
	*self.count += int64(n)
	return n, err
}

// One record of a run: u16 the key's length, the key, u32 the record's JSON's length, the JSON.
func writeMailSendWatchRecord(out io.Writer, key string, record *mailSendWatchRecord) error {
	value, err := json.Marshal(record)
	if err != nil {
		return err
	}
	frame := binary.BigEndian.AppendUint16(nil, uint16(len(key)))
	frame = append(frame, key...)
	frame = binary.BigEndian.AppendUint32(frame, uint32(len(value)))
	if _, err := out.Write(frame); err != nil {
		return err
	}
	_, err = out.Write(value)
	return err
}

// A last read's run read forward, a record at a time, each key past the one before.
type mailSendWatchRun struct {
	closer   io.Closer
	reader   *bufio.Reader
	previous string
	started  bool
}

// The run name holds: nil, with no error, where none stands; errMailSendWatchRunLost where it is not of its format.
func openMailSendWatchRun(store SidecarStore, name string) (*mailSendWatchRun, error) {
	file, err := store.Open(name)
	if errors.Is(err, ErrSidecarStoreAbsent) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	run := &mailSendWatchRun{closer: file, reader: bufio.NewReaderSize(file, 32*1024)}
	magic := make([]byte, len(mailSendWatchFileMagic))
	if _, err := io.ReadFull(run.reader, magic); err != nil || !bytes.Equal(magic, mailSendWatchFileMagic) {
		file.Close()
		if err == nil || errors.Is(err, io.EOF) || errors.Is(err, io.ErrUnexpectedEOF) || errors.Is(err, ErrSidecarStoreFailed) {
			return nil, errMailSendWatchRunLost
		}
		return nil, err
	}
	return run, nil
}

// The next record and its key, false at the run's end.
func (self *mailSendWatchRun) next() (string, *mailSendWatchRecord, bool, error) {
	if _, err := self.reader.Peek(1); errors.Is(err, io.EOF) {
		return "", nil, false, nil
	}
	lost := func(err error) error {
		if err == nil || errors.Is(err, io.EOF) || errors.Is(err, io.ErrUnexpectedEOF) || errors.Is(err, ErrSidecarStoreFailed) {
			return errMailSendWatchRunLost
		}
		return err
	}
	length := [4]byte{}
	if _, err := io.ReadFull(self.reader, length[:2]); err != nil {
		return "", nil, false, lost(err)
	}
	keyByteCount := int(binary.BigEndian.Uint16(length[:2]))
	if keyByteCount == 0 || mailSendWatchKeyMaxByteCount < keyByteCount {
		return "", nil, false, errMailSendWatchRunLost
	}
	key := make([]byte, keyByteCount)
	if _, err := io.ReadFull(self.reader, key); err != nil {
		return "", nil, false, lost(err)
	}
	if _, err := io.ReadFull(self.reader, length[:]); err != nil {
		return "", nil, false, lost(err)
	}
	valueByteCount := int(binary.BigEndian.Uint32(length[:]))
	if mailSendWatchRecordMaxByteCount < valueByteCount {
		return "", nil, false, errMailSendWatchRunLost
	}
	value := make([]byte, valueByteCount)
	if _, err := io.ReadFull(self.reader, value); err != nil {
		return "", nil, false, lost(err)
	}
	record := &mailSendWatchRecord{}
	if err := json.Unmarshal(value, record); err != nil || record.SendId == (Id{}) {
		return "", nil, false, errMailSendWatchRunLost
	}
	if self.started && string(key) <= self.previous {
		return "", nil, false, errMailSendWatchRunLost
	}
	self.previous, self.started = string(key), true
	return string(key), record, true, nil
}

// Closes the file; safe on nil and to call again.
func (self *mailSendWatchRun) close() {
	if self != nil && self.closer != nil {
		self.closer.Close()
		self.closer = nil
	}
}

// Moves from's run into to's place, a buffer at a time, and removes from.
func mailSendWatchReplace(store SidecarStore, from string, to string) error {
	reader, err := store.Open(from)
	if err != nil {
		return err
	}
	defer reader.Close()
	writer, err := store.Create(to)
	if err != nil {
		return err
	}
	defer writer.Close()
	if _, err := io.Copy(writer, reader); err != nil {
		return err
	}
	if err := writer.Commit(); err != nil {
		return err
	}
	reader.Close()
	return store.Remove(from)
}
