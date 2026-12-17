//go:build !sidecar_http && !ios_extension

// A paired desktop proving its own internet sends where the receiver is a phone (D-MAIL-22's phone clause, adopted by
// QD-1683; owner decision 816's answer 25; §15.4's paired mail, §14.5; STORAGE-814.md T77): mailRemoteSendModeFor
// answers paired_proves, and this device, which proves, sends what the receiver filed.
//
//	filed     file_sent's reply: the receiver kept the sent copy in the member's mailbox, deposited the member part and
//	          filed or/ queued at each internet domain under the use's key, naming the send; its body is the message
//	          as it leaves, Bcc gone, which this device keeps in a blob of its sealed store (owner decision 815),
//	          never whole in memory
//	prove     the message goes to this device's MailRemoteSender, an SmtpSender over the receiver's filing as the
//	          Sidecar composes it on a host with a prover (mail_remote_prover_sidecar.go), the binding's in a test:
//	          its connections, DKIM under this device's keys and proofs are this device's own (§14.5), its or/ reads
//	          and writes outcomes and file_outcomes, its DSNs file_dsn, all through the receiver under the key
//	retries   one goroutine a send, which tries again every MailRemoteSettings.ProverRetryInterval, or at the soonest
//	          retry_after a deferred domain names, until every domain has ended (sent, refused, too_large,
//	          tls_refused, failed), ProverAttemptMaxCount attempts have run, the receiver no longer holds this
//	          device's mail, or the client closes. A send whose process ends first is left as or/ last holds it: no
//	          restart takes it up again (incomplete, not hidden: or/ says queued or deferred, and send_result shows
//	          it)
//	filing    the filing (mailRemoteFiler) asks the receiver the client's place names at each call; this device's
//	          prover record, which its prover host writes as it measures, stays here, since the receiver's p/ holds
//	          its member's consented devices alone, and no outbox is read, since a proved send has none
//
// Nothing here logs an address, a domain or a byte of a message (I-13). Safe for concurrent use.

package sidecar

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"maps"
	"slices"
	"sync"
	"time"

	"google.golang.org/protobuf/proto"

	"github.com/urnetwork/sidecar/protocol"
)

// Registers the proving of paired sends on the legs that prove.
func init() {
	mailRemoteProveFor = func(client *MailClient) (mailRemoteProve, error) {
		prover, err := client.remoteProver()
		if err != nil {
			return nil, err
		}
		return prover.proveFiled, nil
	}
	mailRemoteProvesFor = func(client *MailClient) bool {
		return client.remoteSenderFactory() != nil
	}
}

// The Sidecar's composition of a remote sender over filing (mail_remote_prover_sidecar.go) on the legs that compose
// one; nil elsewhere.
var mailRemoteSidecarSenderFor func(client *MailClient, filing MailRemoteFiling) (MailRemoteSender, error)

// What makes this device's remote sender: the binding's, else the Sidecar's on a host with a prover; nil where this
// device proves nothing.
func (self *MailClient) remoteSenderFactory() func(filing MailRemoteFiling) (MailRemoteSender, error) {
	if binding, _, err := self.bound(); err == nil && binding.RemoteSender != nil {
		return binding.RemoteSender
	}
	sidecar := self.sidecar
	if mailRemoteSidecarSenderFor == nil || sidecar == nil || sidecar.settings == nil || sidecar.settings.Connect == nil ||
		sidecar.settings.Connect.SmtpProver == nil {
		return nil
	}
	return func(filing MailRemoteFiling) (MailRemoteSender, error) {
		return mailRemoteSidecarSenderFor(self, filing)
	}
}

// The client's prover of paired sends, made at its first use over a filing of this client: ErrMailRemoteSendInternet
// where this device proves nothing, ErrMailUnbound once the client closed.
func (self *MailClient) remoteProver() (*mailRemoteProver, error) {
	state := self.remoteState()
	state.stateLock.Lock()
	defer state.stateLock.Unlock()
	if state.proverClosed {
		return nil, fmt.Errorf("%w: the client is closed", ErrMailUnbound)
	}
	if prover, ok := state.prover.(*mailRemoteProver); ok && prover != nil {
		return prover, nil
	}
	factory := self.remoteSenderFactory()
	if factory == nil {
		return nil, ErrMailRemoteSendInternet
	}
	filer := &mailRemoteFiler{client: self, unattempted: map[string]bool{}}
	sender, err := factory(filer)
	if err != nil {
		return nil, err
	}
	ctx, cancel := context.WithCancel(context.Background())
	prover := &mailRemoteProver{
		client:   self,
		sender:   sender,
		filer:    filer,
		settings: self.remoteSettings(),
		ctx:      ctx,
		cancel:   cancel,
		proving:  map[string]bool{},
	}
	state.prover = prover
	return prover, nil
}

// A paired desktop's prover of its own sends (see the file header's prove and retries rows). Safe for concurrent use.
type mailRemoteProver struct {
	client *MailClient
	sender MailRemoteSender
	// the filing sender was made over
	filer    *mailRemoteFiler
	settings *MailRemoteSettings

	ctx     context.Context
	cancel  context.CancelFunc
	workers sync.WaitGroup

	stateLock sync.Mutex
	closed    bool
	// the effect keys being proved now
	proving map[string]bool
}

// The prove step of file_sent's effect (mailRemoteProve): the filed message kept in a blob and proved in the
// background. A reply filed before, a retry's, proves nothing new: the run that filed it proves it. An error leaves the
// use uncertain, the receiver's or/ holding the send queued.
func (self *mailRemoteProver) proveFiled(ctx context.Context, effectKey []byte, notAfter time.Time, reply *MailRemoteReply, wire *mailRemoteSendResult) error {
	if !wire.Filed || len(wire.Internet) == 0 || reply.Body == nil {
		reply.Close()
		return nil
	}
	client := self.client
	message, err := writeBlob(client.store, client.newBlobBudget(), func(writer *BlobWriter) error {
		_, err := writer.ReadFrom(reply.Body)
		return err
	})
	reply.Close()
	if err != nil {
		return fmt.Errorf("%w: the filed message was not kept: %w", ErrMailSendUncertain, err)
	}
	outbound := &SmtpOutboundMessage{
		EffectKey:        bytes.Clone(effectKey),
		SendId:           wire.SendId,
		Sender:           wire.Sender,
		Recipients:       append([]string{}, wire.Internet...),
		Source:           message,
		Flags:            wire.Flags,
		CreateTime:       time.UnixMilli(wire.CreateTimeMillis).UTC(),
		ApprovalNotAfter: notAfter,
	}
	if !self.start(outbound, message) {
		message.Close()
		return fmt.Errorf("%w: the prover closed", ErrMailSendUncertain)
	}
	return nil
}

// Starts message's proving in its own goroutine, which closes message's blob as it ends: false where the prover closed
// or the same send is being proved now, nothing started.
func (self *mailRemoteProver) start(message *SmtpOutboundMessage, blob *Blob) bool {
	key := string(message.EffectKey)
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	if self.closed {
		return false
	}
	if self.proving[key] {
		// the run that started it proves it
		blob.Close()
		return true
	}
	self.proving[key] = true
	// filed by this call and never attempted: the receiver's queued outcomes are its filing's (mailRemoteFiler)
	self.filer.unattemptedSend(message.EffectKey, true)
	self.workers.Go(func() {
		defer func() {
			self.filer.unattemptedSend(message.EffectKey, false)
			self.stateLock.Lock()
			delete(self.proving, key)
			self.stateLock.Unlock()
			blob.Close()
		}()
		self.run(message)
	})
	return true
}

// Proves message until every domain has ended (the file header's retries row).
func (self *mailRemoteProver) run(message *SmtpOutboundMessage) {
	domainCount := smtpDomainCount(message.Recipients)
	for attempt := 1; ; attempt += 1 {
		result, err := self.sender.Send(self.ctx, message)
		// from here or/ holds what this device's attempts wrote, whatever this one reached
		self.filer.unattemptedSend(message.EffectKey, false)
		if self.ctx.Err() != nil {
			return
		}
		switch {
		case err == nil && smtpOutcomesEnded(result.Domains, domainCount):
			return
		case errors.Is(err, ErrMailOnReceiver), errors.Is(err, ErrMailRemoteNotFiled), errors.Is(err, ErrSmtpSendInvalid),
			errors.Is(err, ErrSmtpSenderClosed):
			// the receiver no longer holds this device's mail or the send, or the send cannot go: or/ keeps what it has
			self.client.log.Warningf("[mail]a paired send's proving stopped: %v", err)
			return
		}
		if self.settings.ProverAttemptMaxCount <= attempt {
			self.client.log.Warningf("[mail]a paired send's proving stopped after its attempts")
			return
		}
		wait := self.settings.ProverRetryInterval
		if err == nil {
			soonest := time.Duration(0)
			for _, outcome := range result.Domains {
				if outcome.Outcome == SmtpOutcomeDeferred && 0 < outcome.RetryAfter && (soonest == 0 || outcome.RetryAfter < soonest) {
					soonest = outcome.RetryAfter
				}
			}
			if 0 < soonest {
				wait = soonest
			}
		}
		select {
		case <-self.ctx.Done():
			return
		case <-self.client.clock.After(wait):
		}
	}
}

// See mailRemoteProverCloser: ends every proving, then the sender. A send left unended stays as or/ holds it.
func (self *mailRemoteProver) close() {
	self.stateLock.Lock()
	self.closed = true
	self.stateLock.Unlock()
	self.cancel()
	self.workers.Wait()
	self.sender.Close()
}

// A proved send's filing at the receiver (MailRemoteFiling): outcomes, file_outcomes and file_dsn to the receiver the
// client's place names at each call. A local place answers ErrMailRemoteNotFiled: the receiver's or/ is no longer this
// device's to write through. Until a send's first attempt returns, the queued outcomes or/ holds for it are the
// receiver's filing's, which no attempt wrote, so outcomes reads them as none: an SmtpSender reading them would take
// them for another attempt's live claim, wait for its takeover and send as a resend (smtp_sender.go's replay). Safe
// for concurrent use.
type mailRemoteFiler struct {
	client *MailClient

	stateLock sync.Mutex
	// the effect keys of sends filed and not yet attempted here
	unattempted map[string]bool
}

// Marks the send under effectKey filed and not yet attempted, or attempted (or ended) where unattempted is false.
func (self *mailRemoteFiler) unattemptedSend(effectKey []byte, unattempted bool) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	if self.unattempted == nil {
		self.unattempted = map[string]bool{}
	}
	if unattempted {
		self.unattempted[string(effectKey)] = true
	} else {
		delete(self.unattempted, string(effectKey))
	}
}

// Whether the send under effectKey is filed and not yet attempted here.
func (self *mailRemoteFiler) isUnattempted(effectKey []byte) bool {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	return self.unattempted[string(effectKey)]
}

// The call's way to the receiver now.
func (self *mailRemoteFiler) call(ctx context.Context) (*mailRemoteCall, error) {
	remote, err := self.client.remoteFor(ctx)
	if err != nil {
		return nil, err
	}
	if remote == nil {
		return nil, ErrMailRemoteNotFiled
	}
	return remote, nil
}

// One filing call's answer into value.
func (self *mailRemoteFiler) ask(ctx context.Context, call string, request *mailRemoteFilingRequest, value any) error {
	remote, err := self.call(ctx)
	if err != nil {
		return err
	}
	data, err := mailRemoteJson(request)
	if err != nil {
		return err
	}
	reply, err := remote.send(ctx, call, data)
	if err != nil {
		return err
	}
	return mailRemoteReplyInto(reply, value)
}

// See MailRemoteFiling: ErrSmtpMailboxNotFound where the receiver holds no record under the key.
func (self *mailRemoteFiler) ReadOutcomes(ctx context.Context, effectKey []byte) ([]*SmtpDomainOutcome, error) {
	wire := &mailRemoteOutcomesResult{}
	if err := self.ask(ctx, MailRemoteCallOutcomes, &mailRemoteFilingRequest{EffectKey: effectKey}, wire); err != nil {
		return nil, err
	}
	if !wire.Found {
		return nil, ErrSmtpMailboxNotFound
	}
	_, outcomes, err := mailDecodeSendOutcomes(wire.Record)
	if err != nil {
		return nil, fmt.Errorf("%w: a record that does not parse", ErrMailRemoteRefused)
	}
	if self.isUnattempted(effectKey) {
		// the filing's queued outcomes, no attempt's (see the type)
		outcomes = slices.DeleteFunc(outcomes, func(outcome *SmtpDomainOutcome) bool { return outcome.Outcome == SmtpOutcomeQueued })
	}
	return outcomes, nil
}

// See MailRemoteFiling: the outcomes as a record's proto bytes, each domain's recipient progress with it.
func (self *mailRemoteFiler) WriteOutcomes(ctx context.Context, effectKey []byte, outcomes []*SmtpDomainOutcome) error {
	record, err := mailRemoteOutcomeRecordBytes(Id{}, outcomes)
	if err != nil {
		return err
	}
	return self.ask(ctx, MailRemoteCallFileOutcomes, &mailRemoteFilingRequest{EffectKey: effectKey, Record: record}, &struct{}{})
}

// See MailRemoteFiling: a DSN past the receiver's request bound is refused there, as any call past it is.
func (self *mailRemoteFiler) DepositDsn(ctx context.Context, effectKey []byte, dsn []byte) error {
	return self.ask(ctx, MailRemoteCallFileDsn, &mailRemoteFilingRequest{EffectKey: effectKey, Dsn: dsn}, &struct{}{})
}

// outcomes as a MailOutcomeRecord naming sendId, its proto bytes, as outcomes and file_outcomes carry one. The zero Id
// names none: the receiver keeps the send its record names (mailSmtpMailbox.WriteOutcomes).
func mailRemoteOutcomeRecordBytes(sendId Id, outcomes []*SmtpDomainOutcome) ([]byte, error) {
	standing := &protocol.MailOutcomeRecord{}
	if sendId != (Id{}) {
		standing.SendId = sendId.Bytes()
	}
	record, err := SmtpMailboxOutcomeRecord(outcomes, standing)
	if err != nil {
		return nil, err
	}
	return proto.MarshalOptions{Deterministic: true}.Marshal(record)
}

// A proved send's mailbox as the paired desktop's SmtpSender and prover host reach it (SmtpMailbox): or/ and DSNs
// through the filing, no outbox, and this device's own prover record kept here (the file header's filing row).
type mailRemoteSmtpMailbox struct {
	filing MailRemoteFiling
	// this device's own p/ record, as its prover host last wrote it
	stateLock sync.Mutex
	records   map[Id]*SmtpProverRecord
}

// A mailbox over filing.
func newMailRemoteSmtpMailbox(filing MailRemoteFiling) *mailRemoteSmtpMailbox {
	return &mailRemoteSmtpMailbox{filing: filing, records: map[Id]*SmtpProverRecord{}}
}

// See SmtpMailbox: a proved send has no o/ entry.
func (self *mailRemoteSmtpMailbox) ListOutbox(ctx context.Context) ([][]byte, error) {
	return [][]byte{}, nil
}

// See SmtpMailbox: no entry.
func (self *mailRemoteSmtpMailbox) ReadOutbox(ctx context.Context, effectKey []byte) (*SmtpOutboxFile, error) {
	return nil, ErrSmtpMailboxNotFound
}

// See SmtpMailbox: nothing to remove.
func (self *mailRemoteSmtpMailbox) RemoveOutbox(ctx context.Context, effectKey []byte) error {
	return nil
}

// See SmtpMailbox: through the filing.
func (self *mailRemoteSmtpMailbox) WriteOutcomes(ctx context.Context, effectKey []byte, outcomes []*SmtpDomainOutcome) error {
	return self.filing.WriteOutcomes(ctx, effectKey, outcomes)
}

// See SmtpMailbox: none listed here, since this device reads the member's or/ only by a proved send's key.
func (self *mailRemoteSmtpMailbox) ListOutcomes(ctx context.Context) ([][]byte, error) {
	return [][]byte{}, nil
}

// See SmtpMailbox: through the filing.
func (self *mailRemoteSmtpMailbox) ReadOutcomes(ctx context.Context, effectKey []byte) ([]*SmtpDomainOutcome, error) {
	return self.filing.ReadOutcomes(ctx, effectKey)
}

// See SmtpMailbox: kept here (the file header's filing row).
func (self *mailRemoteSmtpMailbox) WriteProverRecord(ctx context.Context, sidecarId Id, record *SmtpProverRecord) error {
	if record == nil {
		return errInvalidSmtpProverRecord
	}
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	copied := *record
	self.records[sidecarId] = &copied
	return nil
}

// See SmtpMailbox: this device's own record alone.
func (self *mailRemoteSmtpMailbox) ListProverRecords(ctx context.Context) (map[Id]*SmtpProverRecord, error) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	return maps.Clone(self.records), nil
}

// See SmtpMailbox: through the filing.
func (self *mailRemoteSmtpMailbox) DepositDsn(ctx context.Context, effectKey []byte, dsn []byte) error {
	return self.filing.DepositDsn(ctx, effectKey, dsn)
}
