//go:build !sidecar_http && !ios_extension

// The outbox (§15.7's o/, §15.10's step 4; R-MAIL-1, R-MAIL-12, D-MAIL-5, D-MCP-11, D-SMTP-18, I-8, X7; MAIL-M9-02):
// internet mail a member's device leaves for a desktop-class prover host to send through §14's SmtpSender. A phone
// only queues, and a desktop's own mail takes the same path, so one runner, SMTP-M9-09's SmtpOutboxRunner, serves both.
//
//	queue     o/<h>/<effect_key>, created only if absent: u32be(length) ‖ Signed ‖ the message, the Signed
//	          SIGNED_SMTP_OUTBOX under purpose smtp-outbox, by this device's identity key, over SmtpOutboxEntry
//	          (plan-SMTP-wire-gaps#4; SignSmtpOutboxEntry). A second Queue under one key, a retry's, a restart's or
//	          another device's, finds the entry that stands and answers it, so one effect leaves one object whatever
//	          signer won (MailOutboxQueued.Created)
//	key       the use's effect_key (D-MCP-11), which also names the send's or/; a forward's is derived from its message
//	          id (MAIL-M9-04), so racing readers queue one
//	standing  probation and anonymous-only networks deliver only same-network deposits (§21.7, D-SMTP-14): Queue reads
//	          the network's standing first, and a probation, suspended or unverified network, or a standing that cannot
//	          be read, queues nothing (ErrMailOutboxStanding). A restricted one queues, at Community caps, which smtpedge
//	          holds it to
//	lookup    Lookup reconciles a reserved mail_send use at a restart from the stored action and its key alone: an o/
//	          entry under the key is done, its effect ref the send's id, which the entry's Message-ID carries
//	          (MailOutboxMessageId); an or/ record with no o/, an entry sent and removed past its approval's window,
//	          carries the same ref in send_id. An older record or raw submission can name no send. Two absent
//	          records give not_done. A read that fails is uncertain
//	grace     while a downgrade's grace holds the hosted mailbox read-only (MailOutboxArgs.Waits, mail_grace.go), Queue
//	          writes nothing and answers ErrMailOutboxWaits, a forward's and a reply's queue among them (D-SMTP-24)
//	removal   o/ goes once sent and past its approval's retry window, which SmtpOutboxRunner decides through
//	          SmtpMailbox.RemoveOutbox; or/ is kept 30 days (mailSmtpMailbox.RemoveExpiredOutcomes, which the
//	          mail component's pass runs once an OutcomeSweepInterval)
//	away      on Community, where another device holds the store (D-SMTP-24; owner decision 816), the outbox's store
//	          (mail_store.go) queues the entry while the holder is away, and its read-back answers the queued copy from
//	          the cache. A send's receipt that the holder's absence leaves unread reads as none, since only this
//	          device's own earlier try, which its queue shows, holds the use's key, and an entry another device created
//	          meanwhile meets the create-only write's conflict at delivery; Lookup answers uncertain instead
//
// SmtpMailbox is the sender's only way into these paths: nothing outside MAIL builds one. Nothing here logs an
// address, a domain or a byte of a message (I-13). Safe for concurrent use.
//
// Off the sidecar_http leg: a page Worker sends no mail (§18.10).

package sidecar

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"net/mail"
	"slices"
	"strings"
	"time"
)

var (
	// The network may send no internet mail: on probation, suspended or unverified (§21.7, D-SMTP-14), or its
	// standing could not be read. Nothing was queued.
	ErrMailOutboxStanding = errors.New("mail outbox: this network may not send internet mail")
	// What Queue was given does not hold together: no 32-byte key, no sender, no recipient or no message.
	ErrMailOutboxInvalid = errors.New("mail outbox: invalid entry")
	// The mailbox is read-only for now, the hosted store in a downgrade's grace (mail_grace.go; D-SMTP-24): internet
	// mail waits for the mail repos to move or the network to pay. Nothing was queued.
	ErrMailOutboxWaits = errors.New("mail outbox: the mailbox is read-only in a downgrade's grace")
)

// What Queue writes: an SmtpOutboundMessage's fields, which the entry's SmtpOutboxEntry carries.
type MailOutboxQueueArgs struct {
	// The use's D-MCP-11 key, 32 bytes, which names o/ and or/.
	EffectKey []byte
	// The envelope sender, the sending mailbox's bounce address at b.<net>.<root> (MailBounceRecipient).
	Sender string
	// Every internet recipient of this send, Bcc included; never a same-network one, which is deposited instead.
	Recipients []string
	// The RFC 5322 bytes as the sender is to send them: BURNER's rules already applied, no Bcc field.
	Message []byte
	// The message in place of Message, read at offsets and never held whole (R-EVS-14, owner decision 815): a send's
	// blob, or a view of one. Its size and bytes hold still until Queue returns.
	Source BlobSource
	// SmtpFlagBulk, SmtpFlagRequireTls and SmtpFlagBurner.
	Flags uint32
	// Domains the composing device's approval lets go at TL4 (§14.4).
	Tl4Domains []string
	// The approval's not_after, whence the entry's retry window; zero for none.
	ApprovalNotAfter time.Time
	// From when no host sends the entry any more; zero for never.
	SendBefore time.Time
}

// A network's standing as GET /abuse/status gives it (SidecarApi.AbuseStatus).
type MailOutboxStanding func(ctx context.Context) (*AbuseStatus, error)

// What NewMailOutbox builds on.
type MailOutboxArgs struct {
	// The sending member's mailbox.
	Store mailStore
	// This device's identity key's signature: Sidecar.Sign, or a test's key.
	Sign SmtpOutboxSigner
	// The network's standing, read at each Queue; nil queues nothing (ErrMailOutboxStanding).
	Standing MailOutboxStanding
	// Nil takes DefaultMailOutboxSettings.
	Settings *MailOutboxSettings
	// Nil is real time.
	Clock Clock
	// Whether the mailbox is read-only for now, a downgrade's grace's hosted store (mail_grace.go), read at each Queue:
	// it then writes nothing and answers ErrMailOutboxWaits. Nil is never.
	Waits func() bool
}

// One member's outbox. See the file header.
type MailOutbox struct {
	waits    func() bool
	store    mailStore
	sign     SmtpOutboxSigner
	standing MailOutboxStanding
	settings *MailOutboxSettings
	clock    Clock
	mailbox  *mailSmtpMailbox
	// The composing client, when the outbox shares a member device's reserved sends.
	client *MailClient
}

// The outbox over args' store.
func NewMailOutbox(args *MailOutboxArgs) (*MailOutbox, error) {
	if args == nil || args.Store == nil {
		return nil, fmt.Errorf("%w: an outbox needs its mailbox", ErrMailOutboxInvalid)
	}
	settings := args.Settings
	if settings == nil {
		settings = DefaultMailOutboxSettings()
	}
	if !settings.valid() {
		return nil, fmt.Errorf("%w: settings out of range", ErrMailOutboxInvalid)
	}
	clock := clockOrReal(args.Clock)
	return &MailOutbox{
		waits:    args.Waits,
		store:    args.Store,
		sign:     args.Sign,
		standing: args.Standing,
		settings: settings,
		clock:    clock,
		mailbox:  newMailSmtpMailbox(args.Store, nil, nil, settings, clock),
	}, nil
}

// The send an o/ entry's message names in its Message-ID, false where it names none of MailOutboxMessageId's form: what
// or/'s send_id holds (mailSmtpMailbox.WriteOutcomes), what SmtpOutboxRunner's message names in its events
// (VerifySmtpOutboxEntry), and what sidecartest.FakeSmtpMailbox reads as the real mailbox does.
func MailOutboxSendIdOf(message []byte) (Id, bool) {
	return mailOutboxSendIdOfReader(bytes.NewReader(message))
}

// MailOutboxSendIdOf of a message read at offsets: its header alone read, at most mailHeaderMaxByteCount, so one past
// that names no send.
func mailOutboxSendIdOfSource(message BlobSource) (Id, bool) {
	header := mailHeaderReader(message)
	defer header.Close()
	return mailOutboxSendIdOfReader(header)
}

// MailOutboxSendIdOf of the message reader reads, of which net/mail reads the header alone.
func mailOutboxSendIdOfReader(message io.Reader) (Id, bool) {
	parsed, err := mail.ReadMessage(message)
	if err != nil {
		return Id{}, false
	}
	messageId := strings.TrimSpace(parsed.Header.Get("Message-ID"))
	messageId, ok := strings.CutPrefix(messageId, "<")
	if !ok {
		return Id{}, false
	}
	messageId, ok = strings.CutSuffix(messageId, ">")
	if !ok {
		return Id{}, false
	}
	return mailOutboxSendIdOfMessageId(messageId)
}

// The send a Message-ID without its brackets names, as an IndexEntry holds one; false for any other form, that of mail
// to the network's own addresses alone among them, whose id starts with a digit this base32 has not.
func mailOutboxSendIdOfMessageId(messageId string) (Id, bool) {
	local, _, found := strings.Cut(messageId, "@")
	if !found {
		return Id{}, false
	}
	idBytes, err := evsTokenEncoding.DecodeString(local)
	if err != nil || mailBinaryName(idBytes) != local {
		return Id{}, false
	}
	sendId, err := IdFromBytes(idBytes)
	return sendId, err == nil
}

// Writes args' entry at o/<h>/<effect_key>, created only if absent (see the file header). ErrMailOutboxStanding for a
// network that may send no internet mail; any other error leaves the entry unwritten or, where the write's answer was
// lost, maybe written, which a Queue under the same key settles.
func (self *MailOutbox) Queue(ctx context.Context, args *MailOutboxQueueArgs) (*MailOutboxQueued, error) {
	return self.queue(ctx, args, false, nil)
}

// The queue commit. A reserved send calls it while it owns the device's checkpoint.
func (self *MailOutbox) queue(ctx context.Context, args *MailOutboxQueueArgs, composing bool, sent *mailSendCopy) (*MailOutboxQueued, error) {
	if args == nil {
		return nil, ErrMailOutboxInvalid
	}
	message := args.Source
	if message == nil {
		message = bytes.NewReader(args.Message)
	}
	if len(args.EffectKey) != mailEffectKeyByteCount || args.Sender == "" || len(args.Recipients) == 0 || message.Size() == 0 {
		return nil, ErrMailOutboxInvalid
	}
	for _, recipient := range args.Recipients {
		if _, _, ok := SplitSmtpEnvelopeAddress(recipient); !ok {
			return nil, fmt.Errorf("%w: a recipient no RCPT carries", ErrMailOutboxInvalid)
		}
	}
	if self.waits != nil && self.waits() {
		// the hosted outbox takes no writes in a downgrade's grace (D-SMTP-24)
		return nil, ErrMailOutboxWaits
	}
	path, err := MailOutboxPath(args.EffectKey)
	if err != nil {
		return nil, fmt.Errorf("%w: %w", ErrMailOutboxInvalid, err)
	}
	if self.standing == nil {
		return nil, fmt.Errorf("%w: no standing to read", ErrMailOutboxStanding)
	}
	status, err := self.standing(ctx)
	if err != nil {
		return nil, fmt.Errorf("%w: %w", ErrMailOutboxStanding, err)
	}
	if !mailOutboxStandingAllows(status) {
		return nil, ErrMailOutboxStanding
	}
	if self.sign == nil {
		return nil, fmt.Errorf("%w: no signer", ErrMailOutboxInvalid)
	}
	var claimName string
	var busy bool
	if !composing && self.client != nil {
		claimName = mailSendCheckpointName(args.EffectKey)
		release, _ := self.client.trySendUse(claimName)
		busy = release == nil
		if !busy {
			defer release()
		}
	}
	if queued, err := self.sendReceipt(ctx, args.EffectKey); err != nil {
		return nil, fmt.Errorf("%w: %w", ErrMailSendUncertain, err)
	} else if queued != nil {
		return queued, nil
	}
	if sent != nil {
		// A reserved caller may resume after EVS refused a stale segment but before the watcher could
		// replay it. Keep that sealed envelope under its original signature and deadline.
		pending, err := self.client.pendingSentResult(ctx, self.mailbox, sent.sendId)
		if err != nil {
			return nil, fmt.Errorf("%w: %w", ErrMailSendUncertain, err)
		}
		if pending != nil {
			if !bytes.Equal(args.EffectKey, pending.EffectKey) {
				return nil, ErrMailSendUncertain
			}
			return &MailOutboxQueued{EffectKey: pending.EffectKey, SendId: sent.sendId}, nil
		}
	}
	if busy {
		return nil, ErrMailSendUncertain
	}
	if claimName != "" {
		held, err := self.client.readSendCheckpoint(claimName)
		if err != nil || held != nil {
			return nil, ErrMailSendUncertain
		}
	}
	signed, err := SignSmtpOutboxEntry(&SmtpOutboundMessage{
		EffectKey:        args.EffectKey,
		Sender:           args.Sender,
		Recipients:       slices.Clone(args.Recipients),
		Source:           message,
		Flags:            args.Flags,
		Tl4Domains:       slices.Clone(args.Tl4Domains),
		CreateTime:       self.clock.Now(),
		ApprovalNotAfter: args.ApprovalNotAfter,
		SendBefore:       args.SendBefore,
	}, self.sign)
	if err != nil {
		return nil, err
	}
	if self.settings.OutboxSignedMaxByteCount < len(signed) {
		return nil, fmt.Errorf("%w: a signed entry past its bound", ErrMailOutboxInvalid)
	}
	// the length and Signed ahead of the message itself, read in place, no copy of the two made (owner decision 815)
	content := BlobConcat(bytes.NewReader(mailOutboxFilePrefix(signed)), message)
	if int64(self.settings.OutboxFileMaxByteCount) < content.Size() {
		return nil, fmt.Errorf("%w: a message past the outbox's bound", ErrMailOutboxInvalid)
	}
	testHookBarrier("mail.outbox.queue.before", "")
	if sent != nil {
		err = self.writeSentCopy(ctx, sent, args, signed)
	} else {
		_, err = self.store.Write(ctx, []*mailStoreWrite{{Path: path, Source: content, CreateOnce: true}})
	}
	testHookBarrier("mail.outbox.queue.after", "")
	if err == nil {
		sendId, _ := mailOutboxSendIdOfSource(message)
		return &MailOutboxQueued{EffectKey: bytes.Clone(args.EffectKey), SendId: sendId, Created: true}, nil
	}
	// A lost write acknowledgement may still have committed. A writer that won the race may already have
	// finished and removed its entry.
	queued, readErr := self.sendReceipt(ctx, args.EffectKey)
	if readErr != nil {
		return nil, fmt.Errorf("%w: %w", ErrMailSendUncertain, readErr)
	}
	if queued != nil {
		return queued, nil
	}
	return nil, err
}

// The identity committed under effectKey. Read o/ first so removal between the reads still finds or/. A named
// outcome wins if an older writer recreated the entry. An unnamed outcome can still take its id from a live entry.
func (self *MailOutbox) receipt(ctx context.Context, effectKey []byte) (*MailOutboxQueued, error) {
	return self.receiptOf(ctx, effectKey, false)
}

// A send's receipt: receipt, where a read the holder's absence leaves unanswered reads as none (the file header's away
// row).
func (self *MailOutbox) sendReceipt(ctx context.Context, effectKey []byte) (*MailOutboxQueued, error) {
	return self.receiptOf(ctx, effectKey, true)
}

// receipt, a read the holder's absence stops reading as none where awayNone.
func (self *MailOutbox) receiptOf(ctx context.Context, effectKey []byte, awayNone bool) (*MailOutboxQueued, error) {
	none := func(err error) bool {
		return errors.Is(err, ErrSmtpMailboxNotFound) || (awayNone && SmtpMailboxHolderAway(err))
	}
	var queued *MailOutboxQueued
	file, err := self.mailbox.ReadOutbox(ctx, effectKey)
	if err == nil {
		sendId, _ := mailOutboxSendIdOfSource(file.Message)
		file.Close()
		queued = &MailOutboxQueued{EffectKey: bytes.Clone(effectKey), SendId: sendId}
	} else if !none(err) {
		return nil, err
	}
	sendId, _, err := self.mailbox.ReadSendOutcomes(ctx, effectKey)
	if none(err) {
		return queued, nil
	}
	if err != nil {
		return nil, err
	}
	if queued == nil || sendId != (Id{}) {
		queued = &MailOutboxQueued{EffectKey: bytes.Clone(effectKey), SendId: sendId}
	}
	return queued, nil
}

// A kind mail use's Lookup (see the file header's lookup row): from the stored action and its key alone.
func (self *MailOutbox) Lookup(ctx context.Context, canonical []byte, effectKey []byte) (*SidecarOutcome, error) {
	if _, err := MailOutboxPath(effectKey); err != nil {
		// no entry can stand under a key of another length
		return &SidecarOutcome{State: ApprovalOutcomeNotDone}, nil
	}
	queued, err := self.receipt(ctx, effectKey)
	if err != nil {
		return &SidecarOutcome{State: ApprovalOutcomeUncertain}, nil
	}
	if queued == nil {
		return &SidecarOutcome{State: ApprovalOutcomeNotDone}, nil
	}
	outcome := &SidecarOutcome{State: ApprovalOutcomeDone}
	if queued.SendId != (Id{}) {
		outcome.EffectRef = queued.SendId.Bytes()
	}
	return outcome, nil
}
