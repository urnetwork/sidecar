//go:build !sidecar_http && !ios_extension

// The sender's one way into a member's mailbox (§15.7): the outbox o/, the outcomes or/, the prover
// records p/, and DSN deposits. MAIL implements it on its formats (MAIL-M9-02's mailSmtpMailbox) and
// sidecartest.FakeSmtpMailbox in memory, and sidecartest.RunSmtpMailboxSuite holds both to the same
// promises. Methods take effect keys and sidecar ids, never paths: SMTP builds no mailbox path itself,
// and a path's <h> shard and its sealing stay MAIL's.
//
// MAIL writes o/ (§15.10's step 4), so there is no method here to add an entry. The sent copy is MAIL's
// too, stored at step 2; its I-11 label is the tls_level of its or/ outcomes, so WriteOutcomes is how a
// send labels it, and no second write can disagree with what or/ says.
//
// On Community a device that does not hold the member's store reaches it through §11.11's cache and write queue
// (D-SMTP-24; owner decision 816), and its mailbox is also an SmtpHolderMailbox: or/ written at the holder or not at
// all, which a prover host's hand-off commits through (§14.5), and the o/ entries this device's queue holds, its own
// sends, which are all it can read while the holder is away. A mailbox that is no SmtpHolderMailbox is one no other
// device holds, whose every write commits where it is made.
//
// Off the sidecar_http leg: a page Worker sends no mail (§18.10).

package sidecar

import (
	"context"
	"errors"
	"io"
)

var (
	// No such entry. A caller that lists and then reads may meet it when another host removed the entry
	// in between, and treats it as gone.
	ErrSmtpMailboxNotFound = errors.New("smtp mailbox entry not found")
	// The holder of the mailbox's store has not taken a write that must commit there: it could not be reached, or
	// this device's write queue still holds an earlier change of the record, which the holder has not had. Nothing was
	// written. An *EvsHolderOfflineError is in it where the holder was asked and was away.
	ErrSmtpMailboxHolderAway = errors.New("smtp mailbox: the store's holder has not taken the write")
	// The record the holder has is one the writer's take refused, or another host's write moved it first: nothing was
	// written, and the entry is that host's.
	ErrSmtpMailboxNotTaken = errors.New("smtp mailbox: the record at the holder was not taken")
)

// One o/<h>/<effect_key> entry as MAIL stored it (plan-SMTP-wire-gaps#4): u32be(length) ‖ Signed ‖
// message bytes, taken apart and not verified. The reader checks the Signed's signature against an
// admitted device of the member, and that its body names this effect key and the message's hash,
// before it trusts anything here (SMTP-M9-09). The reader closes it once done with its message.
type SmtpOutboxFile struct {
	EffectKey []byte
	// The bridge.Signed bytes, SIGNED_SMTP_OUTBOX over SmtpOutboxEntry, as written.
	Signed []byte
	// The RFC 5322 bytes after the Signed, read at offsets: MAIL's mailbox hands a view of the blob it read
	// the entry into, at most a budget of it in memory and the rest in the sealed store, never the message
	// whole (R-EVS-14, owner decision 815); a fake's, a bytes.Reader.
	Message BlobSource
	// The entry's version where MAIL's mailbox read it, which its removal is held to; 0 for a fake's.
	version uint64
	// Gives back what holds Message, nil for a fake's.
	release func()
}

// Gives back what holds the message: the blob MAIL's mailbox read the entry into. Safe to call again, and
// a no-op for a fake's file.
func (self *SmtpOutboxFile) Close() {
	if self == nil || self.release == nil {
		return
	}
	release := self.release
	self.release = nil
	release()
}

// The message whole in memory, for a caller that holds it whole anyway: a test, or a check of a fake's
// entry. A sender reads Message at offsets instead.
func (self *SmtpOutboxFile) MessageBytes() ([]byte, error) {
	if self == nil || self.Message == nil {
		return nil, nil
	}
	message := make([]byte, self.Message.Size())
	if read, err := self.Message.ReadAt(message, 0); read != len(message) {
		if err == nil || errors.Is(err, io.EOF) {
			err = io.ErrUnexpectedEOF
		}
		return nil, err
	}
	return message, nil
}

// A member's mailbox, as the sender reaches it. Safe for concurrent use. A method fails with the
// mailbox's own error, such as a Locked keychain, and the caller holds the send.
type SmtpMailbox interface {
	// The effect key of every o/ entry, in no promised order.
	ListOutbox(ctx context.Context) ([][]byte, error)
	// One o/ entry, or ErrSmtpMailboxNotFound.
	ReadOutbox(ctx context.Context, effectKey []byte) (*SmtpOutboxFile, error)
	// Removes one o/ entry once it is sent and past its approval's retry window, which the caller
	// decides (§15.7). Removing an entry that is gone is no error, so two hosts may both try.
	RemoveOutbox(ctx context.Context, effectKey []byte) error

	// Replaces or/<h>/<effect_key> with one outcome per recipient domain. The record is kept 30 days
	// (§15.7), and each outcome's tls_level is the sent copy's I-11 label for that domain. ErrSmtpMailboxNotTaken,
	// nothing written, over the record of a send a person took back (SmtpOutcomeCancelled).
	WriteOutcomes(ctx context.Context, effectKey []byte, outcomes []*SmtpDomainOutcome) error
	// The effect keys of every or/ record still kept, in no promised order.
	ListOutcomes(ctx context.Context) ([][]byte, error)
	// One or/ record's outcomes, or ErrSmtpMailboxNotFound.
	ReadOutcomes(ctx context.Context, effectKey []byte) ([]*SmtpDomainOutcome, error)

	// Rewrites p/<sidecar_id> with a prover host's latest record: its measure, its key set and its ready
	// suites (§15.10, DESIGN-DETAILS 3.7's SMTP-M9-09), as MailProverRecord through SmtpProverRecord's
	// MailProverRecord.
	WriteProverRecord(ctx context.Context, sidecarId Id, record *SmtpProverRecord) error
	// Every p/ record, by the sidecar that wrote it, read back through SmtpProverRecordFromMail. A caller
	// picks from them only hosts it checked are the member's consented devices (§8.5; owner decision 126).
	ListProverRecords(ctx context.Context) (map[Id]*SmtpProverRecord, error)

	// Deposits an RFC 3464 DSN for the o/ entry effectKey names into this mailbox, as a received
	// message is deposited (§15.10's last line). One effect key may get several DSNs, one per send
	// that ended in one.
	DepositDsn(ctx context.Context, effectKey []byte, dsn []byte) error
}

// What a mailbox adds where another device may hold its store, MAIL's on Community (D-SMTP-24; owner decision 816).
// Safe for concurrent use.
type SmtpHolderMailbox interface {
	SmtpMailbox
	// Replaces or/<h>/<effect_key> with outcomes at the holder of the mailbox's store, never through this device's
	// write queue and never judged from its cache: the record read at the holder, take asked whether this host still
	// takes the entry over what the holder has (nil for no record), and the write held to that read, so a host starts
	// an entry, or takes one over, only once its queued record has committed at the holder (§14.5). Answers
	// ErrSmtpMailboxHolderAway or ErrSmtpMailboxNotTaken with nothing written, else the mailbox's own error.
	WriteOutcomesAtHolder(ctx context.Context, effectKey []byte, outcomes []*SmtpDomainOutcome, take func(standing []*SmtpDomainOutcome) bool) error
	// The effect keys of the o/ entries this device's write queue holds and the holder has not had, in no promised
	// order: while the holder is away the only entries this device can read, its own sends (§14.4's desktop sending its
	// own mail). None where nothing waits.
	ListQueuedOutbox(ctx context.Context) ([][]byte, error)
}

// Whether err says the holder of a mailbox's store has not taken a write or a read (ErrSmtpMailboxHolderAway, or the
// holder's absence as evs answers it, EVS_HOLDER_OFFLINE).
func SmtpMailboxHolderAway(err error) bool {
	_, offline := EvsHolderOfflineOf(err)
	return offline || errors.Is(err, ErrSmtpMailboxHolderAway)
}
