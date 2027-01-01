//go:build !ios_extension

// §15.7's ingest (R-MAIL-5, R-MAIL-10, R-MAIL-16, D-MAIL-5, D-MAIL-6, D-MAIL-14, I-9, I-11, FS-13; MAIL-M7-15): a
// reader of a mailbox or a group repo takes each depositor's deposits in version order and writes each message once,
// into the repo's file-mode ref, then consumes the deposit.
//
//	order     one pass reads the erasure ref first, then each depositor's ref in id order, its standing deposits
//	          oldest first; a deposit that settles (written, found written, erased or refused) joins the ref's one
//	          CONSUME at the end of its read, and one left standing holds nothing back
//	class     the depositor is judged at the deposit push's own pin (MailIngestAuthority). Only an owner-bound repo,
//	          a mailbox, takes read receipts (§11.12; QD-1181): there a reader that does not write deposits §16.8's
//	          read receipts, which are the record's and are left alone, beside the mail of one that receives there. In
//	          a group repo, a general one, deposit or write makes a mail depositor even while it reads, so the member's
//	          other devices deposit a personal network's group mail; a read_only sidecar's deposit is the receipt
//	          deposit alone (§7.8's exchange), so none of its deposits there is mail. One with no right to deposit
//	          there is consumed unrecorded; a pin this device does not hold yet leaves the deposit for a later pass, which Run makes after RetryInterval
//	          rather than its hourly resync, since no change of the mailbox comes when this device's state catches up.
//	          A pin before what this device retains, a lagging depositor's once two bases landed since it read, is
//	          not judged and counts against no one (QD-1196, as QD-1178 has it for evs statements): the depositor is
//	          classed at the installed state, and one that state gives no right leaves its deposit standing, unjudged
//	          (MailIngestAclAuthority.DepositorClass). A deposit ref takes only its depositor's own deposits (§11.8's
//	          refs table), so one another sidecar signed is consumed unrecorded
//	erased    a signed ERASE consumes its deposit without a message. If a deposit-only ERASE races the mailbox push,
//	          the post-commit check withholds callbacks. Readers mask the signed message id and a repo admin's next
//	          pass destroys any new body and index slots under the original erasure id (mail_erase_late.go). An
//	          erasure that fails there holds back no mail: the pass goes on, and answers its error at its end
//	trailer   the plaintext splits into the message and its MailDeposit (mail_ingest_reader.go); one that does not
//	          split, or names no recipient, is consumed unrecorded, and one of an unknown version or past this
//	          reader's bound stands for a reader that knows it
//	evidence  a receiver's deposit names its receiver, which is held to the push's signer, and its evidence must name
//	          this message's hash and that receiver (D-MAIL-14): a deposit that fails the first keeps nothing it says
//	          of the session, and evidence that fails the second is dropped, so either is "evidence unavailable" and
//	          labeled opportunistic, with an alarm. No authentication result refuses mail (D-MAIL-5): the message is
//	          written either way. Labels, scores and the Authentication-Results field come only from that sealed
//	          evidence, never from a later lookup: nothing here resolves a name
//	write     Authentication-Results and Received go above the message (mail_ingest_headers.go), and m/ and the
//	          message's i/ row go in one push (MailIndexWriter.Append), m/ created only while absent. The deposit id
//	          is the message id and <yyyymm> the sealed receive time's, so racing readers write one path: a conflict
//	          on m/ means another reader, or this one before a crash, wrote it, and the deposit is only consumed.
//	          The message is never held whole (R-EVS-14, owner decision 815): it is hashed and parsed where the
//	          deposit's blob holds it, and m/ is written from the headers and that blob (mailStoreWrite.Source)
//	index     where the repo's search index is on (§15.7's search index row; R-MAIL-17, D-MAIL-16, I-19; MAIL-M10-01),
//	          that push carries the message's index delta too: the client's in-ref writer (evs_index_writer.go) sees
//	          the push's plan, extracts m/ by indexExtractMail's rule and adds this device's head to it, so one head
//	          CAS commits m/, i/ and the delta. Only m/ is a document, keyed by its path, which names the message id;
//	          i/, f/, s/model, vault/ and every other family stay out (indexExcluded), so seen, labels, trash and spam
//	          never reach the index, and the doc table holds subject, from, to and date. The m/ write carries the
//	          outside mark (EvsPathWrite.Outside) for every message MailEntryUntrusted marks, which its rows keep, so a
//	          search hit on outside mail reads untrusted and taints the run that takes its text (I-9). A CUT landing
//	          between the build and the push gets the push 409 INDEX_EPOCH, and the sender plans it again from a fresh
//	          read, its head without what the erasure set lists (§11.14's epoch row). With the index off the push is m/ and i/ alone: i/ stays the message list, which search
//	          never replaces
//	receipt   the reader whose push wrote the message notes §16.8's reach receipt (RecordReach.Note), Used at for a
//	          burner's recipient (MailVault.NoteUsedAt) and its caller's Message, in that order, before the CONSUME;
//	          none of them holds the CONSUME back, and a crash between the push and them loses those notes, never
//	          the message
//	consume   one CONSUME a depositor's ref, with the highest version below which nothing is left; a deposit another
//	          reader consumed first counts consumed. A crash after the push and before the CONSUME leaves the deposit
//	          and its slot, and the next pass meets m/ standing and only consumes; evs_consume.go's journal sends a
//	          CONSUME whose answer was lost again
//	trust     outside mail is untrusted and taints a run that reads it (R-MAIL-10, I-9): every message but a
//	          same-network one whose signer may send as its From (MAIL_TLS_MEMBER_SIGNED) is marked so
//	          (MailEntryUntrusted). No mail is an approval, whatever it says (owner decision 80): ingest writes m/ and
//	          i/ and decides nothing
//	merged    a merge's deposit (§11.12's mail row, mail_merge.go; question storage-plan-mail-merge-label) carries its
//	          source repo's row (MailDeposit.merged) and the source's m/ as the message: from a depositor that reads
//	          and writes the repo at its push's pin (MailMergeAuthority) the message keeps that row's id, month and
//	          labels, the row marked merged, its m/ written as carried, and no receipt, use or forward follows; from any
//	          other the row is dropped with the merged alarm and the deposit ingested as any other, so no depositor
//	          gains a label it could not write itself. An erasure naming the row's id consumes it with no message
//	alarm     an alarm of a deposit that is left standing is raised once, not at each pass that meets it again
//	waits     while the repo is read-only, the hosted store in a downgrade's grace (MailIngestArgs.Waits; D-MAIL-20,
//	          D-MAIL-21; mail_grace.go), a pass reads, writes, consumes and alarms nothing, and tries again after
//	          RetryInterval; MailIngestor.Waiting shows the standing deposits from this device's own read meanwhile
//
// A push creating a path waits out 412 PATH_EPOCH_DUE while a mapper's block holds the ref, which EvsRepo.WritePaths
// does (evs_write.go's waitPathEpoch); no due holds a creation, every due being batched (QD-1046). Slot ids are evs's,
// drawn per statement (evs_upload.go), never from a deposit or message id.
//
// Not built here: the judging of a same-network deposit's From beyond MailIngestAuthority.MaySendAs, which MAIL-M7-18
// completes. A mailbox's or group repo's mail from before its index is indexed by one first build
// (mail_index_build.go).
//
// On every leg but the extension's. A MailIngestor is safe for concurrent use: one pass runs at a time.

package sidecar

import (
	"bytes"
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"io"
	"maps"
	"net/mail"
	"sync"
	"sync/atomic"
	"time"

	"google.golang.org/protobuf/proto"

	"github.com/urnetwork/sidecar/protocol"
	"github.com/urnetwork/sidecar/protocol/bridge"
)

// This sidecar may not ingest the repo: it does not read and write it, or no authority says it does.
var ErrMailNotIngester = errors.New("mail repo not ingested by this sidecar")

// What a depositor's deposits in a mail repo are, at one pin.
type MailDepositorClass int

const (
	// The state at the pin is not held yet, or no authority answers: the deposit stands for a later pass.
	MailDepositorUnknown MailDepositorClass = iota
	// No right to deposit there at the pin: its deposits are consumed unrecorded.
	MailDepositorNone
	// A receiver or a member's device, by its deposit or write, which in a group repo holds while it also reads: its
	// deposits are mail.
	MailDepositorMail
	// In an owner-bound repo, a reader that does not write (§8.5, §11.12): its deposits are §16.8's read receipts,
	// which mail leaves alone. No other repo takes receipts (QD-1181).
	MailDepositorReceipts
	// The push's pin is before what this device retains, so it is not judged, and the installed state gives the
	// depositor no right there: the deposit stands, counting against no one, and no pass waits for it, since no later
	// state of this device judges that pin (QD-1196).
	MailDepositorUnjudged
	// In an owner-bound repo, such a reader that is a mail receiver there too, as the network's indexer enclave is in a
	// mailbox its member let it read (DESIGN-COMPUTE §11.10): its deposits are the mail it takes and its read receipts,
	// so what is no mail is a receipt, left alone.
	MailDepositorMailAndReceipts
)

// What ingest asks of §8's verified state. Implementations are safe for concurrent use.
type MailIngestAuthority interface {
	// Whether sidecarId reads and writes repoId now: a consented device of a mailbox's owner that is not read-only,
	// or a group repo's reader that writes (§15.7's readers).
	Ingests(repoId Id, sidecarId Id) bool
	// What depositorId's deposits in repoId are at pin, the deposit push's own; a nil pin asks at the installed
	// state, which never answers MailDepositorUnjudged.
	DepositorClass(repoId Id, depositorId Id, pin *bridge.AuthPin) MailDepositorClass
	// Whether signerSidecarId may send as fromAddress, an address of this network (mail:<alias>#send, §15.10): a
	// same-network deposit's label rests on it (D-MAIL-8).
	// An error leaves the deposit for a later pass, as no word on it.
	MaySendAs(ctx context.Context, signerSidecarId Id, fromAddress string) (bool, error)
}

// What a merge's deposit is judged by (§11.12's mail row): an authority that does not implement it takes no merged
// row. Implementations are safe for concurrent use.
type MailMergeAuthority interface {
	// Whether depositorId reads and writes repoId at pin, the deposit push's own, as a device that may write m/ and i/
	// itself does: only such a depositor's deposit carries a merged row (MailDeposit.merged), so no depositor gains a
	// label it could not write. A nil pin asks at the installed state.
	MergeWriter(repoId Id, depositorId Id, pin *bridge.AuthPin) bool
}

// MailIngestAuthority over the installed AclEngine.
//
// MaySendAs is judged at the installed state, since a device holds alias patterns only for the policy it runs
// (AclEngine.AllowAlias), and only for an address under Root whose zone OwnZone takes: with no OwnZone it refuses. A
// state is installed before its policy's detail, which has the patterns, so a refusal counts only once Detail has it.
type MailIngestAclAuthority struct {
	Engine *AclEngine
	// The user root the network's addresses are under.
	Root string
	// Whether a zone is this network's own: its label, its alias or one of its scopes. Nil refuses every From.
	OwnZone func(zone MailZone) bool
	// A verified custom From maps to its own network's policy alias. An unavailable answer grants no identity.
	CustomFrom func(address string) (MailRecipient, bool)
	// The mailbox an address of this network leads to now, zero for none (MailClient.addressMailbox), for a grant of a
	// member's own addresses (mail:autogroup:self). Nil: such a grant takes no address.
	Mailbox func(ctx context.Context, address MailRecipient) (Id, error)
	// Waits for the detail of the installed state's policy (MailClient.awaitPolicyDetail): nil once it is installed or
	// where none is on its way, an error where it did not come in time. Nil takes every state as it is.
	Detail func(ctx context.Context) error
	// Nil is real time.
	Clock Clock

	// the install whose detail did not come in time, which is waited for once
	detailLate atomic.Pointer[aclEngineInstall]
}

// Read and write on the repo at the installed state.
func (self *MailIngestAclAuthority) Ingests(repoId Id, sidecarId Id) bool {
	if self == nil || self.Engine == nil {
		return false
	}
	state := self.Engine.State()
	if state == nil {
		return false
	}
	access := state.EvsAccess(AclSidecarSubject(sidecarId), repoId, AclTokenAudienceEvs, clockOrReal(self.Clock).Now())
	return access.Rights.Has(AclEvsRead | AclEvsWrite)
}

// The depositor's rights at the pin. In an owner-bound repo read without write is a receipt depositor (§11.12), the
// one kind the read-receipt gate deposits into (evs_receipt_gate.go), and a mail depositor too where it is a mail
// receiver (AclEvsAccess.ReceiptsOnly); in any other, a group repo among them, deposit
// or write is a mail depositor even while it reads (QD-1181), but a read_only sidecar, whose deposit is §16.8's
// receipt deposit alone (§7.8's exchange), deposits no mail there.
//
// A pin before what this device retains (ErrConfigPinNotRetained from a log that judges pins: before its previous
// base, as a depositor's push is when it deposited on a state two bases behind this device's, or before the base a
// restored log starts at) is not judged, and counts against no one (QD-1196), as the evs read took the deposit's push
// (QD-1178, §10.9's judged row): that read checked the push's signature by the key the oldest retained rows give its
// signer, refusing a signer they do not admit at the pin, and ingest holds the signer to the depositor. Left for a
// later state, such a deposit would stand forever, since no later state of this device judges that pin, and the mail
// it carried, answered delivered, would never be listed. So the depositor is classed at the installed state, whose
// repo kind and sidecar row no later state changes: a receipt depositor or a read_only one outside an owner-bound
// repo as above, and a mail depositor where that state gives it deposit or write. One that state gives no right, a
// sidecar revoked or a grant ended since its deposit, is MailDepositorUnjudged: its deposit stands rather than being
// refused at a state it was not made at, or taken from a depositor that holds no right now. A pin ahead of the state,
// off its chain, or asked of an engine with no log stays MailDepositorUnknown.
func (self *MailIngestAclAuthority) DepositorClass(repoId Id, depositorId Id, pin *bridge.AuthPin) MailDepositorClass {
	if self == nil || self.Engine == nil {
		return MailDepositorUnknown
	}
	state := self.Engine.State()
	judged := true
	if pin != nil {
		pinned, err := self.Engine.stateAt(pin)
		switch {
		case err == nil:
			state = pinned
		case errors.Is(err, ErrConfigPinNotRetained) && self.Engine.states != nil:
			// before what this device retains: classed at the installed state, unjudged
			judged = false
		default:
			return MailDepositorUnknown
		}
	}
	if state == nil {
		return MailDepositorUnknown
	}
	access := state.EvsAccess(AclSidecarSubject(depositorId), repoId, AclTokenAudienceEvs, clockOrReal(self.Clock).Now())
	rights := access.Rights
	ownerBound := aclRepoKindOwnerBound(state.Repo(repoId).GetKind())
	depositor := state.sidecarState(depositorId)
	switch {
	case access.ReceiptsOnly:
		return MailDepositorReceipts
	case ownerBound && rights.Has(AclEvsRead) && !rights.Has(AclEvsWrite):
		return MailDepositorMailAndReceipts
	case !ownerBound && depositor != nil && depositor.readOnly:
		// its deposit right is for receipts, which no repo but an owner-bound one takes: its row's, whatever the pin
		return MailDepositorNone
	case rights.Has(AclEvsDeposit) || rights.Has(AclEvsWrite):
		return MailDepositorMail
	case !judged:
		return MailDepositorUnjudged
	}
	return MailDepositorNone
}

// Read and write at the pin, or at the installed state for a pin before what this device retains, as DepositorClass
// classes such a depositor; a pin ahead of the state or off its chain is no writer's.
func (self *MailIngestAclAuthority) MergeWriter(repoId Id, depositorId Id, pin *bridge.AuthPin) bool {
	if self == nil || self.Engine == nil {
		return false
	}
	state := self.Engine.State()
	if pin != nil {
		pinned, err := self.Engine.stateAt(pin)
		switch {
		case err == nil:
			state = pinned
		case errors.Is(err, ErrConfigPinNotRetained) && self.Engine.states != nil:
		default:
			return false
		}
	}
	if state == nil {
		return false
	}
	rights := state.EvsAccess(AclSidecarSubject(depositorId), repoId, AclTokenAudienceEvs, clockOrReal(self.Clock).Now()).Rights
	return rights.Has(AclEvsRead | AclEvsWrite)
}

// Whether the signer may send as the address, asked again where the state that refused it had no detail yet: right after
// a policy was saved, every address looks refused, and the label written then stays. Past Detail's wait the refusal
// stands, so a policy this device can't read holds no mail back, and is waited for once.
func (self *MailIngestAclAuthority) MaySendAs(ctx context.Context, signerSidecarId Id, fromAddress string) (bool, error) {
	if self == nil || self.Engine == nil || self.OwnZone == nil {
		return false, nil
	}
	for {
		judged := self.Engine.installed.Load()
		may, err := self.maySendAsNow(ctx, signerSidecarId, fromAddress)
		if may || err != nil || self.Detail == nil || judged == self.detailLate.Load() {
			return may, err
		}
		if err := self.Detail(ctx); err != nil {
			if ctx.Err() != nil {
				return false, ctx.Err()
			}
			self.detailLate.Store(judged)
			return false, nil
		}
		if judged == self.Engine.installed.Load() {
			// nothing came since, so the refusal had the detail
			return false, nil
		}
	}
}

// AclEngine.AllowAlias for the signer's send on the address's local part, at the installed state. Where the address leads
// is asked only once no grant takes it by its name.
func (self *MailIngestAclAuthority) maySendAsNow(ctx context.Context, signerSidecarId Id, fromAddress string) (bool, error) {
	recipient, err := ParseMailRecipient(self.Root, fromAddress)
	if err != nil {
		if self.CustomFrom == nil {
			return false, nil
		}
		var ok bool
		recipient, ok = self.CustomFrom(fromAddress)
		if !ok {
			return false, nil
		}
	}
	if recipient.Kind == MailAddressKindBurner || recipient.Kind == MailAddressKindReverseAlias || !self.OwnZone(recipient.Zone) {
		return false, nil
	}
	may := func(mailboxRepoId Id) bool {
		return self.Engine.AllowAlias(AclSidecarSubject(signerSidecarId), protocol.AclAction_ACL_ACTION_SEND,
			AclMailAddress{Alias: recipient.LocalPart, MailboxRepoId: mailboxRepoId, InScope: recipient.Zone.Scope != ""}, clockOrReal(self.Clock).Now()).Allowed
	}
	if may(Id{}) {
		return true, nil
	}
	if self.Mailbox == nil {
		return false, nil
	}
	mailboxRepoId, err := self.Mailbox(ctx, recipient)
	if err != nil || mailboxRepoId == (Id{}) {
		return false, err
	}
	return may(mailboxRepoId), nil
}

// What MailIngestor is tuned by (MAIL-M7-15).
type MailIngestSettings struct {
	// The most bytes of one deposit's plaintext this reader opens: the message and its trailer. pro.yml's
	// mail_inbound_message_bytes is 50 MiB at its highest (§20.4), which the component sets from GET /sidecar/limits;
	// the default holds that and a trailer. A deposit past it stands unread. Non-positive opens none.
	DepositMaxByteCount int64
	// The most bytes of a deposit's trailer: MailIngress's 1,024, MailAuthEvidence's 8,192 and 100 recipients of at
	// most 318 bytes fit 48 KiB, and 64 KiB leaves room for a newer writer's fields. Non-positive takes none.
	TrailerMaxByteCount int
	// The most recipients one trailer names (§15.7's 100, pro.yml's mail_inbound_recipients): past it the deposit is
	// consumed unrecorded, as no receiver makes one. Non-positive takes none.
	RecipientMaxCount int
	// How long Run waits for a change before it ingests anyway, which covers a hint that never came: an hour, as
	// evs's own resync is. Non-positive ingests only on a change.
	ResyncInterval time.Duration
	// How long Run waits after a pass that failed, that left a deposit whose pin this device does not hold yet, or that
	// has no watch, before it tries again. Non-positive takes MinPassInterval.
	RetryInterval time.Duration
	// The least time between two of Run's passes, so a burst of hints is one pass. Non-positive takes none.
	MinPassInterval time.Duration
	// The message walk's bounds; nil takes DefaultMailParseSettings.
	Parse *MailParseSettings
	// The spam scorer's; nil takes DefaultMailSpamSettings.
	Spam *MailSpamSettings
	// The i/ writer's; nil takes DefaultMailStoreSettings.
	Store *MailStoreSettings
	// The eraser's; nil takes DefaultMailEraseSettings.
	Erase *MailEraseSettings
	// The most waiting deposits one read shows while the repo is read-only (MailIngestor.Waiting): each is a row of at
	// most 16 KiB held in memory, so 1,024 hold at most 16 MiB and a lapse's grace of more says only that more stand.
	WaitingMaxCount int
	// A test's reading of a depositing push's time (SetPushTimeForTest). Nil takes it as signed.
	pushTime func(time.Time) time.Time
}

// The one default.
func DefaultMailIngestSettings() *MailIngestSettings {
	return &MailIngestSettings{
		DepositMaxByteCount: 50*1024*1024 + 64*1024,
		TrailerMaxByteCount: 64 * 1024,
		RecipientMaxCount:   100,
		ResyncInterval:      time.Hour,
		RetryInterval:       30 * time.Second,
		MinPassInterval:     time.Second,
		WaitingMaxCount:     1024,
	}
}

// Why ingest raised an alarm.
type MailIngestAlarmKind string

const (
	// A deposit that is not a message and its trailer, or names no recipient: consumed unrecorded.
	MailIngestAlarmBadDeposit MailIngestAlarmKind = "bad_deposit"
	// A deposit from a sidecar with no right to deposit there at its pin: consumed unrecorded.
	MailIngestAlarmDepositor MailIngestAlarmKind = "depositor"
	// A receiver's deposit whose receiver is not the push's signer: written as evidence unavailable.
	MailIngestAlarmWrongSigner MailIngestAlarmKind = "wrong_signer"
	// Evidence that names another message, receiver or version: dropped, the message evidence unavailable.
	MailIngestAlarmEvidence MailIngestAlarmKind = "evidence"
	// A deposit that did not open and that no erasure names: left standing.
	MailIngestAlarmUnopened MailIngestAlarmKind = "unopened"
	// A deposit of an unknown version or past this reader's bound: left standing.
	MailIngestAlarmUnread MailIngestAlarmKind = "unread"
	// A deposit carrying a merge's row (MailDeposit.merged) from a sidecar that does not read and write the repo at its
	// pin: the row dropped, the message ingested as any other deposit's.
	MailIngestAlarmMerged MailIngestAlarmKind = "merged"
)

// One alarm. Ids only (I-13).
type MailIngestAlarm struct {
	Kind        MailIngestAlarmKind
	RepoId      Id
	DepositorId Id
	// The deposit's id, the message's.
	MessageId Id
}

// One message as ingest wrote it.
type MailMessage struct {
	RepoId Id
	// The message's id, its deposit's.
	Id Id
	// The month its m/ and i/ paths are under.
	Month MailYearMonth
	// Its i/ row.
	Entry *protocol.IndexEntry
	// Its label and what it rests on (I-11).
	Label *MailLabelResult
	// The sidecar that deposited it: its receiver, or for same-network mail its sender's device.
	DepositorId Id
	// Outside mail, which taints a run that reads it (R-MAIL-10, I-9): everything but member-signed mail.
	Untrusted bool
	// The message's bytes as received.
	ByteCount uint64
	// A receiver's deposit, internet mail, rather than a same-network one, and the SNI its sealed MailIngress names,
	// empty for none: what a reader's mail_receiver_alarm judges (MAIL-M7-25).
	ReceiverDeposit bool
	Sni             string
	// A merge's message (§11.12's mail row), carried with its source's row: no new mail, so nothing forwards, notifies
	// or alarms over it.
	Merged bool
}

// Whether a message's row marks it untrusted (R-MAIL-10, I-9): every label but MAIL_TLS_MEMBER_SIGNED, which only a
// same-network deposit whose signer may send as its From takes. A row with no label, a sent copy's, is this
// network's own.
func MailEntryUntrusted(entry *protocol.IndexEntry) bool {
	switch entry.GetTlsLabel() {
	case protocol.MailTlsLabel_MAIL_TLS_MEMBER_SIGNED, protocol.MailTlsLabel_MAIL_TLS_LABEL_UNSPECIFIED:
		return false
	}
	return true
}

// The grant a received message's reach receipt names: the fields RecordReachNote takes of it.
type MailIngestGrant struct {
	GrantId       []byte
	PolicyVersion uint64
	Owner         []byte
	Approver      []byte
	ActionId      []byte
}

// What one pass did.
type MailIngestPass struct {
	// Messages this pass wrote.
	Ingested int
	// Deposits whose message stood already: another reader's write, or this one's before a crash.
	Present int
	// Deposits of erased messages, consumed with no message.
	Erased int
	// Deposits consumed unrecorded.
	Refused int
	// Deposits left standing: unopened, unread, a depositor not yet judged, or read receipts.
	Left int
	// Of those, the deposits whose depositor is not judged yet: their push's pin is one this device does not hold.
	Pending int
	// Of those, the deposits no state of this device judges, pinned before what it retains, whose depositor the
	// installed state gives no right there (MailDepositorUnjudged).
	Unjudged int
	// Deposits a CONSUME named.
	Consumed int
	// The repo is read-only for now, the hosted store in a downgrade's grace (MailIngestArgs.Waits): the pass read,
	// wrote, consumed and alarmed nothing, and every deposit waits.
	Waiting bool
}

// What NewMailIngestor builds on.
type MailIngestArgs struct {
	// What the mailbox's block decisions say of a received message. It only reads, since Waiting asks it too.
	blockDelivery func(ctx context.Context, repoId Id, deposit *protocol.MailDeposit, message BlobSource) (mailBlockDelivery, error)
	// Corrects the history where a message received at receiveTime returns an automatic unsubscribe reply (D-BW-9). It
	// writes to the mailbox, so only a pass that files the message calls it, before the message is filed.
	blockBounce func(ctx context.Context, repoId Id, deposit *protocol.MailDeposit, receiveTime time.Time, message BlobSource) error
	// The mailbox or the group repo.
	Repo *EvsRepo
	// This sidecar.
	SidecarId Id
	// The user root its addresses are under, which tells a burner's recipient from the rest.
	Root string
	// Nil refuses every pass.
	Authority MailIngestAuthority
	// The operator list labels are decided against; nil takes the embedded one.
	Operators *MailOperatorList
	// RecordReach.Note, with the grant a recipient's listen rests on; either nil notes no receipt.
	Reach      func(note *RecordReachNote) error
	ReachGrant func(address string, depositorId Id) *MailIngestGrant
	// MailVault.NoteUsedAt on a consented device of the mailbox's owner, nil elsewhere.
	UsedAt func(ctx context.Context, address string, domain string, at time.Time) error
	// Goes on with the owner's vault deletions left open, at the start of each pass that writes. Nil for a group's inbox.
	ResumeDeletions func(ctx context.Context) error
	// Called with each message this device's push wrote, on the pass's goroutine.
	Message func(message *MailMessage)
	// Called with each new message before the push that writes it, on the pass's goroutine: what must be known of it even
	// where the push's answer is lost, or the process ends right after it, and Message is never called. A merged message
	// and a blocked one never reach it.
	filing func(message *MailMessage)
	// Called with each alarm, on the pass's goroutine. MAIL-M7-25 raises them as mail_receiver_alarm events.
	Alarm func(alarm *MailIngestAlarm)
	// Whether the repo is read-only for now, as the hosted mail repos are in a downgrade's grace until the wizard
	// moves them (D-MAIL-20, D-MAIL-21; mail_grace.go): a pass then neither writes nor consumes nor alarms, its
	// deposits waiting for the network to pay or the repos to move, which MailIngestor.Waiting shows. Nil is never.
	Waits func() bool
	// This device's decrypted copies of what an erasure a pass finishes takes (MailEraserArgs), nil for none.
	Purge MailLocalPurge
	// Nil is real time.
	Clock Clock
	// What dates the flags a pass writes, a blocked sender's trash (MailClient.flagClock); nil is Clock.
	FlagClock Clock
	// Nil logs nothing.
	Log Logger
	// Nil takes DefaultMailIngestSettings.
	Settings *MailIngestSettings
}

// One mail repo's ingester on this device. See the file header.
type MailIngestor struct {
	blockFlags *MailFlagWriter
	repoId     Id
	sidecarId  Id
	root       string
	repo       mailIngestRepo
	index      *MailIndexWriter
	scorer     *MailSpamScorer
	erased     *mailErasedView
	eraser     *MailEraser
	authority  MailIngestAuthority
	operators  *MailOperatorList
	args       *MailIngestArgs
	clock      Clock
	log        Logger
	settings   *MailIngestSettings

	// Held over a pass, so one runs at a time.
	passLock sync.Mutex
	// A finished sweep covers only these two signed ref versions. A restart starts at zero.
	reconciledMain    uint64
	reconciledErasure uint64
	// The alarms raised of what still stands as the last whole pass left it, and those the pass that runs has met. Under
	// passLock.
	raisedAlarms map[MailIngestAlarm]bool
	metAlarms    map[MailIngestAlarm]bool
	// One pending wake.
	wake chan struct{}
}

// The ingestor of args.Repo.
func NewMailIngestor(args *MailIngestArgs) (*MailIngestor, error) {
	if args == nil || args.Repo == nil {
		return nil, fmt.Errorf("%w: no repo", ErrMailNotIngester)
	}
	settings := args.Settings
	if settings == nil {
		settings = DefaultMailIngestSettings()
	}
	storeSettings := settings.Store
	if storeSettings == nil {
		storeSettings = DefaultMailStoreSettings()
	}
	store := newMailEvsStore(args.Repo, nil, storeSettings)
	ingestor := newMailIngestor(args.Repo.RepoId(), &mailIngestEvsRepo{repo: args.Repo}, store, args)
	authority, ok := args.Authority.(MailEraseAuthority)
	if !ok {
		authority = &mailIngestEvsRepo{repo: args.Repo}
	}
	eraser, err := NewMailEraser(&MailEraserArgs{
		Repo: args.Repo, SidecarId: args.SidecarId, Authority: authority, Purge: args.Purge, Progress: args.Repo.client.erasureProgress(args.Repo.RepoId()),
		Clock: args.Clock, Log: args.Log, Settings: settings.Erase,
	})
	if err != nil {
		return nil, err
	}
	ingestor.eraser = eraser
	return ingestor, nil
}

// An ingestor of repoId over repo's deposit refs and store's files.
func newMailIngestor(repoId Id, repo mailIngestRepo, store mailStore, args *MailIngestArgs) *MailIngestor {
	settings := args.Settings
	if settings == nil {
		settings = DefaultMailIngestSettings()
	}
	storeSettings := settings.Store
	if storeSettings == nil {
		storeSettings = DefaultMailStoreSettings()
	}
	spamSettings := settings.Spam
	if spamSettings == nil {
		spamSettings = DefaultMailSpamSettings()
	}
	log := args.Log
	if log == nil {
		log = NewNoopLogger()
	}
	flagClock := args.FlagClock
	if flagClock == nil {
		flagClock = args.Clock
	}
	return &MailIngestor{
		blockFlags: NewMailFlagWriter(store, NewMailHlc(flagClock), args.SidecarId, storeSettings),
		repoId:     repoId,
		sidecarId:  args.SidecarId,
		root:       args.Root,
		repo:       repo,
		index:      NewMailIndexWriter(store, storeSettings),
		scorer:     NewMailSpamScorer(store, spamSettings),
		erased:     newMailErasedView(),
		authority:  args.Authority,
		operators:  args.Operators,
		args:       args,
		clock:      clockOrReal(args.Clock),
		log:        log,
		settings:   settings,

		raisedAlarms: map[MailIngestAlarm]bool{},
		metAlarms:    map[MailIngestAlarm]bool{},
		wake:         make(chan struct{}, 1),
	}
}

// Asks Run for a pass soon. Never blocks.
func (self *MailIngestor) Wake() {
	select {
	case self.wake <- struct{}{}:
	default:
	}
}

// Ingests until ctx ends: a pass at the start, at each change of the repo's refs and every ResyncInterval, a failed
// pass tried again after RetryInterval. A repo that can't be watched yet, as a new mailbox before this device holds its
// key, is asked again at each pass, which come at RetryInterval until the watch stands, since no change can announce
// itself until one does. Its owner calls it once and tears the ingestor down when it returns.
func (self *MailIngestor) Run(ctx context.Context) {
	var stop func()
	defer func() {
		if stop != nil {
			stop()
		}
	}()
	told := false
	mailRunPasses(ctx, self.clock, self.settings.MinPassInterval, self.wake, func() time.Duration {
		if stop == nil {
			// before the pass reads, so a change that it misses brings the next one
			watch, err := self.repo.Watch(ctx, self.Wake)
			switch {
			case err == nil:
				stop = watch
			case ctx.Err() != nil:
				return 0
			case !told:
				told = true
				self.log.Warningf("[mail]ingest %s: no watch yet, ingesting on the timer until one stands: %v", self.repoId, err)
			}
		}
		pass, err := self.Ingest(ctx)
		if ctx.Err() != nil {
			return 0
		}
		if err != nil && !errors.Is(err, ErrMailNotIngester) {
			self.log.Warningf("[mail]ingest %s: %v", self.repoId, err)
		}
		if stop == nil || err != nil || 0 < pass.Pending || pass.Waiting {
			// no watch, a failed pass, a deposit whose pin this device's state has yet to reach, or a read-only repo:
			// no hint announces the end of any of them
			return self.settings.retryWait()
		}
		return self.settings.ResyncInterval
	})
}

// How long a pass that failed, that left a deposit whose pin this device does not hold yet, or that has no watch waits
// before the next: RetryInterval, else MinPassInterval, and with neither positive only a change brings it.
func (self *MailIngestSettings) retryWait() time.Duration {
	if 0 < self.RetryInterval {
		return self.RetryInterval
	}
	return max(self.MinPassInterval, 0)
}

// Passes on the caller's goroutine until ctx ends: one at once, then one at each wake and once the wait the last pass
// answered runs out, never two within gap of each other, so wakes that come while a pass runs or within gap after it
// bring one pass. A wait that is not positive leaves the next pass to a wake alone. Both waits run from the pass's end,
// each a time waited for itself (QD-1425), so a move of the clock past the gap's end does not push the timed wait
// later. MailIngestor.Run's loop, and a group repo's on the mail component (mail_component_group.go). No pass starts
// once ctx has ended, a wake or a timer taken as it ended included, so nothing is ingested or written on the dead
// context, and an ended ctx asks the clock for nothing.
func mailRunPasses(ctx context.Context, clock Clock, gap time.Duration, wake <-chan struct{}, pass func() (wait time.Duration)) {
	gap = max(gap, 0)
	// select takes any of its ready cases at random: a wake or a timer taken as ctx ended reads as the end
	for ctx.Err() == nil {
		wait := pass()
		if ctx.Err() != nil {
			return
		}
		passEnd := clock.Now()
		// the least gap first, so a burst of wakes is one pass
		if 0 < gap {
			select {
			case <-ctx.Done():
				return
			case <-ClockAfterAt(clock, passEnd.Add(gap)):
			}
			if ctx.Err() != nil {
				return
			}
		}
		if 0 < wait && wait <= gap {
			// the timed wait is spent: the next pass is due
			continue
		}
		// with no timed wait, only a wake brings the next pass
		var timer <-chan time.Time
		if 0 < wait {
			timer = ClockAfterAt(clock, passEnd.Add(wait))
		}
		select {
		case <-ctx.Done():
		case <-wake:
		case <-timer:
		}
	}
}

// One pass over the repo's deposit refs: see the file header. The first failure to read, write or consume stops the
// pass, which keeps what it did, and what a pass leaves the next takes up.
func (self *MailIngestor) Ingest(ctx context.Context) (*MailIngestPass, error) {
	self.passLock.Lock()
	defer self.passLock.Unlock()
	pass := &MailIngestPass{}
	if self.authority == nil || !self.authority.Ingests(self.repoId, self.sidecarId) {
		return pass, ErrMailNotIngester
	}
	if self.args.Waits != nil && self.args.Waits() {
		// a read-only repo: nothing is consumed that could not be written, and nothing alarms meanwhile (D-MAIL-21)
		pass.Waiting = true
		return pass, nil
	}
	if _, err := self.erased.refresh(ctx, self.repo.Erasures); err != nil {
		return pass, err
	}
	// An erasure that cannot be finished, as one in a month with an i/ segment that does not parse, holds back no mail:
	// the read above names what it erased, so none of that is written again. Its error is answered once the mail is in,
	// and the next pass takes it up again after RetryInterval.
	erasedErr := self.reconcileErased(ctx)
	if self.args.ResumeDeletions != nil {
		if err := self.args.ResumeDeletions(ctx); err != nil && ctx.Err() == nil {
			// mail goes on coming in: the next pass tries again
			self.log.Warningf("[mail]ingest %s: a deletion stays open: %v", self.repoId, err)
		}
	}
	clear(self.metAlarms)
	if err := self.ingestRefs(ctx, pass); err != nil {
		return pass, errors.Join(err, erasedErr)
	}
	// the pass read every ref, so an alarm it did not meet is of a deposit that no longer stands
	self.raisedAlarms = maps.Clone(self.metAlarms)
	return pass, erasedErr
}

// Every depositor's ref, in id order. The first failure stops the walk.
func (self *MailIngestor) ingestRefs(ctx context.Context, pass *MailIngestPass) error {
	// a person's verdict since the last pass, on this device or another, is taught by a scorer of its own
	self.scorer.Refresh()
	depositorIds, err := self.repo.Depositors(ctx)
	if err != nil {
		return err
	}
	for _, depositorId := range depositorIds {
		if err := ctx.Err(); err != nil {
			return err
		}
		if self.authority.DepositorClass(self.repoId, depositorId, nil) == MailDepositorReceipts {
			// an owner-bound repo's reader's receipt ref, which the record ingests: never opened here
			continue
		}
		if err := self.ingestRef(ctx, depositorId, pass); err != nil {
			return err
		}
	}
	return nil
}

// One depositor's ref: each standing deposit ingested, then one CONSUME of those that settled.
func (self *MailIngestor) ingestRef(ctx context.Context, depositorId Id, pass *MailIngestPass) error {
	settledIds := []Id{}
	// the highest version at or below which this read left nothing standing
	consumedThrough := uint64(0)
	anyLeft := false
	seen := func(deposit *EvsDeposit, settled bool) {
		if !settled {
			anyLeft = true
			pass.Left += 1
			return
		}
		settledIds = append(settledIds, Id(deposit.EntryId))
		if !anyLeft {
			consumedThrough = max(consumedThrough, deposit.Version)
		}
	}
	afterVersion := uint64(0)
	// the deposit read a second time, zero for none
	rereadId := Id{}
	var readErr error
	for {
		readErr = self.repo.ReadDeposits(ctx, depositorId, afterVersion, func(deposit *EvsDeposit, body BlobSource) error {
			settled, err := self.ingestDeposit(ctx, depositorId, deposit, body, pass)
			if err != nil {
				return err
			}
			afterVersion = max(afterVersion, deposit.Version)
			seen(deposit, settled)
			return nil
		})
		var openError *EvsDepositOpenError
		if !errors.As(readErr, &openError) || openError.Deposit == nil || openError.Deposit.Version <= afterVersion || ctx.Err() != nil {
			break
		}
		if messageId := Id(openError.Deposit.EntryId); messageId != rereadId && mailDepositGone(openError) {
			// Another of the member's devices, which reads this mailbox too, may have ingested and consumed it between
			// this read's list and its open, and a CONSUME takes the slot. The second read lists what stands by then, so
			// only a deposit that still stands is judged: the person has an alarm of a lost message, never of a race.
			rereadId = messageId
			readErr = nil
			continue
		}
		settled, passable := self.unopened(depositorId, openError, pass)
		if !passable {
			break
		}
		// read on after the deposit that did not open
		afterVersion = openError.Deposit.Version
		seen(openError.Deposit, settled)
		readErr = nil
	}
	if 0 < len(settledIds) {
		testHookBarrier("mail.ingest.consume.before", "")
		err := self.repo.Consume(ctx, depositorId, settledIds, consumedThrough)
		testHookBarrier("mail.ingest.consume.after", "")
		if err != nil {
			return err
		}
		pass.Consumed += len(settledIds)
	}
	return readErr
}

// A deposit that did not open. One an erasure names is consumed with no message (FS-13): settled. One whose slot or
// key is gone with no erasure naming it stands, with an alarm, and the read goes on past it; without one where an
// ERASE names it that nobody here can vouch for. Any other failure, a transport's among them, is not passable: the
// read stops there.
func (self *MailIngestor) unopened(depositorId Id, openError *EvsDepositOpenError, pass *MailIngestPass) (settled bool, passable bool) {
	messageId := Id(openError.Deposit.EntryId)
	if _, erased := self.erased.erased(messageId); erased {
		pass.Erased += 1
		return true, true
	}
	if mailDepositGone(openError) {
		if _, named := self.erased.uncheckedMessage(messageId); !named {
			self.alarm(MailIngestAlarmUnopened, depositorId, messageId)
		}
		return false, true
	}
	return false, false
}

// Whether a deposit did not open because its slot or key is gone, not because a read failed.
func mailDepositGone(openError *EvsDepositOpenError) bool {
	return errors.Is(openError.Err, ErrEvsSealInvalid) || errors.Is(openError.Err, ErrEvsObjectMissing) || errors.Is(openError.Err, ErrEvsEntryRefused)
}

// One alarm to the caller's sink: once for a deposit that stands, however many passes meet it, for a pass runs at each
// change of the mailbox. A restart says it again. Under passLock.
func (self *MailIngestor) alarm(kind MailIngestAlarmKind, depositorId Id, messageId Id) {
	alarm := MailIngestAlarm{Kind: kind, RepoId: self.repoId, DepositorId: depositorId, MessageId: messageId}
	raised := self.raisedAlarms[alarm]
	self.raisedAlarms[alarm], self.metAlarms[alarm] = true, true
	if !raised && self.args.Alarm != nil {
		self.args.Alarm(&alarm)
	}
}

// What ingest takes of a deposit's trailer: the sealed trailer with everything dropped that its push's signer or its
// evidence's own names do not support (the file header's evidence row). Every reader drops the same, so racing
// readers still agree on the receive time and the path. alarm takes what it raises, nil raising none.
func (self *MailIngestor) effectiveDeposit(depositorId Id, deposit *EvsDeposit, sealed *protocol.MailDeposit, messageSha256 []byte, alarm mailIngestAlarmFunc) *protocol.MailDeposit {
	messageId := Id(deposit.EntryId)
	effective := proto.CloneOf(sealed)
	dropSession := func() {
		effective.Ingress, effective.Evidence = nil, nil
		effective.RequireTls = false
		effective.TlsVersion, effective.TlsSuite = 0, 0
	}
	if !mailReceiverDeposit(sealed) {
		// a same-network deposit sets version, mail_from and recipients only (MAIL-FORMAT.md)
		dropSession()
		return effective
	}
	if !bytes.Equal(sealed.GetReceiverSidecarId(), deposit.SignerSidecarId.Bytes()) {
		alarm.raise(MailIngestAlarmWrongSigner, depositorId, messageId)
		dropSession()
		return effective
	}
	if ingress := sealed.GetIngress(); ingress != nil && ingress.GetVersion() != mailFormatVersion {
		effective.Ingress = nil
	}
	if evidence := sealed.GetEvidence(); evidence != nil {
		if evidence.GetVersion() != mailFormatVersion || !bytes.Equal(evidence.GetReceiverSidecarId(), sealed.GetReceiverSidecarId()) ||
			!bytes.Equal(evidence.GetMessageSha256(), messageSha256) {
			alarm.raise(MailIngestAlarmEvidence, depositorId, messageId)
			effective.Evidence = nil
		}
	}
	return effective
}

// The first address of a From value, lowercase, or empty where it holds none.
func mailFromAddress(from string) string {
	if from == "" || mailFromParseMaxByteCount < len(from) {
		return ""
	}
	parser := &mail.AddressParser{WordDecoder: mailWordDecoder}
	addresses, err := parser.ParseList(from)
	if err != nil || len(addresses) == 0 {
		return ""
	}
	return dnsAsciiLower(addresses[0].Address)
}

// Where a prepared deposit's alarms go: an ingest pass's sink, or none for a read that only shows what waits.
type mailIngestAlarmFunc func(kind MailIngestAlarmKind, depositorId Id, messageId Id)

// Raises an alarm where a sink takes it.
func (self mailIngestAlarmFunc) raise(kind MailIngestAlarmKind, depositorId Id, messageId Id) {
	if self != nil {
		self(kind, depositorId, messageId)
	}
}

// What a deposit settles as before anything is written.
type mailDepositVerdict int

const (
	// Prepared: its message and row are written, or it settles as present.
	mailDepositWrite mailDepositVerdict = iota
	// Settled with nothing written: erased, or consumed unrecorded.
	mailDepositSettled
	// Left standing for a later pass or another reader.
	mailDepositStands
)

// One deposit as ingest would write it: its message, row, path and what it rests on.
type mailPreparedDeposit struct {
	blocked   bool
	messageId Id
	month     MailYearMonth
	entry     *protocol.IndexEntry
	// the m/ file's content: the received message under its ingest headers, or a merged message's m/ as carried
	content BlobSource
	// the received message alone; nil for a merged one
	message BlobSource
	path    string
	// for a received or same-network deposit; nil for a merged one
	label             *MailLabelResult
	effective         *protocol.MailDeposit
	parsed            *MailParsed
	receiveTimeMillis uint64
	messageByteCount  int64
	// a merge's deposit carrying its source's row (MailDeposit.merged), taken from a writer of the repo
	merged bool
}

// What the deposit's signer is to the repo at the deposit's pin. One that a merge brought in is classed at the installed
// state, since no state of this log judges its pin. Where that state gives its signer no right it stands, as one pinned
// before what this device retains does, rather than being refused for a right that its signer had in the log it left.
func (self *MailIngestor) depositorClass(depositorId Id, deposit *EvsDeposit) MailDepositorClass {
	if !deposit.movedUnjudged {
		return self.authority.DepositorClass(self.repoId, depositorId, deposit.AuthPin)
	}
	class := self.authority.DepositorClass(self.repoId, depositorId, nil)
	if class == MailDepositorNone {
		return MailDepositorUnjudged
	}
	return class
}

// Whether the deposit's signer reads and writes the repo at its pin, from whom alone a merged row is taken
// (MailMergeAuthority): an authority that does not answer takes none, the closed direction.
func (self *MailIngestor) mergeWriter(depositorId Id, pin *bridge.AuthPin) bool {
	authority, ok := self.authority.(MailMergeAuthority)
	return ok && authority.MergeWriter(self.repoId, depositorId, pin)
}

// One opened deposit judged and built as ingest writes it, with nothing written or consumed: its verdict, and where
// that is mailDepositWrite what to write. pass takes the counts of what settles or stands. An error is a failure to
// read, which stops the pass.
func (self *MailIngestor) prepareDeposit(ctx context.Context, depositorId Id, deposit *EvsDeposit, body BlobSource, pass *MailIngestPass, alarm mailIngestAlarmFunc) (*mailPreparedDeposit, mailDepositVerdict, error) {
	messageId := Id(deposit.EntryId)
	if _, erased := self.erased.erased(messageId); erased {
		pass.Erased += 1
		return nil, mailDepositSettled, nil
	}
	if deposit.SignerSidecarId != depositorId {
		// a deposit ref takes only its depositor's own deposits (§11.8's refs table): the evs read holds that at a
		// judged pin and takes a push pinned before what it retains unjudged (QD-1178), so ingest holds it here
		alarm.raise(MailIngestAlarmDepositor, depositorId, messageId)
		pass.Refused += 1
		return nil, mailDepositSettled, nil
	}
	class := self.depositorClass(depositorId, deposit)
	switch class {
	case MailDepositorMail, MailDepositorMailAndReceipts:
	case MailDepositorNone:
		alarm.raise(MailIngestAlarmDepositor, depositorId, messageId)
		pass.Refused += 1
		return nil, mailDepositSettled, nil
	case MailDepositorReceipts:
		return nil, mailDepositStands, nil
	case MailDepositorUnjudged:
		// no state of this device judges it, and no pass waits for one
		pass.Unjudged += 1
		return nil, mailDepositStands, nil
	default:
		// a pin this device does not hold yet: Run tries again after RetryInterval
		pass.Pending += 1
		return nil, mailDepositStands, nil
	}
	messageByteCount, sealed, err := mailOpenDeposit(body, self.settings.DepositMaxByteCount, self.settings.TrailerMaxByteCount)
	if errors.Is(err, ErrMailDepositTooLarge) || errors.Is(err, ErrMailDepositVersion) {
		alarm.raise(MailIngestAlarmUnread, depositorId, messageId)
		return nil, mailDepositStands, nil
	}
	if err != nil && !errors.Is(err, ErrMailDepositInvalid) {
		return nil, mailDepositStands, err
	}
	if err != nil && class == MailDepositorMailAndReceipts {
		// a read receipt of its own, which is the record's
		return nil, mailDepositStands, nil
	}
	if err != nil {
		alarm.raise(MailIngestAlarmBadDeposit, depositorId, messageId)
		pass.Refused += 1
		return nil, mailDepositSettled, nil
	}
	// the message where the deposit holds it, each pass over it a reader of its own
	message := BlobSection(body, 0, messageByteCount)
	if sealed.GetMerged() != nil {
		pin := deposit.AuthPin
		if deposit.movedUnjudged {
			pin = nil
		}
		if self.mergeWriter(depositorId, pin) {
			// a merged row names its own message, whatever recipients the trailer lists
			return self.prepareMerged(depositorId, deposit, sealed.GetMerged(), message, pass, alarm)
		}
		// a row only a writer of the repo may carry: the deposit is ingested as any other, its claim dropped
		alarm.raise(MailIngestAlarmMerged, depositorId, messageId)
		sealed = proto.CloneOf(sealed)
		sealed.Merged = nil
	}
	if len(sealed.GetRecipients()) == 0 || self.settings.RecipientMaxCount < len(sealed.GetRecipients()) {
		alarm.raise(MailIngestAlarmBadDeposit, depositorId, messageId)
		pass.Refused += 1
		return nil, mailDepositSettled, nil
	}
	hash := sha256.New()
	hashReader := NewBlobReader(message)
	_, err = io.Copy(hash, hashReader)
	hashReader.Close()
	if err != nil {
		return nil, mailDepositStands, err
	}
	messageSha256 := hash.Sum(nil)
	effective := self.effectiveDeposit(depositorId, deposit, sealed, messageSha256, alarm)
	pushTime := deposit.Time
	if self.settings.pushTime != nil {
		pushTime = self.settings.pushTime(pushTime)
	}
	pushTimeMillis := uint64(max(pushTime.UnixMilli(), 0))
	receiveTimeMillis := MailDepositReceiveTime(effective, pushTimeMillis)
	month := MailYearMonthOf(receiveTimeMillis)

	parseSettings := self.settings.Parse
	if parseSettings == nil {
		parseSettings = DefaultMailParseSettings()
	}
	parseReader := NewBlobReader(message)
	parsed, err := MailParseMessage(parseReader, parseSettings)
	parseReader.Close()
	if err != nil {
		return nil, mailDepositStands, err
	}
	sameNetwork := !mailReceiverDeposit(effective)
	signerMaySendAsFrom := false
	if sameNetwork {
		if fromAddress := mailFromAddress(parsed.From); fromAddress != "" {
			signerMaySendAsFrom, err = self.authority.MaySendAs(ctx, deposit.SignerSidecarId, fromAddress)
			if err != nil {
				return nil, mailDepositStands, err
			}
		}
	}
	label := MailLabelDecide(&MailLabelInput{
		Deposit:             effective,
		MessageSha256:       messageSha256,
		FromDomain:          parsed.FromDomain,
		Root:                self.root,
		SignerMaySendAsFrom: signerMaySendAsFrom,
		Operators:           self.operators,
	})
	verdict, err := self.scorer.Score(ctx, parsed, effective)
	if err != nil {
		return nil, mailDepositStands, err
	}
	var delivery mailBlockDelivery
	if !sameNetwork && self.args.blockDelivery != nil {
		delivery, err = self.args.blockDelivery(ctx, self.repoId, effective, message)
		if err != nil {
			return nil, mailDepositStands, err
		}
		if delivery.kept {
			verdict.Score = 0
		}
	}
	entry, err := MailBuildIndexEntry(&MailIndexEntryInput{
		Id:             messageId,
		Deposit:        effective,
		PushTimeMillis: pushTimeMillis,
		ByteCount:      uint64(messageByteCount),
		Parsed:         parsed,
		TlsLabel:       label.Label,
		TlsBasis:       label.Basis,
		SpamScore:      verdict.Score,
		OneTimeCode:    MailExtractOneTimeCode(parsed.Subject, parsed.Text),
	})
	if err != nil {
		// a first recipient that is no address: no row can name the message
		alarm.raise(MailIngestAlarmBadDeposit, depositorId, messageId)
		pass.Refused += 1
		return nil, mailDepositSettled, nil
	}
	headers := MailIngestHeaders(effective, messageId, parsed.FromDomain)
	return &mailPreparedDeposit{
		blocked: delivery.blocked, messageId: messageId, month: month, entry: entry,
		content: BlobConcat(bytes.NewReader(headers), message), message: message, path: MailMessagePath(month, messageId),
		label: label, effective: effective, parsed: parsed, receiveTimeMillis: receiveTimeMillis,
		messageByteCount: messageByteCount,
	}, mailDepositWrite, nil
}

// A merge's deposit from a writer of the repo (§11.12's mail row; question storage-plan-mail-merge-label): the
// message keeps its source's id, month and row, labels and all, the row marked merged, and its m/ is the source's as
// carried, its ingest headers already in it, so nothing is judged, scored or labeled again. A row that names no
// 16-byte id or no time names no path, and is consumed unrecorded; one an erasure names is consumed with no message.
func (self *MailIngestor) prepareMerged(depositorId Id, deposit *EvsDeposit, row *protocol.IndexEntry, message BlobSource, pass *MailIngestPass, alarm mailIngestAlarmFunc) (*mailPreparedDeposit, mailDepositVerdict, error) {
	messageId, err := IdFromBytes(row.GetId())
	if err != nil || row.GetTime() == 0 {
		alarm.raise(MailIngestAlarmBadDeposit, depositorId, Id(deposit.EntryId))
		pass.Refused += 1
		return nil, mailDepositSettled, nil
	}
	if _, erased := self.erased.erased(messageId); erased {
		pass.Erased += 1
		return nil, mailDepositSettled, nil
	}
	entry := proto.CloneOf(row)
	entry.Merged = true
	month := MailYearMonthOf(entry.GetTime())
	return &mailPreparedDeposit{
		messageId: messageId, month: month, entry: entry, content: message, path: MailMessagePath(month, messageId),
		messageByteCount: message.Size(), merged: true,
	}, mailDepositWrite, nil
}

// One opened deposit, its plaintext read at offsets in body: true once it is settled and may be consumed, false where
// it stands for a later pass or another reader. An error is a failure to read or write, which stops the pass.
func (self *MailIngestor) ingestDeposit(ctx context.Context, depositorId Id, deposit *EvsDeposit, body BlobSource, pass *MailIngestPass) (bool, error) {
	prepared, verdict, err := self.prepareDeposit(ctx, depositorId, deposit, body, pass, self.alarm)
	if err != nil || verdict != mailDepositWrite {
		return verdict == mailDepositSettled, err
	}
	messageId, entry := prepared.messageId, prepared.entry

	// Skip a deposit erased since it opened. The post-commit check below and the
	// admin's durable reconciliation also cover an ERASE that races this push.
	if _, err := self.erased.refresh(ctx, self.repo.Erasures); err != nil {
		return false, err
	}
	if _, erased := self.erased.erased(messageId); erased {
		pass.Erased += 1
		return true, nil
	}
	if self.args.blockBounce != nil && !prepared.merged && mailReceiverDeposit(prepared.effective) {
		if err := self.args.blockBounce(ctx, self.repoId, prepared.effective, time.UnixMilli(int64(prepared.receiveTimeMillis)), prepared.message); err != nil {
			return false, err
		}
	}
	if prepared.blocked {
		_, err := self.blockFlags.Apply(ctx, []*MailFlagChange{
			{MessageId: messageId, Month: prepared.month, Kind: protocol.MailFlagKind_MAIL_FLAG_TRASH, Set: true},
			{MessageId: messageId, Month: prepared.month, Kind: protocol.MailFlagKind_MAIL_FLAG_LABEL, Label: MailLabelBlocked, Set: true},
		})
		if err != nil {
			return false, err
		}
	}
	ingested := &MailMessage{
		RepoId: self.repoId, Id: messageId, Month: prepared.month, Entry: entry, Label: prepared.label, DepositorId: depositorId,
		Untrusted: MailEntryUntrusted(entry), ByteCount: uint64(max(prepared.messageByteCount, 0)), Merged: prepared.merged,
	}
	if self.args.filing != nil && !prepared.blocked && !prepared.merged {
		self.args.filing(ingested)
	}
	testHookBarrier("mail.ingest.push.before", "")
	// the m/ write's mark: where the search index is on, its rows of the message carry the outside bit (search's)
	_, err = self.index.Append(ctx, entry, &mailStoreWrite{Path: prepared.path, Source: prepared.content, Outside: MailEntryUntrusted(entry)})
	testHookBarrier("mail.ingest.push.after", "")
	present := mailStoreConflictOn(err, prepared.path)
	if !present && err != nil {
		return false, err
	}
	// Do not announce, forward or consume an unverified candidate. Even if this
	// process stops here, any admin's next pass finds the copy from the ERASE.
	if _, err := self.erased.refresh(ctx, self.repo.Erasures); err != nil {
		return false, err
	}
	if _, erased := self.erased.erased(messageId); erased {
		if err := self.reconcileErased(ctx); err != nil {
			return false, err
		}
		pass.Erased++
		return true, nil
	}
	if present {
		pass.Present++
		return true, nil
	}
	pass.Ingested += 1
	if prepared.blocked {
		return true, nil
	}

	if !prepared.merged {
		ingested.ReceiverDeposit = mailReceiverDeposit(prepared.effective)
		ingested.Sni = dnsAsciiLower(prepared.effective.GetIngress().GetSni())
		// a merged message was received once, where it came from: no receipt and no use is noted again
		self.noteReach(prepared.effective, ingested)
		self.noteUsedAt(ctx, prepared.effective, prepared.parsed, prepared.receiveTimeMillis)
	}
	if self.args.Message != nil {
		self.args.Message(ingested)
	}
	return true, nil
}

// §16.8's reach receipt for one received message: a receive under the grant its first recipient's listen rests on,
// its peer the depositing sidecar, its relay the host the sender named. Never for same-network mail, which crossed
// no edge. A note the receipts refuse is logged and holds nothing back.
func (self *MailIngestor) noteReach(deposit *protocol.MailDeposit, message *MailMessage) {
	if self.args.Reach == nil || self.args.ReachGrant == nil || !mailReceiverDeposit(deposit) {
		return
	}
	grant := self.args.ReachGrant(message.Entry.GetAddress(), message.DepositorId)
	if grant == nil {
		return
	}
	note := &RecordReachNote{
		Kind: RecordReachKindReceive, GrantId: grant.GrantId, PolicyVersion: grant.PolicyVersion,
		Owner: grant.Owner, Approver: grant.Approver, ActionId: grant.ActionId,
		Peers: [][]byte{message.DepositorId.Bytes()}, StreamCount: 1, ByteCount: message.ByteCount,
	}
	if host := dnsAsciiLower(deposit.GetIngress().GetSni()); isMailHostName(host) {
		note.Relays = []RecordReachRelay{{Host: host}}
	}
	if err := self.args.Reach(note); err != nil {
		self.log.Warningf("[mail]ingest %s: a reach receipt was refused: %v", self.repoId, err)
	}
}

// Used at for each burner the deposit names (§15.8), by the sender's From domain at the sealed receive time. A use
// that fails is logged and holds nothing back.
func (self *MailIngestor) noteUsedAt(ctx context.Context, deposit *protocol.MailDeposit, parsed *MailParsed, receiveTimeMillis uint64) {
	if self.args.UsedAt == nil || parsed.FromDomain == "" || !mailReceiverDeposit(deposit) {
		return
	}
	at := time.UnixMilli(int64(min(receiveTimeMillis, mailLastMillis))).UTC()
	for _, address := range deposit.GetRecipients() {
		recipient, err := ParseMailRecipient(self.root, address)
		if err != nil || recipient.Kind != MailAddressKindBurner {
			continue
		}
		if err := self.args.UsedAt(ctx, recipient.Address(), parsed.FromDomain, at); err != nil && !errors.Is(err, ErrMailVaultEntryAbsent) {
			self.log.Warningf("[mail]ingest %s: used at was not noted: %v", self.repoId, err)
		}
	}
}
