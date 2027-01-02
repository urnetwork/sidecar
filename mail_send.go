//go:build !ios_extension

// MailClient.Send (§15.10's four steps, §15.8's same-network mail; R-MAIL-1, R-MAIL-5, D-MAIL-8, I-5, I-8, I-9, X7;
// MAIL-M7-18 for members, MAIL-M9-01 for any recipient): one message to this network's own addresses and to the
// internet's, each recipient on its own path. A draft's message is built here; a submission's comes as its client
// wrote it (MailClient.SubmitMessage, mail_submission.go), and both take the same steps.
//
//	from      one of this network's own addresses (its label's, its alias's, a scope's or a verified Team domain's), held to
//	          mail:<alias>#send for this device (D-ACL-12) by the rule ingest holds a deposit's signer to, so a message
//	          the sender may not send as its From is refused here and, if forged, shown as outside mail there. A
//	          burner's From is a reply, which MailClient.Reply alone sends (mail_burner_reply.go), and a bounce or
//	          reverse alias is no From
//	split     each recipient is an address of this network or not. A same-network one is deposited and never routed to
//	          the internet path, whatever form the sender's alias has outside; any other is internet mail
//	gate      §15.10's step 1: mail to members alone, in a run that is not tainted, is W and goes at once. An internet
//	          recipient, or a tainted run's send (I-9), makes the send an outward action (I-8): the whole message waits
//	          on §5.4's gate as one mail_send action (mail_send_gate.go), and nothing is kept, deposited or queued, its
//	          member part included, until the gate passes it. A send whose every internet recipient has an approval
//	          record that verifies now, in a run that is not tainted, is W as well (MailApprovedRecipients, owner
//	          decision 280): it goes at once, queued under a key of its own, and a device with no SpendState bound
//	          reads no record as approving, the closed direction (mail_approved.go). The send whose approval wrote the
//	          record still takes the gate when its caller, having lost the answer, sends it again. One that the person
//	          took back before waits on the gate all the same (mail_send_taken_back.go)
//	resolve   a same-network recipient goes through the signed mailcfg (MailConfig.Resolve): unknown, burned and
//	          paused alike are MailSendUnknown; a known one's repo is judged by MailSendAuthority.MayDeposit
//	copy      step 2: the message is kept in this device's member's mailbox as an ordinary m/ and i/ entry labeled sent
//	          in f/ (plan-MAIL-small-readings#9), before any deposit and before or with the queue entry, so a copy that cannot be kept sends
//	          nothing. A device with no mailbox it writes, an agent's or an unconsented device's, keeps none, and
//	          queues none
//	deposit   then one deposit a repo (mail_send_local.go), each answered delivered once evs confirmed it, else failed
//	burner    step 3, for a reply from a burner: BURNER's header rules (MailBurnerHeaders), applied before the copy so
//	          the copy is what went
//	queue     step 4: the internet recipients at o/<h>/<effect_key> under the use's effect key (mail_outbox.go), the
//	          envelope sender the mailbox's bounce address (mail_bounce.go), each answered queued, with SMTP's
//	          outcomes following in or/. A probation, suspended or unverified network queues nothing: its internet
//	          recipients answer internet_refused (§21.7, D-SMTP-14). On the sidecar_http leg, which sends no mail, and on
//	          a device with no outbox of its member's, they answer internet_waits, no person asked for a send to them alone
//	community on Community, where another device holds the member's store, one internet send's copy, o/ entry
//	          and queued or/ share a push. While the holder is away they wait in this device's write queue.
//	          After a conflict the send watch replans the copy at the holder. A separate deposit requires a
//	          committed copy first (D-SMTP-24, QD-1897, QD-2010)
//	grace     while a downgrade's grace holds the hosted mail repos read-only (mail_grace.go; D-SMTP-24, D-MAIL-21), the
//	          internet recipients answer internet_waits before any gate, nothing kept or queued for them, and no sent
//	          copy is kept; the members' deposits go as ever
//
// A send is idempotent only under its gate's effect key: a member-only send keeps none, so sending again after a
// failure deposits again to the repos that took it, and a caller sends only the recipients that failed. A draft's
// message is plain text, UTF-8, quoted-printable, with From, To, Cc, Subject, Date and a Message-ID under the From's
// domain; a Bcc recipient is deposited to or queued and named in no header. Nothing here logs an address, a subject or
// a byte of a message (I-13).

package sidecar

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"mime"
	"mime/quotedprintable"
	"net/mail"
	"slices"
	"strings"
	"time"
	"unicode/utf8"

	"google.golang.org/protobuf/proto"

	"github.com/urnetwork/sidecar/protocol"
)

var (
	// What Send was given is out of shape: no From, no recipient, past a bound, a header line break, or an address
	// that does not parse. Names no address.
	ErrMailSendInvalid = errors.New("mail send: invalid")
	// The From is no address this device may send as: outside this network, a burner's sent other than as its reply,
	// a bounce or reverse alias, or one policy grants this device no mail:<alias>#send for.
	ErrMailSendFromRefused = errors.New("mail send: this device may not send as that From")
	// The sent copy could not be kept in this device's mailbox, so nothing was sent.
	ErrMailSendCopyFailed = errors.New("mail send: the sent copy was not kept, so nothing was sent")
	// What the call asks of a send is not this sidecar's to do: a check or a send's result on the page Worker's leg,
	// whose own client sends no mail (mail_send_result_http.go), a DSN deposit into a mailbox this device may deposit
	// nothing to, or a daemon backend that answered nothing. An app reads it as MAIL_UNAVAILABLE.
	ErrMailSendUnavailable = errors.New("mail send: this sidecar doesn't do that")
	// No send of this device's member has that send_id. Names no id.
	ErrMailSendUnknown = errors.New("mail send: no send has that id")
	// The send does not wait, so it is not taken back: it went, it ended, or a prover host is sending it (CancelSend).
	ErrMailSendNotWaiting = errors.New("mail send: the send does not wait")
	// §5.4's gate ran a send's effect and could not say whether it happened (mail_send_gate.go).
	ErrMailSendUncertain = errors.New("mail send: whether the send happened is not known")
)

// What became of one recipient of a Send.
type MailSendOutcome string

const (
	// Deposited to the recipient's repo, and evs confirmed it.
	MailSendDelivered MailSendOutcome = "delivered"
	// No record a receiver honors holds the address, or it is a burned or paused burner's (§15.9).
	MailSendUnknown MailSendOutcome = "unknown"
	// The recipient's repo gives this device no deposit that carries mail (§15.8, mail_send_local.go): none at all, as
	// another member's mailbox gives a sender no send grant on mail: marks (owner decision 333), or only §16.8's receipt
	// deposit, which a reader that does not write holds, a read_only device among them, and ingest never takes as mail.
	// Nothing was deposited there.
	MailSendNoDepositRight MailSendOutcome = "refused"
	// Internet mail queued at o/ for a prover host (§15.10's step 4): §14's outcomes follow in or/. On Community, also a
	// same-network deposit the write queue holds for the store's holder (MailSendRecipient.WaitingFor; D-MAIL-18).
	MailSendQueued MailSendOutcome = "queued"
	// Internet mail this network may not send: on probation, suspended or unverified (§21.7, D-SMTP-14).
	MailSendInternetRefused MailSendOutcome = "internet_refused"
	// Internet mail this sidecar has no outbox for: the page Worker's leg, or a device with no mailbox it writes, an
	// agent's or an unconsented one. Nothing was queued.
	MailSendInternetWaits MailSendOutcome = "internet_waits"
	// The deposit or the queue did not commit: send to this recipient again.
	MailSendFailed MailSendOutcome = "failed"
)

// What a Send is held to (MAIL-M7-18, MAIL-M9-01), and the resolver of the sender a prover host composes. Every value
// but ResolverFactory must be positive.
type MailSendSettings struct {
	// The most distinct recipients one send names: a deposit's trailer holds at most ingest's 100
	// (MailIngestSettings.RecipientMaxCount, §20.4's mail_inbound_recipients), which a repo of all of them must pass.
	RecipientMaxCount int
	// The most bytes of an address: RFC 5321's 254 of a path's mailbox.
	AddressMaxByteCount int
	// The most bytes of the subject, before encoding: under RFC 5322's 998-byte line once encoded words fold.
	SubjectMaxByteCount int
	// The most bytes of the text, before encoding: far under a deposit's 50 MiB bound
	// (MailIngestSettings.DepositMaxByteCount), since quoted-printable may triple it.
	TextMaxByteCount int
	// The most bytes of a submitted message (SubmitMessage): the deposit's 50 MiB (§20.4's largest
	// mail_inbound_message_bytes), which a same-network recipient's reader must open.
	MessageMaxByteCount int
	// The most bytes of the Message-ID a reply names: 256, the bound ingest's walk keeps an id to (MailParsed).
	MessageIdMaxByteCount int
	// The most ids of a thread a reply's References names before the one replied to: 20.
	ReferenceMaxCount int
	// The most bytes of the preview a send's mail_send action shows an approver (mail_send_gate.go): the canonical
	// action's own bound, CanonicalActionSettings.PreviewMaxByteCount (§16.8's 2 KiB). A larger value builds an
	// action NewCanonicalAction refuses, so the send is refused rather than its preview cut short.
	PreviewMaxByteCount int
	// The most bytes in one device-local send checkpoint, including one signed deposit push and its receipts.
	CheckpointMaxByteCount int
	// How long a send's result waits for the daily limit that holds it back (smtp_day_limit.go), which it then goes
	// without.
	LimitReadTimeout time.Duration
	// Builds the resolver of each sender the mail component composes on a prover host, which that sender owns and
	// releases once it has ended (mail_sender_resolver.go). Nil, the default and every host's: a DohCache of the
	// sender's own over connect's default resolvers, under the DNS root's keys (§2.8 ext-3). A sender in a test binary
	// refuses that default, so a test names a DNS of its own here. An error, or a resolver without its Doh, leaves the
	// sender unbuilt. Nothing reads it on a leg that composes no sender, the page Worker's and js.
	ResolverFactory func() (*MailSenderResolver, error)
}

// The one default.
func DefaultMailSendSettings() *MailSendSettings {
	return &MailSendSettings{
		RecipientMaxCount:      DefaultMailIngestSettings().RecipientMaxCount,
		AddressMaxByteCount:    254,
		SubjectMaxByteCount:    512,
		TextMaxByteCount:       8 * 1024 * 1024,
		MessageMaxByteCount:    50 * 1024 * 1024,
		MessageIdMaxByteCount:  256,
		ReferenceMaxCount:      20,
		PreviewMaxByteCount:    DefaultCanonicalActionSettings().PreviewMaxByteCount,
		CheckpointMaxByteCount: 1024 * 1024,
		LimitReadTimeout:       5 * time.Second,
	}
}

// Whether a header can name messageId, given without its brackets: in ASCII, since a message goes out without SMTPUTF8.
func (self *MailSendSettings) messageIdValid(messageId string) bool {
	return len(messageId) <= self.MessageIdMaxByteCount && strings.Contains(messageId, "@") && !strings.ContainsAny(messageId, "<>") &&
		!strings.ContainsFunc(messageId, func(character rune) bool { return character <= ' ' || 0x7e < character })
}

// Whether every value is in range.
func (self *MailSendSettings) valid() bool {
	return self != nil && 0 < self.RecipientMaxCount && 0 < self.AddressMaxByteCount && 0 < self.SubjectMaxByteCount &&
		0 < self.TextMaxByteCount && 0 < self.MessageMaxByteCount && 0 < self.MessageIdMaxByteCount && 0 < self.ReferenceMaxCount && 0 < self.PreviewMaxByteCount &&
		0 < self.CheckpointMaxByteCount && 0 < self.LimitReadTimeout
}

// What Send sends.
type MailSendArgs struct {
	// One of this network's addresses this device may send as.
	From string
	// From is the live address of one of the member's categories, and the message goes out by BURNER's rules
	// (mail_burner_reply.go): a person's own message alone, which no agent's tool asks for.
	Category bool
	// The recipients, each an RFC 5321 address; at least one among the three.
	To  []string
	Cc  []string
	Bcc []string
	// The subject and the plain-text body, UTF-8.
	Subject string
	Text    string
	// The Message-ID replied to, without its brackets, which In-Reply-To and References name; empty for none.
	InReplyTo string
	// The subject of the message it answers, one line, for the person who approves it: no part of the message, and
	// empty where the caller has none, for which the approver sees InReplyTo.
	ReplySubject string
	// A reply's thread before InReplyTo, oldest first, each a Message-ID without its brackets, at most
	// MailSendSettings.ReferenceMaxCount: References names them and then InReplyTo, so a reader that finds a thread by
	// its first id finds this one. A caller with more keeps the first and the last (RFC 5322 section 3.6.4).
	References []string
	// The files it goes out with, each attached to the draft DraftId on this device (AttachDraftFile); none for a
	// message without files. A harness's send takes none. A paired device's go to its receiver first
	// (mail_remote_files.go).
	DraftId Id
	Files   []*MailDraftFile
	// What the outward action carries to the gate (I-8) when the send needs one: the run and agent a decision binds,
	// nil for a person's own command or a host's submission, which are no run and so untainted (§16.6's spend step
	// 1), the agent's words and a decision in hand.
	Action MailConfigActionArgs
	// A connected harness's mail shares the run's first approval with the shell.
	// The daemon supplies the run. An agent cannot choose this in a tool argument.
	ConnectedHarness bool
	// A local agent whose launch did not explicitly ask for mail.
	agentAsksEach bool
	agentSend     *mailAgentSend
	agentFiles    [][]byte
	// How many mails the agent asks one approval to cover (mail_send's uses; owner decision 613). 2 or more, on a send
	// that waits on the gate, asks for a template of From and the recipients, To, Cc and Bcc the allowed set
	// (NewMailTemplateAction), filed in this mail's place where no decision covers the mail, so Send answers
	// *ApprovalPendingError with the template's id; once a person approves it, this mail sent again and each later
	// one from From to a subset of them spend its uses. A send that goes at once, W, asks for nothing. 0 or 1 is this
	// mail alone. A template binds its agent's run, so one asked with no run in Action is refused.
	Uses uint32
	// The person's second act for a mail that wasn't sent because it was sent
	// before: that send's time (MailSendResult.SentBefore), ms since the epoch,
	// 0 otherwise. A use done by then no longer answers for the mail, which the
	// gate asks for anew. No agent's tool sets it.
	AgainMillis int64
}

// One recipient's outcome.
type MailSendRecipient struct {
	// Its delivery address, with a canonical domain and the original external local part.
	Address string
	Outcome MailSendOutcome
	// On Community, a same-network deposit the write queue holds while the store's holder is away (D-MAIL-18;
	// mail_send_local.go's holder row): the holder it waits for, its config device name, else "holder", the Outcome
	// reading queued. Empty for every other outcome.
	WaitingFor string
	// internet_refused: what keeps the network's mail inside, as a limit's refusal reads (QuotaRefusalTextOf): a new
	// network's first days, with their end, or an account with nothing verified. nil where neither says it.
	Limit *QuotaRefusal
}

// What Send answers.
type MailSendResult struct {
	// A draft's send id. Queued mail takes the id in its committed Message-ID. A raw SMTP submission can have
	// a client-chosen Message-ID that names no send.
	SendId Id
	// Each distinct recipient, in the order named, To then Cc then Bcc.
	Recipients []*MailSendRecipient
	// Whether the copy was kept, including one queued with the envelope for the member's Community mailbox.
	SentCopy bool
	// The o/ entry's key, which names its or/ outcomes too; empty where nothing was queued.
	EffectKey []byte
	// When it was sent, where the approval's use was done before this call, which then sent nothing; zero for any other.
	SentBefore time.Time
	// A previous presentation supplied a committed delivery receipt, including a member-only send's.
	replayed bool
	// Of a replayed send: some recipient of it was neither reached nor queued for (mailSendCheckpoint.Missed), or nothing
	// says that it went to anyone.
	missed bool
	// Only a comparison with the original message can verify a sent copy.
	sentCopyCheck string
}

// A sent copy is evidence of storage alone. No received message, delivery
// assertion, email address or digest leaves the mailbox through this check.
func (self *MailSendResult) SentCopyCheck() string {
	if self == nil {
		return ""
	}
	return self.sentCopyCheck
}

// The copy's local read has no bearing on delivery and must never cause a send retry.
func mailCheckSentCopy(read func() (bool, error)) string {
	same, err := read()
	switch {
	case errors.Is(err, ErrMailStoreTooLarge):
		return "different"
	case err != nil:
		return "unavailable"
	case !same:
		return "different"
	default:
		return "verified"
	}
}

// The recipients Delivered, in order.
func (self *MailSendResult) Delivered() []string {
	delivered := []string{}
	for _, recipient := range self.Recipients {
		if recipient.Outcome == MailSendDelivered {
			delivered = append(delivered, recipient.Address)
		}
	}
	return delivered
}

// What a send reaches beyond MailClient's parts, where a test's parts stand in: the authority and the deposits.
type mailSendParts interface {
	sendAuthority() MailSendAuthority
	depositRepo(repoId Id) mailSendDepositRepo
}

// The send's settings, the defaults where none were set.
func (self *MailClient) sendSettings() *MailSendSettings {
	if self.settings.Send != nil {
		return self.settings.Send
	}
	return DefaultMailSendSettings()
}

// What a send carries: a draft whose message Send builds, or the message a submission handed in.
type mailSendContent struct {
	// An automatic unsubscribe reply expires seven days from its owner's decision (D-BW-9).
	replyDeadline time.Time
	// A draft; nil for a submission.
	draft      *MailSendArgs
	verifyCopy bool
	// A submission's message as its client wrote it, read at offsets, which the submission holds still until the send
	// has answered (MailClient.SubmitMessage); nil for a draft.
	raw BlobSource
	// The person decides on this very mail, whatever they approved before, and their yes approves its recipients for no
	// other: a spam report (mail_spam_report.go), whose recipient the message named. An agent's mail asks too, and its yes
	// approves the recipients where its card said so (agentMailKeepsRecipients).
	asksEach bool
}

// What a send is held to before anything is kept or deposited: the binding and its parts, the zone's row, the
// authority and the deposits over them, the From in its one form with its domain, and the distinct recipients.
type mailSendPlan struct {
	binding     *MailBinding
	parts       mailClientParts
	row         NetworkLabelRow
	authority   MailSendAuthority
	depositRepo func(repoId Id) mailSendDepositRepo
	fromAddress string
	fromDomain  string
	recipients  []string
	// A burner reply's <blabel>, empty for any other send: BURNER's rules and flag apply (MAIL-M9-03).
	burnerLabel string
}

// The recipients that are not this network's, in order.
func (self *mailSendPlan) outsideRecipients() []string {
	outside := []string{}
	for _, address := range self.recipients {
		if _, own := mailSendOwnRecipient(self.row, address); !own {
			outside = append(outside, address)
		}
	}
	return outside
}

// The deposit of repoId over binding and parts: a test's where its parts stand in, else the bound EvsClient's. Nil
// where there is none.
func mailSendDepositRepoOf(binding *MailBinding, parts mailClientParts, repoId Id) mailSendDepositRepo {
	if sendParts, ok := parts.(mailSendParts); ok {
		return sendParts.depositRepo(repoId)
	}
	if binding.Evs == nil {
		return nil
	}
	if repo := binding.Evs.Repo(repoId); repo != nil {
		return repo
	}
	return nil
}

// Holds args to what a draft's send needs before it keeps or deposits anything (see the file header): its shape and
// bounds, the zone, and a From of this network that policy lets this device send as. Send and SubmitSend both start
// here, so a send the gate holds was refused for none of these. An error names no address.
func (self *MailClient) planSend(ctx context.Context, args *MailSendArgs) (*mailSendPlan, error) {
	label, err := self.categorySendLabel(ctx, args)
	if err != nil {
		return nil, err
	}
	return self.planSendDraft(ctx, args, label)
}

// planSend for a draft from burnerLabel's burner, a reply's (MailClient.Reply), or "" for any other.
func (self *MailClient) planSendDraft(ctx context.Context, args *MailSendArgs, burnerLabel string) (*mailSendPlan, error) {
	settings := self.sendSettings()
	if args == nil {
		return nil, fmt.Errorf("%w: no message", ErrMailSendInvalid)
	}
	if strings.ContainsAny(args.Subject, "\r\n") || settings.SubjectMaxByteCount < len(args.Subject) || !utf8.ValidString(args.Subject) ||
		settings.TextMaxByteCount < len(args.Text) || !utf8.ValidString(args.Text) {
		return nil, fmt.Errorf("%w: a subject or text out of shape", ErrMailSendInvalid)
	}
	if args.InReplyTo != "" && !settings.messageIdValid(args.InReplyTo) || args.InReplyTo == "" && (0 < len(args.References) || args.ReplySubject != "") ||
		strings.ContainsAny(args.ReplySubject, "\r\n") || settings.SubjectMaxByteCount < len(args.ReplySubject) || !utf8.ValidString(args.ReplySubject) ||
		settings.ReferenceMaxCount < len(args.References) ||
		slices.ContainsFunc(args.References, func(messageId string) bool { return !settings.messageIdValid(messageId) }) {
		return nil, fmt.Errorf("%w: a reply's id out of shape", ErrMailSendInvalid)
	}
	if !self.draftSettings().filesValid(args.DraftId, args.Files) {
		return nil, fmt.Errorf("%w: files out of shape", ErrMailSendInvalid)
	}
	return self.planSendFrom(ctx, args.From, burnerLabel, args.To, args.Cc, args.Bcc)
}

// What a send to the address lists is held to: the zone, its distinct recipients and a From of this network
// that policy lets this device send as. burnerLabel, a reply's, holds a burner's From to its live label in this
// member's mailbox instead (MailClient.Reply).
func (self *MailClient) planSendFrom(ctx context.Context, fromText string, burnerLabel string, lists ...[]string) (*mailSendPlan, error) {
	if err := self.awaitSeat(ctx, mailSeatBound); err != nil {
		return nil, err
	}
	binding, parts, _, err := self.state()
	if err != nil {
		return nil, err
	}
	row := self.networkRow()
	if binding.Network != nil {
		row = binding.Network()
	}
	if row.Root == "" || row.Label == "" {
		return nil, ErrMailConfigNoZone
	}
	recipients, err := mailSendAddressList(row, self.sendSettings(), lists...)
	if err != nil {
		return nil, err
	}
	authority := MailSendAuthority(&MailSendAclAuthority{
		Engine: binding.Engine,
		Root:   row.Root,
		OwnZone: func(zone MailZone) bool {
			return zone.OfNetwork(row)
		},
		Mailbox: self.addressMailbox,
		Clock:   self.clock,
	})
	if sendParts, ok := parts.(mailSendParts); ok {
		authority = sendParts.sendAuthority()
	}

	// The policy alias stays the network's own. The sender preserves a verified customer domain on the wire.
	from, err := ParseMailRecipient(row.Root, fromText)
	fromDomain := from.Domain()
	if err != nil {
		from, fromDomain, err = mailVerifiedCustomFrom(ctx, binding.Api, row, fromText)
		if err != nil {
			return nil, err
		}
	}
	if !from.Zone.OfNetwork(row) {
		return nil, ErrMailSendFromRefused
	}
	fromAddress := from.LocalPart + "@" + fromDomain
	switch {
	case burnerLabel != "":
		// a reply's From is its burner's, held to the live label in this member's mailbox by the reply's caller
		if from.Kind != MailAddressKindBurner || from.BurnerLabel != burnerLabel {
			return nil, ErrMailSendFromRefused
		}
	case from.Kind != MailAddressKindName && from.Kind != MailAddressKindAdmin:
		return nil, ErrMailSendFromRefused
	default:
		maySend, err := authority.MaySendAs(ctx, self.sidecarId, from.Address())
		if err == nil && !maySend {
			// a refusal before the policy's detail is here says nothing of the address
			if err := self.awaitPolicyDetail(ctx, binding.Engine); err != nil {
				return nil, err
			}
			maySend, err = authority.MaySendAs(ctx, self.sidecarId, from.Address())
		}
		if err != nil {
			return nil, err
		}
		if !maySend {
			return nil, ErrMailSendFromRefused
		}
	}
	return &mailSendPlan{
		binding:   binding,
		parts:     parts,
		row:       row,
		authority: authority,
		depositRepo: func(repoId Id) mailSendDepositRepo {
			return mailSendDepositRepoOf(binding, parts, repoId)
		},
		fromAddress: fromAddress,
		fromDomain:  fromDomain,
		recipients:  recipients,
		burnerLabel: burnerLabel,
	}, nil
}

// Resolve a custom From to the local alias the device needs permission to use. Status applies the edge's
// Team/downgrade entitlement and verifies the exact domain. Every approval spend repeats the lookup.
func mailVerifiedCustomFrom(ctx context.Context, api MailApi, row NetworkLabelRow, address string) (MailRecipient, string, error) {
	from, domain, ok := mailCustomAddress(MailZone{Net: row.Label, Root: row.Root}, address)
	if !ok || api == nil {
		return MailRecipient{}, "", ErrMailSendFromRefused
	}
	status, err := api.MailStatus(ctx)
	if err != nil {
		return MailRecipient{}, "", err
	}
	if status == nil || !status.MaySendFromCustomDomains || !slices.Contains(status.VerifiedDomains, domain) {
		return MailRecipient{}, "", ErrMailSendFromRefused
	}
	return from, domain, nil
}

// address parsed under row's root, and whether it is an address of row's network. One that does not parse there is
// not: it is outside mail, §14's path, never a deposit. A same-network address is never outside, whatever form the
// sender's alias has elsewhere.
func mailSendOwnRecipient(row NetworkLabelRow, address string) (MailRecipient, bool) {
	parsed, err := ParseMailRecipient(row.Root, address)
	if err != nil || !parsed.Zone.OfNetwork(row) {
		return MailRecipient{}, false
	}
	return parsed, true
}

// Sends a message to any recipient (see the file header): mail to members alone goes at once; one naming an internet
// recipient, or a tainted run's, waits on §5.4's gate, answered *ApprovalPendingError with nothing kept, deposited or
// queued while a person's decision is awaited. ErrMailSendUncertain can follow partial delivery of a reserved use.
// A retry can reconcile it. A completed send reports each recipient's outcome or returns the existing send receipt.
func (self *MailClient) Send(ctx context.Context, args *MailSendArgs) (result *MailSendResult, err error) {
	observe := mailSentCopyObserver(ctx)
	check := observe != nil || (args != nil && args.Action.RunId != nil)
	if check {
		defer func() {
			if err != nil || result == nil {
				return
			}
			if result.sentCopyCheck == "" {
				// A remote draft, replayed receipt or a missing mailbox grants
				// no new permission to read or send.
				result.sentCopyCheck = "unavailable"
			}
			if observe != nil {
				// An exact copy cannot certify a rejected or partial delivery.
				accepted := len(result.Recipients) > 0
				for _, recipient := range result.Recipients {
					if recipient == nil || (recipient.Outcome != MailSendDelivered && recipient.Outcome != MailSendQueued) {
						accepted = false
						break
					}
				}
				if accepted {
					observe(result.sentCopyCheck)
				} else {
					observe("unavailable")
				}
			}
		}()
	}
	if err := self.awaitSeat(ctx, mailSeatSend); err != nil {
		return nil, err
	}
	if args != nil && (args.ConnectedHarness || args.agentAsksEach) && (args.ConnectedHarness && (args.Action.RunId == nil || *args.Action.RunId == (Id{})) || args.Uses > 1 || args.AgainMillis != 0) {
		return nil, ErrMailSendInvalid
	}
	if remote, err := self.remoteFor(ctx); err != nil || remote != nil {
		if err != nil {
			return nil, err
		}
		// through the receiver: an outward send passes this device's gate first, then goes by the route
		// mailRemoteSendModeFor answers (mail_remote_client.go, mail_remote_prover.go)
		return remote.sendMail(ctx, args)
	}
	if args != nil && 1 < args.Uses && args.Action.RunId == nil {
		// a decision binds its run: a template with none would serve every send of this device's that names none
		return nil, fmt.Errorf("%w: uses asked by no run", ErrMailSendInvalid)
	}
	plan, err := self.planSend(ctx, args)
	if err != nil {
		return nil, err
	}
	draft := mailSendCopyArgs(args)
	sent, err := self.sendPlanned(ctx, plan, &mailSendContent{draft: draft, verifyCopy: check}, args.Action, func(ctx context.Context) (*mailSendPlan, error) {
		// a category's address is held live again at the spend, as any From is
		return self.planSend(ctx, draft)
	})
	if err == nil {
		self.categorySent(ctx, plan, sent)
	}
	return sent, err
}

// A host's submission of a draft (ur daemon's mail.send, an app's Send): Send, which holds what is outward.
func (self *MailClient) SubmitSend(ctx context.Context, args *MailSendArgs) (*MailSendResult, error) {
	return self.Send(ctx, args)
}

// The send once planned: at once where it is W, else through the gate (the file header's gate row), whose effect
// plans it again with replan at the spend.
func (self *MailClient) sendPlanned(ctx context.Context, plan *mailSendPlan, content *mailSendContent, action MailConfigActionArgs, replan func(context.Context) (*mailSendPlan, error)) (*MailSendResult, error) {
	if act, ok := mailRemoteActOf(ctx); ok && act.kind == SidecarActionMail {
		// a paired device's act, which its own gate passed: run under the key it reserved, whatever would make it W
		// here, so its lookup finds the receipt (mail_remote_server.go)
		return self.gatedSend(ctx, plan, content, action, replan)
	}
	outside := plan.outsideRecipients()
	if draft := content.draft; draft != nil && (draft.ConnectedHarness || draft.agentAsksEach) {
		if len(outside) > 0 && self.mailWaits() {
			// A waiting send could go out after the session's approval ends.
			return nil, ErrMailSendUnavailable
		}
		ask, err := self.prepareAgentMail(ctx, plan, draft, true)
		if err != nil {
			return nil, err
		}
		if ask {
			content.asksEach = true
			return self.gatedSend(ctx, plan, content, action, replan)
		}
		if err := draft.agentSend.check(ctx, self, false); err != nil {
			return nil, err
		}
		if !draft.agentSend.stands(ctx, self, plan, draft) {
			return nil, ErrSidecarGateDenied
		}
		result, err := self.deliverSend(ctx, plan, content, mailSendStandingEffectKey(), "")
		if result != nil && (len(result.Delivered()) != 0 || len(result.EffectKey) != 0) {
			draft.agentSend.done(ctx, self)
		}
		return result, err
	}
	if 0 < len(outside) && self.mailWaits() {
		// the hosted outbox takes no writes in a downgrade's grace: its internet recipients wait, ungated (mail_grace.go)
		return self.sendWaiting(ctx, plan, content, action, replan)
	}
	if content.asksEach {
		return self.gatedSend(ctx, plan, content, action, replan)
	}
	if marker := ctx.Value(approvalScheduleContextKey{}); marker != nil {
		scope, ok := marker.(interface {
			coversMail(context.Context, MailConfigActionArgs, []string) bool
		})
		if !ok || !scope.coversMail(ctx, action, plan.recipients) {
			return self.gatedSend(ctx, plan, content, action, replan)
		}
	}
	tainted := action.RunId != nil && plan.binding.RunTainted != nil && plan.binding.RunTainted(*action.RunId)
	if len(outside) == 0 && !tainted {
		return self.deliverSend(ctx, plan, content, nil, "")
	}
	if 0 < len(outside) && !tainted && self.ApprovedRecipients().ApprovedAll(ctx, plan.fromAddress, outside) && !self.sendTakenBack(ctx, plan, content.draft) {
		reserved, err := self.sendReserved(plan, content, action)
		if err != nil {
			return nil, err
		}
		if !reserved {
			// W by approval records alone: no use of the gate's, so a key of its own names the entry
			return self.deliverSend(ctx, plan, content, mailSendStandingEffectKey(), "")
		}
	}
	return self.gatedSend(ctx, plan, content, action, replan)
}

// A fresh 32-byte effect key, for a send that keeps no use of the gate's: a standing grant's, or one records approve.
// A paired device's burner and address under a standing grant take one too.
func mailSendStandingEffectKey() []byte {
	first, second := NewEvsRandomToken(), NewEvsRandomToken()
	return append(first[:], second[:]...)
}

// The delivery of content once plan holds: the split, the resolution, the burner rules, the sent copy, the deposits
// and the queue. effectKey is the use's, nil for a send to members alone, which queues nothing.
func (self *MailClient) deliverSend(ctx context.Context, plan *mailSendPlan, content *mailSendContent, effectKey []byte, checkpointName string) (result *MailSendResult, err error) {
	row, authority, fromAddress := plan.row, plan.authority, plan.fromAddress
	var checkpoint *mailSendCheckpoint
	var origin *mailRemoteSendOrigin
	if act, ok := mailRemoteActOf(ctx); ok {
		origin = act.origin
	}
	if checkpointName != "" {
		checkpoint, err = self.readSendCheckpoint(checkpointName)
		if err != nil {
			return nil, fmt.Errorf("%w: %w", ErrMailSendUncertain, err)
		}
		if checkpoint != nil && (checkpoint.Remote != nil || origin != nil) &&
			(checkpoint.Remote == nil || origin == nil || *checkpoint.Remote != *origin) {
			return nil, ErrMailRemoteRefused
		}
	}
	// A retry may find its queue committed before the gate recorded the answer. Match the caller first.
	if replay, err := self.priorSend(ctx, plan, content, effectKey); err != nil || replay != nil {
		if origin != nil && checkpoint == nil && replay != nil {
			return nil, ErrMailRemoteRefused
		}
		return replay.missing(checkpoint), err
	}
	if checkpointName != "" {
		if checkpoint != nil && checkpoint.Complete {
			key := effectKey
			if !checkpoint.Queued {
				key = nil
			}
			replay, err := content.replayedSend(checkpoint.EffectRef, key)
			return replay.missing(checkpoint), err
		}
		// Once an intent stands, a later error cannot establish that the first presentation did nothing.
		defer func() {
			if err != nil && checkpoint != nil && !errors.Is(err, ErrMailSendUncertain) {
				err = fmt.Errorf("%w: %w", ErrMailSendUncertain, err)
			}
		}()
	}

	// split and resolve
	result = &MailSendResult{}
	targets := []*mailSendTarget{}
	targetIndexes := map[*MailSendRecipient]int{}
	outside := []*MailSendRecipient{}
	var config *MailConfig
	for _, address := range plan.recipients {
		recipient := &MailSendRecipient{Address: address, Outcome: MailSendInternetWaits}
		result.Recipients = append(result.Recipients, recipient)
		parsed, own := mailSendOwnRecipient(row, address)
		if !own {
			outside = append(outside, recipient)
			continue
		}
		var err error
		if config == nil {
			if err := self.awaitSeat(ctx, mailSeatConfig); err != nil {
				return nil, err
			}
			if config, err = self.syncedConfig(ctx); err != nil {
				return nil, err
			}
		}
		lookup, err := config.Resolve(ctx, parsed)
		if err != nil {
			return nil, err
		}
		if !lookup.Known {
			recipient.Outcome = MailSendUnknown
			continue
		}
		if outcome := authority.MayDeposit(self.sidecarId, lookup.MailboxRepoId); outcome != MailSendDelivered {
			recipient.Outcome = outcome
			continue
		}
		index := slices.IndexFunc(targets, func(target *mailSendTarget) bool { return target.repoId == lookup.MailboxRepoId })
		if index < 0 {
			index = len(targets)
			targets = append(targets, &mailSendTarget{repoId: lookup.MailboxRepoId})
		}
		targets[index].recipients = append(targets[index].recipients, parsed.Address())
		targetIndexes[recipient] = index
	}

	// the queue, where internet mail may go from here
	var queue mailSendQueue
	if 0 < len(outside) {
		var refused MailSendOutcome
		var limit *QuotaRefusal
		if len(effectKey) != mailEffectKeyByteCount || self.mailWaits() {
			// no use to queue under, never reached by a send the gate passed, or an outbox a grace holds read-only
			refused = MailSendInternetWaits
		} else {
			queue, refused, limit = self.prepareQueue(ctx, plan)
			if act, ok := mailRemoteActOf(ctx); ok && act.filing != nil && queue != nil {
				// a paired desktop proves this send: the receiver files or/ and keeps the message for it (QD-1683)
				queue = act.filing.queueFor(queue)
			}
		}
		if queue == nil {
			for _, recipient := range outside {
				recipient.Outcome, recipient.Limit = refused, limit
			}
			outside = nil
		}
	}
	if len(targets) == 0 && len(outside) == 0 {
		if checkpoint != nil {
			return nil, fmt.Errorf("%w: the send no longer has its original destinations", ErrMailSendUncertain)
		}
		// nothing to deposit or queue: no copy is kept of a message that went nowhere
		return result, nil
	}

	now := self.clock.Now().UTC()
	// mail that leaves the network, and every burner's, names a random id (MailOutboxMessageId); mail to members
	// alone keeps an id's time
	opaqueId := queue != nil || plan.burnerLabel != ""
	switch {
	case checkpoint != nil:
		now, result.SendId, opaqueId = checkpoint.Time, checkpoint.SendId, checkpoint.OpaqueId
	case opaqueId:
		result.SendId = newMailOutboxSendId()
	default:
		result.SendId = NewId()
	}
	messageDomain := plan.fromDomain
	messageId := strings.ToLower(result.SendId.String()) + "@" + messageDomain
	if opaqueId {
		messageId = MailOutboxMessageId(result.SendId, messageDomain)
	}
	// one budget for the send's blobs: the message, BURNER's rewrite of it and what reads them back (R-EVS-14, owner
	// decision 815)
	budget := self.newBlobBudget()
	built, err := content.message(self, plan, messageId, now, budget)
	if err != nil {
		return nil, err
	}
	message := content.raw
	if built != nil {
		defer built.Close()
		message = built
	}
	flags := uint32(0)
	if plan.burnerLabel != "" {
		// step 3, before the copy, so the copy is what went
		headers := &MailBurnerHeadersArgs{MessageId: messageId, Now: now}
		if checkpointName != "" {
			headers.Boundary = func(index int) string { return mailSendBoundary(effectKey, index) }
		}
		ruled, err := writeBlob(self.store, budget, func(writer *BlobWriter) error {
			return self.burnerHeaders().ApplyTo(writer, message, headers)
		})
		if err != nil {
			if errors.Is(err, ErrMailBurnerHeaders) {
				return nil, fmt.Errorf("%w: %w", ErrMailSendInvalid, err)
			}
			return nil, err
		}
		defer ruled.Close()
		message = ruled
		flags |= SmtpFlagBurner
	} else if content.draft == nil && opaqueId {
		// a message written elsewhere, before the copy too: §14.6's Message-ID is the sidecar's, the one form assembly
		// takes, and the send's record, its list and its copy name it by that
		declared, err := mailSendDeclareMessageId(message, messageId)
		if err != nil {
			return nil, fmt.Errorf("%w: %w", ErrMailSendInvalid, err)
		}
		message = declared
	}
	// what leaves this device for another reader names no Bcc: its header rewritten, its body the message's own
	sendable, err := mailSendStripBcc(message)
	if err != nil {
		return nil, fmt.Errorf("%w: %w", ErrMailSendInvalid, err)
	}
	// the message's SHA-256, read through once where the checkpoint or the sent copy's read back needs it
	var messageSha256 []byte
	sum := func() ([]byte, error) {
		if messageSha256 == nil {
			var err error
			if messageSha256, err = mailSourceSha256(message); err != nil {
				return nil, err
			}
		}
		return messageSha256, nil
	}

	// copy: before any deposit or queue, so one that cannot be kept sends nothing
	resuming := checkpoint != nil
	mailboxId, mailboxErr := self.mailboxId()
	if !content.replyDeadline.IsZero() {
		// D-BW-9 keeps the automatic reply in its outbox and history only.
		// It cannot start a thread or protect this address as a correspondent.
		mailboxId = Id{}
	} else if mailboxErr != nil || !authority.Writes(self.sidecarId, mailboxId) || self.mailWaits() {
		// no mailbox this device writes, or one a downgrade's grace holds read-only, whose sent copies wait with it
		mailboxId = Id{}
	}
	if checkpointName != "" {
		messageSum, err := sum()
		if err != nil {
			return nil, err
		}
		digest := mailSendPlanDigest(messageSum, mailboxId, plan, targets, queue != nil)
		if checkpoint == nil {
			checkpoint = &mailSendCheckpoint{
				SendId: result.SendId, Time: now, Expires: mailSendCheckpointExpiry(ctx, plan.binding.Gate, now),
				OpaqueId: opaqueId, PlanDigest: digest, Remote: origin,
				// those with no repo to deposit to and no queue to wait in
				Missed: len(targetIndexes)+len(outside) < len(result.Recipients),
			}
			if err := self.writeSendCheckpoint(checkpointName, checkpoint); err != nil {
				return nil, err
			}
		} else if !bytes.Equal(digest, checkpoint.PlanDigest) || len(targets) < len(checkpoint.Deposits) {
			return nil, fmt.Errorf("%w: the message or its authorized destinations changed", ErrMailSendUncertain)
		}
	}
	// Only an internet envelope can share the copy's push. A deposit goes to a different repo and needs the
	// copy committed first, even when a holder leaves between the listing and the write (QD-2010).
	joinCopy := false
	if mailboxId != (Id{}) {
		if writer, ok := queue.(mailSendCopyQueue); ok && len(targets) == 0 && (checkpoint == nil || !checkpoint.CopyKept) {
			ctx, joinCopy = writer.withSentCopy(ctx, &mailSendCopy{
				mailboxId: mailboxId, sendId: result.SendId, message: message, fromAddress: fromAddress, now: now,
			})
		}
		if !joinCopy && (checkpoint == nil || !checkpoint.CopyKept) {
			var check *string
			if content.verifyCopy {
				check = &result.sentCopyCheck
			}
			if err := self.keepSentCopy(ctx, mailOutboxStore(plan.parts.store(mailboxId)), result.SendId, message, sum, fromAddress, now, resuming, check); err != nil {
				return nil, fmt.Errorf("%w: %w", ErrMailSendCopyFailed, err)
			}
			if checkpoint != nil {
				checkpoint.CopyKept = true
				if err := self.writeSendCheckpoint(checkpointName, checkpoint); err != nil {
					return nil, err
				}
			}
		}
		result.SentCopy = !joinCopy
	}
	outcomes, waitingFor, err := self.depositSend(ctx, plan.depositRepo, sendable, fromAddress, targets, checkpointName, checkpoint)
	if err != nil {
		return nil, err
	}
	for recipient, index := range targetIndexes {
		recipient.Outcome = outcomes[index]
		recipient.WaitingFor = waitingFor[index]
	}
	if queue != nil && 0 < len(outside) {
		addresses := make([]string, 0, len(outside))
		for _, recipient := range outside {
			addresses = append(addresses, recipient.Address)
		}
		queued, outcome, err := queue.queue(ctx, &mailSendQueueArgs{
			effectKey:  effectKey,
			recipients: addresses,
			message:    sendable,
			flags:      flags,
			notAfter:   content.notAfter(ctx),
			sendBefore: content.replyDeadline,
		})
		if err != nil {
			return nil, err
		}
		for _, recipient := range outside {
			recipient.Outcome = outcome
		}
		if queued != nil {
			if joinCopy {
				result.SentCopy = true
				if checkpoint != nil {
					checkpoint.CopyKept = true
				}
			}
			if checkpoint != nil {
				// The local receipt survives loss of mailbox access through the approval's retention window.
				checkpoint.Complete, checkpoint.Queued, checkpoint.EffectRef = true, true, queued.SendId
				checkpoint.Deposits = nil
				if err := self.writeSendCheckpoint(checkpointName, checkpoint); err != nil {
					return nil, err
				}
			}
			if !queued.Created {
				replay, err := content.replayedSend(queued.SendId, queued.EffectKey)
				return replay.missing(checkpoint), err
			}
			result.EffectKey = queued.EffectKey
			result.SendId = queued.SendId
			return result, nil
		}
		if checkpoint != nil {
			checkpoint.Missed = true
		}
	}
	if checkpoint != nil {
		checkpoint.Complete = true
		checkpoint.Deposits = nil
		if len(result.Delivered()) != 0 {
			checkpoint.EffectRef = result.SendId
		}
		if err := self.writeSendCheckpoint(checkpointName, checkpoint); err != nil {
			return nil, err
		}
	}
	return result, nil
}

// The recorded queue result, read before repeating any effect and when a gate answers from its ledger.
func (self *MailClient) priorSend(ctx context.Context, plan *mailSendPlan, content *mailSendContent, effectKey []byte) (*MailSendResult, error) {
	if len(effectKey) != mailEffectKeyByteCount || len(plan.outsideRecipients()) == 0 {
		return nil, nil
	}
	queued, err := self.queuedSend(ctx, plan, effectKey)
	if err != nil {
		return nil, fmt.Errorf("%w: %w", ErrMailSendUncertain, err)
	}
	if queued == nil {
		return nil, nil
	}
	return content.replayedSend(queued.SendId, queued.EffectKey)
}

// The gate holds a use of a draft as done and no record names what it sent, so the same draft asked again meets this for
// good.
var errMailSendNamesNone = errors.New("the recorded outcome names no send")

// The result known on replay. A submission queued by an older version kept its client's Message-ID, and an old outcome
// may omit send_id; a mail program is told where some or all of its recipients never had it (MailSendResult.missed). A
// draft needs its committed id for GetSendResult, and is uncertain without one.
func (self *mailSendContent) replayedSend(sendId Id, effectKey []byte) (*MailSendResult, error) {
	if sendId == (Id{}) && self.draft != nil {
		return nil, fmt.Errorf("%w: %w", ErrMailSendUncertain, errMailSendNamesNone)
	}
	return &MailSendResult{SendId: sendId, EffectKey: effectKey, replayed: true}, nil
}

// A replayed send with what checkpoint says of its recipients; either may be nil.
func (self *MailSendResult) missing(checkpoint *mailSendCheckpoint) *MailSendResult {
	if self != nil && checkpoint != nil && checkpoint.Missed {
		self.missed = true
	}
	return self
}

// The Message-ID an internet send names, <id>@<domain>: id the lowercase base32 of the send's 16 bytes, which a
// send draws at random for mail that leaves the network (§14.6's 26 base32 random characters), so the entry tells
// Lookup its send and the id tells a recipient nothing of the device, its clock or another message.
func MailOutboxMessageId(sendId Id, domain string) string {
	return mailBinaryName(sendId[:]) + "@" + domain
}

// A send id drawn at random, for MailOutboxMessageId.
func newMailOutboxSendId() Id {
	return Id(NewEvsRandomToken())
}

// What one queue step is given.
type mailSendQueueArgs struct {
	effectKey  []byte
	recipients []string
	// the message as it leaves, read at offsets, never copied whole (R-EVS-14, owner decision 815)
	message  BlobSource
	flags    uint32
	notAfter time.Time
	// from when nobody sends it any more, zero for never
	sendBefore time.Time
}

// The original message, including Bcc, whose signed, stripped envelope shares its copy's push (QD-1897).
type mailSendCopy struct {
	mailboxId   Id
	sendId      Id
	message     BlobSource
	fromAddress string
	now         time.Time
}

// Only the outbox writing to another device's EVS store can queue a send whole.
type mailSendCopyQueue interface {
	withSentCopy(ctx context.Context, sent *mailSendCopy) (context.Context, bool)
}

// What MailOutbox.Queue committed or found under the same key.
type MailOutboxQueued struct {
	EffectKey []byte
	// The id in the committed message or outcome record, zero if it names none.
	SendId Id
	// This call wrote the entry.
	Created bool
}

// Where a send's internet mail goes: the member's outbox on the legs that send mail (mail_send_queue.go).
type mailSendQueue interface {
	// Queues args' message for its internet recipients. An error means a committed receipt could not be read.
	queue(ctx context.Context, args *mailSendQueueArgs) (*MailOutboxQueued, MailSendOutcome, error)
}

// Canonicalizes a bare recipient. An external SMTP local part is opaque, whereas a local mailcfg name folds case.
func mailSendAddress(row NetworkLabelRow, address string) string {
	address = strings.TrimSpace(address)
	if recipient, own := mailSendOwnRecipient(row, address); own {
		return recipient.Address()
	}
	if at := strings.LastIndexByte(address, '@'); at >= 0 {
		return address[:at+1] + dnsAsciiLower(address[at+1:])
	}
	return address
}

// Whether mail reaches a canonical recipient's form: this network's address by its deposit, and any other by §14's
// transaction, whose RCPT carries no quoted, non-ASCII or over-long local part, no address literal and nothing else
// SplitSmtpEnvelopeAddress refuses. One it cannot carry is refused where it is typed: queued, no host could send it.
func mailSendAddressCarried(row NetworkLabelRow, address string) bool {
	if _, own := mailSendOwnRecipient(row, address); own {
		return true
	}
	_, _, ok := SplitSmtpEnvelopeAddress(address)
	return ok
}

// The distinct delivery addresses in list order, each a bare RFC 5322 address within settings' bounds that mail from
// here can reach (mailSendAddressCarried).
func mailSendAddressList(row NetworkLabelRow, settings *MailSendSettings, lists ...[]string) ([]string, error) {
	recipients := []string{}
	for _, list := range lists {
		for _, address := range list {
			address = mailSendAddress(row, address)
			if address == "" || settings.AddressMaxByteCount < len(address) || strings.ContainsAny(address, "\r\n<>,") {
				return nil, fmt.Errorf("%w: a recipient out of shape", ErrMailSendInvalid)
			}
			parsed, err := mail.ParseAddress(address)
			if err != nil || parsed.Address != address || parsed.Name != "" {
				return nil, fmt.Errorf("%w: a recipient that is no address", ErrMailSendInvalid)
			}
			if !mailSendAddressCarried(row, address) {
				return nil, fmt.Errorf("%w: a recipient internet mail from here cannot reach", ErrMailSendInvalid)
			}
			if !slices.Contains(recipients, address) {
				recipients = append(recipients, address)
			}
		}
	}
	if len(recipients) == 0 {
		return nil, fmt.Errorf("%w: no recipient", ErrMailSendInvalid)
	}
	if settings.RecipientMaxCount < len(recipients) {
		return nil, fmt.Errorf("%w: past %d recipients", ErrMailSendInvalid, settings.RecipientMaxCount)
	}
	return recipients, nil
}

// The message a draft sends, built under messageId in a blob of the send's budget, which the caller closes; nil for a
// submission, which sends its raw message as its client wrote it, no copy of it made.
func (self *mailSendContent) message(client *MailClient, plan *mailSendPlan, messageId string, now time.Time, budget *BlobBudget) (*Blob, error) {
	if self.draft == nil {
		return nil, nil
	}
	return writeBlob(client.store, budget, func(writer *BlobWriter) error {
		return mailSendWriteMessage(writer, self.draft, plan.row, plan.fromAddress, messageId, now, client.draftFileOpener(self.draft.DraftId))
	})
}

// A draft's message with its send's Message-ID, and the same To and Cc addresses the planner used for delivery.
func mailSendBuildMessageWithId(args *MailSendArgs, row NetworkLabelRow, fromAddress string, messageId string, now time.Time) ([]byte, error) {
	message := &bytes.Buffer{}
	if err := mailSendWriteMessage(message, args, row, fromAddress, messageId, now, nil); err != nil {
		return nil, err
	}
	return message.Bytes(), nil
}

// mailSendBuildMessageWithId written to out as it is made: the header, then the text quoted-printable as it is read,
// its line ends made CRLF on the way, so neither the text again nor the message is held whole (owner decision 815). Its
// files, each of which open opens, are parts after the text's.
func mailSendWriteMessage(out io.Writer, args *MailSendArgs, row NetworkLabelRow, fromAddress string, messageId string, now time.Time,
	open func(file *MailDraftFile) (io.ReadCloser, error)) error {
	headerAddresses := func(addresses []string) []string {
		distinct := []string{}
		for _, address := range addresses {
			if address = mailSendAddress(row, address); address != "" && !slices.Contains(distinct, address) {
				distinct = append(distinct, address)
			}
		}
		return distinct
	}
	message := &bytes.Buffer{}
	header := func(name string, value string) {
		message.WriteString(name)
		message.WriteString(": ")
		message.WriteString(value)
		message.WriteString("\r\n")
	}
	header("From", fromAddress)
	if to := headerAddresses(args.To); 0 < len(to) {
		header("To", strings.Join(to, ", "))
	}
	if cc := headerAddresses(args.Cc); 0 < len(cc) {
		header("Cc", strings.Join(cc, ", "))
	}
	if args.Subject != "" {
		header("Subject", mime.QEncoding.Encode("utf-8", args.Subject))
	}
	header("Date", now.UTC().Format(time.RFC1123Z))
	header("Message-ID", "<"+messageId+">")
	if args.InReplyTo != "" {
		header("In-Reply-To", "<"+args.InReplyTo+">")
		references := make([]string, 0, len(args.References)+1)
		for _, messageId := range append(slices.Clone(args.References), args.InReplyTo) {
			references = append(references, "<"+messageId+">")
		}
		// an id a line, each under RFC 5322's 998 bytes
		header("References", strings.Join(references, "\r\n "))
	}
	header("MIME-Version", "1.0")
	boundary := ""
	if 0 < len(args.Files) {
		boundary = mailSendMixedBoundary(messageId)
		message.WriteString(mailSendMultipartHeader(boundary))
	}
	header("Content-Type", "text/plain; charset=utf-8")
	header("Content-Transfer-Encoding", "quoted-printable")
	message.WriteString("\r\n")
	if _, err := out.Write(message.Bytes()); err != nil {
		return err
	}
	// lines end CRLF before encoding, so the encoder keeps them as hard breaks: a CRLF, a lone CR and a lone LF each
	// one CRLF. The message so far ends with the header's blank line, and the text goes in through a small buffer,
	// never copied whole.
	tail := &mailSendTailWriter{out: out, last: [2]byte{'\r', '\n'}}
	writer := quotedprintable.NewWriter(tail)
	var buffer [4 * 1024]byte
	write := func(text string) error {
		for 0 < len(text) {
			n := copy(buffer[:], text)
			if _, err := writer.Write(buffer[:n]); err != nil {
				return err
			}
			text = text[n:]
		}
		return nil
	}
	text := args.Text
	for 0 < len(text) {
		index := strings.IndexAny(text, "\r\n")
		if index < 0 {
			index = len(text)
		}
		if err := write(text[:index]); err != nil {
			return err
		}
		if index == len(text) {
			break
		}
		if strings.HasPrefix(text[index:], "\r\n") {
			index += 1
		}
		if err := write("\r\n"); err != nil {
			return err
		}
		text = text[index+1:]
	}
	if err := writer.Close(); err != nil {
		return err
	}
	if tail.last != [2]byte{'\r', '\n'} {
		if _, err := out.Write([]byte("\r\n")); err != nil {
			return err
		}
	}
	if boundary != "" {
		return mailSendWriteFiles(out, boundary, args.Files, open)
	}
	return nil
}

// A writer that passes what it is given on to out and keeps the last two bytes written: whether a message built ends
// CRLF.
type mailSendTailWriter struct {
	out  io.Writer
	last [2]byte
}

// Passes p on, its last bytes kept.
func (self *mailSendTailWriter) Write(p []byte) (int, error) {
	n, err := self.out.Write(p)
	if 0 < n {
		written := p[:n]
		if 2 <= len(written) {
			self.last = [2]byte{written[len(written)-2], written[len(written)-1]}
		} else {
			self.last = [2]byte{self.last[1], written[0]}
		}
	}
	return n, err
}

// message without any Bcc field of its header, the rest byte for byte: what leaves this device for a recipient's
// reader. A message with no header end is handed back whole, since it has no field to strip. A view: the header
// rewritten in memory, at most mailHeaderMaxByteCount, ahead of the message's own body (owner decision 815), and
// errMailHeaderUnbounded for a header past that, whose Bcc no bounded read can strip.
func mailSendStripBcc(message BlobSource) (BlobSource, error) {
	prefix, err := mailSourcePrefix(message, mailHeaderMaxByteCount+4)
	if err != nil {
		return nil, err
	}
	header, blankAt, found, err := mailHeaderSplit(prefix, message.Size())
	if err != nil {
		return nil, err
	}
	if !found {
		return message, nil
	}
	return BlobConcat(bytes.NewReader(mailSendStripField(header, "bcc")), mailSourceFrom(message, int64(blankAt))), nil
}

// message under messageId in place of every Message-ID its writer gave it, the rest byte for byte: a view, as
// mailSendStripBcc's is, and errMailHeaderUnbounded for a header past the bound. One of a header alone gains the blank
// line that ends it.
func mailSendDeclareMessageId(message BlobSource, messageId string) (BlobSource, error) {
	prefix, err := mailSourcePrefix(message, mailHeaderMaxByteCount+4)
	if err != nil {
		return nil, err
	}
	header, blankAt, found, err := mailHeaderSplit(prefix, message.Size())
	if err != nil {
		return nil, err
	}
	body := BlobSource(bytes.NewReader([]byte("\r\n")))
	if found {
		body = mailSourceFrom(message, int64(blankAt))
	} else if header = prefix; !bytes.HasSuffix(header, []byte("\n")) {
		header = slices.Concat(header, []byte("\r\n"))
	}
	lineEnd := "\n"
	if bytes.HasSuffix(header, []byte("\r\n")) {
		lineEnd = "\r\n"
	}
	declared := append(mailSendStripField(header, "message-id"), "Message-ID: <"+messageId+">"+lineEnd...)
	return BlobConcat(bytes.NewReader(declared), body), nil
}

// A header's fields but those of name, lowercase, each through its line end and folding: header ends with its last
// field's line end. A bare LF ends a line of a CRLF header too, as every reader of it takes it.
func mailSendStripField(header []byte, name string) []byte {
	stripped := make([]byte, 0, len(header))
	inField := false
	for 0 < len(header) {
		line := header
		if index := bytes.IndexByte(header, '\n'); 0 <= index {
			line = header[:index+1]
		}
		header = header[len(line):]
		folded := 0 < len(line) && (line[0] == ' ' || line[0] == '\t')
		if !folded {
			fieldName, _, _ := bytes.Cut(line, []byte(":"))
			inField = strings.EqualFold(strings.TrimSpace(string(fieldName)), name)
		}
		if !inField {
			stripped = append(stripped, line...)
		}
	}
	return stripped
}

// Keeps the sent copy's body, index row and label in one create-once push. A retry can recognize the entire copy by
// its exact body, by SHA-256 (sum) over a read back into a blob, never two copies in memory, without duplicating a flag
// or resurrecting a removed message. The body is written from message itself, read at offsets (owner decision 815).
//
// An entry and its outcomes in with go in the same push as the copy. Only that change may plan from a cached
// listing. Its caller reconciles a lost acknowledgement against o/ and or/, since m/ alone proves no queue.
func (self *MailClient) keepSentCopy(ctx context.Context, store mailStore, sendId Id, message BlobSource, sum func() ([]byte, error), fromAddress string, now time.Time, resuming bool, check *string, with ...*mailStoreWrite) error {
	if len(with) == 0 {
		store = &mailStoreListedAtHolder{mailStore: store}
	}
	parseSettings := self.settings.Ingest.Parse
	if parseSettings == nil {
		parseSettings = DefaultMailParseSettings()
	}
	parsed, err := func() (*MailParsed, error) {
		reader := NewBlobReader(message)
		defer reader.Close()
		return MailParseMessage(reader, parseSettings)
	}()
	if err != nil {
		return err
	}
	nowMillis := uint64(max(now.UnixMilli(), 0))
	entry, err := MailBuildIndexEntry(&MailIndexEntryInput{
		Id:             sendId,
		Deposit:        &protocol.MailDeposit{Version: mailFormatVersion, MailFrom: []byte(fromAddress), Recipients: []string{fromAddress}},
		PushTimeMillis: nowMillis,
		ByteCount:      uint64(message.Size()),
		Parsed:         parsed,
		Sent:           true,
	})
	if err != nil {
		return err
	}
	month := MailYearMonthOf(entry.GetTime())
	messagePath := MailMessagePath(month, sendId)
	// whether the copy that stands at messagePath is this message, an error where it could not be read
	held := func() (bool, error) {
		messageSum, err := sum()
		if err != nil {
			return false, err
		}
		return mailStoreHolds(ctx, store, messagePath, message.Size(), messageSum)
	}
	if resuming && len(with) == 0 {
		same, err := held()
		switch {
		case err == nil && same:
			return nil
		case err == nil:
			return ErrMailSendUncertain
		case !errors.Is(err, ErrEvsPathAbsent):
			return err
		}
	}
	body := &mailStoreWrite{Path: messagePath, Source: message, CreateOnce: true}
	flags := NewMailFlagWriter(store, NewMailHlc(self.clock), self.sidecarId, self.settings.Store)
	index := NewMailIndexWriter(store, self.settings.Store)
	testHookBarrier("mail.send.copy.before", "")
	defer testHookBarrier("mail.send.copy.after", "")
	for attempt := 0; ; attempt += 1 {
		tail, err := flags.readTail(ctx, month)
		if err != nil {
			return err
		}
		op, err := proto.MarshalOptions{Deterministic: true}.Marshal(&protocol.MailFlagOp{
			MessageId: sendId.Bytes(), Op: protocol.MailFlagKind_MAIL_FLAG_LABEL, Set: true, Label: MailLabelSent,
			Hlc: flags.hlc.Tick(), SidecarId: self.sidecarId.Bytes(),
		})
		if err != nil {
			return err
		}
		tail.add(op)
		writes := append(tail.writes, body)
		_, writeErr := index.Append(ctx, entry, append(writes, with...)...)
		if writeErr == nil {
			if check != nil {
				*check = mailCheckSentCopy(held)
			}
			return nil
		}
		if len(with) == 0 {
			if same, readErr := held(); readErr == nil && same {
				if check != nil {
					*check = "verified"
				}
				return nil
			}
		}
		if !errors.Is(writeErr, ErrMailStoreConflict) || self.settings.Store.WriteRetryCount <= attempt {
			return writeErr
		}
	}
}

// Whether path holds the size bytes whose SHA-256 is sum: the standing version read into a blob and hashed, never held
// whole; ReadBlob's error, ErrEvsPathAbsent and ErrMailStoreTooLarge among them, where it could not be read.
func mailStoreHolds(ctx context.Context, store mailStore, path string, size int64, sum []byte) (bool, error) {
	held, _, err := store.ReadBlob(ctx, path, size)
	if err != nil {
		return false, err
	}
	defer held.Close()
	if held.Size() != size {
		return false, nil
	}
	heldSum, err := mailSourceSha256(held)
	if err != nil {
		return false, err
	}
	return bytes.Equal(heldSum, sum), nil
}

// The earlier of an explicit reply expiry and the sender's approval expiry.
func (self *mailSendContent) notAfter(ctx context.Context) time.Time {
	deadline := mailSendNotAfterOf(ctx)
	if !self.replyDeadline.IsZero() && (deadline.IsZero() || self.replyDeadline.Before(deadline)) {
		return self.replyDeadline
	}
	return deadline
}

// When result's mail was sent before this call, as the daemon's replies carry it; 0 for one sent now.
func mailSentBeforeMillis(result *MailSendResult) int64 {
	if result.SentBefore.IsZero() {
		return 0
	}
	return result.SentBefore.UnixMilli()
}
