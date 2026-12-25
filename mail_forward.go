//go:build !sidecar_http && !ios_extension

// Forwarding (§15.10's forwarding, owner decision 53; R-MAIL-6, D-MAIL-14, I-8, I-9; MAIL-M9-04): a burner's mail goes
// on to one external address the member confirmed, and replies from that address go back through the burner.
//
//	confirm  one external address a mailbox, confirmed by a code of CodeDigitCount digits sent to it through §14:
//	         SetForward draws the code, keeps its hash in this device's sealed store, and sends it From
//	         forward@<blabel> of the first opted-in burner, a reply's send through the gate, since it is mail to an
//	         outside address (I-8); ConfirmForward takes the code within CodeLifetime and CodeAttemptMaxCount tries and
//	         writes the mailbox's signed forward entry, MailForward{address, burners, verified_time_ms}. An address
//	         under <root> is refused, so forwards never go back into URnetwork's own zones
//	waits    a code whose send waits on a person's approval, or failed before the approval was spent, is kept in the
//	         sealed store until it is sent: the approval is of that very message, so SetForward asked again after it
//	         sends the code approved. The gate's refusal drops it, and so does an approval spent on a send that never
//	         went, both of which the gate would answer from its record, and the next SetForward asks with another
//	stream   the original is read into a blob and the forward is written into one, one budget a forward, the
//	         rebuilt header alone held in memory and the body read on at offsets through BURNER's rules, and the
//	         outbox queues from that blob, so no copy of the message is held whole (R-EVS-14, owner decision 815)
//	forward  a reader that ingests mail to an opted-in burner forwards it only if it scores below the spam threshold
//	         with no DMARC fail as received, from the sealed evidence (D-MAIL-14), and never a message that carries
//	         X-UR-Forwarded, which stops loops. The forward is a new message From r-<token>@<blabel>.<net>.<root>
//	         (MailReverseAlias), To the confirmed address, the original's subject, references and body, with BURNER's
//	         header rules and then X-UR-Forwarded, queued at o/ for a prover host under a key derived from the
//	         message's id, so racing readers queue one, and signed under the burner's selector like a reply
//	relay    mail to r-<token> from the confirmed address, passing DMARC as received, is relayed From the burner to the
//	         original sender ra/ names, under a key derived from its id; mail from any other address, or failing
//	         DMARC, stays in the mailbox and is relayed nowhere
//	due      a forward or a relay that could not be decided as its message came in is kept and tried again
//	         (mail_forward_due.go)
//	quota    each code, forward or relay is a connection, against the daily connection quota at smtpedge (owner
//	         decision 30)
//
// A forward or relay is the member's standing choice, made once with a person's approval of the code's send, so
// each runs with no approval of its own and an o/ entry with no approval window. Nothing here logs an address, a
// label or a byte of a message (I-13). Safe for concurrent use.

package sidecar

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math/big"
	"net/mail"
	"slices"
	"strings"
	"time"

	cryptorand "crypto/rand"

	"google.golang.org/protobuf/proto"

	"github.com/urnetwork/sidecar/protocol"
)

// The header a forward carries, and whose presence stops a message from being forwarded again.
const MailForwardedHeader = "X-UR-Forwarded"

// The sealed store's files holding a forwarding address's pending code, and one drawn and not sent yet.
const (
	mailForwardPendingFileName = "forward-pending.json"
	mailForwardUnsentFileName  = "forward-unsent.json"
)

// The labels a forward's and a relay's effect keys are derived under.
const (
	mailForwardEffectKeyLabel = "urnetwork-sidecar-v1/mail-forward"
	mailRelayEffectKeyLabel   = "urnetwork-sidecar-v1/mail-relay"
)

var (
	// The address cannot take forwards: not an address, or one under the user root.
	ErrMailForwardAddressRefused = errors.New("mail forward: that address cannot take forwards")
	// A burner named is none of this member's live burners, or none was named.
	ErrMailForwardBurnerRefused = errors.New("mail forward: no such burner of this member's")
	// No code is pending, or the pending one is past its life or its tries.
	ErrMailForwardNoCode = errors.New("mail forward: no code is pending")
	// The code given is not the one sent. Names no code.
	ErrMailForwardCodeWrong = errors.New("mail forward: wrong code")
)

// The forwarder's settings, the defaults where none were set.
func (self *MailClient) forwardSettings() *MailForwardSettings {
	if self.settings.Forward != nil {
		return self.settings.Forward
	}
	return DefaultMailForwardSettings()
}

// What SetForward asks for.
type MailSetForwardArgs struct {
	// The external address forwards go to.
	Address string
	// The burners whose mail is forwarded, each its label or address: at least one, this member's, live.
	Burners []string
	// What the code's send carries to the gate (I-8).
	Action MailConfigActionArgs
}

// A code sent and waiting, as this device keeps it.
type mailForwardPending struct {
	Address string   `json:"address"`
	Burners []string `json:"burners"`
	// SHA-256 over Salt's bytes and the code's digits, hex
	CodeSha256 string `json:"code_sha256"`
	Salt       string `json:"salt"`
	SentMillis int64  `json:"sent_ms"`
	Attempts   int    `json:"attempts"`
}

// Whether code is the one pending, and whether the hash kept of it reads: neither for none pending.
func (self *mailForwardPending) takes(code string) (taken bool, readable bool) {
	if self == nil {
		return false, false
	}
	salt, saltErr := hex.DecodeString(self.Salt)
	want, wantErr := hex.DecodeString(self.CodeSha256)
	if saltErr != nil || wantErr != nil {
		return false, false
	}
	return subtle.ConstantTimeCompare(mailForwardCodeSha256(salt, code), want) == 1, true
}

// A code drawn and not sent yet, as this device keeps it: the digits, since the send still to come carries them.
type mailForwardUnsent struct {
	Address string   `json:"address"`
	Burners []string `json:"burners"`
	Code    string   `json:"code"`
}

// What SetForward answers: the address and burners pending, and when the code stops being good.
type MailForwardPending struct {
	Address   string
	Burners   []string
	ExpiresAt time.Time
	// The code's send, whose internet recipient answers queued once the gate passes it.
	Send *MailSendResult
}

// Whether address may take forwards: one addr-spec, under no part of root.
func mailForwardAddressAllowed(root string, address string) bool {
	parsed, err := mail.ParseAddress(address)
	if err != nil || parsed.Address != address || parsed.Name != "" {
		return false
	}
	// one §14 can carry: a forward's only way there
	_, domain, found := SplitSmtpEnvelopeAddress(address)
	if !found {
		return false
	}
	root = canonicalNetworkLabelRoot(root)
	return domain != root && !strings.HasSuffix(domain, "."+root)
}

// The labels of burners, each this member's live burner, in order, at least one.
func (self *MailClient) forwardBurnerLabels(ctx context.Context, burners []string) ([]string, error) {
	if len(burners) == 0 {
		return nil, ErrMailForwardBurnerRefused
	}
	mine, err := self.Burners(ctx)
	if err != nil {
		return nil, err
	}
	labels := []string{}
	for _, burner := range burners {
		label, err := self.burnerLabelOf(burner)
		if err != nil {
			return nil, ErrMailForwardBurnerRefused
		}
		live := slices.ContainsFunc(mine, func(info *MailBurnerInfo) bool {
			return info.Label == label && info.State == protocol.MailBurnerState_MAIL_BURNER_LIVE
		})
		if !live {
			return nil, ErrMailForwardBurnerRefused
		}
		if !slices.Contains(labels, label) {
			labels = append(labels, label)
		}
	}
	return labels, nil
}

// A uniform code of digitCount digits.
func newMailForwardCode(digitCount int) (string, error) {
	limit := big.NewInt(1)
	for range digitCount {
		limit.Mul(limit, big.NewInt(10))
	}
	number, err := cryptorand.Int(cryptorand.Reader, limit)
	if err != nil {
		return "", err
	}
	return fmt.Sprintf("%0*d", digitCount, number), nil
}

// The pending code's hash under salt.
func mailForwardCodeSha256(salt []byte, code string) []byte {
	hash := sha256.New()
	hash.Write(salt)
	io.WriteString(hash, code)
	return hash.Sum(nil)
}

// ErrMailOnReceiver on a device whose mail is on another: the forwarding entry and every message it judges are the
// receiver's, which has no call for it, so a code mailed from here could never be confirmed.
func (self *MailClient) forwardsHere(ctx context.Context) error {
	remote, err := self.remoteFor(ctx)
	if err != nil || remote == nil {
		return err
	}
	return &MailOnReceiverError{Receiver: remote.place.Receiver}
}

// Sets the mailbox's forwarding address, pending its code (see the file header's confirm row): the code is drawn and
// sent, and ConfirmForward takes it. *ApprovalPendingError while the code's send waits for a person's decision, the
// code kept for the SetForward of the same address and burners that follows it, which sends it. A code sent replaces one
// still pending, and one no outbox took, as Send's outcomes say, replaces none.
func (self *MailClient) SetForward(ctx context.Context, args *MailSetForwardArgs) (*MailForwardPending, error) {
	if args == nil {
		return nil, ErrMailForwardAddressRefused
	}
	if err := self.awaitSeat(ctx, mailSeatConfig); err != nil {
		return nil, err
	}
	if err := self.forwardsHere(ctx); err != nil {
		return nil, err
	}
	row := self.networkRow()
	if binding, _, err := self.bound(); err == nil && binding.Network != nil {
		row = binding.Network()
	}
	address := dnsAsciiLower(strings.TrimSpace(args.Address))
	if !mailForwardAddressAllowed(row.Root, address) {
		return nil, ErrMailForwardAddressRefused
	}
	labels, err := self.forwardBurnerLabels(ctx, args.Burners)
	if err != nil {
		return nil, err
	}
	settings := self.forwardSettings()
	code, err := self.forwardCode(address, labels)
	if err != nil {
		return nil, err
	}
	testHookSecret("mail_forward_code", []byte(code))
	from := "forward@" + self.burnerDomain(labels[0])
	send, err := self.Reply(ctx, &MailReplyArgs{
		From:    from,
		To:      []string{address},
		Subject: "Your forwarding code",
		Text:    "Enter this code to forward mail to this address: " + code + "\n\nIf you did not ask for this, ignore this message.",
		Action:  args.Action,
	})
	if err != nil {
		if mailSendGateRefused(err) || errors.Is(err, ErrSidecarEffectNotDone) || errors.Is(err, errMailSendNamesNone) {
			// refused, or its approval spent on nothing: asked with this very message again, the gate would answer from
			// its record
			err = errors.Join(err, self.store.Remove(mailForwardUnsentFileName))
		}
		return nil, err
	}
	salt := NewEvsRandomToken()
	now := self.clock.Now()
	answer := &MailForwardPending{Address: address, Burners: labels, ExpiresAt: now.Add(settings.CodeLifetime), Send: send}
	if !send.replayed && !slices.ContainsFunc(send.Recipients, func(recipient *MailSendRecipient) bool { return recipient.Outcome == MailSendQueued }) {
		// the gate has the use down as done, so this message is never sent again
		if err := self.store.Remove(mailForwardUnsentFileName); err != nil {
			return nil, err
		}
		return answer, nil
	}
	pending := &mailForwardPending{
		Address:    address,
		Burners:    labels,
		CodeSha256: hex.EncodeToString(mailForwardCodeSha256(salt[:], code)),
		Salt:       hex.EncodeToString(salt[:]),
		SentMillis: now.UnixMilli(),
	}
	if err := self.putForwardPending(pending); err != nil {
		return nil, err
	}
	if err := self.store.Remove(mailForwardUnsentFileName); err != nil {
		// the code went and is pending, which forwardCode reads
		self.log.Warningf("[mail]a forwarding code's unsent file was not removed: %v", err)
	}
	return answer, nil
}

// The code to send to address for labels: the one kept unsent for just these, else one drawn and kept before its send. One
// that is pending was sent, by a device that ended before it dropped it: asked with it again, the gate would answer from
// its record and no mail would go.
func (self *MailClient) forwardCode(address string, labels []string) (string, error) {
	digitCount := self.forwardSettings().CodeDigitCount
	unsent := &mailForwardUnsent{}
	found, err := self.readForwardFile(mailForwardUnsentFileName, unsent)
	if err != nil {
		return "", err
	}
	if found && unsent.Address == address && slices.Equal(unsent.Burners, labels) && len(unsent.Code) == digitCount {
		pending, err := self.forwardPending()
		if err != nil {
			return "", err
		}
		if sent, _ := pending.takes(unsent.Code); !sent {
			return unsent.Code, nil
		}
	}
	code, err := newMailForwardCode(digitCount)
	if err != nil {
		return "", err
	}
	return code, self.putForwardFile(mailForwardUnsentFileName, &mailForwardUnsent{Address: address, Burners: labels, Code: code})
}

// Keeps pending in the sealed store, replacing any before; nil removes it.
func (self *MailClient) putForwardPending(pending *mailForwardPending) error {
	if pending == nil {
		return self.store.Remove(mailForwardPendingFileName)
	}
	return self.putForwardFile(mailForwardPendingFileName, pending)
}

// Writes the sealed store's file name whole, value's JSON.
func (self *MailClient) putForwardFile(name string, value any) error {
	data, err := json.Marshal(value)
	if err != nil {
		return err
	}
	writer, err := self.store.Create(name)
	if err != nil {
		return err
	}
	defer writer.Close()
	if _, err := writer.Write(data); err != nil {
		return err
	}
	return writer.Commit()
}

// The pending code, nil for none.
func (self *MailClient) forwardPending() (*mailForwardPending, error) {
	pending := &mailForwardPending{}
	found, err := self.readForwardFile(mailForwardPendingFileName, pending)
	if err != nil || !found {
		return nil, err
	}
	return pending, nil
}

// Reads the sealed store's file name into value, false for none and for one that does not decode.
func (self *MailClient) readForwardFile(name string, value any) (bool, error) {
	reader, err := self.store.Open(name)
	if errors.Is(err, ErrSidecarStoreAbsent) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	defer reader.Close()
	data, err := io.ReadAll(reader)
	if err != nil {
		return false, err
	}
	return json.Unmarshal(data, value) == nil, nil
}

// The mailbox's forwarding as its signed entry holds it, nil for none.
func (self *MailClient) Forward(ctx context.Context) (*protocol.MailForward, error) {
	if err := self.forwardsHere(ctx); err != nil {
		return nil, err
	}
	mailboxId, err := self.mailboxId()
	if err != nil {
		return nil, err
	}
	_, parts, err := self.bound()
	if err != nil {
		return nil, err
	}
	forward, _, err := mailForwardRead(ctx, parts.store(mailboxId), self.outboxSettings())
	return forward, err
}

// The forward entry in store and its version, nil and 0 for none.
func mailForwardRead(ctx context.Context, store mailStore, settings *MailOutboxSettings) (*protocol.MailForward, uint64, error) {
	content, version, err := store.Read(ctx, MailForwardPath, settings.ProverRecordMaxByteCount)
	if errors.Is(err, ErrEvsPathAbsent) {
		return nil, 0, nil
	}
	if err != nil {
		return nil, 0, err
	}
	forward := &protocol.MailForward{}
	if err := proto.Unmarshal(content, forward); err != nil || forward.GetAddress() == "" {
		return nil, version, nil
	}
	return forward, version, nil
}

// Confirms the pending address with code (see the file header's confirm row), writing the mailbox's forward entry:
// ErrMailForwardCodeWrong for another code, which counts a try, and ErrMailForwardNoCode for none pending or one past
// its life or tries.
func (self *MailClient) ConfirmForward(ctx context.Context, code string) (*protocol.MailForward, error) {
	if err := self.forwardsHere(ctx); err != nil {
		return nil, err
	}
	settings := self.forwardSettings()
	pending, err := self.forwardPending()
	if err != nil {
		return nil, err
	}
	now := self.clock.Now()
	if pending == nil || settings.CodeAttemptMaxCount <= pending.Attempts ||
		settings.CodeLifetime < now.Sub(time.UnixMilli(pending.SentMillis)) {
		return nil, ErrMailForwardNoCode
	}
	taken, readable := pending.takes(strings.TrimSpace(code))
	if !readable {
		return nil, ErrMailForwardNoCode
	}
	if !taken {
		pending.Attempts += 1
		if err := self.putForwardPending(pending); err != nil {
			return nil, err
		}
		return nil, ErrMailForwardCodeWrong
	}
	mailboxId, err := self.mailboxId()
	if err != nil {
		return nil, err
	}
	_, parts, err := self.bound()
	if err != nil {
		return nil, err
	}
	forward := &protocol.MailForward{Address: pending.Address, Burners: slices.Clone(pending.Burners), VerifiedTimeMs: uint64(max(now.UnixMilli(), 0))}
	content, err := proto.MarshalOptions{Deterministic: true}.Marshal(forward)
	if err != nil {
		return nil, err
	}
	store := parts.store(mailboxId)
	for attempt := 0; ; attempt += 1 {
		_, version, err := mailForwardRead(ctx, store, self.outboxSettings())
		if err != nil {
			return nil, err
		}
		_, err = store.Write(ctx, []*mailStoreWrite{{Path: MailForwardPath, Content: content, IfVersion: version}})
		if err == nil {
			break
		}
		if !mailStoreConflictOn(err, MailForwardPath) || self.outboxSettings().WriteRetryCount <= attempt {
			return nil, err
		}
	}
	// a file of the code that a device ended before dropping goes first: with none pending it would read as one to send
	unsent := &mailForwardUnsent{}
	if found, err := self.readForwardFile(mailForwardUnsentFileName, unsent); err != nil {
		return nil, err
	} else if sent, _ := pending.takes(unsent.Code); found && sent {
		if err := self.store.Remove(mailForwardUnsentFileName); err != nil {
			return nil, err
		}
	}
	if err := self.putForwardPending(nil); err != nil {
		return nil, err
	}
	return forward, nil
}

// A forward's or a relay's effect key: SHA-256 over its label and the message's id, as MAIL-FORMAT.md's o/ row spells
// a forward's, so every reader of the message derives the one key and queues one entry.
func mailForwardEffectKey(label string, messageId Id) []byte {
	hash := sha256.New()
	io.WriteString(hash, label)
	hash.Write(messageId[:])
	return hash.Sum(nil)
}

// What considerForward did with one message, for the tests.
type mailForwardDecision string

const (
	mailForwardNone      mailForwardDecision = ""
	mailForwardForwarded mailForwardDecision = "forwarded"
	mailForwardRelayed   mailForwardDecision = "relayed"
	mailForwardRefused   mailForwardDecision = "refused"
)

// Forwards or relays one message ingest wrote, where the file header's forward or relay row lets it: the decision,
// and an error where the queue did not take what it should have. Called for each message of the member's mailbox.
func (self *MailClient) considerForward(ctx context.Context, message *MailMessage) (mailForwardDecision, error) {
	if message == nil || message.Entry == nil {
		return mailForwardNone, nil
	}
	row := self.networkRow()
	binding, parts, err := self.bound()
	if err != nil {
		return mailForwardNone, err
	}
	if binding.Network != nil {
		row = binding.Network()
	}
	recipient, err := ParseMailRecipient(row.Root, message.Entry.GetAddress())
	if err != nil || !recipient.Zone.OfNetwork(row) || (recipient.Kind != MailAddressKindBurner && recipient.Kind != MailAddressKindReverseAlias) {
		return mailForwardNone, nil
	}
	store := parts.store(message.RepoId)
	forward, _, err := mailForwardRead(ctx, store, self.outboxSettings())
	if err != nil || forward == nil || !slices.Contains(forward.GetBurners(), recipient.BurnerLabel) {
		return mailForwardNone, err
	}
	original, _, err := store.ReadBlob(ctx, MailMessagePath(message.Month, message.Id), int64(self.settings.ReadMaxByteCount))
	if err != nil {
		return mailForwardNone, err
	}
	defer original.Close()
	// the header alone, at most mailHeaderMaxByteCount, which net/mail reads whole
	header := mailHeaderReader(original)
	parsed, err := mail.ReadMessage(header)
	header.Close()
	if err != nil {
		return mailForwardRefused, nil
	}
	budget := self.newBlobBudget()
	fromAddresses, err := parsed.Header.AddressList("From")
	if err != nil || len(fromAddresses) != 1 {
		return mailForwardRefused, nil
	}
	sender := dnsAsciiLower(fromAddresses[0].Address)
	dmarc := message.Entry.GetAuthResults().GetDmarc()
	switch recipient.Kind {
	case MailAddressKindBurner:
		// the forward row: below the spam threshold, no DMARC fail, no loop, no target in URnetwork's zones
		if self.settings.Store.SpamScoreThreshold <= message.Entry.GetSpamScore() || dmarc == protocol.DmarcVerdict_DMARC_FAIL ||
			parsed.Header.Get(MailForwardedHeader) != "" || !mailForwardAddressAllowed(row.Root, forward.GetAddress()) {
			return mailForwardRefused, nil
		}
		vault, err := self.Vault()
		if errors.Is(err, ErrMailVaultNotConsented) || errors.Is(err, ErrMailNoMailbox) {
			// a reader that may not open the vault, an agent's or an unconsented device, forwards nothing
			return mailForwardNone, nil
		}
		if err != nil {
			return mailForwardNone, err
		}
		aliases := newMailReverseAlias(store, vault.ReverseAliasKey, self.outboxSettings())
		token, err := aliases.Ensure(ctx, sender, recipient.Address())
		if errors.Is(err, ErrMailVaultNotConsented) {
			// the key is the owner's consented devices' alone (QD-1095): this reader leaves the forward to one of them
			return mailForwardNone, nil
		}
		if err != nil {
			return mailForwardNone, err
		}
		from := mailReverseAliasPrefix + token + "@" + recipient.Domain()
		outgoing, err := self.forwardedMessage(original, from, forward.GetAddress(), recipient.Domain(), true, budget)
		if errors.Is(err, ErrMailBurnerHeaders) {
			return mailForwardRefused, nil
		}
		if err != nil {
			return mailForwardNone, err
		}
		defer outgoing.Close()
		return mailForwardForwarded, self.queueForward(ctx, mailForwardEffectKey(mailForwardEffectKeyLabel, message.Id), forward.GetAddress(), outgoing)
	default:
		// the relay row: from the confirmed address, passing DMARC as received, to a sender ra/ names
		record, err := newMailReverseAlias(store, nil, self.outboxSettings()).Find(ctx, recipient.Token)
		if errors.Is(err, ErrMailReverseAliasAbsent) {
			return mailForwardRefused, nil
		}
		if err != nil {
			return mailForwardNone, err
		}
		if sender != dnsAsciiLower(forward.GetAddress()) || dmarc != protocol.DmarcVerdict_DMARC_PASS ||
			!strings.HasSuffix(record.GetBurnerAddress(), "@"+recipient.Domain()) {
			return mailForwardRefused, nil
		}
		outgoing, err := self.forwardedMessage(original, record.GetBurnerAddress(), record.GetOriginalSender(), recipient.Domain(), false, budget)
		if errors.Is(err, ErrMailBurnerHeaders) {
			return mailForwardRefused, nil
		}
		if err != nil {
			return mailForwardNone, err
		}
		defer outgoing.Close()
		return mailForwardRelayed, self.queueForward(ctx, mailForwardEffectKey(mailRelayEffectKeyLabel, message.Id), record.GetOriginalSender(), outgoing)
	}
}

// The header fields a forward or a relay keeps of the original: what the message says, never who carried it, signed
// it or was meant to get it.
var mailForwardKeptFields = []string{
	"subject", "date", "message-id", "in-reply-to", "references", "mime-version", "content-type",
	"content-transfer-encoding", "content-language", "content-disposition",
}

// original as a forward or a relay: From from and To to, the kept fields, the body, then BURNER's rules under
// domain's random id and, for a forward, X-UR-Forwarded, in a blob of budget the caller closes. Only the header is
// rebuilt in memory: the body is the original's own, read at offsets through the rules (the file header's stream
// row). ErrMailBurnerHeaders where the rules refuse it.
func (self *MailClient) forwardedMessage(original BlobSource, from string, to string, domain string, forwarded bool, budget *BlobBudget) (*Blob, error) {
	headerMaxByteCount := DefaultMailBurnerHeadersSettings().HeaderMaxByteCount
	prefix, err := mailSourcePrefix(original, headerMaxByteCount+4)
	if err != nil {
		return nil, err
	}
	fields, lineEnd, bodyAt, err := mailBurnerSplitHead(prefix, int64(len(prefix)) == original.Size(), headerMaxByteCount)
	if err != nil {
		return nil, err
	}
	rebuilt := &bytes.Buffer{}
	rebuilt.WriteString("From: " + from)
	rebuilt.Write(lineEnd)
	rebuilt.WriteString("To: " + to)
	rebuilt.Write(lineEnd)
	for _, field := range fields {
		if slices.Contains(mailForwardKeptFields, field.name) {
			rebuilt.Write(field.raw)
		}
	}
	rebuilt.Write(lineEnd)
	input := BlobConcat(bytes.NewReader(rebuilt.Bytes()), mailSourceFrom(original, int64(bodyAt)))
	sendId := newMailOutboxSendId()
	return writeBlob(self.store, budget, func(writer *BlobWriter) error {
		if forwarded {
			// ahead of what the rules make, which strip every X-* field a client wrote
			if _, err := writer.Write([]byte(MailForwardedHeader + ": 1" + string(lineEnd))); err != nil {
				return err
			}
		}
		return self.burnerHeaders().ApplyTo(writer, input, &MailBurnerHeadersArgs{MessageId: MailOutboxMessageId(sendId, domain), Now: self.clock.Now()})
	})
}

// Queues outgoing to recipient under effectKey, flag BURNER, with no approval window: the outbox's, its standing
// read, and the mailbox's bounce address as the envelope sender. The outbox reads outgoing at offsets.
func (self *MailClient) queueForward(ctx context.Context, effectKey []byte, recipient string, outgoing BlobSource) error {
	binding, _, err := self.bound()
	if err != nil {
		return err
	}
	if binding.Sign == nil {
		// says nothing of the message, which stays due until a signer is bound
		return fmt.Errorf("%w: no signer", ErrMailUnbound)
	}
	outbox, err := self.memberOutbox(binding.Standing)
	if err != nil {
		return err
	}
	sender, err := self.BounceRecipient(ctx)
	if err != nil {
		return err
	}
	testHookBarrier("mail.forward.queue.before", "")
	_, err = outbox.Queue(ctx, &MailOutboxQueueArgs{
		EffectKey:  effectKey,
		Sender:     sender,
		Recipients: []string{recipient},
		Source:     outgoing,
		Flags:      SmtpFlagBurner,
	})
	testHookBarrier("mail.forward.queue.after", "")
	return err
}
