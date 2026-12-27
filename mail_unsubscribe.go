//go:build !ios_extension && !sidecar_http

// Burner's one-click unsubscribe (DESIGN.md §15.9's Mail tools item 1, owner decision 918; DESIGN-UI.md B19;
// QD-1753, the second pass's entry 26 item 6 and entry 19's 15.9.2): MailClient.Unsubscribe, which the sdk's
// Inbox().Unsubscribe calls in process and ur daemon's mail.unsubscribe calls for a remote-mode app. It runs only on a
// person's confirmed tap, and the request it sends is an outward action, kind 30 (I-8):
//
//	scope      the latest of at least three list messages in 60 days at one of the person’s own admin or id
//	           addresses: never a burner's category, a sent copy, a same-network deposit or a message the spam
//	           detector or the person calls spam
//	header     exactly one List-Unsubscribe and exactly one List-Unsubscribe-Post holding List-Unsubscribe=One-Click
//	           (RFC 8058 §3.1, RFC 2369 §3), read from the stored message's own header section, which must end its
//	           lines with CRLF alone and name no field with space before its colon, so no two parsers read it apart
//	target     the list's one https URI, held to fetch's URL, port, name and address checks (DESIGN-COMPUTE §22.4);
//	           an http URI, a second https one, a private or loopback host refuse; a signed mailto: fallback takes D-BW-9's
//	           outbox path instead of a POST
//	signature  the sealed evidence ingest rendered above the message when it stored it (mail_ingest_headers.go): the
//	           Authentication-Results field in the bytes the message's i/ row says ingest added, never one the
//	           sender wrote below them, beside the i/ row's own sealed verdicts. DMARC must have passed, and a DKIM
//	           signature that passed at reception must align with From under the relaxed rule, be the stored
//	           message's only signature with that d= and s=, and list both List-Unsubscribe and
//	           List-Unsubscribe-Post in its h= (RFC 8058 §4; 15.9.2's gate 5). An unrelated valid signature
//	           authorizes nothing
//	action     CanonicalAction version 5, kind 30: field 5 the URL's host in punycode, 44 the whole URL, and 3 the
//	           SHA-256 that binds the repo, the message and the stored bytes, so a changed destination or message is
//	           another action, which no earlier approval spends on. The same message rebuilds it byte for byte
//	effect     once the gate passes it, one bounded job sends the fixed multipart/form-data field through
//	           the network's exit, with no user state and no redirect. Only a retry of this exact approved
//	           action may try another exit, for at most 48 hours from the first attempt (QD-1978).
//	lookup     kind 30's Lookup retains its one recorded effect reference. Network retries live in the
//	           owner's encrypted bw/ record with a conditional claim.
//	answer     MailUnsubscribeResult, or *ApprovalPendingError while a person's decision is awaited
//	one call   UnsubscribeOnApproval waits for the decision itself, as a send may (mail_completion.go; QD-2011). Where the
//	           host installed no gate, that one call alone has a private one (QD-2025), and the yes spends on nothing
//	           else: the message and the list's destination are read again after it, and a changed one refuses
//
// Nothing here logs an address, a URL or a header, and no refusal carries a value the sender wrote (I-13). The
// incoming message's body stays on the device. Safe for concurrent use.

package sidecar

import (
	"bufio"
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/tls"
	"errors"
	"io"
	"mime/multipart"
	"net"
	"net/http"
	"net/netip"
	"net/textproto"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"sync"

	"github.com/mjl-/mox/dkim"
	moxdns "github.com/mjl-/mox/dns"

	"github.com/urnetwork/sidecar/protocol"
	"github.com/urnetwork/sidecar/protocol/bridge"
)

// RFC 8058's fixed form, the List-Unsubscribe-Post field's one value and the POST's one field and value; the
// User-Agent's product; the binding's domain; and the field ingest writes first.
const (
	mailUnsubscribeOneClick        = "List-Unsubscribe=One-Click"
	mailUnsubscribeFormField       = "List-Unsubscribe"
	mailUnsubscribeFormValue       = "One-Click"
	mailUnsubscribeUserAgentToken  = "ur-unsubscribe"
	mailUnsubscribeBindingDomain   = "urnetwork-sidecar-v1/mail-unsubscribe"
	mailUnsubscribeAuthResultsName = "Authentication-Results"
)

// MailUnsubscribeResult.State's values: what the list's answer is kept as.
const (
	MailUnsubscribeStateSent    = "sent"
	MailUnsubscribeStateQueued  = "queued"
	MailUnsubscribeStateRefused = "refused"
)

// The refusals, each naming no value the sender wrote. The sdk answers each by its text.
var (
	// The call was not a person's confirmed tap.
	ErrMailUnsubscribeConfirmation = errors.New("mail_unsubscribe_confirmation_required")
	// The message is spam, outside the owner's inboxes or outside the recent-list window.
	ErrMailUnsubscribeScope = errors.New("mail_unsubscribe_scope_refused")
	// The message has no single one-click List-Unsubscribe pair, or its header section reads two ways.
	ErrMailUnsubscribeHeader = errors.New("mail_unsubscribe_header_refused")
	// The list's URI is not one https URL a fetch may reach.
	ErrMailUnsubscribeTarget = errors.New("mail_unsubscribe_target_refused")
	// No DKIM signature that passed at reception and aligns with From covers both list fields alone.
	ErrMailUnsubscribeSignature = errors.New("mail_unsubscribe_signature_refused")
	// This device has no egress to send it through.
	ErrMailUnsubscribeEgress = errors.New("mail_unsubscribe_egress_unavailable")
	// The gate answered no outcome the call can read, or the request may have left with no answer kept.
	ErrMailUnsubscribeUncertain = errors.New("mail_unsubscribe_uncertain")
)

// What Unsubscribe takes beside the message.
type MailUnsubscribeArgs struct {
	// The person's own tap, confirmed in the app's UI: false refuses before anything is read.
	Confirmed bool
	// A decision already in hand, nil for none: the gate finds one filed for the same action itself.
	Decision *bridge.Signed
}

// A 2xx succeeds, a redirect or permanent 4xx is refused, and a transient failure waits for retry.
type MailUnsubscribeResult struct {
	State string `json:"state"`
	// The list's HTTP status, 0 where none was read.
	Status int `json:"status,omitempty"`
	// When the list was asked, in unix milliseconds, where the approval's use was done before this call: it was not
	// asked now.
	AskedBeforeMillis int64 `json:"asked_before_ms,omitempty"`
}

// The client's unsubscribe parts: kind 30's effect keys and its Lookup's registration, and a test's way out.
type mailUnsubscribeState struct {
	entries *fetchMemoryEffectEntries

	stateLock sync.Mutex
	// the gate kind 30's Lookup is registered on, and what removes it
	lookupGate   MailConfigGate
	lookupRemove func()
	// a test's fetcher and session, nil for the bound Sidecar's
	egress func() (*FetchClient, FetchSessionOpener, error)
}

// The client's unsubscribe parts, made at the first call.
func (self *MailClient) unsubscribeState() *mailUnsubscribeState {
	settings := self.inboxSettings().unsubscribeSettings()
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	state, _ := self.unsubscribe.(*mailUnsubscribeState)
	if state == nil {
		state = &mailUnsubscribeState{entries: newFetchMemoryEffectEntries(settings.EffectEntryMaxCount)}
		self.unsubscribe = state
	}
	return state
}

// Registers kind 30's Lookup on gate, once a gate: a new gate takes it from the old.
func (self *mailUnsubscribeState) registerLookup(gate MailConfigGate) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	if self.lookupGate == gate {
		return
	}
	if self.lookupRemove != nil {
		self.lookupRemove()
	}
	self.lookupRemove = gate.RegisterEffectLookup(SidecarActionMailUnsubscribe, FetchUnlistedUrlLookup(self.entries))
	self.lookupGate = gate
}

// The fetcher and the way out a request leaves by: a test's, else the bound Sidecar's, as a fetch leaves (§22.4),
// which its network's fetch policy may turn off.
func (self *MailClient) unsubscribeEgress() (*FetchClient, FetchSessionOpener, error) {
	return self.mailEgress((*Sidecar).fetchSessionOpener)
}

// unsubscribeEgress for a message's pictures, which leave by an exit or not at all: the person tells their sender
// nothing by asking for them, so its server sees no address of theirs, nor of their own computer in the cloud.
func (self *MailClient) picturesEgress() (*FetchClient, FetchSessionOpener, error) {
	return self.mailEgress((*Sidecar).fetchExitOpener)
}

// The fetch client and session opener for unsubscribing, on the fetch route that openerOf opens.
func (self *MailClient) mailEgress(openerOf func(sidecar *Sidecar, route *ComputeRoutePolicy) FetchSessionOpener) (*FetchClient, FetchSessionOpener, error) {
	state := self.unsubscribeState()
	state.stateLock.Lock()
	egress := state.egress
	state.stateLock.Unlock()
	if egress != nil {
		return egress()
	}
	if self.sidecar == nil {
		return nil, nil, ErrMailUnsubscribeEgress
	}
	client, err := self.sidecar.FetchClient()
	if err != nil {
		return nil, nil, errors.Join(ErrMailUnsubscribeEgress, err)
	}
	route, err := self.sidecar.FetchRoute()
	if err != nil {
		return nil, nil, errors.Join(ErrMailUnsubscribeEgress, err)
	}
	return client, openerOf(self.sidecar, route), nil
}

// One unsubscribe from the list that sent ref (see the file header).
func (self *MailClient) Unsubscribe(ctx context.Context, ref MailMessageRef, args *MailUnsubscribeArgs) (*MailUnsubscribeResult, error) {
	return self.requestUnsubscribe(ctx, ref, args, nil, nil)
}

// Unsubscribe, waiting for the person's decision in this one call (the file header's one call row). pending gets the new
// request's id before the wait, which WithdrawApproval can stop. A request that already left is answered with nobody
// asked again. Other hosts keep Unsubscribe's result.
func (self *MailClient) UnsubscribeOnApproval(ctx context.Context, ref MailMessageRef, args *MailUnsubscribeArgs, pending func(Id)) (*MailUnsubscribeResult, error) {
	if args == nil || !args.Confirmed || args.Decision != nil || pending == nil {
		return nil, ErrMailUnsubscribeConfirmation
	}
	completion, err := self.newCompletion(ctx, nil, pending)
	if err != nil {
		return nil, err
	}
	if completion != nil {
		defer completion.remove()
		completion.message = ref
		ctx = context.WithValue(ctx, mailCompletionKey{}, completion)
	}
	return self.requestUnsubscribe(ctx, ref, args, nil, nil)
}

// What one unsubscribe would send, as the stored message and the network's rules have it at the time of reading.
type mailUnsubscribePlan struct {
	// a signed mailto request, which takes the outbox's path and has none of the fields below
	reply    *mailBlockMessage
	prepared *mailUnsubscribePrepared
	stored   *StoredCanonicalAction
	fetcher  *FetchClient
	open     FetchSessionOpener
}

// Reads ref's message and holds it to every gate of the file header. A retry of an approved job skips the card's own
// checks: its message may have left the window since.
func (self *MailClient) planUnsubscribe(ctx context.Context, ref MailMessageRef, retry bool) (*mailUnsubscribePlan, error) {
	_, parts, err := self.bound()
	if err != nil {
		return nil, err
	}
	view, _, _, err := self.inboxView(nil)
	if err != nil {
		return nil, err
	}
	viewEntry, err := view.Entry(ctx, ref.Month, ref.Id)
	if err != nil {
		return nil, err
	}
	message := mailInboxMessageOf(viewEntry, self.inboxRoot(), self.inboxAddressKinds(ctx))
	if err := mailUnsubscribeScope(viewEntry, message); err != nil {
		return nil, err
	}
	content, _, err := parts.store(viewEntry.RepoId).ReadBlob(ctx, MailMessagePath(ref.Month, ref.Id), int64(self.settings.ReadMaxByteCount))
	if err != nil {
		return nil, err
	}
	defer content.Close()
	parseSettings := self.settings.Ingest.Parse
	if parseSettings == nil {
		parseSettings = DefaultMailParseSettings()
	}
	if !retry {
		item, _, err := mailBlockRead(ctx, self.settings.Vault.blockSettings(), content, viewEntry, message)
		if err != nil {
			return nil, err
		}
		if item != nil && item.unsubscribe == "mailto" {
			if err := self.checkUnsubscribeCard(ctx, ref, "mailto", item.target); err != nil {
				return nil, err
			}
			return &mailUnsubscribePlan{reply: item}, nil
		}
	}
	fetcher, open, err := self.unsubscribeEgress()
	if err != nil {
		return nil, err
	}
	prepared, err := prepareMailUnsubscribe(ctx, viewEntry, content, parseSettings, fetcher)
	if err != nil {
		return nil, err
	}
	if !retry {
		if err := self.checkUnsubscribeCard(ctx, ref, "post", prepared.target.String()); err != nil {
			return nil, err
		}
	}
	stored, err := mailUnsubscribeAction(viewEntry.RepoId, ref, prepared)
	if err != nil {
		return nil, err
	}
	return &mailUnsubscribePlan{prepared: prepared, stored: stored, fetcher: fetcher, open: open}, nil
}

// A new request must spend the ordinary kind-30 approval. A retry must
// rebuild the identical approved action from the stored message (QD-1978).
func (self *MailClient) requestUnsubscribe(ctx context.Context, ref MailMessageRef, args *MailUnsubscribeArgs, book *mailBlockBook, job *mailBlockDecision) (*MailUnsubscribeResult, error) {
	if args == nil || !args.Confirmed {
		return nil, ErrMailUnsubscribeConfirmation
	}
	binding, _, err := self.bound()
	if err != nil {
		return nil, err
	}
	gate := binding.Gate
	if gate == nil {
		return nil, ErrSidecarGateDenied
	}
	plan, err := self.planUnsubscribe(ctx, ref, job != nil)
	if err != nil {
		return nil, err
	}
	if plan.reply != nil {
		return self.queueUnsubscribeReply(ctx, ref, plan.reply)
	}
	stored := plan.stored
	state := self.unsubscribeState()
	state.registerLookup(gate)
	settings := self.inboxSettings().unsubscribeSettings()
	action, err := NewSidecarAction(stored, SidecarRiskNormal, SidecarRiskNormal, nil, nil)
	if err != nil {
		return nil, err
	}
	digest := sha256.Sum256(stored.Bytes)
	target := plan.prepared.target
	if job != nil && job.Target != target.String() {
		return nil, ErrMailUnsubscribeTarget
	}
	oneCall := mailCompletionOf(ctx) != nil
	if oneCall {
		if result, err := self.unsubscribed(ctx, digest[:]); err != nil || result != nil {
			return result, err
		}
	}
	post := func(ctx context.Context) (int, error) {
		defer self.noteUnsubscribing()()
		// A B19 request is a standalone job. The wizard owns the job it
		// passed in. Neither spends an approval until the gate runs the effect.
		now := self.clock.Now()
		if job == nil {
			var err error
			book, err = self.blockBook(ctx)
			if err != nil {
				return 0, err
			}
			sender := mailBlockSender{Kind: "request", Value: mailBinaryName(digest[:])}
			existing := book.decisions[sender.key()]
			if existing != nil && (existing.State == "pending" || existing.State == "approval" || oneCall && existing.State == "unsubscribed") {
				// under way, or another one-call tap's request went while this one waited
				return 0, ErrMailBlockChoice
			}
			job = &mailBlockDecision{
				Sender: sender, Device: self.sidecarId, Batch: NewId(), Created: now.UnixMilli(), Finished: now.UnixMilli(),
				Card:  MailBlockCard{Key: sender.key(), Decision: "unsubscribe", Unsubscribe: "post"},
				Claim: self.sidecarId, ClaimUntil: now.Add(book.vault.settings.blockSettings().ClaimTimeout).UnixMilli(), Refs: []string{ref.String()},
				State: "pending", Target: target.String(),
			}
			if existing != nil {
				job.version = existing.version
			}
		}
		if job.FirstAttempt == 0 {
			job.FirstAttempt = now.UnixMilli()
			job.ApprovedHash = digest[:]
			job.State = "pending"
			if err := book.save(ctx, []*mailBlockDecision{job}, true); err != nil {
				return 0, err
			}
		}
		if !bytes.Equal(job.ApprovedHash, digest[:]) || !now.Before(job.deadline()) {
			return 0, ErrMailUnsubscribeTarget
		}
		// Save the provider before DNS or HTTP. A device taking over an
		// interrupted send will still take a different exit.
		egress := func(ctx context.Context) (FetchSession, error) {
			session, err := job.differentExit(plan.open)(ctx)
			if err != nil {
				return nil, err
			}
			if err := book.save(ctx, []*mailBlockDecision{job}, true); err != nil {
				session.Close()
				return nil, err
			}
			return session, nil
		}
		status, sendErr := plan.fetcher.postUnsubscribe(ctx, target, egress, settings)
		if sendErr != nil {
			status = 0
			self.log.Infof("[mail]an unsubscribe had no answer: %s", mailBlockReason(sendErr))
		}
		job.postResult(self.clock.Now(), status)
		job.Claim = Id{}
		job.ClaimUntil = 0
		if err := book.save(ctx, []*mailBlockDecision{job}, true); err != nil {
			return 0, err
		}
		if job.State == "pending" {
			self.changedMailBlocks()
		}
		return status, nil
	}
	if job != nil && job.FirstAttempt != 0 {
		if !bytes.Equal(job.ApprovedHash, digest[:]) {
			return nil, ErrMailUnsubscribeTarget
		}
		status, err := post(ctx)
		return mailUnsubscribeAnswer(status), err
	}
	effect := &mailUnsubscribeEffect{entries: state.entries, post: post, client: self, ref: ref, replan: func(ctx context.Context) error {
		current, err := self.planUnsubscribe(ctx, ref, false)
		if err != nil {
			return err
		}
		if current.stored == nil || !bytes.Equal(current.stored.Bytes, stored.Bytes) {
			return ErrMailUnsubscribeTarget
		}
		plan = current
		return nil
	}}
	if job != nil && job.ruled() {
		ruledJob := job
		effect.rule = func(ctx context.Context) error { return self.listRuleCovers(ctx, ruledJob) }
	}
	action.Effect = effect
	testHookBarrier("mail.unsubscribe.gate.before", "")
	err = gate.Authorize(mailCompletionAction(ctx, action), action, args.Decision)
	testHookBarrier("mail.unsubscribe.gate.after", "")
	if err != nil {
		return nil, err
	}
	return mailUnsubscribeOutcome(action.Outcome)
}

// What became of the request this device's person already sent for the action digest names, nil for none that a new
// approval could repeat.
func (self *MailClient) unsubscribed(ctx context.Context, digest []byte) (*MailUnsubscribeResult, error) {
	book, err := self.blockBook(ctx)
	if err != nil {
		return nil, err
	}
	sender := mailBlockSender{Kind: "request", Value: mailBinaryName(digest)}
	job := book.decisions[sender.key()]
	switch {
	case job == nil || job.FirstAttempt == 0:
		return nil, nil
	case job.State == "unsubscribed":
		return &MailUnsubscribeResult{State: MailUnsubscribeStateSent}, nil
	case job.State == "pending":
		return &MailUnsubscribeResult{State: MailUnsubscribeStateQueued}, nil
	}
	return nil, nil
}

// The result an outcome names: a done use's recorded answer; a not_done use's error; anything else uncertain.
func mailUnsubscribeOutcome(outcome *SidecarOutcome) (*MailUnsubscribeResult, error) {
	switch {
	case outcome == nil:
		return nil, ErrMailUnsubscribeUncertain
	case outcome.State == ApprovalOutcomeDone:
		result, ok := mailUnsubscribeParseRef(outcome.EffectRef)
		if !ok {
			return nil, ErrMailUnsubscribeUncertain
		}
		if at, before := outcome.DoneBefore(); before {
			result.AskedBeforeMillis = at.UnixMilli()
		}
		return result, nil
	case outcome.State == ApprovalOutcomeNotDone:
		if outcome.Err != nil {
			return nil, outcome.Err
		}
		return nil, ErrSidecarEffectNotDone
	case outcome.Err != nil:
		return nil, errors.Join(ErrMailUnsubscribeUncertain, outcome.Err)
	}
	return nil, ErrMailUnsubscribeUncertain
}

// The file header's scope row, from what ingest sealed of the message and the person's flags.
func mailUnsubscribeScope(viewEntry *MailViewEntry, message *MailInboxMessage) error {
	if message == nil || message.BurnerLabel != "" {
		return ErrMailUnsubscribeScope
	}
	switch message.AddressKind {
	case "admin", "id":
	default:
		return ErrMailUnsubscribeScope
	}
	return mailUnsubscribeEvidence(viewEntry, message)
}

// The scope row's part that holds at any address of the person's: a received message that isn't spam, whose sealed
// evidence says that DMARC and a DKIM signature passed.
func mailUnsubscribeEvidence(viewEntry *MailViewEntry, message *MailInboxMessage) error {
	entry := viewEntry.Entry
	if entry == nil || message == nil || slices.Contains(message.Labels, MailLabelSent) || message.Spam {
		return ErrMailUnsubscribeScope
	}
	switch entry.GetTlsLabel() {
	case protocol.MailTlsLabel_MAIL_TLS_VALIDATED, protocol.MailTlsLabel_MAIL_TLS_OPPORTUNISTIC:
	default:
		// a sent copy, a same-network deposit or mail no receiver labeled: no reception evidence to read
		return ErrMailUnsubscribeScope
	}
	results := entry.GetAuthResults()
	if results == nil || results.GetEvidenceUnavailable() ||
		results.GetDmarc() != protocol.DmarcVerdict_DMARC_PASS || results.GetDkim() != protocol.DkimVerdict_DKIM_PASS {
		return ErrMailUnsubscribeSignature
	}
	return nil
}

// What preparation found: the list's URL as checked, the stored message's SHA-256, and the URL's host in punycode.
type mailUnsubscribePrepared struct {
	target       *url.URL
	storedSha256 []byte
	host         string
}

// Reads the stored message under the file header's header, target and signature rows. content is the m/ blob as
// ingest wrote it: its added fields, then the message as received, of the i/ row's size.
func prepareMailUnsubscribe(ctx context.Context, viewEntry *MailViewEntry, content *Blob, parseSettings *MailParseSettings, fetcher *FetchClient) (*mailUnsubscribePrepared, error) {
	if fetcher == nil || fetcher.settings == nil {
		return nil, errors.Join(ErrMailUnsubscribeEgress, sidecarEgressRefusal(SidecarEgressCodeUnavailable, nil, "no fetch settings on this device"))
	}
	if content == nil || parseSettings == nil || parseSettings.HeaderMaxByteCount <= 0 {
		return nil, ErrMailUnsubscribeHeader
	}
	originalSize := int64(viewEntry.Entry.GetSize())
	prefixSize := content.Size() - originalSize
	if originalSize <= 0 || prefixSize <= 0 || int64(parseSettings.HeaderMaxByteCount) < prefixSize {
		// a message ingest added no field above holds no reception evidence
		return nil, ErrMailUnsubscribeSignature
	}
	prefix := make([]byte, prefixSize)
	if _, err := content.ReadAt(prefix, 0); err != nil {
		return nil, err
	}
	passes, ok := mailUnsubscribeSealedPasses(prefix)
	if !ok {
		return nil, ErrMailUnsubscribeSignature
	}
	original := io.NewSectionReader(content, prefixSize, originalSize)

	header, err := mailUnsubscribeHeader(original, parseSettings.HeaderMaxByteCount)
	if err != nil {
		return nil, err
	}
	listValues := header.Values("List-Unsubscribe")
	postValues := header.Values("List-Unsubscribe-Post")
	if len(listValues) != 1 || len(postValues) != 1 || strings.TrimSpace(postValues[0]) != mailUnsubscribeOneClick {
		return nil, ErrMailUnsubscribeHeader
	}
	target, err := mailUnsubscribeTarget(listValues[0], fetcher)
	if err != nil {
		return nil, err
	}
	if !mailUnsubscribeCovered(ctx, original, passes) {
		return nil, ErrMailUnsubscribeSignature
	}
	host, converted := ApprovalUntrustedUrlHost(target.String())
	if host == "" || !converted {
		return nil, ErrMailUnsubscribeTarget
	}
	digest := sha256.New()
	if _, err := io.Copy(digest, io.NewSectionReader(content, 0, content.Size())); err != nil {
		return nil, err
	}
	return &mailUnsubscribePrepared{target: target, storedSha256: digest.Sum(nil), host: host}, nil
}

// Strict CRLF-terminated fields within the parser's byte limit.
func mailUnsubscribeHeader(original *io.SectionReader, maxBytes int) (textproto.MIMEHeader, error) {
	// the original's header section, strictly
	var read bytes.Buffer
	bounded := io.NewSectionReader(original, 0, int64(maxBytes))
	reader := bufio.NewReaderSize(io.TeeReader(bounded, &read), mailParseBufferByteCount)
	header, err := textproto.NewReader(reader).ReadMIMEHeader()
	if err != nil {
		return nil, ErrMailUnsubscribeHeader
	}
	fields := read.Bytes()[:read.Len()-reader.Buffered()]
	lines := bytes.Count(fields, []byte("\r\n"))
	if !bytes.HasSuffix(fields, []byte("\r\n\r\n")) || bytes.Count(fields, []byte("\n")) != lines || bytes.Count(fields, []byte("\r")) != lines {
		return nil, ErrMailUnsubscribeHeader
	}
	for name := range header {
		if strings.TrimRight(name, " \t") != name {
			return nil, ErrMailUnsubscribeHeader
		}
	}
	return header, nil
}

// One DKIM signature reception sealed as passing: its d= and s=.
type mailUnsubscribeSigner struct {
	domain   string
	selector string
}

// The clauses of the Authentication-Results field ingest wrote first in prefix (mail_ingest_headers.go), and the
// offset the next field starts at. Each clause follows ";\r\n\t", which no value ingest writes can hold, since each is
// one line. ok is false for a prefix that does not open with that field, or whose field holds no clause.
func mailSealedAuthClauses(prefix []byte) (clauses []string, next int, ok bool) {
	text := string(prefix)
	opening := mailUnsubscribeAuthResultsName + ": "
	if !strings.HasPrefix(text, opening) {
		return nil, 0, false
	}
	// the field runs to the first line break not followed by a continuation
	end := -1
	for offset := len(opening); offset < len(text); {
		index := strings.Index(text[offset:], "\r\n")
		if index < 0 {
			return nil, 0, false
		}
		next = offset + index + 2
		if next == len(text) || (text[next] != ' ' && text[next] != '\t') {
			end = next - 2
			break
		}
		offset = next
	}
	if end < 0 {
		return nil, 0, false
	}
	value := strings.TrimSuffix(text[len(opening):end], "\r\n\t(checks incomplete)")
	clauses = strings.Split(value, ";\r\n\t")
	if len(clauses) < 2 || (!isMailHostName(clauses[0]) && clauses[0] != mailUnknownAuthservId) {
		return nil, 0, false
	}
	return clauses[1:], next, true
}

// The signatures that passed at reception, from the clauses ingest sealed (mailSealedAuthClauses). A clause in any
// other shape, or a quoted d= or s=, gives none. ok is false where DMARC did not pass or no signature did.
func mailUnsubscribeSealedPasses(prefix []byte) ([]mailUnsubscribeSigner, bool) {
	clauses, _, ok := mailSealedAuthClauses(prefix)
	if !ok {
		return nil, false
	}
	passes := []mailUnsubscribeSigner{}
	dmarc := false
	for _, clause := range clauses {
		words := strings.Split(clause, " ")
		switch {
		case len(words) == 3 && words[0] == "dkim=pass":
			domain, domainOk := strings.CutPrefix(words[1], "header.d=")
			selector, selectorOk := strings.CutPrefix(words[2], "header.s=")
			if domainOk && selectorOk && isMailHostName(domain) && isMailHeaderToken(selector) {
				passes = append(passes, mailUnsubscribeSigner{domain: domain, selector: strings.ToLower(selector)})
			}
		case words[0] == "dmarc=pass":
			dmarc = true
		}
	}
	return passes, dmarc && 0 < len(passes)
}

// Whether a DKIM signature of original that passed at reception (passes) aligns with From under the relaxed rule, is
// the message's only signature with its d= and s=, and lists both list fields in its h= (the file header's signature
// row). Parses every DKIM-Signature field with no lookup, as reception's syntax pass does (mail_auth_dkim.go).
func mailUnsubscribeCovered(ctx context.Context, original *io.SectionReader, passes []mailUnsubscribeSigner) bool {
	return mailSignatureCovers(ctx, original, passes, true, true)
}

// Card verification needs only the aligned signer. A mail request also
// needs the signed List-Unsubscribe field. A POST needs both fields.
func mailSignatureCovers(ctx context.Context, original *io.SectionReader, passes []mailUnsubscribeSigner, requireList, requirePost bool) bool {
	settings := DefaultMailAuthSettings()
	view, err := NewMailHeaderView(original, original.Size(), settings.HeaderMaxByteCount)
	if err != nil || view.Cut || view.DkimFieldCount == 0 || settings.DkimFieldMaxCount < view.DkimFieldCount {
		return false
	}
	from, err := moxdns.ParseDomain(mailFromDomain(view.From))
	if err != nil {
		return false
	}
	noQueries := *settings
	noQueries.QueryMaxCount = 0
	noQueries.CheckTimeout = 0
	budget := NewMailAuthBudget(nil, &noQueries)
	defer budget.Close()
	stub := NewMailDnsStub(nil, nil, &noQueries)
	checker := NewMailAuthChecker(stub, nil, &noQueries)
	refusing := NewMailAuthResolver(stub, budget, MailAuthPriorityKeys)
	results, err := checker.verifiers.dkimVerify(ctx, checker.log, refusing, false, func(sig *dkim.Sig) error {
		return errMailDkimSyntaxPass
	}, view, true)
	if err != nil {
		return false
	}
	bySigner := map[mailUnsubscribeSigner][]*dkim.Sig{}
	for _, result := range results {
		if result.Sig == nil {
			continue
		}
		signer := mailUnsubscribeSigner{domain: result.Sig.Domain.ASCII, selector: strings.ToLower(result.Sig.Selector.ASCII)}
		bySigner[signer] = append(bySigner[signer], result.Sig)
	}
	for _, pass := range passes {
		sigs := bySigner[pass]
		if len(sigs) != 1 {
			// none, or two with the same d= and s=, whose h= lists are never combined
			continue
		}
		sig := sigs[0]
		if strings.EqualFold(sig.AlgorithmHash, "sha1") || !checker.aligned(ctx, sig.Domain, from, false) {
			continue
		}
		list, post := false, false
		for _, name := range sig.SignedHeaders {
			switch strings.ToLower(name) {
			case "list-unsubscribe":
				list = true
			case "list-unsubscribe-post":
				post = true
			}
		}
		if (!requireList || list) && (!requirePost || post) {
			return true
		}
	}
	return false
}

// Finds the single HTTPS URI among bracketed list entries and applies fetch's local URL, host and port checks.
func mailUnsubscribeTarget(list string, fetcher *FetchClient) (*url.URL, error) {
	var target *url.URL
	for {
		value, opens := strings.CutPrefix(strings.TrimLeft(list, " \t"), "<")
		rawUrl, rest, closes := strings.Cut(value, ">")
		scheme, _, hasScheme := strings.Cut(rawUrl, ":")
		if !opens || !closes || !hasScheme || strings.ContainsAny(rawUrl, " \t\r\n<") {
			return nil, ErrMailUnsubscribeTarget
		}
		switch strings.ToLower(scheme) {
		case "https":
			if target != nil {
				return nil, ErrMailUnsubscribeTarget
			}
			checked, err := fetcher.checkUrl(rawUrl)
			if err != nil {
				return nil, ErrMailUnsubscribeTarget
			}
			target = checked
		case "http":
			return nil, ErrMailUnsubscribeTarget
		default:
			if parsed, err := url.ParseRequestURI(rawUrl); err != nil || parsed.Scheme == "" {
				return nil, ErrMailUnsubscribeTarget
			}
		}
		rest = strings.TrimLeft(rest, " \t")
		if rest == "" {
			break
		}
		var more bool
		if list, more = strings.CutPrefix(rest, ","); !more {
			return nil, ErrMailUnsubscribeTarget
		}
	}
	if target == nil {
		return nil, ErrMailUnsubscribeTarget
	}
	if !EgressPortAllowed(fetchUrlPort(target), fetcher.settings) {
		return nil, errors.Join(ErrMailUnsubscribeTarget, sidecarEgressRefusal(SidecarEgressCodePortRefused, nil, "the unsubscribe port is outside the egress policy"))
	}
	host := target.Hostname()
	if address, err := netip.ParseAddr(host); err == nil {
		if err := (&EgressAddressCheck{}).Check(address); err != nil {
			return nil, errors.Join(ErrMailUnsubscribeTarget, err)
		}
	} else if _, ok := egressHostName(host, fetcher.settings); !ok || EgressPrivateName(host, []string{"localhost"}) {
		return nil, errors.Join(ErrMailUnsubscribeTarget, sidecarEgressRefusal(SidecarEgressCodeNameRefused, nil, "the unsubscribe host is not a public name"))
	}
	return target, nil
}

// Kind 30's action for the message in repoId at ref and what preparation found (the file header's action row).
func mailUnsubscribeAction(repoId Id, ref MailMessageRef, prepared *mailUnsubscribePrepared) (*StoredCanonicalAction, error) {
	binding := sha256.New()
	binding.Write([]byte(mailUnsubscribeBindingDomain))
	binding.Write([]byte{0})
	binding.Write(repoId.Bytes())
	binding.Write([]byte(ref.String()))
	binding.Write([]byte{0})
	binding.Write(prepared.storedSha256)
	return NewCanonicalAction(&protocol.CanonicalAction{
		Kind:       uint32(SidecarActionMailUnsubscribe),
		BodySha256: binding.Sum(nil),
		Host:       prepared.host,
		Url:        prepared.target.String(),
	})
}

// Notes one request on its way until the answer is called: the first try, once the person's approval spends, and each
// later one of the same approval.
func (self *MailClient) noteUnsubscribing() (ended func()) {
	self.unsubscribing.Update(func(noted MailUnsubscribing) MailUnsubscribing {
		return MailUnsubscribing{Running: noted.Running + 1, Started: noted.Started + 1}
	})
	return func() {
		self.unsubscribing.Update(func(noted MailUnsubscribing) MailUnsubscribing {
			noted.Running -= 1
			return noted
		})
	}
}

// Kind 30's effect for one call: the POST, once under its key.
type mailUnsubscribeEffect struct {
	entries *fetchMemoryEffectEntries
	post    func(ctx context.Context) (int, error)
	// for a request that the person's rule decided on, whether the rule still covers it; nil for any other
	rule func(ctx context.Context) error
	// whose message it leaves by, and what reads both again
	client *MailClient
	ref    MailMessageRef
	replan func(ctx context.Context) error
}

var (
	_ SidecarEffect               = (*mailUnsubscribeEffect)(nil)
	_ sidecarPersonRuleEffect     = (*mailUnsubscribeEffect)(nil)
	_ mailCompletionMessageEffect = (*mailUnsubscribeEffect)(nil)
)

// See sidecarPersonRuleEffect.
func (self *mailUnsubscribeEffect) personRule() func(ctx context.Context) error {
	return self.rule
}

// See mailCompletionMessageEffect.
func (self *mailUnsubscribeEffect) completes(ctx context.Context, client *MailClient, ref MailMessageRef, approved bool) error {
	if self.client != client || self.ref != ref {
		return ErrApprovalRefused
	}
	if !approved {
		return nil
	}
	return self.replan(ctx)
}

// See SidecarEffect and the file header's effect row.
func (self *mailUnsubscribeEffect) Run(ctx context.Context, effectKey []byte) ([]byte, error) {
	if 0 < len(effectKey) {
		effectRef, found, err := self.entries.Find(effectKey)
		if err != nil {
			return nil, err
		}
		if found {
			// the POST already went under this key: nothing is sent again
			return effectRef, nil
		}
	}
	testHookBarrier("mail.unsubscribe.effect.before", "")
	status, err := self.post(ctx)
	testHookBarrier("mail.unsubscribe.effect.after", "")
	if err != nil {
		if !mailUnsubscribeSent(err) {
			return nil, errors.Join(ErrSidecarEffectNotDone, err)
		}
		return nil, err
	}
	result := mailUnsubscribeAnswer(status)
	effectRef := []byte(result.State + ":" + strconv.Itoa(result.Status))
	if err := self.entries.Record(effectKey, effectRef); err != nil {
		return nil, err
	}
	return effectRef, nil
}

// The result a caller sees after this attempt, including deferred retries.
func mailUnsubscribeAnswer(status int) *MailUnsubscribeResult {
	result := &MailUnsubscribeResult{State: MailUnsubscribeStateRefused, Status: status}
	if 200 <= status && status < 300 {
		result.State = MailUnsubscribeStateSent
	} else if status < 200 || 500 <= status || status == 408 || status == 429 {
		result.State = MailUnsubscribeStateQueued
	}
	return result
}

// The result a recorded reference names, <state>:<status>; false for one that names none.
func mailUnsubscribeParseRef(effectRef []byte) (*MailUnsubscribeResult, bool) {
	state, statusText, ok := strings.Cut(string(effectRef), ":")
	if !ok || (state != MailUnsubscribeStateSent && state != MailUnsubscribeStateRefused && state != MailUnsubscribeStateQueued) {
		return nil, false
	}
	status, err := strconv.Atoi(statusText)
	if err != nil || status < 0 {
		return nil, false
	}
	return &MailUnsubscribeResult{State: state, Status: status}, true
}

// An interrupted request with an uncertain response, eligible only for its approved job's retry.
type mailUnsubscribeSentError struct {
	err error
}

// Says the request may have left, and the transport's error.
func (self *mailUnsubscribeSentError) Error() string {
	return "the unsubscribe request may have left: " + self.err.Error()
}

// The transport's error.
func (self *mailUnsubscribeSentError) Unwrap() error {
	return self.err
}

// Whether err came after the request may have left.
func mailUnsubscribeSent(err error) bool {
	var sent *mailUnsubscribeSentError
	return errors.As(err, &sent)
}

// The User-Agent an unsubscribe sends: ur-unsubscribe/<version>, a development build's version dev.
func mailUnsubscribeUserAgent(version string) string {
	if version == "" {
		version = fetchUserAgentDevelopmentVersion
	}
	return mailUnsubscribeUserAgentToken + "/" + version
}

// One POST of RFC 8058's fixed form to target through a session open opens (the file header's effect row): the
// list's status, or why it was not read. An error before the request left wraps nothing; one after it may have left
// is a *mailUnsubscribeSentError.
func (self *FetchClient) postUnsubscribe(ctx context.Context, target *url.URL, open FetchSessionOpener, settings *MailUnsubscribeSettings) (int, error) {
	if target == nil || target.Scheme != "https" || open == nil || settings == nil || settings.Timeout <= 0 || settings.ResponseMaxByteCount <= 0 {
		return 0, ErrMailUnsubscribeEgress
	}
	ctx, cancel := context.WithTimeout(ctx, settings.Timeout)
	defer cancel()
	session, err := open(ctx)
	if err != nil {
		return 0, err
	}
	defer session.Close()
	host := target.Hostname()
	port := fetchUrlPort(target)
	addrs, err := session.Resolve(ctx, host)
	if err != nil {
		return 0, err
	}
	body := &bytes.Buffer{}
	form := multipart.NewWriter(body)
	if err := form.WriteField(mailUnsubscribeFormField, mailUnsubscribeFormValue); err != nil {
		return 0, err
	}
	if err := form.Close(); err != nil {
		return 0, err
	}
	var dialLock sync.Mutex
	dialed := false
	transport := &http.Transport{
		Proxy: nil,
		DialContext: func(dialCtx context.Context, network string, address string) (net.Conn, error) {
			conn, err := session.DialPinned(dialCtx, host, port, addrs)
			if err == nil {
				dialLock.Lock()
				dialed = true
				dialLock.Unlock()
			}
			return conn, err
		},
		TLSClientConfig: &tls.Config{
			RootCAs:    self.rootCAs,
			MinVersion: tls.VersionTLS12,
			NextProtos: []string{"http/1.1"},
			// no client certificate, whatever the site asks
			GetClientCertificate: func(*tls.CertificateRequestInfo) (*tls.Certificate, error) {
				return &tls.Certificate{}, nil
			},
		},
		TLSNextProto:           map[string]func(string, *tls.Conn) http.RoundTripper{},
		DisableKeepAlives:      true,
		DisableCompression:     true,
		MaxResponseHeaderBytes: int64(self.settings.FetchHeaderMaxByteCount),
	}
	defer transport.CloseIdleConnections()
	request, err := http.NewRequestWithContext(ctx, http.MethodPost, target.String(), bytes.NewReader(body.Bytes()))
	if err != nil {
		return 0, ErrMailUnsubscribeTarget
	}
	// the fixed headers alone: no cookie, Authorization, Referer or Origin
	request.Header = http.Header{
		"User-Agent":   {mailUnsubscribeUserAgent(Version)},
		"Content-Type": {form.FormDataContentType()},
	}
	request.Close = true
	testHookBarrier("mail.unsubscribe.request.before", "")
	// a RoundTrip follows no redirect: a 3xx is the list's answer, which reads refused
	response, err := transport.RoundTrip(request)
	testHookBarrier("mail.unsubscribe.request.after", "")
	if err != nil {
		dialLock.Lock()
		left := dialed
		dialLock.Unlock()
		if !left {
			return 0, err
		}
		return 0, &mailUnsubscribeSentError{err: err}
	}
	defer response.Body.Close()
	// at most the bound read, then dropped: the answer is kept only as sent or refused
	io.Copy(io.Discard, io.LimitReader(response.Body, int64(settings.ResponseMaxByteCount)))
	return response.StatusCode, nil
}
