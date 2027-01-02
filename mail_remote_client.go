//go:build !ios_extension

// The paired device's half of remote mail (§15.4's paired mail; D-MAIL-22, D-MCP-41; STORAGE-814.md T60): each of
// MailClient's calls, on a remote place, made as POST /mail/v1/remote/<call> through the binding's caller.
//
//	read    the receiver's answer, kept in the sealed cache (mail_remote_cache.go) and read back from it, so a body
//	        streams through storage; while the receiver is away, the cache's copy, the place then saying offline;
//	        with neither, the caller's *EvsHolderOfflineError naming the receiver
//	act     flags, alias_create, alias_delete and send (and the apps' acts, beside their calls' own code: STORAGE-814.md
//	        T63): never cached, never queued. An alias act runs through this
//	        device's own gate as it does where the mail is local, its effect the remote call carrying the use's
//	        effect_key, and a restart's reconcile asks the receiver's mailcfg by lookup. A flags act is the person's
//	        own Confirm call, as it is locally. Each act that answers drops the cache's views of the mailbox
//	send    a send to members alone in a run that is not tainted goes at once, as it does locally. Any other, an
//	        internet recipient's or a tainted run's, passes this device's own gate as one mail_send action built as
//	        the local one is (mail_send_gate.go), nothing asked of the receiver before it passes but send_mode, and
//	        its effect is the route mailRemoteSendModeFor answers: send carrying the use's key, the receiver queueing
//	        it in its own outbox, or file_sent, this desktop then proving it (mail_remote_prover.go; QD-1683). A
//	        restart's reconcile asks the receiver's outbox and or/ by lookup. Where neither end proves it answers
//	        ErrMailRemoteSendInternet before anything leaves. A template's uses are filed on this device's
//	        gate and spent there, one by one, as every use of a send here is; the receiver's gate is asked nothing.
//	        Its files go to the receiver before the gate is asked (mail_remote_files.go).
//	        check_send and send_result ask the receiver, uncached, and so does taken_back, by which this gate lets a
//	        mail that the person took back go only after a new yes (record_gate_taken_back.go)
//	poll    WatchRemoteChanges asks the receiver's changes every MailRemoteSettings.PollInterval while the mail view
//	        is open, and once at each foreground (mail_host.go), dropping the cache's views when its revision moves
//	        and each kept message the receiver then says it erased or changed the flags of (settleMessages).
//	        A closed app is woken for the receiver's mail by the receiver's paired wake, and asks once on it
//	        (WakeRemote, mail_remote_wake.go)
//
// Nothing here logs an address, a subject or the receiver (I-13).

package sidecar

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/urnetwork/sidecar/protocol"
)

// One remote call's way: the client, its binding and the place it looked at.
type mailRemoteCall struct {
	client *MailClient
	remote MailRemoteBinding
	place  *MailPlace
	// the binding lists the receiver now, whatever the last call met
	listed bool
}

// The receiver's sidecar_id.
func (self *mailRemoteCall) receiverId() Id {
	return self.place.Receiver.SidecarId
}

// The offline error naming the receiver, dated from the client's first failure since its last answer.
func (self *mailRemoteCall) offline(cause error) error {
	if held, ok := EvsHolderOfflineOf(cause); ok {
		copied := *held
		copied.Since = self.client.remoteOfflineSince()
		if copied.HolderId == (Id{}) {
			copied.HolderId = self.receiverId()
		}
		if copied.Holder == "" {
			copied.Holder = self.place.Receiver.Name
		}
		return &copied
	}
	return &EvsHolderOfflineError{
		HolderId: self.receiverId(),
		Holder:   self.place.Receiver.Name,
		Since:    self.client.remoteOfflineSince(),
		Err:      cause,
	}
}

// One call to the receiver, its reply's body too within CallTimeout, or FileTimeout for a file either way, a login's end and
// the copy of what fills: its reply, or the caller's error with the client's online state noted.
func (self *mailRemoteCall) send(ctx context.Context, call string, request []byte) (*MailRemoteReply, error) {
	timeout := self.client.remoteSettings().CallTimeout
	if call == MailRemoteCallOpenFile || call == MailRemoteCallSendFile || call == MailRemoteCallLoginEnd || call == MailRemoteCallUnchecked ||
		call == MailRemoteCallFillCopy {
		timeout = self.client.remoteSettings().FileTimeout
	}
	ctx, cancel := context.WithTimeout(ctx, timeout)
	return self.sendWithin(ctx, cancel, nil, call, request)
}

// As send, for a reply whose body a slow line takes longer than CallTimeout to bring, a large attachment's: it bounds the
// wait for the answer and then each wait for more of the body, so the call ends that long after the receiver fell silent.
func (self *mailRemoteCall) sendLong(ctx context.Context, call string, request []byte) (*MailRemoteReply, error) {
	timeout := self.client.remoteSettings().CallTimeout
	ctx, end := context.WithCancel(ctx)
	// re-armed and stopped by the one that reads the body
	stop := self.client.clock.AfterFunc(timeout, end)
	cancel := func() {
		stop()
		end()
	}
	heard := func() {
		stop()
		stop = self.client.clock.AfterFunc(timeout, end)
	}
	return self.sendWithin(ctx, cancel, heard, call, request)
}

// See send: the call under ctx, which cancel ends. heard, nil for none, is told of each part of the body that came.
func (self *mailRemoteCall) sendWithin(ctx context.Context, cancel context.CancelFunc, heard func(), call string, request []byte) (*MailRemoteReply, error) {
	caller, err := self.remote.Caller(self.place)
	if err != nil {
		cancel()
		if _, offline := EvsHolderOfflineOf(err); offline {
			self.client.noteRemoteAnswer(false)
			return nil, self.offline(err)
		}
		return nil, err
	}
	reply, err := caller.Call(ctx, call, request)
	if err != nil {
		cancel()
		if _, offline := EvsHolderOfflineOf(err); offline {
			self.client.noteRemoteAnswer(false)
			return nil, self.offline(err)
		}
		if !errors.Is(err, context.Canceled) {
			// the receiver answered, even if with a refusal
			self.client.noteRemoteAnswer(true)
		}
		return nil, err
	}
	self.client.noteRemoteAnswer(true)
	if reply.Body == nil {
		cancel()
	} else {
		// the body streams under the call's context, which ends as the caller closes it
		if heard != nil {
			heard()
		}
		reply.Body = &mailRemoteCallBody{body: reply.Body, cancel: cancel, heard: heard}
	}
	return reply, nil
}

// A reply's body that ends its call's context once closed.
type mailRemoteCallBody struct {
	body   io.ReadCloser
	cancel context.CancelFunc
	// see mailRemoteCall.sendWithin
	heard func()
}

// See io.Reader.
func (self *mailRemoteCallBody) Read(p []byte) (int, error) {
	count, err := self.body.Read(p)
	if 0 < count && self.heard != nil {
		self.heard()
	}
	return count, err
}

// See io.Closer.
func (self *mailRemoteCallBody) Close() error {
	err := self.body.Close()
	self.cancel()
	return err
}

// A read: the receiver's answer kept and read back from the cache, else the cache's copy while the receiver is away,
// else the offline error. message names a message's read for the cache, "" for a view.
func (self *mailRemoteCall) read(ctx context.Context, call string, value any, message string) (*MailRemoteReply, error) {
	reply, _, err := self.readWithFreshness(ctx, call, value, message)
	return reply, err
}

// Reports whether this read obtained a live answer. A different call may already have
// restored the receiver's online status by the time a wake uses these counts.
func (self *mailRemoteCall) readWithFreshness(ctx context.Context, call string, value any, message string) (*MailRemoteReply, bool, error) {
	request, err := mailRemoteJson(value)
	if err != nil {
		return nil, false, err
	}
	cache := self.client.remoteCache()
	keptAs := mailRemoteKept{message: message}
	if cache != nil {
		keptAs.revision = cache.askedRevision()
	}
	reply, err := self.send(ctx, call, request)
	if err != nil {
		if _, offline := EvsHolderOfflineOf(err); offline && cache != nil {
			if cached, found := cache.Get(call, request); found {
				return cached, false, nil
			}
		}
		if message != "" && cache != nil && errors.Is(err, ErrMailViewEntryAbsent) {
			// erased at the receiver since this device read it: its text, its blocks and its pictures go here too
			cache.DropMessages([]string{message})
		}
		return nil, false, err
	}
	if cache == nil {
		return reply, true, nil
	}
	if message != "" {
		keptAs.state = mailRemoteReplyState(call, reply.Json)
	}
	kept, keepErr := cache.Put(call, request, keptAs, reply)
	reply.Close()
	if keepErr == nil {
		return kept, true, nil
	}
	// past the cache, or a store that failed: read it again, uncached
	reply, err = self.send(ctx, call, request)
	return reply, err == nil, err
}

// The offline error, where the binding does not list the receiver: an act then asks nothing, reserves no use of this
// device's gate and queues nothing (§15.4). nil while it is listed, even if the last call met it away. Nothing was
// dialed, so its cause is ErrEvsHolderOffline itself, which every leg has.
func (self *mailRemoteCall) awayError() error {
	if self.listed {
		return nil
	}
	return self.offline(ErrEvsHolderOffline)
}

// An act: the receiver's answer, never cached; the cache's views of the mailbox dropped once it answers.
func (self *mailRemoteCall) act(ctx context.Context, call string, value any) (*MailRemoteReply, error) {
	if err := self.awayError(); err != nil {
		return nil, err
	}
	request, err := mailRemoteJson(value)
	if err != nil {
		return nil, err
	}
	reply, err := self.send(ctx, call, request)
	if cache := self.client.remoteCache(); cache != nil {
		if _, offline := EvsHolderOfflineOf(err); !offline {
			cache.DropViews()
		}
	}
	return reply, err
}

// The reply's JSON into value, its body closed.
func mailRemoteReplyInto(reply *MailRemoteReply, value any) error {
	defer reply.Close()
	return mailRemoteUnjsonReply(reply.Json, value)
}

// One page of the receiver's mail (MailClient.List).
func (self *mailRemoteCall) list(ctx context.Context, call string, address string, args *MailListArgs) (*MailListPage, error) {
	reply, err := self.read(ctx, call, mailRemoteListRequestOf(address, args), "")
	if err != nil {
		return nil, err
	}
	wire := &mailRemoteListPage{}
	if err := mailRemoteReplyInto(reply, wire); err != nil {
		return nil, err
	}
	return wire.page()
}

// One message (MailClient.Read): its text read from the body, at most the client's ReadMaxByteCount.
func (self *mailRemoteCall) readMessage(ctx context.Context, args *MailReadArgs) (*MailReadResult, error) {
	ref := MailMessageRefText(args.Month, args.Id)
	reply, err := self.read(ctx, MailRemoteCallRead, &mailRemoteMessageRequest{Month: args.Month, Id: args.Id}, ref)
	if err != nil {
		return nil, err
	}
	defer reply.Close()
	wire := &mailRemoteReadResult{}
	if err := mailRemoteUnjsonReply(reply.Json, wire); err != nil {
		return nil, err
	}
	text, err := mailRemoteBodyText(reply, self.client.settings.ReadMaxByteCount)
	if err != nil {
		return nil, err
	}
	return wire.result(text)
}

// The receiver this device is paired with did not answer.
var errMailReceiverAway = errors.New("mail: the receiver this device is paired with does not answer")

// The repo of one message as the receiver holds it now (MailClient.messageRepo): asked of the receiver alone, since a copy
// this device kept may be of a message erased since, and its text left unread.
func (self *mailRemoteCall) messageRepo(ctx context.Context, month MailYearMonth, id Id) (Id, error) {
	request, err := mailRemoteJson(&mailRemoteMessageRequest{Month: month, Id: id})
	if err != nil {
		return Id{}, err
	}
	reply, err := self.send(ctx, MailRemoteCallRead, request)
	if err != nil {
		if _, offline := EvsHolderOfflineOf(err); offline {
			return Id{}, fmt.Errorf("%w: %w", errMailReceiverAway, err)
		}
		return Id{}, err
	}
	wire := &mailRemoteReadResult{}
	if err := mailRemoteReplyInto(reply, wire); err != nil {
		return Id{}, err
	}
	return wire.RepoId, nil
}

// A reply's body as text, at most maxByteCount bytes; ErrMailStoreTooLarge past it.
func mailRemoteBodyText(reply *MailRemoteReply, maxByteCount int) (string, error) {
	if reply.Body == nil {
		return "", nil
	}
	builder := strings.Builder{}
	copied, err := io.Copy(&builder, io.LimitReader(reply.Body, int64(maxByteCount)+1))
	if err != nil {
		return "", err
	}
	if int64(maxByteCount) < copied {
		return "", ErrMailStoreTooLarge
	}
	return builder.String(), nil
}

// The month and id as a list names a message, <yyyymm>/<id>: the cache's word for a message's reads.
func MailMessageRefText(month MailYearMonth, messageId Id) string {
	return month.String() + "/" + messageId.String()
}

// The receiver's mailcfg addresses (MailClient.Aliases).
func (self *mailRemoteCall) aliases(ctx context.Context) ([]*MailAddressLookup, error) {
	reply, err := self.read(ctx, MailRemoteCallAliases, struct{}{}, "")
	if err != nil {
		return nil, err
	}
	lookups := []*MailAddressLookup{}
	if err := mailRemoteReplyInto(reply, &lookups); err != nil {
		return nil, err
	}
	return lookups, nil
}

// The network's mail status as the receiver reads it (MailClient.Status), with this device's own receiver and sender:
// neither runs here, the mail being on the receiver.
func (self *mailRemoteCall) status(ctx context.Context) (*MailClientStatus, error) {
	reply, err := self.read(ctx, MailRemoteCallStatus, struct{}{}, "")
	if err != nil {
		return nil, err
	}
	status := &MailClientStatus{}
	if err := mailRemoteReplyInto(reply, status); err != nil {
		return nil, err
	}
	status.Receiver = MailClientReceiverStatus{NotReceiver: true, Problem: "the mail is on the receiver this device is paired with, read through it"}
	status.Sender = MailClientSenderStatus{Problem: "this device sends through the receiver it is paired with"}
	// what is left there is the receiver's to start again
	status.Unfinished = nil
	return status, nil
}

// The receiver's revision now (changes): never cached, since a poll asks what moved.
func (self *mailRemoteCall) changes(ctx context.Context) (uint64, error) {
	request, err := mailRemoteJson(struct{}{})
	if err != nil {
		return 0, err
	}
	reply, err := self.send(ctx, MailRemoteCallChanges, request)
	if err != nil {
		return 0, err
	}
	wire := &mailRemoteChangesResult{}
	if err := mailRemoteReplyInto(reply, wire); err != nil {
		return 0, err
	}
	return wire.Revision, nil
}

// Has the receiver compare the message reads cache does not know to stand at revision, and drops each whose message was
// erased or whose flags changed: a kept read outlives the page that would show the change, and is searched while the
// receiver is away (searchKept). What the receiver did not get to answer is asked again at the next ask. One that does
// not know the call, on an earlier build, can say nothing of them, so they go.
func (self *mailRemoteCall) settleMessages(ctx context.Context, cache *MailRemoteCache, revision uint64) {
	asks := slices.Collect(slices.Chunk(cache.unsettledMessages(revision), self.client.remoteSettings().KeptCheckMessageCount))
	for 0 < len(asks) {
		reads := asks[0]
		asks = asks[1:]
		kept := &mailRemoteKeptRequest{Messages: []*mailRemoteKeptMessage{}}
		messages := []string{}
		for _, read := range reads {
			kept.Messages = append(kept.Messages, &mailRemoteKeptMessage{Message: read.message, State: read.state})
			messages = append(messages, read.message)
		}
		request, err := mailRemoteJson(kept)
		if err != nil {
			return
		}
		result := &mailRemoteKeptResult{}
		reply, err := self.send(ctx, MailRemoteCallKept, request)
		if err == nil {
			err = mailRemoteReplyInto(reply, result)
		}
		if errors.Is(err, ErrMailClientInvalid) {
			result.Gone, err = messages, nil
		}
		if _, offline := EvsHolderOfflineOf(err); offline || ctx.Err() != nil {
			return
		}
		if err != nil {
			// a month the receiver cannot read holds up its own messages alone: those of several are asked again by month
			asks = append(mailRemoteUnsettledMonths(reads), asks...)
			continue
		}
		cache.settleMessages(reads, result.Gone, result.Revision)
	}
}

// reads, which are in their messages' order, a month at a time; nil where they are of one month.
func mailRemoteUnsettledMonths(reads []*mailRemoteUnsettled) [][]*mailRemoteUnsettled {
	months, of := [][]*mailRemoteUnsettled{}, ""
	for _, read := range reads {
		month, _, _ := strings.Cut(read.message, "/")
		if len(months) == 0 || month != of {
			months, of = append(months, nil), month
		}
		months[len(months)-1] = append(months[len(months)-1], read)
	}
	if len(months) < 2 {
		return nil
	}
	return months
}

// A send through the receiver (MailClient.Send): see the file header's send row.
func (self *mailRemoteCall) sendMail(ctx context.Context, args *MailSendArgs) (*MailSendResult, error) {
	if args == nil {
		return nil, fmt.Errorf("%w: no message", ErrMailSendInvalid)
	}
	binding, _, err := self.client.bound()
	if err != nil {
		return nil, err
	}
	if binding.Network == nil {
		return nil, ErrMailUnbound
	}
	row := binding.Network()
	outside := false
	for _, list := range [][]string{args.To, args.Cc, args.Bcc} {
		for _, address := range list {
			if _, own := mailSendOwnRecipient(row, address); !own {
				outside = true
			}
		}
	}
	if 1 < args.Uses && args.Action.RunId == nil {
		// as here (MailClient.Send): a template with no run would serve every send that names none
		return nil, fmt.Errorf("%w: uses asked by no run", ErrMailSendInvalid)
	}
	agent := args.ConnectedHarness || args.agentAsksEach
	if !agent {
		if err := self.client.checkDraftFiles(args); err != nil {
			return nil, err
		}
	}
	tainted := args.Action.RunId != nil && binding.RunTainted != nil && binding.RunTainted(*args.Action.RunId)
	if err := self.awayError(); err != nil {
		return nil, err
	}
	// the files go first: nothing is asked of the gate for a message whose files don't get there
	if !agent {
		if err := self.sendFiles(ctx, args.DraftId, args.Files); err != nil {
			return nil, err
		}
	}
	args = mailSendCopyArgs(args)
	request := mailRemoteSendRequestOf(args)
	if !outside && !tainted && !args.ConnectedHarness && !args.agentAsksEach {
		// to members alone, untainted: W, at once, as it is locally (§15.10's step 1)
		answer, err := self.act(ctx, MailRemoteCallSend, request)
		if err != nil {
			return nil, err
		}
		wire := &mailRemoteSendResult{}
		if err := mailRemoteReplyInto(answer, wire); err != nil {
			return nil, err
		}
		return wire.result(), nil
	}
	effect := &mailRemoteSendEffect{call: self, name: MailRemoteCallSend, request: request}
	if outside {
		mode, err := self.sendMode(ctx)
		if err != nil {
			return nil, err
		}
		if mode == MailRemoteSendPairedProves {
			// this desktop proves it, the receiver filing its copies (mail_remote_prover.go)
			if mailRemoteProveFor == nil {
				return nil, ErrMailRemoteSendInternet
			}
			prove, err := mailRemoteProveFor(self.client)
			if err != nil {
				return nil, err
			}
			effect.name, effect.prove = MailRemoteCallFileSent, prove
		}
	}
	return self.gatedSend(ctx, binding, row, args, effect)
}

// The route the receiver answers for an internet send from this device (mailRemoteSendModeFor), asked as it stands,
// never cached: ErrMailRemoteSendInternet where neither end proves.
func (self *mailRemoteCall) sendMode(ctx context.Context) (MailRemoteSendMode, error) {
	request, err := mailRemoteJson(&mailRemoteSendModeRequest{Proves: self.client.remoteProves()})
	if err != nil {
		return "", err
	}
	reply, err := self.send(ctx, MailRemoteCallSendMode, request)
	if err != nil {
		return "", err
	}
	wire := &mailRemoteSendModeResult{}
	if err := mailRemoteReplyInto(reply, wire); err != nil {
		return "", err
	}
	switch wire.Mode {
	case MailRemoteSendReceiverOutbox, MailRemoteSendPairedProves:
		return wire.Mode, nil
	}
	return "", fmt.Errorf("%w: an unknown send mode", ErrMailRemoteRefused)
}

// An outward send's run through this device's gate as one mail_send action (mail_send_gate.go's action row), built
// over args as the local one is, its effect the remote call: the delivery's answer once the gate passes it, the
// recorded send's id where the use was done before, *ApprovalPendingError while a decision is awaited.
func (self *mailRemoteCall) gatedSend(ctx context.Context, binding *MailBinding, row NetworkLabelRow, args *MailSendArgs, effect *mailRemoteSendEffect) (*MailSendResult, error) {
	if binding.Gate == nil {
		return nil, ErrSidecarGateDenied
	}
	settings := self.client.sendSettings()
	recipients, err := mailSendAddressList(row, settings, args.To, args.Cc, args.Bcc)
	if err != nil {
		return nil, err
	}
	from, err := ParseMailRecipient(row.Root, args.From)
	fromDomain := from.Domain()
	if err != nil {
		if from, fromDomain, err = mailVerifiedCustomFrom(ctx, binding.Api, row, args.From); err != nil {
			return nil, err
		}
	}
	if !from.Zone.OfNetwork(row) {
		return nil, ErrMailSendFromRefused
	}
	plan := &mailSendPlan{binding: binding, row: row, fromAddress: from.LocalPart + "@" + fromDomain, recipients: recipients}
	effect.recipients, effect.outside = plan.recipients, plan.outsideRecipients()
	if args.ConnectedHarness || args.agentAsksEach {
		ask, err := self.client.prepareAgentMail(ctx, plan, args, false)
		if err != nil {
			return nil, err
		}
		effect.agentSend = args.agentSend
		if !ask {
			if !args.agentSend.stands(ctx, self.client, plan, args) {
				return nil, ErrSidecarGateDenied
			}
			if _, err := effect.Run(ctx, nil); err != nil {
				return nil, err
			}
			return effect.answer(), nil
		}
	}
	stored, err := mailSendAction(args, plan, settings)
	if err != nil {
		return nil, err
	}
	self.client.registerRemoteLookups(binding.Gate)
	action := &SidecarAction{
		Kind:      SidecarActionMail,
		Canonical: stored.Bytes,
		Risk:      CanonicalActionRisk(stored, SidecarRiskNormal, args.Action.Risk),
		RunId:     args.Action.RunId,
		AgentId:   args.Action.AgentId,
		Summary:   args.Action.Summary,
		Effect:    effect,
		earlier:   args.Action.earlier,
		mayAsk:    mailSendMayAsk(binding, plan),
		// as gatedSend's
		asksPerson: 0 < args.AgainMillis && !personStartsKind(ctx, SidecarActionMail),
	}
	if args.agentSend != nil {
		action.SessionYes = args.agentSend
		action.asksPerson = true
	}
	if 1 < args.Uses {
		template, err := NewMailTemplateAction(plan.fromAddress, plan.recipients)
		if err != nil {
			return nil, err
		}
		action.Template, action.Uses = template.Bytes, args.Uses
	}
	if err := binding.Gate.Authorize(ctx, action, args.Action.Decision); errors.Is(err, errMailSendStanding) {
		return mailSendUnaskedResult(plan, MailSendInternetRefused, err), nil
	} else if err != nil {
		return nil, err
	}
	outcome := action.Outcome
	switch {
	case outcome == nil:
		return nil, fmt.Errorf("%w: the gate answered no outcome", ErrMailSendUncertain)
	case outcome.State == ApprovalOutcomeDone:
		if result := effect.answer(); result != nil {
			return result, nil
		}
		// a use done before: the receiver's record names the send, which send_result reads. A send that reached nobody
		// names none (the effect's Run), and is never told as sent
		sendId, err := IdFromBytes(outcome.EffectRef)
		if err != nil || sendId == (Id{}) {
			return nil, fmt.Errorf("%w: the recorded outcome names no send", ErrMailSendUncertain)
		}
		sentBefore, _ := outcome.DoneBefore()
		return &MailSendResult{SendId: sendId, SentBefore: sentBefore, replayed: true}, nil
	case outcome.State == ApprovalOutcomeNotDone:
		if outcome.Err != nil {
			return nil, outcome.Err
		}
		return nil, ErrSidecarEffectNotDone
	case outcome.Err != nil:
		return nil, fmt.Errorf("%w: %w", ErrMailSendUncertain, outcome.Err)
	}
	return nil, ErrMailSendUncertain
}

// The prove step of a file_sent effect: takes the reply, its body the message, once the receiver filed it, and closes
// the reply (mail_remote_prover.go).
type mailRemoteProve func(receiverId Id, effectKey []byte, notAfter time.Time, reply *MailRemoteReply, wire *mailRemoteSendResult) error

// An outward send's effect on this device's gate: the remote call carrying the use's key and the approval's not_after,
// send or file_sent, its answer kept for gatedSend; for file_sent, prove proves the reply's message. Safe for
// concurrent use.
type mailRemoteSendEffect struct {
	agentSend *mailAgentSend
	call      *mailRemoteCall
	name      string
	request   *mailRemoteSendRequest
	// The approved recipients, and those of them outside the network, in envelope order.
	recipients []string
	outside    []string
	// file_sent's, nil for send
	prove mailRemoteProve

	stateLock sync.Mutex
	result    *MailSendResult
}

// See SidecarEffect. A refusal the receiver gives before it acts answers ErrSidecarEffectNotDone, wrapped; the receiver
// away, or an answer this device cannot read, leaves the use uncertain, and a retry under the same key sends nothing
// twice, the receiver's record found first (mail_send.go's priorSend).
func (self *mailRemoteSendEffect) Run(ctx context.Context, effectKey []byte) ([]byte, error) {
	if len(effectKey) == 0 {
		// a standing grant's use, which keeps no key of the gate's: a fresh one names the send's entry
		effectKey = mailSendStandingEffectKey()
	}
	if self.agentSend != nil {
		if err := self.agentSend.check(ctx, self.call.client, false); err != nil {
			return nil, fmt.Errorf("%w: %w", ErrSidecarEffectNotDone, err)
		}
	}
	notAfter := mailSendApprovalNotAfter(ctx)
	request := *self.request
	request.EffectKey = effectKey
	if !notAfter.IsZero() {
		request.ApprovalNotAfterMillis = notAfter.UnixMilli()
	}
	if err := self.call.sendFiles(ctx, request.DraftId, request.Files); err != nil {
		// an approval can take days, and the receiver keeps no files that long: nothing went
		return nil, fmt.Errorf("%w: %w", ErrSidecarEffectNotDone, err)
	}
	reply, err := self.call.act(ctx, self.name, &request)
	if err != nil {
		if mailRemoteSendNotDone(err) {
			return nil, fmt.Errorf("%w: %w", ErrSidecarEffectNotDone, err)
		}
		return nil, err
	}
	wire := &mailRemoteSendResult{}
	if err := mailRemoteUnjsonReply(reply.Json, wire); err != nil {
		reply.Close()
		return nil, err
	}
	if self.prove != nil {
		if wire.Filed && (wire.SendId == (Id{}) || !bytes.Equal(wire.EffectKey, effectKey) ||
			len(wire.Internet) == 0 || !slices.Equal(wire.Internet, self.outside) || reply.Body == nil) {
			reply.Close()
			return nil, fmt.Errorf("%w: the filing does not match the approved send", ErrMailSendUncertain)
		}
		if err := self.prove(self.call.receiverId(), effectKey, notAfter, reply, wire); err != nil {
			return nil, err
		}
	} else {
		reply.Close()
	}
	result := wire.result()
	func() {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		self.result = result
	}()
	if result.SendId != (Id{}) && (len(result.EffectKey) != 0 || len(result.Delivered()) != 0) {
		if self.agentSend != nil {
			self.agentSend.done(ctx, self.call.client)
		}
		return result.SendId.Bytes(), nil
	}
	return nil, nil
}

// What the effect's run answered, nil where it did not run.
func (self *mailRemoteSendEffect) answer() *MailSendResult {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	return self.result
}

// Whether err is a refusal the receiver gives before it keeps, deposits or queues anything, so the use did nothing.
func mailRemoteSendNotDone(err error) bool {
	if _, offline := EvsHolderOfflineOf(err); offline {
		return false
	}
	return errors.Is(err, ErrMailClientInvalid) || errors.Is(err, ErrMailConfigNoGrant) || errors.Is(err, ErrMailOnReceiver) ||
		errors.Is(err, ErrMailUnbound) || errors.Is(err, ErrMailRemoteSendModeChanged) || errors.Is(err, ErrMailRemoteSendInternet) ||
		errors.Is(err, ErrMailDraftFileAbsent)
}

// The receiver's check of the message Send would make of args (MailClient.CheckSend), asked uncached.
func (self *mailRemoteCall) checkSend(ctx context.Context, args *MailSendArgs) (*SmtpSendCheck, error) {
	if args == nil {
		return nil, fmt.Errorf("%w: no message", ErrMailSendInvalid)
	}
	// the files count by their sizes, so none has to be there
	request, err := mailRemoteJson(mailRemoteSendRequestOf(args))
	if err != nil {
		return nil, err
	}
	reply, err := self.send(ctx, MailRemoteCallCheckSend, request)
	if err != nil {
		return nil, err
	}
	check := &SmtpSendCheck{}
	if err := mailRemoteReplyInto(reply, check); err != nil {
		return nil, err
	}
	return check, nil
}

// Whether the person took back the very mail that request sends, and when, the zero time where that isn't known: asked
// uncached, since the receiver has the sends and their copies.
func (self *mailRemoteCall) sendTakenBack(ctx context.Context, request *mailRemoteSendRequest) (bool, time.Time, error) {
	asked := *request
	asked.EffectKey, asked.ApprovalNotAfterMillis = nil, 0
	data, err := mailRemoteJson(&asked)
	if err != nil {
		return false, time.Time{}, err
	}
	reply, err := self.send(ctx, MailRemoteCallTakenBack, data)
	if err != nil {
		return false, time.Time{}, err
	}
	wire := &mailRemoteTakenBackResult{}
	if err := mailRemoteReplyInto(reply, wire); err != nil {
		return false, time.Time{}, err
	}
	at := time.Time{}
	if 0 < wire.Millis {
		at = time.UnixMilli(wire.Millis)
	}
	return wire.TakenBack, at, nil
}

// The receiver's outcomes of the send sendId names (MailClient.SendResult), asked uncached.
func (self *mailRemoteCall) sendResult(ctx context.Context, sendId Id) (*SmtpSendResult, error) {
	return self.sendResultCall(ctx, MailRemoteCallSendResult, sendId)
}

// Takes the send back at the receiver, whose outbox holds it (MailClient.CancelSend). An act: never kept or queued.
func (self *mailRemoteCall) cancelSend(ctx context.Context, sendId Id) (*SmtpSendResult, error) {
	return self.sendResultCall(ctx, MailRemoteCallCancelSend, sendId)
}

// One call that names a send and answers its outcomes.
func (self *mailRemoteCall) sendResultCall(ctx context.Context, call string, sendId Id) (*SmtpSendResult, error) {
	if sendId == (Id{}) {
		return nil, fmt.Errorf("%w: no send_id", ErrMailSendInvalid)
	}
	request, err := mailRemoteJson(&mailRemoteSendResultRequest{SendId: sendId})
	if err != nil {
		return nil, err
	}
	reply, err := self.send(ctx, call, request)
	if err != nil {
		return nil, err
	}
	result := &SmtpSendResult{}
	if err := mailRemoteReplyInto(reply, result); err != nil {
		return nil, err
	}
	return result, nil
}

// What a paired desktop proves its own sends with (paired_proves; mail_remote_prover.go): an SmtpSender over the
// receiver's filing, as the Sidecar composes one on a host with a prover, or a test's.
type MailRemoteSender interface {
	// One attempt at every domain of message not yet ended, its outcomes filed through the filing it was made over.
	Send(ctx context.Context, message *SmtpOutboundMessage) (*SmtpSendResult, error)
	// Ends its sends.
	Close()
}

// A proved send's filing at the receiver (outcomes, file_outcomes, file_dsn), which the sender's or/ and DSN writes go
// through: the SmtpMailbox methods a direct send reaches.
type MailRemoteFiling interface {
	ReadOutcomes(ctx context.Context, effectKey []byte) ([]*SmtpDomainOutcome, error)
	WriteOutcomes(ctx context.Context, effectKey []byte, outcomes []*SmtpDomainOutcome) error
	DepositDsn(ctx context.Context, effectKey []byte, dsn []byte) error
}

// The proving of a paired send on the legs that prove (mail_remote_prover.go): the prove step of file_sent's effect
// on this client, an error where this device proves nothing. Nil on the page Worker's leg.
var mailRemoteProveFor func(client *MailClient) (mailRemoteProve, error)

// Whether this device can prove its own sends: its binding names a remote sender, or its host composes one
// (mail_remote_prover.go). Nil on the page Worker's leg.
var mailRemoteProvesFor func(client *MailClient) bool

// Whether this device proves its own sends, a desktop, the input mailRemoteSendModeFor reads of the paired device. A
// phone leaves its own to the receiver's outbox: no restart takes a proved send up again (mail_remote_prover.go), and a
// phone's app may end at any time.
func (self *MailClient) remoteProves() bool {
	return !self.Profile().ForegroundOnly() && mailRemoteProveFor != nil && mailRemoteProvesFor != nil && mailRemoteProvesFor(self)
}

// An alias act's effect on this device's gate: the remote call carrying the use's effect key, whose answer is the
// receiver's effect reference.
type mailRemoteAliasEffect struct {
	call    *mailRemoteCall
	name    string
	request func(effectKey []byte) any
	// a create's: nil while the address that the use of effectKey made stands at the receiver (madeAlias)
	made func(ctx context.Context, effectKey []byte) error
	// the receiver's answer to a create, kept for the caller
	created *MailAddressLookup
}

// See SidecarEffect. A refusal that proves nothing happened answers ErrSidecarEffectNotDone, wrapped; the receiver
// away leaves the use uncertain, and a retry under the same key creates nothing twice.
func (self *mailRemoteAliasEffect) Run(ctx context.Context, effectKey []byte) ([]byte, error) {
	if len(effectKey) == 0 {
		// a standing grant's use, which keeps no key of the gate's: the receiver takes no act without one
		effectKey = mailSendStandingEffectKey()
	}
	reply, err := self.call.act(ctx, self.name, self.request(effectKey))
	if err != nil {
		// a group address's removal that the receiver refused as group_changed removed nothing (deleteAddress checks
		// the group before its gate and answers it only for a write that failed)
		if errors.Is(err, ErrMailClientInvalid) || errors.Is(err, ErrMailConfigAddressTaken) || errors.Is(err, ErrMailConfigAddressAbsent) ||
			errors.Is(err, ErrMailConfigNoGrant) || errors.Is(err, ErrMailOnReceiver) || errors.Is(err, ErrMailConfigGroupChanged) {
			return nil, fmt.Errorf("%w: %w", ErrSidecarEffectNotDone, err)
		}
		return nil, err
	}
	wire := &mailRemoteAliasResult{}
	if err := mailRemoteReplyInto(reply, wire); err != nil {
		return nil, err
	}
	self.created = wire.Lookup
	return wire.EffectRef, nil
}

var _ SidecarEffectStanding = (*mailRemoteAliasEffect)(nil)

// See SidecarEffectStanding: the address a create made stands at the receiver. A removal names the version it removes,
// which never stands again, so its use always answers.
func (self *mailRemoteAliasEffect) Stands(ctx context.Context, effectKey []byte, effectRef []byte) (bool, error) {
	if self.made == nil {
		return true, nil
	}
	err := self.made(ctx, effectKey)
	if errors.Is(err, ErrMailConfigNotMade) {
		return false, nil
	}
	return err == nil, err
}

// Runs an alias act through this device's gate, its effect the remote call (the file header's act row), and
// registers the remote lookups of its kinds on the gate first, since the gate refuses a kind with none.
func (self *mailRemoteCall) aliasAct(ctx context.Context, canonical *protocol.CanonicalAction, args *MailConfigActionArgs, effect SidecarEffect) error {
	_, err := self.gatedAct(ctx, canonical, args, effect)
	return err
}

// aliasAct's run, answering the done outcome, whose effect reference a burner's creation reads its label from
// (mail_burner.go).
func (self *mailRemoteCall) gatedAct(ctx context.Context, canonical *protocol.CanonicalAction, args *MailConfigActionArgs, effect SidecarEffect) (*SidecarOutcome, error) {
	if err := self.awayError(); err != nil {
		return nil, err
	}
	binding, _, err := self.client.bound()
	if err != nil {
		return nil, err
	}
	if binding.Gate == nil {
		return nil, ErrMailConfigNoGate
	}
	self.client.registerRemoteLookups(binding.Gate)
	stored, err := NewCanonicalAction(canonical)
	if err != nil {
		return nil, fmt.Errorf("%w: %w", ErrMailConfigInvalid, err)
	}
	action := &SidecarAction{
		Kind:      SidecarActionKind(canonical.GetKind()),
		Canonical: stored.Bytes,
		Risk:      CanonicalActionRisk(stored, SidecarRiskNormal, args.Risk),
		RunId:     args.RunId,
		AgentId:   args.AgentId,
		Summary:   args.Summary,
		Effect:    effect,
	}
	if err := binding.Gate.Authorize(ctx, action, args.Decision); err != nil {
		return nil, err
	}
	outcome := action.Outcome
	switch {
	case outcome == nil:
		return nil, fmt.Errorf("%w: the gate answered no outcome", ErrMailConfigUncertain)
	case outcome.State == ApprovalOutcomeDone:
		return outcome, nil
	case outcome.State == ApprovalOutcomeNotDone:
		if outcome.Err != nil {
			return nil, outcome.Err
		}
		return nil, ErrSidecarEffectNotDone
	case outcome.Err != nil:
		return nil, fmt.Errorf("%w: %w", ErrMailConfigUncertain, outcome.Err)
	}
	return nil, ErrMailConfigUncertain
}

// An alias's creation through the receiver (MailClient.CreateAlias).
func (self *mailRemoteCall) createAlias(ctx context.Context, args *MailAliasCreateArgs) (*MailAddressLookup, error) {
	if args == nil {
		return nil, fmt.Errorf("%w: no alias", ErrMailClientInvalid)
	}
	if err := ValidateNewMailLocalPart(args.LocalPart); err != nil {
		return nil, err
	}
	canonical := &protocol.CanonicalAction{Kind: uint32(SidecarActionAliasCreate), Alias: args.LocalPart, AliasGroup: args.Group}
	effect := &mailRemoteAliasEffect{call: self, name: MailRemoteCallAliasCreate, request: func(effectKey []byte) any {
		return &mailRemoteAliasCreateRequest{LocalPart: args.LocalPart, Group: args.Group, Agent: args.Agent, EffectKey: effectKey}
	}, made: func(ctx context.Context, effectKey []byte) error {
		return self.madeAlias(ctx, canonical, effectKey)
	}}
	outcome, err := self.gatedAct(ctx, canonical, &args.Action, effect)
	if err != nil {
		return nil, err
	}
	created := effect.created
	if created == nil {
		// a recorded outcome, its effect not run again: the receiver says whether what the use made still stands
		if err := self.madeAlias(ctx, canonical, outcome.effectKey); err != nil {
			return nil, err
		}
		lookups, err := self.aliases(ctx)
		if err != nil {
			return nil, err
		}
		at := slices.IndexFunc(lookups, func(lookup *MailAddressLookup) bool { return strings.HasPrefix(lookup.Address, args.LocalPart+"@") })
		if at < 0 {
			return nil, ErrMailConfigUncertain
		}
		created = lookups[at]
	}
	if args.Agent {
		return mailAgentAddressOf(created)
	}
	return created, nil
}

// Whether the address a recorded use of canonical made still stands at the receiver: ErrMailConfigNotMade where it
// doesn't, or where the use made a burner, and ErrMailConfigUncertain where no key names the use to ask by.
func (self *mailRemoteCall) madeAlias(ctx context.Context, canonical *protocol.CanonicalAction, effectKey []byte) error {
	if len(effectKey) == 0 {
		return ErrMailConfigUncertain
	}
	stored, err := NewCanonicalAction(canonical)
	if err != nil {
		return fmt.Errorf("%w: %w", ErrMailConfigInvalid, err)
	}
	made, err := self.lookup(ctx, SidecarActionAliasCreate, stored.Bytes, effectKey)
	if err != nil {
		return err
	}
	if made == nil || made.State != ApprovalOutcomeDone {
		return ErrMailConfigNotMade
	}
	if _, label, ok := parseMailConfigEffectRef(made.EffectRef); !ok || label != "" {
		return ErrMailConfigNotMade
	}
	return nil
}

// An alias's deletion through the receiver (MailClient.DeleteAlias). The receiver's mailcfg holds the record, so it is
// read first (alias_record, fresh and never cached, with deleteAddress's refusals): this device's gate then approves
// removing that version, its action naming the receiver's mailcfg repo, the record's path, its alias and its head as a
// local removal's does, and the receiver removes the record only at that head (its act gate), nothing once it moved.
// While the receiver is away nothing is read or reserved.
func (self *mailRemoteCall) deleteAlias(ctx context.Context, localPart string, action MailConfigActionArgs) error {
	return self.deleteAddress(ctx, localPart, nil, action)
}

// A group address's deletion through the receiver (MailClient.DeleteGroupAddress): deleteAlias's, alias_record and
// alias_delete each carrying the group repo this device selected, so the receiver reads, and removes, the record only
// while it still delivers to that group (ErrMailConfigGroupChanged otherwise, nothing reserved before the read).
func (self *mailRemoteCall) deleteGroupAddress(ctx context.Context, localPart string, expectedGroupRepoId Id, action MailConfigActionArgs) error {
	if expectedGroupRepoId == (Id{}) {
		return fmt.Errorf("%w: no expected group repo", ErrMailConfigInvalid)
	}
	return self.deleteAddress(ctx, localPart, &expectedGroupRepoId, action)
}

// deleteAlias's and deleteGroupAddress's run, expectedGroupRepoId nil for an alias.
func (self *mailRemoteCall) deleteAddress(ctx context.Context, localPart string, expectedGroupRepoId *Id, action MailConfigActionArgs) error {
	if localPart == "" {
		return fmt.Errorf("%w: no alias", ErrMailClientInvalid)
	}
	if err := self.awayError(); err != nil {
		return err
	}
	request, err := mailRemoteJson(&mailRemoteAliasRecordRequest{LocalPart: localPart, ExpectedGroupRepoId: expectedGroupRepoId})
	if err != nil {
		return err
	}
	reply, err := self.send(ctx, MailRemoteCallAliasRecord, request)
	if err != nil {
		return err
	}
	record := &mailRemoteAliasRecord{}
	if err := mailRemoteReplyInto(reply, record); err != nil {
		return err
	}
	if !record.complete() {
		return fmt.Errorf("%w: a record naming no repo, path or alias", ErrMailRemoteRefused)
	}
	effect := &mailRemoteAliasEffect{call: self, name: MailRemoteCallAliasDelete, request: func(effectKey []byte) any {
		return &mailRemoteAliasDeleteRequest{LocalPart: localPart, Record: record, ExpectedGroupRepoId: expectedGroupRepoId, EffectKey: effectKey}
	}}
	return self.aliasAct(ctx, record.canonical(), &action, effect)
}

// The receiver's word on an act's effect key (the gate's Lookup on this device, §16.6's spend step 5).
func (self *mailRemoteCall) lookup(ctx context.Context, kind SidecarActionKind, canonical []byte, effectKey []byte) (*SidecarOutcome, error) {
	request, err := mailRemoteJson(&mailRemoteLookupRequest{Kind: kind, Canonical: canonical, EffectKey: effectKey})
	if err != nil {
		return nil, err
	}
	reply, err := self.send(ctx, MailRemoteCallLookup, request)
	if err != nil {
		return nil, err
	}
	wire := &mailRemoteLookupResult{}
	if err := mailRemoteReplyInto(reply, wire); err != nil {
		return nil, err
	}
	if !wire.Found {
		return nil, nil
	}
	return &SidecarOutcome{State: wire.State, EffectRef: wire.EffectRef}, nil
}

// Registers the alias kinds' remote lookups on gate once, so this device's gate may reserve an alias act whose
// effect is remote: each asks the receiver the client's place names at the time of the lookup.
func (self *MailClient) registerRemoteLookups(gate MailConfigGate) {
	self.stateLock.Lock()
	if self.remoteLookupGate == gate {
		self.stateLock.Unlock()
		return
	}
	self.remoteLookupGate = gate
	removes := self.remoteLookupRemoves
	self.remoteLookupRemoves = nil
	self.stateLock.Unlock()
	for _, remove := range removes {
		remove()
	}
	added := []func(){}
	for _, kind := range []SidecarActionKind{SidecarActionAliasCreate, SidecarActionAliasDelete, SidecarActionMail} {
		kind := kind
		added = append(added, gate.RegisterEffectLookup(kind, func(ctx context.Context, canonical []byte, effectKey []byte) (*SidecarOutcome, error) {
			remote, err := self.remoteFor(ctx)
			if err != nil {
				return nil, err
			}
			if remote == nil {
				// the mail is here now: its own mailcfg's and outbox's lookups answer once they register
				return nil, ErrMailConfigUncertain
			}
			return remote.lookup(ctx, kind, canonical, effectKey)
		}))
	}
	self.stateLock.Lock()
	self.remoteLookupRemoves = added
	self.stateLock.Unlock()
}

// Asks the receiver for changes every PollInterval until ctx ends, calling wake, which never blocks, at each change
// its revision shows, the cache's views dropped first. The mail view holds it while open (§15.4). A local place, or
// one that turns local, asks nothing; the receiver away is waited out at the next interval.
func (self *MailClient) WatchRemoteChanges(ctx context.Context, wake func()) {
	last := uint64(0)
	seen := false
	for {
		if revision, ok := self.pollRemoteChanges(ctx); ok {
			if seen && revision != last {
				if wake != nil {
					wake()
				}
			}
			last, seen = revision, true
		}
		select {
		case <-ctx.Done():
			return
		case <-self.clock.After(self.remoteSettings().PollInterval):
		}
	}
}

// One ask of the receiver's changes: its revision, the cache settled with it (askRemoteChanges). False with a local place
// or the receiver away.
func (self *MailClient) pollRemoteChanges(ctx context.Context) (uint64, bool) {
	revision, _, remote, err := self.askRemoteChanges(ctx)
	if err != nil || !remote {
		return 0, false
	}
	return revision, true
}

// One ask of the receiver's changes, which the poll and the paired wake (MailClient.WakeRemote) share: its revision,
// and whether it moved since the client's last ask; a client's first ask has nothing to compare and reads unmoved. The
// cache is settled with the revision either way: the views read at another one go, those of an earlier process among
// them, and so does each kept message the receiver no longer holds as it was read. remote false, nothing asked, with a local place; the place's or the call's error,
// *MailOnReceiverError or *EvsHolderOfflineError among them, as remoteFor and the call answer it.
func (self *MailClient) askRemoteChanges(ctx context.Context) (revision uint64, moved bool, remote bool, err error) {
	call, err := self.remoteFor(ctx)
	if err != nil {
		return 0, false, false, err
	}
	if call == nil {
		return 0, false, false, nil
	}
	revision, err = call.changes(ctx)
	if err != nil {
		return 0, false, true, err
	}
	state := self.remoteState()
	state.stateLock.Lock()
	moved = state.revisionSeen && state.revision != revision
	state.revision, state.revisionSeen = revision, true
	state.stateLock.Unlock()
	if cache := self.remoteCache(); cache != nil {
		cache.settleViews(revision)
		call.settleMessages(ctx, cache, revision)
	}
	return revision, moved, true, nil
}
