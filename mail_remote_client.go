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
//	        own Confirm call, as it is locally. A send names members alone: an internet recipient answers
//	        ErrMailRemoteSendInternet, and a tainted run's send, which needs this device's gate, answers
//	        ErrMailRemoteSendGated, before anything leaves. Each act that answers drops the cache's views of the
//	        mailbox
//	poll    WatchRemoteChanges asks the receiver's changes every MailRemoteSettings.PollInterval while the mail view
//	        is open, and once at each foreground (mail_host.go), dropping the cache's views when its revision moves.
//	        A closed app is woken for the receiver's mail by the receiver's paired wake, and asks once on it
//	        (WakeRemote, mail_remote_wake.go)
//
// Nothing here logs an address, a subject or the receiver (I-13).

package sidecar

import (
	"context"
	"errors"
	"fmt"
	"io"
	"strings"

	"github.com/urnetwork/sidecar/protocol"
)

// A tainted run's send from a paired device, or one asking a template's uses: it needs this device's gate as a
// mail_send action, which remote mail does not build yet, so nothing was sent (fails closed).
var ErrMailRemoteSendGated = errors.New("mail: a paired device's send that needs this device's gate is not built yet")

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

// One call to the receiver: its reply, or the caller's error with the client's online state noted.
func (self *mailRemoteCall) send(ctx context.Context, call string, request []byte) (*MailRemoteReply, error) {
	caller, err := self.remote.Caller(self.place)
	if err != nil {
		if _, offline := EvsHolderOfflineOf(err); offline {
			self.client.noteRemoteAnswer(false)
			return nil, self.offline(err)
		}
		return nil, err
	}
	ctx, cancel := context.WithTimeout(ctx, self.client.remoteSettings().CallTimeout)
	defer cancel()
	reply, err := caller.Call(ctx, call, request)
	if err != nil {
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
	return reply, nil
}

// A read: the receiver's answer kept and read back from the cache, else the cache's copy while the receiver is away,
// else the offline error. message names a message's read for the cache, "" for a view.
func (self *mailRemoteCall) read(ctx context.Context, call string, value any, message string) (*MailRemoteReply, error) {
	request, err := mailRemoteJson(value)
	if err != nil {
		return nil, err
	}
	cache := self.client.remoteCache()
	reply, err := self.send(ctx, call, request)
	if err != nil {
		if _, offline := EvsHolderOfflineOf(err); offline && cache != nil {
			if cached, found := cache.Get(call, request); found {
				return cached, nil
			}
		}
		return nil, err
	}
	if cache == nil {
		return reply, nil
	}
	kept, keepErr := cache.Put(call, request, message, reply)
	reply.Close()
	if keepErr == nil {
		return kept, nil
	}
	// past the cache, or a store that failed: read it again, uncached
	return self.send(ctx, call, request)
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
	status.Receiver = MailClientReceiverStatus{Problem: "the mail is on the receiver this device is paired with, read through it"}
	status.Sender = MailClientSenderStatus{Problem: "this device sends through the receiver it is paired with"}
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

// A same-network send through the receiver (MailClient.Send): see the file header's act row.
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
	for _, list := range [][]string{args.To, args.Cc, args.Bcc} {
		for _, address := range list {
			if _, own := mailSendOwnRecipient(row, address); !own {
				return nil, ErrMailRemoteSendInternet
			}
		}
	}
	tainted := args.Action.RunId != nil && binding.RunTainted != nil && binding.RunTainted(*args.Action.RunId)
	if tainted || 1 < args.Uses {
		return nil, ErrMailRemoteSendGated
	}
	if err := self.awayError(); err != nil {
		return nil, err
	}
	reply, err := self.act(ctx, MailRemoteCallSend, &mailRemoteSendRequest{
		From:      args.From,
		To:        args.To,
		Cc:        args.Cc,
		Bcc:       args.Bcc,
		Subject:   args.Subject,
		Text:      args.Text,
		InReplyTo: args.InReplyTo,
	})
	if err != nil {
		return nil, err
	}
	wire := &mailRemoteSendResult{}
	if err := mailRemoteReplyInto(reply, wire); err != nil {
		return nil, err
	}
	return &MailSendResult{SendId: wire.SendId, Recipients: wire.Recipients, SentCopy: wire.SentCopy}, nil
}

// An alias act's effect on this device's gate: the remote call carrying the use's effect key, whose answer is the
// receiver's effect reference.
type mailRemoteAliasEffect struct {
	call    *mailRemoteCall
	name    string
	request func(effectKey []byte) any
	// the receiver's answer to a create, kept for the caller
	created *MailAddressLookup
}

// See SidecarEffect. A refusal that proves nothing happened answers ErrSidecarEffectNotDone, wrapped; the receiver
// away leaves the use uncertain, and a retry under the same key creates nothing twice.
func (self *mailRemoteAliasEffect) Run(ctx context.Context, effectKey []byte) ([]byte, error) {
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
	effect := &mailRemoteAliasEffect{call: self, name: MailRemoteCallAliasCreate, request: func(effectKey []byte) any {
		return &mailRemoteAliasCreateRequest{LocalPart: args.LocalPart, Group: args.Group, EffectKey: effectKey}
	}}
	canonical := &protocol.CanonicalAction{Kind: uint32(SidecarActionAliasCreate), Alias: args.LocalPart, AliasGroup: args.Group}
	if err := self.aliasAct(ctx, canonical, &args.Action, effect); err != nil {
		return nil, err
	}
	if effect.created == nil {
		// a recorded outcome, its effect not run again: the receiver's addresses say what stands
		lookups, err := self.aliases(ctx)
		if err != nil {
			return nil, err
		}
		for _, lookup := range lookups {
			if strings.HasPrefix(lookup.Address, args.LocalPart+"@") {
				return lookup, nil
			}
		}
		return nil, ErrMailConfigUncertain
	}
	return effect.created, nil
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
	for _, kind := range []SidecarActionKind{SidecarActionAliasCreate, SidecarActionAliasDelete} {
		kind := kind
		added = append(added, gate.RegisterEffectLookup(kind, func(ctx context.Context, canonical []byte, effectKey []byte) (*SidecarOutcome, error) {
			remote, err := self.remoteFor(ctx)
			if err != nil {
				return nil, err
			}
			if remote == nil {
				// the mail is here now: its own mailcfg's lookups answer once it registers them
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

// One ask of the receiver's changes: its revision, the cache's views dropped where it moved since the last ask. False
// with a local place or the receiver away.
func (self *MailClient) pollRemoteChanges(ctx context.Context) (uint64, bool) {
	revision, _, remote, err := self.askRemoteChanges(ctx)
	if err != nil || !remote {
		return 0, false
	}
	return revision, true
}

// One ask of the receiver's changes, which the poll and the paired wake (MailClient.WakeRemote) share: its revision,
// and whether it moved since the client's last ask, the cache's views then dropped; a client's first ask has nothing
// to compare and reads unmoved. remote false, nothing asked, with a local place; the place's or the call's error,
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
	if moved {
		if cache := self.remoteCache(); cache != nil {
			cache.DropViews()
		}
	}
	return revision, moved, true, nil
}
