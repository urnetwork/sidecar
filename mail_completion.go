//go:build !ios_extension

// A person's opt-in to complete a send, a personal address or an unsubscribe on approval (QD-2011). Only this live call owns
// the input. The inbox wakes it, never starts it. A restart leaves the ledger intact and no action to run.
package sidecar

import (
	"context"
	"errors"
	"slices"
	"sync"
	"time"

	"github.com/urnetwork/sidecar/protocol"
)

// A local host with the requester's installed gate. A paired daemon or an older host keeps the second press.
type mailCompletionHost interface {
	ApprovalGate() (*ApprovalGate, error)
	authorizePolicy(kind SidecarActionKind) error
}

// The one-use wait. Only approvalId and membership in client.completions are shared, under client.stateLock.
type mailCompletion struct {
	client     *MailClient
	gate       *ApprovalGate
	native     *mailNativeGate
	action     *SidecarAction
	memberId   Id
	mailboxId  Id
	networkId  Id
	sidecarId  Id
	draft      *MailSendArgs
	localPart  string
	message    MailMessageRef
	pending    func(Id)
	approvalId Id
	withdrawn  chan struct{}
	event      func(SidecarEvent)
}

// Private to one Send, CreateAlias or Unsubscribe and the gate it calls.
type mailCompletionKey struct{}

// An effect on one stored message. completes refuses any other client's or message's, and once a person approved it,
// one whose message or destination has changed since.
type mailCompletionMessageEffect interface {
	completes(ctx context.Context, client *MailClient, ref MailMessageRef, approved bool) error
}

// The current person's call, nil on every ordinary path.
func mailCompletionOf(ctx context.Context) *mailCompletion {
	completion, _ := ctx.Value(mailCompletionKey{}).(*mailCompletion)
	return completion
}

// Private to one login's end and the gate it calls (mail_login_end.go).
type mailLoginEndKey struct{}

// ctx for the gate's call for action alone, which the person confirmed with the end of a login.
func withMailLoginEndAction(ctx context.Context, action *SidecarAction) context.Context {
	return context.WithValue(ctx, mailLoginEndKey{}, action)
}

// The action the person confirmed so, nil on every other path.
func mailLoginEndActionOf(ctx context.Context) *SidecarAction {
	action, _ := ctx.Value(mailLoginEndKey{}).(*SidecarAction)
	return action
}

// Sends one immutable draft. Where the local gate needs a decision, pending gets the new id before the
// call waits for it. WithdrawApproval can stop that wait. Other hosts keep SubmitSend's existing result.
func (self *MailClient) SendOnApproval(ctx context.Context, args *MailSendArgs, pending func(Id)) (*MailSendResult, error) {
	return self.sendOnApproval(ctx, nil, args, pending)
}

// SendOnApproval for an app that names the member it asks for: refused where the device's member is another.
func (self *MailClient) SendOnApprovalFor(ctx context.Context, memberId Id, args *MailSendArgs, pending func(Id)) (*MailSendResult, error) {
	return self.sendOnApproval(ctx, &memberId, args, pending)
}

// SendOnApproval, held to memberId where it is given.
func (self *MailClient) sendOnApproval(ctx context.Context, memberId *Id, args *MailSendArgs, pending func(Id)) (*MailSendResult, error) {
	if args == nil || args.Uses > 1 || args.Action != (MailConfigActionArgs{}) || pending == nil {
		return nil, ErrMailSendInvalid
	}
	completion, err := self.newCompletion(ctx, memberId, pending)
	if err != nil {
		return nil, err
	}
	if completion == nil {
		return self.SubmitSend(ctx, args)
	}
	defer completion.remove()
	completion.draft = mailSendCopyArgs(args)
	if err := self.checkDraftFiles(completion.draft); err != nil {
		return nil, err
	}
	result, err := self.SubmitSend(context.WithValue(ctx, mailCompletionKey{}, completion), completion.draft)
	completion.report(result, err)
	return result, err
}

// Creates only a personal address, with the same wait and withdrawal as SendOnApproval.
func (self *MailClient) CreateAddressOnApproval(ctx context.Context, localPart string, pending func(Id)) (*MailAddressLookup, error) {
	return self.createAddressOnApproval(ctx, nil, localPart, pending)
}

// CreateAddressOnApproval for an app that names the member it asks for, as SendOnApprovalFor.
func (self *MailClient) CreateAddressOnApprovalFor(ctx context.Context, memberId Id, localPart string, pending func(Id)) (*MailAddressLookup, error) {
	return self.createAddressOnApproval(ctx, &memberId, localPart, pending)
}

// CreateAddressOnApproval, held to memberId where it is given.
func (self *MailClient) createAddressOnApproval(ctx context.Context, memberId *Id, localPart string, pending func(Id)) (*MailAddressLookup, error) {
	if pending == nil {
		return nil, ErrMailClientInvalid
	}
	completion, err := self.newCompletion(ctx, memberId, pending)
	if err != nil {
		return nil, err
	}
	if completion != nil {
		defer completion.remove()
		completion.localPart = localPart
		ctx = context.WithValue(ctx, mailCompletionKey{}, completion)
	}
	return self.CreateAlias(ctx, &MailAliasCreateArgs{LocalPart: localPart})
}

// Stops a live action before its use is claimed. False means it was already claimed or is no longer here.
// The caller then waits for its actual result. Clearing the local action cannot undo a committed use.
func (self *MailClient) WithdrawApproval(approvalId Id) bool {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	for completion := range self.completions {
		if approvalId != (Id{}) && completion.approvalId == approvalId {
			delete(self.completions, completion)
			close(completion.withdrawn)
			return true
		}
	}
	return false
}

// A supported local caller, with room reserved before holding a draft. The device's member must be wantMemberId, where
// one is given.
func (self *MailClient) newCompletion(ctx context.Context, wantMemberId *Id, pending func(Id)) (*mailCompletion, error) {
	if err := self.awaitSeat(ctx, mailSeatBound); err != nil {
		return nil, err
	}
	remote, err := self.remoteFor(ctx)
	if err != nil || remote != nil {
		return nil, err
	}
	binding, _, state, err := self.state()
	if err != nil {
		return nil, err
	}
	host, ok := binding.Gate.(mailCompletionHost)
	if !ok {
		return nil, nil
	}
	var native *mailNativeGate
	gate, err := host.ApprovalGate()
	if err != nil || gate == nil {
		owner, ok := host.(*Sidecar)
		if !ok || owner != self.sidecar || !owner.mailGateAbsent() {
			return nil, nil
		}
		native, err = self.localCompletionGate(ctx, owner, binding.Engine)
		if err != nil || native == nil {
			return nil, err
		}
		gate = native.gate
	}
	memberId, ok := mailMemberOf(state, self.sidecarId)
	if !ok || gate.args.SidecarId != self.sidecarId || wantMemberId != nil && *wantMemberId != memberId {
		return nil, ErrApprovalRefused
	}
	mailboxId, err := self.mailboxId()
	if err != nil {
		return nil, err
	}
	completion := &mailCompletion{
		client: self, gate: gate, native: native, memberId: memberId, mailboxId: mailboxId, networkId: self.networkId,
		sidecarId: self.sidecarId, pending: pending, withdrawn: make(chan struct{}), event: binding.Event,
	}
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	if self.closed || len(self.completions) >= self.settings.ApprovalPendingMaxCount {
		return nil, ErrApprovalRefused
	}
	if self.completions == nil {
		self.completions = map[*mailCompletion]struct{}{}
	}
	self.completions[completion] = struct{}{}
	return completion, nil
}

// Releases an unused slot, including on a refusal or a send requiring no approval.
func (self *mailCompletion) remove() {
	self.client.stateLock.Lock()
	defer self.client.stateLock.Unlock()
	delete(self.client.completions, self)
}

// Publishes the id only while this client still owns the action.
func (self *mailCompletion) publish(id Id) bool {
	self.client.stateLock.Lock()
	defer self.client.stateLock.Unlock()
	if _, live := self.client.completions[self]; !live {
		return false
	}
	self.approvalId = id
	return true
}

// At the gate's Reserve, the same lock as WithdrawApproval and closeParts. No callback runs with it held.
func (self *mailCompletion) claim(ctx context.Context) bool {
	self.client.stateLock.Lock()
	defer self.client.stateLock.Unlock()
	if _, live := self.client.completions[self]; !live || ctx.Err() != nil || self.client.closed {
		return false
	}
	delete(self.client.completions, self)
	return true
}

// Checks the authority and the exact inputs behind the action. The canonical recipient list alone would
// conflate To, Cc and Bcc. A personal address also binds a mailbox that its public alias does not name.
func (self *mailCompletion) current(ctx context.Context, action *SidecarAction) error {
	client := self.client
	binding, _, state, err := client.state()
	if err != nil {
		return err
	}
	memberId, ok := mailMemberOf(state, client.sidecarId)
	if !ok || memberId != self.memberId || client.networkId != self.networkId || client.sidecarId != self.sidecarId {
		return ErrApprovalRefused
	}
	host, ok := binding.Gate.(mailCompletionHost)
	if !ok {
		return ErrApprovalRefused
	}
	if self.native != nil {
		if host != self.native.owner || !self.native.current(binding.Engine) {
			return ErrApprovalRefused
		}
	} else if gate, err := host.ApprovalGate(); err != nil || gate != self.gate || gate.args.SidecarId != self.sidecarId {
		return ErrApprovalRefused
	}
	if err := host.authorizePolicy(action.Kind); err != nil {
		return err
	}
	if remote, err := client.remoteFor(ctx); err != nil || remote != nil {
		return ErrApprovalRefused
	}
	if mailboxId, err := client.mailboxId(); err != nil || mailboxId != self.mailboxId {
		return ErrApprovalRefused
	}
	switch effect := action.Effect.(type) {
	case *mailSendEffect:
		wanted, actual := self.draft, effect.content.draft
		if effect.client != client || action.Kind != SidecarActionMail || wanted == nil || actual == nil ||
			wanted.From != actual.From || wanted.Category != actual.Category || wanted.Subject != actual.Subject || wanted.Text != actual.Text ||
			wanted.InReplyTo != actual.InReplyTo || wanted.ReplySubject != actual.ReplySubject || !slices.Equal(wanted.References, actual.References) || !slices.Equal(wanted.To, actual.To) ||
			!slices.Equal(wanted.Cc, actual.Cc) || !slices.Equal(wanted.Bcc, actual.Bcc) ||
			wanted.DraftId != actual.DraftId || !mailDraftFilesEqual(wanted.Files, actual.Files) {
			return ErrApprovalRefused
		}
		if self.approvalId != (Id{}) {
			plan, err := effect.replan(ctx)
			if err != nil {
				return err
			}
			if plan.fromAddress != effect.approved.GetAlias() || !slices.Equal(plan.recipients, effect.approved.GetRecipients()) {
				return ErrApprovalRefused
			}
		}
	case *mailConfigCreateAddressEffect:
		config, err := client.mailConfig()
		if err != nil || effect.config != config || action.Kind != SidecarActionAliasCreate ||
			effect.address.GetKind() != protocol.MailAddressKind_MAIL_ADDRESS_ID ||
			recordIdOf(effect.address.GetMailbox()) != self.mailboxId || self.localPart == "" {
			return ErrApprovalRefused
		}
		zone, _, err := config.zone()
		if err != nil {
			return err
		}
		if effect.name.key != self.localPart+"@"+zone.Domain() ||
			!config.mayCreate(effect.name.alias, self.mailboxId) {
			return ErrMailConfigNoGrant
		}
		return config.store.Writable(ctx)
	case mailCompletionMessageEffect:
		if action.Kind != SidecarActionMailUnsubscribe || self.message == (MailMessageRef{}) {
			return ErrApprovalRefused
		}
		return effect.completes(ctx, client, self.message, self.approvalId != (Id{}))
	default:
		return ErrApprovalRefused
	}
	return nil
}

// The exact action waits in its original gate call. Subscribe before reading the ledger so a decision during
// filing or pending's callback cannot be lost. Each wake is only a hint to check a verified local row.
func (self *mailCompletion) authorize(ctx context.Context, gate *ApprovalGate, action *SidecarAction, stored *StoredCanonicalAction) error {
	request, err := gate.router.fileVersion(ctx, action, stored, false, approvalRequestVersion3, nil)
	if err != nil {
		return err
	}
	id := request.ApprovalId()
	if !self.publish(id) {
		return ErrApprovalCancelled
	}
	changed := make(chan struct{}, 1)
	remove := gate.inbox.AddUpdateCallback(func(updated Id) {
		if updated == id {
			select {
			case changed <- struct{}{}:
			default:
			}
		}
	})
	defer remove()
	if self.event != nil {
		pendingId := id
		self.event(SidecarEvent{Kind: SidecarEventApprovalPending, ApprovalId: &pendingId})
	}
	self.pending(id)
	if self.native != nil {
		stop := self.native.listen()
		defer stop()
	}
	remaining := time.UnixMilli(request.Request.GetNotAfterMillis()).Sub(gate.args.Clock.Now())
	if remaining <= 0 {
		return ErrApprovalExpired
	}
	expired := gate.args.Clock.After(remaining)
	for {
		status, err := gate.inbox.Status(id)
		if err != nil {
			return err
		}
		switch status.State {
		case ApprovalStatusApproved:
			if err := self.current(ctx, action); err != nil {
				return err
			}
			return gate.spend(ctx, action, stored, id, false)
		case ApprovalStatusDenied:
			return ErrApprovalDenied
		case ApprovalStatusCancelled:
			return ErrApprovalCancelled
		case ApprovalStatusExpired:
			return ErrApprovalExpired
		case ApprovalStatusPending:
		default:
			return ErrApprovalRefused
		}
		select {
		case <-changed:
		case <-expired:
			return ErrApprovalExpired
		case <-self.withdrawn:
			return ErrApprovalCancelled
		case <-ctx.Done():
			return ctx.Err()
		}
	}
}

// A completion event can tell a refusal from a delivery still waiting for the prover. Later domain outcomes
// remain the normal mail_send events and GetSendResult reads their per-recipient details.
func (self *mailCompletion) report(result *MailSendResult, err error) {
	if self.event == nil || self.approvalId == (Id{}) {
		return
	}
	id := self.approvalId
	event := SidecarEvent{Kind: SidecarEventMailSend, ApprovalId: &id, Outcome: string(MailSendFailed)}
	switch {
	case errors.Is(err, ErrApprovalDenied), errors.Is(err, ErrApprovalRefused):
		event.Outcome = string(MailSendNoDepositRight)
	case errors.Is(err, ErrApprovalCancelled), errors.Is(err, context.Canceled):
		event.Outcome = string(ApprovalStatusCancelled)
	case errors.Is(err, ErrApprovalExpired):
		event.Outcome = string(ApprovalStatusExpired)
	case errors.Is(err, ErrMailSendUncertain):
		event.Outcome = string(ApprovalOutcomeUncertain)
	case result != nil && result.SendId != (Id{}):
		sendId := result.SendId
		event.SendId = &sendId
		for _, recipient := range result.Recipients {
			if recipient.Outcome == MailSendQueued {
				event.Outcome = string(MailSendQueued)
				break
			}
			if recipient.Outcome == MailSendDelivered {
				event.Outcome = string(MailSendDelivered)
			}
		}
	}
	self.event(event)
}

// The final hop to Authorize. Bind the private route to this pointer only after the call's effect
// has been built. The existing host gate, when present, receives the normal call.
func mailCompletionAction(ctx context.Context, action *SidecarAction) context.Context {
	completion := mailCompletionOf(ctx)
	if completion == nil || completion.native == nil {
		return ctx
	}
	return context.WithValue(ctx, sidecarMailGateKey{}, &sidecarMailGate{
		owner: completion.native.owner, action: action, gate: completion.gate,
	})
}

// A network with any installed host gate keeps it. Even an explicitly installed denial is authoritative.
func (self *Sidecar) mailGateAbsent() bool {
	self.gates.stateLock.Lock()
	defer self.gates.stateLock.Unlock()
	return self.gates.gate == nil
}

// The gate and inbox of one verified local binding. The only path into the gate is a single-use context.
// An existing host gate already has its own intake, so this is only for a native SDK host with none.
type mailNativeGate struct {
	owner   *Sidecar
	gate    *ApprovalGate
	current func(*AclEngine) bool

	stateLock sync.Mutex
	listeners int
	cancel    context.CancelFunc
}

// Run the existing inbox's verified decision intake while a local action waits. It can never resubmit mail.
func (self *mailNativeGate) listen() func() {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	if self.listeners == 0 {
		ctx, cancel := context.WithCancel(context.Background())
		self.cancel = cancel
		go self.gate.inbox.Run(ctx)
	}
	self.listeners++
	return func() {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		self.listeners--
		if self.listeners == 0 {
			self.cancel()
			self.cancel = nil
		}
	}
}
