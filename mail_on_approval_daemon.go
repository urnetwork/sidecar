//go:build !js && !ios && !android && !sdk_mobile_bind && !sidecar_http && !ios_extension

// A desktop app's send or personal address that finishes once a person approves it (QD-2011, QD-2025, owner decision
// 1099; §15.10, §16.6). The daemon runs the core's own SendOnApproval and CreateAddressOnApproval (mail_completion.go)
// for the app, so everything they check holds here: ApprovalRequest version 3 under a new id each time, one use, no
// agent and no run, the exact action and the live gate at filing and again at the spend. Nothing else can spend that
// approval, and it finishes nothing else.
//
//	mail.on_approval.send, mail.on_approval.address  start one, and answer once it waits for approval or ended
//	mail.on_approval.wait                            its end, asked for again until it has one
//	mail.on_approval.withdraw                        takes it back before its use is claimed
//
// The daemon gets no way to approve: the person decides as for any request. It remembers no choice either: each start
// says that the person chose it, and is a Confirm method.
//
// An action lives in this process's memory alone. It belongs to the session that started it, and is taken back when
// that session ends: the app that would show its result is gone, and pressing Send again there must not send twice. A
// lock or a sign-out closes the network's mail, which takes back every action it holds, and a restart holds none. An
// action whose use is claimed finishes, whoever left. The handle a start answers is what the later calls name, so one
// app cannot ask after or take back another's. No approval's list shows it.
//
// Safe for concurrent use.

package sidecar

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"sync"
	"time"
)

// What the methods' host may set.
type DaemonMailOnApprovalArgs struct {
	// Whether the call's process runs under a harness, true where it cannot be named. Nil asks the call's own network.
	UnderHarness func(ctx context.Context, call *DaemonCall) bool
	// The network's mail. Nil takes the call's Sidecar's.
	Mail func(sidecar *Sidecar) (MailOnApprovalClient, error)
	// Holds a start's scope to the daemon's own enrollment and member. Nil takes the signed enrollment.
	Scope func(ctx context.Context, call *DaemonCall, scope *MemberReviewScope) error
	// The ended actions whose results are kept for another ask, the oldest dropped past it. 0 takes 32.
	EndedCount int
}

// The mail an action runs on, a MailClient but in tests.
type MailOnApprovalClient interface {
	SendOnApprovalFor(ctx context.Context, memberId Id, args *MailSendArgs, pending func(Id)) (*MailSendResult, error)
	CreateAddressOnApprovalFor(ctx context.Context, memberId Id, localPart string, pending func(Id)) (*MailAddressLookup, error)
	WithdrawApproval(approvalId Id) bool
}

const (
	defaultMailOnApprovalEndedCount = 32
	// The longest one wait takes, under the socket's request bound.
	mailOnApprovalWaitMax = 30 * time.Second
)

// One started action. The fields below held are under the owner's stateLock until done is closed.
type mailOnApprovalAction struct {
	id      Id
	sidecar *Sidecar
	client  MailOnApprovalClient
	// closed once it waits for approval
	held chan struct{}
	// closed at its end, reply and err set before
	done chan struct{}

	approvalId Id
	// its session ended: it is taken back as soon as it can be named
	left  bool
	reply *DaemonMailOnApprovalReply
	err   error
}

// The actions of one daemon.
type mailOnApprovalDaemon struct {
	underHarness func(ctx context.Context, call *DaemonCall) bool
	mail         func(sidecar *Sidecar) (MailOnApprovalClient, error)
	scope        func(ctx context.Context, call *DaemonCall, scope *MemberReviewScope) error
	endedCount   int

	stateLock sync.Mutex
	idActions map[Id]*mailOnApprovalAction
	// the ended ones, the oldest first
	endedIds []Id
}

// The methods of this daemon: a harness of any network it hosts counts as the caller's.
func (self *Daemon) MailOnApprovalMethods() []*DaemonMethod {
	return DaemonMailOnApprovalMethods(&DaemonMailOnApprovalArgs{UnderHarness: programDaemonUnderHarness(self)})
}

// The methods. Nil args take the defaults.
func DaemonMailOnApprovalMethods(args *DaemonMailOnApprovalArgs) []*DaemonMethod {
	if args == nil {
		args = &DaemonMailOnApprovalArgs{}
	}
	self := &mailOnApprovalDaemon{
		underHarness: args.UnderHarness,
		mail:         args.Mail,
		scope:        args.Scope,
		endedCount:   args.EndedCount,
		idActions:    map[Id]*mailOnApprovalAction{},
	}
	if self.underHarness == nil {
		self.underHarness = daemonSafetyApprovalUnderHarness
	}
	if self.mail == nil {
		self.mail = func(sidecar *Sidecar) (MailOnApprovalClient, error) { return sidecar.Mail() }
	}
	if self.scope == nil {
		self.scope = func(ctx context.Context, call *DaemonCall, scope *MemberReviewScope) error {
			_, err := memberReviewScopeOf(ctx, call, scope)
			return err
		}
	}
	if self.endedCount <= 0 {
		self.endedCount = defaultMailOnApprovalEndedCount
	}
	return []*DaemonMethod{
		{Name: DaemonMethodMailOnApprovalSend, Network: true, Confirm: true, Handler: self.send},
		{Name: DaemonMethodMailOnApprovalAddress, Network: true, Confirm: true, Handler: self.address},
		{Name: DaemonMethodMailOnApprovalWait, Network: true, Handler: self.wait},
		{Name: DaemonMethodMailOnApprovalWithdraw, Network: true, Handler: self.withdraw},
	}
}

// Refuses a call that is not the person's own app's.
func (self *mailOnApprovalDaemon) admit(ctx context.Context, call *DaemonCall) error {
	if call == nil || call.Hello == nil || call.Hello.Mode != DaemonModeControl || call.Agent != nil || call.Hello.Agent != "" ||
		call.Hello.fromContainer || call.Sidecar == nil || call.NetworkId == (Id{}) || call.SessionDone == nil ||
		self.underHarness(ctx, call) {
		return ErrMailOnApprovalPersonOnly
	}
	return nil
}

// A start's checks, once its params are read into params, which holds common.
func (self *mailOnApprovalDaemon) admitStart(ctx context.Context, call *DaemonCall, params any, common *DaemonMailOnApprovalParams) (MailOnApprovalClient, error) {
	if err := self.admit(ctx, call); err != nil {
		return nil, err
	}
	if err := decodeDaemonSocketParams(call, params); err != nil {
		return nil, fmt.Errorf("%w: %w", ErrMailSendInvalid, err)
	}
	if !call.Confirmed || !common.WhenApproved {
		return nil, ErrMailOnApprovalNotChosen
	}
	if err := self.scope(ctx, call, &common.MemberReviewScope); err != nil {
		return nil, err
	}
	client, err := self.mail(call.Sidecar)
	if err != nil {
		return nil, fmt.Errorf("%w: %w", ErrMailUnbound, err)
	}
	return client, nil
}

// Starts one exact send.
func (self *mailOnApprovalDaemon) send(ctx context.Context, call *DaemonCall) (any, error) {
	params := &DaemonMailOnApprovalSendParams{}
	client, err := self.admitStart(ctx, call, params, &params.DaemonMailOnApprovalParams)
	if err != nil {
		return nil, err
	}
	args, err := (&DaemonMailDraftParams{
		From: params.From, Category: params.Category, To: params.To, Cc: params.Cc, Bcc: params.Bcc, Subject: params.Subject, Text: params.Text,
		InReplyTo: params.InReplyTo, References: params.References, ReplySubject: params.ReplySubject, DraftId: params.DraftId, Files: params.Files, AgainMillis: params.AgainMillis,
	}).sendArgs()
	if err != nil {
		return nil, err
	}
	memberId := params.MemberId
	if 0 < len(args.Files) {
		// one that needs no approval goes at once, and its files take as long as the line does
		defer daemonPersonWait(ctx)()
		var cancel context.CancelFunc
		ctx, cancel = context.WithTimeout(ctx, daemonMailSendFilesTimeout)
		defer cancel()
	}
	return self.start(ctx, call, client, func(ctx context.Context, pending func(Id)) (*DaemonMailOnApprovalReply, error) {
		result, err := client.SendOnApprovalFor(ctx, memberId, args, pending)
		if err != nil {
			return nil, err
		}
		if result == nil {
			return nil, fmt.Errorf("%w: the send answered nothing", ErrMailSendUncertain)
		}
		made := &DaemonMailOnApprovalSendMade{SendId: result.SendId, SentBeforeMillis: mailSentBeforeMillis(result)}
		for _, recipient := range result.Recipients {
			if recipient != nil {
				made.Recipients = append(made.Recipients, &DaemonMailOnApprovalRecipient{Address: recipient.Address, Outcome: string(recipient.Outcome), Limit: recipient.Limit})
			}
		}
		return &DaemonMailOnApprovalReply{Send: made}, nil
	})
}

// Starts one personal address.
func (self *mailOnApprovalDaemon) address(ctx context.Context, call *DaemonCall) (any, error) {
	params := &DaemonMailOnApprovalAddressParams{}
	client, err := self.admitStart(ctx, call, params, &params.DaemonMailOnApprovalParams)
	if err != nil {
		return nil, err
	}
	if params.LocalPart == "" {
		return nil, fmt.Errorf("%w: an address needs a local part", ErrMailClientInvalid)
	}
	memberId, localPart := params.MemberId, params.LocalPart
	return self.start(ctx, call, client, func(ctx context.Context, pending func(Id)) (*DaemonMailOnApprovalReply, error) {
		created, err := client.CreateAddressOnApprovalFor(ctx, memberId, localPart, pending)
		if err != nil {
			return nil, err
		}
		if created == nil {
			return nil, fmt.Errorf("%w: the address answered nothing", ErrMailConfigUncertain)
		}
		return &DaemonMailOnApprovalReply{Address: created.Address}, nil
	})
}

// Runs act for the call's session and answers once it waits for approval or ended.
func (self *mailOnApprovalDaemon) start(ctx context.Context, call *DaemonCall, client MailOnApprovalClient,
	act func(ctx context.Context, pending func(Id)) (*DaemonMailOnApprovalReply, error)) (any, error) {
	action := &mailOnApprovalAction{
		id:      NewId(),
		sidecar: call.Sidecar,
		client:  client,
		held:    make(chan struct{}),
		done:    make(chan struct{}),
	}
	func() {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		self.idActions[action.id] = action
	}()
	go func() {
		// it outlives the request, whose end takes nothing back
		reply, err := act(context.WithoutCancel(ctx), func(approvalId Id) { self.noteHeld(action, approvalId) })
		self.end(action, reply, err)
	}()
	go func() {
		select {
		case <-call.SessionDone:
			self.leave(action)
		case <-action.done:
		}
	}()
	select {
	case <-action.held:
		return self.standing(action), nil
	case <-action.done:
		return action.reply, action.err
	case <-ctx.Done():
		// the caller hears no handle, so nothing could ask after it
		self.leave(action)
		return nil, ctx.Err()
	}
}

// The approval of action is filed: from here it can be asked after and taken back.
func (self *mailOnApprovalDaemon) noteHeld(action *mailOnApprovalAction, approvalId Id) {
	left := func() bool {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		action.approvalId = approvalId
		return action.left
	}()
	close(action.held)
	if left {
		action.client.WithdrawApproval(approvalId)
	}
}

// Takes action back for a session that ended. One whose use is claimed finishes.
func (self *mailOnApprovalDaemon) leave(action *mailOnApprovalAction) {
	approvalId := func() Id {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		action.left = true
		return action.approvalId
	}()
	if approvalId != (Id{}) {
		action.client.WithdrawApproval(approvalId)
	}
}

// Keeps how action ended, and lets go of the oldest ended ones.
func (self *mailOnApprovalDaemon) end(action *mailOnApprovalAction, reply *DaemonMailOnApprovalReply, err error) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	var pending *ApprovalPendingError
	if errors.As(err, &pending) {
		// an ordinary approval: approving it finishes nothing here
		approvalId := pending.ApprovalId
		reply, err = &DaemonMailOnApprovalReply{ApprovalId: &approvalId}, nil
	}
	if reply != nil {
		reply.Done = true
	}
	action.reply, action.err = reply, err
	close(action.done)
	self.endedIds = append(self.endedIds, action.id)
	for self.endedCount < len(self.endedIds) {
		delete(self.idActions, self.endedIds[0])
		self.endedIds = slices.Delete(self.endedIds, 0, 1)
	}
}

// A held action's reply.
func (self *mailOnApprovalDaemon) standing(action *mailOnApprovalAction) *DaemonMailOnApprovalReply {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	actionId, approvalId := action.id, action.approvalId
	return &DaemonMailOnApprovalReply{Action: &actionId, ApprovalId: &approvalId}
}

// The action a later call names, on the call's own network.
func (self *mailOnApprovalDaemon) named(ctx context.Context, call *DaemonCall) (*mailOnApprovalAction, *DaemonMailOnApprovalActionParams, error) {
	if err := self.admit(ctx, call); err != nil {
		return nil, nil, err
	}
	params := &DaemonMailOnApprovalActionParams{}
	if err := decodeDaemonSocketParams(call, params); err != nil {
		return nil, nil, fmt.Errorf("%w: %w", ErrMailSendInvalid, err)
	}
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	action := self.idActions[params.Action]
	if action == nil || action.sidecar != call.Sidecar || !ToolIdNames(params.Network, call.NetworkId) || action.approvalId == (Id{}) {
		return nil, nil, ErrMailOnApprovalUnknown
	}
	return action, params, nil
}

// How an action ended, or that it still waits.
func (self *mailOnApprovalDaemon) wait(ctx context.Context, call *DaemonCall) (any, error) {
	action, params, err := self.named(ctx, call)
	if err != nil {
		return nil, err
	}
	select {
	case <-action.done:
		return action.reply, action.err
	default:
	}
	if params.WaitMs <= 0 {
		return self.standing(action), nil
	}
	elapsed := make(chan struct{})
	wait := time.Duration(min(params.WaitMs, mailOnApprovalWaitMax.Milliseconds())) * time.Millisecond
	stop := call.Sidecar.clock.AfterFunc(wait, func() { close(elapsed) })
	defer stop()
	select {
	case <-action.done:
		return action.reply, action.err
	case <-elapsed:
		return self.standing(action), nil
	case <-call.SessionDone:
		return nil, context.Canceled
	case <-ctx.Done():
		return nil, ctx.Err()
	}
}

// Takes an action back before its use is claimed.
func (self *mailOnApprovalDaemon) withdraw(ctx context.Context, call *DaemonCall) (any, error) {
	action, params, err := self.named(ctx, call)
	if err != nil {
		return nil, err
	}
	if params.WaitMs != 0 {
		return nil, fmt.Errorf("%w: a withdrawal waits for nothing", ErrMailSendInvalid)
	}
	return &DaemonMailOnApprovalWithdrawReply{Withdrawn: action.client.WithdrawApproval(action.approvalId)}, nil
}
