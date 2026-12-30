//go:build !ios_extension && !sidecar_http && !js && (!ios || macos) && !android && (!sdk_mobile_bind || macos || (darwin && !ios))

// The switch of a person's cloud computer (assistant_cloud_facts.go), over the server that every computer has
// (assistant_server.go). What the network's log says is the switch: the server is on while the person's yes stands there and
// off without it, whoever took it back and wherever. A yes that was taken back here counts no more from that moment, also
// while the word of it is on its way.

package sidecar

import (
	"context"
	"encoding/hex"
	"errors"
	"sync"
	"time"

	"github.com/urnetwork/sidecar/protocol"
)

const (
	// How often the log is looked at for a yes that came or went.
	assistantCloudCheckInterval = 5 * time.Second
	// How long the computer waits for its request to be filed, before it answers the person's device.
	assistantCloudAskTimeout = 15 * time.Second
	// How long a revoke is tried before it is tried again later.
	assistantCloudRevokeTimeout = 15 * time.Second
)

var (
	errAssistantCloudRefused = errors.New("assistants: the person said no to this computer's address")
	errAssistantCloudEnded   = errors.New("assistants: this was turned off meanwhile")
)

// What the switch runs on: the Sidecar's parts, or a test's. Safe for concurrent use.
type assistantCloudBackend interface {
	// The rule's answer for this computer, and the grant that stands for it, nil for none.
	refusal() AssistantServeRefusal
	grant() ([]byte, error)
	internet() bool
	// Files the request for this computer's address, waits for the person's answer and spends it. filed is told the
	// request's id once it waits, and the grant that a yes to it makes.
	ask(ctx context.Context, filed func(approvalId Id, grantId []byte)) error
	withdraw(approvalId Id) error
	revoke(ctx context.Context, grantId []byte) error
}

// A question to the person that is still out about the cloud computer's grant: it can be cancelled, and done closes when its
// result is in.
type assistantCloudAsk struct {
	cancel context.CancelCauseFunc
	// closed once the request waits or there is none, and once it is over
	filed chan struct{}
	done  chan struct{}
	// zero until it waits; and why there is none
	approvalId Id
	grantId    []byte
	err        error
}

// Safe for concurrent use.
type assistantCloud struct {
	// both set before it runs
	backend assistantCloudBackend
	server  assistantsHere
	changed func()
	clock   Clock
	log     Logger
	wake    chan struct{}

	// one turn of the switch at a time
	turnLock sync.Mutex

	stateLock sync.Mutex
	asked     *assistantCloudAsk
	// the grants that were taken back here, by their hex, those of a yes that may still land among them
	ended map[string]bool
}

// The switch of a person's cloud computer, with a real clock and the default log where none is given.
func newAssistantCloud(changed func(), clock Clock, log Logger) *assistantCloud {
	return &assistantCloud{changed: changed, wake: make(chan struct{}, 1), clock: clockOrReal(clock), log: loggerOrDefault(log), ended: map[string]bool{}}
}

// Whether this computer's person took the grant back here, even if the network's log doesn't say so yet.
func (self *assistantCloud) isEnded(grantId []byte) bool {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	return self.ended[hex.EncodeToString(grantId)]
}

// Marks the grant as taken back here, from which moment it counts no more.
func (self *assistantCloud) end(grantId []byte) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.ended[hex.EncodeToString(grantId)] = true
}

// Why this computer doesn't serve now: the rule's, and a yes that was taken back here.
func (self *assistantCloud) refusal() AssistantServeRefusal {
	refusal := self.backend.refusal()
	if refusal != AssistantServes && refusal != AssistantServeRefusedInternet {
		return refusal
	}
	grantId, err := self.backend.grant()
	if err != nil {
		return AssistantServeRefusedNetwork
	}
	if grantId == nil || self.isEnded(grantId) {
		return AssistantServeRefusedGrant
	}
	return refusal
}

// Follows the log until ctx ends.
func (self *assistantCloud) run(ctx context.Context) {
	for {
		self.follow(ctx)
		select {
		case <-ctx.Done():
			return
		case <-self.wake:
		case <-self.clock.After(assistantCloudCheckInterval):
		}
	}
}

// One look: turns the server on for a yes that stands, and tries a revoke again that didn't land. Off is the server's own
// look (AssistantServer.pass), which asks refusal.
func (self *assistantCloud) follow(ctx context.Context) {
	self.turnLock.Lock()
	defer self.turnLock.Unlock()
	grantId, err := self.backend.grant()
	if err != nil || grantId == nil {
		return
	}
	switch {
	case self.isEnded(grantId):
		self.revoke(ctx, grantId)
	case self.refusal() == AssistantServes && !self.server.Status().On:
		if err := self.server.TurnOn(ctx); err != nil {
			self.log.Warningf("[assistants]this cloud computer's address didn't come up: %s", err)
		}
		self.changed()
	}
}

// Writes the grant's end into the network's log, within a bounded time. A failure is logged and returned for a later try.
func (self *assistantCloud) revoke(ctx context.Context, grantId []byte) error {
	ctx, cancel := context.WithTimeout(ctx, assistantCloudRevokeTimeout)
	defer cancel()
	err := self.backend.revoke(ctx, grantId)
	if err != nil {
		self.log.Warningf("[assistants]the end of this cloud computer's grant isn't in the log yet: %s", err)
	}
	return err
}

// See assistantsCloudHere. How it stands for the person's other devices, which may turn it on where only their yes is missing.
func (self *assistantCloud) status() *AssistantServerStatus {
	status := self.server.Status()
	switch status.Refusal {
	case AssistantServes:
		// their yes stands, and the next look at the log turns it on
		status.On, status.Unread = true, false
		return status
	case AssistantServeRefusedInternet:
		// their yes stands, so they can take it back
		status.On = true
		return status
	case AssistantServeRefusedGrant:
	default:
		return status
	}
	status.Refusal = AssistantServes
	if !self.backend.internet() {
		status.Refusal = AssistantServeRefusedInternet
	}
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	status.Asked = self.asked != nil && self.asked.approvalId != (Id{})
	return status
}

// See assistantsCloudHere: files the request, once, and answers as it waits. The person's yes turns it on.
func (self *assistantCloud) turnOn(ctx context.Context) (string, error) {
	self.turnLock.Lock()
	defer self.turnLock.Unlock()
	switch self.refusal() {
	case AssistantServes:
		if self.server.Status().On {
			return "", nil
		}
		return "", self.server.TurnOn(ctx)
	case AssistantServeRefusedGrant:
	default:
		return AssistantsRefusedDevice, nil
	}
	if !self.backend.internet() {
		return AssistantsRefusedDevice, nil
	}
	ask := self.askOnce()
	ctx, cancel := context.WithTimeout(ctx, assistantCloudAskTimeout)
	defer cancel()
	select {
	case <-ask.filed:
	case <-ctx.Done():
		// it goes on by itself, and the status says when it waits
		return "", nil
	}
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	if ask.approvalId == (Id{}) && ask.err != nil {
		return "", ask.err
	}
	return "", nil
}

// The request that waits, or a new one.
func (self *assistantCloud) askOnce() *assistantCloudAsk {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	if self.asked != nil {
		return self.asked
	}
	// the request outlives the call that asked for it, and ends with this computer or with turnOff
	ctx, cancel := context.WithCancelCause(context.Background())
	ask := &assistantCloudAsk{cancel: cancel, filed: make(chan struct{}), done: make(chan struct{})}
	self.asked = ask
	go self.wait(ctx, ask)
	return ask
}

// Waits for the answer to one request.
func (self *assistantCloud) wait(ctx context.Context, ask *assistantCloudAsk) {
	defer close(ask.done)
	defer ask.cancel(nil)
	filed := sync.OnceFunc(func() { close(ask.filed) })
	err := self.backend.ask(ctx, func(approvalId Id, grantId []byte) {
		func() {
			self.stateLock.Lock()
			defer self.stateLock.Unlock()
			ask.approvalId, ask.grantId = approvalId, grantId
		}()
		filed()
		self.changed()
	})
	if err != nil && !errors.Is(err, errAssistantCloudRefused) && !errors.Is(context.Cause(ctx), errAssistantCloudEnded) {
		self.log.Warningf("[assistants]the request for this cloud computer's address came to nothing: %s", err)
	}
	func() {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		if ask.err = err; self.asked == ask {
			self.asked = nil
		}
	}()
	filed()
	select {
	case self.wake <- struct{}{}:
	default:
	}
	self.changed()
}

// Takes back what still waits, and waits until nothing of it can stand any more.
func (self *assistantCloud) endAsk() {
	ask := func() *assistantCloudAsk {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		return self.asked
	}()
	if ask == nil {
		return
	}
	ask.cancel(errAssistantCloudEnded)
	<-ask.done
	approvalId, grantId := func() (Id, []byte) {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		return ask.approvalId, ask.grantId
	}()
	if approvalId == (Id{}) {
		return
	}
	// a yes that is being filed now may land after this, and turns nothing on
	self.end(grantId)
	if err := self.backend.withdraw(approvalId); err != nil {
		self.log.V(1).Infof("[assistants]the request for this cloud computer's address wasn't taken back: %s", err)
	}
}

// See assistantsCloudHere: the address and every assistant first, then the grant.
func (self *assistantCloud) turnOff(ctx context.Context) (string, error) {
	self.turnLock.Lock()
	defer self.turnLock.Unlock()
	defer self.changed()
	self.endAsk()
	grantId, err := self.backend.grant()
	if err != nil {
		return "", err
	}
	if grantId != nil {
		self.end(grantId)
	}
	err = self.server.TurnOff(ctx)
	if grantId != nil {
		err = errors.Join(err, self.revoke(ctx, grantId))
	}
	if err != nil {
		// it is off here, and the log follows as soon as it can
		return AssistantsRefusedNotKept, nil
	}
	return "", nil
}

// See assistantsCloudHere.
func (self *assistantCloud) connect() (string, error) {
	if self.refusal() != AssistantServes {
		return AssistantsRefusedOff, nil
	}
	if err := self.server.OpenWindow(); errors.Is(err, ErrAssistantOff) {
		return AssistantsRefusedOff, nil
	} else if err != nil {
		return "", err
	}
	return "", nil
}

// Ends what waits with the computer.
func (self *assistantCloud) close() { self.endAsk() }

// The Sidecar's parts.
type sidecarAssistantCloudBackend struct {
	sidecar    *Sidecar
	assistants *Assistants
	sidecarId  Id
	host       func(ctx context.Context) (string, []string, error)
}

// Why this cloud computer doesn't serve assistants, or that it does.
func (self *sidecarAssistantCloudBackend) refusal() AssistantServeRefusal {
	return self.assistants.Refusal()
}

// The id of the grant in the log under which this computer is reached from outside.
func (self *sidecarAssistantCloudBackend) grant() ([]byte, error) {
	return self.assistants.cloudGrant(self.sidecarId)
}

// Whether the enclave may reach the internet, which also reads as no where that can't be told.
func (self *sidecarAssistantCloudBackend) internet() bool {
	internet, err := self.sidecar.EnclaveInternet()
	return err == nil && internet
}

// What files a grant for this computer's address. It fails where the network's log isn't followed on this device.
func (self *sidecarAssistantCloudBackend) filer() (*AclGrantFiler, *sidecarTlsPublishBackend, error) {
	follower := self.sidecar.ConfigFollower()
	if follower == nil || follower.AclEngine() == nil {
		return nil, nil, ErrTlsPublishUnavailable
	}
	filer := NewAclGrantFiler(self.sidecar, follower.AclEngine())
	return filer, &sidecarTlsPublishBackend{sidecar: self.sidecar, args: &TlsPublishArgs{Grants: filer}}, nil
}

// The request names this computer's address and nothing else, and the rule that takes it is the log's own
// (acl_assistant_publish.go).
func (self *sidecarAssistantCloudBackend) ask(ctx context.Context, filed func(approvalId Id, grantId []byte)) error {
	filer, backend, err := self.filer()
	if err != nil {
		return err
	}
	host, _, err := self.host(ctx)
	if err != nil {
		return err
	}
	now := self.sidecar.clock.Now()
	stored, err := filer.Action(ctx, &protocol.CanonicalAction{
		Kind: uint32(SidecarActionPublish), Version: 1, Host: host, Port: 443,
		Audience: uint32(protocol.AclAudience_ACL_AUDIENCE_PUBLIC), AppMode: uint32(protocol.AclAppMode_ACL_APP_MODE_HTTP),
	}, &AclGrantRequest{
		Subject: self.sidecarId, GrantDst: []string{"dns:" + host, "sock:tls/443/" + host}, GrantAllow: []string{"publish", "listen"},
		ExpiresMs: AclGrantNoEnd(now).UnixMilli(),
	}, now)
	if err != nil {
		return err
	}
	approvals, err := newHarnessGateApprovals(self.sidecar)
	if err != nil {
		return err
	}
	moved := make(chan struct{}, 1)
	defer approvals.AddUpdateCallback(func(approvalId Id) {
		select {
		case moved <- struct{}{}:
		default:
		}
	})()
	for {
		action, err := NewSidecarAction(stored, SidecarRiskHigh, SidecarRiskHigh, nil, nil)
		if err != nil {
			return err
		}
		action.asksPerson = true
		action.Effect = backend.grantEffect(stored)
		err = self.sidecar.Authorize(ctx, action, nil)
		pending := &ApprovalPendingError{}
		if err == nil {
			return tlsPublishOutcomeError(action.Outcome)
		}
		if !errors.As(err, &pending) {
			return err
		}
		grantId := AclGrantId(pending.ApprovalId, stored.PayloadSha256())
		filed(pending.ApprovalId, grantId[:])
		for waits := true; waits; {
			status, err := approvals.Status(pending.ApprovalId)
			if err != nil {
				return err
			}
			switch status.State {
			case ApprovalStatusPending:
				select {
				case <-moved:
				case <-ctx.Done():
					return context.Cause(ctx)
				}
			case ApprovalStatusDenied:
				return errAssistantCloudRefused
			case ApprovalStatusCancelled, ApprovalStatusExpired:
				return ErrSidecarGateDenied
			default:
				waits = false
			}
		}
	}
}

// Takes back a request for a grant that still waits for its approval.
func (self *sidecarAssistantCloudBackend) withdraw(approvalId Id) error {
	return (&sidecarTlsPublishBackend{sidecar: self.sidecar}).withdraw(context.Background(), approvalId)
}

// The incarnation's own filing for its own grant, which needs no person's confirmation (§8.8).
func (self *sidecarAssistantCloudBackend) revoke(ctx context.Context, grantId []byte) error {
	filer, _, err := self.filer()
	if err != nil {
		return err
	}
	return filer.Revoke(ctx, grantId, SidecarActUnconfirmed, nil)
}
