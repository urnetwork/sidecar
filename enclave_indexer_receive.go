//go:build !js && !ios && !android && !sdk_mobile_bind && !sidecar_http && !ios_extension

// One private receiver on the authenticated network. The indexer does
// not run an outbox, personal mail workers, a direct MX or a local SMTP port.
package sidecar

import (
	"context"
	"time"
)

// Wait for a generation's own socket registrar and verified dependencies.
// A missing grant, delayed key or Team notice holds reception independently.
func (self *enclaveIndexerHost) listen(env *SidecarEnv) {
	defer self.workers.Done()
	defer self.cancel()
	client, err := self.running.Mail()
	if err != nil {
		return
	}
	client.stateLock.Lock()
	if client.componentRun != nil || client.closed {
		client.stateLock.Unlock()
		return
	}
	run := &mailComponentRun{env: env, ctx: self.ctx, cancel: self.cancel}
	client.componentRun = run
	client.stateLock.Unlock()
	defer client.Close()
	for self.ctx.Err() == nil {
		if self.live() && self.receiverSocket(env) && client.bindFromSidecar(self.ctx, env) {
			binding, _, err := client.bound()
			if err == nil && self.mailBound(env, binding) {
				if self.receive(client, run, binding) {
					return
				}
			}
		}
		select {
		case <-self.ctx.Done():
			return
		case <-self.running.clock.After(client.settings.UnboundCheckInterval):
		}
	}
}

// Confirms that the registrar still uses the same client and dispatcher.
func (self *enclaveIndexerHost) receiverSocket(env *SidecarEnv) bool {
	sockets := self.running.socketComponent()
	if sockets == nil {
		return false
	}
	current, policy, _ := sockets.current()
	return current != nil && current.identity != nil && current.ctx.Err() == nil && current.identity.equal(self.identity) &&
		current.subprotocol == env.Subprotocol && current.sidecarApi == env.SidecarApi && policy != nil
}

// The ACL engine and EVS client must still be those of this generation.
func (self *enclaveIndexerHost) mailBound(env *SidecarEnv, binding *MailBinding) bool {
	follower := self.running.ConfigFollower()
	if follower == nil || binding == nil || binding.Evs == nil || binding.Gkm == nil || binding.Engine == nil ||
		binding.Api != env.SidecarApi || binding.Config == nil || binding.IndexerServices == nil || !self.receiverSocket(env) {
		return false
	}
	engine, client := follower.StandingPolicy()
	return client != nil && engine == binding.Engine && binding.Evs == self.running.EvsClient() && self.live()
}

// The ordinary receiver implements the key pass, ticket checks and drain.
// Its separate listen and stream gates outlive the first successful probe.
func (self *enclaveIndexerHost) receive(client *MailClient, run *mailComponentRun, binding *MailBinding) bool {
	config, err := client.mailConfig()
	if err != nil {
		return false
	}
	gate := client.indexerServingGate(binding)
	gate.State = func() (*ConfigState, error) {
		if !self.mailBound(run.env, binding) {
			return nil, ErrEnclaveIndexerUnavailable
		}
		return self.admission()
	}
	receiver, closeParts, err := newMailSidecarReceiverFactory(self.running)(&mailReceiverFactoryArgs{
		Indexer: gate, Evs: binding.Evs, Config: config, Api: binding.Api, Store: client.store, Settings: client.settings.Receive,
		Clock: client.clock, Log: client.log, Asks: client.receiverAsks,
	})
	if err != nil {
		return false
	}
	defer closeParts()
	// before the first listen, or an incarnation that has just started would take a blocked sender's mail
	client.loadFirstMailBlocks(run.ctx)
	if !self.startReceiver(client, run, binding, receiver) {
		return false
	}
	self.followBlockSets(client, run, receiver)
	return true
}

// Keeps the block sets shared with this enclave until receiver ends, as the mail component's passes do for a device
// (passMailBlocks): at each share or new set it hears of, and every CheckInterval. The wizard's own records are a member's
// devices' alone, so that a pass ends before them here.
func (self *enclaveIndexerHost) followBlockSets(client *MailClient, run *mailComponentRun, receiver *MailReceiver) {
	defer client.watchMailBlocks(run)()
	for {
		// read before the pass, so a set that arrives meanwhile is not slept through
		changed := func() chan struct{} {
			client.stateLock.Lock()
			defer client.stateLock.Unlock()
			return client.changed
		}()
		wait := client.settings.CheckInterval
		if retry := client.passMailBlocks(run); 0 < retry && retry < wait {
			wait = retry
		}
		select {
		case <-receiver.done:
			return
		case <-changed:
		case <-client.clock.After(wait):
		}
	}
}

// The local health probe follows this exact receiver: it is up once it may listen and the mail edge has its registration,
// which a Team's 24 hours don't hold back, and it receives once its key is live too. So a start isn't running, and isn't
// charged, before the edge has it, and no member is told that it receives while it can't.
func (self *enclaveIndexerHost) startReceiver(client *MailClient, run *mailComponentRun, binding *MailBinding, receiver *MailReceiver) bool {
	gate := receiver.args.Indexer
	if gate == nil || receiver.runDirect != nil {
		return false
	}
	listen := receiver.args.Listen
	receiver.args.Listen = func(ctx context.Context, address string, settings *SocketListenSettings) (MailReceiverListener, error) {
		if !self.mayRegister(ctx, binding.Api, gate) {
			return nil, ErrEnclaveIndexerUnavailable
		}
		return listen(ctx, address, settings)
	}
	// A refused listen is retried by Start itself. Until it succeeds
	// the receiver cannot publish a live key or accept any message.
	if !self.mailBound(run.env, binding) {
		return false
	}
	_ = receiver.Start(run.ctx)
	client.stateLock.Lock()
	run.receiver = receiver
	client.stateLock.Unlock()
	self.stateLock.Lock()
	self.mailUp = func() (bool, bool) {
		select {
		case <-receiver.done:
			return false, false
		default:
		}
		if !self.mailBound(run.env, binding) {
			return false, false
		}
		allowed, startTime, err := gate.reception(self.running.clock.Now())
		if err != nil {
			return false, false
		}
		return enclaveIndexerMailHealth(receiver.Status(), allowed, startTime)
	}
	self.stateLock.Unlock()
	return true
}

// What a receiver's own status and its gate's answer (EnclaveIndexerServingGate.reception) come to: whether it's up, and
// whether it receives now.
func enclaveIndexerMailHealth(status MailReceiverStatus, allowed bool, startTime time.Time) (bool, bool) {
	up := status.Listening && (allowed || !startTime.IsZero())
	return up, up && allowed && status.Serving
}

// MailStatus can refuse a registration. It cannot prove local health.
func (self *enclaveIndexerHost) mayRegister(ctx context.Context, api MailApi, gate *EnclaveIndexerServingGate) bool {
	if ctx.Err() != nil || !self.live() {
		return false
	}
	state, err := gate.State()
	if err != nil || state == nil {
		return false
	}
	ok, _ := gate.eligible(state, self.running.clock.Now())
	if !ok || !gate.MayListen() {
		return false
	}
	status, err := api.MailStatus(ctx)
	if err != nil || status == nil || !status.Enabled {
		return false
	}
	current, err := gate.State()
	if err != nil || current == nil || state.n != current.n || state.chain != current.chain {
		return false
	}
	ok, _ = gate.eligible(current, self.running.clock.Now())
	return ok && gate.MayListen() && ctx.Err() == nil && self.live()
}
