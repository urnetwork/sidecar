//go:build !ios_extension && !sidecar_http

// What the device role refused for a binding the host may hold too old, looked up at once (DESIGN-DETAILS 12.2.4;
// QD-161): the clients a host's compiled state binds to no device yet (the by client row), and the targets of its own
// links that were refused or got no session (the current row).
//
// A device that pairs again, as a laptop does whose desktop app opens over its running `ur daemon`, keeps its sidecar_id
// and takes a new client. Nothing in the log says so, and a current binding is read again only each
// BindingRefreshInterval, so until then every host refused all that the device's VPN component opened, and a link to the
// device kept the client it was compiled with, however it failed.
//
//	refused   the device role hands over each client it refused under a delegation that verified, with the
//	          delegation's device (device/bridge_refused_client.go). It is kept, at most RefusedClientMaxCount of them,
//	          and wakes the binding fetcher; the refusal waited on nothing
//	lookup    GET /sidecar/identity?client_id=, whose binding must verify under the identity key the config admits for
//	          the delegation's own device, and name this client. It becomes the device's current binding, or a kept one
//	          where a newer generation is held, and a compile follows
//	no answer the client waits, asked for again CompileRetryInterval later, doubling to CompileRetryMaxInterval, and at
//	          each pass a compile or another's first refusal wakes; its own next refusals meanwhile wake none
//	mismatch  api names no device for the client, another device, or a binding that does not verify: principal_mismatch
//	          is raised, once for a client while it stays refused, and nothing is kept. A later refusal asks again
//	target    the device role hands over the device a link reaches, and GET /sidecar/identity/<sidecar_id>, the
//	          device's current binding, is read again as at its refresh, waiting, bounded and tried again as a client is.
//	          Another client than the link's is another target, so the compile that follows has the link built anew. The
//	          same binding again, as of a device that is only away, or one that does not verify, changes nothing: the
//	          link stays as it is, and nothing is raised, since the link's own health row tells of it. The device role
//	          bounds how often a link asks
//
// The root never imports device/, so the device role is a BridgeRefusedClientSource here, which cli/ adapts
// device.Bridge to as it does BridgeStateSink.

package sidecar

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"slices"
	"sync"
	"time"
)

// Takes a client the device role refused, and the device whose delegation the refused contract carried.
type BridgeRefusedClientFunction func(clientId Id, sidecarId Id)

// Takes the device a link reaches, once the link was refused or got no session.
type BridgeRefusedTargetFunction func(sidecarId Id)

// What a device role is beside BridgeStateSink where it tells of what it refused. A sink that is none tells of nothing,
// and a device's new client is learned at the next refresh alone.
type BridgeRefusedClientSource interface {
	// Calls callback with each client, inside a contract's first flow, so it must not block; the returned function
	// removes it.
	AddRefusedClientCallback(callback BridgeRefusedClientFunction) func()
	// Calls callback with each link's target, on the links' own goroutine, so it must not block; the returned function
	// removes it.
	AddRefusedTargetCallback(callback BridgeRefusedTargetFunction) func()
}

// Api's answer binds a refused client to no device, or not to the one whose delegation its contract carried.
var errBridgeClientNotBound = errors.New("the client is not its delegation's device's")

// One refused client, with the device its contract's delegation names; or, with no client, a refused link's target.
type bridgeRefusedClient struct {
	clientId  Id
	sidecarId Id
}

// Whether it is a link's target, whose current binding is read, and no client.
func (self bridgeRefusedClient) linkTarget() bool {
	return self.clientId == (Id{})
}

// The component's refused clients and link targets: its registrations on the device role and those whose lookup waits.
type bridgeComponentRefusedClients struct {
	stateLock sync.Mutex
	// removes the component's callbacks from the device role; nil while none is set
	remove func()
	// oldest first
	waiting []bridgeRefusedClient

	// owned by the binding fetcher alone: when a lookup, or a read of a binding a compile waits for or that is past its
	// refresh, that got no answer is tried again, zero for none, and the clients principal_mismatch was raised for,
	// oldest first
	retry   time.Duration
	alarmed []bridgeRefusedClient
}

// Starts taking the clients and link targets sink refuses, where it tells of them. On run's goroutine, once.
func (self *BridgeComponent) followRefusedClients(sink BridgeStateSink) {
	source, ok := sink.(BridgeRefusedClientSource)
	if !ok {
		return
	}
	removeClients := source.AddRefusedClientCallback(func(clientId Id, sidecarId Id) {
		self.noteRefusedClient(bridgeRefusedClient{clientId: clientId, sidecarId: sidecarId})
	})
	removeTargets := source.AddRefusedTargetCallback(func(sidecarId Id) {
		self.noteRefusedClient(bridgeRefusedClient{sidecarId: sidecarId})
	})
	self.refusedClients.stateLock.Lock()
	defer self.refusedClients.stateLock.Unlock()
	self.refusedClients.remove = func() {
		removeClients()
		removeTargets()
	}
}

// Stops taking what the device role refuses: the component's close, once run has returned.
func (self *BridgeComponent) stopRefusedClients() {
	remove := func() func() {
		self.refusedClients.stateLock.Lock()
		defer self.refusedClients.stateLock.Unlock()
		remove := self.refusedClients.remove
		self.refusedClients.remove = nil
		return remove
	}()
	if remove != nil {
		remove()
	}
}

// Keeps a refused client or link target for its lookup and wakes the binding fetcher, never blocking. One that waits
// already wakes nothing: its pass is to come, or api did not answer and its retry is, which no further refusal brings
// forward, as each flow of a peer refused while api is away would. One past the bound is dropped: its next refusal hands
// it over again.
func (self *BridgeComponent) noteRefusedClient(refused bridgeRefusedClient) {
	added := func() bool {
		self.refusedClients.stateLock.Lock()
		defer self.refusedClients.stateLock.Unlock()
		if self.settings.RefusedClientMaxCount <= len(self.refusedClients.waiting) || slices.Contains(self.refusedClients.waiting, refused) {
			return false
		}
		self.refusedClients.waiting = append(self.refusedClients.waiting, refused)
		return true
	}()
	if !added {
		return
	}
	select {
	case self.bindingsWake <- struct{}{}:
	default:
	}
}

// Fires as the binding fetcher's next pass comes with nothing to wake it: at the retry of a lookup or a binding's read
// that got no answer, whose pass reads what fell due meanwhile too, else at refreshAt, when the first binding or the
// shares' rows are to be read again, and never later than a whole interval from now, as where the clock was set back or
// refreshAt is zero, no pass having read any.
func (self *BridgeComponent) bindingsTimer(refreshAt time.Time) <-chan time.Time {
	refresh := self.settings.BindingRefreshInterval
	if retry := self.refusedClients.retry; 0 < retry {
		return self.clock.After(min(retry, refresh))
	}
	if refreshAt.IsZero() || refresh < refreshAt.Sub(self.clock.Now()) {
		return self.clock.After(refresh)
	}
	return ClockAfterAt(self.clock, refreshAt)
}

// Looks up each refused client and link target that waits (the file's comment) and answers whether a binding was read,
// and whether one changed what a compile reads, and sets the retry, which unanswered, whether api left another read of
// this pass without an answer, asks for too. On the binding fetcher's goroutine; shareHosts is fetchBinding's.
func (self *BridgeComponent) fetchRefusedClients(api *SidecarApi, state *ConfigState, shareHosts map[Id]BridgeCompileWait, unanswered bool, now time.Time) (read bool, changed bool) {
	waiting := func() []bridgeRefusedClient {
		self.refusedClients.stateLock.Lock()
		defer self.refusedClients.stateLock.Unlock()
		return slices.Clone(self.refusedClients.waiting)
	}()
	for _, refused := range waiting {
		binding, err := func() (*BridgeBinding, error) {
			if refused.linkTarget() {
				return self.fetchRefusedTarget(api, state, shareHosts, refused.sidecarId)
			}
			return self.fetchRefusedClient(api, state, refused)
		}()
		if err != nil && !errors.Is(err, errBridgeClientNotBound) {
			unanswered = true
			if self.log.V(1).Enabled() {
				self.log.Infof("[bridge]%s no answer for a refused client or link target of %s: %v", self.args.NetworkId, refused.sidecarId, err)
			}
			continue
		}
		func() {
			self.refusedClients.stateLock.Lock()
			defer self.refusedClients.stateLock.Unlock()
			self.refusedClients.waiting = slices.DeleteFunc(self.refusedClients.waiting, func(held bridgeRefusedClient) bool { return held == refused })
		}()
		if err != nil {
			if !refused.linkTarget() {
				self.alarmRefusedClient(state, refused)
			} else if self.log.V(1).Enabled() {
				self.log.Infof("[bridge]%s no binding for a refused link target %s: %v", self.args.NetworkId, refused.sidecarId, err)
			}
			continue
		}
		self.refusedClients.alarmed = slices.DeleteFunc(self.refusedClients.alarmed, func(held bridgeRefusedClient) bool { return held == refused })
		read = true
		changed = self.bindings.Record(binding, now) || changed
	}
	switch {
	case !unanswered:
		self.refusedClients.retry = 0
	case self.refusedClients.retry == 0:
		self.refusedClients.retry = self.settings.CompileRetryInterval
	default:
		self.refusedClients.retry = min(2*self.refusedClients.retry, self.settings.CompileRetryMaxInterval)
	}
	return read, changed
}

// The binding api answers for a refused client, verified as the delegation's device's. errBridgeClientNotBound is
// api's answer that it is not; any other error is no answer.
func (self *BridgeComponent) fetchRefusedClient(api *SidecarApi, state *ConfigState, refused bridgeRefusedClient) (*BridgeBinding, error) {
	ctx, cancel := context.WithTimeout(self.ctx, self.settings.BindingFetchTimeout)
	defer cancel()
	record, err := api.GetIdentityByClient(ctx, refused.clientId)
	var refusal *SidecarApiError
	if errors.As(err, &refusal) && refusal.Status == http.StatusNotFound {
		return nil, fmt.Errorf("%w: api names none", errBridgeClientNotBound)
	}
	if err != nil {
		return nil, err
	}
	if record.SidecarId != refused.sidecarId {
		return nil, fmt.Errorf("%w: api names another", errBridgeClientNotBound)
	}
	identityKey, err := state.findIdentityKey(refused.sidecarId)
	if err != nil {
		// no source of the key answered, which says nothing of the client
		return nil, err
	}
	binding, err := VerifyBridgeBinding(record.Binding, self.args.NetworkId, refused.sidecarId, identityKey)
	if err != nil {
		return nil, fmt.Errorf("%w: %w", errBridgeClientNotBound, err)
	}
	if binding.ClientId != refused.clientId {
		return nil, fmt.Errorf("%w: a binding of another client", errBridgeClientNotBound)
	}
	return binding, nil
}

// A refused link target's current binding, as its refresh reads it. errBridgeClientNotBound is api's answer that it has
// none, or one that does not verify; any other error is no answer.
func (self *BridgeComponent) fetchRefusedTarget(api *SidecarApi, state *ConfigState, shareHosts map[Id]BridgeCompileWait, sidecarId Id) (*BridgeBinding, error) {
	binding, err := self.fetchBinding(api, state, shareHosts, sidecarId)
	var refusal *SidecarApiError
	if errors.Is(err, ErrSidecarBindingInvalid) || errors.As(err, &refusal) && refusal.Status == http.StatusNotFound {
		return nil, fmt.Errorf("%w: %w", errBridgeClientNotBound, err)
	}
	return binding, err
}

// Raises principal_mismatch for a client that is not its delegation's device's, once while it stays refused.
func (self *BridgeComponent) alarmRefusedClient(state *ConfigState, refused bridgeRefusedClient) {
	if slices.Contains(self.refusedClients.alarmed, refused) {
		return
	}
	self.refusedClients.alarmed = append(self.refusedClients.alarmed, refused)
	if past := len(self.refusedClients.alarmed) - self.settings.RefusedClientMaxCount; 0 < past {
		self.refusedClients.alarmed = slices.Delete(self.refusedClients.alarmed, 0, past)
	}
	self.emitAlarm(BridgeAlarm{
		Reason: SidecarBridgeAlarmPrincipalMismatch, N: state.Pin().GetVersion(), SidecarId: refused.sidecarId,
		Detail: "a contract under its delegation was sealed to a client that is not its own",
	})
}
