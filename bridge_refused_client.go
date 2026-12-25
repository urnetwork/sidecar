//go:build !ios_extension && !sidecar_http

// The clients a host refused because its compiled state binds them to no device yet (DESIGN-DETAILS 12.2.4's by client
// row; QD-161). A device that pairs again, as a laptop does whose desktop app opens over its running `ur daemon`, keeps
// its sidecar_id and takes a new client. Nothing in the log says so, and a current binding is read again only each
// BindingRefreshInterval, so until then every host refused all that the device's VPN component opened.
//
//	refused   the device role hands over each client it refused under a delegation that verified, with the
//	          delegation's device (device/bridge_refused_client.go). It is kept, at most RefusedClientMaxCount of them,
//	          and wakes the binding fetcher; the refusal waited on nothing
//	lookup    GET /sidecar/identity?client_id=, whose binding must verify under the identity key the config admits for
//	          the delegation's own device, and name this client. It becomes the device's current binding, or a kept one
//	          where a newer generation is held, and a compile follows
//	no answer the client waits, asked for again CompileRetryInterval later, doubling to CompileRetryMaxInterval, and at
//	          each pass a compile wakes
//	mismatch  api names no device for the client, another device, or a binding that does not verify: principal_mismatch
//	          is raised, once for a client while it stays refused, and nothing is kept. A later refusal asks again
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

// What a device role is beside BridgeStateSink where it tells of the clients it refused. A sink that is none tells of
// none, and a device's new client is learned at the next refresh alone.
type BridgeRefusedClientSource interface {
	// Calls callback with each, inside a contract's first flow, so it must not block; the returned function removes it.
	AddRefusedClientCallback(callback BridgeRefusedClientFunction) func()
}

// Api's answer binds a refused client to no device, or not to the one whose delegation its contract carried.
var errBridgeClientNotBound = errors.New("the client is not its delegation's device's")

// One refused client, with the device its contract's delegation names.
type bridgeRefusedClient struct {
	clientId  Id
	sidecarId Id
}

// The component's refused clients: its registration on the device role and those whose lookup waits.
type bridgeComponentRefusedClients struct {
	stateLock sync.Mutex
	// removes the component's callback from the device role; nil while none is set
	remove func()
	// oldest first
	waiting []bridgeRefusedClient

	// owned by the binding fetcher alone: when a lookup that got no answer is tried again, zero for none, and the
	// clients principal_mismatch was raised for, oldest first
	retry   time.Duration
	alarmed []bridgeRefusedClient
}

// Starts taking the clients sink refuses, where it tells of them. On run's goroutine, once.
func (self *BridgeComponent) followRefusedClients(sink BridgeStateSink) {
	source, ok := sink.(BridgeRefusedClientSource)
	if !ok {
		return
	}
	remove := source.AddRefusedClientCallback(self.noteRefusedClient)
	self.refusedClients.stateLock.Lock()
	defer self.refusedClients.stateLock.Unlock()
	self.refusedClients.remove = remove
}

// Stops taking the clients the device role refuses: the component's close, once run has returned.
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

// Keeps a refused client for its lookup and wakes the binding fetcher, never blocking. One past the bound is dropped:
// its next refusal hands it over again.
func (self *BridgeComponent) noteRefusedClient(clientId Id, sidecarId Id) {
	refused := bridgeRefusedClient{clientId: clientId, sidecarId: sidecarId}
	func() {
		self.refusedClients.stateLock.Lock()
		defer self.refusedClients.stateLock.Unlock()
		if len(self.refusedClients.waiting) < self.settings.RefusedClientMaxCount && !slices.Contains(self.refusedClients.waiting, refused) {
			self.refusedClients.waiting = append(self.refusedClients.waiting, refused)
		}
	}()
	select {
	case self.bindingsWake <- struct{}{}:
	default:
	}
}

// How long the binding fetcher waits for its next pass with nothing to wake it: the refresh, or the retry of a lookup
// that got no answer.
func (self *BridgeComponent) bindingsTimeout() time.Duration {
	if retry := self.refusedClients.retry; 0 < retry {
		return min(retry, self.settings.BindingRefreshInterval)
	}
	return self.settings.BindingRefreshInterval
}

// Looks up each refused client that waits (the file's comment) and answers the devices whose bindings it read, and
// whether one changed the cache. On the binding fetcher's goroutine.
func (self *BridgeComponent) fetchRefusedClients(api *SidecarApi, state *ConfigState, now time.Time) (read []Id, changed bool) {
	waiting := func() []bridgeRefusedClient {
		self.refusedClients.stateLock.Lock()
		defer self.refusedClients.stateLock.Unlock()
		return slices.Clone(self.refusedClients.waiting)
	}()
	unanswered := false
	for _, refused := range waiting {
		binding, err := self.fetchRefusedClient(api, state, refused)
		if err != nil && !errors.Is(err, errBridgeClientNotBound) {
			unanswered = true
			if self.log.V(1).Enabled() {
				self.log.Infof("[bridge]%s no answer for a refused client of %s: %v", self.args.NetworkId, refused.sidecarId, err)
			}
			continue
		}
		func() {
			self.refusedClients.stateLock.Lock()
			defer self.refusedClients.stateLock.Unlock()
			self.refusedClients.waiting = slices.DeleteFunc(self.refusedClients.waiting, func(held bridgeRefusedClient) bool { return held == refused })
		}()
		if err != nil {
			self.alarmRefusedClient(state, refused)
			continue
		}
		self.refusedClients.alarmed = slices.DeleteFunc(self.refusedClients.alarmed, func(held bridgeRefusedClient) bool { return held == refused })
		read = append(read, refused.sidecarId)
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
	binding, err := VerifyBridgeBinding(record.Binding, self.args.NetworkId, refused.sidecarId, state.IdentityKey(refused.sidecarId))
	if err != nil {
		return nil, fmt.Errorf("%w: %w", errBridgeClientNotBound, err)
	}
	if binding.ClientId != refused.clientId {
		return nil, fmt.Errorf("%w: a binding of another client", errBridgeClientNotBound)
	}
	return binding, nil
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
