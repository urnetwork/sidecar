//go:build !js && !ios && !android && !sdk_mobile_bind && !sidecar_http && !ios_extension

// This role needs a working local engine even while its SEARCH designation
// is pending. No handler or feature bit appears before the signed grant.
package sidecar

import (
	"context"

	"github.com/urnetwork/sidecar/protocol"
)

// Own the local server, immutable cache view and dispatcher together.
func (self *enclaveIndexerHost) search(env *SidecarEnv) {
	defer self.workers.Done()
	defer self.cancel()
	running := self.running
	if !running.settings.Search.RemoteServe {
		return
	}
	budget, err := NewSidecarRemoteBudget(running.settings.Search, running.clock)
	if err != nil {
		return
	}
	host := &daemonSearchRemoteHost{searchRemoteHostAuthority: newSearchRemoteHostAuthority(running, self.identity.NetworkId), budget: budget.For(running)}
	for self.ctx.Err() == nil {
		if self.live() {
			registration, err := host.open()
			if err == nil {
				defer registration.close()
				self.serveSearch(host, env.Subprotocol, registration)
				return
			}
		}
		select {
		case <-self.ctx.Done():
			return
		case <-running.clock.After(running.settings.Search.ServeRecheckInterval):
		}
	}
}

// Only a current verified engine can back a remote query. Its registration
// is required while designated, including after a registration failure.
func (self *enclaveIndexerHost) serveSearch(host *daemonSearchRemoteHost, dispatcher searchServeDispatcher, registration *searchServeRegistration) {
	if !self.live() || !registration.current() {
		return
	}
	installed, err := self.running.searchEngine()
	engine, ok := installed.(*SearchEngine)
	if err != nil || !ok || engine == nil {
		return
	}
	available := func() bool {
		engine.stateLock.Lock()
		closed := engine.closed
		engine.stateLock.Unlock()
		return !closed && self.live() && registration.current()
	}
	component := newSearchServeComponent(self.running, &DaemonSearchServe{
		Designated: func() bool { return available() && host.designated() },
		Services:   host.services,
		Handler: func(ctx context.Context, request *SubprotocolRequest) ([]byte, error) {
			if !available() {
				return nil, &SubprotocolError{Code: protocol.ErrorCode_ERR_UNAVAILABLE}
			}
			return registration.handler(ctx, request)
		},
	})
	registered := component.apply(dispatcher, nil)
	self.stateLock.Lock()
	self.searchUp = func() bool {
		if !available() {
			return false
		}
		if !host.designated() {
			return true
		}
		component.stateLock.Lock()
		defer component.stateLock.Unlock()
		return component.registrations == 1
	}
	self.stateLock.Unlock()
	component.followRegistration(self.ctx, dispatcher, registered)
}
