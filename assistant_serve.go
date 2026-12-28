//go:build !ios_extension && !sidecar_http && !js && !ios && !android && !sdk_mobile_bind

// A Sidecar's own server of outside assistants (assistant_server.go), which the daemon starts with the MCP server's tools:
// `ur daemon` on Linux, Windows and a Mac, and the same daemon inside a desktop app.

package sidecar

import (
	"context"
	"io"
	"net/http"
	"time"

	cryptorand "crypto/rand"
)

// Starts the server, a component of the Sidecar, which ends it at its close, or at the answer. It serves nobody until the
// person turned it on at this computer.
func (self *Sidecar) ServeAssistants(ctx context.Context, tools AssistantTools) (func(), error) {
	assistants, err := self.Assistants()
	if err != nil {
		return nil, err
	}
	return self.serveAssistants(ctx, assistants, tools, nil)
}

// ServeAssistants in a person's cloud computer, whose switch their other devices turn (assistant_cloud.go).
func (self *Sidecar) ServeCloudAssistants(ctx context.Context, tools AssistantTools) (func(), error) {
	assistants, err := self.Assistants()
	if err != nil {
		return nil, err
	}
	changed := func() { self.emitEvent(SidecarEvent{Kind: SidecarEventAssistants}) }
	return self.serveAssistants(ctx, assistants, tools, newAssistantCloud(changed, self.settings.ClockOrReal(), self.log))
}

// cloud is nil on a person's own computer.
func (self *Sidecar) serveAssistants(ctx context.Context, assistants *Assistants, tools AssistantTools, cloud *assistantCloud) (func(), error) {
	networkId, identity := self.enrolledNetworkId(), self.currentIdentity()
	if networkId == nil || identity == nil {
		return nil, ErrSidecarNoIdentity
	}
	names := func(ctx context.Context) (string, []string, error) {
		component := self.tlsComponent()
		if component == nil || component.names == nil {
			return "", nil, ErrTlsComponentAbsent
		}
		names, err := component.names(ctx)
		if err != nil {
			return "", nil, err
		}
		host := AssistantHost(*networkId, identity.SidecarId, names.Scope)
		serverNames, err := tlsPublishServerNames(host, names)
		return host, serverNames, err
	}
	refusal, announce := assistants.Refusal, assistants.announce
	if cloud != nil {
		cloud.backend = &sidecarAssistantCloudBackend{sidecar: self, assistants: assistants, sidecarId: identity.SidecarId, host: names}
		refusal = cloud.refusal
		// it has no key to the person's own repo: their devices read the log, and ask it
		announce = func(ctx context.Context, on bool, address string) error { return nil }
	}
	server := newAssistantServer(ctx, &assistantServerArgs{
		NetworkId: *networkId,
		SidecarId: identity.SidecarId,
		Store: func() (SidecarStore, error) {
			return self.LocalStore().Directory(assistantComponentName, assistantComponentName)
		},
		Random:  cryptorand.Reader,
		Tools:   tools,
		Refusal: refusal,
		Host:    names,
		Publish: func(ctx context.Context, host string, handler http.Handler, held func(now time.Time) bool) (io.Closer, error) {
			return self.serveAssistantPublish(ctx, host, handler, held)
		},
		Authorize: func(ctx context.Context, action *SidecarAction) error { return self.Authorize(ctx, action, nil) },
		Approvals: func() (HarnessApprovals, error) { return newHarnessGateApprovals(self) },
		Holds:     self.standingFinishHolds,
		Tell:      self.tellStandingFinishEnded,
		Announce:  announce,
		Changed:   func() { self.emitEvent(SidecarEvent{Kind: SidecarEventAssistants}) },
		Settings:  DefaultAssistantServerSettings(),
		Clock:     self.settings.ClockOrReal(),
		Log:       self.log,
	})
	unregister := self.registerEffectLookup(SidecarActionAssistantUse, server.lookup, true)
	context.AfterFunc(server.ctx, func() {
		if unregister != nil {
			unregister()
		}
	})
	remove, err := self.AddComponent(server)
	if err != nil {
		server.Close()
		return nil, err
	}
	here := assistantsHere(server)
	assistants.here.Store(&here)
	server.start()
	self.emitEvent(SidecarEvent{Kind: SidecarEventAssistants})
	if cloud == nil {
		return func() {
			assistants.here.CompareAndSwap(&here, nil)
			remove()
		}, nil
	}
	cloud.server = here
	followCtx, cancel := context.WithCancel(server.ctx)
	done := make(chan struct{})
	go func() {
		defer close(done)
		cloud.run(followCtx)
	}()
	remote := assistantsCloudHere(cloud)
	assistants.cloud.Store(&remote)
	return func() {
		assistants.cloud.Store(nil)
		cancel()
		<-done
		cloud.close()
		remove()
	}, nil
}
