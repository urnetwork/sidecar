//go:build !ios_extension && !sidecar_http && !js && (!ios || macos) && !android && (!sdk_mobile_bind || macos || (darwin && !ios))

// A Sidecar's own server of outside assistants (assistant_server.go), which the daemon starts with the MCP server's tools:
// `ur daemon` on Linux, Windows and a Mac, and the same daemon inside a desktop app. A Mac's app has no daemon and starts it
// over its own Sidecar (mcp's outside_own.go).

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

// Serves outside assistants with tools for whom this Sidecar is signed in as: now, and again after a sign-in, since what
// hosts it runs before the first one, and a sign-out ends whom it was for. The answer ends it. The one start of a daemon
// and of a Mac's app. A server that does not start leaves the Sidecar otherwise as it was, and the app says that this
// computer can't serve now.
func (self *Sidecar) FollowAssistants(ctx context.Context, tools AssistantTools) func() {
	ctx, cancel := context.WithCancel(ctx)
	changed := make(chan struct{}, 1)
	unwatch := self.AddEventCallback(func(event SidecarEvent) {
		if event.Kind == SidecarEventState {
			select {
			case changed <- struct{}{}:
			default:
			}
		}
	})
	served, end := (*SidecarIdentity)(nil), func() {}
	follow := func() {
		identity := self.Identity()
		if identity == nil && served == nil || identity != nil && served != nil && identity.NetworkId == served.NetworkId && identity.SidecarId == served.SidecarId {
			return
		}
		end()
		served, end = nil, func() {}
		if identity == nil {
			return
		}
		remove, err := self.ServeAssistants(ctx, tools)
		if err != nil {
			self.log.Warningf("[assistants]the server does not start: %s", err)
			return
		}
		served, end = identity, remove
	}
	follow()
	done := make(chan struct{})
	go func() {
		defer close(done)
		defer func() { end() }()
		for {
			select {
			case <-changed:
				follow()
			case <-ctx.Done():
				return
			}
		}
	}()
	return func() {
		unwatch()
		cancel()
		<-done
	}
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
