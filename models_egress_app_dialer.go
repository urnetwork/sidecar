//go:build !ios_extension && !sidecar_http && (!js || (wasm && sidecar_page))

// Native and full Worker calls share the core's selected exit.
// A named exit gets a dedicated network link. No packets go through the
// forwarding host and the window has no local fallback (§30.8).
package sidecar

import (
	"context"
	"net/netip"
	"sync"
	"sync/atomic"
	"time"

	"github.com/urnetwork/connect"
	"github.com/urnetwork/connect/protocol"

	"github.com/urnetwork/sidecar/protocol/bridge"
)

// The verified choice and generation held by the core until the window ends.
type sidecarExitWindow interface {
	Context() context.Context
	Link() (*bridge.BridgeRuleLink, Id, Id, Id)
	Sign(context.Context, *bridge.WindowDelegation) ([]byte, error)
	TargetKey(context.Context, connect.Id, connect.Id) ([]byte, error)
	Generator(context.Context, connect.Id) (connect.MultiClientGenerator, error)
	Close()
}

// Only one dedicated model link per app core, including one opening or
// closing. Contenders retry their own choice within the model's wait.
type sidecarModelExits struct {
	bridge AppBridge
	local  *Sidecar
	open   func(context.Context, string) (sidecarExitWindow, error)
	busy   atomic.Bool
}

// Install on an in-process backend or the full page Worker. Removing an old dialer cannot
// remove a replacement. The core itself joins its sessions at shutdown.
func InstallAppModelExits(ctx context.Context, local *Sidecar, links AppBridge) error {
	if local == nil || links == nil || links.AllowsDirectLink() {
		return ErrServiceEgressUnavailable
	}
	exits := &sidecarModelExits{local: local, bridge: links, open: func(ctx context.Context, selector string) (sidecarExitWindow, error) {
		return local.OpenModelExit(ctx, selector)
	}}
	remove, err := local.InstallSidecarEgressExitDialer(exits)
	if err != nil {
		return err
	}
	context.AfterFunc(ctx, remove)
	return nil
}

// Open only the one exit named in the verified compile. Closing the link
// gives its slot back after the last build and the config subscription end.
func (self *sidecarModelExits) OpenExit(ctx context.Context, selector string, receive connect.ReceivePacketFunction) (SidecarEgressLink, error) {
	if ctx.Err() != nil || !self.busy.CompareAndSwap(false, true) {
		return nil, ErrServiceEgressUnavailable
	}
	window, err := self.open(ctx, selector)
	if err != nil {
		self.busy.Store(false)
		return nil, err
	}
	ready := false
	defer func() {
		if !ready {
			window.Close()
			self.busy.Store(false)
		}
	}()
	rule, networkId, subjectId, clientId := window.Link()
	target, targetErr := IdFromBytes(rule.GetTargetSidecarId())
	peer, peerErr := IdFromBytes(rule.GetTargetClientId())
	if targetErr != nil || peerErr != nil || target == (Id{}) || peer == (Id{}) ||
		networkId == (Id{}) || subjectId == (Id{}) || clientId == (Id{}) || selector != "sidecar:"+target.String() ||
		window.Context().Err() != nil || self.bridge == nil || self.bridge.AllowsDirectLink() {
		return nil, ErrServiceEgressUnavailable
	}
	client, closeLink, err := self.bridge.OpenAppLink(window.Context(), networkId.Bytes(), subjectId.Bytes(), rule,
		window.Sign, window.TargetKey, window.Generator, receive, ErrServiceEgressUnavailable)
	if err != nil {
		return nil, ErrServiceEgressUnavailable
	}
	ready = true
	return &sidecarModelLink{
		window: window, client: client, closeLink: closeLink, target: peer,
		source: connect.SourceId(connect.Id(clientId)), release: func() { self.busy.Store(false) },
	}, nil
}

// The chosen exit's addresses must be excluded before sending traffic.
func (self *sidecarModelExits) ExitAddresses(ctx context.Context, link SidecarEgressLink) ([]netip.Addr, bool) {
	return self.local.SidecarEgressExitAddresses(ctx, link)
}

// The window and its one link have the same lifetime. Only Close releases
// admission, even if the generation has already ended.
type sidecarModelLink struct {
	window    sidecarExitWindow
	client    func() connect.UserNatClient
	closeLink func()
	target    Id
	source    connect.TransferPath
	release   func()
	closeOnce sync.Once
}

// Packets name the core's own current client.
func (self *sidecarModelLink) Source() connect.TransferPath { return self.source }

// Only contracts with this network's exit carry the window.
func (self *sidecarModelLink) ProvideMode() protocol.ProvideMode { return protocol.ProvideMode_Network }

// Takes the packet on success only. Refuse before a build, after a
// withdrawal, or if the caller changed the source or contract mode.
func (self *sidecarModelLink) SendPacket(source connect.TransferPath, mode protocol.ProvideMode, packet []byte, timeout time.Duration) bool {
	if self.window.Context().Err() != nil || source != self.source || mode != self.ProvideMode() {
		return false
	}
	client := self.client()
	return client != nil && client.SendPacket(source, mode, packet, timeout)
}

// The target is fixed from admission and withdrawn as soon as authority ends.
func (self *sidecarModelLink) Exit() (Id, string, bool, <-chan struct{}) {
	ctx := self.window.Context()
	changed := ctx.Done()
	if ctx.Err() != nil {
		return Id{}, "", true, nil
	}
	return self.target, "", true, changed
}

// Join any in-progress client build before another window can open.
func (self *sidecarModelLink) Close() {
	self.closeOnce.Do(func() {
		self.window.Close()
		self.closeLink()
		self.release()
	})
}
