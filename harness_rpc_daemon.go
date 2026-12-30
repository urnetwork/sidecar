//go:build !ios_extension && !sidecar_http && !js && (!ios || macos) && !android && (!sdk_mobile_bind || macos || (darwin && !ios))

// The daemon's harness-rpc mode (DESIGN-COMPUTE §7.10, §15.1's `ur harness rpc`; HARN-M14-02): `ur harness rpc` relays
// its stdio to the daemon after a hello of {mode: harness-rpc, version, cwd, pid, network?, rpc_mode, rpc_harness,
// ur_confirmed?} (daemon_hello.go), and the session then carries the attach link's RPC lines both ways, which the
// network's Harness serves through HarnessRpcServer. This is the receiving end's local join. An SSH session's join,
// SSH's server verifying the session's origin@ur.io statement outside the agents' container (§12.5), hands the same
// server a link whose header SSH verified; that join is SSH's to build, and nothing here stands in for it.
//
// A local session's header is the daemon's reading, never a line's: the caller is this device's own sidecar, and its
// one origin, carried, is the person's where ur relays what the person typed at the terminal (the hello's ur_confirmed)
// and no harness process is among its ancestors (Sidecar.HarnessAncestor, the closed reading where they cannot be
// read), else an unknown run's, as harness.prompt reads a control call's (§7.10's origin). The session stays admitted
// while the daemon hosts the network's Sidecar and that Sidecar's Harness: the daemon's peer check already confined it
// to this uid (§5.8), as every control method is.
//
// The link's two modes are served on the ur Harness: the management mode through HarnessRpcServer, and one session's
// mode, the person's alone, in harness_rpc_daemon_session.go. Any harness but ur is no such harness: no enclave runs PiG
// (DESIGN-SECOND-PASS entry 22, D-HIMP-7, D-HIMP-20). A session this daemon cannot serve is answered in the link's own
// protocol, a failed response to its first line, naming nothing it sent.

package sidecar

import (
	"context"
	"errors"
	"io"
)

// What the daemon serves one harness-rpc session on.
type harnessRpcDaemonTarget struct {
	harness *Harness
	// This device's own sidecar on the session's network: the local caller.
	sidecarId Id
	// A harness process is among the caller's ancestors, or they cannot be read: no line it relays is the person's.
	underHarness bool
	// Whether the daemon still hosts this Harness for the session's network.
	current func() bool
	// Opens the session of a hello that names none, for the person who typed it.
	open func(ctx context.Context) (*harnessAgent, error)
	// The network's recorded runs, nil where this daemon reads none.
	runs harnessRpcDaemonRuns
}

// Finds the Harness a hello reaches, refusing one that reaches none.
type harnessRpcDaemonResolve func(ctx context.Context, hello *DaemonHello) (*harnessRpcDaemonTarget, error)

var (
	// The hosted network's sidecar has no identity yet, so it cannot be a link's caller.
	errHarnessRpcDaemonNoIdentity = errors.New("this device has no sidecar identity on that network yet")
	// The network the session named is not hosted here.
	errHarnessRpcDaemonNotHosted = errors.New("that network is not hosted here")
)

// The harness-rpc mode's handler on daemon, which ur daemon registers with RegisterMode: each session reaches the
// Harness of the network its hello names, else §5.8's network.
func NewHarnessRpcDaemonMode(daemon *Daemon) DaemonModeHandler {
	return newHarnessRpcDaemonMode(func(ctx context.Context, hello *DaemonHello) (*harnessRpcDaemonTarget, error) {
		networkId, err := daemon.ResolveNetwork(hello, hello.Network)
		if err != nil {
			return nil, err
		}
		sidecar, ok := daemon.SidecarForNetwork(networkId)
		if !ok {
			return nil, errHarnessRpcDaemonNotHosted
		}
		identity := sidecar.Identity()
		if identity == nil || identity.SidecarId == (Id{}) {
			return nil, errHarnessRpcDaemonNoIdentity
		}
		harness, err := sidecar.Harness()
		if err != nil {
			return nil, err
		}
		call := &DaemonCall{Hello: hello, NetworkId: networkId, Sidecar: sidecar}
		current := func() bool {
			hosted, ok := daemon.SidecarForNetwork(networkId)
			if !ok || hosted != sidecar {
				return false
			}
			now, err := hosted.Harness()
			return err == nil && now == harness
		}
		return &harnessRpcDaemonTarget{
			harness:      harness,
			sidecarId:    identity.SidecarId,
			underHarness: harnessDaemonHostedAncestor(ctx, call, daemon.Sidecars, (*Sidecar).HarnessAncestor),
			current:      current,
			open: func(ctx context.Context) (*harnessAgent, error) {
				return harness.openRpcSession(ctx, hello.Cwd, sidecar.ConfirmedStatements(daemon.PresencePrompt(sidecar)))
			},
			runs: &harnessRpcSidecarRuns{sidecar: sidecar, sidecarId: identity.SidecarId, current: current},
		}, nil
	})
}

// The handler over resolve.
func newHarnessRpcDaemonMode(resolve harnessRpcDaemonResolve) DaemonModeHandler {
	return func(ctx context.Context, hello *DaemonHello, stream io.ReadWriter) error {
		link := &harnessRpcDaemonLink{stream: stream, header: HarnessAttachUnknownHeader(Id{})}
		refuse := func(message string) error {
			NewHarnessRpcCodec(link, HarnessRpcReceiver, nil).RefuseHello(message)
			return ErrHarnessRpcRefused
		}
		if hello == nil || hello.Mode != DaemonModeHarnessRpc {
			return refuse("not a harness-rpc session")
		}
		mode := HarnessRpcMode(hello.RpcMode)
		switch {
		case mode != HarnessRpcModeManage && mode != HarnessRpcModeSession:
			return refuse("no such link mode")
		case hello.RpcHarness != HarnessRpcHarnessUr:
			return refuse("no such harness")
		}
		target, err := resolve(ctx, hello)
		if err != nil {
			return refuse(err.Error())
		}
		origin := HarnessUnknownOrigin("")
		if hello.Confirmed && !target.underHarness {
			origin = HarnessPersonOrigin()
		}
		link.header = &HarnessAttachHeader{SidecarId: target.sidecarId, Mode: HarnessAttachModeCarried, Origin: origin}
		if mode == HarnessRpcModeSession {
			if origin.Kind != HarnessOriginPerson {
				return refuse(errHarnessRpcSessionPerson.Error())
			}
			agent, opened, err := target.session(ctx, hello.RpcSession)
			if err != nil {
				return refuse(HarnessSanitizeLine(err.Error()))
			}
			if opened {
				defer agent.closeUnused()
			}
			return target.serveSession(ctx, link, agent)
		}
		server, err := NewHarnessRpcServer(target.harness, func(ctx context.Context, admitted HarnessAttachLink, peer Id, harness *Harness) error {
			if admitted != HarnessAttachLink(link) || peer != target.sidecarId || harness != target.harness || !target.current() {
				return ErrHarnessRpcRefused
			}
			return nil
		})
		if err != nil {
			return refuse("this Harness cannot be managed")
		}
		return server.ServeManage(ctx, link)
	}
}

// A harness-rpc session's stream as an attach link, under the header the daemon read for it. Close ends the session's
// connection, which unblocks a pending Read or Write; the daemon closes it again when the session ends.
type harnessRpcDaemonLink struct {
	stream io.ReadWriter
	// set once before the link is served, then only read
	header *HarnessAttachHeader
}

// Reads what the relay sent.
func (self *harnessRpcDaemonLink) Read(p []byte) (int, error) {
	return self.stream.Read(p)
}

// Writes for the relay.
func (self *harnessRpcDaemonLink) Write(p []byte) (int, error) {
	return self.stream.Write(p)
}

// The session's header, a copy.
func (self *harnessRpcDaemonLink) Header() *HarnessAttachHeader {
	header := *self.header
	if self.header.Origin != nil {
		origin := *self.header.Origin
		header.Origin = &origin
	}
	return &header
}

// Ends the session's connection where the stream has one to end.
func (self *harnessRpcDaemonLink) Close() error {
	if closer, ok := self.stream.(io.Closer); ok {
		return closer.Close()
	}
	return nil
}
