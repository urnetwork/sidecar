// The control route of root's own sessions on an enclave (DESIGN-COMPUTE §26.4's Enclaves, §12.8, §11.10, D-LSTN-9;
// ENC-1, SCOPE-5): what `ur bridge expose :<port>=<container address>:<port>` reaches when the enclave's person runs it
// as root, by "map it" or by `ur ssh <enclave> --user root`. The enclave's build alone opens it (cmd_enclave_daemon.go).
//
//	who       a process of the daemon's own uid in the daemon's own namespaces: the socket is 0600 in a 0700 directory
//	          under the enclave's /run, whose peer the daemon checks (sidecar.Daemon), so a root session reaches it,
//	          which a person alone opens, and the agents' container, another mount and user namespace, never does. The
//	          container's socket serves none of this
//	what      bridge.expose, and of it one port mapped onto the agents' container's address, and bridge.close, which
//	          withdraws a rule of this enclave's own and widens nothing: a route, an exit, a forward, another target and
//	          every other method are refused
//	approval  every map waits for the sponsor on a device of theirs (I-8): no call is ever taken as confirmed, whatever
//	          it says, since nothing on an enclave can show who typed it, and no standing rule of the network's that
//	          covers the enclave's ports stands in for the sponsor
//	client    ur in the enclave's image dials this socket where it stands and the container's where it does not
//
// Safe for concurrent use.

package main

import (
	"context"
	"errors"
	"fmt"
	"io/fs"
	"net/netip"
	"os"

	"github.com/urnetwork/sidecar"
)

// What the control route refuses of an expose.
var errUrEnclaveControlExpose = errors.New("on an enclave ur bridge expose maps one port of its agents' container: :<port>=<container address>:<port>")

// The root control socket's path in the enclave's image (sidecar.EnclaveSettings.ControlSocketPath), empty in every
// other build.
var urEnclaveControlPath string

// The socket ur dials in the enclave's image: root's control route where its socket stands, else the container's.
func urEnclaveImageSocketPath(controlPath string, containerPath string) string {
	if controlPath != "" {
		if info, err := os.Lstat(controlPath); err == nil && info.Mode().Type() == fs.ModeSocket {
			return controlPath
		}
	}
	return containerPath
}

// What startUrEnclaveControl serves over.
type urEnclaveControlArgs struct {
	Instance string
	// The enclave's network and its Sidecar.
	NetworkId sidecar.Id
	Sidecar   *sidecar.Sidecar
	Bridges   *urBridgeDaemon
	// The agents' container's address, the one target a map may name.
	Container netip.Addr
	// The socket, in a directory of its own, and a private directory for the daemon's lock.
	SocketPath     string
	StateDirectory string
	Local          *sidecar.SidecarLocalSettings
	Clock          sidecar.Clock
	Log            sidecar.Logger
}

// A running control route.
type urEnclaveControl struct {
	// closed once it serves no more
	done chan struct{}
	// ends it, joined
	close func()
}

// Opens the control route and serves it until ctx ends or close.
func startUrEnclaveControl(ctx context.Context, args *urEnclaveControlArgs) (*urEnclaveControl, error) {
	if !args.Container.IsValid() || args.SocketPath == "" || args.Sidecar == nil {
		return nil, fmt.Errorf("%w: a control route with no container, socket or network", sidecar.ErrEnclaveDaemonUnavailable)
	}
	daemon, err := sidecar.NewDaemon(ctx, &sidecar.DaemonSettings{
		Instance: args.Instance, StateDirectory: args.StateDirectory, SocketPath: args.SocketPath,
		Local: args.Local, Version: sidecar.Version, Clock: args.Clock, Log: args.Log,
	})
	if err != nil {
		return nil, err
	}
	bridges, err := newUrDaemonBridges(args.Bridges, func(*sidecar.DaemonLocalListenArgs) (*sidecar.DaemonLocalListener, error) {
		return nil, errUrEnclaveControlExpose
	})
	if err == nil {
		err = daemon.AddSidecar(args.NetworkId, args.Sidecar)
		for _, method := range urEnclaveControlMethods(bridges, args.Container) {
			err = errors.Join(err, daemon.RegisterMethod(method))
		}
	}
	if err != nil {
		if bridges != nil {
			bridges.Close()
		}
		daemon.Close()
		return nil, err
	}
	control := &urEnclaveControl{done: make(chan struct{})}
	go func() {
		defer close(control.done)
		defer bridges.Close()
		_ = daemon.Run()
	}()
	control.close = func() {
		// the enclave's Sidecar is its boot's to close
		daemon.RemoveSidecar(args.NetworkId)
		daemon.Close()
		<-control.done
	}
	return control, nil
}

// bridge.expose and bridge.close as the control route takes them (the file's what and approval rows).
func urEnclaveControlMethods(bridges *sidecar.DaemonBridges, container netip.Addr) []*sidecar.DaemonMethod {
	origin := func() *sidecar.BridgeFileOrigin {
		return &sidecar.BridgeFileOrigin{Act: sidecar.SidecarActUnconfirmed, AsksPerson: true}
	}
	control := func(call *sidecar.DaemonCall) bool {
		return call.Hello != nil && call.Hello.Mode == sidecar.DaemonModeControl
	}
	return []*sidecar.DaemonMethod{
		{
			Name:    sidecar.DaemonMethodBridgeExpose,
			Network: true,
			Handler: func(ctx context.Context, call *sidecar.DaemonCall) (any, error) {
				params := &sidecar.DaemonBridgeExposeParams{}
				if !control(call) || jsonUnmarshalStrict(call.Params, params) != nil {
					return nil, errUrEnclaveControlExpose
				}
				target, err := netip.ParseAddr(params.Target)
				if err != nil || target.Unmap() != container.Unmap() || params.Port == 0 {
					return nil, errUrEnclaveControlExpose
				}
				return bridges.Expose(ctx, call.NetworkId, call.Sidecar, origin(), params)
			},
		},
		{
			Name:    sidecar.DaemonMethodBridgeClose,
			Network: true,
			Handler: func(ctx context.Context, call *sidecar.DaemonCall) (any, error) {
				params := &sidecar.DaemonBridgeCloseParams{}
				if !control(call) || jsonUnmarshalStrict(call.Params, params) != nil {
					return nil, sidecar.ErrDaemonBridgeParams
				}
				return bridges.CloseId(ctx, call.NetworkId, call.Sidecar, origin(), params)
			},
		},
	}
}
