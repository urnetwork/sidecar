//go:build !ios_extension && !sidecar_http

// A Go app's names inside the network, ur.Listen and ur.Dial (DESIGN-COMPUTE.md §58.5, §58.6; CO-196, CO-200; lead
// decision 1395). The host device's sidecar listens and dials, since a grant names the sidecar that asks and a run's own
// is a new one at each start. So the network's rules decide by the device, as for any socket, and on top of them stands
// the file's own permission: the exact name, for this exact file, listening and connecting each asked for by itself.
//
// Only application names of this network (§9.4): tls/ is ur.tls's, and smtp/, share/, ur/, evs/ and other networks are no
// Go app's. The other side learns that a Go app dials, by its name and file (socket_go_app.go), and so does this
// person's record. Who can come or answer is of the network, so neither direction taints the run; a run that is tainted
// by anything but its own connections to the internet opens neither (go_app_dial.go), and goes on answering the visitors
// of a name that it had.

package sidecar

import (
	"context"
	"errors"
	"fmt"
	"net"

	"github.com/urnetwork/sidecar/protocol/wire"
)

// The exact name that a call is about, in its one spelling.
func readGoAppNetName(address string) (string, error) {
	name, namespace, err := ParseSocketName(address)
	if err != nil || namespace != SocketNamespaceApplication {
		return "", newGoAppError(GoAppCodeInvalid, "a name of the network is as tcp/5000/notes, and none that begins with tls, smtp, share, ur or evs", err)
	}
	return name, nil
}

// Waits for the person's yes to a name in one direction, area being which. A run that may not connect is refused before
// anybody is asked, and again after the answer.
func (self *goAppRun) needName(ctx context.Context, request *goAppRequest, area string, name string) error {
	if err := self.mayConnect(request, name); err != nil {
		return err
	}
	if _, err := self.need(ctx, request, &goAppNeed{area: area, thing: name, name: name}); err != nil {
		self.recordConnection(request.name(), name, err)
		return err
	}
	return self.mayConnect(request, name)
}

// ur.net listen.
func goAppNetListenCall(ctx context.Context, run *goAppRun, request *goAppRequest) error {
	args := &wire.ListenRequest{}
	if err := request.read(args); err != nil {
		return err
	}
	if run.agent != nil {
		run.recordConnection(request.name(), "", errGoAppAgentNetwork)
		return errGoAppAgentNetwork
	}
	name, err := readGoAppNetName(args.Address)
	if err != nil {
		return err
	}
	if args.Audience != "" || args.DurationMillis != 0 {
		return newGoAppError(GoAppCodeInvalid, "the network's rules say who reaches a name inside of it", nil)
	}
	if !run.network.canListen() {
		failed := newGoAppError(GoAppCodeCannotListen, "a page in a browser can't be connected to", nil)
		failed.Devices = run.network.listenDevices()
		return failed
	}
	if err := run.needName(ctx, request, GoAppPermitListen, name); err != nil {
		return err
	}
	listener, err := run.network.listenName(ctx, name)
	run.recordConnection(request.name(), name, err)
	if err != nil {
		return goAppNetError(err)
	}
	defer listener.Close()
	open := &goAppOpenName{name: name}
	forget, err := run.openName(open)
	if err != nil {
		return err
	}
	defer forget()
	if err := request.answer(&wire.ListenResult{}, nil); err != nil {
		return err
	}
	defer func() {
		run.recordAct("net.close", name, GoAppActDone, fmt.Sprintf("%d visitors", open.visitorCount.Load()))
	}()
	return run.serveVisitors(ctx, request, open, func(ctx context.Context) (net.Conn, error) {
		conn, err := listener.AcceptContext(ctx)
		if err == nil {
			if visitor, ok := conn.(interface{ GoApp() *SocketGoApp }); ok && visitor.GoApp() != nil {
				run.log.note("a Go app of the network connected to " + name + ": " + visitor.GoApp().String())
			}
		}
		return conn, err
	})
}

// ur.net dial.
func goAppNetDialCall(ctx context.Context, run *goAppRun, request *goAppRequest) error {
	args := &wire.DialRequest{}
	if err := request.read(args); err != nil {
		return err
	}
	if run.agent != nil {
		run.recordConnection(request.name(), "", errGoAppAgentNetwork)
		return errGoAppAgentNetwork
	}
	name, err := readGoAppNetName(args.Address)
	if err != nil {
		return err
	}
	if args.Network != "" {
		return newGoAppError(GoAppCodeInvalid, "a name of the network says itself what it is", nil)
	}
	if err := run.needName(ctx, request, GoAppPermitDial, name); err != nil {
		return err
	}
	conn, err := run.network.dialName(ctx, name, &SocketGoApp{Name: run.name, Sha256: run.sha256})
	run.recordConnection(request.name(), name, err)
	if err != nil {
		return goAppNetError(err)
	}
	// the file has the name it dialed; which device answered is the network's to know
	return run.joinConnection(request, conn, &wire.DialResult{})
}

// What the sockets' refusals are to the file.
func goAppNetError(err error) error {
	failed := &GoAppError{}
	switch {
	case errors.As(err, &failed):
		return err
	case errors.Is(err, ErrSocketDenied):
		return newGoAppError(GoAppCodeRefused, "the network's rules don't allow this device that name", err)
	case errors.Is(err, errSocketNameTaken):
		return newGoAppError(GoAppCodeRefused, "the name is taken", err)
	case errors.Is(err, ErrSocketNoListener):
		return newGoAppError(GoAppCodeNotFound, "nothing listens on that name now", err)
	case errors.Is(err, ErrSocketBusy), errors.Is(err, ErrSocketQuota):
		return newGoAppError(GoAppCodeOverLimit, "the name takes no more connections now: try again in a moment", err)
	}
	return newGoAppError(GoAppCodeFailed, "the network couldn't be reached", err)
}

// A listener of the sockets as a run takes it.
type goAppNetListener struct {
	listener *SocketListener
}

var _ goAppListener = (*goAppNetListener)(nil)

// See goAppListener.
func (self *goAppNetListener) AcceptContext(ctx context.Context) (net.Conn, error) {
	conn, err := self.listener.AcceptSocket(ctx)
	if err != nil {
		return nil, err
	}
	return conn, nil
}

// See goAppListener.
func (self *goAppNetListener) Close() error {
	return self.listener.Close()
}

// See goAppConnector.
func (self *goAppSidecarNetwork) listenName(ctx context.Context, name string) (goAppListener, error) {
	listener, err := self.sidecar.Listen(ctx, name, nil)
	if err != nil {
		return nil, err
	}
	return &goAppNetListener{listener: listener}, nil
}

// See goAppConnector.
func (self *goAppSidecarNetwork) dialName(ctx context.Context, name string, app *SocketGoApp) (net.Conn, error) {
	conn, err := self.sidecar.Dial(ctx, name, &SocketDialSettings{GoApp: app})
	if err != nil {
		return nil, err
	}
	return conn, nil
}
