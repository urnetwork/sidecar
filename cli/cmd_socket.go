// ur socket (§9.9, R-SOCK-8; SOCK-M5-14): the daemon's sockets, which live in the daemon and keep it up while they do
// (§5.8), so each command returns once the daemon holds what it asked for.
//
//	ur socket                               every socket the daemon holds: listens and dial forwards
//	ur socket listen <addr> <target>        a listen forwarding each stream to [<ip>:]<port>, 127.0.0.1 unless an ip
//	                                        is given; serving is off while the target refuses; an outward name
//	                                        (tls/, smtp/) waiting on a person prints ur approve <id>
//	  [--expires=<d>]                       an outward name's grant lasts d, a Go duration or whole days as <n>d,
//	                                        held to the requests rule's maxExpiry, which refuses longer, as ur bridge
//	                                        public-tls's --expires is; the rule's expiresDefault when it is omitted
//	                                        (§9.9; owner decision 687). Another name asks no grant and refuses it.
//	                                        Once it listens, the line names the grant's end, until <time>, which
//	                                        ur socket repeats; a standing grant's listen says it has none of its own
//	ur socket dial <addr> --listen=<local>  a local forward on [<ip>:]<port>, every interface unless an ip is given,
//	                                        raw bytes with no TLS-only rule (D-TRUST-8; owner decisions 84, 130)
//	ur socket dial <addr>                   stdin and stdout relayed to one stream, for ssh -o ProxyCommand, through
//	                                        the daemon's socket hello mode (SOCK.md reading 13)
//	ur socket ls [<net>]                    the network's names, unsealed on this device (GET /socket/list)
//	ur socket listeners <addr>              who listens on the name in its network now, each entry kept only once
//	                                        its claim verifies under its listener's binding, the rest counted
//	                                        (POST /socket/listeners; D-SOCK-21, D-SOCK-22): a hint, which admission
//	                                        still holds to safety numbers
//	ur socket drain <addr>                  drains the daemon's sockets on the address
//
// The relay writes nothing of its own to stdout: past the daemon's status line stdout carries the stream's bytes
// alone, so ssh reads only the far side, and a refusal goes to stderr. Its stdin's end is a FIN, the far side's answer
// still arriving, and the far side's end ends the relay. Nothing here logs an address or a name (I-13). The daemon's
// socket and share methods register from here (C-21), and the daemon's shares resume with them.

package cli

import (
	"context"
	"errors"
	"fmt"
	"io"
	"strings"
	"time"

	"github.com/docopt/docopt-go"

	"github.com/urnetwork/sidecar"
)

func init() {
	registerUrCommand(&urCommand{
		name: "socket",
		usage: strings.Join([]string{
			"  ur socket",
			"  ur socket listen <addr> <target> [--expires=<d>]",
			"  ur socket dial <addr> [--listen=<local>]",
			"  ur socket ls [<net>]",
			"  ur socket listeners <addr>",
			"  ur socket drain <addr>",
		}, "\n"),
		summary: "listen on, dial, list and drain the network's sockets",
		run:     runUrSocket,
	})
	urDaemonMethodExtensions = append(urDaemonMethodExtensions, urSocketMethods)
}

// The daemon's socket and share methods (daemon_socket.go, socket_share.go), over a target that hosts its networks.
// Registered once the daemon hosts its networks, which is when the shares their records hold resume serving (§9.9).
func urSocketMethods(target urDaemonTarget) []*sidecar.DaemonMethod {
	network, ok := target.(*urDaemonNetwork)
	if !ok || network.daemon == nil {
		return nil
	}
	sockets := network.daemon.Sockets()
	sockets.Resume()
	return sockets.Methods()
}

// The <net> an address names, which the call's network argument carries so a daemon of several networks picks its
// Sidecar; empty for none, which §5.8's rule resolves.
func urSocketAddressNetwork(address string) (string, error) {
	parsed, err := sidecar.ParseSocketAddress(address)
	if err != nil {
		return "", errors.New("the address is not [<net>:]<name>")
	}
	return parsed.NetworkLabel, nil
}

func runUrSocket(ctx context.Context, cli *urCli, options docopt.Opts) error {
	address, _ := options.String("<addr>")
	switch {
	case options["listen"] == true:
		target, _ := options.String("<target>")
		expiresText, _ := options.String("--expires")
		expires, err := parseUrSocketListenExpires(expiresText)
		if err != nil {
			return err
		}
		return runUrSocketListen(ctx, cli, address, target, expires)
	case options["dial"] == true:
		if local, _ := options.String("--listen"); local != "" {
			return runUrSocketDialForward(ctx, cli, address, local)
		}
		return runUrSocketRelay(ctx, cli, address)
	case options["ls"] == true:
		network, _ := options.String("<net>")
		return runUrSocketList(ctx, cli, network)
	case options["listeners"] == true:
		return runUrSocketListeners(ctx, cli, address)
	case options["drain"] == true:
		return runUrSocketDrain(ctx, cli, address)
	}
	return runUrSocketLocal(ctx, cli)
}

// One socket the daemon holds, as a line: a listen whose grant ends names its end, as ur bridge names a forward's.
func formatUrSocketStatus(status *sidecar.DaemonSocketStatus) string {
	state := "serving"
	switch {
	case status.Draining:
		state = "draining"
	case !status.Serving:
		state = "not serving: the local target refuses"
	case status.Offline:
		state = "not reachable: " + sidecar.ErrSocketOffline.Error()
	}
	switch status.Kind {
	case sidecar.DaemonSocketKindDial:
		exposure := "loopback only"
		if status.LanExposed {
			exposure = "LAN-exposed"
		}
		return fmt.Sprintf("dial    %s from %s (%s), %d in flight", status.Name, strings.Join(status.LocalAddresses, ", "), exposure, status.Inflight)
	}
	until := ""
	if 0 < status.GrantExpiresMs {
		until = ", until " + time.UnixMilli(status.GrantExpiresMs).UTC().Format(time.RFC3339)
	}
	return fmt.Sprintf("listen  %s to %s (%s), %d in flight%s", status.Name, status.Target, state, status.Inflight, until)
}

// Whether address names an outward name, tls/ or smtp/, whose listen asks a grant; false for one that does not parse.
func urSocketAddressOutward(address string) bool {
	parsed, err := sidecar.ParseSocketAddress(address)
	if err != nil {
		return false
	}
	_, namespace, err := sidecar.ParseSocketName(parsed.Name)
	return err == nil && (namespace == sidecar.SocketNamespaceTls || namespace == sidecar.SocketNamespaceSmtp)
}

// --expires: how long an outward name's grant lasts, in ur share add's grammar, a Go duration such as 36h or whole days
// as 7d; empty is 0, the requests rule's expiresDefault. The daemon takes it in milliseconds, so a duration under one
// is refused rather than sent as none.
func parseUrSocketListenExpires(text string) (time.Duration, error) {
	expires, err := parseUrShareExpires(text)
	if err != nil {
		return 0, err
	}
	if 0 < expires && expires < time.Millisecond {
		return 0, errors.New("--expires takes a duration such as 36h, or whole days as 7d")
	}
	return expires, nil
}

// expires, 0 for none, is how long a tls/ or smtp/ listen's grant lasts, asked from now when the daemon files it.
func runUrSocketListen(ctx context.Context, cli *urCli, address string, target string, expires time.Duration) error {
	network, err := urSocketAddressNetwork(address)
	if err != nil {
		return err
	}
	var reply *sidecar.DaemonSocketListenReply
	params := &sidecar.DaemonSocketListenParams{Network: network, Address: address, Target: target, ExpiresMs: expires.Milliseconds()}
	where, err := callUrApproved(ctx, cli, func() (*sidecar.Id, error) {
		reply = &sidecar.DaemonSocketListenReply{}
		err := cli.callDaemon(ctx, sidecar.DaemonMethodSocketListen, params, true, reply)
		return reply.ApprovalId, err
	})
	if err != nil {
		return cli.unansweredError(ctx, err, fmt.Sprintf("ur socket shows whether it listens, and ur socket drain %s ends it", address))
	}
	if where != "" {
		cli.printf("approval pending: run %s, then run this listen again\n", where)
		return &urExitError{code: urExitFailed, err: errors.New("the listen waits on that approval")}
	}
	if reply.Status != nil {
		cli.printf("%s\n", formatUrSocketStatus(reply.Status))
		if reply.Status.GrantExpiresMs == 0 && urSocketAddressOutward(address) {
			// the line names no end: a standing grant passed the listen, whose end the listen did not ask
			cli.printf("a standing grant covers it, so it lasts while that grant stands\n")
		}
	}
	cli.printf("the daemon holds the listen, and stays up while it does: ur socket drain %s ends it\n", address)
	return nil
}

func runUrSocketDialForward(ctx context.Context, cli *urCli, address string, local string) error {
	network, err := urSocketAddressNetwork(address)
	if err != nil {
		return err
	}
	status := &sidecar.DaemonSocketStatus{}
	params := &sidecar.DaemonSocketDialParams{Network: network, Address: address, Listen: local}
	if err := cli.callDaemon(ctx, sidecar.DaemonMethodSocketDial, params, true, status); err != nil {
		return cli.unansweredError(ctx, err, fmt.Sprintf("ur socket shows whether it forwards, and ur socket drain %s ends it", address))
	}
	cli.printf("%s\n", formatUrSocketStatus(status))
	if status.LanExposed {
		cli.printf("warning: hosts on the LAN can reach this forward, which carries raw bytes; --listen=127.0.0.1:<port> keeps it on this host\n")
	}
	cli.printf("the daemon holds the forward, and stays up while it does: ur socket drain %s ends it\n", address)
	return nil
}

// stdin and stdout relayed to one stream to address, through the daemon's socket hello mode.
func runUrSocketRelay(ctx context.Context, cli *urCli, address string) error {
	if _, err := urSocketAddressNetwork(address); err != nil {
		return err
	}
	hello := cli.hello(sidecar.DaemonModeSocket)
	hello.Socket = address
	stream, closeSession, err := cli.openSocketSession(ctx, hello)
	if err != nil {
		return urSocketOfflineError(err)
	}
	defer closeSession()
	return cli.relaySocket(stream)
}

// err with what a person does next where the daemon has no connection to the platform, else err.
func urSocketOfflineError(err error) error {
	if !errors.Is(err, sidecar.ErrSocketOffline) {
		return err
	}
	return fmt.Errorf("%w: `ur status` shows the hosts it reaches", err)
}

// A socket session past its status line: the daemon's dial answered ok, or its refusal as §9.9's error.
func (self *urCli) socketSession(ctx context.Context, hello *sidecar.DaemonHello) (sidecar.DaemonSessionStream, func(), error) {
	client, err := self.connectDaemon(ctx, hello, nil)
	if err != nil {
		return nil, nil, err
	}
	stream := client.Stream()
	if err := sidecar.ReadDaemonSocketSessionAnswer(stream, int(sidecar.DefaultDaemonClientSettings().HelloByteCount)); err != nil {
		client.Close()
		return nil, nil, err
	}
	return stream, func() { client.Close() }, nil
}

// Copies stdin to stream and stream to stdout: stdin's end closes the stream's half, and the stream's end ends the
// relay, whatever stdin does.
func (self *urCli) relaySocket(stream sidecar.DaemonSessionStream) error {
	go func() {
		if _, err := io.Copy(stream, self.stdin); err == nil {
			stream.CloseWrite()
		}
	}()
	_, err := io.Copy(self.stdout, stream)
	return err
}

func runUrSocketList(ctx context.Context, cli *urCli, network string) error {
	reply := &sidecar.DaemonSocketListReply{}
	if err := cli.callDaemon(ctx, sidecar.DaemonMethodSocketList, &sidecar.DaemonSocketListParams{Network: network}, false, reply); err != nil {
		return err
	}
	for _, name := range reply.Names {
		if name.Local {
			cli.printf("%s  (this daemon listens)\n", name.Name)
		} else {
			cli.printf("%s\n", name.Name)
		}
	}
	if 0 < reply.DroppedCount {
		cli.printf("%d sealed names did not open on this device and are not shown\n", reply.DroppedCount)
	}
	if !reply.Complete {
		code := "the listing stopped at its page bound"
		if reply.Error != nil {
			code = "a page was refused: " + string(reply.Error.Code)
		}
		cli.printf("warning: the listing is incomplete, %s\n", code)
	}
	return nil
}

// One line a listener: its sidecar, its client and what it registered; an evs/store holder's mark and its store
// Genesis's hash, which admission holds the store's Signed Genesis to.
func formatUrSocketListener(listener *sidecar.SocketListenerInfo) string {
	parts := []string{"sidecar " + listener.SidecarId.String(), "client " + listener.ListenerClientId.String()}
	if listener.AppMode != "" {
		parts = append(parts, listener.AppMode)
	}
	if 0 < len(listener.StoreGenesis) {
		parts = append(parts, fmt.Sprintf("genesis %x", listener.StoreGenesis))
	}
	parts = append(parts, fmt.Sprintf("%s v%d", listener.Protocol, listener.Version))
	switch {
	case listener.Draining:
		parts = append(parts, "draining")
	case !listener.Serving:
		parts = append(parts, "not serving")
	}
	return strings.Join(parts, "  ")
}

func runUrSocketListeners(ctx context.Context, cli *urCli, address string) error {
	network, err := urSocketAddressNetwork(address)
	if err != nil {
		return err
	}
	reply := &sidecar.SocketListeners{}
	params := &sidecar.DaemonSocketListenersParams{Network: network, Address: address}
	if err := cli.callDaemon(ctx, sidecar.DaemonMethodSocketListeners, params, false, reply); err != nil {
		return err
	}
	if len(reply.Listeners) == 0 {
		cli.printf("no verified listeners\n")
	}
	for _, listener := range reply.Listeners {
		cli.printf("%s\n", formatUrSocketListener(listener))
	}
	if 0 < reply.DroppedCount {
		cli.printf("%d entries did not verify against their listeners' bindings and are not shown\n", reply.DroppedCount)
	}
	if !reply.Complete {
		code := "the listing stopped at its page bound"
		if reply.Error != nil {
			code = "a page was refused: " + string(reply.Error.Code)
		}
		cli.printf("warning: the listing is incomplete, %s\n", code)
	}
	cli.printf("a listing is a hint: compare safety numbers before trusting a listener\n")
	return nil
}

func runUrSocketDrain(ctx context.Context, cli *urCli, address string) error {
	network, err := urSocketAddressNetwork(address)
	if err != nil {
		return err
	}
	reply := &sidecar.DaemonSocketDrainReply{}
	if err := cli.callDaemon(ctx, sidecar.DaemonMethodSocketDrain, &sidecar.DaemonSocketDrainParams{Network: network, Address: address}, false, reply); err != nil {
		return err
	}
	cli.printf("draining %d: each ends once its streams do, or at the drain's timeout\n", reply.DrainedCount)
	return nil
}

func runUrSocketLocal(ctx context.Context, cli *urCli) error {
	reply := &sidecar.DaemonSocketLocalReply{}
	if err := cli.callDaemon(ctx, sidecar.DaemonMethodSocketLocal, nil, false, reply); err != nil {
		return err
	}
	if len(reply.Sockets) == 0 {
		cli.printf("no sockets: ur socket listen and ur socket dial --listen make them\n")
		return nil
	}
	for _, status := range reply.Sockets {
		cli.printf("%s\n", formatUrSocketStatus(status))
	}
	cli.printf("the daemon stays up while it holds a socket\n")
	return nil
}
