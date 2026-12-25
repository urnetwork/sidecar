//go:build !ios_extension && !sidecar_http

// A Go app's connections to the internet (DESIGN-COMPUTE.md §58.5, §58.6; CO-196, CO-200; lead decision 1395), and what
// holds every connection that a run opens, those of go_app_net.go too.
//
//	asked      by host, for this exact file: the person's yes is a permission like a folder's. A call names what the
//	           program wants; what is refused by any rule below is refused before anybody is asked
//	where      a public address and nothing else. Never this device, its local network, by a public address of theirs
//	           either, a link-local or a metadata address, the network's own addresses and names, or a service of
//	           URnetwork's: by its written name, and again by each address that the name answered, one bad address
//	           refusing them all. The dial then takes only the addresses that were checked, with no lookup of its own
//	way out    the one that the network's policy gives a web fetch now, exit and all, and none where the policy gives
//	           none (goAppConnector.openOut). Nothing here opens a socket of this device's
//	counted    as one of the device's web fetches, in the window kept for the run, under the limits that agents have
//	marks      what comes in may be anybody's text, so the run is tainted before the first connection opens. From then on
//	           each of its mails waits for the person, and what it writes says so to whoever reads it
//	held       a run that is tainted by anything but its own connections opens none and keeps none: they close at once,
//	           before what tainted it reaches the program. Judged by what the run's file says (§7.8)
//	agents     a Go app in an agent's run has no network, since no tool of an agent's opens a connection
//	ends       with the program, the run, a permission that was taken back, or the way out

package sidecar

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"slices"
	"strconv"
	"sync"

	"github.com/urnetwork/sidecar/protocol/wire"
)

// What a run's connections go through: goAppNetwork's part for go_app_dial.go and go_app_net.go. Safe for concurrent use.
type goAppConnector interface {
	// the hosts of the services that this device uses, which no Go app reaches
	serviceHosts() []string
	// the networks that this device's own interfaces are on, whose addresses may be public ones too
	localPrefixes() []netip.Prefix
	// The way out for one connection of a run's to host and port, after its turn among the device's web fetches: a
	// session that checks each address it answers or dials. The caller closes it, which ends the connection.
	openOut(ctx context.Context, run *goAppRun, host string, port uint16) (FetchSession, error)
	// Sidecar.Listen on an application name of this network
	listenName(ctx context.Context, name string) (goAppListener, error)
	// Sidecar.Dial of one, which tells the other side which Go app dials
	dialName(ctx context.Context, name string, app *SocketGoApp) (net.Conn, error)
}

// What a permission is for, beside the areas that are import modules: the two directions inside the network are asked
// for apart, and so is the internet.
const (
	// a host of the internet
	GoAppPermitInternet = "internet"
	// a name of the network, to connect to
	GoAppPermitDial = "dial"
	// a name of the network, to listen on
	GoAppPermitListen = "listen"
)

var (
	errGoAppAgentNetwork = newGoAppError(GoAppCodeRefused,
		"a Go app that an agent runs has no network: it can't connect or listen, and asking again won't change that. A person can run it", nil)
	errGoAppServesOutside = newGoAppError(GoAppCodeRefused, "a Go app that is open to people outside the network can't connect to anything", nil)
	errGoAppHeld          = newGoAppError(GoAppCodeRefused, "this run read something that may not be the person's own, so it can't connect to anything", nil)
	errGoAppNotPublic     = newGoAppError(GoAppCodeRefused, "a Go app reaches public addresses alone: this is one of a device or of a local network", nil)
	errGoAppOwnService    = newGoAppError(GoAppCodeRefused, "a Go app reaches no service of URnetwork's own", nil)
	errGoAppHostForm      = newGoAppError(GoAppCodeInvalid, "an address is a host and a port, as example.com:443", nil)
)

// One open connection of a run, with the file's stream that it is joined to.
type goAppConnection struct {
	conn   net.Conn
	stream *wire.Stream
}

// Ends both sides, whatever was still on its way.
func (self *goAppConnection) end() {
	self.conn.Close()
	self.stream.CloseWithCode(wire.CodeClosed)
}

// The connections that a run opened. The zero value is ready. Safe for concurrent use.
type goAppConnections struct {
	stateLock sync.Mutex
	open      map[*goAppConnection]bool
	// the log says once that the run is held
	told bool
	// what was recorded in this minute
	minute   int64
	recorded map[string]bool
}

// Why the run may open no connection now, nil where it may: as an agent's, or by what its file says that tainted it.
// Its own connections alone taint a run by RunTaintWebTool. A file that doesn't read holds it.
func (self *goAppRun) heldBy() error {
	if self.agent != nil {
		return errGoAppAgentNetwork
	}
	if _, err := self.harness.runs.Get(self.harness.Id()); err != nil {
		return errGoAppHeld
	}
	reasons := self.harness.TaintReasons()
	switch {
	case !self.harness.Tainted():
		return nil
	case slices.Contains(reasons, RunTaintServesOutside):
		return errGoAppServesOutside
	case len(reasons) == 0, slices.ContainsFunc(reasons, func(reason RunTaintReason) bool { return reason != RunTaintWebTool }):
		return errGoAppHeld
	}
	return nil
}

// Ends the connections of a run that is held now, and says so once in the app's log. goAppRun.taint calls it before it
// returns, so nothing that tainted the run leaves by a connection from before.
func (self *goAppRun) holdConnections() {
	if self.agent != nil {
		// it has none
		return
	}
	held := self.heldBy()
	if held == nil {
		return
	}
	connections := &self.connections
	ended := func() []*goAppConnection {
		connections.stateLock.Lock()
		defer connections.stateLock.Unlock()
		ended := []*goAppConnection{}
		for connection := range connections.open {
			ended = append(ended, connection)
		}
		connections.open = nil
		return ended
	}()
	for _, connection := range ended {
		connection.end()
	}
	if 0 < len(ended) {
		self.tellHeld(held)
	}
}

// Tells the person why the app's connections don't work, once a run.
func (self *goAppRun) tellHeld(held error) {
	failed := &GoAppError{}
	if !errors.As(held, &failed) {
		return
	}
	first := func() bool {
		self.connections.stateLock.Lock()
		defer self.connections.stateLock.Unlock()
		first := !self.connections.told
		self.connections.told = true
		return first
	}()
	if first {
		self.log.note(failed.Message)
	}
}

// Keeps a connection among the run's until the answered function is called, or refuses it where the run is held by now.
func (self *goAppRun) keepConnection(stream *wire.Stream, conn net.Conn) (func(), error) {
	connection := &goAppConnection{conn: conn, stream: stream}
	connections := &self.connections
	func() {
		connections.stateLock.Lock()
		defer connections.stateLock.Unlock()
		if connections.open == nil {
			connections.open = map[*goAppConnection]bool{}
		}
		connections.open[connection] = true
	}()
	forget := func() {
		connections.stateLock.Lock()
		defer connections.stateLock.Unlock()
		delete(connections.open, connection)
	}
	// after it is kept: a taint before this is seen here, and one after it ends the connection
	if held := self.heldBy(); held != nil {
		forget()
		conn.Close()
		return nil, held
	}
	return forget, nil
}

// Whether the run may open a connection, before anybody is asked and again after the answer. A refusal is recorded.
func (self *goAppRun) mayConnect(request *goAppRequest, thing string) error {
	held := self.heldBy()
	if held != nil {
		self.tellHeld(held)
		self.recordConnection(request.name(), thing, held)
	}
	return held
}

// One entry in the record for each call, thing and end in a minute, since a program may open many connections to one
// host, or try one again and again.
func (self *goAppRun) recordConnection(call string, thing string, err error) {
	outcome := goAppOutcomeOf(err)
	minute := self.clock.Now().Unix() / 60
	first := func() bool {
		self.connections.stateLock.Lock()
		defer self.connections.stateLock.Unlock()
		if self.connections.minute != minute || self.connections.recorded == nil {
			self.connections.minute, self.connections.recorded = minute, map[string]bool{}
		}
		key := call + " " + outcome + " " + thing
		first := !self.connections.recorded[key]
		self.connections.recorded[key] = true
		return first
	}()
	if first {
		self.recordAct(call, thing, outcome, "")
	}
}

// Answers a dial's call with its open connection, and joins the two until either is over.
func (self *goAppRun) joinConnection(request *goAppRequest, conn net.Conn, result *wire.DialResult) error {
	forget, err := self.keepConnection(request.stream, conn)
	if err != nil {
		return err
	}
	defer forget()
	if err := request.answer(result, nil); err != nil {
		conn.Close()
		return err
	}
	self.active()
	joinGoAppStream(self.ctx, self.clock, request.stream, conn)
	return nil
}

// A host of the internet as a program names it.
type goAppHost struct {
	// "tcp", or "tcp4" or "tcp6" for addresses of that kind alone
	network string
	// a DNS name in lowercase, or an address in its one spelling
	name string
	port uint16
}

// Reads what a dial asks for, refusing whatever its text alone shows to be no public host, or one of ours. services are
// the hosts of the services that this device uses.
func readGoAppHost(args *wire.DialRequest, services []string) (*goAppHost, error) {
	settings := DefaultFetchSettings()
	if args.Network != "tcp" && args.Network != "tcp4" && args.Network != "tcp6" {
		return nil, newGoAppError(GoAppCodeInvalid, "a connection is tcp, tcp4 or tcp6", nil)
	}
	name, portText, err := net.SplitHostPort(args.Address)
	if err != nil {
		return nil, errGoAppHostForm
	}
	port, err := strconv.ParseUint(portText, 10, 16)
	if err != nil || strconv.FormatUint(port, 10) != portText {
		return nil, errGoAppHostForm
	}
	host := &goAppHost{network: args.Network, port: uint16(port)}
	if address, err := netip.ParseAddr(name); err == nil {
		if _, err := checkProviderKeyAddrs([]netip.Addr{address}, nil); err != nil {
			return nil, errGoAppNotPublic
		}
		host.name = address.Unmap().String()
	} else {
		var ok bool
		if host.name, ok = egressHostName(name, settings); !ok {
			return nil, errGoAppHostForm
		}
		// a name without a dot, and every other spelling of an address, as 127.1 or 0x7f.0.0.1
		if !providerKeyPublicTop(host.name) || EgressPrivateName(host.name, providerKeyLocalNames) {
			return nil, errGoAppNotPublic
		}
	}
	if EgressPrivateName(host.name, providerKeyOwnNames) || EgressPrivateName(host.name, services) {
		return nil, errGoAppOwnService
	}
	if !EgressPortAllowed(host.port, settings) {
		return nil, newGoAppError(GoAppCodeRefused, "a Go app can't connect to this port", nil)
	}
	return host, nil
}

// The addresses of a host to dial, looked up through the way out and each checked: public, none of a service of ours
// under another name, none of this device's or of a neighbour's in local, and of the kind that was asked for.
func (self *goAppHost) resolve(ctx context.Context, session FetchSession, services []string, local []netip.Prefix) ([]netip.Addr, error) {
	answered, err := session.Resolve(ctx, self.name)
	if err != nil {
		return nil, err
	}
	// the session checked them. This is the stricter list, which holds whatever session it is
	addrs, err := checkProviderKeyAddrs(answered, nil)
	if err != nil {
		return nil, errGoAppNotPublic
	}
	// a cloud computer's own address, and with IPv6 any neighbour's, is public, and a direct way out would reach it from inside
	// of the firewall
	if slices.ContainsFunc(addrs, func(addr netip.Addr) bool {
		return slices.ContainsFunc(local, func(prefix netip.Prefix) bool { return prefix.Contains(addr.Unmap()) })
	}) {
		return nil, errGoAppNotPublic
	}
	if err := checkGoAppServices(ctx, session, services, addrs); err != nil {
		return nil, err
	}
	addrs = slices.DeleteFunc(slices.Clone(addrs), func(addr netip.Addr) bool {
		return self.network == "tcp4" && !addr.Unmap().Is4() || self.network == "tcp6" && addr.Unmap().Is4()
	})
	if len(addrs) == 0 {
		return nil, newGoAppError(GoAppCodeNotFound, "the host has no address of this kind", nil)
	}
	return addrs, nil
}

// Refuses addrs where one is an address of a service of ours, which any name can point at. A service without a public
// address can't be among them; one that couldn't be looked up now refuses the dial, since nobody knows then.
func checkGoAppServices(ctx context.Context, session FetchSession, services []string, addrs []netip.Addr) error {
	hosts := slices.Compact(slices.Sorted(slices.Values(services)))
	errs := make([]error, len(hosts))
	lookups := sync.WaitGroup{}
	for i, host := range hosts {
		lookups.Go(func() {
			owned, err := session.Resolve(ctx, host)
			switch SidecarEgressCodeOf(err) {
			case SidecarEgressCodeAddressRefused, SidecarEgressCodeNameRefused, SidecarEgressCodeNoSuchHost:
				return
			}
			if errs[i] = err; err != nil {
				return
			}
			for _, addr := range owned {
				if slices.ContainsFunc(addrs, func(asked netip.Addr) bool { return asked.Unmap() == addr.Unmap() }) {
					errs[i] = errGoAppOwnService
				}
			}
		})
	}
	lookups.Wait()
	// a certain refusal before a lookup that failed
	if slices.Contains(errs, error(errGoAppOwnService)) {
		return errGoAppOwnService
	}
	return errors.Join(errs...)
}

// ur.device dial: a connection to a host of the internet.
func goAppDeviceDialCall(ctx context.Context, run *goAppRun, request *goAppRequest) error {
	args := &wire.DialRequest{}
	if err := request.read(args); err != nil {
		return err
	}
	if run.agent != nil {
		run.recordConnection(request.name(), "", errGoAppAgentNetwork)
		return errGoAppAgentNetwork
	}
	services := run.network.serviceHosts()
	host, err := readGoAppHost(args, services)
	if err != nil {
		run.recordConnection(request.name(), "", err)
		return err
	}
	if err := run.mayConnect(request, host.name); err != nil {
		return err
	}
	if _, err := run.need(ctx, request, &goAppNeed{area: GoAppPermitInternet, thing: host.name, name: host.name}); err != nil {
		run.recordConnection(request.name(), host.name, err)
		return err
	}
	// the answer may have taken long
	if err := run.mayConnect(request, host.name); err != nil {
		return err
	}
	conn, closeOut, err := run.dialOut(ctx, host, services)
	run.recordConnection(request.name(), host.name, err)
	if err != nil {
		return goAppDialError(err)
	}
	defer closeOut()
	result := &wire.DialResult{}
	if address := conn.RemoteAddr(); address != nil {
		result.RemoteAddress = address.String()
	}
	return run.joinConnection(request, conn, result)
}

// Opens one connection to host by the way out, which the answered function closes with it.
func (self *goAppRun) dialOut(ctx context.Context, host *goAppHost, services []string) (net.Conn, func() error, error) {
	session, err := self.network.openOut(ctx, self, host.name, host.port)
	if err != nil {
		return nil, nil, err
	}
	conn, err := func() (net.Conn, error) {
		addrs, err := host.resolve(ctx, session, services, self.network.localPrefixes())
		if err != nil {
			return nil, err
		}
		// before anything can come in
		if err := self.taint(ctx, RunTaintWebTool); err != nil {
			return nil, err
		}
		return session.DialPinned(ctx, host.name, host.port, addrs)
	}()
	if err != nil {
		session.Close()
		return nil, nil, err
	}
	return conn, session.Close, nil
}

// What the way out's refusals are to the file. The words name nothing that the program didn't say.
func goAppDialError(err error) error {
	failed := &GoAppError{}
	if errors.As(err, &failed) {
		return err
	}
	switch FetchCodeOf(err) {
	case FetchCodeOff:
		return newGoAppError(GoAppCodeRefused, "the network's policy lets nothing out from here", err)
	case FetchCodeRateLimited, string(SidecarEgressCodeBusy):
		return newGoAppError(GoAppCodeOverLimit, "this device opens too many connections now: try again in a moment", err)
	case string(SidecarEgressCodeAddressRefused):
		return newGoAppError(GoAppCodeRefused, errGoAppNotPublic.Message, err)
	case string(SidecarEgressCodeNameRefused):
		return newGoAppError(GoAppCodeRefused, "this name is one of the network's own, which ur.Dial reaches, or no name at all", err)
	case string(SidecarEgressCodePortRefused), FetchCodeUrlRefused:
		return newGoAppError(GoAppCodeRefused, "a Go app can't connect to this port", err)
	case string(SidecarEgressCodeNoSuchHost):
		return newGoAppError(GoAppCodeNotFound, "the host has no address", err)
	case FetchCodeTimeout:
		return newGoAppError(GoAppCodeFailed, "the host didn't answer in time", err)
	}
	return newGoAppError(GoAppCodeFailed, "the host couldn't be reached", err)
}

// See goAppConnector.
func (self *goAppSidecarNetwork) serviceHosts() []string {
	return providerKeyServiceHosts(self.sidecar.settings)
}

// The shortest prefixes that are taken for a local network: a tunnel's interface may claim far more than its neighbours.
const (
	goAppLocalPrefixBits4 = 16
	goAppLocalPrefixBits6 = 48
)

// See goAppConnector. None where the system doesn't say, as on Android: no way out there is a direct one.
func (self *goAppSidecarNetwork) localPrefixes() []netip.Prefix {
	addrs, err := net.InterfaceAddrs()
	if err != nil {
		return nil
	}
	return goAppLocalPrefixes(addrs)
}

// The networks of an interface's addresses, or the address alone where its network is too wide for one.
func goAppLocalPrefixes(addrs []net.Addr) []netip.Prefix {
	prefixes := []netip.Prefix{}
	for _, addr := range addrs {
		ipNet, ok := addr.(*net.IPNet)
		if !ok {
			continue
		}
		own, ok := netip.AddrFromSlice(ipNet.IP)
		if !ok {
			continue
		}
		own = own.Unmap()
		shortest := goAppLocalPrefixBits6
		if own.Is4() {
			shortest = goAppLocalPrefixBits4
		}
		bits, size := ipNet.Mask.Size()
		if size != own.BitLen() || bits < shortest {
			bits = own.BitLen()
		}
		prefixes = append(prefixes, netip.PrefixFrom(own, bits).Masked())
	}
	return prefixes
}

// See goAppConnector. The policy is read for each connection, so one that it takes the way out from opens no more.
func (self *goAppSidecarNetwork) openOut(ctx context.Context, run *goAppRun, host string, port uint16) (FetchSession, error) {
	route, err := self.sidecar.FetchRoute()
	if err != nil {
		return nil, err
	}
	client, err := self.sidecar.FetchClient()
	if err != nil {
		return nil, fetchRefusal(FetchCodeUnreachable, err, "no fetcher on this device")
	}
	settings := client.Settings()
	call := newDeviceCall(&DeviceCallArgs{AgentId: run.harness.AgentId(), RunId: run.harness.Id(), Timeout: settings.FetchTimeout,
		Settings: settings.DeviceLimit, Clock: self.sidecar.clock})
	defer call.end()
	ctx = call.context(ctx)
	if err := client.Turn(ctx, "https://"+net.JoinHostPort(host, strconv.Itoa(int(port)))); err != nil {
		return nil, err
	}
	return self.sidecar.fetchSessionOpener(route)(ctx)
}
