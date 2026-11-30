//go:build !ios_extension && !sidecar_http

// The exit's own addresses (DESIGN-COMPUTE §22.4's Address checks row; QD-1467): §22.4's check refuses, under exits,
// the exit's own addresses, and only the exit knows them, so the exit answers them on the link. Both halves of
// EXIT_ADDRESSES (protocol/exit_addresses.proto), a peer RPC between sidecars of one network on a data-class contract
// alone, so only a device the gate lets reach the exit can ask, and the answer travels device to device over a Required
// session:
//
//	ask     once an exits session's window names the exit its bridge link reached, the egress asks the host's exit
//	        dialer for that exit's addresses (SidecarEgressExitDialer.ExitAddresses), which answers from this ask over
//	        the Sidecar's own client generation (Sidecar.SidecarEgressExitAddresses): one call to the exit's client, its
//	        Hello first, within EgressExitAddressesTimeout. An answer is taken only whole and within the wire's limits
//	        (protocol.ExitAddressesOf); with none the session is refused egress_exit_unknown, so nothing leaves by an
//	        exit whose own addresses the check cannot refuse, and the answer it took holds for the session's life
//	answer  the exit's component (ExitAddressesComponent), which the daemon adds to each network's Sidecar, serves the
//	        ask on every client generation's dispatcher: only while this host's newest bridge compile serves an exit in
//	        force (§17.6's rule 7, an exit route's served row that is not draining), and only to a peer the compile lists
//	        as a subject holding an exit row there that has not lapsed, so it tells its addresses to no one its hook would
//	        not let exit through it. It answers the host's interface addresses, less loopback, link-local, multicast and
//	        unspecified ones, which no build of connect's check judges public, and the public address it is reached by,
//	        the address api's GET /hello saw this host's own request come from, kept PublicAddressMaxAge and asked again
//	        after, one ask at a time. More interface addresses than the wire carries answer none rather than a list that
//	        leaves some open (RESOURCE_EXHAUSTED), and a public address not known, or not of the family it must be (below),
//	        answers nothing (UNAVAILABLE)
//
// GET /hello carries no token, as connect's client strategy already asks it beside its requests, so api learns nothing
// it did not see: the address of a request of this host's own, never stored or logged in the clear (I-13). It is the
// address of whichever family api was reached over. An exit whose IPv4 interface addresses are none of them public
// sends its IPv4 traffic through a translation whose address only an outside party sees, so where /hello answered an
// IPv6 address it cannot say its public IPv4 one and answers nothing (UNAVAILABLE), closed, rather than leave that
// address open to a hairpin; IPv6 is taken untranslated, its public address an interface address.
//
// Logs name no address (I-13), only codes.
//
// Safe for concurrent use.

package sidecar

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"net/netip"
	"slices"
	"strings"
	"sync"
	"time"

	"google.golang.org/protobuf/proto"

	"github.com/urnetwork/connect"

	"github.com/urnetwork/sidecar/protocol"
	"github.com/urnetwork/sidecar/protocol/bridge"
)

// The name the exit's component takes among a Sidecar's components, its keychain namespace and its directory.
const exitAddressesComponentName = "exit-addresses"

// The route as errors name it.
const sidecarHelloRoute = "GET /hello"

// The exit's side of EXIT_ADDRESSES (the file header's answer row).
type ExitAddressesSettings struct {
	// How long the public address GET /hello answered stays this host's answer: 5 min, so a host that moved networks
	// answers its new address within that, while the asks of a burst share one /hello. Positive.
	PublicAddressMaxAge time.Duration
	// How long one GET /hello may take, within the ask's own deadline: 10 s. Positive.
	PublicAddressTimeout time.Duration
	// The answer's limits, which a device holds it to (protocol's ExitAddressesWireSettings). Required.
	Wire *protocol.ExitAddressesWireSettings
}

// The component's defaults, the only place one is set.
func DefaultExitAddressesSettings() *ExitAddressesSettings {
	return &ExitAddressesSettings{
		PublicAddressMaxAge:  5 * time.Minute,
		PublicAddressTimeout: 10 * time.Second,
		Wire:                 protocol.DefaultExitAddressesWireSettings(),
	}
}

// Nil where every field is in range.
func (self *ExitAddressesSettings) validate() error {
	if self.PublicAddressMaxAge <= 0 || self.PublicAddressTimeout <= 0 {
		return errors.New("exit addresses: a public address bound that is not positive")
	}
	if !self.Wire.Valid() {
		return errors.New("exit addresses: no limits for the answer")
	}
	return nil
}

// What the exit's component is built over.
type ExitAddressesArgs struct {
	// Nil is DefaultExitAddressesSettings.
	Settings *ExitAddressesSettings
	// Every address of this host's interfaces as the OS lists them, which the host reads (cli's net.InterfaceAddrs),
	// since the root reads no interface of its own. Required.
	InterfaceAddresses func() ([]netip.Addr, error)
	// The public address this host is reached by; nil asks the Sidecar's api, GET /hello.
	PublicAddress func(ctx context.Context) (netip.Addr, error)
}

// The exit's component on this Sidecar, over args, for AddComponent: its serving rule reads this Sidecar's newest
// bridge compile at each ask.
func (self *Sidecar) NewExitAddressesComponent(args *ExitAddressesArgs) (*ExitAddressesComponent, error) {
	if args == nil || args.InterfaceAddresses == nil {
		return nil, errors.New("exit addresses: the host's interface addresses")
	}
	public := args.PublicAddress
	if public == nil {
		public = func(ctx context.Context) (netip.Addr, error) {
			if self.sidecarApi == nil {
				return netip.Addr{}, errors.New("exit addresses: this Sidecar has no api")
			}
			return self.sidecarApi.helloAddress(ctx)
		}
	}
	return newExitAddressesComponent(&exitAddressesParts{
		settings:   args.Settings,
		rules:      self.exitAddressesRules,
		interfaces: args.InterfaceAddresses,
		public:     public,
		clock:      self.clock,
		log:        self.log,
	})
}

// This Sidecar's newest bridge compile's rules, or why there are none: no bridge runs here, or it holds no compile.
func (self *Sidecar) exitAddressesRules() (*bridge.BridgeRules, error) {
	component := self.bridgeComponent()
	if component == nil {
		return nil, errors.New("no bridge runs on this sidecar")
	}
	compiled := component.Compiled()
	if compiled == nil || compiled.State == nil {
		return nil, errors.New("the bridge holds no compile")
	}
	rules := &bridge.BridgeRules{}
	if err := proto.Unmarshal(compiled.State.GetRules(), rules); err != nil {
		return nil, fmt.Errorf("the bridge compile's rules do not read: %w", err)
	}
	return rules, nil
}

// What the component runs on, which a test fakes.
type exitAddressesParts struct {
	settings   *ExitAddressesSettings
	rules      func() (*bridge.BridgeRules, error)
	interfaces func() ([]netip.Addr, error)
	public     func(ctx context.Context) (netip.Addr, error)
	clock      Clock
	log        Logger
}

// The exit's component (the file header's answer row): it serves EXIT_ADDRESSES on each client generation's
// dispatcher, and holds the public address GET /hello last answered.
type ExitAddressesComponent struct {
	settings   *ExitAddressesSettings
	rules      func() (*bridge.BridgeRules, error)
	interfaces func() ([]netip.Addr, error)
	public     func(ctx context.Context) (netip.Addr, error)
	clock      Clock
	log        Logger

	stateLock sync.Mutex
	// the public address the last GET /hello that answered gave, and when; invalid before one
	publicAddr netip.Addr
	publicAt   time.Time
	// the GET /hello in flight, which a concurrent ask joins; nil while none is
	publicAsk *exitAddressesPublicAsk
}

// One GET /hello and what it answered, read once done closes.
type exitAddressesPublicAsk struct {
	done chan struct{}
	addr netip.Addr
	err  error
}

// A component over parts.
func newExitAddressesComponent(parts *exitAddressesParts) (*ExitAddressesComponent, error) {
	if parts == nil || parts.rules == nil || parts.interfaces == nil || parts.public == nil {
		return nil, errors.New("exit addresses: its rules and the host's addresses")
	}
	settings := parts.settings
	if settings == nil {
		settings = DefaultExitAddressesSettings()
	}
	if err := settings.validate(); err != nil {
		return nil, err
	}
	clock := parts.clock
	if clock == nil {
		clock = RealClock{}
	}
	log := parts.log
	if log == nil {
		log = NewNoopLogger()
	}
	return &ExitAddressesComponent{
		settings:   settings,
		rules:      parts.rules,
		interfaces: parts.interfaces,
		public:     parts.public,
		clock:      clock,
		log:        log,
	}, nil
}

// See SidecarComponent.
func (self *ExitAddressesComponent) Name() string {
	return exitAddressesComponentName
}

// Serves the ask on the generation's dispatcher until env.Ctx ends. See SidecarComponent.
func (self *ExitAddressesComponent) Attach(env *SidecarEnv) error {
	if env == nil || env.Subprotocol == nil {
		return errors.New("exit addresses: the generation's dispatcher")
	}
	return self.attach(env.Ctx, env.Subprotocol)
}

// What the component reaches of a generation's dispatcher: a *Subprotocol, or a test's.
type exitAddressesHandlers interface {
	Handle(messageType protocol.MessageType, handler SubprotocolHandler, options *HandleOptions) (remove func(), err error)
}

// Attach on a dispatcher.
func (self *ExitAddressesComponent) attach(ctx context.Context, dispatcher exitAddressesHandlers) error {
	remove, err := dispatcher.Handle(protocol.MessageType_EXIT_ADDRESSES, self.handle, nil)
	if err != nil {
		return err
	}
	context.AfterFunc(ctx, remove)
	return nil
}

// Nothing of the component's own runs between asks, and an ask ends with its request. See SidecarComponent.
func (self *ExitAddressesComponent) Close() {
}

// One ask (the file header's answer row). Refused PERMISSION_DENIED without a verified peer or for a peer the compile
// lets not exit here, INVALID_ARGUMENT for a body that does not read, FAILED_PRECONDITION while this host serves no
// exit, RESOURCE_EXHAUSTED past the wire's interface addresses, and UNAVAILABLE while its addresses do not read. No
// refusal names an address.
func (self *ExitAddressesComponent) handle(ctx context.Context, request *SubprotocolRequest) ([]byte, error) {
	if request.Peer == nil {
		return nil, &SubprotocolError{Code: protocol.ErrorCode_ERR_PERMISSION_DENIED}
	}
	if err := proto.Unmarshal(request.Body, &protocol.ExitAddresses{}); err != nil {
		return nil, &SubprotocolError{Code: protocol.ErrorCode_ERR_INVALID_ARGUMENT}
	}
	rules, err := self.rules()
	if err != nil || !exitAddressesServesExit(rules) {
		return nil, &SubprotocolError{Code: protocol.ErrorCode_ERR_FAILED_PRECONDITION, Message: "this host serves no exit"}
	}
	if !exitAddressesSubjectExits(rules, request.Peer.SidecarId, self.clock.Now()) {
		return nil, &SubprotocolError{Code: protocol.ErrorCode_ERR_PERMISSION_DENIED, Message: "no exit through this host for the peer"}
	}
	interfaces, err := self.interfaceAddresses()
	if err != nil {
		return nil, err
	}
	public, err := self.publicAddress(ctx)
	if err != nil {
		if self.log.V(1).Enabled() {
			self.log.Infof("[fetch]this exit's public address is not known, so it answers no ask for it")
		}
		return nil, &SubprotocolError{Code: protocol.ErrorCode_ERR_UNAVAILABLE, Message: "the exit's public address is not known"}
	}
	if exitAddressesTranslatedIpv4(interfaces) && !public.Is4() {
		return nil, &SubprotocolError{Code: protocol.ErrorCode_ERR_UNAVAILABLE, Message: "the exit's public IPv4 address is not known"}
	}
	result := &protocol.ExitAddressesResult{PublicAddresses: [][]byte{protocol.ExitAddressBytes(public)}}
	for _, addr := range interfaces {
		result.InterfaceAddresses = append(result.InterfaceAddresses, protocol.ExitAddressBytes(addr))
	}
	return proto.Marshal(result)
}

// Whether the host's IPv4 traffic leaves through a translation (the file header): it holds IPv4 interface addresses and
// none of them is public, as connect's check, which the device's egress runs, judges it.
func exitAddressesTranslatedIpv4(interfaces []netip.Addr) bool {
	held := false
	for _, addr := range interfaces {
		if !addr.Is4() {
			continue
		}
		if connect.SidecarEgressPublic(addr) {
			return false
		}
		held = true
	}
	return held
}

// Whether rules serve an exit in force: an exit route's served row that is not draining (§17.6's rule 7). A draining
// exit keeps its pinned flows, and takes no new session.
func exitAddressesServesExit(rules *bridge.BridgeRules) bool {
	for _, served := range rules.GetServed() {
		if served.GetKind() == bridge.BridgeRouteKind_BRIDGE_ROUTE_KIND_EXIT && served.GetDrainingSince() == 0 {
			return true
		}
	}
	return false
}

// Whether rules let sidecarId exit through this host at now: a subject of its own holding an exit row that has not
// lapsed, as the hook's rule 7 reads it.
func exitAddressesSubjectExits(rules *bridge.BridgeRules, sidecarId Id, now time.Time) bool {
	nowMs := now.UnixMilli()
	for _, subject := range rules.GetSubjects() {
		if !bytes.Equal(subject.GetSidecarId(), sidecarId.Bytes()) {
			continue
		}
		for _, row := range subject.GetExit() {
			if row.GetExpires() == 0 || nowMs < row.GetExpires() {
				return true
			}
		}
	}
	return false
}

// This host's interface addresses as an answer carries them: the host's list less loopback, link-local, multicast,
// unspecified and zoned addresses, each unmapped and once. Refused RESOURCE_EXHAUSTED past the wire's bound, and
// UNAVAILABLE while the list does not read.
func (self *ExitAddressesComponent) interfaceAddresses() ([]netip.Addr, error) {
	listed, err := self.interfaces()
	if err != nil {
		return nil, &SubprotocolError{Code: protocol.ErrorCode_ERR_UNAVAILABLE, Message: "the exit's interfaces do not read"}
	}
	addrs := []netip.Addr{}
	for _, addr := range listed {
		addr = addr.Unmap()
		if !addr.IsValid() || addr.Zone() != "" || addr.IsUnspecified() || addr.IsLoopback() || addr.IsLinkLocalUnicast() ||
			addr.IsMulticast() || slices.Contains(addrs, addr) {
			continue
		}
		if self.settings.Wire.InterfaceAddressMaxCount <= len(addrs) {
			return nil, &SubprotocolError{Code: protocol.ErrorCode_ERR_RESOURCE_EXHAUSTED, Message: "more interface addresses than an answer carries"}
		}
		addrs = append(addrs, addr)
	}
	return addrs, nil
}

// The public address this host is reached by: the one GET /hello answered within PublicAddressMaxAge, else what a
// fresh ask answers, one ask at a time, so an ask in flight is joined and its answer, or its failure, is the joiner's
// too. A failed ask keeps nothing, so the next one asks again.
func (self *ExitAddressesComponent) publicAddress(ctx context.Context) (netip.Addr, error) {
	addr, ask, asking := func() (netip.Addr, *exitAddressesPublicAsk, bool) {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		if self.publicAddr.IsValid() && self.clock.Now().Sub(self.publicAt) < self.settings.PublicAddressMaxAge {
			return self.publicAddr, nil, false
		}
		if self.publicAsk != nil {
			return netip.Addr{}, self.publicAsk, false
		}
		self.publicAsk = &exitAddressesPublicAsk{done: make(chan struct{})}
		return netip.Addr{}, self.publicAsk, true
	}()
	if addr.IsValid() {
		return addr, nil
	}
	if !asking {
		select {
		case <-ask.done:
			return ask.addr, ask.err
		case <-ctx.Done():
			return netip.Addr{}, ctx.Err()
		}
	}
	askCtx, cancel := context.WithCancel(ctx)
	stop := self.clock.AfterFunc(self.settings.PublicAddressTimeout, cancel)
	testHookBarrier("exit_addresses.public.before", "")
	answered, err := self.public(askCtx)
	testHookBarrier("exit_addresses.public.after", "")
	stop()
	cancel()
	if err == nil && (!answered.IsValid() || answered.Zone() != "") {
		err = errors.New("exit addresses: a public address that does not read")
	}
	answered = answered.Unmap()
	func() {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		if err == nil {
			self.publicAddr, self.publicAt = answered, self.clock.Now()
		}
		ask.addr, ask.err = answered, err
		self.publicAsk = nil
		close(ask.done)
	}()
	if err != nil {
		return netip.Addr{}, err
	}
	return answered, nil
}

// What asking an exit reaches of a generation's dispatcher: a *Subprotocol, or a test's.
type exitAddressesCaller interface {
	Call(ctx context.Context, clientId Id, messageType protocol.MessageType, body []byte, options *CallOptions) ([]byte, error)
}

// The own addresses of the exit at exitClientId (the file header's ask row): its interface addresses, then its public
// ones, each once, from one EXIT_ADDRESSES call over caller within timeout, held whole to wire's rule.
func askExitAddresses(ctx context.Context, caller exitAddressesCaller, exitClientId Id, timeout time.Duration, wire *protocol.ExitAddressesWireSettings) ([]netip.Addr, error) {
	body, err := proto.Marshal(&protocol.ExitAddresses{})
	if err != nil {
		return nil, err
	}
	response, err := caller.Call(ctx, exitClientId, protocol.MessageType_EXIT_ADDRESSES, body, &CallOptions{Timeout: timeout})
	if err != nil {
		return nil, err
	}
	result := &protocol.ExitAddressesResult{}
	if err := proto.Unmarshal(response, result); err != nil {
		return nil, fmt.Errorf("%w: the answer does not read", protocol.ErrExitAddressesInvalid)
	}
	interfaces, public, err := protocol.ExitAddressesOf(result, wire)
	if err != nil {
		return nil, err
	}
	addrs := make([]netip.Addr, 0, len(interfaces)+len(public))
	for _, addr := range slices.Concat(interfaces, public) {
		if !slices.Contains(addrs, addr) {
			addrs = append(addrs, addr)
		}
	}
	return addrs, nil
}

// The own addresses of the exit link reached, as that exit answers EXIT_ADDRESSES over this Sidecar's running client
// generation: what a host's SidecarEgressExitDialer answers ExitAddresses from (the file header's ask row). False while
// the link names no exit, no generation runs, or the exit's answer does not come within ctx and the Sidecar's
// EgressExitAddressesTimeout, or does not hold to the wire's rule.
func (self *Sidecar) SidecarEgressExitAddresses(ctx context.Context, link SidecarEgressLink) ([]netip.Addr, bool) {
	if link == nil {
		return nil, false
	}
	exitClientId, _, known, _ := link.Exit()
	if !known || exitClientId == (Id{}) {
		return nil, false
	}
	subprotocol := self.runningSubprotocol()
	if subprotocol == nil {
		return nil, false
	}
	settings := self.settings.Fetch
	if settings == nil {
		settings = DefaultFetchSettings()
	}
	addrs, err := askExitAddresses(ctx, subprotocol, exitClientId, settings.EgressExitAddressesTimeout, settings.EgressExitAddressesWire)
	if err != nil {
		if self.log.V(1).Enabled() {
			self.log.Infof("[fetch]an exit did not answer its own addresses (%s)", exitAddressesRefusalCode(err))
		}
		return nil, false
	}
	return addrs, true
}

// A failed ask as its log names it: the subprotocol's code, or why the answer was not taken, never its text, which
// the exit wrote.
func exitAddressesRefusalCode(err error) string {
	subprotocolErr := &SubprotocolError{}
	switch {
	case errors.As(err, &subprotocolErr):
		return subprotocolErr.Code.String()
	case errors.Is(err, protocol.ErrExitAddressesInvalid):
		return "invalid"
	case errors.Is(err, context.Canceled), errors.Is(err, context.DeadlineExceeded):
		return "ended"
	}
	return "failed"
}

// The running client generation's dispatcher, nil off the connect legs, before the first generation and between two.
func (self *Sidecar) runningSubprotocol() *Subprotocol {
	generation := self.runningGeneration()
	if generation == nil || generation.leg == nil || generation.ctx.Err() != nil {
		return nil
	}
	connectGeneration, ok := generation.leg.(*sidecarConnectGeneration)
	if !ok {
		return nil
	}
	return connectGeneration.subprotocol
}

// What GET /hello answers that this reads: the address api saw the request come from, ip:port.
type sidecarHelloAnswer struct {
	ClientAddress string `json:"client_address"`
}

// GET /hello, asked with no token as connect's client strategy asks it: the address api saw this request come from,
// the public address this host is reached by (the file header). An answer naming none, or none that reads as an
// address with or without its port, is not the route's.
func (self *SidecarApi) helloAddress(ctx context.Context) (netip.Addr, error) {
	answer := &sidecarHelloAnswer{}
	err := self.sendJson(ctx, &sidecarApiRequest{
		route:     sidecarHelloRoute,
		operation: "hello",
		method:    "GET",
		url:       self.settings.ApiUrl + "/hello",
	}, nil, answer)
	if err != nil {
		return netip.Addr{}, err
	}
	text := strings.TrimSpace(answer.ClientAddress)
	addr, err := netip.ParseAddr(text)
	if err != nil {
		addrPort, portErr := netip.ParseAddrPort(text)
		if portErr != nil {
			return netip.Addr{}, fmt.Errorf("sidecar api %s: %w", sidecarHelloRoute, ErrSidecarApiReply)
		}
		addr = addrPort.Addr()
	}
	if addr.Zone() != "" {
		return netip.Addr{}, fmt.Errorf("sidecar api %s: %w", sidecarHelloRoute, ErrSidecarApiReply)
	}
	return addr.Unmap(), nil
}
