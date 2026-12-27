//go:build !ios_extension && !sidecar_http

// The route a connected service's calls take, and a calendar link's (DESIGN-COMPUTE §25.8, §23.7; R-CONN-9, D-CONN-7,
// IC-2, Q-CONN-16; CONN-M13-02). A ServiceEgressSession sends one caller's requests, a connection's or a link's, under
// the network's policy and the caller's own record:
//
//	mode      exits where the policy's connect.egress (calendar.egress for a caldav or ics link, §25.13) sets it, the
//	          policy's exit carrying every call; direct where the policy sets it, or under auto where the caller's
//	          record chose it (the person's choice, or the default a definition's gate set), from the device's own
//	          address with no exit and no URnetwork server; auto otherwise, the default (ServiceEgressModeOf)
//	one exit  under auto the caller keeps one exit (ServiceExit): chosen at its first use as the egress chooses, in the
//	          device's own country where one is offered, recorded by its provider's client id, country and time, and
//	          asked for by that id by every device of the member (connect's ProviderSpec.ClientId), so its refreshes
//	          and calls come from one address. An exit nothing answered through for ExitAnswerTimeout, over the calls
//	          that waited on it (oauth_egress_silence.go), or one that has left the network, is replaced by the next
//	          by the same rule, written with its reason by the caller's conditional record write (KeepExit) before any
//	          request goes through it, and a write another device won hands back that device's exit, which the
//	          session follows. A first exit is written the same way before its first
//	          request, where a record exists; at a connection's code exchange none does yet, and the caller writes the
//	          session's exit with the record it makes (§25.5). The changes of the last 30 days are counted
//	          (ServiceExit.OffersDirect): past two the Connected services screen offers direct
//	names     a public host through the dialer: under auto and exits the egress's (FETCH-M13-01's SidecarEgress), its name
//	          by DoH through the egress; under direct the device's own route (oauth_egress_direct.go, QD-1466), its name
//	          by DoH from the device to the remote resolvers, never the OS resolver; either way each answer held to
//	          §22.4's address checks and the connection pinned to the checked addresses; and beneath those, this file's
//	          floor (serviceEgressAddressFloorRefuses), which refuses a whole answer holding a loopback, private,
//	          shared, link-local, multicast or unspecified address whatever a dialer says. The Sidecar's dialer
//	          (fetch_egress_sidecar.go) composes the two; on js, which has no own-stack dial, direct opens no session,
//	          so no public host is reached under direct there
//	private   the one exception: a host the caller lists as a private name the person typed (a calendar at home, a
//	          person's own issuer), which the host's overlay seam resolves by the device's local zone and reaches over
//	          the overlay under the ACL, its certificate pinned at save by the SHA-256 of its SubjectPublicKeyInfo, or
//	          plain http only where the name is a sidecar of the network, whose overlay flow Required mode encrypts end
//	          to end (DESIGN I-3). With no overlay seam every private name is refused
//	hosts     a request goes only to a host the caller listed, on its listed port (443 for a connection's, §25.8;
//	          what the save showed for a link's, §23.7), https, plain http only as above; never with userinfo or a
//	          cookie; no redirect is followed, a 3xx going back to the caller, whose redirected answer names the
//	          target's host alone (ServiceRedirectHost), so a credential never crosses one; no proxy from the
//	          environment, and no header the caller did not set but Host and the body's framing. A caller that
//	          judges a redirect's target as one it may follow (a calendar's discovery within the registrable domain
//	          the person gave, §23.7) lists that host on the same session (AddHost), so discovery keeps one exit
//	pins      a private name's key is read once, at save, over the overlay (PrivateKeyPin), by a handshake that sends
//	          no request, for the save screen to show and the record to keep
//
// The route's enabled switch (§16.4's connect.enabled and calendar.enabled) turns the network's agents' tools on or
// off, which those tools check (CONN-M13-08, MAILCAL's); the egress does not, since a person's own steps, a sign-in's
// exchange, a disconnect's revocation, a leaving member's, go out whatever the agents may do.
//
// What leaves is TLS from the device to the provider: neither the exit nor URnetwork's servers read a token, a request
// or a result. A sign-in's browser runs outside this egress, from the person's own address (Q-CONN-10); everything
// after it, the code exchange included, leaves here.
//
// Logs name no host, path or address, only the mode and what happened (I-13).
//
// Safe for concurrent use: an egress is fixed once made. A session serializes the opening and replacement of its
// exit under openLock, held across the dialer's and the record's I/O, and keeps what readers see, its hosts among
// them, under stateLock, never across I/O; openLock is always taken first.

package sidecar

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

// What a change of exit says of the exit it replaced: identifiers.
type ServiceExitReason string

const (
	// Nothing answered through it for ExitAnswerTimeout (oauth_egress_silence.go).
	ServiceExitReasonUnanswered ServiceExitReason = "unanswered"
	// It has left the network: the egress could not find it by its client id.
	ServiceExitReasonGone ServiceExitReason = "gone"
)

// What a dialer answers (the seam's errors).
var (
	// No egress reaches the internet from this device for this mode: no window of FETCH-M13-01's egress opens, the
	// policy's exits have no dialer here, or direct has no route on this leg (js). A call answers unreachable.
	ErrServiceEgressUnavailable = errors.New("service egress: no egress on this device")
	// The exit asked for by its client id has left the network: the session replaces it.
	ErrServiceEgressExitGone = errors.New("service egress: the exit has left the network")
	// Nothing answered through the exit: the window of a pinned one did not open, or in a lookup's time nothing from beyond
	// the exit came. The session asks again, and replaces an exit that stays silent.
	ErrServiceEgressExitSilent = errors.New("service egress: the exit is silent")
	// A lookup the exit answered and that brought no address: the name has none, or its own servers gave none in time. The
	// session keeps the exit.
	ErrServiceEgressUnresolved = errors.New("service egress: the name did not resolve")
	// An address §22.4's checks or the floor refused. A call answers address_refused.
	ErrServiceEgressAddressRefused = errors.New("service egress: address refused")
)

// The ranges no public host may resolve to beyond what netip names: RFC 6598's shared space, which an egress treats
// as private (connect's egressPrivateAddress), and IPv4's this-network block.
var (
	serviceEgressSharedPrefix      = netip.MustParsePrefix("100.64.0.0/10")
	serviceEgressThisNetworkPrefix = netip.MustParsePrefix("0.0.0.0/8")
)

// A host as a caller lists it: lowercase DNS labels, no trailing dot.
var serviceEgressHostPattern = &lazyRegexp{expression: `^([a-z0-9]([a-z0-9-]*[a-z0-9])?\.)*[a-z0-9]([a-z0-9-]*[a-z0-9])?$`}

// The ports: https's and http's, identifiers.
const (
	serviceEgressHttpsPort = 443
	serviceEgressHttpPort  = 80
	// The least port other than 443 a public host may be listed on (§23.7: 1024 and up, less the Fetch standard's bad
	// ports, which the dialer refuses): the privileged range's end, a protocol fact.
	serviceEgressUnprivilegedPort = 1024
)

// The product a connection's requests name in their User-Agent, ur-connect/<version> (§25.8's Request row), which the
// callers set, the egress setting no header of its own: an identifier.
const ServiceUserAgentProduct = "ur-connect"

// The exit a connection or a calendar link keeps under auto (§25.6's exit, §23.6, §25.8's One exit), written in its
// record and read by every device of the member. A change is a new ServiceExit, never an edit of one a record holds.
type ServiceExit struct {
	// The exit's provider client id, which every device asks its egress for (connect's ProviderSpec.ClientId).
	ClientId Id `json:"client_id"`
	// The exit's country, its ISO 3166 code as the egress reported it; empty where it reported none.
	Country string `json:"country,omitempty"`
	// When it was chosen, unix milliseconds.
	ChosenMs int64 `json:"chosen_ms"`
	// The changes that led to it, the newest last: those of the last ExitChangeWindow at the change, at most
	// ExitChangeKeptMaxCount.
	Changes []*ServiceExitChange `json:"changes,omitempty"`
}

// One change of a ServiceExit: when the exit before was replaced, and why.
type ServiceExitChange struct {
	AtMs   int64             `json:"at_ms"`
	Reason ServiceExitReason `json:"reason"`
}

// The changes within the settings' window before now: what the Connected services screen counts.
func (self *ServiceExit) ChangeCount(now time.Time, settings *ServiceEgressSettings) int {
	if self == nil {
		return 0
	}
	since := now.Add(-settings.ExitChangeWindow).UnixMilli()
	count := 0
	for _, change := range self.Changes {
		if change != nil && since < change.AtMs {
			count += 1
		}
	}
	return count
}

// Whether the screen offers direct for the route: more than ExitChangeOfferDirectAfter changes in the window, each a new
// address at the next refresh (§25.8).
func (self *ServiceExit) OffersDirect(now time.Time, settings *ServiceEgressSettings) bool {
	return settings.ExitChangeOfferDirectAfter < self.ChangeCount(now, settings)
}

// Whether two exits are the same choice: one client chosen at one time.
func (self *ServiceExit) same(other *ServiceExit) bool {
	if self == nil || other == nil {
		return self == other
	}
	return self.ClientId == other.ClientId && self.ChosenMs == other.ChosenMs
}

// A copy a reader may keep.
func (self *ServiceExit) clone() *ServiceExit {
	if self == nil {
		return nil
	}
	exit := &ServiceExit{ClientId: self.ClientId, Country: self.Country, ChosenMs: self.ChosenMs}
	for _, change := range self.Changes {
		if change != nil {
			exit.Changes = append(exit.Changes, &ServiceExitChange{AtMs: change.AtMs, Reason: change.Reason})
		}
	}
	return exit
}

// The exit chosen at now in place of self, nil for a first choice, replaced for reason: self's changes within the
// window, this one appended, the newest kept.
func (self *ServiceExit) next(clientId Id, country string, now time.Time, reason ServiceExitReason, settings *ServiceEgressSettings) *ServiceExit {
	exit := &ServiceExit{ClientId: clientId, Country: country, ChosenMs: now.UnixMilli()}
	if self == nil {
		return exit
	}
	since := now.Add(-settings.ExitChangeWindow).UnixMilli()
	for _, change := range self.Changes {
		if change != nil && since < change.AtMs {
			exit.Changes = append(exit.Changes, &ServiceExitChange{AtMs: change.AtMs, Reason: change.Reason})
		}
	}
	exit.Changes = append(exit.Changes, &ServiceExitChange{AtMs: exit.ChosenMs, Reason: reason})
	if keep := settings.ExitChangeKeptMaxCount; 0 <= keep && keep < len(exit.Changes) {
		exit.Changes = slices.Clone(exit.Changes[len(exit.Changes)-keep:])
	}
	return exit
}

// Whether a record's exit is one this file could have written: a client, a time, known reasons.
func (self *ServiceExit) valid() bool {
	if self == nil || self.ClientId == (Id{}) || self.ChosenMs <= 0 {
		return false
	}
	for _, change := range self.Changes {
		if change == nil || change.AtMs <= 0 || (change.Reason != ServiceExitReasonUnanswered && change.Reason != ServiceExitReasonGone) {
			return false
		}
	}
	return true
}

// A caller's own choice of route and the exit its record keeps (§25.6's egress and exit, a link's alike).
type ServiceRoute struct {
	// direct where the person chose it for this connection or link (ur connect <label> --egress direct, the screen),
	// or the definition's gate made it its default (§25.4's egress); auto, or empty, otherwise. Never exits, which is
	// the network's policy alone.
	Egress AclComputeEgress
	// Under auto, the exit the record keeps; nil before its first use.
	Exit *ServiceExit
}

// The way a caller's calls leave (§25.8's Path; Q-CONN-16): exits or direct where policy, the network's route for the
// caller's kind (ComputePolicyView.Connect's for a connection and an OAuth calendar form, Calendar's for a caldav or
// ics link), sets it; under auto, direct where route chose it, else auto. A policy not yet read is refused, so a
// network that narrowed its egress is never taken as wide before its block arrives.
func ServiceEgressModeOf(policy *ComputeRoutePolicy, route *ServiceRoute) (AclComputeEgress, error) {
	if policy == nil {
		return "", serviceRefusal(ServiceCodeRefused, ErrComputePolicyUnread, "the network's egress policy is not read yet")
	}
	switch policy.Egress {
	case AclComputeEgressExits:
		if policy.Exit == "" {
			return "", serviceRefusal(ServiceCodeRefused, nil, "the policy's exits name no exit")
		}
		return AclComputeEgressExits, nil
	case AclComputeEgressDirect:
		return AclComputeEgressDirect, nil
	case AclComputeEgressAuto, "":
	default:
		return "", serviceRefusal(ServiceCodeRefused, nil, "the policy names an egress this build does not take")
	}
	if route != nil {
		switch route.Egress {
		case AclComputeEgressDirect:
			return AclComputeEgressDirect, nil
		case AclComputeEgressAuto, "":
		default:
			return "", serviceRefusal(ServiceCodeRefused, nil, "a record names an egress only the policy may set")
		}
	}
	return AclComputeEgressAuto, nil
}

// One host a caller's requests may reach, with how it is reached (§25.8's Hosts, §23.7's Credentials).
type ServiceEgressHost struct {
	// Lowercase DNS labels, no trailing dot, exactly as the request's URL writes it.
	Name string
	// 443 for a connection's (§25.8); for a link's, the port its save showed (§23.7): 443, or 1024 and up.
	Port uint16
	// A private name of the network the person typed (§25.8's exception): resolved by the local zone and reached over
	// the overlay. Never set from discovery or a redirect, only from what the person gave.
	Private bool
	// For a private name over TLS: the SHA-256 of the server certificate's SubjectPublicKeyInfo, pinned at save.
	PinnedSpkiSha256 []byte
	// For a private name that is a sidecar of the network: plain http, in place of a pin.
	PlainHttp bool
}

// A host's checks, as Session takes it.
func (self *ServiceEgressHost) check() error {
	if self == nil || !serviceEgressHostPattern.MatchString(self.Name) {
		return fmt.Errorf("a host that is not lowercase DNS labels")
	}
	// a name, never an address: an address skips every lookup's checks, and no certificate a provider holds names one
	if _, err := netip.ParseAddr(self.Name); err == nil {
		return fmt.Errorf("a host that is an address, not a name")
	}
	if self.Port == 0 {
		return fmt.Errorf("a host without its port")
	}
	if !self.Private {
		if self.PlainHttp || self.PinnedSpkiSha256 != nil {
			return fmt.Errorf("a public host with a pin or plain http, which only a private name takes")
		}
		if self.Port != serviceEgressHttpsPort && self.Port < serviceEgressUnprivilegedPort {
			return fmt.Errorf("a public host on a privileged port other than 443")
		}
		return nil
	}
	if self.PlainHttp == (len(self.PinnedSpkiSha256) == sha256.Size) {
		return fmt.Errorf("a private name needs exactly one of a SHA-256 pin and plain http")
	}
	return nil
}

// What a session of the egress's dialer is asked for: FETCH-M13-01's SidecarEgress.Session arguments, as a route's
// calls need them.
type ServiceEgressDialArgs struct {
	// A model call requires its named country. A service has only a country preference.
	RequiredCountry string
	// A model call's, whose window is one of the model calls' own (§53.7).
	Model bool
	// auto, exits or direct.
	Egress AclComputeEgress
	// Under exits: the policy's exit, a tag: or sidecar: selector.
	Exit string
	// Under auto: the exit to pin, by its provider client id; nil asks the egress to choose one.
	ClientId *Id
	// Under auto, choosing: the device's own country, which the egress prefers where it offers an exit there; empty
	// for no preference.
	Country string
	// Under auto, choosing: exits not to choose, the ones this session found failing.
	Exclude []Id
	// The connection's or calendar link's record, whose window the egress keeps between its calls (§53.6;
	// fetch_egress_kept.go); nil for a window of the session's own.
	Keep *Id
}

// The egress a route's public calls take (FETCH-M13-01's SidecarEgress under auto and exits, §22.4; the device's own
// route under direct, oauth_egress_direct.go): names by DoH, each answer held to the address checks, every dial pinned
// to checked addresses. Implementations are safe for concurrent use.
type ServiceEgressDialer interface {
	// A window of the egress for args; ErrServiceEgressExitGone where a pinned exit has left the network.
	Session(ctx context.Context, args *ServiceEgressDialArgs) (ServiceEgressDialSession, error)
}

// One window of a ServiceEgressDialer: every lookup and dial leaves by one exit, or under direct from the device's own
// address. Implementations are safe for concurrent use.
type ServiceEgressDialSession interface {
	// Under auto, the exit: its provider client id and country, empty where the egress reported none.
	Exit() (clientId Id, country string)
	// host's addresses, each passing §22.4's checks; a name under the network's private suffix refused. Where it brings
	// none, ErrServiceEgressExitSilent or ErrServiceEgressUnresolved says whether the exit answered; an error with neither
	// counts as an exit's silence only where the wait for it was cut.
	Resolve(ctx context.Context, host string) ([]netip.Addr, error)
	// A connection to host:port pinned to addrs, which Resolve checked, through the window.
	DialPinned(ctx context.Context, host string, port uint16, addrs []netip.Addr) (net.Conn, error)
	Close() error
}

// The device's overlay, for a private name the person typed (§25.8's exception, §23.7): the host's (the daemon's
// bridge, an app's), since the root may import no device/ (D-SDK-20). Implementations are safe for concurrent use.
type ServiceEgressOverlay interface {
	// Whether host, lowercase with no trailing dot, is a name under one of the network's private zones (§12.9).
	PrivateName(host string) bool
	// The overlay address the device's local zone answers for host, and whether it is a sidecar of the network.
	Resolve(ctx context.Context, host string) (addr netip.Addr, sidecar bool, err error)
	// A connection to address over the overlay, under the ACL as any of the device's own flows.
	Dial(ctx context.Context, address netip.AddrPort) (net.Conn, error)
}

// What NewServiceEgress builds on.
type ServiceEgressArgs struct {
	// Nil takes DefaultServiceEgressSettings.
	Settings *ServiceEgressSettings
	// Required: FETCH-M13-01's egress, or a stand-in that refuses.
	Dialer ServiceEgressDialer
	// Nil refuses every private name.
	Overlay ServiceEgressOverlay
	// The device's own country for choosing an exit, read at each choice; nil or empty prefers none.
	Country func() string
	// Nil reads real time.
	Clock Clock
	// Nil logs nothing.
	Log Logger
	// The roots a public host's certificate must chain to; nil for the system's.
	RootCAs *x509.CertPool
}

// See the file header.
type ServiceEgress struct {
	settings *ServiceEgressSettings
	dialer   ServiceEgressDialer
	overlay  ServiceEgressOverlay
	country  func() string
	clock    Clock
	log      Logger
	rootCAs  *x509.CertPool
	silences *serviceExitSilences
}

// An egress over args.
func NewServiceEgress(args *ServiceEgressArgs) (*ServiceEgress, error) {
	if args == nil || args.Dialer == nil {
		return nil, errors.New("service egress: a dialer")
	}
	settings := args.Settings
	if settings == nil {
		settings = DefaultServiceEgressSettings()
	}
	if settings.ExitAnswerTimeout <= 0 || settings.PrivateKeyPinTimeout <= 0 || settings.ExitReplaceMaxCount < 0 ||
		settings.ExitChangeKeptMaxCount < 0 || settings.ExitAnswerAgainTimeout <= 0 || settings.ExitAskAgainInterval <= 0 {
		return nil, errors.New("service egress: settings without an answer bound, or with a negative count")
	}
	clock := args.Clock
	if clock == nil {
		clock = RealClock{}
	}
	log := args.Log
	if log == nil {
		log = NewNoopLogger()
	}
	country := args.Country
	if country == nil {
		country = func() string { return "" }
	}
	return &ServiceEgress{
		settings: settings,
		dialer:   args.Dialer,
		overlay:  args.Overlay,
		country:  country,
		clock:    clock,
		log:      log,
		rootCAs:  args.RootCAs,
		silences: newServiceExitSilences(settings),
	}, nil
}

// The egress's settings, for the screen's count of changes.
func (self *ServiceEgress) Settings() *ServiceEgressSettings {
	return self.settings
}

// The SHA-256 of the SubjectPublicKeyInfo a private name of the network shows on port, read at save for the person to
// see and the record to pin (§25.8's exception, §23.7's Scheme and ports): over the overlay to the address the local
// zone answers, by a TLS handshake that judges no chain, since no public authority names a private name (DESIGN
// §12.9), and sends no request, so nothing of a caller's crosses before the person has confirmed the key. A name that
// is no private name of the network, or a device with no overlay seam, is refused as address_refused; the dial and
// handshake are bounded by PrivateKeyPinTimeout.
func (self *ServiceEgress) PrivateKeyPin(ctx context.Context, name string, port uint16) ([]byte, error) {
	if !serviceEgressHostPattern.MatchString(name) || port == 0 {
		return nil, serviceRefusal(ServiceCodeHostRefused, nil, "a host that is not lowercase DNS labels with a port")
	}
	if self.overlay == nil {
		return nil, serviceRefusal(ServiceCodeAddressRefused, nil, "no overlay on this device reaches a private name")
	}
	if !self.overlay.PrivateName(name) {
		return nil, serviceRefusal(ServiceCodeAddressRefused, nil, "a host that is no private name of the network")
	}
	pinCtx, cancel := context.WithCancel(ctx)
	defer cancel()
	var fired atomic.Bool
	stop := self.clock.AfterFunc(self.settings.PrivateKeyPinTimeout, func() {
		fired.Store(true)
		cancel()
	})
	defer stop()
	refusal := func(err error, message string) error {
		if fired.Load() && ctx.Err() == nil {
			return serviceRefusal(ServiceCodeTimeout, err, "the private name did not answer")
		}
		return serviceRefusal(ServiceCodeUnreachable, err, "%s", message)
	}
	addr, _, err := self.overlay.Resolve(pinCtx, name)
	if err != nil {
		return nil, refusal(err, "the local zone answered no address")
	}
	raw, err := self.overlay.Dial(pinCtx, netip.AddrPortFrom(addr, port))
	if err != nil {
		return nil, refusal(err, "the overlay did not reach the private name")
	}
	defer raw.Close()
	var spkiSha256 []byte
	connection := tls.Client(raw, &tls.Config{
		ServerName: name,
		MinVersion: tls.VersionTLS12,
		// the key is what the person confirms, so no chain is judged here
		InsecureSkipVerify: true,
		VerifyConnection: func(state tls.ConnectionState) error {
			if len(state.PeerCertificates) == 0 {
				return serviceRefusal(ServiceCodeAddressRefused, nil, "a private name that showed no certificate")
			}
			sum := sha256.Sum256(state.PeerCertificates[0].RawSubjectPublicKeyInfo)
			spkiSha256 = sum[:]
			return nil
		},
	})
	if err := connection.HandshakeContext(pinCtx); err != nil {
		if refused := (*ServiceError)(nil); errors.As(err, &refused) {
			return nil, refused
		}
		return nil, refusal(err, "the private name's TLS did not complete")
	}
	connection.Close()
	return spkiSha256, nil
}

// What a session is opened with.
type ServiceEgressSessionArgs struct {
	// The network's route for the caller's kind (ComputePolicyView's Connect or Calendar). Required: nil, a policy not
	// yet read, is refused.
	Policy *ComputeRoutePolicy
	// The caller's record's choice and exit; nil for auto with none kept yet.
	Route *ServiceRoute
	// The hosts the session may reach. At least one.
	Hosts []*ServiceEgressHost
	// Writes next into the caller's record in place of previous (nil for none), conditional on the record still
	// keeping previous, before next is used; answers the exit the record keeps after: next where this write landed,
	// else the one another device wrote, which the session then uses. Nil only where no record exists yet, a
	// connection's code exchange, and then Route keeps no exit: the caller writes Exit's with the record it makes.
	KeepExit func(ctx context.Context, previous *ServiceExit, next *ServiceExit) (*ServiceExit, error)
	// The caller's record, whose window stays open between its sessions (ServiceEgressDialArgs.Keep); nil for none.
	Keep *Id
}

// A session for one caller's requests. Its exit, under auto, opens at the first request to a public host.
func (self *ServiceEgress) Session(args *ServiceEgressSessionArgs) (*ServiceEgressSession, error) {
	if args == nil {
		return nil, serviceRefusal(ServiceCodeRefused, nil, "a session without its arguments")
	}
	mode, err := ServiceEgressModeOf(args.Policy, args.Route)
	if err != nil {
		return nil, err
	}
	if len(args.Hosts) == 0 {
		return nil, serviceRefusal(ServiceCodeHostRefused, nil, "a session that may reach no host")
	}
	session := &ServiceEgressSession{
		egress:   self,
		mode:     mode,
		hosts:    map[string]*ServiceEgressHost{},
		keepExit: args.KeepExit,
		keep:     args.Keep,
	}
	if mode == AclComputeEgressExits {
		session.exitSelector = args.Policy.Exit
	}
	err = func() error {
		session.stateLock.Lock()
		defer session.stateLock.Unlock()
		for _, host := range args.Hosts {
			if err := session.addHostWithLock(host); err != nil {
				return err
			}
		}
		return nil
	}()
	if err != nil {
		return nil, err
	}
	if args.Route != nil && args.Route.Exit != nil && mode == AclComputeEgressAuto {
		if !args.Route.Exit.valid() {
			return nil, serviceRefusal(ServiceCodeUnreachable, nil, "the record keeps an exit this build does not read")
		}
		if args.KeepExit == nil {
			return nil, serviceRefusal(ServiceCodeUnreachable, nil, "a record's exit with no way to write its replacement")
		}
		session.exit = args.Route.Exit.clone()
	}
	session.transport = &http.Transport{
		Proxy:                  nil,
		DialContext:            session.dialPlain,
		DialTLSContext:         session.dialTls,
		DisableCompression:     true,
		MaxResponseHeaderBytes: int64(self.settings.ResponseHeaderMaxByteCount),
		IdleConnTimeout:        self.settings.IdleConnectionTimeout,
	}
	session.client = &http.Client{
		Transport: session.transport,
		// a 3xx goes back to the caller: no redirect carries a credential anywhere
		CheckRedirect: func(request *http.Request, via []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}
	return session, nil
}

// An exit found failing, which the next opening replaces.
type serviceEgressFailure struct {
	clientId Id
	reason   ServiceExitReason
}

// See the file header.
type ServiceEgressSession struct {
	egress       *ServiceEgress
	mode         AclComputeEgress
	exitSelector string
	keepExit     func(ctx context.Context, previous *ServiceExit, next *ServiceExit) (*ServiceExit, error)
	keep         *Id
	transport    *http.Transport
	client       *http.Client

	// Serializes opening and replacing the dialer's session, across their I/O.
	openLock sync.Mutex
	// What the next opening replaces, set by a failure; guarded by openLock.
	failure *serviceEgressFailure
	// The exits this session found failing, which a choice excludes; guarded by openLock.
	excluded []Id
	// The replacements made; guarded by openLock.
	replacedCount int

	stateLock sync.Mutex
	// The hosts listed, by name: the session's own copies, never edited once listed.
	hosts map[string]*ServiceEgressHost
	// The dialer's session in use, nil before the first public request or after a failure.
	dial ServiceEgressDialSession
	// Under auto, the exit the record keeps and the session uses; nil before the first choice.
	exit   *ServiceExit
	closed bool
}

// The way this session's calls leave.
func (self *ServiceEgressSession) Mode() AclComputeEgress {
	return self.mode
}

// Lists host on the session, checked as Session checks its hosts: for a caller that judged a redirect's target or a
// discovery document's host as one it may reach (§23.7's registrable domain, §25.4's hosts), so later requests keep the
// session's exit. A host already listed is refused, never widened.
func (self *ServiceEgressSession) AddHost(host *ServiceEgressHost) error {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	if self.closed {
		return serviceRefusal(ServiceCodeUnreachable, nil, "the session has ended")
	}
	return self.addHostWithLock(host)
}

// Lists a copy of host, checked; a host already listed is refused.
func (self *ServiceEgressSession) addHostWithLock(host *ServiceEgressHost) error {
	if err := host.check(); err != nil {
		return serviceRefusal(ServiceCodeHostRefused, nil, "%v", err)
	}
	if _, listed := self.hosts[host.Name]; listed {
		return serviceRefusal(ServiceCodeHostRefused, nil, "a host listed twice")
	}
	self.hosts[host.Name] = &ServiceEgressHost{
		Name:             host.Name,
		Port:             host.Port,
		Private:          host.Private,
		PinnedSpkiSha256: bytes.Clone(host.PinnedSpkiSha256),
		PlainHttp:        host.PlainHttp,
	}
	return nil
}

// The listed host by name, nil for none.
func (self *ServiceEgressSession) listed(name string) *ServiceEgressHost {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	return self.hosts[name]
}

// Under auto, the exit the session uses and its record keeps, a copy; nil before its first public request, and under
// exits or direct.
func (self *ServiceEgressSession) Exit() *ServiceExit {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	return self.exit.clone()
}

// Sends request and answers its response, a 3xx among them, which no redirect follows. A request to a host not listed,
// on another port or scheme, with userinfo or a cookie, is refused before anything is dialed. Refusals are
// *ServiceErrors: host_refused, address_refused, unreachable, timeout.
func (self *ServiceEgressSession) Do(request *http.Request) (*http.Response, error) {
	if request == nil || request.URL == nil {
		return nil, serviceRefusal(ServiceCodeHostRefused, nil, "no request")
	}
	if _, err := self.allowed(request.URL); err != nil {
		return nil, err
	}
	// the Host header names the host dialed, or is left to the URL
	if request.Host != "" && request.Host != request.URL.Host {
		return nil, serviceRefusal(ServiceCodeHostRefused, nil, "a Host header naming another host")
	}
	// whatever the key's spelling: a header set straight into the map skips canonicalization, and is sent as written
	for key := range request.Header {
		if strings.EqualFold(key, "Cookie") {
			return nil, serviceRefusal(ServiceCodeRefused, nil, "a request carrying a cookie")
		}
	}
	response, err := self.client.Do(request)
	if err != nil {
		if refusal := (*ServiceError)(nil); errors.As(err, &refusal) {
			return nil, refusal
		}
		if errors.Is(err, context.DeadlineExceeded) || errors.Is(err, context.Canceled) {
			return nil, serviceRefusal(ServiceCodeTimeout, err, "the call ended before its answer")
		}
		return nil, serviceRefusal(ServiceCodeUnreachable, err, "the service did not answer")
	}
	return response, nil
}

// Ends the session: its window and idle connections. A Do after Close answers unreachable.
func (self *ServiceEgressSession) Close() error {
	var dial ServiceEgressDialSession
	func() {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		self.closed = true
		dial, self.dial = self.dial, nil
	}()
	self.transport.CloseIdleConnections()
	if dial != nil {
		return dial.Close()
	}
	return nil
}

// The listed host a URL reaches, or why it may not: the scheme the host takes, its exact name and port, no userinfo.
func (self *ServiceEgressSession) allowed(target *url.URL) (*ServiceEgressHost, error) {
	if target.User != nil || target.Opaque != "" {
		return nil, serviceRefusal(ServiceCodeHostRefused, nil, "a URL carrying userinfo or no host")
	}
	host := self.listed(target.Hostname())
	if host == nil {
		return nil, serviceRefusal(ServiceCodeHostRefused, nil, "a host the caller did not list")
	}
	scheme := "https"
	defaultPort := serviceEgressHttpsPort
	if host.PlainHttp {
		scheme, defaultPort = "http", serviceEgressHttpPort
	}
	if target.Scheme != scheme {
		return nil, serviceRefusal(ServiceCodeHostRefused, nil, "a scheme the host does not take")
	}
	port := defaultPort
	if text := target.Port(); text != "" {
		parsed, err := strconv.ParseUint(text, 10, 16)
		if err != nil {
			return nil, serviceRefusal(ServiceCodeHostRefused, nil, "a port that does not read")
		}
		port = int(parsed)
	}
	if port != int(host.Port) {
		return nil, serviceRefusal(ServiceCodeHostRefused, nil, "a port the host is not listed on")
	}
	return host, nil
}

// The listed host of a dial's address.
func (self *ServiceEgressSession) dialHost(address string) (*ServiceEgressHost, error) {
	name, portText, err := net.SplitHostPort(address)
	if err != nil {
		return nil, serviceRefusal(ServiceCodeHostRefused, nil, "a dial address that does not read")
	}
	host := self.listed(name)
	if host == nil || portText != strconv.Itoa(int(host.Port)) {
		return nil, serviceRefusal(ServiceCodeHostRefused, nil, "a dial to a host the caller did not list")
	}
	return host, nil
}

// http.Transport's dial for http: a listed private name that is a sidecar of the network, alone.
func (self *ServiceEgressSession) dialPlain(ctx context.Context, network string, address string) (net.Conn, error) {
	ctx = withoutClientTrace(ctx)
	host, err := self.dialHost(address)
	if err != nil {
		return nil, err
	}
	if !host.Private || !host.PlainHttp {
		return nil, serviceRefusal(ServiceCodeHostRefused, nil, "plain http to a host that takes https")
	}
	return self.dialPrivate(ctx, host)
}

// http.Transport's dial for https: TLS over the egress to a public host, its chain judged by the roots; or over the
// overlay to a private name, its key pinned.
func (self *ServiceEgressSession) dialTls(ctx context.Context, network string, address string) (net.Conn, error) {
	// choosing an exit writes it to the connection's record first, a request of its own (http_request_trace.go)
	ctx = withoutClientTrace(ctx)
	host, err := self.dialHost(address)
	if err != nil {
		return nil, err
	}
	if host.PlainHttp {
		return nil, serviceRefusal(ServiceCodeHostRefused, nil, "https to a host that takes plain http")
	}
	config := &tls.Config{ServerName: host.Name, MinVersion: tls.VersionTLS12, RootCAs: self.egress.rootCAs}
	var raw net.Conn
	if host.Private {
		pin := host.PinnedSpkiSha256
		// no public authority names a private name (DESIGN §12.9), so the chain is not judged; the leaf's key is pinned
		// instead, which VerifyConnection checks before the handshake completes
		config.InsecureSkipVerify = true
		config.VerifyConnection = func(state tls.ConnectionState) error {
			if len(state.PeerCertificates) == 0 {
				return serviceRefusal(ServiceCodeAddressRefused, nil, "a private name that showed no certificate")
			}
			sum := sha256.Sum256(state.PeerCertificates[0].RawSubjectPublicKeyInfo)
			if !bytes.Equal(sum[:], pin) {
				return serviceRefusal(ServiceCodeAddressRefused, nil, "a private name whose key is not the one pinned at save")
			}
			return nil
		}
		raw, err = self.dialPrivate(ctx, host)
	} else {
		raw, err = self.dialPublic(ctx, host)
	}
	if err != nil {
		return nil, err
	}
	connection := tls.Client(raw, config)
	if err := connection.HandshakeContext(ctx); err != nil {
		raw.Close()
		if refusal := (*ServiceError)(nil); errors.As(err, &refusal) {
			return nil, refusal
		}
		return nil, serviceRefusal(ServiceCodeUnreachable, err, "the service's TLS did not complete")
	}
	return connection, nil
}

// A connection over the overlay to a listed private name: its local zone's address, plain http only to a sidecar.
func (self *ServiceEgressSession) dialPrivate(ctx context.Context, host *ServiceEgressHost) (net.Conn, error) {
	overlay := self.egress.overlay
	if overlay == nil {
		return nil, serviceRefusal(ServiceCodeAddressRefused, nil, "no overlay on this device reaches a private name")
	}
	if !overlay.PrivateName(host.Name) {
		return nil, serviceRefusal(ServiceCodeAddressRefused, nil, "a host listed as private that is no private name of the network")
	}
	addr, sidecar, err := overlay.Resolve(ctx, host.Name)
	if err != nil {
		return nil, serviceRefusal(ServiceCodeUnreachable, err, "the local zone answered no address")
	}
	if host.PlainHttp && !sidecar {
		return nil, serviceRefusal(ServiceCodeAddressRefused, nil, "plain http to a private name that is no sidecar of the network")
	}
	connection, err := overlay.Dial(ctx, netip.AddrPortFrom(addr, host.Port))
	if err != nil {
		return nil, serviceRefusal(ServiceCodeUnreachable, err, "the overlay did not reach the private name")
	}
	return connection, nil
}

// A connection to a listed public host through the egress: the session's window, opened or replaced as needed, its
// name resolved and checked, the dial pinned. Under auto an exit that does not answer the lookup is replaced and the
// lookup asked again of the next, nothing of the request having left.
func (self *ServiceEgressSession) dialPublic(ctx context.Context, host *ServiceEgressHost) (net.Conn, error) {
	for {
		dial, err := self.opened(ctx)
		if err != nil {
			return nil, err
		}
		addrs, err := self.resolve(ctx, dial, host.Name)
		if failure := (*serviceEgressFailure)(nil); errors.As(err, &failure) {
			self.failed(dial, failure)
			continue
		}
		if err != nil {
			return nil, err
		}
		connection, err := dial.DialPinned(ctx, host.Name, host.Port, addrs)
		if err != nil {
			if errors.Is(err, ErrServiceEgressAddressRefused) {
				return nil, serviceRefusal(ServiceCodeAddressRefused, err, "the egress refused the service's address")
			}
			return nil, serviceRefusal(ServiceCodeUnreachable, err, "the service did not answer through the egress")
		}
		return connection, nil
	}
}

// A *serviceEgressFailure is an error, so a step can hand one back.
func (self *serviceEgressFailure) Error() string {
	return "service egress: the exit " + string(self.reason)
}

// host's checked addresses through dial, asked for while the exit has time to answer (askServiceExit): under auto the
// answer is a *serviceEgressFailure for an exit the session must replace, and one that answered is no longer silent.
func (self *ServiceEgressSession) resolve(ctx context.Context, dial ServiceEgressDialSession, host string) ([]netip.Addr, error) {
	var kept *Id
	if self.mode == AclComputeEgressAuto {
		clientId, _ := dial.Exit()
		kept = &clientId
	}
	addrs, err := askServiceExit(ctx, self, kept, func(ctx context.Context) ([]netip.Addr, error) {
		return dial.Resolve(ctx, host)
	})
	if kept != nil && serviceExitAnswered(err) {
		self.egress.silences.end(*kept)
	}
	if failure := (*serviceEgressFailure)(nil); errors.As(err, &failure) {
		return nil, failure
	}
	if err != nil {
		cut := func() bool { return errors.Is(err, ErrHarnessWaitDeadline) }
		if errors.Is(err, ErrServiceEgressAddressRefused) {
			return nil, serviceRefusal(ServiceCodeAddressRefused, err, "the egress refused the service's address")
		}
		if cut() && ctx.Err() == nil {
			return nil, serviceRefusal(ServiceCodeTimeout, err, "the egress did not answer")
		}
		return nil, serviceRefusal(ServiceCodeUnreachable, err, "the service's name did not resolve through the egress")
	}
	if len(addrs) == 0 {
		return nil, serviceRefusal(ServiceCodeUnreachable, nil, "the service's name has no address")
	}
	for _, addr := range addrs {
		if serviceEgressAddressFloorRefuses(addr) {
			return nil, serviceRefusal(ServiceCodeAddressRefused, ErrServiceEgressAddressRefused, "the service's name answered an address no public host has")
		}
	}
	return slices.Clone(addrs), nil
}

// The wait for the exit's answer, at most timeout on the egress's clock.
func (self *ServiceEgressSession) answerWait(timeout time.Duration) *HarnessWait {
	return &HarnessWait{Row: "K-77", Cause: HarnessWaitDevice, Holds: HarnessWaitHoldsCall, On: "the connection's exit",
		Deadline: self.egress.clock.Now().Add(timeout)}
}

// Notes that dial's exit failed, so the next opening replaces it; a dial another call already replaced is left be.
func (self *ServiceEgressSession) failed(dial ServiceEgressDialSession, failure *serviceEgressFailure) {
	self.openLock.Lock()
	defer self.openLock.Unlock()
	current := func() bool {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		if self.dial != dial {
			return false
		}
		self.dial = nil
		return true
	}()
	if !current {
		return
	}
	dial.Close()
	self.transport.CloseIdleConnections()
	self.failure = failure
	if !slices.Contains(self.excluded, failure.clientId) {
		self.excluded = append(self.excluded, failure.clientId)
	}
}

// The dialer's session in use, opening it, or under auto choosing, pinning and replacing its exit, as needed.
func (self *ServiceEgressSession) opened(ctx context.Context) (ServiceEgressDialSession, error) {
	self.openLock.Lock()
	defer self.openLock.Unlock()
	dial, exit, closed := func() (ServiceEgressDialSession, *ServiceExit, bool) {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		return self.dial, self.exit, self.closed
	}()
	if closed {
		return nil, serviceRefusal(ServiceCodeUnreachable, nil, "the session has ended")
	}
	if dial != nil {
		return dial, nil
	}
	var err error
	switch self.mode {
	case AclComputeEgressExits:
		dial, err = self.open(ctx, &ServiceEgressDialArgs{Egress: AclComputeEgressExits, Exit: self.exitSelector})
	case AclComputeEgressDirect:
		dial, err = self.open(ctx, &ServiceEgressDialArgs{Egress: AclComputeEgressDirect})
	default:
		dial, exit, err = self.openAuto(ctx, exit)
	}
	if err != nil {
		return nil, err
	}
	keep := func() bool {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		if self.closed {
			return false
		}
		self.dial = dial
		self.exit = exit
		return true
	}()
	if !keep {
		dial.Close()
		return nil, serviceRefusal(ServiceCodeUnreachable, nil, "the session has ended")
	}
	return dial, nil
}

// A window of the dialer, while the exit has time to answer (askServiceExit). A refusal maps to its code, a limit of the
// device's to rate_limited; a *serviceEgressFailure says an auto exit failed (gone, or silent for its time), which one that
// had less than its time, its call having waited for a free window first, did not.
func (self *ServiceEgressSession) open(ctx context.Context, args *ServiceEgressDialArgs) (ServiceEgressDialSession, error) {
	call, carried := deviceCallOf(ctx, &DeviceCallArgs{Timeout: self.egress.settings.ExitAnswerTimeout, Clock: self.egress.clock})
	if !carried {
		ctx = call.context(ctx)
	}
	args.Keep = self.keep
	waited := call.windowWait()
	dial, err := askServiceExit(ctx, self, args.ClientId, func(ctx context.Context) (ServiceEgressDialSession, error) {
		return self.egress.dialer.Session(ctx, args)
	})
	if err == nil {
		return dial, nil
	}
	if limitErr, limited := deviceLimitErrorOf(err); limited {
		if ctx.Err() != nil {
			return nil, serviceRefusal(ServiceCodeUnreachable, err, "the call ended as it waited for a window")
		}
		return nil, serviceRefusal(ServiceCodeRateLimited, err, "%s", limitErr)
	}
	if failure := (*serviceEgressFailure)(nil); errors.As(err, &failure) {
		return nil, failure
	}
	cut := func() bool { return errors.Is(err, ErrHarnessWaitDeadline) }
	if errors.Is(err, ErrServiceEgressUnavailable) {
		return nil, serviceRefusal(ServiceCodeUnreachable, err, "no egress on this device for %s", args.Egress)
	}
	if cut() && ctx.Err() == nil {
		if call.windowWait() != waited {
			return nil, serviceRefusal(ServiceCodeTimeout, err, "no window opened in the time left after waiting for one")
		}
		return nil, serviceRefusal(ServiceCodeTimeout, err, "the egress did not answer")
	}
	return nil, serviceRefusal(ServiceCodeUnreachable, err, "the egress opened no window")
}

// Under auto: the record's exit pinned, or, at a first use or after a failure, the next chosen and written before its
// use; a write another device won is followed, its exit pinned in turn.
func (self *ServiceEgressSession) openAuto(ctx context.Context, exit *ServiceExit) (ServiceEgressDialSession, *ServiceExit, error) {
	failure := self.failure
	self.failure = nil
	for {
		if exit != nil && (failure == nil || failure.clientId != exit.ClientId) {
			clientId := exit.ClientId
			dial, err := self.open(ctx, &ServiceEgressDialArgs{Egress: AclComputeEgressAuto, ClientId: &clientId})
			if err == nil {
				return dial, exit, nil
			}
			if !errors.As(err, &failure) {
				return nil, nil, err
			}
			if !slices.Contains(self.excluded, failure.clientId) {
				self.excluded = append(self.excluded, failure.clientId)
			}
		}
		if exit != nil {
			if self.egress.settings.ExitReplaceMaxCount <= self.replacedCount {
				return nil, nil, serviceRefusal(ServiceCodeUnreachable, nil, "no exit answered after %d replacements", self.replacedCount)
			}
			self.replacedCount += 1
		}
		// a choice names no exit to fail, so its refusal is the call's
		dial, err := self.open(ctx, &ServiceEgressDialArgs{
			Egress:  AclComputeEgressAuto,
			Country: self.egress.country(),
			Exclude: slices.Clone(self.excluded),
		})
		if err != nil {
			return nil, nil, err
		}
		clientId, country := dial.Exit()
		if clientId == (Id{}) {
			dial.Close()
			return nil, nil, serviceRefusal(ServiceCodeUnreachable, nil, "the egress named no exit for auto")
		}
		reason := ServiceExitReasonUnanswered
		if failure != nil {
			reason = failure.reason
		}
		next := exit.next(clientId, country, self.egress.clock.Now(), reason, self.egress.settings)
		if self.keepExit == nil {
			if exit != nil {
				self.egress.silences.end(exit.ClientId)
				self.egress.log.Infof("[oauth]egress exit replaced in memory (%s)", reason)
			}
			return dial, next, nil
		}
		testHookBarrier("oauth_egress.keep_exit.before", clientId.String())
		kept, err := self.keepExit(ctx, exit, next)
		testHookBarrier("oauth_egress.keep_exit.after", clientId.String())
		if err != nil {
			dial.Close()
			return nil, nil, serviceRefusal(ServiceCodeUnreachable, err, "the record could not keep the exit before its use")
		}
		if exit != nil {
			// the record keeps another now, this session's or another device's
			self.egress.silences.end(exit.ClientId)
		}
		if kept.same(next) {
			if exit != nil {
				self.egress.log.Infof("[oauth]egress exit replaced (%s)", reason)
			}
			return dial, kept.clone(), nil
		}
		// another device wrote first: follow its exit, pinned like any the record keeps
		dial.Close()
		if !kept.valid() {
			return nil, nil, serviceRefusal(ServiceCodeUnreachable, nil, "the record keeps an exit this build does not read")
		}
		exit, failure = kept.clone(), nil
	}
}

// Whether an address is one no public host has, whatever a dialer answered: the floor beneath §22.4's checks, which
// FETCH-M13-01's dialer makes in full (connect's public check, the overlay and the routed subnets).
func serviceEgressAddressFloorRefuses(addr netip.Addr) bool {
	addr = addr.Unmap()
	return !addr.IsValid() || addr.IsUnspecified() || addr.IsLoopback() || addr.IsPrivate() ||
		addr.IsLinkLocalUnicast() || addr.IsLinkLocalMulticast() || addr.IsInterfaceLocalMulticast() ||
		addr.IsMulticast() || serviceEgressSharedPrefix.Contains(addr) || serviceEgressThisNetworkPrefix.Contains(addr) ||
		addr.Zone() != ""
}

// The host a 3xx response's Location names, lowercase, alone: what a redirected answer may say (§25.8), never its
// path or query, which a pre-signed URL carries credentials in. Empty for a response that is no redirect (304 among
// them), or names none that reads.
func ServiceRedirectHost(response *http.Response) string {
	if response == nil || response.StatusCode < http.StatusMultipleChoices || http.StatusPermanentRedirect < response.StatusCode ||
		response.StatusCode == http.StatusNotModified {
		return ""
	}
	location, err := response.Location()
	if err != nil {
		return ""
	}
	return strings.ToLower(location.Hostname())
}
