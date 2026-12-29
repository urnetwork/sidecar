//go:build !ios_extension && !sidecar_http

// A calendar link's HTTPS path (DESIGN-COMPUTE §23.7; R-MAILCAL-7, D-MAILCAL-5, IC-2, Q-CONN-16; MAILCAL-M13-03):
// CalendarTransport, the calendar's compute component on a Sidecar, and CalendarHttp, one link's path for one call.
//
//	path      every request through the link's ServiceEgress session (CONN-M13-02): auto by default, the one exit chosen
//	          at the link's first call and recorded in link.json (CalendarLinkStore.KeepExit) for every device of the
//	          member; exits where the policy's calendar.egress sets it; direct only where the policy or the link says
//	          (Q-CONN-16). Names resolve by DoH through the egress and each answer is held to §22.4's address checks by
//	          FETCH's dialer, the connection pinned to the checked addresses, so nothing leaves unchecked: a device whose
//	          egress opens no window reaches no public host at all
//	hosts     https only, on 443 or 1024 and up less the Fetch standard's bad ports (FETCH's EgressPortAllowed), each
//	          host listed on the session: the link's own (its collection's and its principal's, or an ics address's),
//	          or at save the host the person typed. The one exception is a private name of the network the person
//	          typed (Q-MAILCAL-10, QD-1468): reached over the overlay under the ACL, its key pinned at save, or plain
//	          http only to a sidecar of the network, as the egress's overlay seam decides
//	redirects never followed by the session: CalendarHttp follows one only within its scope, each checked again: at save
//	          within the registrable domain (publicsuffix) of the host the person typed, so iCloud's pNN-caldav partition
//	          hosts pass, never from a public host into the overlay or a private name, nor off a private host the
//	          person typed; at a call to a caldav link only among the link's own hosts, and for an ics feed within its
//	          address's registrable domain; at most RedirectMaxCount. A host it follows to is listed on the same session,
//	          so the call keeps its exit
//	creds     Basic authorization only to the hosts the save showed: the typed host and discovery's hosts within its
//	          registrable domain at save, and a link's own hosts at a call; never across a redirect onto another host,
//	          no cookies kept (the session keeps no jar and refuses one sent), User-Agent ur-calendar/<version>
//	caps      a response at most ResponseMaxByteCount, an ics file IcsFileMaxByteCount, too_large past either; each
//	          request within RequestTimeout on the transport's clock, its body read included
//	rates     CalendarTransport.Admit, once a call: DeviceCallMaxCount a DeviceCallWindow for the device, past which
//	          the call waits its turn, at most half of RequestTimeout (device_limit.go; DESIGN-THIRD-PASS §53.6), and
//	          AgentCallMaxCount an AgentCallWindow for an agent's call, rate_limited with the wait past either; a
//	          provider's 429 answers rate_limited with its Retry-After
//	answers   a 2xx returns, 304 too where the caller asked conditionally (ics); every other status a *CalendarError:
//	          401 link_rejected, 403 read_only_link where its DAV:error names need-privileges (too_large for CalDAV's
//	          max-resource-size, invalid_event for an object the server refuses, conflict for a UID another resource
//	          holds, unreachable for any other 403), 404 not_found, 410 deleted, 412 conflict, 413 too_large, 429
//	          rate_limited, a 5xx or a redirect it does not follow unreachable
//
// Logs and errors name no host, path, address, user name or body (I-13; §23.11): every refusal is a CalendarError.
// The secret a call holds is its CalendarLinkOpened's, borrowed for the call and cleared by its caller; CalendarHttp
// copies none of it.
//
// Safe for concurrent use: the transport's rates and ics cache under its stateLock, never across I/O; a CalendarHttp
// keeps what its calls read under its own stateLock.

package sidecar

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/xml"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"golang.org/x/net/publicsuffix"
)

// The product calendar requests name in their User-Agent, ur-calendar/<version> (§23.12): an identifier.
const CalendarUserAgentProduct = "ur-calendar"

// The name the transport registers its compute component under.
const calendarTransportComponentName = "calendar-transport"

// The most of an error answer's body read for its DAV:error, a protocol bound of RFC 4918 §16's small error bodies: an
// identifier of the parser, not a tunable, since nothing beyond the element's name is read.
const calendarHttpErrorBodyByteCount = 64 * 1024

var (
	// A response body past its cap.
	errCalendarHttpTooLarge = errors.New("calendar: a response past its cap")
	// A redirect the scope does not follow.
	errCalendarHttpRedirect = errors.New("calendar: a redirect outside the link's hosts")
	// A host or port the transport does not reach.
	errCalendarHttpHost = errors.New("calendar: a host or port the transport does not reach")
	// A CalendarHttp used after Close.
	errCalendarHttpClosed = errors.New("calendar: the call's path has ended")
	// A 4xx with no code of its own, which answers unreachable: the provider refused the request, so it took none of it.
	errCalendarHttpRefused = errors.New("calendar: the provider refused the request")
)

// Where a link keeps its one exit (§23.7): CalendarLinkStore, or a test's.
type CalendarExitKeeper interface {
	// Writes next into repoId's link.json in place of previous, held to the record still keeping previous; answers the
	// exit the record keeps after, next where this write landed, else another device's.
	KeepExit(ctx context.Context, repoId Id, previous *ServiceExit, next *ServiceExit) (*ServiceExit, error)
}

// What a CalendarTransport is built on, each read at use.
type CalendarTransportArgs struct {
	// Nil takes DefaultCalendarSettings.
	Settings *CalendarSettings
	// The egress every call leaves by: the Sidecar's ServiceEgress. Required.
	Egress func() (*ServiceEgress, error)
	// The network's calendar route (ComputePolicyView.Calendar), which may wait within the call; an error,
	// ErrComputePolicyUnread among them, refuses the call. Required.
	Policy func(ctx context.Context) (*ComputeRoutePolicy, error)
	// Whether a host is a device of this network by its private name, by which a check tells the person why an address of
	// theirs isn't reached from a device without a way into the overlay. Nil, or false where that isn't known, leaves such
	// an address refused as any other.
	PrivateDevice func(ctx context.Context, host string) bool
	// Where a link's exit is kept: the Sidecar's CalendarLinkStore. Nil keeps none, so a link with an exit is refused.
	Exits func() (CalendarExitKeeper, error)
	// FETCH's ports (EgressPortAllowed) a public host may be listed on beyond 443; nil takes DefaultFetchSettings.
	Fetch *FetchSettings
	// What the User-Agent names after ur-calendar/; empty for none.
	Version string
	// Nil reads real time.
	Clock Clock
	// Nil logs nothing.
	Log Logger
	// What a google or microsoft link's calls go through: its connection (calendar_oauth_link.go); nil, or one that
	// answers an error, leaves every such link unreachable.
	Connections func() (CalendarOauthConnections, error)
}

// Which ics file: a link's, at the address its record has now, read in the link's zone.
type calendarIcsKey struct {
	repoId        Id
	addressSha256 [sha256.Size]byte
	zone          string
}

// One ics file kept in memory (§23.7's ics row): what it read as, or why it did not, what its provider said of it, and
// when it was fetched or confirmed unchanged. Every call's, so nobody changes ics.
type calendarIcsCacheEntry struct {
	key          calendarIcsKey
	etag         string
	lastModified string
	ics          *CalendarIcs
	err          error
	fetched      time.Time
}

// Whether the file is answered as it is, with no request.
func (self *calendarIcsCacheEntry) fresh(transport *CalendarTransport) bool {
	return transport.clock.Now().Before(self.fetched.Add(transport.settings.IcsCacheDuration))
}

// See the file header.
type CalendarTransport struct {
	settings *CalendarSettings
	egress   func() (*ServiceEgress, error)
	policy   func(ctx context.Context) (*ComputeRoutePolicy, error)
	// nil for none
	privateDevice func(ctx context.Context, host string) bool
	exits         func() (CalendarExitKeeper, error)
	fetch         *FetchSettings
	userAgent     string
	clock         Clock
	log           Logger
	// the OAuth forms' connections; nil for none
	connections func() (CalendarOauthConnections, error)
	// this device's calls, DeviceCallMaxCount a DeviceCallWindow
	device *DeviceLimit
	// the feeds being fetched, each once for every call that waits for it
	icsReads *WorkJoin[calendarIcsKey, *CalendarIcs]

	stateLock sync.Mutex
	// each agent's calls within AgentCallWindow, oldest first
	agentIdCalls map[Id][]time.Time
	// the ics files kept, by link
	repoIdIcs map[Id]*calendarIcsCacheEntry
}

// A transport over args.
func NewCalendarTransport(args *CalendarTransportArgs) (*CalendarTransport, error) {
	if args == nil || args.Egress == nil || args.Policy == nil {
		return nil, errors.New("calendar transport: an egress and a policy")
	}
	settings := args.Settings
	if settings == nil {
		settings = DefaultCalendarSettings()
	}
	fetch := args.Fetch
	if fetch == nil {
		fetch = DefaultFetchSettings()
	}
	log := args.Log
	if log == nil {
		log = NewNoopLogger()
	}
	exits := args.Exits
	if exits == nil {
		exits = func() (CalendarExitKeeper, error) {
			return nil, errors.New("calendar transport: no place keeps a link's exit")
		}
	}
	userAgent := CalendarUserAgentProduct
	if args.Version != "" {
		userAgent += "/" + args.Version
	}
	clock := clockOrReal(args.Clock)
	return &CalendarTransport{
		settings:      settings,
		egress:        args.Egress,
		policy:        args.Policy,
		privateDevice: args.PrivateDevice,
		exits:         exits,
		fetch:         fetch,
		userAgent:     userAgent,
		clock:         clock,
		log:           log,
		connections:   args.Connections,
		device: NewDeviceLimit(&DeviceLimitArgs{On: fmt.Sprintf("%d calendar calls a %s", settings.DeviceCallMaxCount, settings.DeviceCallWindow),
			MaxCount: settings.DeviceCallMaxCount, Window: settings.DeviceCallWindow, Settings: settings.DeviceLimit, Clock: clock}),
		agentIdCalls: map[Id][]time.Time{},
		repoIdIcs:    map[Id]*calendarIcsCacheEntry{},
		icsReads:     NewWorkJoin[calendarIcsKey, *CalendarIcs](),
	}, nil
}

// The transport's settings.
func (self *CalendarTransport) Settings() *CalendarSettings {
	return self.settings
}

// Admits one calendar call (§23.7's Rates): its turn among the device's DeviceCallMaxCount a DeviceCallWindow, waited
// for at most half of RequestTimeout, and for an agent's call, nil for the person's own, the agent's AgentCallMaxCount
// an AgentCallWindow. A call past either is refused rate_limited with how long until one is free, and counts nowhere.
// The answer rides through the call by its context, and its end gives back what the call took where the device had no
// window for it.
func (self *CalendarTransport) Admit(ctx context.Context, agentId *Id) (*DeviceCall, error) {
	args := &DeviceCallArgs{Timeout: self.settings.RequestTimeout, Settings: self.settings.DeviceLimit, Clock: self.clock}
	if agentId != nil {
		args.AgentId = *agentId
		if _, err := self.takeAgentCall(*agentId, false); err != nil {
			return nil, err
		}
	}
	call := newDeviceCall(args)
	place, err := self.device.Take(ctx, call)
	if err != nil {
		return nil, calendarErrorOf(err)
	}
	call.took(place.GiveBack)
	if agentId != nil {
		uncount, err := self.takeAgentCall(*agentId, true)
		if err != nil {
			call.giveBack()
			return nil, err
		}
		call.took(uncount)
	}
	return call, nil
}

// rate_limited with when to retry where agentId is past its calls a window; else counts one where count is set,
// answering what takes the count back.
func (self *CalendarTransport) takeAgentCall(agentId Id, count bool) (func(), error) {
	now := self.clock.Now()
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	// an agent idle past its window holds no memory
	for id, calls := range self.agentIdCalls {
		kept := serviceTimesWithin(calls, self.settings.AgentCallWindow, now)
		if len(kept) == 0 {
			delete(self.agentIdCalls, id)
		} else {
			self.agentIdCalls[id] = kept
		}
	}
	calls := self.agentIdCalls[agentId]
	if max(0, self.settings.AgentCallMaxCount) <= len(calls) {
		retry := self.settings.AgentCallWindow
		if 0 < len(calls) {
			retry = calls[0].Add(self.settings.AgentCallWindow).Sub(now)
		}
		return nil, &CalendarError{Code: CalendarCodeRateLimited, RetryAfter: retry}
	}
	if !count {
		return func() {}, nil
	}
	self.agentIdCalls[agentId] = append(calls, now)
	return sync.OnceFunc(func() {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		self.agentIdCalls[agentId] = withoutTime(self.agentIdCalls[agentId], now)
	}), nil
}

// Whether a public host may be listed on port: https's 443, or 1024 and up less the Fetch standard's bad ports
// (§23.7's Scheme and ports).
func (self *CalendarTransport) publicPortAllowed(port uint16) bool {
	return port == serviceEgressHttpsPort || (serviceEgressUnprivilegedPort <= port && EgressPortAllowed(port, self.fetch))
}

// The host and port a URL names, lowercase, its port the scheme's where it names none; false for one that does not
// read, carries user information, or names an address rather than a name.
func calendarHttpHostPort(target *url.URL) (string, uint16, bool) {
	if target == nil || target.User != nil || target.Opaque != "" {
		return "", 0, false
	}
	host := strings.ToLower(strings.TrimSuffix(target.Hostname(), "."))
	if !serviceEgressHostPattern.MatchString(host) {
		return "", 0, false
	}
	port := uint16(serviceEgressHttpsPort)
	if target.Scheme == calendarLinkHttpScheme {
		port = serviceEgressHttpPort
	}
	if text := target.Port(); text != "" {
		parsed, err := strconv.ParseUint(text, 10, 16)
		if err != nil || parsed == 0 {
			return "", 0, false
		}
		port = uint16(parsed)
	}
	return host, port, true
}

// The registrable domain of a public host (eTLD+1 by the Public Suffix List); the host itself where it has none.
func calendarHttpRegistrableDomain(host string) string {
	domain, err := publicsuffix.EffectiveTLDPlusOne(host)
	if err != nil || domain == "" {
		return host
	}
	return domain
}

// Where a CalendarHttp may be redirected and which hosts take its credential.
type calendarHttpScope struct {
	// A private name of the network the person typed: the only host it reaches.
	private   bool
	plainHttp bool
	pin       []byte
	// The registrable domain a redirect may stay within, for a public scope that follows within one.
	domain string
	// Whether a redirect may reach a host within domain that is not listed yet (at save, an ics feed), which is then
	// listed; false keeps it to the hosts listed.
	widen bool
	// Whether a host it widens to takes the credential: at save, where it is a host the save will show.
	widenCredential bool
}

// See the file header: one link's path for one call.
type CalendarHttp struct {
	transport *CalendarTransport
	session   *ServiceEgressSession
	scope     *calendarHttpScope
	// Basic authorization's user name and password, borrowed from the call's opened link; empty for none.
	username string
	password []byte

	stateLock sync.Mutex
	// the hosts the credential goes to, all listed on the session
	credentialHosts map[string]bool
	// every host a request reached, for the save screen
	usedHosts []string
	closed    bool
	// the reads that go on past the call (hold), after the last of which an ended call's path closes
	holdCount int
	ended     bool
}

// The hosts a request of this call reached, sorted.
func (self *CalendarHttp) Hosts() []string {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	hosts := slices.Clone(self.usedHosts)
	slices.Sort(hosts)
	return hosts
}

// The exit the call's session left by under auto, nil before its first public request and under exits or direct.
func (self *CalendarHttp) Exit() *ServiceExit {
	return self.session.Exit()
}

// The way the call's requests leave: auto, exits or direct, as ServiceEgressModeOf decided when it was opened. Empty for a
// private name, which goes over the overlay whatever that says.
func (self *CalendarHttp) Egress() AclComputeEgress {
	if self.scope.private {
		return ""
	}
	return self.session.Mode()
}

// The transport the path belongs to.
func (self *CalendarHttp) Transport() *CalendarTransport {
	return self.transport
}

// Ends the call's path: its session and idle connections, once nothing holds it. The secret it borrowed stays its
// caller's to clear.
func (self *CalendarHttp) Close() error {
	return self.closeAfter(func() { self.ended = true })
}

// Keeps the path open past Close until the answer is called, once: a read other calls wait for goes on after its own
// call has ended. Such a read sends no credential of the call's, whose secret is gone by then.
func (self *CalendarHttp) hold() func() {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.holdCount += 1
	return func() { self.closeAfter(func() { self.holdCount -= 1 }) }
}

// Makes change, with the lock held, and closes the session where the call has ended and nothing holds the path.
func (self *CalendarHttp) closeAfter(change func()) error {
	closing := func() bool {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		change()
		if self.ended {
			self.password = nil
		}
		if !self.ended || 0 < self.holdCount || self.closed {
			return false
		}
		self.closed = true
		return true
	}()
	if !closing {
		return nil
	}
	return self.session.Close()
}

// A host of a link, checked as the transport lists one: a public host on an allowed port, or the private name the
// record names with its pin or plain http.
func (self *CalendarTransport) linkHost(rawUrl string, private bool, plainHttp bool, pin []byte) (*ServiceEgressHost, error) {
	target, err := url.Parse(rawUrl)
	if err != nil {
		return nil, calendarRefusal(CalendarCodeAddressRefused, errCalendarHttpHost)
	}
	name, port, ok := calendarHttpHostPort(target)
	if !ok {
		return nil, calendarRefusal(CalendarCodeAddressRefused, errCalendarHttpHost)
	}
	wantScheme := calendarLinkHttpsScheme
	if plainHttp {
		wantScheme = calendarLinkHttpScheme
	}
	if target.Scheme != wantScheme {
		return nil, calendarRefusal(CalendarCodeAddressRefused, errCalendarHttpHost)
	}
	if !private && !self.publicPortAllowed(port) {
		return nil, calendarRefusal(CalendarCodeAddressRefused, errCalendarHttpHost)
	}
	host := &ServiceEgressHost{Name: name, Port: port, Private: private, PlainHttp: plainHttp}
	if private && !plainHttp {
		host.PinnedSpkiSha256 = slices.Clone(pin)
	}
	return host, nil
}

// The session over hosts for route: the network's calendar route read now, a policy not yet read refused. Its window is
// kept for keep, a link's record, where that is given.
func (self *CalendarTransport) session(ctx context.Context, keep *Id, route *ServiceRoute, hosts []*ServiceEgressHost, keepExit func(ctx context.Context, previous *ServiceExit, next *ServiceExit) (*ServiceExit, error)) (*ServiceEgressSession, error) {
	policy, err := self.policy(ctx)
	if err != nil {
		return nil, calendarRefusal(CalendarCodeUnreachable, err)
	}
	egress, err := self.egress()
	if err != nil {
		return nil, calendarRefusal(CalendarCodeUnreachable, err)
	}
	session, err := egress.Session(&ServiceEgressSessionArgs{Policy: policy, Route: route, Hosts: hosts, KeepExit: keepExit, Keep: keep})
	if err != nil {
		return nil, calendarErrorOf(err)
	}
	return session, nil
}

// One link's path for one call: its own hosts listed (a caldav link's collection's and principal's host, an ics
// address's), its route and exit from the record, its exit kept by the transport's keeper, Basic authorization with
// the link's user name and app password to its own hosts alone. The opened link's secret is borrowed for the call.
// The OAuth forms answer unreachable until MAILCAL-M13-12.
func (self *CalendarTransport) Open(ctx context.Context, opened *CalendarLinkOpened) (*CalendarHttp, error) {
	if opened == nil || opened.Link == nil {
		return nil, calendarRefusal(CalendarCodeNoLink, nil)
	}
	link := opened.Link
	if !link.Form.sealed() {
		return nil, calendarRefusal(CalendarCodeUnreachable, errCalendarFormUnbuilt)
	}
	private, plainHttp, pin := link.Private(), link.PlainHttp(), link.PinSha256()
	if private && !plainHttp && pin == nil {
		return nil, calendarRefusal(CalendarCodeAddressRefused, errCalendarHttpHost)
	}
	urls := []string{link.Url}
	if link.Form == CalendarLinkFormIcs {
		// the clear part names the host; the address itself, sealed, its path and query
		urls = []string{string(opened.Secret())}
	} else if link.Account != "" {
		urls = append(urls, link.Account)
	}
	hosts := []*ServiceEgressHost{}
	for _, rawUrl := range urls {
		host, err := self.linkHost(rawUrl, private, plainHttp, pin)
		if err != nil {
			return nil, err
		}
		if !slices.ContainsFunc(hosts, func(listed *ServiceEgressHost) bool { return listed.Name == host.Name }) {
			hosts = append(hosts, host)
		}
	}
	repoId := opened.RepoId
	// the link's window stays open between its calls (§53.6)
	session, err := self.session(ctx, &repoId, &ServiceRoute{Egress: link.Egress, Exit: link.Exit}, hosts,
		func(ctx context.Context, previous *ServiceExit, next *ServiceExit) (*ServiceExit, error) {
			keeper, err := self.exits()
			if err != nil {
				return nil, err
			}
			return keeper.KeepExit(ctx, repoId, previous, next)
		})
	if err != nil {
		return nil, err
	}
	scope := &calendarHttpScope{private: private, plainHttp: plainHttp, pin: pin}
	http := &CalendarHttp{transport: self, session: session, scope: scope, credentialHosts: map[string]bool{}}
	switch link.Form {
	case CalendarLinkFormCaldav:
		// a caldav call is redirected only among the link's own hosts, which take its credential
		http.username = link.Username
		http.password = opened.Secret()
		for _, host := range hosts {
			http.credentialHosts[host.Name] = true
		}
	case CalendarLinkFormIcs:
		// a feed may be redirected within its address's registrable domain; it carries no credential
		if !private {
			scope.domain = calendarHttpRegistrableDomain(hosts[0].Name)
			scope.widen = true
		}
	}
	return http, nil
}

// What a path at save is opened with: the host the person typed and how it is reached.
type calendarHttpSaveArgs struct {
	// The URL the person typed, read: its host and port, https, or http for a private sidecar.
	Target *url.URL
	// A private name of the network, reached over TLS with Pin, or as a sidecar by plain http.
	Private   bool
	PlainHttp bool
	Pin       []byte
	Username  string
	Password  []byte
	// The route the save asks for, auto or direct, and for a link saved again its record's exit, which KeepExit keeps
	// in its repo; a new link keeps the exit its save chose in memory, which the save records with the link.
	Egress AclComputeEgress
	RepoId *Id
	Exit   *ServiceExit
}

// A path at save (§23.6's Checked at save): the typed host listed, redirects followed within its registrable domain,
// or for a private name never off it, each host they reach listed and given the credential, since the save screen
// shows it.
func (self *CalendarTransport) openSave(ctx context.Context, args *calendarHttpSaveArgs) (*CalendarHttp, error) {
	name, port, ok := calendarHttpHostPort(args.Target)
	if !ok {
		return nil, calendarRefusal(CalendarCodeAddressRefused, errCalendarHttpHost)
	}
	host := &ServiceEgressHost{Name: name, Port: port, Private: args.Private, PlainHttp: args.PlainHttp}
	if args.Private && !args.PlainHttp {
		host.PinnedSpkiSha256 = slices.Clone(args.Pin)
	}
	if !args.Private && !self.publicPortAllowed(port) {
		return nil, calendarRefusal(CalendarCodeAddressRefused, errCalendarHttpHost)
	}
	route := &ServiceRoute{Egress: args.Egress}
	var keepExit func(ctx context.Context, previous *ServiceExit, next *ServiceExit) (*ServiceExit, error)
	if args.RepoId != nil {
		repoId := *args.RepoId
		route.Exit = args.Exit
		keepExit = func(ctx context.Context, previous *ServiceExit, next *ServiceExit) (*ServiceExit, error) {
			keeper, err := self.exits()
			if err != nil {
				return nil, err
			}
			return keeper.KeepExit(ctx, repoId, previous, next)
		}
	}
	session, err := self.session(ctx, nil, route, []*ServiceEgressHost{host}, keepExit)
	if err != nil {
		return nil, err
	}
	scope := &calendarHttpScope{private: args.Private, plainHttp: args.PlainHttp, pin: args.Pin}
	if !args.Private {
		scope.domain = calendarHttpRegistrableDomain(name)
		scope.widen = true
		scope.widenCredential = true
	}
	return &CalendarHttp{
		transport:       self,
		session:         session,
		scope:           scope,
		username:        args.Username,
		password:        args.Password,
		credentialHosts: map[string]bool{name: true},
	}, nil
}

// The context key a write's extra headers ride under, for a request go-webdav's client builds (Schedule-Reply).
type calendarHttpHeaderKey struct{}

// ctx carrying header for every request made under it.
func calendarHttpWithHeader(ctx context.Context, header http.Header) context.Context {
	return context.WithValue(ctx, calendarHttpHeaderKey{}, header.Clone())
}

// go-webdav's HTTPClient: see send, under ResponseMaxByteCount, no redirect followed beyond the scope's.
func (self *CalendarHttp) Do(request *http.Request) (*http.Response, error) {
	return self.send(request, self.transport.settings.ResponseMaxByteCount, false)
}

// A redirect's target, followed where the scope lets it be: the URL, or a refusal. Its host is listed on the session
// where the scope widens to it, and given the credential where the scope says.
func (self *CalendarHttp) redirect(response *http.Response, from *url.URL) (*url.URL, error) {
	location, err := response.Location()
	if err != nil {
		return nil, calendarRefusal(CalendarCodeUnreachable, errCalendarHttpRedirect)
	}
	target := from.ResolveReference(location)
	if target.Fragment != "" {
		target.Fragment = ""
	}
	name, port, ok := calendarHttpHostPort(target)
	if !ok {
		return nil, calendarRefusal(CalendarCodeAddressRefused, errCalendarHttpRedirect)
	}
	if self.session.listed(name) != nil {
		// a listed host keeps its scheme and port, which the session holds a request to
		return target, nil
	}
	scope := self.scope
	egress, err := self.transport.egress()
	if err != nil {
		return nil, calendarRefusal(CalendarCodeUnreachable, err)
	}
	privateName := egress.overlay != nil && egress.overlay.PrivateName(name)
	switch {
	case scope.private:
		// never off the private host the person typed, which is listed
		return nil, calendarRefusal(CalendarCodeAddressRefused, errCalendarHttpRedirect)
	case !scope.widen || privateName:
		// never from a public host into the overlay or a private name, nor beyond the link's own hosts
		return nil, calendarRefusal(CalendarCodeAddressRefused, errCalendarHttpRedirect)
	case target.Scheme != calendarLinkHttpsScheme || !self.transport.publicPortAllowed(port):
		return nil, calendarRefusal(CalendarCodeAddressRefused, errCalendarHttpRedirect)
	case calendarHttpRegistrableDomain(name) != scope.domain:
		return nil, calendarRefusal(CalendarCodeAddressRefused, errCalendarHttpRedirect)
	}
	if err := self.session.AddHost(&ServiceEgressHost{Name: name, Port: port}); err != nil {
		return nil, calendarErrorOf(err)
	}
	if scope.widenCredential {
		self.stateLock.Lock()
		self.credentialHosts[name] = true
		self.stateLock.Unlock()
	}
	return target, nil
}

// Lists a host an href names, as a redirect's is listed (the scope's rule): what discovery does with a home set on a
// partition host. The URL resolved, or a refusal.
func (self *CalendarHttp) admitHref(from *url.URL, href string) (*url.URL, error) {
	reference, err := url.Parse(href)
	if err != nil {
		return nil, calendarRefusal(CalendarCodeUnreachable, errCalendarHttpRedirect)
	}
	target := from.ResolveReference(reference)
	if target.Host == from.Host && target.Scheme == from.Scheme {
		return target, nil
	}
	response := &http.Response{StatusCode: http.StatusFound, Header: http.Header{"Location": []string{target.String()}}}
	return self.redirect(response, from)
}

// A body that reads at most its cap, past which it fails errCalendarHttpTooLarge, and ends the request's timer at its
// close.
type calendarHttpBody struct {
	body      io.ReadCloser
	remaining int64
	stop      func()
	capped    *bool
}

// Reads at most the cap: past it, the bytes within it and errCalendarHttpTooLarge, the body marked capped.
func (self *calendarHttpBody) Read(p []byte) (int, error) {
	if self.remaining < 0 {
		*self.capped = true
		return 0, errCalendarHttpTooLarge
	}
	if int64(len(p)) > self.remaining+1 {
		p = p[:self.remaining+1]
	}
	n, err := self.body.Read(p)
	self.remaining -= int64(n)
	if self.remaining < 0 {
		*self.capped = true
		return n - int(-self.remaining), errCalendarHttpTooLarge
	}
	return n, err
}

// Closes the body and ends the request's timer.
func (self *calendarHttpBody) Close() error {
	err := self.body.Close()
	self.stop()
	return err
}

// The wait for a calendar provider's answer to one request, at most RequestTimeout.
func calendarAnswerWait(clock Clock, settings *CalendarSettings) *HarnessWait {
	return &HarnessWait{Row: "K-69", Cause: HarnessWaitProvider, Holds: HarnessWaitHoldsCall, On: "the calendar's answer",
		Deadline: clock.Now().Add(settings.RequestTimeout)}
}

// Sends request through the session (see the file header) and answers a 2xx response, or with conditional a 304 too,
// its body capped at maxByteCount and read within RequestTimeout; every other answer is a *CalendarError. A redirect
// within the scope is followed, its body sent again; the credential goes only to a host that takes it.
func (self *CalendarHttp) send(request *http.Request, maxByteCount int, conditional bool) (*http.Response, error) {
	self.stateLock.Lock()
	closed := self.closed
	self.stateLock.Unlock()
	if closed {
		return nil, calendarRefusal(CalendarCodeUnreachable, errCalendarHttpClosed)
	}
	settings := self.transport.settings
	parent := request.Context()
	ctx, cancel := context.WithCancel(parent)
	var fired bool
	var firedLock sync.Mutex
	stopTimer := self.transport.clock.AfterFunc(settings.RequestTimeout, func() {
		firedLock.Lock()
		fired = true
		firedLock.Unlock()
		cancel()
	})
	end := func() {
		stopTimer()
		cancel()
	}
	timedOut := func() bool {
		firedLock.Lock()
		defer firedLock.Unlock()
		return fired && parent.Err() == nil
	}
	var body []byte
	if request.Body != nil && request.Body != http.NoBody {
		read, err := io.ReadAll(request.Body)
		request.Body.Close()
		if err != nil {
			end()
			return nil, calendarRefusal(CalendarCodeUnreachable, err)
		}
		body = read
	}
	extra, _ := parent.Value(calendarHttpHeaderKey{}).(http.Header)
	answerBy := self.transport.clock.Now().Add(settings.RequestTimeout)
	target := request.URL
	for redirects := 0; ; redirects += 1 {
		outgoing, err := http.NewRequestWithContext(ctx, request.Method, target.String(), bytes.NewReader(body))
		if err != nil {
			end()
			return nil, calendarRefusal(CalendarCodeUnreachable, err)
		}
		if body == nil {
			outgoing.Body = http.NoBody
		}
		outgoing.ContentLength = int64(len(body))
		for key, values := range request.Header {
			if strings.EqualFold(key, "Authorization") {
				continue
			}
			outgoing.Header[key] = slices.Clone(values)
		}
		for key, values := range extra {
			outgoing.Header[key] = slices.Clone(values)
		}
		outgoing.Header.Set("User-Agent", self.transport.userAgent)
		name, _, _ := calendarHttpHostPort(target)
		self.stateLock.Lock()
		credential := self.credentialHosts[name] && self.username != "" && self.password != nil
		if !slices.Contains(self.usedHosts, name) {
			self.usedHosts = append(self.usedHosts, name)
		}
		if credential {
			outgoing.Header.Set("Authorization", "Basic "+base64.StdEncoding.EncodeToString(
				append(append([]byte(self.username), ':'), self.password...)))
		}
		self.stateLock.Unlock()
		wait := calendarAnswerWait(clockOrReal(self.transport.clock), settings)
		wait.Deadline = answerBy
		response, err := waitForWork(ctx, self.transport.clock, wait, func(answerCtx context.Context) (*http.Response, error) {
			// the request keeps ctx, by which its body is read once the wait is over
			stop := context.AfterFunc(answerCtx, cancel)
			defer stop()
			return self.session.Do(outgoing)
		})
		if err != nil {
			end()
			if timedOut() || errors.Is(err, ErrHarnessWaitDeadline) && parent.Err() == nil {
				return nil, calendarRefusal(CalendarCodeTimeout, err)
			}
			return nil, calendarErrorOf(err)
		}
		status := response.StatusCode
		if http.StatusMultipleChoices <= status && status < http.StatusBadRequest && status != http.StatusNotModified {
			io.Copy(io.Discard, io.LimitReader(response.Body, calendarHttpErrorBodyByteCount))
			response.Body.Close()
			if settings.RedirectMaxCount <= redirects {
				end()
				return nil, calendarRefusal(CalendarCodeUnreachable, errCalendarHttpRedirect)
			}
			next, err := self.redirect(response, target)
			if err != nil {
				end()
				return nil, err
			}
			target = next
			continue
		}
		if 200 <= status && status < 300 || (conditional && status == http.StatusNotModified) {
			if response.ContentLength > int64(maxByteCount) {
				response.Body.Close()
				end()
				return nil, calendarRefusal(CalendarCodeTooLarge, errCalendarHttpTooLarge)
			}
			capped := false
			response.Body = &calendarHttpBody{body: response.Body, remaining: int64(maxByteCount), stop: end, capped: &capped}
			return response, nil
		}
		refusal := self.refusal(response)
		response.Body.Close()
		end()
		return nil, refusal
	}
}

// RFC 4918 §16's DAV:error element, its children's names.
type calendarDavError struct {
	XMLName  xml.Name `xml:"DAV: error"`
	Children []struct {
		XMLName xml.Name
	} `xml:",any"`
}

// A provider's refusal as §23.11's code (see the file header), its body read only for a 403's DAV:error.
func (self *CalendarHttp) refusal(response *http.Response) *CalendarError {
	switch status := response.StatusCode; {
	case status == http.StatusUnauthorized:
		return calendarRefusal(CalendarCodeLinkRejected, nil)
	case status == http.StatusForbidden:
		davError := &calendarDavError{}
		if xml.NewDecoder(io.LimitReader(response.Body, calendarHttpErrorBodyByteCount)).Decode(davError) == nil {
			for _, child := range davError.Children {
				switch child.XMLName.Local {
				case "need-privileges":
					return calendarRefusal(CalendarCodeReadOnlyLink, nil)
				case "max-resource-size":
					return calendarRefusal(CalendarCodeTooLarge, nil)
				case "no-uid-conflict":
					return calendarRefusal(CalendarCodeConflict, nil)
				case "valid-calendar-data", "valid-calendar-object-resource", "supported-calendar-component",
					"supported-calendar-data", "min-date-time", "max-date-time", "max-instances", "max-attendees-per-instance":
					return calendarRefusal(CalendarCodeInvalidEvent, nil)
				}
			}
		}
		return calendarRefusal(CalendarCodeUnreachable, errCalendarHttpRefused)
	case status == http.StatusNotFound:
		return calendarRefusal(CalendarCodeNotFound, nil)
	case status == http.StatusGone:
		return calendarRefusal(CalendarCodeDeleted, nil)
	case status == http.StatusPreconditionFailed:
		return calendarRefusal(CalendarCodeConflict, nil)
	case status == http.StatusRequestEntityTooLarge:
		return calendarRefusal(CalendarCodeTooLarge, nil)
	case status == http.StatusTooManyRequests:
		return &CalendarError{Code: CalendarCodeRateLimited, RetryAfter: self.retryAfter(response)}
	case status == http.StatusUnsupportedMediaType || status == http.StatusBadRequest || status == http.StatusConflict:
		return calendarRefusal(CalendarCodeInvalidEvent, nil)
	case http.StatusBadRequest <= status && status < http.StatusInternalServerError && status != http.StatusRequestTimeout:
		return calendarRefusal(CalendarCodeUnreachable, errCalendarHttpRefused)
	}
	return calendarRefusal(CalendarCodeUnreachable, nil)
}

// A 429's Retry-After, in seconds or as an HTTP date against the transport's clock; zero for none that reads.
func (self *CalendarHttp) retryAfter(response *http.Response) time.Duration {
	text := strings.TrimSpace(response.Header.Get("Retry-After"))
	if text == "" {
		return 0
	}
	if seconds, err := strconv.ParseInt(text, 10, 64); err == nil && 0 <= seconds {
		return time.Duration(seconds) * time.Second
	}
	if at, err := http.ParseTime(text); err == nil {
		return max(0, at.Sub(self.transport.clock.Now()))
	}
	return 0
}

// A response body read whole within its cap: too_large past it.
func calendarHttpReadBody(response *http.Response) ([]byte, error) {
	defer response.Body.Close()
	body, err := io.ReadAll(response.Body)
	if errors.Is(err, errCalendarHttpTooLarge) {
		return nil, calendarRefusal(CalendarCodeTooLarge, err)
	}
	if err != nil {
		return nil, calendarErrorOf(err)
	}
	return body, nil
}

// One request of the call: method on target with body and headers, answered as send answers it.
func (self *CalendarHttp) request(ctx context.Context, method string, target *url.URL, body []byte, header http.Header, maxByteCount int, conditional bool) (*http.Response, error) {
	var reader io.Reader = http.NoBody
	if body != nil {
		reader = bytes.NewReader(body)
	}
	request, err := http.NewRequestWithContext(ctx, method, target.String(), reader)
	if err != nil {
		return nil, calendarRefusal(CalendarCodeUnreachable, err)
	}
	for key, values := range header {
		request.Header[key] = slices.Clone(values)
	}
	return self.send(request, maxByteCount, conditional)
}

// The ics file kept under key, nil for none.
func (self *CalendarTransport) icsCached(key calendarIcsKey) *calendarIcsCacheEntry {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	entry := self.repoIdIcs[key.repoId]
	if entry == nil || entry.key != key {
		return nil
	}
	copied := *entry
	return &copied
}

// Keeps entry for its link, the oldest dropped past IcsCacheMaxCount.
func (self *CalendarTransport) icsKeep(entry *calendarIcsCacheEntry) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.repoIdIcs[entry.key.repoId] = entry
	for max(0, self.settings.IcsCacheMaxCount) < len(self.repoIdIcs) {
		var oldestId Id
		var oldest *calendarIcsCacheEntry
		for id, kept := range self.repoIdIcs {
			if oldest == nil || kept.fetched.Before(oldest.fetched) {
				oldestId, oldest = id, kept
			}
		}
		delete(self.repoIdIcs, oldestId)
	}
}

// Drops the ics file kept for repoId, as a link removed or replaced leaves it.
func (self *CalendarTransport) IcsForget(repoId Id) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	delete(self.repoIdIcs, repoId)
}

// See CalendarExitKeeper: repoId's link.json keeps next in place of previous, written by this device held to the
// version read; a write that lost to another device's reads again, up to LinkWriteRetryCount times, and a record that
// keeps another exit than previous answers that one, unwritten, which the session follows (§23.7: one exit a link,
// shared by the member's devices). A read_only device writes nothing.
func (self *CalendarLinkStore) KeepExit(ctx context.Context, repoId Id, previous *ServiceExit, next *ServiceExit) (*ServiceExit, error) {
	if next == nil || !next.valid() {
		return nil, fmt.Errorf("%w: an exit this build does not write", ErrCalendarLinkInvalid)
	}
	_, memberId, err := self.member(true)
	if err != nil {
		return nil, err
	}
	self.writeLock.Lock()
	defer self.writeLock.Unlock()
	// only a link of the member's own: no other secret repo is written as one
	repoIds, err := self.repos.secretRepos(memberId)
	if err != nil {
		return nil, err
	}
	if !slices.Contains(repoIds, repoId) {
		return nil, ErrCalendarLinkNotFound
	}
	conflicts := 0
	for {
		entry, err := self.read(ctx, repoId)
		if err != nil {
			return nil, err
		}
		if entry == nil {
			return nil, ErrCalendarLinkNotFound
		}
		if !entry.Link.Exit.same(previous) {
			return entry.Link.Exit.clone(), nil
		}
		link := entry.Link.Clone()
		link.Exit = next.clone()
		err = self.write(ctx, repoId, link, entry.Version)
		if errors.Is(err, errDeviceSealConflict) {
			conflicts += 1
			if max(0, self.settings.LinkWriteRetryCount) < conflicts {
				return nil, err
			}
			continue
		}
		if err != nil {
			return nil, err
		}
		return next.clone(), nil
	}
}

// Registers the transport, which every Sidecar on a compute leg then constructs.
func init() {
	registerComputeComponent(calendarTransportComponentName, newSidecarCalendarTransport, nil)
}

// The transport over sidecar's service egress, its policy's calendar route, its link store, its fetch settings and its
// version, each read at use.
func newSidecarCalendarTransport(sidecar *Sidecar) (*CalendarTransport, error) {
	var settings *CalendarSettings
	var fetch *FetchSettings
	version := ""
	if sidecar.settings != nil {
		settings = sidecar.settings.Calendar
		fetch = sidecar.settings.Fetch
		version = sidecar.settings.AppVersion
	}
	return NewCalendarTransport(&CalendarTransportArgs{
		Settings: settings,
		Egress:   sidecar.ServiceEgress,
		Policy:   sidecar.settledCalendarRoute,
		PrivateDevice: func(ctx context.Context, host string) bool {
			client, err := sidecar.Dns()
			if err != nil {
				return false
			}
			zone, err := client.Zone(ctx)
			if err != nil {
				return false
			}
			_, _, ok := sidecar.bridgeNameZones(zone).deviceOf(host, sidecar.deviceNames())
			return ok
		},
		Exits: func() (CalendarExitKeeper, error) {
			return sidecar.CalendarLinkStore()
		},
		Fetch:   fetch,
		Version: version,
		Clock:   sidecar.clock,
		Log:     sidecar.log,
		Connections: func() (CalendarOauthConnections, error) {
			return NewCalendarOauthConnections(sidecar.ConnectionClient, sidecar.ConnectionStore), nil
		},
	})
}

// The network's calendar route as this device's newest head has it, waited for while that head's policy is installed
// (settledPolicy): any device's statement moves the head, and the moment between is no answer about a provider.
func (self *Sidecar) settledCalendarRoute(ctx context.Context) (*ComputeRoutePolicy, error) {
	var settings *ModelsKeySettings
	if self.settings != nil {
		settings = self.settings.ModelsKey
	}
	var route *ComputeRoutePolicy
	err := self.settledPolicy(ctx, settings, func() error {
		view, err := self.ComputePolicy()
		if err != nil {
			return err
		}
		route = view.Calendar()
		return nil
	})
	if err != nil {
		return nil, err
	}
	return route, nil
}

// This Sidecar's calendar transport (§23.7), or an error wrapping ErrComputeComponentUnavailable that says why there is
// none.
func (self *Sidecar) CalendarTransport() (*CalendarTransport, error) {
	return sidecarComputeComponent[CalendarTransport](self, calendarTransportComponentName)
}

// Whether the name the person typed is a private one of their network, which goes over the overlay alone: another address
// is judged by the egress. A device's private name that the overlay doesn't answer now, as before the network's rules are
// read, is refused as one that didn't answer, so it is never looked up in public.
func (self *CalendarTransport) typedPrivateName(ctx context.Context, egress *ServiceEgress, name string) (bool, error) {
	private := func() bool {
		return egress.overlay != nil && egress.overlay.PrivateName(name)
	}
	if private() {
		return true, nil
	}
	if self.privateDevice == nil || !self.privateDevice(ctx, name) {
		return false, nil
	}
	// the network's zone may be read just now for the first time
	if private() {
		return true, nil
	}
	return false, calendarRefusal(CalendarCodeUnreachable, nil)
}

// The host part of an address the person typed, for messages that may name a host the person typed themselves (the
// save screen), never one discovery found: lowercase, its port where it names one.
func calendarHttpTypedHost(target *url.URL) string {
	name, port, ok := calendarHttpHostPort(target)
	if !ok {
		return ""
	}
	if (target.Scheme == calendarLinkHttpsScheme && port == serviceEgressHttpsPort) ||
		(target.Scheme == calendarLinkHttpScheme && port == serviceEgressHttpPort) {
		return name
	}
	return net.JoinHostPort(name, strconv.Itoa(int(port)))
}
