//go:build !ios_extension && !sidecar_http

// The fetcher (DESIGN-COMPUTE §22.4's Request, Redirects, Caps, Plain http, Parsing, robots.txt and Rates rows, §22.8;
// R-FETCH-3, R-FETCH-5, D-FETCH-2, D-FETCH-4, CF-14; Q-FETCH-3; FETCH-M13-03): FetchClient.Get makes one fetch of one
// page through one FetchSession, the sidecar's egress session (fetch_egress.go) or a test's, and hands the body to the
// extractor (fetch_extract.go):
//
//	url        http or https alone, absolute, at most FetchUrlMaxByteCount bytes; a URL carrying credentials is refused
//	           url_refused, so no Authorization is ever sent; a name in Unicode leaves as its punycode
//	request    GET only, with no body; no cookie sent or kept, Set-Cookie being ignored; no client certificate; no proxy;
//	           the headers User-Agent ur-fetch/<version> (+https://ur.io/fetch), Accept, Accept-Language (the host's
//	           locale, en without one) and Accept-Encoding of gzip and deflate, and Host, nothing else
//	hops       each hop's port is held to EgressPortAllowed first, its name resolved through the session, which checks
//	           every answer (§22.4's address checks), and its connection dialed pinned to the checked addresses, so no
//	           second lookup can rebind it; one hop, one connection, nothing kept between them
//	robots     before each hop goes, its site's robots.txt (FetchRobots, fetch_robots.go): a group naming ur-fetch that
//	           disallows the path refuses robots_disallowed; a site's robots.txt is read once a day, through the same
//	           session, under the same checks, its first hop on the addresses the page's lookup checked, and one read
//	           serves every fetch waiting for it, the session staying open for them where this fetch ends first
//	redirects  301, 302, 303, 307 and 308 with a Location are followed as GET, at most FetchRedirectMaxCount, each to
//	           http or https alone and checked as the first hop is; another scheme, a Location that does not read or a
//	           hop past the count is refused redirect_refused, and a refused hop's address its egress refusal
//	caps       FetchWireMaxByteCount over the wire and FetchDecodedMaxByteCount after decoding, so a compression bomb
//	           stops at the decoded cap; FetchTimeout for the whole fetch, its session's window, robots.txt and every
//	           hop included, on the client's clock; FetchHeaderMaxByteCount of headers, past which too_large; a body a
//	           cap or the time cap cuts is kept as far as it came and marked truncated, and the time cap before the
//	           last response's headers is timeout
//	http       a plain http hop is fetched as given and the page marked insecure, since its exit and anyone on its path
//	           read it
//	rate       DeviceFetchSecondMaxCount fetches a DeviceFetchWindow on this device. A fetch past it waits its turn, at
//	           most half of FetchTimeout, which counts from the wait's start, and is then refused rate_limited, naming
//	           when to retry (device_limit.go; DESIGN-THIRD-PASS §53.6); a refused fetch's place, there or among the
//	           egress's windows, is another's. A fetch's robots.txt and redirects are part of it
//
// A page whose status is not 2xx is still a page: the extractor reads its body and the status rides in the result.
// Logs name no host, path or address, only what happened (I-13). Safe for concurrent use.

package sidecar

import (
	"bufio"
	"bytes"
	"compress/flate"
	"compress/gzip"
	"compress/zlib"
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"golang.org/x/net/idna"
	"golang.org/x/text/language"
)

// The request's fixed values (§22.4's Request row): identifiers and formats, not tunables.
const (
	// The product token robots.txt names the fetcher by, and the User-Agent's product (Q-FETCH-3).
	FetchRobotsProductToken = "ur-fetch"
	// The page the User-Agent links, which says what ur-fetch is and how a site refuses it by name.
	fetchUserAgentPage = "https://ur.io/fetch"
	// The version a development build, whose Version is empty, names.
	fetchUserAgentDevelopmentVersion = "dev"
	// What a page's request accepts: the types the extractor reads, the rest last.
	fetchAccept = "text/html,application/xhtml+xml;q=0.9,text/markdown;q=0.9,text/plain;q=0.8,application/json;q=0.8," +
		"application/rss+xml;q=0.7,application/atom+xml;q=0.7,application/xml;q=0.6,*/*;q=0.1"
	// What a robots.txt request accepts.
	fetchRobotsAccept = "text/plain,*/*;q=0.1"
	// The codings asked for, the only ones decoded.
	fetchAcceptEncoding = "gzip, deflate"
)

// The fetcher's codes beside the egress's and the extractor's (§22's errors; DESIGN-COMPUTE §25.9's table takes the
// same words): identifiers.
const (
	// The network's policy turns fetch off, or the device has not read it yet.
	FetchCodeOff = "fetch_off"
	// A URL that is not http or https, does not read, is too long or carries credentials.
	FetchCodeUrlRefused = "url_refused"
	// A redirect to another scheme, to a Location that does not read, or past the count.
	FetchCodeRedirectRefused = "redirect_refused"
	// A group of the site's robots.txt naming ur-fetch disallows the path (Q-FETCH-3).
	FetchCodeRobotsDisallowed = "robots_disallowed"
	// The site's robots.txt answered 5xx, or could not be read, so this fetch is refused and the next asks again.
	FetchCodeRobotsUnavailable = "robots_unavailable"
	// Past the device's rate, or an agent's or a run's (FETCH-M13-04).
	FetchCodeRateLimited = "rate_limited"
	// The time cap ended the fetch before its page's headers.
	FetchCodeTimeout = "timeout"
	// The headers passed their cap.
	FetchCodeTooLarge = "too_large"
	// The site could not be reached through the session, or its connection failed before the page came.
	FetchCodeUnreachable = "unreachable"
	// A media type the extractor does not read, or a content coding the fetcher does not decode.
	FetchCodeUnsupportedContent = FetchExtractCodeUnsupportedContent
)

// A refusal of the fetcher, by its code. Its message names no host, path or address (I-13), and nothing the site sent
// but a media type held to a token's characters.
type FetchError struct {
	Code    string
	Message string
	// For rate_limited: how long until a fetch would pass; zero otherwise.
	RetryAfter time.Duration
	// The page's request may have left before the refusal: kind 23's effect is uncertain then, never not_done.
	Sent bool
	// What caused it, nil for none: an egress refusal, whose code Code repeats, among them.
	Err error
}

// The code and the message.
func (self *FetchError) Error() string {
	text := "fetch: " + self.Code
	if self.Message != "" {
		text += ": " + self.Message
	}
	if self.RetryAfter > 0 {
		text += fmt.Sprintf(" (retry in %s)", self.RetryAfter)
	}
	if self.Err != nil {
		text += ": " + self.Err.Error()
	}
	return text
}

// The cause.
func (self *FetchError) Unwrap() error {
	return self.Err
}

// A refusal of code.
func fetchRefusal(code string, err error, format string, args ...any) *FetchError {
	return &FetchError{Code: code, Message: fmt.Sprintf(format, args...), Err: err}
}

// Whether err is a fetch's refusal that came after its page's request may have left (FetchError.Sent).
func FetchSent(err error) bool {
	refusal := (*FetchError)(nil)
	return errors.As(err, &refusal) && refusal.Sent
}

// err marked as coming after the page's request may have left, its code kept.
func fetchSentRefusal(err error) error {
	refusal := (*FetchError)(nil)
	if errors.As(err, &refusal) && refusal == err {
		refusal.Sent = true
		return refusal
	}
	return &FetchError{Code: FetchCodeOf(err), Message: "after the page's request left", Sent: true, Err: err}
}

// The code a fetch's refusal names: the fetcher's, else the egress's, else the extractor's; empty for an error that is
// none of them.
func FetchCodeOf(err error) string {
	if refusal := (*FetchError)(nil); errors.As(err, &refusal) {
		return refusal.Code
	}
	if code := SidecarEgressCodeOf(err); code != "" {
		return string(code)
	}
	if refusal := (*FetchExtractError)(nil); errors.As(err, &refusal) {
		return refusal.Code
	}
	return ""
}

// The way one fetch leaves: a SidecarEgressSession, or a test's loopback session whose address check is its own.
// Implementations check every address they answer or dial and every port they dial, as SidecarEgressSession does, and
// are safe for concurrent use.
type FetchSession interface {
	// host's addresses, every one checked; an address literal answers itself once checked.
	Resolve(ctx context.Context, host string) ([]netip.Addr, error)
	// A connection to host on port pinned to addrs, each checked again, with no lookup of its own.
	DialPinned(ctx context.Context, host string, port uint16, addrs []netip.Addr) (net.Conn, error)
	// Ends the session.
	Close() error
}

// Opens the session one fetch leaves by, once the fetch's URL and rate have passed: a SidecarEgress's under the
// policy's route (SidecarEgressFetchOpener), or a test's.
type FetchSessionOpener func(ctx context.Context) (FetchSession, error)

// What NewFetchClient builds on.
type FetchClientArgs struct {
	// Nil takes DefaultFetchSettings.
	Settings *FetchSettings
	// The version the User-Agent names: the release's Version; empty names a development build.
	Version string
	// The roots a site's certificate chains to; nil for the system's.
	RootCAs *x509.CertPool
	// Nil reads real time.
	Clock Clock
	// Nil logs nothing.
	Log Logger
}

// See the file header.
type FetchClient struct {
	settings  *FetchSettings
	userAgent string
	rootCAs   *x509.CertPool
	clock     Clock
	log       Logger
	robots    *FetchRobots
	rate      *DeviceLimit

	// the settings' Accept-Language, canonical
	acceptLanguageDefault string

	stateLock sync.Mutex
	// the Accept-Language sent: the settings', or the host's locale
	acceptLanguage string
}

// A client over args.
func NewFetchClient(args *FetchClientArgs) (*FetchClient, error) {
	if args == nil {
		args = &FetchClientArgs{}
	}
	settings := args.Settings
	if settings == nil {
		settings = DefaultFetchSettings()
	}
	if err := settings.validateFetch(); err != nil {
		return nil, err
	}
	clock := args.Clock
	if clock == nil {
		clock = RealClock{}
	}
	log := args.Log
	if log == nil {
		log = NewNoopLogger()
	}
	acceptLanguage, ok := FetchLanguageTag(settings.AcceptLanguage)
	if !ok {
		return nil, fmt.Errorf("fetch settings: an Accept-Language that is not a language tag: %q", settings.AcceptLanguage)
	}
	rate := NewDeviceLimit(&DeviceLimitArgs{On: fmt.Sprintf("%d web fetches a %s", settings.DeviceFetchSecondMaxCount, settings.DeviceFetchWindow),
		MaxCount: settings.DeviceFetchSecondMaxCount, Window: settings.DeviceFetchWindow, Settings: settings.DeviceLimit, Clock: clock})
	return &FetchClient{
		settings:              settings,
		userAgent:             FetchUserAgent(args.Version),
		rootCAs:               args.RootCAs,
		clock:                 clock,
		log:                   log,
		robots:                NewFetchRobots(settings, clock),
		rate:                  rate,
		acceptLanguageDefault: acceptLanguage,
		acceptLanguage:        acceptLanguage,
	}, nil
}

// The User-Agent a fetch sends for version (§22.4's Request row): ur-fetch/<version> and the page that says what it
// is, a development build's version dev.
func FetchUserAgent(version string) string {
	if version == "" {
		version = fetchUserAgentDevelopmentVersion
	}
	return FetchRobotsProductToken + "/" + version + " (+" + fetchUserAgentPage + ")"
}

// The settings the client runs on.
func (self *FetchClient) Settings() *FetchSettings {
	return self.settings
}

// tag as an Accept-Language may carry it: one BCP 47 tag, canonical (de-DE, say), and whether it read as one.
func FetchLanguageTag(tag string) (string, bool) {
	if tag == "" {
		return "", false
	}
	parsed, err := language.Parse(tag)
	if err != nil {
		return "", false
	}
	return parsed.String(), true
}

// Sets the Accept-Language later fetches send to tag, the host's locale as one BCP 47 tag (de-DE, say), refusing one
// that does not read as a tag; an empty tag puts the settings' back.
func (self *FetchClient) SetAcceptLanguage(tag string) error {
	value := self.acceptLanguageDefault
	if tag != "" {
		canonical, ok := FetchLanguageTag(tag)
		if !ok {
			return fmt.Errorf("fetch: %q is not a language tag", tag)
		}
		value = canonical
	}
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.acceptLanguage = value
	return nil
}

// The Accept-Language fetches send now.
func (self *FetchClient) AcceptLanguage() string {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	return self.acceptLanguage
}

// The robots.txt keep fetches read through.
func (self *FetchClient) Robots() *FetchRobots {
	return self.robots
}

// One fetch of rawUrl through session, which the caller opened and closes (see the file header). Refusals are
// *FetchErrors, *SidecarEgressErrors or *FetchExtractErrors; FetchCodeOf names any of them.
func (self *FetchClient) Get(ctx context.Context, rawUrl string, session FetchSession) (*FetchedPage, error) {
	if session == nil {
		return nil, fetchRefusal(FetchCodeUnreachable, nil, "no session to fetch through")
	}
	return self.get(ctx, rawUrl, func(ctx context.Context) (FetchSession, error) { return session, nil }, false)
}

// One fetch of rawUrl through a session open opens once the URL and the rate pass, closed when the fetch ends: the
// whole fetch, the session's window among it, within FetchTimeout.
func (self *FetchClient) GetOpening(ctx context.Context, rawUrl string, open FetchSessionOpener) (*FetchedPage, error) {
	if open == nil {
		return nil, fetchRefusal(FetchCodeUnreachable, nil, "no session to fetch through")
	}
	return self.get(ctx, rawUrl, open, true)
}

// The key of a fetch that leaves by another exit than the last one.
type fetchAnotherExitKey struct{}

// ctx for a fetch that a SidecarEgressFetchOpener opens by an exit other than the one its egress last chose, where
// another opens: a second try after the first one's way failed.
func withFetchAnotherExit(ctx context.Context) context.Context {
	return context.WithValue(ctx, fetchAnotherExitKey{}, true)
}

// The opener of a session of egress leaving by route: the policy's auto, or exits with its exit. A run's fetches share
// the window kept for it (fetch_egress_kept.go).
func SidecarEgressFetchOpener(egress *SidecarEgress, route *ComputeRoutePolicy) FetchSessionOpener {
	return func(ctx context.Context) (FetchSession, error) {
		if egress == nil || route == nil {
			return nil, sidecarEgressRefusal(SidecarEgressCodeUnavailable, nil, "no egress to fetch through")
		}
		session, err := egress.Session(ctx, &SidecarEgressSessionArgs{
			Egress: route.Egress, Exit: route.Exit, Keep: deviceCallKeep(ctx), Fresh: ctx.Value(fetchAnotherExitKey{}) != nil,
		})
		if err != nil {
			return nil, err
		}
		return session, nil
	}
}

// A filled request is authorized for one hop only. A redirect may repeat its
// query string in a different origin, even when the first host is trusted.
type fetchFilledRequest struct{}

// One fetch's state across its hops.
type fetchState struct {
	session FetchSession
	// whether the fetch opened session, and so closes it once nothing holds it
	owned bool
	// the fetch, and the robots.txt read of it that other fetches may wait for after it has ended
	sessionHoldCount atomic.Int64
	language         string
	// whether the fetch's own time cap has passed, and not its caller's
	timedOut func() bool
	// whether any hop of the page went over plain http
	insecure bool
	// whether the page's first request may have left: a refusal past it is Sent
	sent bool
}

// Holds the session until the answer is called, once; the last hold's closes a session the fetch owns.
func (self *fetchState) holdSession() func() {
	self.sessionHoldCount.Add(1)
	return func() {
		if self.sessionHoldCount.Add(-1) == 0 && self.owned {
			self.session.Close()
		}
	}
}

// The call a fetch is part of, as the device's limits see it: ctx's, or a new one its caller ends, and whether ctx's.
func (self *FetchClient) deviceCall(ctx context.Context) (*DeviceCall, bool) {
	return deviceCallOf(ctx, &DeviceCallArgs{Timeout: self.settings.FetchTimeout, Settings: self.settings.DeviceLimit, Clock: self.clock})
}

// Waits for the turn of a fetch of rawUrl on this device, held by ctx's DeviceCall for the Get that follows, so that
// its caller reads what may have changed meanwhile, its run's taint and counts, after the wait and not before it.
func (self *FetchClient) Turn(ctx context.Context, rawUrl string) error {
	if _, err := self.checkUrl(rawUrl); err != nil {
		return err
	}
	call, carried := self.deviceCall(ctx)
	if !carried {
		return errors.New("fetch: a turn with no call to hold it")
	}
	return self.turn(ctx, call)
}

// Takes call's turn, where it holds none.
func (self *FetchClient) turn(ctx context.Context, call *DeviceCall) error {
	if call.holdsTurn() {
		return nil
	}
	place, err := self.rate.Take(ctx, call)
	if err != nil {
		return self.limitRefusal(FetchCodeRateLimited, err)
	}
	call.tookTurn(place)
	return nil
}

// err of a device limit as the fetcher's refusal: code with when to retry, or timeout where the fetch ended waiting.
func (self *FetchClient) limitRefusal(code string, err error) error {
	limitErr, ok := deviceLimitErrorOf(err)
	if !ok {
		return err
	}
	if limitErr.Err != nil {
		return &FetchError{Code: FetchCodeTimeout, Err: limitErr}
	}
	self.log.Infof("[fetch]refused: a limit of the device")
	return &FetchError{Code: code, RetryAfter: limitErr.RetryAfter, Err: limitErr}
}

// err as another call that waited for the same fetch is told it: a limit's refusal with a time of its own to try again.
func fetchRefusalAgain(err error) error {
	refusal := (*FetchError)(nil)
	limitErr, limited := deviceLimitErrorOf(err)
	if !limited || limitErr.Err != nil || !errors.As(err, &refusal) {
		return err
	}
	again := limitErr.again()
	return &FetchError{Code: refusal.Code, RetryAfter: again.RetryAfter, Err: again}
}

// The fetch, its session from open, closed at its end where owned.
func (self *FetchClient) get(ctx context.Context, rawUrl string, open FetchSessionOpener, owned bool) (*FetchedPage, error) {
	target, err := self.checkUrl(rawUrl)
	if err != nil {
		return nil, err
	}
	call, carried := self.deviceCall(ctx)
	if !carried {
		ctx = call.context(ctx)
		defer call.end()
	}
	if err := self.turn(ctx, call); err != nil {
		return nil, err
	}
	wait := &HarnessWait{Row: "K-68", Cause: HarnessWaitProvider, Holds: HarnessWaitHoldsCall,
		On: "the page at " + target.Hostname(), Deadline: call.Began.Add(self.settings.FetchTimeout)}
	return waitForWork(ctx, self.clock, wait, func(fetchCtx context.Context) (*FetchedPage, error) {
		return self.getWithin(fetchCtx, ctx, wait.Deadline, rawUrl, target, open, owned)
	})
}

// The fetch within ctx, which ends at the fetch's time cap, deadline, or with its caller's own.
func (self *FetchClient) getWithin(ctx context.Context, callerCtx context.Context, deadline time.Time, rawUrl string, target *url.URL, open FetchSessionOpener, owned bool) (*FetchedPage, error) {
	// By the clock too: ctx ends a moment after the deadline, and what else ends by then, as the robots.txt read at its own
	// cap, may be heard before it.
	timedOut := func() bool {
		return callerCtx.Err() == nil && (ctx.Err() != nil || !self.clock.Now().Before(deadline))
	}
	session, err := open(ctx)
	if err != nil {
		if timedOut() {
			return nil, fetchRefusal(FetchCodeTimeout, err, "the session did not open within %s", self.settings.FetchTimeout)
		}
		if _, limited := deviceLimitErrorOf(err); limited {
			return nil, self.limitRefusal(string(SidecarEgressCodeBusy), err)
		}
		return nil, err
	}
	if session == nil {
		return nil, fetchRefusal(FetchCodeUnreachable, nil, "no session to fetch through")
	}
	state := &fetchState{session: session, owned: owned, language: self.AcceptLanguage(), timedOut: timedOut}
	release := state.holdSession()
	defer release()
	page, err := self.fetchPage(ctx, callerCtx, target, state)
	if err != nil {
		if state.sent {
			err = fetchSentRefusal(err)
		}
		if self.log.V(1).Enabled() {
			self.log.Infof("[fetch]refused: %s", FetchCodeOf(err))
		}
		return nil, err
	}
	page.Url = rawUrl
	return page, nil
}

// The page at target and its redirects, then its extraction.
func (self *FetchClient) fetchPage(ctx context.Context, callerCtx context.Context, target *url.URL, state *fetchState) (*FetchedPage, error) {
	current := target
	for redirects := 0; ; redirects += 1 {
		if current.Scheme == "http" {
			state.insecure = true
		}
		addrs, err := self.resolveHop(ctx, callerCtx, current, state)
		if err != nil {
			return nil, err
		}
		if err := self.robots.Check(ctx, current, func(robotsCtx context.Context, robotsUrl *url.URL) (int, []byte, error) {
			return self.readRobots(robotsCtx, robotsUrl, addrs, state)
		}, state.holdSession()); err != nil {
			return nil, self.timedOutOr(callerCtx, state, err)
		}
		// from here the page's request may leave
		state.sent = true
		response, err := self.hop(ctx, current, addrs, fetchAccept, state, true)
		if err != nil {
			return nil, self.timedOutOr(callerCtx, state, err)
		}
		if location, ok := fetchRedirectLocation(response); ok {
			if ctx.Value(fetchFilledRequest{}) != nil {
				return nil, fetchRefusal(FetchCodeRedirectRefused, nil, "a request carrying a private value cannot redirect")
			}
			if self.settings.FetchRedirectMaxCount <= redirects {
				return nil, fetchRefusal(FetchCodeRedirectRefused, nil, "more than %d redirects", self.settings.FetchRedirectMaxCount)
			}
			next, err := self.redirectTarget(current, location)
			if err != nil {
				return nil, err
			}
			current = next
			continue
		}
		return self.extract(response, current, state)
	}
}

// The checked addresses of target's host through the session, its port held to the port rule first.
func (self *FetchClient) resolveHop(ctx context.Context, callerCtx context.Context, target *url.URL, state *fetchState) ([]netip.Addr, error) {
	port := fetchUrlPort(target)
	if !EgressPortAllowed(port, self.settings) {
		return nil, sidecarEgressRefusal(SidecarEgressCodePortRefused, nil, "a port the egress does not dial")
	}
	addrs, err := state.session.Resolve(ctx, target.Hostname())
	if err != nil {
		return nil, self.timedOutOr(callerCtx, state, err)
	}
	return addrs, nil
}

// timeout where the fetch's own time cap ended it and its caller did not, else err.
func (self *FetchClient) timedOutOr(callerCtx context.Context, state *fetchState, err error) error {
	if state.timedOut() && callerCtx.Err() == nil {
		return fetchRefusal(FetchCodeTimeout, err, "the fetch did not finish within %s", self.settings.FetchTimeout)
	}
	return err
}

// robots.txt at robotsUrl through the state's session, its redirects followed as a page's are: the final status and
// at most RobotsMaxByteCount of its body. Its first hop, on the page's own site, dials the addresses the page's lookup
// checked.
func (self *FetchClient) readRobots(ctx context.Context, robotsUrl *url.URL, addrs []netip.Addr, state *fetchState) (int, []byte, error) {
	current := robotsUrl
	for redirects := 0; ; redirects += 1 {
		hopAddrs := addrs
		if redirects != 0 {
			port := fetchUrlPort(current)
			if !EgressPortAllowed(port, self.settings) {
				return 0, nil, sidecarEgressRefusal(SidecarEgressCodePortRefused, nil, "a port the egress does not dial")
			}
			var err error
			if hopAddrs, err = state.session.Resolve(ctx, current.Hostname()); err != nil {
				return 0, nil, err
			}
		}
		response, err := self.hop(ctx, current, hopAddrs, fetchRobotsAccept, state, false)
		if err != nil {
			return 0, nil, err
		}
		if location, ok := fetchRedirectLocation(response); ok {
			if self.settings.FetchRedirectMaxCount <= redirects {
				return 0, nil, fetchRefusal(FetchCodeRedirectRefused, nil, "robots.txt redirected more than %d times", self.settings.FetchRedirectMaxCount)
			}
			next, err := self.redirectTarget(current, location)
			if err != nil {
				return 0, nil, err
			}
			current = next
			continue
		}
		return response.status, response.body, nil
	}
}

// One hop's answer: its status and headers, and for a final page its body read under the caps.
type fetchHopResponse struct {
	status int
	header http.Header
	body   []byte
	// the body's bytes over the wire
	wireByteCount int64
	// a cap or the time cap cut the body
	truncated bool
}

// The Location of a redirect response, and whether it is one: 301, 302, 303, 307 or 308 with a Location.
func fetchRedirectLocation(response *fetchHopResponse) (string, bool) {
	switch response.status {
	case http.StatusMovedPermanently, http.StatusFound, http.StatusSeeOther, http.StatusTemporaryRedirect, http.StatusPermanentRedirect:
		location := response.header.Get("Location")
		return location, location != ""
	}
	return "", false
}

// One GET of target, dialed pinned to addrs through the state's session: its status and headers, and, unless it
// redirects, its body under the caps (a page's) or robots.txt's cap. A page's body a cap or the time cap cuts is kept
// and marked truncated; robots.txt's past its cap is cut, the rest ignored, but one a failed read or the time cap cut
// is refused, so a part of it is never kept as the whole.
func (self *FetchClient) hop(ctx context.Context, target *url.URL, addrs []netip.Addr, accept string, state *fetchState, page bool) (*fetchHopResponse, error) {
	host := target.Hostname()
	port := fetchUrlPort(target)
	transport := &http.Transport{
		Proxy: nil,
		DialContext: func(dialCtx context.Context, network string, address string) (net.Conn, error) {
			return state.session.DialPinned(dialCtx, host, port, addrs)
		},
		TLSClientConfig: &tls.Config{
			RootCAs:    self.rootCAs,
			MinVersion: tls.VersionTLS12,
			NextProtos: []string{"http/1.1"},
			// no client certificate, whatever the site asks
			GetClientCertificate: func(*tls.CertificateRequestInfo) (*tls.Certificate, error) {
				return &tls.Certificate{}, nil
			},
		},
		// http/1.1 alone, one connection a hop, nothing decoded for us and nothing kept
		TLSNextProto:           map[string]func(string, *tls.Conn) http.RoundTripper{},
		DisableKeepAlives:      true,
		DisableCompression:     true,
		MaxResponseHeaderBytes: int64(self.settings.FetchHeaderMaxByteCount),
	}
	defer transport.CloseIdleConnections()
	request, err := http.NewRequestWithContext(ctx, http.MethodGet, target.String(), nil)
	if err != nil {
		return nil, fetchRefusal(FetchCodeUrlRefused, nil, "a URL the request does not take")
	}
	request.Header = http.Header{
		"User-Agent":      {self.userAgent},
		"Accept":          {accept},
		"Accept-Language": {state.language},
		"Accept-Encoding": {fetchAcceptEncoding},
	}
	request.Close = true
	testHookBarrier("fetch_get.request.before", "")
	response, err := transport.RoundTrip(request)
	testHookBarrier("fetch_get.request.after", "")
	if err != nil {
		if code := SidecarEgressCodeOf(err); code != "" {
			return nil, err
		}
		if strings.Contains(err.Error(), "response headers exceeded") {
			return nil, fetchRefusal(FetchCodeTooLarge, nil, "the headers passed %d bytes", self.settings.FetchHeaderMaxByteCount)
		}
		return nil, fetchRefusal(FetchCodeUnreachable, err, "the site did not answer through the session")
	}
	defer response.Body.Close()
	answer := &fetchHopResponse{status: response.StatusCode, header: response.Header}
	if _, redirect := fetchRedirectLocation(answer); redirect {
		return answer, nil
	}
	decodedMax := self.settings.FetchDecodedMaxByteCount
	if !page {
		decodedMax = self.settings.RobotsMaxByteCount
	}
	wire := &fetchCapReader{reader: response.Body, remaining: self.settings.FetchWireMaxByteCount}
	decoded, err := fetchDecoder(wire, response.Header.Values("Content-Encoding"), self.settings)
	if err != nil {
		return nil, err
	}
	body, cut, readErr := fetchReadAtMost(decoded, decodedMax)
	answer.body = body
	answer.wireByteCount = wire.read
	answer.truncated = cut || wire.cut
	if readErr != nil {
		switch {
		case !page:
			// a robots.txt cut before its end is no robots.txt: nothing of it is kept, and this fetch is refused
			return nil, fetchRefusal(FetchCodeUnreachable, readErr, "robots.txt was cut before its end")
		case state.timedOut():
			// the time cap cut the body: kept as far as it came
			answer.truncated = true
		case ctx.Err() != nil:
			return nil, ctx.Err()
		case wire.err != nil:
			return nil, fetchRefusal(FetchCodeUnreachable, wire.err, "the connection failed before the page came")
		default:
			// a coding that does not decode past some point: kept as far as it decoded
			answer.truncated = true
		}
	}
	return answer, nil
}

// The target a redirect from current names: Location resolved against current, held to the URL rule.
func (self *FetchClient) redirectTarget(current *url.URL, location string) (*url.URL, error) {
	if self.settings.FetchUrlMaxByteCount < len(location) {
		return nil, fetchRefusal(FetchCodeRedirectRefused, nil, "a Location past %d bytes", self.settings.FetchUrlMaxByteCount)
	}
	reference, err := url.Parse(location)
	if err != nil {
		return nil, fetchRefusal(FetchCodeRedirectRefused, nil, "a Location that does not read")
	}
	next, err := self.checkUrl(current.ResolveReference(reference).String())
	if err != nil {
		return nil, fetchRefusal(FetchCodeRedirectRefused, err, "a redirect the fetch does not follow")
	}
	return next, nil
}

// The page from a final response: its body extracted against the URL it came from, with what the request gives.
func (self *FetchClient) extract(response *fetchHopResponse, final *url.URL, state *fetchState) (*FetchedPage, error) {
	finalUrl := *final
	finalUrl.Fragment = ""
	finalUrl.RawFragment = ""
	page, err := FetchExtract(response.body, response.header.Get("Content-Type"), finalUrl.String(), self.settings.Extract)
	if err != nil {
		if refusal := (*FetchExtractError)(nil); errors.As(err, &refusal) && refusal.Code == FetchExtractCodeUnsupportedContent {
			return nil, fetchRefusal(FetchCodeUnsupportedContent, nil, "%s",
				fetchMediaTypeToken(refusal.ContentType, self.settings.FetchRefusalTypeMaxByteCount))
		}
		return nil, err
	}
	page.Status = response.status
	page.FetchedAtMs = self.clock.Now().UnixMilli()
	page.Bytes = response.wireByteCount
	page.Insecure = state.insecure
	page.Truncated = page.Truncated || response.truncated
	return page, nil
}

// A media type as a refusal may name it: lowercase token characters and a slash, at most maxByteCount bytes; anything
// else the site wrote is "an unreadable type", so a refusal carries nothing the site chose beyond a type's name.
func fetchMediaTypeToken(mediaType string, maxByteCount int) string {
	if mediaType == "" || maxByteCount < len(mediaType) {
		return "an unreadable type"
	}
	for _, c := range []byte(mediaType) {
		if !('a' <= c && c <= 'z' || '0' <= c && c <= '9' || strings.IndexByte("!#$&^_.+-/", c) >= 0) {
			return "an unreadable type"
		}
	}
	return mediaType
}

// rawUrl as a fetch takes it (the file header's url row): its scheme lowercase, its host lowercase and ASCII, its port
// checked; url_refused for anything else.
func (self *FetchClient) checkUrl(rawUrl string) (*url.URL, error) {
	if self.settings.FetchUrlMaxByteCount < len(rawUrl) {
		return nil, fetchRefusal(FetchCodeUrlRefused, nil, "a URL past %d bytes", self.settings.FetchUrlMaxByteCount)
	}
	parsed, err := url.Parse(rawUrl)
	if err != nil {
		return nil, fetchRefusal(FetchCodeUrlRefused, nil, "a URL that does not read")
	}
	scheme := strings.ToLower(parsed.Scheme)
	if scheme != "http" && scheme != "https" {
		return nil, fetchRefusal(FetchCodeUrlRefused, nil, "a URL that is not http or https")
	}
	if parsed.Opaque != "" || parsed.Host == "" {
		return nil, fetchRefusal(FetchCodeUrlRefused, nil, "a URL with no host")
	}
	if parsed.User != nil {
		return nil, fetchRefusal(FetchCodeUrlRefused, nil, "a URL carrying credentials, which a fetch never sends")
	}
	hostname := parsed.Hostname()
	if hostname == "" {
		return nil, fetchRefusal(FetchCodeUrlRefused, nil, "a URL with no host")
	}
	if portText := parsed.Port(); portText != "" {
		port, err := strconv.ParseUint(portText, 10, 16)
		if err != nil || port == 0 {
			return nil, fetchRefusal(FetchCodeUrlRefused, nil, "a URL whose port does not read")
		}
	}
	var host string
	if addr, err := netip.ParseAddr(hostname); err == nil {
		if addr.Zone() != "" {
			return nil, fetchRefusal(FetchCodeUrlRefused, nil, "a scoped address")
		}
		host = addr.String()
		if addr.Is6() {
			host = "[" + host + "]"
		}
	} else {
		// a name in Unicode leaves as its punycode; an ASCII one as it is, lowercase, the egress judging its form
		name := strings.ToLower(strings.TrimSuffix(hostname, "."))
		if !fetchAscii(name) {
			ascii, err := idna.Lookup.ToASCII(name)
			if err != nil {
				return nil, fetchRefusal(FetchCodeUrlRefused, nil, "a host that is no name")
			}
			name = ascii
		}
		if name == "" {
			return nil, fetchRefusal(FetchCodeUrlRefused, nil, "a host that is no name")
		}
		host = name
	}
	if portText := parsed.Port(); portText != "" {
		host += ":" + portText
	}
	checked := *parsed
	checked.Scheme = scheme
	checked.Host = host
	return &checked, nil
}

// Whether text is ASCII alone.
func fetchAscii(text string) bool {
	for i := 0; i < len(text); i += 1 {
		if 0x80 <= text[i] {
			return false
		}
	}
	return true
}

// target's port: its own, else its scheme's.
func fetchUrlPort(target *url.URL) uint16 {
	if portText := target.Port(); portText != "" {
		port, err := strconv.ParseUint(portText, 10, 16)
		if err != nil {
			return 0
		}
		return uint16(port)
	}
	if target.Scheme == "http" {
		return 80
	}
	return 443
}

// rawUrl as §22.5 lists it and the run cache keys it: its scheme and host lowercase, a default port, any fragment and
// its userinfo's absence normalized, and an empty path "/"; false for a URL that is not an absolute http or https
// one. Nothing else changes: the path and query stay verbatim.
func FetchNormalizeUrl(rawUrl string) (string, bool) {
	parsed, err := url.Parse(strings.TrimSpace(rawUrl))
	if err != nil {
		return "", false
	}
	scheme := strings.ToLower(parsed.Scheme)
	if (scheme != "http" && scheme != "https") || parsed.Opaque != "" || parsed.Host == "" || parsed.User != nil {
		return "", false
	}
	hostname := strings.ToLower(parsed.Hostname())
	host := hostname
	if strings.Contains(hostname, ":") {
		host = "[" + hostname + "]"
	}
	if port := parsed.Port(); port != "" && !(scheme == "http" && port == "80") && !(scheme == "https" && port == "443") {
		host += ":" + port
	}
	normalized := *parsed
	normalized.Scheme = scheme
	normalized.Host = host
	normalized.Fragment = ""
	normalized.RawFragment = ""
	if normalized.Path == "" && normalized.RawPath == "" {
		normalized.Path = "/"
	}
	return normalized.String(), true
}

// Reads at most remaining bytes of reader and says whether more came: the wire's cap. A read error of the reader's is
// kept, so a caller tells a connection that failed from a coding that did not decode.
type fetchCapReader struct {
	reader    io.Reader
	remaining int64
	// the bytes read
	read int64
	// more bytes came past the cap
	cut bool
	// the reader's error, io.EOF aside
	err error
}

// Up to len(p) bytes, at most the cap's remainder; io.EOF at the cap, having probed whether more came.
func (self *fetchCapReader) Read(p []byte) (int, error) {
	if self.remaining <= 0 {
		if !self.cut {
			// one byte more says whether the cap cut anything
			var probe [1]byte
			if n, _ := self.reader.Read(probe[:]); 0 < n {
				self.cut = true
			}
		}
		return 0, io.EOF
	}
	if self.remaining < int64(len(p)) {
		p = p[:self.remaining]
	}
	n, err := self.reader.Read(p)
	self.remaining -= int64(n)
	self.read += int64(n)
	if err != nil && err != io.EOF {
		self.err = err
	}
	return n, err
}

// The decoder of a body coded by codings, Content-Encoding's values in the order applied: each decoded last first,
// gzip and deflate (zlib's, or raw deflate where no zlib header leads) alone, identity ignored, at most
// FetchContentEncodingMaxCount of them; unsupported_content for any other coding or a deeper stack.
func fetchDecoder(reader io.Reader, values []string, settings *FetchSettings) (io.Reader, error) {
	codings := []string{}
	for _, value := range values {
		for _, coding := range strings.Split(value, ",") {
			coding = strings.ToLower(strings.TrimSpace(coding))
			if coding == "" || coding == "identity" {
				continue
			}
			codings = append(codings, coding)
		}
	}
	if settings.FetchContentEncodingMaxCount < len(codings) {
		return nil, fetchRefusal(FetchCodeUnsupportedContent, nil, "more than %d content codings", settings.FetchContentEncodingMaxCount)
	}
	for i := len(codings) - 1; 0 <= i; i -= 1 {
		switch codings[i] {
		case "gzip", "x-gzip":
			reader = &fetchLazyDecoder{open: func(source io.Reader) (io.Reader, error) { return gzip.NewReader(source) }, source: reader}
		case "deflate":
			reader = &fetchLazyDecoder{open: fetchOpenDeflate, source: reader}
		default:
			return nil, fetchRefusal(FetchCodeUnsupportedContent, nil, "a content coding the fetcher does not decode")
		}
	}
	return reader, nil
}

// deflate's body as HTTP sends it: zlib's stream, or a raw deflate stream where no zlib header leads, as some servers
// send.
func fetchOpenDeflate(source io.Reader) (io.Reader, error) {
	buffered := bufio.NewReader(source)
	header, err := buffered.Peek(2)
	if err == nil && header[0]&0x0f == 8 && (uint16(header[0])<<8|uint16(header[1]))%31 == 0 {
		return zlib.NewReader(buffered)
	}
	return flate.NewReader(buffered), nil
}

// A decoder opened at its first read, so a coding's header is read as the body is, under the same caps and context.
type fetchLazyDecoder struct {
	open    func(source io.Reader) (io.Reader, error)
	source  io.Reader
	decoder io.Reader
}

// The decoded bytes, the decoder opened at the first read; an empty body decodes to io.EOF.
func (self *fetchLazyDecoder) Read(p []byte) (int, error) {
	if self.decoder == nil {
		decoder, err := self.open(self.source)
		if err != nil {
			if err == io.EOF {
				// an empty body decodes to nothing
				return 0, io.EOF
			}
			return 0, err
		}
		self.decoder = decoder
	}
	return self.decoder.Read(p)
}

// At most maxByteCount bytes of reader, whether more came past them, and the read's error, io.EOF aside: what came
// before an error is kept.
func fetchReadAtMost(reader io.Reader, maxByteCount int64) ([]byte, bool, error) {
	buffer := &bytes.Buffer{}
	_, err := io.Copy(buffer, io.LimitReader(reader, maxByteCount+1))
	body := buffer.Bytes()
	if maxByteCount < int64(len(body)) {
		return body[:maxByteCount], true, nil
	}
	return body, false, err
}
