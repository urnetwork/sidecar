//go:build !ios_extension && !sidecar_http

// Web fetch's settings, DESIGN-COMPUTE §22's, which FETCH's tasks fill. Every limit, size, count, time, interval,
// threshold, retry or budget the component reads is a field here, its default set only in DefaultFetchSettings,
// protocol and format limits included; only identifiers stay constants (QD-702). The struct is created empty by the
// compute skeleton (CARCH-M11-01, CONTRACTS C-38), so no later task edits settings.go: SidecarSettings holds it, and
// DefaultSidecarSettings sets it from DefaultFetchSettings.
//
// FETCH-M13-01 filled it with every limit §22.4 and §22.5 name, so the fetcher (FETCH-M13-03) and the tool
// (FETCH-M13-04) only read it: the egress's (fetch_egress.go), which web search, calendars, connected services and the
// direct inference path dial through too, and the fetch's own. The extractor's limits are FetchExtractSettings'
// (fetch_extract.go, FETCH-M13-02), held here as Extract. FETCH-M13-03 added the bounds the design leaves to the
// build: a URL's length, the codings a response may stack, what robots.txt and the run cache keep, and the windows
// the rates count in. FETCH-M14-01 added the settings of the direct route an enclave's fetches take under direct.
//
// Only the legs that run compute build this file. The forwarding leg, which runs only IP and port forwarding (owner
// decision 197), and the page Worker's sidecar_http leg, which gets no compute surface (DESIGN-COMPUTE §15.4), declare
// an empty stand-in instead (sidecar_compute_leg.go).

package sidecar

import (
	"errors"
	"time"

	"github.com/urnetwork/sidecar/protocol"
)

// DESIGN-COMPUTE §22, web fetch: the egress and address checks, the extractor and the fetcher.
type FetchSettings struct {
	// The egress (§22.4's Path row; fetch_egress.go).

	// How long a session waits for its window to open and name the exit it leaves by: the window client minted, an exit
	// found and its contract made. 20 s, §22.4's whole fetch. Positive.
	EgressWindowOpenTimeout time.Duration
	// How long an exit that opened where no other did is taken at once by a session that avoids it, which would else wait
	// EgressWindowOpenTimeout for another every time, as each web search on a network with one exit did. 10 min. Not
	// negative; zero looks for another each time.
	EgressOnlyExitKeepTimeout time.Duration
	// How long one lookup through a window's DoH may take, both families together. 10 s. Positive.
	EgressResolveTimeout time.Duration
	// How long one pinned dial through a window may take, every checked address raced. 10 s. Positive.
	EgressDialTimeout time.Duration
	// How long a window's userspace stack waits for its link to take a packet before it drops it and its TCP sends
	// again (connect's IpMux send timeout). 5 s, the bridge links'. Positive.
	EgressSendTimeout time.Duration
	// The windows one egress holds at once for every caller but model calls. A session past them waits its turn
	// (DeviceLimit), then is refused egress_busy. 16, past §22.4's 5 fetches a second with the other callers beside
	// them. Positive.
	EgressWindowMaxCount int
	// The model calls' windows, apart from those and waited for alike, since a call holds its window for its whole stream
	// (DESIGN-COMPUTE §53.7). 200, one for each agent a desktop runs: measured 2026-12-22, a window that streams one
	// call holds 2.4 MiB and its carrier's budget is 0.5 MiB more, so all of them hold 0.6 GiB. 16 on a phone and in a
	// browser. Positive.
	EgressModelWindowMaxCount int
	// How long a window kept for a connection, a calendar link or a run stays open after its last session: 90 s
	// (DESIGN-THIRD-PASS §53.6), sooner where a call waits for a window. 0 closes it with its last session.
	EgressWindowIdleTimeout time.Duration
	// The addresses one lookup may answer before the whole answer is refused: 64, far past any site's. Positive.
	EgressResolveMaxAddressCount int
	// A name's bytes at most, and one label's: 253 and 63, RFC 1035's (2.3.4) in text form. Positive.
	EgressNameMaxByteCount  int
	EgressLabelMaxByteCount int
	// How long a session under exits waits for the exit's own addresses once its link names the exit: one
	// EXIT_ADDRESSES call to that exit, its Hello included (exit_addresses.go; QD-1467). 10 s, a lookup's bound. Past
	// it the session is refused egress_exit_unknown. Positive.
	EgressExitAddressesTimeout time.Duration
	// The limits an exit's answer is held to, which the exit holds its own answer to as well (protocol's
	// ExitAddressesWireSettings): an answer past them is no answer, and the session stays refused. Required.
	EgressExitAddressesWire *protocol.ExitAddressesWireSettings

	// The ports (§22.4's Ports row), in every mode, as public exits allow (connect's SidecarEgressPortAllowed beneath).

	// The ports below EgressPortMin a dial may take: http's 80 and https's 443.
	EgressLowPorts []uint16
	// The least port a dial may take beyond EgressLowPorts: 1024, the privileged range's end. Positive.
	EgressPortMin uint16
	// The ports at or above EgressPortMin a dial may not take: the Fetch standard's bad ports (fetch.spec.whatwg.org,
	// "port blocking"), the whole list, its privileged ports included though EgressPortMin already refuses them.
	EgressBadPorts []uint16

	// The fetch (§22.4's Redirects and Caps rows; the fetcher, FETCH-M13-03).

	// Redirects followed at most: 5, to http or https only, each checked again.
	FetchRedirectMaxCount int
	// Bytes taken over the wire at most, past which the page is cut and truncated: 10 MiB. Positive.
	FetchWireMaxByteCount int64
	// Bytes taken after decompression at most, which stops a compression bomb: 20 MiB. Positive.
	FetchDecodedMaxByteCount int64
	// A whole fetch, its redirects and its robots.txt read included: 20 s. Positive.
	FetchTimeout time.Duration
	// Response header bytes at most: 64 KiB, past which a fetch is refused too_large. Positive.
	FetchHeaderMaxByteCount int
	// A URL's bytes at most, as asked or as a redirect names it, past which it is refused url_refused: 8 KiB, the
	// request line most servers take. Positive.
	FetchUrlMaxByteCount int
	// The content codings one response may stack (Content-Encoding's list, gzip and deflate alone being asked for),
	// past which it is refused unsupported_content: 2, so a coding nested in a coding decodes and a deeper stack costs
	// no decoder more. Positive.
	FetchContentEncodingMaxCount int
	// The bytes of a media type a refusal names, the site's own words, past which it names "an unreadable type": 127,
	// RFC 6838 4.2's longest type or subtype name. Positive.
	FetchRefusalTypeMaxByteCount int
	// The Accept-Language a fetch sends where the host gives no locale (§22.4's Request row): en. The host's locale,
	// one BCP 47 tag, replaces it (Sidecar.SetFetchAcceptLanguage). Required.
	AcceptLanguage string
	// The extractor's caps (FETCH-M13-02), which the fetcher hands FetchExtract with every page. Required.
	Extract *FetchExtractSettings

	// One request of ur bash's curl (web_request.go, harness_web.go; CO-291).

	// The bytes of a request's line and headers at most: 1 MiB, past what any server takes. Positive.
	WebHeadMaxByteCount int
	// The bytes that an agent may send in one request, which are held until its person has answered: 8 MiB. Positive.
	WebSendMaxByteCount int64
	// The bytes that are kept of the answer to what a person allowed: 8 MiB. Positive.
	WebAnswerMaxByteCount int64
	// How long a request that a person allowed may take, its answer included: 5 minutes. Positive.
	WebSendTimeout time.Duration

	// robots.txt (§22.4's robots.txt row, Q-FETCH-3).

	// How long a site's robots.txt is kept once read: a day.
	RobotsKeepTimeout time.Duration
	// The bytes of a robots.txt read at most, past which the rest is ignored: 500 KiB, RFC 9309 2.5's least a parser
	// must take.
	RobotsMaxByteCount int64
	// The rules a site's groups naming ur-fetch may hold, past which every path of the site is read as disallowed, so
	// a file too large to keep fails closed: 512. Positive.
	RobotsRuleMaxCount int
	// A rule's path pattern in bytes at most: 1 KiB. A longer Disallow is cut to it, which only widens what it
	// disallows, and a longer Allow is dropped, which only narrows what is allowed, so both fail closed. Positive.
	RobotsPatternMaxByteCount int
	// The sites whose robots.txt is kept at once, and the bytes their kept rules hold in all, past either of which the
	// site read longest ago goes, to be read again at its next fetch: 1,024 and 4 MiB. Positive.
	RobotsSiteMaxCount     int
	RobotsKeptMaxByteCount int64

	// The run cache (§22.4's Cache row): a URL fetched in the same run within this answers from memory, so reading on
	// with start fetches nothing. 5 min.
	RunCacheTimeout time.Duration
	// The bytes of the pages the run cache holds at once, across every run, past which the page fetched longest ago
	// goes; a page larger than them is not kept: 32 MiB, which governs however many pages they are (DESIGN-THIRD-PASS
	// §53.4). Positive.
	RunCacheMaxByteCount int64

	// The rates (§22.4's Rates row), per agent unless the policy sets its own.

	// Fetches one run may make: 60.
	RunFetchMaxCount int
	// Fetches one agent may make in AgentFetchWindow: 20 a minute.
	AgentFetchMinuteMaxCount int
	AgentFetchWindow         time.Duration
	// Fetches one device may make in DeviceFetchWindow, since no server sees a fetch to count it per network: 5 a
	// second.
	DeviceFetchSecondMaxCount int
	DeviceFetchWindow         time.Duration
	// How a fetch waits at the device's rate, and a session for a window (DESIGN-THIRD-PASS §53.6). Nil takes
	// DefaultDeviceLimitSettings.
	DeviceLimit *DeviceLimitSettings

	// The listed-URL rule once a run is tainted (§22.5).

	// Unapproved fetches of URLs not from the person's own input in a turn the person drives: 10.
	TaintedTurnFetchMaxCount int
	// The links of the page the run fetched last that stay listed: the first 16.
	TaintedPageLinkMaxCount int
	// The runs whose lists are kept at once, the one used longest ago going first, a run seen again while tainted
	// starting with its turn spent; and the URLs one source of a run's list keeps, its oldest going first: 256 and
	// 4,096. Positive.
	ListedRunMaxCount int
	ListedUrlMaxCount int
	// The runs whose lists went that are remembered, each starting again with its turn spent, the oldest forgotten
	// first: 4,096, sixteen bytes each. Positive.
	ListedDroppedRunMaxCount int
	// The effect keys kind 23's fetches are remembered by in this process (fetch_action.go), the oldest going first:
	// 4,096. Positive.
	EffectEntryMaxCount int

	// The tool's max_chars (§22.3's schema): at least 1,000, at most 100,000, 20,000 by default.
	MaxCharsMin     int
	MaxCharsMax     int
	MaxCharsDefault int

	// The enclave leg (fetch_enclave.go; FETCH-M14-01).

	// The direct route an enclave's fetches take where its sponsor turned default egress off (§11.8's Off row, kind
	// 20): connected services' own (oauth_egress_direct.go), its sessions and bounds these, of which only the direct
	// fields are read, its names, ports and answer bound being this object's. Nil takes DefaultServiceEgressSettings.
	EnclaveDirect *ServiceEgressSettings
}

// The model calls' windows by leg (EgressModelWindowMaxCount).
func defaultEgressModelWindowMaxCount() int {
	if sidecarSettingsLeg == sidecarLegDesktop {
		return 200
	}
	return 16
}

// The component's defaults, the only place one is set.
func DefaultFetchSettings() *FetchSettings {
	return &FetchSettings{
		EgressWindowOpenTimeout:      20 * time.Second,
		EgressOnlyExitKeepTimeout:    10 * time.Minute,
		EgressResolveTimeout:         10 * time.Second,
		EgressDialTimeout:            10 * time.Second,
		EgressSendTimeout:            5 * time.Second,
		EgressWindowMaxCount:         16,
		EgressModelWindowMaxCount:    defaultEgressModelWindowMaxCount(),
		EgressWindowIdleTimeout:      90 * time.Second,
		EgressResolveMaxAddressCount: 64,
		EgressNameMaxByteCount:       253,
		EgressLabelMaxByteCount:      63,
		EgressExitAddressesTimeout:   10 * time.Second,
		EgressExitAddressesWire:      protocol.DefaultExitAddressesWireSettings(),

		EgressLowPorts: []uint16{80, 443},
		EgressPortMin:  1024,
		// fetch.spec.whatwg.org's bad ports, in its order
		EgressBadPorts: []uint16{
			0, 1, 7, 9, 11, 13, 15, 17, 19, 20, 21, 22, 23, 25, 37, 42, 43, 53, 69, 77, 79, 87, 95, 101, 102, 103, 104,
			109, 110, 111, 113, 115, 117, 119, 123, 135, 137, 139, 143, 161, 179, 389, 427, 465, 512, 513, 514, 515, 526,
			530, 531, 532, 540, 548, 554, 556, 563, 587, 601, 636, 989, 990, 993, 995, 1719, 1720, 1723, 2049, 3659,
			4045, 4190, 5060, 5061, 6000, 6566, 6665, 6666, 6667, 6668, 6669, 6679, 6697, 10080,
		},

		FetchRedirectMaxCount:        5,
		FetchWireMaxByteCount:        10 * 1024 * 1024,
		FetchDecodedMaxByteCount:     20 * 1024 * 1024,
		FetchTimeout:                 20 * time.Second,
		FetchHeaderMaxByteCount:      64 * 1024,
		FetchUrlMaxByteCount:         8 * 1024,
		FetchContentEncodingMaxCount: 2,
		FetchRefusalTypeMaxByteCount: 127,
		AcceptLanguage:               "en",
		Extract:                      DefaultFetchExtractSettings(),

		WebHeadMaxByteCount:   1024 * 1024,
		WebSendMaxByteCount:   8 * 1024 * 1024,
		WebAnswerMaxByteCount: 8 * 1024 * 1024,
		WebSendTimeout:        5 * time.Minute,

		RobotsKeepTimeout:         24 * time.Hour,
		RobotsMaxByteCount:        500 * 1024,
		RobotsRuleMaxCount:        512,
		RobotsPatternMaxByteCount: 1024,
		RobotsSiteMaxCount:        1024,
		RobotsKeptMaxByteCount:    4 * 1024 * 1024,

		RunCacheTimeout:      5 * time.Minute,
		RunCacheMaxByteCount: 32 * 1024 * 1024,

		RunFetchMaxCount:          60,
		AgentFetchMinuteMaxCount:  20,
		AgentFetchWindow:          time.Minute,
		DeviceFetchSecondMaxCount: 5,
		DeviceFetchWindow:         time.Second,
		DeviceLimit:               DefaultDeviceLimitSettings(),

		TaintedTurnFetchMaxCount: 10,
		TaintedPageLinkMaxCount:  16,
		ListedRunMaxCount:        256,
		ListedUrlMaxCount:        4096,
		ListedDroppedRunMaxCount: 4096,
		EffectEntryMaxCount:      4096,

		MaxCharsMin:     1000,
		MaxCharsMax:     100000,
		MaxCharsDefault: 20000,

		EnclaveDirect: DefaultServiceEgressSettings(),
	}
}

// Whether the egress's fields can run: every bound positive and a least port set.
func (self *FetchSettings) validateEgress() error {
	if self == nil {
		return errors.New("fetch settings: none")
	}
	if self.EgressWindowOpenTimeout <= 0 || self.EgressResolveTimeout <= 0 || self.EgressDialTimeout <= 0 ||
		self.EgressSendTimeout <= 0 || self.EgressExitAddressesTimeout <= 0 {
		return errors.New("fetch settings: an egress timeout that is not positive")
	}
	if self.EgressOnlyExitKeepTimeout < 0 {
		return errors.New("fetch settings: an only exit kept for a negative time")
	}
	if !self.EgressExitAddressesWire.Valid() {
		return errors.New("fetch settings: no limits for an exit's own addresses")
	}
	if self.EgressWindowMaxCount <= 0 || self.EgressModelWindowMaxCount <= 0 || self.EgressWindowIdleTimeout < 0 || self.EgressResolveMaxAddressCount <= 0 || self.EgressNameMaxByteCount <= 0 ||
		self.EgressLabelMaxByteCount <= 0 {
		return errors.New("fetch settings: an egress count that is not positive")
	}
	if self.EgressPortMin == 0 {
		return errors.New("fetch settings: no least port")
	}
	return nil
}

// Whether the fetcher's fields can run (fetch_get.go, fetch_robots.go, fetch_cache.go): the egress's, and every cap,
// bound and window of the fetch, robots.txt, the run cache and the device's rate positive, a language set and the
// extractor's caps set.
func (self *FetchSettings) validateFetch() error {
	if err := self.validateEgress(); err != nil {
		return err
	}
	if self.FetchRedirectMaxCount < 0 || self.FetchWireMaxByteCount <= 0 || self.FetchDecodedMaxByteCount <= 0 ||
		self.FetchTimeout <= 0 || self.FetchHeaderMaxByteCount <= 0 || self.FetchUrlMaxByteCount <= 0 ||
		self.FetchContentEncodingMaxCount <= 0 || self.FetchRefusalTypeMaxByteCount <= 0 {
		return errors.New("fetch settings: a fetch cap that is not positive")
	}
	if self.AcceptLanguage == "" {
		return errors.New("fetch settings: no Accept-Language")
	}
	if !self.Extract.valid() {
		return errors.New("fetch settings: no extractor caps")
	}
	if self.WebHeadMaxByteCount <= 0 || self.WebSendMaxByteCount <= 0 || self.WebAnswerMaxByteCount <= 0 || self.WebSendTimeout <= 0 {
		return errors.New("fetch settings: a bound of curl's requests that is not positive")
	}
	if self.RobotsKeepTimeout <= 0 || self.RobotsMaxByteCount <= 0 || self.RobotsRuleMaxCount <= 0 ||
		self.RobotsPatternMaxByteCount <= 0 || self.RobotsSiteMaxCount <= 0 || self.RobotsKeptMaxByteCount <= 0 {
		return errors.New("fetch settings: a robots.txt bound that is not positive")
	}
	if self.RunCacheTimeout <= 0 || self.RunCacheMaxByteCount <= 0 {
		return errors.New("fetch settings: a run cache bound that is not positive")
	}
	if self.DeviceFetchSecondMaxCount <= 0 || self.DeviceFetchWindow <= 0 {
		return errors.New("fetch settings: a device rate that is not positive")
	}
	return nil
}
