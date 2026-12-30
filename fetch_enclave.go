//go:build !ios_extension && !sidecar_http

// Web fetch on the enclave leg (DESIGN-COMPUTE §22.5's In enclaves row, §22.8, §22.4's Path row, §7.5's enclave
// column, §7.8, §11.8, §11.10; R-FETCH-1, R-FETCH-4, D-FETCH-1; FETCH-M14-01). An enclave is a full device of its
// sponsor (CO-43), and its daemon runs web_fetch for its Harness outside the agents' container, as a member's device
// does, where it replaces the enclave-only web_fetch §7.5 had before §22:
//
//	profile    web_fetch serves the enclave profile beside the local one (RegisterWebFetchEnclaveTools): one
//	           registration and one tool, which tells the profiles apart by the call's
//	rule       in the enclave profile on an enclave's daemon, one whose host installed the enclave's egress, a call is
//	           R, listed or composed, tainted or not, counted toward no turn: the enclave's agents reach the internet
//	           with bash anyway, under its egress mode, which is the control (§22.5). A run with the private mark
//	           (§7.8), which calls no tool of the agents' container and so has no bash, fetches under the local
//	           profile's rule (FetchRunUrls, fetch_listed.go), kind 23 included (fetch_action.go); a run whose marks do
//	           not read is taken as marked. The mark is read again as the call fetches, so a run marked after its tier
//	           was read asks again. A call in the enclave profile anywhere else takes the local rule too
//	egress     every fetch of an enclave's daemon, the tool's in either profile and ur fetch's, leaves under the
//	           enclave's own default egress (§11.8) as its incarnation applies it, whatever the compute block's fetch
//	           object says of egress: auto and exits through the Sidecar's egress (fetch_egress.go), exits naming the
//	           incarnation's exit; direct, where the sponsor turned default egress off (kind 20), by the direct route
//	           (oauth_egress_direct.go) from the provider's own network; none refused with the policy's read
//	           (Sidecar.FetchRoute), before a fetch takes a rate or asks anyone, and again as its session would open.
//	           The address and port checks are the egress's own in every mode, unchanged. The block's switch still
//	           holds: a network that turns fetch off turns it off in its enclaves. The mode reaches the fetch through
//	           the seam the enclave's daemon installs (InstallWebFetchEnclaveEgress, ENC's plan); a Sidecar whose own
//	           admission is an enclave's, or cannot be read, with none installed refuses every fetch, so an enclave
//	           never leaves by the policy's route
//	container  the fetch's state (the run cache, the lists, the rates, kind 23's entries, robots.txt's keep) is the
//	           daemon's Sidecar's, outside the agents' container, which reaches the daemon only through its socket:
//	           the socket lets no fetch method through, and there is no MCP web_fetch (Q-FETCH-5)
//
// Safe for concurrent use.

package sidecar

import (
	"context"
	"slices"
	"sync"
)

// An enclave's default egress mode as its incarnation applies it (§11.8), in ENC's settings' words.
type WebFetchEnclaveMode string

const (
	// URnetwork's network, the connect client's destination: the default.
	WebFetchEnclaveModeAuto WebFetchEnclaveMode = "auto"
	// An exit of the network, a tag's or a named one.
	WebFetchEnclaveModeExits WebFetchEnclaveMode = "exits"
	// No internet.
	WebFetchEnclaveModeNone WebFetchEnclaveMode = "none"
	// Default egress off, by kind 20 alone: the provider's own network, from the miner's address.
	WebFetchEnclaveModeDirect WebFetchEnclaveMode = "direct"
)

// The default egress an enclave's incarnation applies (§11.8).
type WebFetchEnclaveRoute struct {
	Mode WebFetchEnclaveMode
	// Under exits, the incarnation's exit as SidecarEgressSessionArgs.Exit takes it, a tag: or sidecar: selector;
	// read under exits alone.
	Exit string
}

// The enclave's default egress as its incarnation applies it (§11.8): ENC's plan (ENC-M14-12), which reads the mode
// from the config's BridgeEgress for the enclave's tag and direct from its settings' version under kind 20, never
// from the provider, and which the enclave's daemon installs on its Sidecar (InstallWebFetchEnclaveEgress,
// ENC-M14-15). Implementations are safe for concurrent use.
type WebFetchEnclaveEgress interface {
	// The route in force now; an error where the incarnation applies none yet, which refuses the fetch.
	EnclaveEgressRoute() (*WebFetchEnclaveRoute, error)
}

// The enclave leg's registration (the file header's profile row): spec, web_fetch's Harness registration, with the
// enclave profile among its profiles, so the one name keeps one registration (HarnessToolSpec). Called by
// fetch_tool.go's registration as it registers; spec is returned, a copy of its profiles holding the enclave's.
func RegisterWebFetchEnclaveTools(spec *HarnessToolSpec) *HarnessToolSpec {
	if spec == nil {
		return nil
	}
	if !slices.Contains(spec.Profiles, HarnessProfileEnclave) {
		spec.Profiles = append(slices.Clone(spec.Profiles), HarnessProfileEnclave)
	}
	return spec
}

// How call's fetch of rawUrl by view's run stands (the file header's rule row), a counted fetch taken from the turn
// where take is set, with what gives it back: FetchListingEnclave for an enclave's run without the private mark, else
// FetchRunUrls' rule.
func (self *WebFetchTool) listing(call *HarnessCall, view FetchRunView, rawUrl string, take bool) (FetchListing, func()) {
	if call.scheduledFetchReview(rawUrl) {
		return FetchListingOutward, func() {}
	}
	if self.enclaveRead(call) {
		return FetchListingEnclave, func() {}
	}
	if take {
		return self.runUrls.Take(view, rawUrl)
	}
	return self.runUrls.Decide(view, rawUrl), func() {}
}

// Whether call fetches at R under §22.5's In enclaves row: in the enclave profile, on an enclave's daemon, by a run
// whose marks read now and hold no private mark.
func (self *WebFetchTool) enclaveRead(call *HarnessCall) bool {
	if call == nil || call.Profile() != HarnessProfileEnclave || call.Run() == nil || !self.enclave() {
		return false
	}
	marks, err := call.Run().Marks()
	return err == nil && marks&HarnessMarkPrivate == 0
}

// The name the enclave leg registers its component under.
const fetchEnclaveComponentName = "fetch_enclave"

// Registers the enclave leg's component, which every Sidecar on a compute leg then constructs: on a member's own
// device it holds nothing, and every fetch leaves by the policy's route.
func init() {
	registerComputeComponent(fetchEnclaveComponentName, newFetchEnclaveComponent, nil)
}

// The enclave leg's parts on one Sidecar: the egress its host installed, and the ways a fetch leaves.
type fetchEnclaveComponent struct {
	// The Sidecar's egress, which auto and exits take.
	sidecarEgress func() (*SidecarEgress, error)
	// Builds the direct route, at its first use.
	newDirect func() (ServiceEgressDialer, error)
	// Whether the Sidecar's own admission is an enclave's; true where it cannot say.
	enclaveRow func() bool
	// A test's way out of a member's own device, in place of the Sidecar's egress (fetch_client_testhooks.go); nil
	// otherwise.
	outside FetchSessionOpener

	stateLock sync.Mutex
	// the enclave's egress, nil on a member's own device
	installed WebFetchEnclaveEgress
	// the direct route once built
	direct ServiceEgressDialer
	// what reads the sponsor's settings for this enclave's incarnation, nil before a first read of them
	sponsor *modelEnclaveSponsor
}

// The parts over sidecar, reading nothing of the network: each reads at use.
func newFetchEnclaveComponent(sidecar *Sidecar) (*fetchEnclaveComponent, error) {
	settings := sidecar.settings.Fetch
	if settings == nil {
		settings = DefaultFetchSettings()
	}
	return &fetchEnclaveComponent{
		sidecarEgress: sidecar.SidecarEgress,
		newDirect: func() (ServiceEgressDialer, error) {
			return newSidecarServiceEgressDirect(sidecar, settings.EnclaveDirect)
		},
		enclaveRow: func() bool {
			return fetchSidecarEnclave(sidecar)
		},
	}, nil
}

// Installs egress as the enclave's default egress this Sidecar's fetches leave under (the file header's egress row),
// replacing any before; the answer removes it, if it is still the installed one. The enclave's daemon installs ENC's
// plan; a member's own device installs none.
func (self *Sidecar) InstallWebFetchEnclaveEgress(egress WebFetchEnclaveEgress) (func(), error) {
	component, err := sidecarComputeComponent[fetchEnclaveComponent](self, fetchEnclaveComponentName)
	if err != nil {
		return nil, err
	}
	return component.install(egress), nil
}

// Whether this Sidecar's host installed an enclave's egress: an enclave's daemon.
func (self *Sidecar) webFetchEnclave() bool {
	component, err := sidecarComputeComponent[fetchEnclaveComponent](self, fetchEnclaveComponentName)
	if err != nil {
		return false
	}
	return component.installedEgress() != nil
}

// The opener of one fetch's session from this Sidecar (§22.4's Path row), its way out read again as the session opens:
// on an enclave's daemon, the mode its incarnation applies, route's egress aside; elsewhere route's, the policy's auto
// or exits through the Sidecar's egress (the file header's egress row).
func (self *Sidecar) fetchSessionOpener(route *ComputeRoutePolicy) FetchSessionOpener {
	return self.fetchOpenerBy(route, (*fetchEnclaveComponent).open)
}

// fetchSessionOpener for a request whose server must see an exit's address: refused as egress_unavailable on an enclave
// whose mode is direct, where it would see the person's own computer's.
func (self *Sidecar) fetchExitOpener(route *ComputeRoutePolicy) FetchSessionOpener {
	return self.fetchOpenerBy(route, (*fetchEnclaveComponent).openExit)
}

// An opener that opens a fetch session through the enclave fetch component with the given open and route.
func (self *Sidecar) fetchOpenerBy(route *ComputeRoutePolicy, open func(component *fetchEnclaveComponent, ctx context.Context, route *ComputeRoutePolicy) (FetchSession, error)) FetchSessionOpener {
	return func(ctx context.Context) (FetchSession, error) {
		component, err := sidecarComputeComponent[fetchEnclaveComponent](self, fetchEnclaveComponentName)
		if err != nil {
			return nil, sidecarEgressRefusal(SidecarEgressCodeUnavailable, err, "no way out on this device")
		}
		return open(component, ctx, route)
	}
}

// Why no fetch may leave this Sidecar by its enclave's mode now, read with the policy before a fetch takes a rate or
// asks anyone (Sidecar.FetchRoute), so a person is never asked for a fetch an enclave under none could not send: an
// enclave's whose mode is none or not known, or a Sidecar that may be an enclave with none installed. Nil where a fetch
// may leave, as on every member's own device.
func (self *Sidecar) fetchEnclaveRefusal() error {
	component, err := sidecarComputeComponent[fetchEnclaveComponent](self, fetchEnclaveComponentName)
	if err != nil {
		return sidecarEgressRefusal(SidecarEgressCodeUnavailable, err, "no way out on this device")
	}
	_, err = component.enclaveRoute()
	return err
}

// Installs egress, replacing any before; the answer removes it, if it is still the installed one.
func (self *fetchEnclaveComponent) install(egress WebFetchEnclaveEgress) func() {
	func() {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		self.installed = egress
	}()
	var once sync.Once
	return func() {
		once.Do(func() {
			self.stateLock.Lock()
			defer self.stateLock.Unlock()
			if self.installed == egress {
				self.installed = nil
			}
		})
	}
}

// The installed egress, nil for none.
func (self *fetchEnclaveComponent) installedEgress() WebFetchEnclaveEgress {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	return self.installed
}

// The direct route, built at its first use; one that fails to build refuses this fetch and is built again at the next.
func (self *fetchEnclaveComponent) directRoute() (ServiceEgressDialer, error) {
	built := func() ServiceEgressDialer {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		return self.direct
	}()
	if built != nil {
		return built, nil
	}
	direct, err := self.newDirect()
	if err != nil {
		return nil, err
	}
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	// a route built meanwhile is kept; a direct route holds nothing open until a session, so the other just goes
	if self.direct == nil {
		self.direct = direct
	}
	return self.direct, nil
}

// The enclave's route a fetch takes now (the file header's egress row): the installed mode where it lets a fetch
// leave, auto, exits or direct; nil on a member's own device, which leaves by the policy's route. Refused as
// egress_unavailable under none, a mode this build does not take or one not known, and where the Sidecar may be an
// enclave and has no mode installed.
func (self *fetchEnclaveComponent) enclaveRoute() (*WebFetchEnclaveRoute, error) {
	installed := self.installedEgress()
	if installed == nil {
		if self.enclaveRow() {
			return nil, sidecarEgressRefusal(SidecarEgressCodeUnavailable, nil,
				"an enclave fetches only under its own egress mode, and this one applies none yet")
		}
		return nil, nil
	}
	route, err := installed.EnclaveEgressRoute()
	if err != nil || route == nil {
		return nil, sidecarEgressRefusal(SidecarEgressCodeUnavailable, err, "the enclave's egress mode is not known")
	}
	switch route.Mode {
	case WebFetchEnclaveModeAuto, WebFetchEnclaveModeExits, WebFetchEnclaveModeDirect:
		copied := *route
		return &copied, nil
	case WebFetchEnclaveModeNone:
		return nil, sidecarEgressRefusal(SidecarEgressCodeUnavailable, nil, "the enclave's egress is none: it reaches no internet")
	}
	return nil, sidecarEgressRefusal(SidecarEgressCodeUnavailable, nil, "an enclave egress mode this build does not take")
}

// One fetch's session (the file header's egress row): under the enclave's route where one is installed, else route's
// through the Sidecar's egress. Refusals are *SidecarEgressErrors, a direct session's wrapped as ServiceEgressDialer's.
func (self *fetchEnclaveComponent) open(ctx context.Context, route *ComputeRoutePolicy) (FetchSession, error) {
	enclaveRoute, err := self.enclaveRoute()
	if err != nil {
		return nil, err
	}
	return self.openBy(ctx, route, enclaveRoute)
}

// open, but never by the direct route (Sidecar.fetchExitOpener).
func (self *fetchEnclaveComponent) openExit(ctx context.Context, route *ComputeRoutePolicy) (FetchSession, error) {
	enclaveRoute, err := self.enclaveRoute()
	if err != nil {
		return nil, err
	}
	if enclaveRoute != nil && enclaveRoute.Mode == WebFetchEnclaveModeDirect {
		return nil, sidecarEgressRefusal(SidecarEgressCodeUnavailable, nil, "this enclave's way out is direct, and the request leaves by an exit or not at all")
	}
	return self.openBy(ctx, route, enclaveRoute)
}

// A session by enclaveRoute, read once for one open, or by route where it is nil.
func (self *fetchEnclaveComponent) openBy(ctx context.Context, route *ComputeRoutePolicy, enclaveRoute *WebFetchEnclaveRoute) (FetchSession, error) {
	if enclaveRoute == nil {
		if self.outside != nil {
			return self.outside(ctx)
		}
		egress, err := self.sidecarEgress()
		if err != nil {
			return nil, sidecarEgressRefusal(SidecarEgressCodeUnavailable, err, "no egress on this device")
		}
		return SidecarEgressFetchOpener(egress, route)(ctx)
	}
	if enclaveRoute.Mode == WebFetchEnclaveModeDirect {
		direct, err := self.directRoute()
		if err != nil {
			return nil, sidecarEgressRefusal(SidecarEgressCodeUnavailable, err, "no direct route on this enclave")
		}
		session, err := direct.Session(ctx, &ServiceEgressDialArgs{Egress: AclComputeEgressDirect})
		if err != nil {
			return nil, err
		}
		return session, nil
	}
	egress, err := self.sidecarEgress()
	if err != nil {
		return nil, sidecarEgressRefusal(SidecarEgressCodeUnavailable, err, "no egress on this enclave")
	}
	args := &SidecarEgressSessionArgs{Egress: AclComputeEgressAuto, Keep: deviceCallKeep(ctx)}
	if enclaveRoute.Mode == WebFetchEnclaveModeExits {
		args.Egress, args.Exit = AclComputeEgressExits, enclaveRoute.Exit
	}
	session, err := egress.Session(ctx, args)
	if err != nil {
		return nil, err
	}
	return session, nil
}

// Whether sidecar's own admission is an enclave incarnation's, by the enclave capability of the row its verified
// config holds for it; true where that row cannot be read, so a Sidecar that may be an enclave never fetches by the
// policy's route (the file header's egress row).
func fetchSidecarEnclave(sidecar *Sidecar) bool {
	identity := sidecar.currentIdentity()
	follower := sidecar.ConfigFollower()
	if identity == nil || follower == nil {
		return true
	}
	state := follower.VerifiedState()
	if state == nil {
		return true
	}
	row := state.SidecarRow(identity.SidecarId)
	return row == nil || configRowEnclave(row)
}
