//go:build !ios_extension && !sidecar_http && !js

// The apps' areas as the core gates them (AN-25; the sdk's Sidecar.Areas, sdk/sidecar_areas.go): for each area of the
// tabs and of Account, whether its calls would pass the core's gates now, so an app tells "not open for this network
// yet" from "coming" without calling a surface and reading its refusal. Each area reads the gate its surface reads, at
// once, under no lock of a component's and with no network read:
//
//	burner          the mail component a host added (mail_component.go), listed on the connect leg
//	bot             the harness and agents compute components (harness_component.go, agents_client.go), which the
//	                Bot's NewHarness and Agents read
//	support         the support component (support_component.go) and its state view (support_state_view.go): open
//	                only while State is open, its reason the state's own, G-SUP-service among the gates while the
//	                release's switch holds it off (DESIGN-COMPUTE §28.21)
//	compute         the compute client component (compute_client.go)
//	team            no component: the Team screens read the server with the app's sign-in, in a personal network as
//	                in a team (DESIGN-UI A1 and A3, where Team offers to create a team), so only the lifecycle closes it
//	bridge          the listeners component (listeners_component.go), which the Bridge screens BR1 to BR4 read
//	connected_apps  as team: the server's, with the app's sign-in (A5)
//	storage         not_built: no app surface reads storage in this build (AN-16's Storage() is storage-sdk's)
//
// A component no file of this build registers leaves its area not_built; one that did not construct leaves it off.
// A Sidecar that is locked, unenrolled or revoked holds every built area off with the state as its reason, since each
// surface refuses then; offline holds none, as AN-38 tells "not open" apart from "not reached". A closed Sidecar holds
// every built area off, closed. The gates an area lists are the design's gates that hold it now, kept under a
// lifecycle's reason. Open never says that forwarding is on: the bridge area opens the Bridge screens, and only
// EnableBridge turns forwarding on (second-pass entry 27, item 8). The js leg, which builds no compute client and no
// app's Sidecar, builds none of this.

package sidecar

// An area of the apps, as AN-25 names it.
const (
	SidecarAreaBurner        = "burner"
	SidecarAreaBot           = "bot"
	SidecarAreaSupport       = "support"
	SidecarAreaCompute       = "compute"
	SidecarAreaTeam          = "team"
	SidecarAreaBridge        = "bridge"
	SidecarAreaConnectedApps = "connected_apps"
	SidecarAreaStorage       = "storage"
)

// An area's state.
const (
	// Its calls pass the core's gates.
	SidecarAreaOpen = "open"
	// Its calls refuse: the reason says why.
	SidecarAreaOff = "off"
	// This build has no surface or component for it.
	SidecarAreaNotBuilt = "not_built"
)

// Why an area is off or not built, beside support's own reasons (SupportStateReason) and the lifecycle's states.
const (
	// The Sidecar has closed.
	SidecarAreaReasonClosed = "closed"
	// No file of this build registers a component the area needs.
	SidecarAreaReasonNotRegistered = "not_registered"
	// A component the area needs did not construct, or the Sidecar has not started its components.
	SidecarAreaReasonComponentUnavailable = "component_unavailable"
	// No host added the area's component to this Sidecar.
	SidecarAreaReasonNotAttached = "not_attached"
	// Support's state has not read yet, as before the network's verified policy is first read.
	SidecarAreaReasonStatePending = "state_pending"
	// No app surface reads the area in this build.
	SidecarAreaReasonNoAccessor = "no_accessor"
)

// The design gate the support release switch holds closed (DESIGN-COMPUTE §28.21).
const SidecarAreaGateSupportService = "G-SUP-service"

// The areas view's version.
const SidecarAreasViewVersion = 1

// One area as the core gates it.
type SidecarAreaView struct {
	Area string `json:"area"`
	// open, off or not_built
	State string `json:"state"`
	// Why it is off or not built, a code; empty while open.
	Reason string `json:"reason"`
	// The design's gates that hold it now, empty for none.
	Gates []string `json:"gates"`
}

// Every area, in AN-25's order.
type SidecarAreasView struct {
	Version int                `json:"v"`
	Areas   []*SidecarAreaView `json:"areas"`
}

// The areas as this Sidecar gates them now. It reads each area's component and support's state, and calls no surface.
func (self *Sidecar) Areas() *SidecarAreasView {
	view := &SidecarAreasView{
		Version: SidecarAreasViewVersion,
		Areas: []*SidecarAreaView{
			self.burnerArea(),
			self.computeArea(SidecarAreaBot, harnessComponentName, agentsComponentName),
			self.supportArea(),
			self.computeArea(SidecarAreaCompute, computeClientComponentName),
			newSidecarAreaView(SidecarAreaTeam, SidecarAreaOpen, ""),
			self.computeArea(SidecarAreaBridge, listenersComponentName),
			newSidecarAreaView(SidecarAreaConnectedApps, SidecarAreaOpen, ""),
			newSidecarAreaView(SidecarAreaStorage, SidecarAreaNotBuilt, SidecarAreaReasonNoAccessor),
		},
	}
	closedReason := ""
	switch status := self.Status(); {
	case self.isClosed():
		closedReason = SidecarAreaReasonClosed
	case status.State == SidecarStateLocked, status.State == SidecarStateUnenrolled, status.State == SidecarStateRevoked:
		closedReason = string(status.State)
	}
	if closedReason != "" {
		for _, area := range view.Areas {
			if area.State != SidecarAreaNotBuilt {
				area.State = SidecarAreaOff
				area.Reason = closedReason
			}
		}
	}
	return view
}

// An area of state and reason that no gate holds.
func newSidecarAreaView(area string, state string, reason string) *SidecarAreaView {
	return &SidecarAreaView{Area: area, State: state, Reason: reason, Gates: []string{}}
}

// The area that needs each of the compute components names: open once all have constructed, not_built where this
// build registers one of them not, off where one did not construct.
func (self *Sidecar) computeArea(area string, names ...string) *SidecarAreaView {
	components, ok := self.compute.Load().(*sidecarComputeComponents)
	if !ok {
		return newSidecarAreaView(area, SidecarAreaOff, SidecarAreaReasonComponentUnavailable)
	}
	for _, name := range names {
		if state, reason := components.areaGate(name); state != SidecarAreaOpen {
			return newSidecarAreaView(area, state, reason)
		}
	}
	return newSidecarAreaView(area, SidecarAreaOpen, "")
}

// The gate the component of name holds for an area, as sidecarComputeComponents.component would answer it: open where
// it constructed, not_built where no registration names it, and off where it did not construct or the components have
// closed.
func (self *sidecarComputeComponents) areaGate(name string) (string, string) {
	closed := func() bool {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		return self.closed
	}()
	for _, entry := range self.entries {
		if entry.registration.name != name {
			continue
		}
		switch {
		case closed:
			return SidecarAreaOff, SidecarAreaReasonClosed
		case entry.err != nil:
			return SidecarAreaOff, SidecarAreaReasonComponentUnavailable
		}
		return SidecarAreaOpen, ""
	}
	return SidecarAreaNotBuilt, SidecarAreaReasonNotRegistered
}

// Support's area: its component's gate, then its state view, which is open only while a person can write to support.
func (self *Sidecar) supportArea() *SidecarAreaView {
	area := self.computeArea(SidecarAreaSupport, supportComponentName)
	if area.State != SidecarAreaOpen {
		return area
	}
	client, err := self.Support()
	if err != nil {
		return newSidecarAreaView(SidecarAreaSupport, SidecarAreaOff, SidecarAreaReasonComponentUnavailable)
	}
	state, err := client.State()
	switch {
	case client.ctx.Err() != nil:
		return newSidecarAreaView(SidecarAreaSupport, SidecarAreaOff, SidecarAreaReasonClosed)
	case err != nil || state == nil:
		return newSidecarAreaView(SidecarAreaSupport, SidecarAreaOff, SidecarAreaReasonStatePending)
	case !state.Open:
		area := newSidecarAreaView(SidecarAreaSupport, SidecarAreaOff, string(state.Reason))
		if state.Reason == SupportStateReleaseOff {
			area.Gates = append(area.Gates, SidecarAreaGateSupportService)
		}
		return area
	}
	return area
}

// Burner's area: open while a host has added the mail component to this Sidecar's connect leg.
func (self *Sidecar) burnerArea() *SidecarAreaView {
	leg, ok := self.leg.(*sidecarConnectLeg)
	if !ok || !leg.listed(mailComponentName) {
		return newSidecarAreaView(SidecarAreaBurner, SidecarAreaOff, SidecarAreaReasonNotAttached)
	}
	return newSidecarAreaView(SidecarAreaBurner, SidecarAreaOpen, "")
}
