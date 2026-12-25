//go:build !ios_extension && !sidecar_http

// The service component (DESIGN-COMPUTE §25.8, §25.9, §25.10; R-CONN-5, R-CONN-7, R-CONN-8, D-CONN-5, D-CONN-6, IC-20,
// I-7, I-9; Q-CONN-14 as QD-1268 answers it; CONN-M13-08): the core connections_list and service_call run over, in the
// Harness (oauth_tools.go) and over MCP (CONN-M13-10), a compute component of every Sidecar on a compute leg, which holds
// service_call's rates and kind 26's kept uses and registers kind 26's Lookup on the Sidecar's gate for its life.
//
// A call in order, everything before the token reading this device alone and sending nothing:
//
//	judged      the arguments, the policy, the connection and its state, its definition, the host, the path, the rules
//	            and the feature (oauth_service_call.go)
//	admitted    the body's cap (RequestBodyMaxByteCount, TaintedRequestBodyMaxByteCount in a tainted run and for a call
//	            that waits for approval); a tainted run's read whose path, query or body holds what the record's
//	            redaction patterns or the daemon's credentials match is secret_in_request; and the rates below
//	disclosed   connect:<service> at its current version, a person attached to the run asked, any other caller going on
//	            through a new version's grace and then refused, nothing sent (§25.12)
//	marked      the run takes the private mark (§7.8), whatever the call; a read under a limited_use definition gives it
//	            that mark too, and every read taints it, each fsynced into the run's file before the request leaves
//	token       the connection's, refreshed or asked for (ConnectionClient), and the call judged again under what it was
//	            minted for
//	sent        a read R, its result untrusted and masked; a write or send of an untainted Harness run W, its result its
//	            status, ETag, id and etag alone (CO-40); in a tainted run, and of any run an MCP session holds, kind 26
//	            (oauth_action.go), decided before anything leaves
//
// rates  AgentCallMaxCount an AgentCallWindow per agent, DeviceCallMaxCount a DeviceCallWindow on this device,
//        RunCallMaxCount a run and TaintedRunReadMaxCount reads a tainted run, counted in this process as a request is
//        about to leave: a restart counts anew, as fetch's and the calendar's do. The counts of the last
//        CallRunKeptMaxCount runs are kept
//
// The taint and the marks are the caller's to write (ServiceToolEnv): a Harness run's own, and MCP's run as its session
// taints it, MCP counting as tainted for every write and send whatever that run read (CountsTainted). A caller that
// gives no way to taint or mark is refused, so nothing a service answered reaches a run whose file does not say so.
//
// Safe for concurrent use: stateLock guards the rates, never across I/O.

package sidecar

import (
	"context"
	"errors"
	"slices"
	"sync"
	"time"
)

// The name the component registers under.
const serviceComponentName = "service"

var (
	// A tool reached outside a run, which no taint, mark or approval could follow.
	errServiceToolNoRun = errors.New("service: the tool runs only in a run")
	// An outward call with no gate to file it through.
	errServiceToolNoGate = errors.New("service: an outward call has no approval to wait on here")
)

// What the component is built on, each read at use.
type ServiceComponentArgs struct {
	// Only a local secure host may collect input. Nil refuses a stand-in.
	HumanInput *HumanInput
	// Nil takes DefaultOauthSettings.
	Settings *OauthSettings
	// The member's connections and the tokens they call with. Required.
	Store  func() (*ConnectionStore, error)
	Client func() (*ConnectionClient, error)
	// The network's compute policy; an error, or none, refuses every call. Required.
	Policy func() (*ComputePolicyView, error)
	// Whether the policy is of an older head than the one this device has applied, whose own is on its way. Nil is never.
	PolicyInstalling func() bool
	// connect:<service>'s check; nil refuses every call.
	Disclosures *ConnectDisclosureCheck
	// The services a connection may be made to, for connections_list; nil lists none.
	Definitions func() (ServiceDefinitionSource, error)
	// The daemon's credentials, which an answer is masked by and a tainted run's request checked against: an error
	// refuses every call before it leaves. Required.
	Secrets func() (*SecretMatcher, error)
	// Nil takes DefaultSecretMatchSettings.
	SecretMatch *SecretMatchSettings
	// Kind 26's kept uses. Required.
	Entries ServiceEffectEntries
	// Nil reads the defaults.
	Safety *SafetySettings
	// Nil reads real time.
	Clock Clock
	// Nil logs nothing.
	Log Logger
}

// See the file header.
type ServiceComponent struct {
	humanInput    *HumanInput
	humanProvider func() *HumanInput
	settings      *OauthSettings
	store         func() (*ConnectionStore, error)
	client        func() (*ConnectionClient, error)
	policy        func() (*ComputePolicyView, error)
	// See ServiceComponentArgs.PolicyInstalling.
	policyInstalling func() bool
	disclosures      *ConnectDisclosureCheck
	definitions      func() (ServiceDefinitionSource, error)
	secrets          func() (*SecretMatcher, error)
	secretMatch      *SecretMatchSettings
	entries          ServiceEffectEntries
	safety           *SafetySettings
	clock            Clock
	log              Logger
	rates            *serviceRates
	// connection_request's cards waiting for the person and each run's requests (oauth_request.go)
	requests *connectionRequests
	// removes kind 26's Lookup from the Sidecar's gate; nil for none
	unregisterLookup func()
	// what a call with a stand-in answers where this device cannot ask the person; nil for the plain refusal
	humanRefusal func(context.Context) error
}

// The component over args.
func NewServiceComponent(args *ServiceComponentArgs) (*ServiceComponent, error) {
	if args == nil || args.Store == nil || args.Client == nil || args.Policy == nil || args.Secrets == nil || args.Entries == nil {
		return nil, errors.New("service component: connections, a token client, a policy, the daemon's credentials and kept uses")
	}
	settings := args.Settings
	if settings == nil {
		settings = DefaultOauthSettings()
	}
	secretMatch := args.SecretMatch
	if secretMatch == nil {
		secretMatch = DefaultSecretMatchSettings()
	}
	definitions := args.Definitions
	if definitions == nil {
		definitions = func() (ServiceDefinitionSource, error) { return nil, nil }
	}
	log := args.Log
	if log == nil {
		log = NewNoopLogger()
	}
	clock := clockOrReal(args.Clock)
	return &ServiceComponent{
		humanInput:       args.HumanInput,
		settings:         settings,
		store:            args.Store,
		client:           args.Client,
		policy:           args.Policy,
		policyInstalling: args.PolicyInstalling,
		disclosures:      args.Disclosures,
		definitions:      definitions,
		secrets:          args.Secrets,
		secretMatch:      secretMatch,
		entries:          args.Entries,
		safety:           args.Safety,
		clock:            clock,
		log:              log,
		rates:            newServiceRates(settings, clock),
		requests:         newConnectionRequests(settings, clock),
	}, nil
}

// One call as the component sees it: who makes it, its run's taint and marks, the run's gate, and the person where one
// can answer.
type ServiceToolEnv struct {
	// Only the daemon's native call supplies this. Its MarkPrivate
	// callback holds the per-run crossing check before any private read.
	crossing *HarnessCall
	// A lost tool context must not drop a native run's scheduled restriction.
	scheduled bool
	// A native run owns the broker whose grants it clears at the end.
	bindHumanInput func(*HumanInput)
	readback       *harnessReadback
	verifyOnly     *ServiceCall
	readerTarget   func(*ServiceCall) bool
	AgentId        Id
	RunId          Id
	// Whether the run reads tainted now. Required.
	Tainted func() bool
	// The run's taint reasons, field 48's; nil for none read.
	TaintReasons func() []RunTaintReason
	// A session whose harness's own reads the daemon does not see, MCP's: its writes and sends are a tainted run's
	// whatever its run read (Q-CONN-14).
	CountsTainted bool
	// Taints the run, write-ahead: fsynced before it returns. Required.
	Taint func(ctx context.Context) error
	// Gives the run the private mark, write-ahead (§7.8). Required.
	MarkPrivate func(ctx context.Context) error
	// Gives the run the mark a read under definition gives, write-ahead (MarkServiceRead), or refuses the read
	// service_model where the session's model may not read it (MCP's). Required.
	MarkRead func(ctx context.Context, definition *ServiceDefinition) error
	// Files an outward action and answers its outcome: the run's HarnessRun.Authorize, which waits on the person, or
	// MCP's, which answers *ApprovalPendingError at once while the person decides. Nil refuses an outward call.
	Authorize func(ctx context.Context, request *HarnessAuthorizeRequest) (*SidecarOutcome, error)
	// Raises a ui_request on a run a person is attached to (a disclosure, Use on this device); nil where none is.
	Ask func(ctx context.Context, request *HarnessUiRequest) (*HarnessUiResponse, error)
	// Shows the run's views an event, the connection card of a connection that ended (oauth_event.go); nil where the
	// caller has none, MCP's.
	Emit func(event *HarnessEvent) error
	// The call came from an enclave's agents' container, through its socket (§11.10): refused, since the container is the
	// run's that made it (§7.8; oauth_enclave.go). A run the socket tainted is refused alike, by its taint reason.
	Container bool
}

// Refuses an env that cannot follow what a call reads.
func (self *ServiceToolEnv) check() error {
	if self == nil || self.Tainted == nil || self.Taint == nil || self.MarkPrivate == nil || self.MarkRead == nil {
		return errServiceToolNoRun
	}
	if self.Container {
		return ErrConnectionPrivateContainer
	}
	if self.TaintReasons != nil && slices.Contains(self.TaintReasons(), connectionContainerTaint) &&
		(self.crossing == nil || self.crossing.Run() == nil || self.crossing.Run().crossingRole() == nil || self.crossing.Run().Id() != self.RunId || self.crossing.AgentId() != self.AgentId) {
		return ErrConnectionPrivateContainer
	}
	return nil
}

// Field 48's reasons: the run's, and where the session counts as tainted and the run has none, the session's.
func (self *ServiceToolEnv) taintReasons() []RunTaintReason {
	reasons := []RunTaintReason{}
	if self.TaintReasons != nil {
		reasons = append(reasons, self.TaintReasons()...)
	}
	if len(reasons) == 0 && self.CountsTainted {
		reasons = append(reasons, ServiceTaintSession)
	}
	return reasons
}

// A run's calls as the rates count them.
type serviceRunCalls struct {
	calls        int
	taintedReads int
}

// service_call's rates (see the file header). Safe for concurrent use.
type serviceRates struct {
	settings *OauthSettings
	clock    Clock

	stateLock sync.Mutex
	// each agent's calls within AgentCallWindow, oldest first
	agentIdTimes map[Id][]time.Time
	// this device's within DeviceCallWindow, oldest first
	deviceTimes []time.Time
	runIdCalls  map[Id]*serviceRunCalls
}

// Rates with nothing counted.
func newServiceRates(settings *OauthSettings, clock Clock) *serviceRates {
	return &serviceRates{settings: settings, clock: clock, agentIdTimes: map[Id][]time.Time{}, runIdCalls: map[Id]*serviceRunCalls{}}
}

// The times within window before now, oldest first.
func serviceTimesWithin(times []time.Time, window time.Duration, now time.Time) []time.Time {
	cut := 0
	for cut < len(times) && !now.Before(times[cut].Add(window)) {
		cut += 1
	}
	return times[cut:]
}

// One call as the rates counted it.
type serviceRateTaken struct {
	agentId     Id
	runId       Id
	at          time.Time
	taintedRead bool
}

// Takes back one call that never left: one that waits for the person's private input counts once, when it is made again
// with their answer (§25.8, §37.15). A call that left stays counted, whatever it answered.
func (self *serviceRates) giveBack(taken *serviceRateTaken) {
	if taken == nil {
		return
	}
	without := func(times []time.Time) []time.Time {
		index := slices.IndexFunc(times, taken.at.Equal)
		if index < 0 {
			return times
		}
		return slices.Delete(slices.Clone(times), index, index+1)
	}
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.deviceTimes = without(self.deviceTimes)
	if times := without(self.agentIdTimes[taken.agentId]); 0 < len(times) {
		self.agentIdTimes[taken.agentId] = times
	} else {
		delete(self.agentIdTimes, taken.agentId)
	}
	if run := self.runIdCalls[taken.runId]; run != nil {
		run.calls = max(0, run.calls-1)
		if taken.taintedRead {
			run.taintedReads = max(0, run.taintedReads-1)
		}
	}
}

// rate_limited, with when to retry, where a call of agentId's runId, a tainted run's read or not, is past a rate; else
// takes one of each where take is set, and answers what it took.
func (self *serviceRates) take(agentId Id, runId Id, taintedRead bool, take bool) (*serviceRateTaken, error) {
	now := self.clock.Now()
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	// the agents with no call in their window go, so the map holds the active ones
	for id, times := range self.agentIdTimes {
		kept := serviceTimesWithin(times, self.settings.AgentCallWindow, now)
		if len(kept) == 0 {
			delete(self.agentIdTimes, id)
		} else {
			self.agentIdTimes[id] = kept
		}
	}
	self.deviceTimes = serviceTimesWithin(self.deviceTimes, self.settings.DeviceCallWindow, now)
	limited := func(reason string, retry time.Duration) error {
		return &ServiceToolError{Code: ServiceCodeRateLimited, Reason: reason, RetryAfter: retry,
			cause: serviceRefusal(ServiceCodeRateLimited, nil, "%s", reason)}
	}
	run := self.runIdCalls[runId]
	if run == nil {
		run = &serviceRunCalls{}
	}
	agentTimes := self.agentIdTimes[agentId]
	switch {
	case self.settings.RunCallMaxCount <= run.calls:
		return nil, limited("past the calls a run may make", 0)
	case taintedRead && self.settings.TaintedRunReadMaxCount <= run.taintedReads:
		return nil, limited("past the reads a run that has read untrusted content may make", 0)
	case self.settings.AgentCallMaxCount <= len(agentTimes):
		return nil, limited("past the calls an agent may make a window", agentTimes[0].Add(self.settings.AgentCallWindow).Sub(now))
	case self.settings.DeviceCallMaxCount <= len(self.deviceTimes):
		return nil, limited("past the calls this device may make a window", self.deviceTimes[0].Add(self.settings.DeviceCallWindow).Sub(now))
	}
	if !take {
		return nil, nil
	}
	if self.runIdCalls[runId] == nil {
		if self.settings.CallRunKeptMaxCount <= len(self.runIdCalls) {
			// a run beyond the kept ones: the least counted goes, which only a long-idle run is
			var leastId Id
			least := -1
			for id, calls := range self.runIdCalls {
				if least < 0 || calls.calls < least {
					leastId, least = id, calls.calls
				}
			}
			delete(self.runIdCalls, leastId)
		}
		self.runIdCalls[runId] = run
	}
	run.calls += 1
	if taintedRead {
		run.taintedReads += 1
	}
	self.agentIdTimes[agentId] = append(agentTimes, now)
	self.deviceTimes = append(self.deviceTimes, now)
	return &serviceRateTaken{agentId: agentId, runId: runId, at: now, taintedRead: taintedRead}, nil
}

// Registers the component, which every Sidecar on a compute leg then constructs; its close removes kind 26's Lookup.
func init() {
	registerComputeComponent(serviceComponentName, newSidecarServiceComponent, (*ServiceComponent).close)
}

// The component over sidecar's connections, policy, disclosures, credentials and state, each read at use, since they
// may construct after it.
func newSidecarServiceComponent(sidecar *Sidecar) (*ServiceComponent, error) {
	settings := sidecar.settings.Oauth
	if settings == nil {
		settings = DefaultOauthSettings()
	}
	component, err := NewServiceComponent(&ServiceComponentArgs{
		Settings:         settings,
		Store:            sidecar.ConnectionStore,
		Client:           sidecar.ConnectionClient,
		Policy:           sidecar.ComputePolicy,
		PolicyInstalling: sidecar.computePolicyInstalling,
		Disclosures: NewConnectDisclosureCheck(func() (ConnectDisclosureSource, error) {
			check, err := sidecar.ComputeDisclosureCheck()
			if err != nil {
				return nil, err
			}
			return newConnectEnclaveDisclosures(sidecar, check), nil
		}),
		Definitions: sidecar.ServiceDefinitions,
		Secrets:     sidecar.SecretMatcher,
		SecretMatch: sidecar.settings.Mcp.SecretMatch,
		Entries: newServiceEffectStore(func() (SidecarStore, error) {
			return sidecar.LocalStore().Directory(connectionNotesDirectory, connectionNotesClass)
		}, settings, sidecar.clock),
		Safety: sidecar.settings.Safety,
		Clock:  sidecar.clock,
		Log:    sidecar.log,
	})
	if err != nil {
		return nil, err
	}
	// The owner-bound repository is a compute component. Its lookup
	// cannot succeed until the Sidecar has published the entire set.
	component.humanProvider = sidecar.humanInputProvider
	component.humanRefusal = sidecar.humanInputRefusal
	component.unregisterLookup = sidecar.RegisterEffectLookup(SidecarActionServiceWrite, component.Lookup)
	return component, nil
}

// Removes kind 26's Lookup, as the Sidecar ends.
func (self *ServiceComponent) close() {
	if self.unregisterLookup != nil {
		self.unregisterLookup()
	}
}

// This Sidecar's service component (§25.9), or an error wrapping ErrComputeComponentUnavailable that says why there is
// none.
func (self *Sidecar) ServiceComponent() (*ServiceComponent, error) {
	return sidecarComputeComponent[ServiceComponent](self, serviceComponentName)
}

// Resolve only at call time, after enrollment and startup. A caller with
// a self-contained broker can also supply it directly at construction.
func (self *ServiceComponent) humanBroker() *HumanInput {
	if self.humanProvider != nil {
		return self.humanProvider()
	}
	return self.humanInput
}
