//go:build !ios_extension && !sidecar_http

// The calendar tools (DESIGN-COMPUTE §23.8, §23.9; R-MAILCAL-2, R-MAILCAL-5, R-MAILCAL-6, D-MAILCAL-6, IC-18, I-7, I-8,
// I-9; MAILCAL-M13-05 and MAILCAL-M14-01): CalendarTools is the Sidecar's calendar compute component. The local
// and enclave Harness profiles and the ordinary device's MCP (MAILCAL-M13-11) each use that core:
//
//	calendar_list    R: the linked calendars, then each event's model fields between the untrusted-data markers
//	                 (calendar_tool_list.go); its run tainted, write-ahead, before any calendar is read (Q-MAILCAL-6)
//	calendar_add     the writes (calendar_tool_write.go): W in an untainted run, recorded and held to
//	calendar_update  AgentWriteMaxCount an AgentWriteWindow per agent; kind 25 through the run's gate in a tainted
//	calendar_delete  run, and for any event with attendees before or after the write in any run (Q-MAILCAL-7)
//
// Every call is refused while the network's calendar route is off (§23.8's Policy row), and admitted once by the
// transport's rates. A link is read from the member's own secret repo at each call, its secret held for that call
// alone and cleared after; no result, record, approval, error or log names a link's address, user name or secret
// (IC-18): results and cards name a link by its label and provider host.
//
// What a run read for an event's source is MAILCAL-M13-08's (HarnessMailRunReads): until it lands every source is
// refused as invalid_source. §22.5's listed-URL rule is FETCH's: until a run's list is given, every URL in a tainted
// run's text is flagged. The tainted flag is the caller's: a Harness run's own taint, and for MCP every session
// (Q-CONN-14, MAILCAL-M13-11). A link reached through a connection (google, microsoft) waits on its service's
// disclosure, connect:<service> (§25.12), which the caller's check holds every call to before the link is opened: a
// Harness run's asks the attached person as the connection's own tools do (calendarHarnessDisclosed), MCP's answers
// disclosure_required, since MCP never prompts (§15.2), and a caller with no check is refused such a link. Where the
// connection is not yet usable on this device, a Harness run raises the connect request and any other caller gets
// connect_on_device (calendar_oauth_link.go). A
// caller that answers at once, as MCP does, gets an outward write's batch back pending with its request's id while the
// person decides, and the same call again spends the decision (DESIGN §16.6). Safe for concurrent use.

package sidecar

import (
	"context"
	"errors"
	"fmt"
	"sync"
	"time"
)

// The four tools' names (§23.8).
const (
	CalendarToolList   = "calendar_list"
	CalendarToolAdd    = "calendar_add"
	CalendarToolUpdate = "calendar_update"
	CalendarToolDelete = "calendar_delete"
)

// The name the tools' core registers its compute component under.
const calendarToolsComponentName = "calendar-tools"

var (
	// The network's policy turns the calendar tools off (§23.8's Policy row).
	ErrCalendarToolsOff = errors.New("calendar: the network's policy turns the calendar tools off")
	// Arguments that do not hold to the tool's schema; the text names none of them.
	ErrCalendarToolArgs = errors.New("calendar: the arguments do not hold to the tool's schema")
	// A tool reached outside a run, which no taint or approval could follow.
	errCalendarToolNoRun = errors.New("calendar: the tool runs only in a run")
	// An outward write with no gate to file it through.
	errCalendarToolNoGate = errors.New("calendar: an outward write has no approval to wait on here")
	// A link reached through a connection, where the caller reads no disclosure.
	errCalendarToolNoDisclosure = errors.New("calendar: a link reached through a connection waits on its service's disclosure, which nothing here reads")
	// A link through a connection whose model rule marks its reads, where nothing can mark the caller's run.
	errCalendarToolNoMark = errors.New("calendar: a read of this connection's calendar marks its run limited_use, which nothing here can mark")
)

// The member's links as the tools read them: CalendarLinkStore, or a test's.
type CalendarToolLinks interface {
	List(ctx context.Context) ([]*CalendarLinkEntry, error)
	Open(ctx context.Context, repoId Id) (*CalendarLinkOpened, error)
}

// One message a run read, as an event's source names it (MAILCAL-M13-08's HarnessMailRunReads): what the card shows
// of it and the text an event's title and location are checked against.
type CalendarSourceMessage struct {
	Sender  string
	Subject string
	Snippet string
	Text    string
}

// The messages a run read (MAILCAL-M13-08): nil, until it lands, refuses every source.
type CalendarMailRunReads interface {
	// The message runId read under messageId, as mail_list names it; false where the run read none of that id.
	RunRead(ctx context.Context, runId Id, messageId string) (*CalendarSourceMessage, bool, error)
}

// What the core is built on, each read at use.
type CalendarToolsArgs struct {
	// Nil takes DefaultCalendarSettings.
	Settings *CalendarSettings
	// The member's links. Required.
	Links func() (CalendarToolLinks, error)
	// The transport every call leaves through. Required.
	Transport func() (*CalendarTransport, error)
	// The network's calendar route, as CalendarTransportArgs.Policy has it; an error refuses the call. Required.
	Policy func(ctx context.Context) (*ComputeRoutePolicy, error)
	// Nil refuses every source.
	MailReads CalendarMailRunReads
	// Nil flags every URL a tainted run's text carries.
	RunUrls CalendarRunUrls
	// The daemon's credentials, for field 70's secret rule; nil holds the rule.
	Secrets func() (SafetySecretMatcher, error)
	// Nil reads the defaults.
	Safety *SafetySettings
	// Nil reads real time.
	Clock Clock
	// The calendar component, kind 25's effect and the person's pending answers (calendar_component.go); nil, or one
	// that answers an error, leaves every outward write refused at its effect, nothing written.
	Component func() (*CalendarComponent, error)
	// Where the person's yes to a session's first change is looked for, on a service that asks for one
	// (calendar_session_yes.go). Nil, or an error, has every change there ask for itself.
	SessionYeses func() (*CalendarSessionYeses, error)
	// The network's time zone, whose hour stands beside an event's own; nil shows the event's alone.
	TimeZone func() *TimeZone
}

// See the file header.
type CalendarTools struct {
	settings  *CalendarSettings
	links     func() (CalendarToolLinks, error)
	transport func() (*CalendarTransport, error)
	policy    func(ctx context.Context) (*ComputeRoutePolicy, error)
	mailReads CalendarMailRunReads
	runUrls   CalendarRunUrls
	secrets   func() (SafetySecretMatcher, error)
	safety    *SafetySettings
	clock     Clock
	component func() (*CalendarComponent, error)
	// CalendarToolsArgs.SessionYeses
	sessionYeses func() (*CalendarSessionYeses, error)
	timeZone     func() *TimeZone

	stateLock sync.Mutex
	// each agent's W writes within AgentWriteWindow, oldest first, one per event written
	agentIdWrites map[Id][]time.Time
}

// The core over args.
func NewCalendarTools(args *CalendarToolsArgs) (*CalendarTools, error) {
	if args == nil || args.Links == nil || args.Transport == nil || args.Policy == nil {
		return nil, errors.New("calendar tools: links, a transport and a policy")
	}
	settings := args.Settings
	if settings == nil {
		settings = DefaultCalendarSettings()
	}
	secrets := args.Secrets
	if secrets == nil {
		secrets = func() (SafetySecretMatcher, error) { return nil, errors.New("calendar tools: no credentials to match") }
	}
	return &CalendarTools{
		settings:      settings,
		links:         args.Links,
		transport:     args.Transport,
		policy:        args.Policy,
		mailReads:     args.MailReads,
		runUrls:       args.RunUrls,
		secrets:       secrets,
		safety:        args.Safety,
		clock:         clockOrReal(args.Clock),
		component:     args.Component,
		sessionYeses:  args.SessionYeses,
		timeZone:      args.TimeZone,
		agentIdWrites: map[Id][]time.Time{},
	}, nil
}

// One call as the core sees it: who makes it, its run's taint, and the run's gate.
type CalendarToolEnv struct {
	// A lost tool context must not drop a native run's scheduled restriction.
	scheduled bool
	readback  *harnessReadback
	// A typed reader named the calendar, outside this run's general taint.
	readerValues func(...string) bool
	// Whether the run reads tainted by now, for a call that waited; nil where Tainted stands.
	taintedNow func() bool
	AgentId    Id
	RunId      Id
	// The tool call's id, which keys an addition's UIDs (CalendarWriteKey).
	ToolCallId string
	// Whether the run reads tainted now: a Harness run's own; for MCP, every session (Q-CONN-14).
	Tainted bool
	// Taints the run, write-ahead: fsynced before it returns. Required.
	Taint func(ctx context.Context) error
	// Files an outward action and answers its outcome: the run's HarnessRun.Authorize, which waits on the person, or
	// MCP's, which answers *ApprovalPendingError at once while the person decides. Nil refuses an outward write.
	Authorize func(ctx context.Context, request *HarnessAuthorizeRequest) (*SidecarOutcome, error)
	// Holds the call to a disclosure, connect:<service> (CalendarLinkDisclosureId), before a link reached through a
	// connection is opened: nil where the use is covered, else the refusal the caller answers (MCP's
	// DisclosureRequiredError). Nil refuses every such link.
	Disclosure func(ctx context.Context, id string) error
	// Gives the run the limited_use mark, fsynced, before a call through a connection whose definition's model rule is
	// not any returns anything of its provider (§25.10, §25.13's Models row; MarkServiceRead's rule). Nil refuses every
	// such link.
	MarkRead func(ctx context.Context) error
	// Raises a ui_request in the caller's run, which a person attached to it answers: a link's connection not yet
	// usable on this device asks for Use on this device (§25.13's On each device row, ConnectionTokenArgs.Ask). Nil,
	// where no person can answer, answers connect_on_device at once.
	Ask func(ctx context.Context, request *HarnessUiRequest) (*HarnessUiResponse, error)
}

// A call through a connection held to its definition's model rule (CalendarToolEnv.MarkRead): the run marked first,
// where the rule is not any; refused where nothing can mark it.
func calendarToolMarked(ctx context.Context, env *CalendarToolEnv, call *calendarToolCall) error {
	if call.definition == nil || call.definition.ModelRule == ServiceModelAny {
		return nil
	}
	if env.MarkRead == nil {
		return calendarRefusal(CalendarCodeUnreachable, errCalendarToolNoMark)
	}
	return env.MarkRead(ctx)
}

// The disclosure a link's calls wait on (§25.12): connect:<service> for a link reached through a connection; "" for
// caldav and ics, whose providers no disclosure names.
func CalendarLinkDisclosureId(link *CalendarLink) string {
	if link == nil || !link.Form.Oauth() {
		return ""
	}
	return ComputeDisclosureId{Family: ComputeDisclosureFamilyConnect, Slug: string(link.Form)}.String()
}

// Holds a call to the disclosures of the links it reaches, before any of them is opened.
func calendarToolDisclosed(ctx context.Context, env *CalendarToolEnv, entries ...*CalendarLinkEntry) error {
	for _, entry := range entries {
		id := CalendarLinkDisclosureId(entry.Link)
		if id == "" {
			continue
		}
		if env.Disclosure == nil {
			return errCalendarToolNoDisclosure
		}
		if err := env.Disclosure(ctx, id); err != nil {
			return err
		}
	}
	return nil
}

// Whether the network's calendar route is on, refused otherwise.
func (self *CalendarTools) enabled(ctx context.Context) error {
	policy, err := self.policy(ctx)
	if err != nil {
		return calendarRefusal(CalendarCodeUnreachable, err)
	}
	if policy == nil || !policy.Enabled {
		return ErrCalendarToolsOff
	}
	return nil
}

// The links a call reads: each label's newest, sorted by label, and the default.
func (self *CalendarTools) entries(ctx context.Context) ([]*CalendarLinkEntry, *CalendarLinkEntry, CalendarToolLinks, error) {
	links, err := self.links()
	if err != nil {
		return nil, nil, nil, calendarRefusal(CalendarCodeNoLink, err)
	}
	all, err := links.List(ctx)
	if err != nil {
		return nil, nil, nil, calendarRefusal(CalendarCodeNoLink, err)
	}
	entries := []*CalendarLinkEntry{}
	for _, entry := range all {
		if CalendarLinkByLabel(all, entry.Link.Label) == entry {
			entries = append(entries, entry)
		}
	}
	return entries, CalendarLinkDefault(all), links, nil
}

// One link opened for a call: its record and secret, its path and its client; close clears the secret and ends the
// path.
type calendarToolCall struct {
	entry  *CalendarLinkEntry
	opened *CalendarLinkOpened
	http   *CalendarHttp
	client CalendarClient
	// an OAuth form's: ends its connection's session and clears its token
	release func()
	// an OAuth form's: its connection's definition, whose model rule a read is held to; the connection's issuer and
	// subject, which the link's target binds; and the API host it reaches, which an action names as its host
	definition *ServiceDefinition
	account    *CalendarConnectionAccount
	host       string
}

// Ends the call's path and clears the link's secret, or the connection's token.
func (self *calendarToolCall) close() {
	if self.http != nil {
		self.http.Close()
	}
	if self.release != nil {
		self.release()
	}
	if self.opened != nil {
		self.opened.Clear()
	}
}

// entry opened for one call through transport: a google or microsoft link through its connection
// (calendar_oauth_link.go), ask raising the connect request where it is not usable here, every other form through the
// calendar's own egress.
func calendarToolOpen(ctx context.Context, links CalendarToolLinks, transport *CalendarTransport, entry *CalendarLinkEntry, ask func(ctx context.Context, request *HarnessUiRequest) (*HarnessUiResponse, error)) (*calendarToolCall, error) {
	opened, err := links.Open(ctx, entry.RepoId)
	if errors.Is(err, ErrDeviceSealNoEntry) || errors.Is(err, ErrDeviceSealRefused) || errors.Is(err, ErrDeviceSealPlatform) {
		// not sealed to this device yet, or never, as on ur.io's page (QD-2038): the link stands, which "no_link" would have
		// the person add again
		return nil, calendarRefusal(CalendarCodeLinkNotHere, err)
	}
	if err != nil {
		return nil, calendarRefusal(CalendarCodeNoLink, err)
	}
	call := &calendarToolCall{entry: entry, opened: opened}
	if opened.Link != nil && opened.Link.Form.Oauth() {
		oauth, err := transport.openOauth(ctx, opened, ask)
		if err != nil {
			call.close()
			return nil, err
		}
		call.client, call.release, call.definition, call.account, call.host = oauth.client, oauth.release, oauth.definition, oauth.account, oauth.host
		return call, nil
	}
	call.http, err = transport.Open(ctx, opened)
	if err != nil {
		call.close()
		return nil, err
	}
	call.client, err = NewCalendarClient(call.http, opened)
	if err != nil {
		call.close()
		return nil, err
	}
	return call, nil
}

// Takes count writes from the agent's hourly allowance (§23.8's Limits), or refuses rate_limited with when one frees.
func (self *CalendarTools) takeWrites(agentId Id, count int) error {
	now := self.clock.Now()
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	writes := self.agentIdWrites[agentId]
	cut := 0
	for cut < len(writes) && !now.Before(writes[cut].Add(self.settings.AgentWriteWindow)) {
		cut += 1
	}
	writes = writes[cut:]
	if max(0, self.settings.AgentWriteMaxCount) < len(writes)+count {
		retry := self.settings.AgentWriteWindow
		if 0 < len(writes) {
			retry = writes[0].Add(self.settings.AgentWriteWindow).Sub(now)
		}
		self.agentIdWrites[agentId] = writes
		return &CalendarError{Code: CalendarCodeRateLimited, RetryAfter: retry}
	}
	for range count {
		writes = append(writes, now)
	}
	self.agentIdWrites[agentId] = writes
	return nil
}

// Registers the core, which every Sidecar on a compute leg then constructs, and the four Harness tools.
func init() {
	registerComputeComponent(calendarToolsComponentName, newSidecarCalendarTools, nil)
	RegisterHarnessTool(CalendarEnclaveTools(&HarnessToolSpec{Name: CalendarToolList, Profiles: []HarnessProfile{HarnessProfileLocal}, BuiltIn: true, New: newCalendarListHarnessTool}))
	RegisterHarnessTool(CalendarEnclaveTools(&HarnessToolSpec{Name: CalendarToolAdd, Profiles: []HarnessProfile{HarnessProfileLocal}, BuiltIn: true, New: newCalendarAddHarnessTool}))
	RegisterHarnessTool(CalendarEnclaveTools(&HarnessToolSpec{Name: CalendarToolUpdate, Profiles: []HarnessProfile{HarnessProfileLocal}, BuiltIn: true, New: newCalendarUpdateHarnessTool}))
	RegisterHarnessTool(CalendarEnclaveTools(&HarnessToolSpec{Name: CalendarToolDelete, Profiles: []HarnessProfile{HarnessProfileLocal}, BuiltIn: true, New: newCalendarDeleteHarnessTool}))
}

// The core over sidecar's link store, transport, policy, credentials and settings, each read at use.
func newSidecarCalendarTools(sidecar *Sidecar) (*CalendarTools, error) {
	var settings *CalendarSettings
	var safety *SafetySettings
	if sidecar.settings != nil {
		settings = sidecar.settings.Calendar
		safety = sidecar.settings.Safety
	}
	return NewCalendarTools(&CalendarToolsArgs{
		Settings: settings,
		Links: func() (CalendarToolLinks, error) {
			return sidecar.CalendarLinkStore()
		},
		Transport: sidecar.CalendarTransport,
		Policy:    sidecar.settledCalendarRoute,
		Secrets: func() (SafetySecretMatcher, error) {
			return sidecar.SecretMatcher()
		},
		Safety:    safety,
		Clock:     sidecar.clock,
		Component: sidecar.CalendarComponent,
		SessionYeses: func() (*CalendarSessionYeses, error) {
			gate, err := sidecar.ApprovalGate()
			if err != nil {
				return nil, err
			}
			runs, err := sidecar.Runs()
			if err != nil {
				return nil, err
			}
			return &CalendarSessionYeses{Inbox: gate.Inbox(), Runs: runs}, nil
		},
		TimeZone:  sidecar.TimeZone,
		MailReads: &calendarSidecarMailReads{sidecar: sidecar},
	})
}

// This Sidecar's calendar tools' core (§23.8), or an error wrapping ErrComputeComponentUnavailable that says why there
// is none.
func (self *Sidecar) CalendarTools() (*CalendarTools, error) {
	return sidecarComputeComponent[CalendarTools](self, calendarToolsComponentName)
}

// One of the four tools as the Harness runs it, over its Sidecar's core.
type calendarHarnessTool struct {
	name        string
	description string
	schema      []byte
	tier        string
	core        func() (*CalendarTools, error)
	hosted      *Sidecar
	// The Sidecar's disclosure check, which a link reached through a connection waits on.
	disclosures func() (calendarDisclosureChecker, error)

	proposalHarness *Harness
	proposalSidecar *Sidecar
}

// The Sidecar harness runs on, and its disclosure check; off on a Harness no Sidecar hosts.
func calendarHarnessCore(harness *Harness) (*Sidecar, func() (calendarDisclosureChecker, error), error) {
	sidecar, err := harnessMailCalendarSidecar(harness)
	if err != nil {
		return nil, nil, err
	}
	disclosures := func() (calendarDisclosureChecker, error) {
		check, err := sidecar.ComputeDisclosureCheck()
		if err != nil {
			return nil, err
		}
		if check == nil {
			return nil, errCalendarToolNoDisclosure
		}
		return check, nil
	}
	return sidecar, disclosures, nil
}

// What a disclosure check answers for one id (ComputeDisclosureCheck.Check).
type calendarDisclosureChecker interface {
	Check(ctx context.Context, id string) (*ComputeDisclosureVerdict, error)
}

// A Harness run's call held to disclosure id, as a connection's own tools hold theirs (§25.12, §25.13's On each device
// row; ServiceComponent.disclosed): acknowledged at its current version, the call goes on; else the person attached to
// the run is asked through ask, and their acknowledgment must have landed, "Not now" failing the call; with no one to
// ask, it goes on under the previous version's grace, and past it, or with none, answers disclosure_required with
// nothing sent. A Sidecar with no check, or one that cannot read, refuses.
func calendarHarnessDisclosed(ctx context.Context, checkOf func() (calendarDisclosureChecker, error), id string, ask func(ctx context.Context, request *HarnessUiRequest) (*HarnessUiResponse, error)) error {
	if checkOf == nil {
		return errCalendarToolNoDisclosure
	}
	check, err := checkOf()
	if err != nil {
		return fmt.Errorf("%w: %w", errCalendarToolNoDisclosure, err)
	}
	unread := func(err error) error {
		return &DisclosureRequiredError{Id: id, cause: err}
	}
	verdict, err := check.Check(ctx, id)
	if err != nil {
		return unread(err)
	}
	if !verdict.Asks || verdict.Version <= verdict.Acknowledged {
		return nil
	}
	if ask != nil && verdict.Scope == ComputeDisclosureScopePerson {
		_, askErr := ask(ctx, &HarnessUiRequest{
			Method:            HarnessUiDisclosure,
			DisclosureId:      verdict.Id,
			DisclosureVersion: verdict.Version,
		})
		if ctx.Err() != nil {
			return ctx.Err()
		}
		declined := &InferError{}
		switch {
		case askErr == nil:
			// the answer's word is not taken: the acknowledgment must have landed
			verdict, err = check.Check(ctx, id)
			if err != nil {
				return unread(err)
			}
			if verdict.Version <= verdict.Acknowledged {
				return nil
			}
			return verdict.Required("")
		case errors.As(askErr, &declined) && declined.Reason == InferDisclosureReasonDeclined:
			return fmt.Errorf("%w: %w", verdict.Required(""), askErr)
		}
		// no one could be asked after all: as for any other caller
	}
	if verdict.Covered {
		return nil
	}
	return verdict.Required("")
}

// calendar_list for harness.
func newCalendarListHarnessTool(harness *Harness) (HarnessTool, error) {
	hosted, disclosures, err := calendarHarnessCore(harness)
	if err != nil {
		return nil, err
	}
	return &calendarHarnessTool{name: CalendarToolList, description: calendarListDescription, schema: calendarListSchema,
		tier: HarnessToolTierRead, core: hosted.CalendarTools, hosted: hosted, disclosures: disclosures}, nil
}

// calendar_add for harness.
func newCalendarAddHarnessTool(harness *Harness) (HarnessTool, error) {
	hosted, disclosures, err := calendarHarnessCore(harness)
	if err != nil {
		return nil, err
	}
	return &calendarHarnessTool{name: CalendarToolAdd, description: calendarAddDescription, schema: calendarAddSchema,
		tier: HarnessToolTierWrite, core: hosted.CalendarTools, hosted: hosted, disclosures: disclosures,
		proposalHarness: harness, proposalSidecar: hosted}, nil
}

// calendar_update for harness.
func newCalendarUpdateHarnessTool(harness *Harness) (HarnessTool, error) {
	hosted, disclosures, err := calendarHarnessCore(harness)
	if err != nil {
		return nil, err
	}
	return &calendarHarnessTool{name: CalendarToolUpdate, description: calendarUpdateDescription, schema: calendarUpdateSchema,
		tier: HarnessToolTierWrite, core: hosted.CalendarTools, hosted: hosted, disclosures: disclosures}, nil
}

// calendar_delete for harness.
func newCalendarDeleteHarnessTool(harness *Harness) (HarnessTool, error) {
	hosted, disclosures, err := calendarHarnessCore(harness)
	if err != nil {
		return nil, err
	}
	return &calendarHarnessTool{name: CalendarToolDelete, description: calendarDeleteDescription, schema: calendarDeleteSchema,
		tier: HarnessToolTierWrite, core: hosted.CalendarTools, hosted: hosted, disclosures: disclosures}, nil
}

// See HarnessTool.
func (self *calendarHarnessTool) Name() string {
	return self.name
}

// See HarnessTool.
func (self *calendarHarnessTool) Description() string {
	return self.description
}

// See HarnessTool.
func (self *calendarHarnessTool) Schema() []byte {
	return self.schema
}

// See HarnessTool: the writes run in order.
func (self *calendarHarnessTool) Mode() string {
	if self.tier == HarnessToolTierRead {
		return HarnessToolParallel
	}
	return HarnessToolSequential
}

// See HarnessTool: calendar_list R; the writes W, each filing kind 25 through the run's gate where §23.9 makes it
// outward, before anything is written, so a call whose events all answer exists or a refusal names no action.
func (self *calendarHarnessTool) Tier() string {
	return self.tier
}

// See HarnessTool.
func (self *calendarHarnessTool) Execute(ctx context.Context, callId string, args []byte, update func(*HarnessToolUpdate)) (*HarnessToolResult, error) {
	call, ok := HarnessCallFromContext(ctx)
	if !ok || call.Run() == nil {
		return nil, errCalendarToolNoRun
	}
	if err := harnessMailCalendarUse(ctx, call, self.hosted); err != nil {
		if (call.Profile() == HarnessProfileEnclave || errors.Is(err, errHarnessMailCalendarEnclaveProfile)) &&
			self.hosted != nil && self.hosted.settings != nil {
			SupportLogOrNone(self.hosted.settings.SupportLog).Event(SupportLogCodeCalendarEnclaveAccessRefused)
		}
		return nil, err
	}
	core, err := self.core()
	if err != nil {
		return nil, err
	}
	run := call.Run()
	env := &CalendarToolEnv{
		scheduled:  run.scheduleRestricted,
		readback:   &call.readback,
		AgentId:    call.AgentId(),
		RunId:      run.Id(),
		ToolCallId: call.ToolCallId(),
		Tainted:    run.Tainted(), readerValues: run.readerValues, taintedNow: run.Tainted,
		Taint: func(ctx context.Context) error {
			return run.Taint(ctx, RunTaintUntrustedData)
		},
		Authorize: run.Authorize,
		// a link reached through a connection waits on its service's disclosure, the attached person asked
		Disclosure: func(ctx context.Context, id string) error {
			return calendarHarnessDisclosed(ctx, self.disclosures, id, call.Ask)
		},
		MarkRead: func(ctx context.Context) error {
			return run.Mark(ctx, HarnessMarkLimitedUse)
		},
		Ask: call.Ask,
	}
	if self.name == CalendarToolList {
		return core.List(ctx, env, args)
	}
	return core.Write(ctx, env, self.name, args)
}
