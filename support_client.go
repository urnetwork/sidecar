//go:build !ios_extension && !sidecar_http

// The support client (DESIGN-COMPUTE §28, D-SUP-1 to D-SUP-10): one per Sidecar, in the daemon or the app's sdk, which
// answers every surface of the support skill (the Harness's support_send, support_list and support_read, MCP's tools,
// `ur support` and the apps' Support()) and alone holds the feedback service's token and the outbox, so no agent holds
// either (I-7, R-CTX-9). An agent learns only an outcome.
//
// Send runs §28.6's checks in order, each failing only its call (§28.14):
//
//	release     the release's support switch (SupportSettings.ServiceEnabled)
//	network     the compute block's support: egress on, persons, auto_only or off; agents and logs
//	person      the person's support key, {"agents": true, "agent_logs": true}, written only by their own act
//	disclosure  support:urnetwork acknowledged at its current version, else disclosure_required, or no_host while the
//	            signed list holds neither the text nor the address
//	form        16 KiB of UTF-8, control characters dropped, hidden text refused; files at most 3 of 10 MiB, UTF-8
//	            text, PNG or JPEG
//	secrets     a match refuses an agent's message, secret_in_message, and warns on a person's
//	gate        W for a Harness run that has read nothing untrusted, carries no private mark and names no file; kind 27
//	            for every other agent's message (approval_compute_support.go), whose effect is the outbox's
//	limits      §28.14's: an agent's 5 an hour and 20 a day, this device's 50 a day across agents, the person's 10 and 50,
//	            and the outbox's 10 waiting per agent and 50 per device; one bundle a network every 5 minutes
//	automatic   an enumerated report under the person's grant, sidecar's own or an agent's, has its own (support_auto.go)
//	outbox      the body, its attachments and its client_ref kept in the device's state before the first post, then
//	            posted by the run loop, with the vault's kind-30 entry written as it leaves
//
// and answers at once: queued, or approval_pending with the request's id, never waiting for the service or the person.
// A message goes only to the host the newest verified policy names, over TLS (IC-24); nothing in it is sealed, since the
// support conversation is meant to be fully read by the platform (CO-46).
//
// The run loop posts what waits, after 1 minute and then twice as long each time up to an hour, for 7 days under one
// client_ref, then gives up, and reads the member's events by a cursor, each a kind-30 entry and a SupportUpdate to the
// listeners: enumerated fields only, which taint nothing (§28.9). A reply's text reaches a run only through Read, which
// taints the run first.
//
// Safe for concurrent use.

package sidecar

import (
	"bytes"
	"cmp"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"time"
	"unicode/utf8"

	"github.com/urnetwork/sidecar/protocol"
	"github.com/urnetwork/sidecar/protocol/bridge"
)

// What a support surface answers with the release's switch off, or the client gone.
var ErrSupportUnavailable = errors.New("support is not available in this release: reach support through the app's form")

// What a support surface answers when another step, a read of the network's log say, held a lock of the support store's
// scope through every try the settings give (ScopeAttemptCount), or when the enrollment, its store or its config changed
// during the call: nothing was done, and the next call says what holds. It is an ErrSupportUnavailable in words of its
// own, since that error's say that no later try helps.
var ErrSupportBusy error = supportBusyError{}

// The type of ErrSupportBusy, which is an ErrSupportUnavailable too.
type supportBusyError struct{}

// Says that the same call can go through later.
func (self supportBusyError) Error() string {
	return "this device's settings couldn't be checked just now, so nothing was done: try again"
}

// So that a caller which knows no busy support takes it for an unavailable one.
func (self supportBusyError) Unwrap() error {
	return ErrSupportUnavailable
}

// ErrSupportUnavailable or ErrSupportBusy with why, for this device's log alone: its words stay that error's, which the
// apps and ur show.
type supportUnavailableError struct {
	shown  error
	reason string
}

// The words that the apps and ur show, never the reason.
func (self *supportUnavailableError) Error() string {
	return self.shown.Error()
}

// The error whose words are shown.
func (self *supportUnavailableError) Unwrap() error {
	return self.shown
}

// Refuses as ErrSupportUnavailable for reason, a fixed text that names nothing of a message.
func supportUnavailable(reason string) error {
	return &supportUnavailableError{shown: ErrSupportUnavailable, reason: reason}
}

// Refuses as ErrSupportBusy, once the last try met a held lock too.
func supportBusy() error {
	return supportMoved("another step held the support store throughout")
}

// Refuses as ErrSupportBusy for reason, what changed since the call took its scope.
func supportMoved(reason string) error {
	return &supportUnavailableError{shown: ErrSupportBusy, reason: reason}
}

// The error of a step whose message stands in the outbox already, where a pass goes on with it: ErrSupportBusy leaves
// the message's way unknown, since "try again" would send it twice.
func supportStoredError(err error) error {
	if errors.Is(err, ErrSupportBusy) {
		return ErrSupportSendUncertain
	}
	return err
}

// What a log says of err, one that is ErrSupportUnavailable: its reason, else its own words.
func supportUnavailableReason(err error) string {
	var unavailable *supportUnavailableError
	if errors.As(err, &unavailable) {
		return unavailable.reason
	}
	return err.Error()
}

// A message's step from waiting to on its way has no known outcome, its approval's use or an ErrSupportBusy. It
// stands in the outbox, whose pass tries the step again, under the same approval where it has one, so it never goes twice.
var ErrSupportSendUncertain = errors.New("support: it isn't known yet whether the message is on its way: look in the outbox before you send it again")

// The scan that keeps secrets and what the person hides out of a message cannot run, on a redaction list that does not
// read, say: nothing was sent, and no confirmation stands in for it.
var ErrSupportUnchecked = errors.New("support: the secret scan cannot run")

// Where a message comes from, which decides its gate (§28.8).
type SupportSurface string

const (
	// The person: typed in an app, or ur support send confirmed on /dev/tty with no harness process among its ancestors.
	SupportSurfacePerson SupportSurface = "person"
	// A Harness run's support_send, local or in the member's enclave.
	SupportSurfaceHarness SupportSurface = "harness"
	// An MCP session's support_send, whose run counts as tainted (Q-SUP-8).
	SupportSurfaceMcp SupportSurface = "mcp"
	// ur support send from a harness's process, which counts as an MCP session's (Q-SUP-8).
	SupportSurfaceCliHarness SupportSurface = "cli_harness"
	// A call through an enclave's container socket, every one a tainted run's (§11.10).
	SupportSurfaceContainer SupportSurface = "container"
)

// What a Harness run is, as the Harness's run file and marks say (§7.8, DESIGN §16.6).
type SupportRun struct {
	RunId Id
	// The tool call's id, which a resumed run repeats, so the message's client_ref does too (§28.6).
	ToolCallId string
	Tainted    bool
	// The run file's taint reasons, field 48.
	TaintReasons []string
	// The run carries the private mark: it read the person's mail, calendars, connected accounts or vault files.
	Private bool
	// Whether the run's marks could be read at all; a run whose marks are unknown is taken as marked.
	MarksKnown bool
}

// Who sends: the person, or an agent by its registered name and where it runs.
type SupportSender struct {
	AgentName string
	AgentId   *Id
	Where     string
}

// One message to send.
type SupportSendArgs struct {
	Surface SupportSurface
	Sender  *SupportSender
	// A Harness run's; nil for every other surface.
	Run  *SupportRun
	Text string
	// The item it continues; empty opens one.
	Entry string
	// FB section 4's hint: bug, feature, question, praise, security, other, review, fix_check or empty.
	Kind string
	// kind review's rating, 1 to 5; 0 for any other kind (§51.24).
	Rating int
	// kind fix_check's answer, yes or no; empty for any other kind (§51.24).
	Worked string
	// Attach the support log's bundle.
	Logs  bool
	Files []*SupportFile
	// The person's files read from storage in pieces (AN-39, support_send_files.go), after Files in the message's
	// order, each beneath FileRoot, an absolute directory of the app's own storage that Send opens and closes
	// before it answers. Only a person's message takes them; an agent's files are read beneath its run's root
	// (support_files.go).
	FileRoot    string
	FileSources []*SupportFileSource
	// A person's message the scan warned on, which the person read and still sends (FB section 10.1).
	SecretConfirmed bool
}

// What Send answers, under the JSON names every other answer uses (AN-40).
type SupportSendResult struct {
	// queued, approval_pending or declined.
	Outcome    string `json:"outcome"`
	ClientRef  string `json:"client_ref"`
	ApprovalId *Id    `json:"approval_id,omitempty"`
	// The entry the message continues, or once the service has acknowledged it, the one it opened.
	Entry string `json:"entry,omitempty"`
	// The bundle's manifest, where the message carries one: what an agent learns of it (§28.7).
	Manifest *SupportLogManifest `json:"manifest,omitempty"`
}

// Send's outcomes.
const (
	SupportOutcomeQueued          = "queued"
	SupportOutcomeApprovalPending = "approval_pending"
	// the person refused the message, which the outbox no longer holds
	SupportOutcomeDeclined = "declined"
)

// The notice type of an item's one fix check, "did the fix work?", sent when support first marks it fixed (§51.24).
const SupportUpdateFixCheck = "fix_check"

// What is new of an item that agents wrote to support about, as every notice carries it: enumerated values only, never a
// reply's text, so taking one taints nothing (§28.9, D-SUP-6).
type SupportUpdate struct {
	Product string `json:"product"`
	Entry   string `json:"entry"`
	Seq     uint32 `json:"seq"`
	Type    string `json:"type"`
	Status  string `json:"status"`
	FixedIn string `json:"fixed_in"`
	Final   bool   `json:"final"`
	// The agents that sent messages on the item, by name, so a notice reaches each one's inbox.
	Agents []string `json:"agents,omitempty"`
	// The agent whose message was not sent, "" for the person's and for every other update: its own watch hears that,
	// which reaches no inbox.
	sender string
}

// Whether the update is of an item agentName sent on, or of its own message.
func (self *SupportUpdate) concerns(agentName string) bool {
	return agentName != "" && (self.sender == agentName || slices.Contains(self.Agents, agentName))
}

// The person's support key (§28.6): whether their agents may write to support, and whether those messages may carry the
// support log. Written only by the person's own act, never by MCP, a run or a server.
type SupportPersonKey struct {
	Agents    bool `json:"agents"`
	AgentLogs bool `json:"agent_logs"`
}

// A person's change of their support key: each switch they named, and nil for one they did not, which stays as the key's
// store holds it when the change is written, whatever this device last read.
type SupportPersonChange struct {
	Agents    *bool `json:"agents,omitempty"`
	AgentLogs *bool `json:"agent_logs,omitempty"`
}

// The change that sets both switches as key has them.
func supportPersonChangeOf(key *SupportPersonKey) *SupportPersonChange {
	return &SupportPersonChange{Agents: &key.Agents, AgentLogs: &key.AgentLogs}
}

// Whether the change names no switch.
func (self *SupportPersonChange) empty() bool {
	return self.Agents == nil && self.AgentLogs == nil
}

// Whether the change lets the agents do more.
func (self *SupportPersonChange) gives() bool {
	return self.Agents != nil && *self.Agents || self.AgentLogs != nil && *self.AgentLogs
}

// What the change lets the person's agents do.
func (self *SupportPersonChange) facts() []*ApprovalLine {
	return harnessSaveFact(func(facts *harnessSaveFacts) {
		if self.Agents != nil && *self.Agents {
			facts.part(HarnessSaveWordSupportAgents, "agents write to support").agent("")
		}
		if self.AgentLogs != nil && *self.AgentLogs {
			facts.part(HarnessSaveWordSupportLogs, "agents attach logs for support").agent("")
		}
	})
}

// key with the change made to it.
func (self *SupportPersonChange) applyTo(key SupportPersonKey) *SupportPersonKey {
	if self.Agents != nil {
		key.Agents = *self.Agents
	}
	if self.AgentLogs != nil {
		key.AgentLogs = *self.AgentLogs
	}
	return &key
}

// What a SupportClient is built on: the parts of its Sidecar it uses, which a test may fake.
type supportHost interface {
	supportAgentReaders(ctx context.Context, scope string, version uint32) (supportReaderPair, error)
	SecretMatcher() (*SecretMatcher, error)
	ScanSharedWrite(text []byte) ([]RedactMatch, error)
	// Has the list ScanSharedWrite reads take what the person decided on their other devices, within a bounded wait, and
	// answers whether it did (scrub_sidecar.go).
	supportTakeDecisions(ctx context.Context) bool
	Authorize(ctx context.Context, action *SidecarAction, decision *bridge.Signed) error
	RegisterEffectLookup(kind SidecarActionKind, lookup SidecarEffectLookup) func()
	Runs() (*RunStore, error)
	supportRecords() (RecordWriter, error)
	// Withdraws a kind-27 request whose message the person discarded (support_outbox_acts.go).
	supportWithdraw(ctx context.Context, approvalId Id) error
	// Whether a kind-27 request was taken back because the run that wrote its message was stopped.
	supportWithdrawn(approvalId Id) bool
	holdOpen(ctx context.Context) (held context.Context, release func())
}

// The vault's writer for kind 30, from the Sidecar's record.
func (self *Sidecar) supportRecords() (RecordWriter, error) {
	record, err := self.Record()
	if err != nil {
		return nil, err
	}
	return record.Writer(), nil
}

// What a SupportClient is made with.
type SupportClientArgs struct {
	Host     supportHost
	Settings *SupportSettings
	// The process's support log: its writes and its bundles. Nil keeps no codes and attaches no bundle.
	Log *SupportLog
	// The device's sealed state, read at each use: the outbox, the conversation's view and its cursor, the limits and the
	// person's key. A Sidecar's resolves once it has enrolled, so a client built before that works after it.
	Store func() (SidecarStore, error)
	// Nil reads real time.
	Clock Clock
	// What a bundle's header says of the host.
	BundleHost *SupportLogBundleHost
	// The service's client, nil for one that verifies against the system's roots: a test sets one trusting its server.
	HttpClient *http.Client
	Sources    *SupportSources
	// A hosted fixture can supply its own signed reader policy while the
	// actual enrolled host retains ownership of the store and approvals.
	recordedReaders func(context.Context, string, uint32) (supportReaderPair, error)
	// No run loop: a test drives each pass itself, so what it reads is what one pass did.
	manual bool
}

// A Sidecar's support client.
type SupportClient struct {
	recordedReaders func(context.Context, string, uint32) (supportReaderPair, error)

	ctx        context.Context
	cancel     context.CancelFunc
	host       supportHost
	settings   *SupportSettings
	log        *SupportLog
	store      func() (SidecarStore, error)
	clock      Clock
	bundleHost *SupportLogBundleHost
	service    *supportService
	wake       chan struct{}
	runDone    chan struct{}
	// the loop's passes, each counted as it begins and ends, so Wake can wait for one that began after it
	passes *MonitorValue[supportPasses]
	// somebody turned to support since the last pass read whether the person agreed
	turned atomic.Bool
	// closed once the client asks the service for events, from when each generation holds the push topic
	asking     chan struct{}
	askingOnce sync.Once
	closeOnce  sync.Once
	// kind 27's lookup, removed at Close
	unregisterLookup func()
	// ends the notices to the agents' inboxes, set once by the Sidecar's component before the client is published
	stopNotices func()

	sourcesLock sync.Mutex
	sources     supportClientSources
	reach       supportReach
	credential  supportCredentialObservation
	// The order in which callers began asking the installed provider for a credential.
	credentialAttempt uint64
	// Advance when an endpoint or credential observation changes while a view could be reading its sources.
	stateObservationRevision uint64

	// the state watch (support_state_watch.go): a mark asks it to read again, and stateChange holds what it read
	stateMarks     chan struct{}
	stateChange    *MonitorValue[*SupportStateChange]
	stateWatchDone chan struct{}
	// one read and its publication at a time; taken before sourcesLock and storeLock, never inside them
	stateWatchLock sync.Mutex

	// the reads of the person's switches under way (support_person_key.go)
	personReadings supportPersonReadings
	// what this process keeps of automatic reports (support_auto.go)
	autoRun supportAutoRun
	// when the list last took the person's other devices' decisions for a pass, and whether the pass under way has asked for
	// them (checkHidden); the pass's alone
	decisionsTaken time.Time
	decisionsAsked bool

	// held across a state file's read, change and write, outside stateLock
	storeLock sync.Mutex
	// the current original person's store opening, used by the paged reading and the read mark
	readingLock  sync.Mutex
	readingEpoch supportReadingEpoch
	// held from a message's limits check until it is in the outbox, so two sends at once cannot both pass a limit one
	// of them reaches; taken before storeLock, never inside it
	sendLock sync.Mutex

	// the posts in flight by client_ref, each channel closed as its post ends, which Discard waits for
	// (support_outbox_acts.go); taken inside storeLock, never around it
	postingLock sync.Mutex
	posting     map[string]chan struct{}

	stateLock sync.Mutex
	// guarded by stateLock
	listeners      map[int]func(update *SupportUpdate)
	nextListenerId int
	// the updates told last, for a watch that polls (support_updates.go)
	told *supportToldUpdates
	// what the newest pass to end answered: nil once it read the member's events
	lastPassErr error
}

// The loop's passes so far: those begun, and those ended.
type supportPasses struct {
	begun uint64
	ended uint64
}

// The client's sources at one installation.
type supportClientSources struct {
	*SupportSources
	generation uint64
}

// A client on args, its run loop started; Close stops it. Its store is read at use, never here.
func NewSupportClient(args *SupportClientArgs) (*SupportClient, error) {
	if args == nil || args.Host == nil || args.Settings == nil || args.Store == nil {
		return nil, errors.New("a support client needs its host, settings and store")
	}
	ctx, cancel := context.WithCancel(context.Background())
	sources := args.Sources
	if sources == nil {
		sources = &SupportSources{}
	}
	self := &SupportClient{
		recordedReaders: args.recordedReaders,

		ctx:        ctx,
		cancel:     cancel,
		host:       args.Host,
		settings:   args.Settings,
		log:        args.Log,
		store:      args.Store,
		clock:      clockOrReal(args.Clock),
		bundleHost: args.BundleHost,
		service:    newSupportService(args.HttpClient, args.Settings),
		wake:       make(chan struct{}, 1),
		runDone:    make(chan struct{}),
		passes:     NewMonitorValue(supportPasses{}),
		asking:     make(chan struct{}),
		sources:    supportClientSources{SupportSources: sources},
		posting:    map[string]chan struct{}{},
		listeners:  map[int]func(update *SupportUpdate){},
		told:       newSupportToldUpdates(),
		// one mark held, so the marks that come while the watch reads make one read more
		stateMarks:     make(chan struct{}, 1),
		stateChange:    NewMonitorValue(&SupportStateChange{}),
		stateWatchDone: make(chan struct{}),
	}
	self.unregisterLookup = args.Host.RegisterEffectLookup(SidecarActionSupportSend, self.lookup)
	if args.manual {
		// a manual client's test drives its passes and its state watch (publishState), so what the test changes in its
		// sources is read on the test's goroutine alone
		close(self.runDone)
		close(self.stateWatchDone)
	} else {
		go self.watchState()
		go self.run()
	}
	return self, nil
}

// The client's settings, which a surface reads its bounds from; never changed through this.
func (self *SupportClient) Settings() *SupportSettings {
	return self.settings
}

// Replaces what the client reads beyond its Sidecar.
func (self *SupportClient) SetSources(sources *SupportSources) {
	if sources == nil {
		sources = &SupportSources{}
	}
	self.sourcesLock.Lock()
	defer self.sourcesLock.Unlock()
	self.sources = supportClientSources{
		SupportSources: sources,
		generation:     self.sources.generation + 1,
	}
	self.reach = supportReach{}
	self.credential = supportCredentialObservation{}
	self.poke()
	self.markState()
}

// The sources as SetSources last set them.
func (self *SupportClient) currentSources() supportClientSources {
	self.sourcesLock.Lock()
	defer self.sourcesLock.Unlock()
	return self.sources
}

// Somebody turned to support. Newer policies are fetched from now on: the line in them opens support and names who
// reads it. And the next pass reads again whether the person agreed, which they may have done on another device. The loop
// and the state watch never turn to it, so a device nobody turns to support on fetches nothing for it.
func (self *SupportClient) turnTo() {
	if !self.settings.ServiceEnabled {
		return
	}
	self.turned.Store(true)
	if want := self.currentSources().WantPolicy; want != nil {
		want()
	}
}

// Wakes the run loop.
func (self *SupportClient) poke() {
	select {
	case self.wake <- struct{}{}:
	default:
	}
}

// Stops the run loop and the state watch, whose last change marks the client closed, and removes kind 27's lookup. What
// waits stays in the outbox for the next start.
func (self *SupportClient) Close() {
	self.closeOnce.Do(func() {
		self.cancel()
		<-self.runDone
		if self.stateWatchDone != nil {
			<-self.stateWatchDone
			self.endStateWatch()
		}
		if self.unregisterLookup != nil {
			self.unregisterLookup()
		}
	})
}

// Adds a listener for the conversation's updates, which it takes on the run loop's goroutine and must not block; the
// answer removes it.
func (self *SupportClient) AddListener(listener func(update *SupportUpdate)) func() {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	listenerId := self.nextListenerId
	self.nextListenerId += 1
	self.listeners[listenerId] = listener
	return func() {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		delete(self.listeners, listenerId)
	}
}

// Tells each listener of update, outside every lock.
func (self *SupportClient) notify(update *SupportUpdate) {
	listeners := func() []func(update *SupportUpdate) {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		self.told.tellWithLock(update, self.settings.WatchUpdateMaxCount)
		listeners := make([]func(update *SupportUpdate), 0, len(self.listeners))
		for _, listener := range self.listeners {
			listeners = append(listeners, listener)
		}
		return listeners
	}()
	for _, listener := range listeners {
		listener(update)
	}
}

// A refusal of an agent's or the person's message, recorded in the support log by its code and never its text.
func (self *SupportClient) refuse(args *SupportSendArgs, refusal *SupportRefusalError) error {
	tier := SupportLogTierAgent
	if args.Surface == SupportSurfacePerson {
		tier = SupportLogTierHuman
	}
	agentId, runId := []byte(nil), []byte(nil)
	if args.Sender != nil && args.Sender.AgentId != nil {
		agentId = args.Sender.AgentId.Bytes()
	}
	if args.Run != nil {
		runId = args.Run.RunId.Bytes()
	}
	self.log.Event(SupportLogCodeSupportMessageRefused, SupportLogFieldRefusal(supportRefusalLogValues[refusal.Refusal]),
		SupportLogFieldTier(tier), SupportLogFieldAgent(agentId), SupportLogFieldRun(runId))
	return refusal
}

// One message, through §28.6's checks in order; the file header gives them. A refusal is a *SupportRefusalError, which
// fails only the call; any other error is the device's, not the message's.
func (self *SupportClient) Send(ctx context.Context, args *SupportSendArgs) (*SupportSendResult, error) {
	result, err := self.send(ctx, args)
	if args != nil {
		self.logAgentFailure(args.Surface, "message", err)
	}
	return result, err
}

// Leaves one line in the device's log where what an agent of another harness sends to support fails, with the reason:
// that agent reads only that support is unavailable. A refusal is its own to read, and the Harness's tool leaves its own
// line (harness_support.go).
func (self *SupportClient) logAgentFailure(surface SupportSurface, what string, err error) {
	host, ok := self.host.(*Sidecar)
	if err == nil || !ok || surface == SupportSurfacePerson || surface == SupportSurfaceHarness || SupportRefusalOf(err) != "" {
		return
	}
	host.log.Warningf("[support]an agent's %s did not go: %s", what, supportUnavailableReason(err))
}

// Send's steps.
func (self *SupportClient) send(ctx context.Context, args *SupportSendArgs) (*SupportSendResult, error) {
	if args == nil {
		return nil, errors.New("support: no message")
	}
	person := args.Surface == SupportSurfacePerson
	if !person && (args.Sender == nil || args.Sender.AgentName == "") {
		return nil, errors.New("support: an agent's message names its agent")
	}
	if args.Surface == SupportSurfaceHarness && args.Run == nil {
		return nil, errors.New("support: a Harness message names its run")
	}
	if !self.settings.ServiceEnabled {
		return nil, supportUnavailable("the release's switch is off")
	}
	self.turnTo()
	owner, err := self.captureSupportWriteOwner(ctx)
	if err != nil {
		return nil, err
	}
	sources := self.currentSources()

	// network
	network, err := sources.networkSettings()
	if err != nil {
		return nil, err
	}
	if refusal := network.sendRefusal(person, args.Logs); refusal != "" {
		return nil, self.refuse(args, supportRefused(refusal))
	}

	// person
	if !person {
		key, err := self.PersonKey()
		if err != nil {
			return nil, err
		}
		if !key.Agents || (args.Logs && !key.AgentLogs) {
			return nil, self.refuse(args, supportRefused(SupportRefusalSupportOff))
		}
	}

	// disclosure, grace 0: only the current version lets a message go
	disclosureVersion, refusal := sources.approvedDisclosure()
	if refusal != nil {
		return nil, self.refuse(args, refusal)
	}

	// form
	text, err := supportFormText(args.Text, self.settings.MessageMaxByteCount)
	if err != nil {
		var refusal *SupportRefusalError
		errors.As(err, &refusal)
		return nil, self.refuse(args, refusal)
	}
	kind, ok := supportKindNumber(args.Kind)
	if !ok {
		return nil, self.refuse(args, supportRefused(SupportRefusalNotText))
	}
	if refusal := supportRatingRefusal(args); refusal != "" {
		return nil, self.refuse(args, supportRefused(refusal))
	}
	if args.Entry != "" && !supportEntryPattern.MatchString(args.Entry) {
		return nil, self.refuse(args, supportRefused(SupportRefusalNotFound))
	}
	fileCount := len(args.Files) + len(args.FileSources)
	if self.settings.FileMaxCount < fileCount {
		return nil, self.refuse(args, supportRefused(SupportRefusalFileRefused))
	}
	fileTypes := make([]uint32, fileCount)
	for i, file := range args.Files {
		if fileTypes[i], err = supportFileType(file, self.settings.FileMaxByteCount); err != nil {
			refusal := supportRefused(SupportRefusalFileRefused)
			refusal.FileIndex = i
			return nil, self.refuse(args, refusal)
		}
	}
	fromStorage, err := self.checkFileSources(args)
	defer fromStorage.close()
	if err != nil {
		var refusal *SupportRefusalError
		if errors.As(err, &refusal) {
			return nil, self.refuse(args, refusal)
		}
		return nil, err
	}
	for i, file := range fromStorage.files {
		fileTypes[len(args.Files)+i] = file.fileType
	}

	// secrets
	scanner, err := self.scanner(sources.Secrets)
	if err != nil {
		return nil, err
	}
	names := make([]string, 0, fileCount)
	for _, file := range args.Files {
		names = append(names, file.Name)
	}
	for _, source := range args.FileSources {
		names = append(names, source.Name)
	}
	read := func(index int) ([]byte, func(), error) {
		if index < len(args.Files) {
			return args.Files[index].Data, func() {}, nil
		}
		// a file from storage, read whole for the scan alone and cleared once it is read
		data, err := fromStorage.files[index-len(args.Files)].readChecked()
		return data, func() { clear(data) }, err
	}
	found, err := scanner.scan(text, names, fileTypes, read)
	// what a person who sends it all the same was told of, nil for nothing (checkHidden)
	var hidden []supportHiddenSpans
	if err == nil && found != nil && person && args.SecretConfirmed {
		hidden, err = scanner.places(text, names, fileTypes, read)
	}
	if err != nil {
		var refusal *SupportRefusalError
		if errors.As(err, &refusal) {
			return nil, self.refuse(args, refusal)
		}
		return nil, fmt.Errorf("%w: %w", ErrSupportUnchecked, err)
	}
	if found != nil {
		if !person {
			return nil, self.refuse(args, found)
		}
		if !args.SecretConfirmed {
			found.Refusal = SupportRefusalSecretWarned
			return nil, found
		}
	}

	// gate: who decides, which the tier and the sender say
	outward := false
	run := args.Run
	switch args.Surface {
	case SupportSurfacePerson:
	case SupportSurfaceHarness:
		outward = run.Tainted || run.Private || !run.MarksKnown || 0 < fileCount
	default:
		// an MCP session's, a harness process's and a container socket's: the person, inputs_unknown (Q-SUP-8)
		outward = true
	}
	scope, err := initialSupportScope(sources.Policy, !outward && args.Entry == "" && !args.Logs && fileCount == 0)
	if err != nil {
		return nil, self.refuse(args, supportRefused(SupportRefusalNoHost))
	}
	var readers supportReaderPair
	if !person {
		readers, err = self.supportAgentReaders(ctx, scope, disclosureVersion)
		if err != nil {
			return nil, err
		}
		outward = outward || readers.readers != 0
	}

	// limits, before a person is asked about a message that could not go
	self.sendLock.Lock()
	defer self.sendLock.Unlock()
	state, err := self.loadStateFor(ctx, owner)
	if err != nil {
		return nil, err
	}
	agentName := ""
	if !person {
		agentName = args.Sender.AgentName
	}
	if refusal := self.limitRefusal(state, agentName, args.Logs); refusal != nil {
		return nil, self.refuse(args, refusal)
	}
	if args.Kind == SupportKindFixCheck {
		// the item's one fix check, waiting: answered once, whatever the answer (§51.24)
		if item := state.item(args.Entry); item == nil || item.FixCheck != supportFixCheckAsked {
			return nil, self.refuse(args, supportRefused(SupportRefusalFixCheck))
		}
	}

	// the message
	var clientRef []byte
	if run != nil && run.ToolCallId != "" {
		clientRef = SupportClientRefOfRun(run.RunId, run.ToolCallId)
	} else if clientRef, err = newSupportClientRef(); err != nil {
		return nil, err
	}
	tier := SupportTierAgent
	approved := SupportApprovedNone
	sender := &SupportBodySender{}
	if person {
		tier = SupportTierHuman
		sender.Person = true
	} else {
		sender.Agent, sender.Where = args.Sender.AgentName, owner.where(args.Sender.Where)
		sender.Tainted = outward && args.Surface != SupportSurfaceHarness || (run != nil && run.Tainted)
		sender.Approved = SupportApprovedNone
		if outward {
			// no one has decided when field 3 hashes the body: the decision gives the tier and the approver, which the
			// effect keeps and the post carries beside the body (QD-1398, supportOutboxEffect)
			sender.Approved, tier, approved = "", "", ""
		}
	}
	var bundle *SupportLogBundle
	if args.Logs {
		// the window FollowUpBundle shows the person first (support_outbox_acts.go)
		if bundle, err = self.messageBundle(state, args.Entry); err != nil {
			return nil, err
		}
	}
	body := &SupportBody{
		V:          supportBodyVersion,
		Product:    SupportProductUrnetwork,
		ClientRef:  supportClientRefText(clientRef),
		Entry:      args.Entry,
		Tier:       tier,
		Kind:       args.Kind,
		Text:       text,
		Sender:     sender,
		Disclosure: disclosureVersion,
		Rating:     args.Rating,
		Worked:     args.Worked,
	}
	if bundle != nil {
		body.Bundle = &SupportBodyAttachment{Sha256: hex.EncodeToString(bundle.Manifest.Sha256), Bytes: bundle.Manifest.ByteCount}
	}
	fileFields := []*protocol.FileFields{}
	addFile := func(i int, name string, sum [sha256.Size]byte, byteCount int64) {
		body.Files = append(body.Files, &SupportBodyAttachment{
			Type: supportFileTypeNames[fileTypes[i]], Name: name, Sha256: hex.EncodeToString(sum[:]), Bytes: byteCount,
		})
		fileFields = append(fileFields, &protocol.FileFields{Name: name, Type: fileTypes[i], Size: uint64(byteCount), Sha256: sum[:]})
	}
	for i, file := range args.Files {
		addFile(i, file.Name, sha256.Sum256(file.Data), int64(len(file.Data)))
	}
	for i, file := range fromStorage.files {
		// the check's hash and size, which the seal holds the bytes it stores to
		addFile(len(args.Files)+i, args.FileSources[i].Name, file.sha256, file.info.Size())
	}
	encoded, err := body.encode()
	if err != nil {
		return nil, err
	}
	item := &supportOutboxItem{
		ClientRef:     body.ClientRef,
		Body:          encoded,
		Entry:         args.Entry,
		Agent:         agentName,
		Tier:          tier,
		Approved:      approved,
		Logs:          bundle != nil,
		FileCount:     fileCount,
		CreatedMillis: self.clock.Now().UnixMilli(),
		State:         supportOutboxPending,
		Disclosure:    disclosureVersion,
		Scope:         scope,

		SecretConfirmed: hidden != nil,
		Hidden:          hidden,
	}
	if args.Sender != nil {
		item.AgentId = args.Sender.AgentId
	}
	if bundle != nil {
		item.Manifest = bundle.Manifest
	}
	attachments := [][]byte{}
	if bundle != nil {
		attachments = append(attachments, bundle.Bytes)
	} else {
		attachments = append(attachments, nil)
	}
	for _, file := range args.Files {
		attachments = append(attachments, file.Data)
	}
	item.FileTypes = fileTypes
	result := &SupportSendResult{Outcome: SupportOutcomeQueued, ClientRef: body.ClientRef, Entry: args.Entry}
	if bundle != nil {
		result.Manifest = bundle.Manifest
	}

	if !outward {
		if err := self.enqueueFiles(ctx, owner, item, attachments, fromStorage.files, bundle); err != nil {
			return nil, self.refusedOr(args, err)
		}
		self.logQueued(args, item, SupportLogDeciderNone)
		self.answerFixCheck(ctx, owner, args)
		return result, nil
	}

	// kind 27: the message waits in the outbox until a decision spends it; the effect lets it go
	support := &protocol.SupportFields{
		Product: SupportProductUrnetwork, Entry: args.Entry, Kind: kind, Text: text, Files: fileFields, ClientRef: clientRef,
		Rating: uint32(args.Rating), Worked: supportWorkedNumber(args.Worked),
	}
	if readers.readers != 0 {
		support.Readers = readers.readers
		support.ReaderScope = readers.digest[:]
	}
	if bundle != nil {
		support.Bundle = supportBundleManifestFields(bundle.Manifest)
	}
	taintReasons := []string{}
	private := false
	if run != nil {
		taintReasons = slices.Clone(run.TaintReasons)
		private = args.Surface == SupportSurfaceHarness && (run.Private || !run.MarksKnown)
	}
	countsTainted := args.Surface != SupportSurfaceHarness || (run != nil && run.Tainted)
	stored, err := NewSupportSendAction(&SupportSendActionArgs{
		Body: encoded, Support: support, TaintReasons: taintReasons, CountsTainted: countsTainted, Private: private,
	})
	if err != nil {
		return nil, err
	}
	item.State = supportOutboxAwaiting
	item.Canonical = stored.Bytes
	if run != nil {
		runId := run.RunId
		item.RunId = &runId
	}
	if err := self.storeOutboxItemFiles(ctx, owner, item, attachments, fromStorage.files, bundle); err != nil {
		return nil, self.refusedOr(args, err)
	}
	if err := owner.current(ctx); err != nil {
		return nil, supportStoredError(err)
	}
	approvalId, err := self.authorize(ctx, item)
	if supportDeclined(err) {
		// a resumed run's repeat of a call its person has refused since
		result.Outcome = SupportOutcomeDeclined
		return result, nil
	}
	if err != nil {
		return nil, supportStoredError(err)
	}
	if approvalId != nil {
		result.Outcome = SupportOutcomeApprovalPending
		result.ApprovalId = approvalId
	}
	self.logQueued(args, item, SupportLogDeciderPerson)
	self.answerFixCheck(ctx, owner, args)
	return result, nil
}

// Why a message's rating or worked is refused (§51.24), "" for none: a review takes a rating from 1 to 5, a fix check
// worked, yes or no, and an item to answer; no other kind takes either.
func supportRatingRefusal(args *SupportSendArgs) SupportRefusal {
	switch args.Kind {
	case SupportKindReview:
		if args.Rating < SupportRatingMin || SupportRatingMax < args.Rating || args.Worked != "" {
			return SupportRefusalRating
		}
	case SupportKindFixCheck:
		if args.Rating != 0 || (args.Worked != SupportWorkedYes && args.Worked != SupportWorkedNo) {
			return SupportRefusalRating
		}
		if args.Entry == "" {
			return SupportRefusalFixCheck
		}
	default:
		if args.Rating != 0 || args.Worked != "" {
			return SupportRefusalRating
		}
	}
	return ""
}

// A fix_check message accepted: its item's one fix check is answered, never asked again (§51.24).
func (self *SupportClient) answerFixCheck(ctx context.Context, owner supportWriteOwner, args *SupportSendArgs) {
	if args.Kind != SupportKindFixCheck {
		return
	}
	self.changeStateFor(ctx, owner, func(state *supportState) error {
		if item := state.item(args.Entry); item != nil && item.FixCheck == supportFixCheckAsked {
			item.FixCheck = supportFixCheckAnswered
		}
		return nil
	})
}

// The files a person's message reads from storage, each checked beneath args.FileRoot in the message's order after
// args.Files (support_send_files.go), held open until the message is sealed or refused: file_refused naming the first
// that fails, and for any file on another surface's message, whose files are read beneath its run's root. The answer
// is never nil, so the caller closes it whatever the error.
func (self *SupportClient) checkFileSources(args *SupportSendArgs) (*supportFileSourceSet, error) {
	set := &supportFileSourceSet{}
	if len(args.FileSources) == 0 {
		return set, nil
	}
	first := len(args.Files)
	if args.Surface != SupportSurfacePerson {
		return set, supportFileRefused(first)
	}
	root, err := openSupportFileRoot(args.FileRoot, first)
	if err != nil {
		return set, err
	}
	set.root = root
	for i, source := range args.FileSources {
		if source == nil || !supportFileNameAccepted(source.Name) {
			return set, supportFileRefused(first + i)
		}
		file, err := checkSupportSendFile(root, source.Path, first+i, self.settings)
		if err != nil {
			return set, err
		}
		set.files = append(set.files, file)
	}
	return set, nil
}

// A message's files from storage as Send holds them: the root they were opened beneath and each checked file.
type supportFileSourceSet struct {
	root  *os.Root
	files []*supportSendFile
}

// Closes each file no seal took, then the root.
func (self *supportFileSourceSet) close() {
	for _, file := range self.files {
		file.close()
	}
	if self.root != nil {
		self.root.Close()
	}
}

// A refusal of the outbox's write, a file from storage changed since its check, recorded as Send's other refusals
// are; any other error as it is.
func (self *SupportClient) refusedOr(args *SupportSendArgs, err error) error {
	var refusal *SupportRefusalError
	if errors.As(err, &refusal) {
		return self.refuse(args, refusal)
	}
	return err
}

// field 80's manifest from a bundle's.
func supportBundleManifestFields(manifest *SupportLogManifest) *protocol.BundleManifest {
	fields := &protocol.BundleManifest{
		Events: uint32(manifest.Events), First: manifest.First, Last: manifest.Last, Bytes: uint64(manifest.ByteCount),
		Sha256: slices.Clone(manifest.Sha256),
	}
	for _, code := range manifest.Codes {
		fields.Codes = append(fields.Codes, &protocol.BundleCodeCount{Component: code.Component, Code: code.Code, Count: uint32(code.Count)})
	}
	return fields
}

// The support log's tier of a message's, false for one no decision has given a tier yet.
func supportLogTierOf(tier SupportTier) (SupportLogTier, bool) {
	logTier, ok := map[SupportTier]SupportLogTier{
		SupportTierHuman: SupportLogTierHuman, SupportTierReleased: SupportLogTierReleased, SupportTierAgent: SupportLogTierAgent,
		SupportTierAuto: SupportLogTierAuto,
	}[tier]
	return logTier, ok
}

// The support log's message_queued for item: its tier where it has one, which a message awaiting kind 27's decision
// has not.
func (self *SupportClient) logQueued(args *SupportSendArgs, item *supportOutboxItem, decider SupportLogDecider) {
	outcome := SupportLogOutcomeQueued
	if item.State == supportOutboxAwaiting {
		outcome = SupportLogOutcomeApprovalPending
	}
	agentId, runId := []byte(nil), []byte(nil)
	if item.AgentId != nil {
		agentId = item.AgentId.Bytes()
	}
	if args != nil && args.Run != nil {
		runId = args.Run.RunId.Bytes()
	}
	tainted := args != nil && args.Run != nil && args.Run.Tainted
	if tier, ok := supportLogTierOf(item.Tier); ok {
		self.log.Event(SupportLogCodeSupportMessageQueued, SupportLogFieldOutcome(outcome), SupportLogFieldTier(tier),
			SupportLogFieldBodyBytes(int64(len(item.Body))), SupportLogFieldWithBundle(item.Logs), SupportLogFieldFiles(int64(item.FileCount)),
			SupportLogFieldTainted(tainted), SupportLogFieldDecider(decider), SupportLogFieldAgent(agentId), SupportLogFieldRun(runId),
			SupportLogFieldRequest([]byte(item.ClientRef)))
		return
	}
	self.log.Event(SupportLogCodeSupportMessageQueued, SupportLogFieldOutcome(outcome),
		SupportLogFieldBodyBytes(int64(len(item.Body))), SupportLogFieldWithBundle(item.Logs), SupportLogFieldFiles(int64(item.FileCount)),
		SupportLogFieldTainted(tainted), SupportLogFieldDecider(decider), SupportLogFieldAgent(agentId), SupportLogFieldRun(runId),
		SupportLogFieldRequest([]byte(item.ClientRef)))
}

// §28.14's limits for a message of agentName ("" the person's), from what this device sent and holds: the refusal, or
// nil. What it holds as sent later than now went while the clock ran ahead, and counts against no limit: it would keep
// a person from support until that date came.
func (self *SupportClient) limitRefusal(state *supportState, agentName string, logs bool) *SupportRefusalError {
	now := self.clock.Now()
	hourAgo, dayAgo := now.Add(-time.Hour).UnixMilli(), now.Add(-24*time.Hour).UnixMilli()
	hourCount, dayCount, deviceDayCount, waiting, deviceWaiting := 0, 0, 0, 0, 0
	oldestInHour, oldestInDay := int64(0), int64(0)
	for _, sent := range state.Sends {
		if sent.Millis < dayAgo || now.UnixMilli() < sent.Millis {
			continue
		}
		if sent.Agent != "" {
			deviceDayCount += 1
		}
		if sent.Agent != agentName {
			continue
		}
		dayCount += 1
		if oldestInDay == 0 || sent.Millis < oldestInDay {
			oldestInDay = sent.Millis
		}
		if hourAgo <= sent.Millis {
			hourCount += 1
			if oldestInHour == 0 || sent.Millis < oldestInHour {
				oldestInHour = sent.Millis
			}
		}
	}
	for _, waitingItem := range state.Waiting {
		deviceWaiting += 1
		if waitingItem == agentName {
			waiting += 1
		}
	}
	hourMax, dayMax := self.settings.AgentHourMaxCount, self.settings.AgentDayMaxCount
	if agentName == "" {
		hourMax, dayMax = self.settings.PersonHourMaxCount, self.settings.PersonDayMaxCount
	}
	retryAfter := func(oldest int64, window time.Duration) *SupportRefusalError {
		refusal := supportRefused(SupportRefusalRateLimited)
		refusal.RetryAfter = time.UnixMilli(oldest).Add(window).Sub(now)
		return refusal
	}
	switch {
	case hourMax <= hourCount:
		return retryAfter(oldestInHour, time.Hour)
	case dayMax <= dayCount:
		return retryAfter(oldestInDay, 24*time.Hour)
	case agentName != "" && self.settings.NetworkDayMaxCount <= deviceDayCount:
		refusal := supportRefused(SupportRefusalRateLimited)
		refusal.RetryAfter = time.Hour
		return refusal
	case agentName != "" && self.settings.OutboxAgentMaxCount <= waiting, self.settings.OutboxDeviceMaxCount <= deviceWaiting:
		return supportRefused(SupportRefusalQueueFull)
	case logs && state.LastBundleMillis != 0 && state.LastBundleMillis <= now.UnixMilli() &&
		now.Sub(time.UnixMilli(state.LastBundleMillis)) < self.settings.BundleMinInterval:
		refusal := supportRefused(SupportRefusalRateLimited)
		refusal.RetryAfter = time.UnixMilli(state.LastBundleMillis).Add(self.settings.BundleMinInterval).Sub(now)
		return refusal
	}
	return nil
}

// Files a kind-27 item's request, or spends its decision: nil once the effect is done, the request's id while a person
// decides, an error for an effect that wasn't done or isn't known to be. A decline (supportDeclined) removes the item: the
// gate refuses each later try of it, so it can never go, and a list would say for its whole window that it still waits for
// the person who refused it.
func (self *SupportClient) authorize(ctx context.Context, item *supportOutboxItem) (*Id, error) {
	if _, err := self.postScope(item); err != nil {
		return nil, err
	}
	stored, err := ParseStoredCanonicalAction(item.Canonical)
	if err != nil {
		return nil, err
	}
	action, err := NewSidecarAction(stored, SidecarRiskNormal, SidecarRiskNormal, item.RunId, item.AgentId)
	if err != nil {
		return nil, err
	}
	action.Summary = "a message to URnetwork's support, which its team and the subprocessors its disclosure names will read"
	if notice := supportReaderNotice(stored.Action.GetSupport().GetReaders()); notice != "" {
		action.Summary = notice + " Send this message to support"
	}
	action.Effect = &supportOutboxEffect{client: self, clientRef: item.ClientRef}
	err = self.host.Authorize(ctx, action, nil)
	var pending *ApprovalPendingError
	switch {
	case errors.As(err, &pending):
		approvalId := pending.ApprovalId
		changeErr := self.changeOutboxItem(item.ClientRef, func(stored *supportOutboxItem) {
			stored.ApprovalId = &approvalId
		})
		return &approvalId, changeErr
	case supportDeclined(err):
		self.removeOutboxItem(item.ClientRef)
		self.log.Event(SupportLogCodeSupportMessageQueued, SupportLogFieldOutcome(SupportLogOutcomeDeclined),
			SupportLogFieldDecider(SupportLogDeciderPerson), SupportLogFieldRequest([]byte(item.ClientRef)))
		return nil, err
	case err != nil:
		return nil, err
	}
	// the gate answers nil for whatever became of the use
	switch outcome := action.Outcome; {
	case outcome != nil && outcome.State == ApprovalOutcomeDone:
		return nil, nil
	case outcome != nil && outcome.State == ApprovalOutcomeNotDone:
		return nil, cmp.Or(outcome.Err, ErrSidecarEffectNotDone)
	}
	return nil, ErrSupportSendUncertain
}

// Whether err is the person's no to a kind-27 message, by denying its request or by cancelling it.
func supportDeclined(err error) bool {
	return errors.Is(err, ErrApprovalDenied) || errors.Is(err, ErrApprovalCancelled)
}

// Kind 27's effect: the approved message, moved from awaiting to pending, which the run loop posts. Idempotent per
// client_ref: a second run finds it moved.
type supportOutboxEffect struct {
	client    *SupportClient
	clientRef string
}

// Moves the approved message to pending, with the tier and the approver its decision gives it, which the post carries
// beside the body (QD-1398), and wakes the loop; its reference is the client_ref. A decision spends only on the
// message its approver saw: where the stored action's field 3, or the decided action's, hashes another body than the
// outbox holds, nothing moves and the use is not done.
func (self *supportOutboxEffect) Run(ctx context.Context, effectKey []byte) ([]byte, error) {
	var spend *ApprovalSpend
	approved := SupportApprovedPerson
	if spent, ok := ApprovalSpendFromContext(ctx); ok {
		spend = spent
		approved = supportDeciderOf(spent.Decisions)
	}
	current, err := self.client.outboxItem(self.clientRef)
	if err != nil {
		if errors.Is(err, errSupportOutboxItemAbsent) {
			return nil, fmt.Errorf("%w: no waiting message", ErrSidecarEffectNotDone)
		}
		return nil, err
	}
	if current.State == supportOutboxAwaiting {
		if _, err := self.client.postScope(current); err != nil {
			return nil, fmt.Errorf("%w: support readers cannot be verified", ErrSidecarEffectNotDone)
		}
		stored, err := ParseStoredCanonicalAction(current.Canonical)
		if err != nil {
			return nil, fmt.Errorf("%w: invalid support action", ErrSidecarEffectNotDone)
		}
		if stored.Action.GetSupport().GetReaders() != 0 {
			if err := supportFloorSpend(current, spend); err != nil {
				return nil, err
			}
		}
	}
	moved, binds := false, true
	err = self.client.changeOutboxItem(self.clientRef, func(item *supportOutboxItem) {
		if item.State != supportOutboxAwaiting {
			return
		}
		if current.State != supportOutboxAwaiting || item.Disclosure != current.Disclosure || item.Scope != current.Scope ||
			!bytes.Equal(item.Canonical, current.Canonical) || !supportOutboxItemBinds(item, spend) {
			binds = false
			return
		}
		item.State = supportOutboxPending
		item.Approved = approved
		item.Tier = supportTierOfDecider(approved)
		moved = true
	})
	if err != nil {
		if errors.Is(err, errSupportOutboxItemAbsent) {
			return nil, fmt.Errorf("%w: no waiting message", ErrSidecarEffectNotDone)
		}
		return nil, err
	}
	if !binds {
		return nil, fmt.Errorf("%w: the decision binds another message than the outbox holds", ErrSidecarEffectNotDone)
	}
	if moved {
		if err := self.client.noteWaiting(self.clientRef); err != nil {
			return nil, err
		}
		self.client.poke()
	}
	return []byte(self.clientRef), nil
}

// Who decided a use from the decisions it spent: the person where one of them is a person's, on another device, by a
// presence key, by this computer's unlock or at the harness prompt; the classifier otherwise, channel 4's decisions (§27.9) and any that does not
// parse, so a person's approval is claimed only where a decision shows one.
func supportDeciderOf(decisions [][]byte) string {
	for _, stored := range decisions {
		decision, err := ParseStoredApprovalDecision(stored)
		if err != nil {
			continue
		}
		switch protocol.ApprovalChannel(decision.Decision.GetChannel()) {
		case protocol.ApprovalChannel_APPROVAL_CHANNEL_DEVICE, protocol.ApprovalChannel_APPROVAL_CHANNEL_PRESENCE,
			protocol.ApprovalChannel_APPROVAL_CHANNEL_HARNESS, ApprovalChannelUnlock:
			return SupportApprovedPerson
		}
	}
	return SupportApprovedClassifier
}

// Whether item's stored action binds its body, and the action spend decided does too where it is kind 27's (§28.8):
// what a decision approved is what the post sends.
func supportOutboxItemBinds(item *supportOutboxItem, spend *ApprovalSpend) bool {
	stored, err := ParseStoredCanonicalAction(item.Canonical)
	if err != nil || !supportSendActionBinds(stored.Action, item.Body) {
		return false
	}
	if spend == nil || len(spend.Action) == 0 {
		return true
	}
	decided, err := ParseStoredCanonicalAction(spend.Action)
	if err != nil {
		return false
	}
	return SidecarActionKind(decided.Action.GetKind()) != SidecarActionSupportSend || supportSendActionBinds(decided.Action, item.Body)
}

// Who let item go, as its post says beside the body: what its decision or its sending set, else, for a message stored
// before the outbox kept it, what its tier says.
func (self *supportOutboxItem) approved() string {
	switch {
	case self.Approved != "":
		return self.Approved
	case self.Tier == SupportTierReleased:
		return SupportApprovedPerson
	}
	return SupportApprovedNone
}

// Kind 27's lookup (record_effect.go): done where the outbox holds the message past awaiting or the service holds its
// entry, not_done where the outbox holds it awaiting, uncertain otherwise.
func (self *SupportClient) lookup(ctx context.Context, canonical []byte, effectKey []byte) (*SidecarOutcome, error) {
	stored, err := ParseStoredCanonicalAction(canonical)
	if err != nil {
		return nil, err
	}
	clientRef := supportClientRefText(stored.Action.GetSupport().GetClientRef())
	item, err := self.outboxItem(clientRef)
	switch {
	case err == nil && item.State == supportOutboxAwaiting:
		return &SidecarOutcome{State: ApprovalOutcomeNotDone}, nil
	case err == nil:
		return &SidecarOutcome{State: ApprovalOutcomeDone, EffectRef: []byte(clientRef)}, nil
	case !errors.Is(err, errSupportOutboxItemAbsent):
		return nil, err
	}
	host, token, err := self.hostAndToken(ctx)
	if err != nil {
		return &SidecarOutcome{State: ApprovalOutcomeUncertain}, nil
	}
	entry, err := self.service.lookup(ctx, host, token, clientRef)
	if err != nil || entry == nil {
		return &SidecarOutcome{State: ApprovalOutcomeUncertain}, nil
	}
	return &SidecarOutcome{State: ApprovalOutcomeDone, EffectRef: []byte(clientRef)}, nil
}

// The policy's host and a token, or why there is none.
func (self *SupportClient) hostAndToken(ctx context.Context) (string, string, error) {
	return self.hostAndTokenFrom(ctx, self.currentSources())
}

// The host and token from a single snapshot of the sources.
func (self *SupportClient) hostAndTokenFrom(ctx context.Context, sources supportClientSources) (string, string, error) {
	line, err := supportLine(sources.Policy)
	if err != nil {
		return "", "", err
	}
	host := line.Host
	if sources.Tokens == nil {
		return "", "", &supportServiceError{result: SupportLogPostResultUnauthorized}
	}
	attempt := func() uint64 {
		self.sourcesLock.Lock()
		defer self.sourcesLock.Unlock()
		self.credentialAttempt += 1
		return self.credentialAttempt
	}()
	token, err := sources.Tokens.SupportToken(ctx)
	unavailable := err != nil || token == ""
	func() {
		self.sourcesLock.Lock()
		defer self.sourcesLock.Unlock()
		if sources.generation == self.sources.generation && self.ctx.Err() == nil && ctx.Err() == nil &&
			self.credential.attempt < attempt {
			if self.credential.host != host || self.credential.unavailable != unavailable {
				self.stateObservationRevision += 1
				self.markState()
			}
			self.credential = supportCredentialObservation{host: host, attempt: attempt, unavailable: unavailable}
		}
	}()
	if unavailable {
		self.log.Event(SupportLogCodeSupportTokenFailed, SupportLogFieldPostResult(SupportLogPostResultUnauthorized))
		return "", "", &supportServiceError{result: SupportLogPostResultUnauthorized}
	}
	return host, token, nil
}

// Gets a current service credential without choosing a destination for queued data.
func (self *SupportClient) supportToken(ctx context.Context, source SupportTokenSource) (string, error) {
	if source == nil {
		return "", &supportServiceError{result: SupportLogPostResultUnauthorized}
	}
	token, err := source.SupportToken(ctx)
	if err != nil || token == "" {
		self.log.Event(SupportLogCodeSupportTokenFailed, SupportLogFieldPostResult(SupportLogPostResultUnauthorized))
		return "", &supportServiceError{result: SupportLogPostResultUnauthorized}
	}
	return token, nil
}

// The loop: posts what is due, spends decisions on what awaits one, reads the member's events, and prunes, each wake or
// interval, counting each pass as it begins and ends for Wake. No pass starts once the client has closed, a wake or the
// interval's end taken as it closed included, since a pass whose outbox holds nothing reads the member's events, and on
// the dead context logs its token's failure to the support log; a closed client asks the clock for nothing.
func (self *SupportClient) run() {
	defer close(self.runDone)
	// select takes any of its ready cases at random: a wake or the interval's end taken as the client closed reads as
	// the end
	for self.ctx.Err() == nil {
		self.passes.Update(func(passes supportPasses) supportPasses {
			passes.begun += 1
			return passes
		})
		err := self.pass()
		func() {
			self.stateLock.Lock()
			defer self.stateLock.Unlock()
			self.lastPassErr = err
		}()
		self.passes.Update(func(passes supportPasses) supportPasses {
			passes.ended += 1
			return passes
		})
		if self.ctx.Err() != nil {
			// a client that closed as the pass ran asks the clock for nothing
			return
		}
		select {
		case <-self.ctx.Done():
		case <-self.wake:
		case <-self.clock.After(self.settings.LoopInterval):
		}
	}
}

// Reads the member's events now: wakes the loop and answers once a pass that began after the call has ended, with that
// pass's read's error, or a later pass's; nil too where the person never agreed to the notice, so that nothing is asked.
// The app's support wake calls it (the sdk's Support().Wake, for §18.7's payload of class support), holding its OS
// background window until it answers, so the notifications the read raises reach the app's listeners before the window
// closes. ErrSupportUnavailable with the release's switch off or once the client has closed, and ctx's error when it
// ends first.
func (self *SupportClient) Wake(ctx context.Context) error {
	if !self.settings.ServiceEnabled {
		return ErrSupportUnavailable
	}
	self.turnTo()
	// a pass begun before this read may have read before the event the wake announces, so the pass after it counts
	testHookBarrier("support_client.wake.before", "")
	target := self.passes.Value().begun + 1
	self.poke()
	testHookBarrier("support_client.wake.after", "")
	for {
		passes, changed := self.passes.Get()
		if target <= passes.ended {
			if self.ctx.Err() != nil {
				// the pass ended with the client's close, which read nothing
				return ErrSupportUnavailable
			}
			self.stateLock.Lock()
			defer self.stateLock.Unlock()
			return self.lastPassErr
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-self.runDone:
			return ErrSupportUnavailable
		case <-changed:
		}
	}
}

// One pass of the loop: nil once it read the member's events, or where there can be none (asks), else why it did not.
// Its end marks the state watch, which so reads at each pass what tells the client nothing: a newly verified policy, or
// the network's block.
func (self *SupportClient) pass() error {
	defer self.markState()
	self.decisionsAsked = false
	if !self.settings.ServiceEnabled {
		return ErrSupportUnavailable
	}
	owner, err := self.captureSupportWriteOwner(self.ctx)
	if err != nil {
		return err
	}
	self.reportFailures(owner)
	items, err := self.outboxItemsFrom(owner.store)
	if err != nil {
		return err
	}
	now := self.clock.Now()
	automatic := &supportAutoGate{client: self, sources: self.currentSources()}
	for _, item := range items {
		if self.ctx.Err() != nil {
			return self.ctx.Err()
		}
		if !owner.accepts(item.supportDataAuthor) {
			continue
		}
		if err := owner.current(self.ctx); err != nil {
			return err
		}
		var scopeErr error
		if item.State == supportOutboxAwaiting || item.State == supportOutboxPending {
			_, scopeErr = self.postScope(item)
			var held *supportConsentHold
			if item.Auto != nil && errors.As(scopeErr, &held) && held.hold == SupportHoldNewDraft {
				// no person wrote it, so no person is asked to write it again: the next failure's report says as much
				self.dropAutomatic(owner, item.ClientRef)
				continue
			}
			if self.keepSupportHold(owner, item, scopeErr) {
				continue
			}
		}
		switch item.State {
		case supportOutboxAwaiting:
			stopped := item.ApprovalId != nil && self.host.supportWithdrawn(*item.ApprovalId)
			if stopped || self.settings.RetryWindow <= now.Sub(item.windowStart()) {
				// no decision in the window, or its run was stopped: not sent, and never sent again but by the person (§16.3)
				self.changeOutboxItemFor(self.ctx, owner, item.ClientRef, func(stored *supportOutboxItem) { stored.State = supportOutboxGivenUp })
				self.log.Event(SupportLogCodeSupportMessageGivenUp, SupportLogFieldAttempts(int64(item.Attempts)),
					SupportLogFieldWaited(now.Sub(time.UnixMilli(item.CreatedMillis))), SupportLogFieldEntry([]byte(item.Entry)))
				continue
			}
			if _, err := self.authorize(self.ctx, item); err != nil && !errors.Is(err, ErrSidecarEffectNotDone) {
				continue
			}
		case supportOutboxPending:
			// no backoff is longer than RetryMaxInterval: a time past that was set while the clock ran ahead, and holds
			// nothing back
			if wait := item.NextMillis - now.UnixMilli(); 0 < wait && wait <= self.settings.RetryMaxInterval.Milliseconds() {
				continue
			}
			if item.Auto != nil {
				verdict := automatic.verdict(item)
				if verdict == supportAutoEnded {
					self.dropAutomatic(owner, item.ClientRef)
				}
				if verdict != supportAutoGoes {
					continue
				}
			}
			self.post(owner, item, scopeErr)
		case supportOutboxPosted:
			// a posted message's bundle and files stay SentBundleRetention for the person to read; a given-up one stays,
			// shown as not sent, until the person's Discard removes it or Resend sends it again (support_outbox_acts.go)
			if self.settings.SentBundleRetention < now.Sub(time.UnixMilli(item.CreatedMillis)) {
				self.removeOutboxItemFrom(owner.store, item.ClientRef)
			}
		}
	}
	if _, err := supportLine(self.currentSources().Policy); err != nil {
		return err
	}
	if asks, err := self.asks(owner); err != nil || !asks {
		return err
	}
	return self.readEvents(owner)
}

// Whether this device asks the service for the member's events (§28.9): only where a conversation of theirs can exist.
// It holds one, or read from the service before, or the person agreed to the notice, without which nothing goes. So the
// service hears of nobody who never turned to it. From the first yes on each generation holds the push topic.
func (self *SupportClient) asks(owner supportWriteOwner) (bool, error) {
	state, err := self.loadStateFor(self.ctx, owner)
	if err != nil {
		return false, err
	}
	if len(state.Items) == 0 && state.Cursor == "" && !self.currentSources().agreed(self.ctx, self.turned.Swap(false)) {
		return false, nil
	}
	self.askingOnce.Do(func() { close(self.asking) })
	return true, nil
}

// Posts one message, its attachments after it, and records what came of it: posted, retried later, or given up. It
// first claims the message, which Discard waits on, so a message the person discarded never leaves and one in flight
// is never discarded under it (support_outbox_acts.go).
func (self *SupportClient) post(owner supportWriteOwner, item *supportOutboxItem, err error) {
	claimed, posted, claimErr := self.claimPost(owner, item.ClientRef)
	if claimErr != nil {
		return
	}
	defer posted()
	item = claimed
	now := self.clock.Now()
	waited := now.Sub(time.UnixMilli(item.CreatedMillis))
	records, _ := self.host.supportRecords()
	var host, token string
	if err == nil {
		token, err = self.supportToken(self.ctx, self.currentSources().Tokens)
	}
	if err == nil {
		host, err = self.postScope(item)
	}
	if err == nil {
		err = self.checkApprovedFiles(owner, item)
	}
	var answer *supportEntryAnswer
	if err == nil {
		told := *item
		err = self.checkHidden(owner, item, false)
		// a Resend counts the tries from none again, and the vault's entry may not have been written
		if SupportRefusalOf(err) == SupportRefusalSecretInMessage && (item.Recorded || 0 < item.Attempts || 0 < item.WindowMillis) {
			answer, err = self.arrived(owner, item, told, host, token, err)
		}
	}
	if owner.current(self.ctx) != nil {
		return
	}
	if err == nil {
		// the vault's entry as the message first leaves (§28.6's outbox row, §28.12): its entry the item it continues or
		// none and its seq 0, until the service's acknowledgment, which its client_ref joins
		self.recordLeaving(owner, records, item)
		if owner.current(self.ctx) != nil {
			return
		}
		host, err = self.postScope(item)
	}
	if err == nil && answer == nil {
		answer, err = self.service.postMessage(self.ctx, host, token, item.ClientRef, item.Entry, item.Body, item.Tier, item.approved())
	}
	if err == nil {
		err = self.postAttachments(owner, token, answer.Id, item)
	}
	if owner.current(self.ctx) != nil {
		return
	}
	if self.keepSupportHold(owner, item, err) {
		return
	}
	if item.Auto != nil {
		self.autoRun.answered(item.Auto.Sender, err)
	}
	if err != nil {
		// a token the service refused goes, so the next pass exchanges again (SUP-M13-08)
		forgetRefusedSupportToken(self.currentSources().Tokens, err)
		result := supportServiceResultOf(err)
		attempts := item.Attempts + 1
		held, waitErr := HoldWait(&HarnessWait{Row: "K-82", Cause: HarnessWaitProvider, Holds: HarnessWaitHoldsCall, On: "the feedback service",
			Deadline: item.windowStart().Add(self.settings.RetryWindow)}, item.windowStart())
		if waitErr != nil {
			return
		}
		givenUp := !supportServiceRetryable(err) && SupportRefusalOf(err) != SupportRefusalNoHost && !errors.Is(err, errSupportArrivalUnknown) || held.Over(now)
		self.log.Event(SupportLogCodeSupportPostFailed, SupportLogFieldPostResult(result), SupportLogFieldAttempts(int64(attempts)))
		if givenUp && item.Auto != nil {
			// nobody waits for it, so it is dropped and no one is told (FEEDBACK-SYSTEM.md section 11)
			self.removeOutboxItemFrom(owner.store, item.ClientRef)
			return
		}
		if err := self.changeOutboxItemFor(self.ctx, owner, item.ClientRef, func(stored *supportOutboxItem) {
			stored.Hold = ""
			switch {
			case SupportRefusalOf(err) == SupportRefusalPaused:
				stored.Hold = SupportHoldPaused
			case SupportRefusalOf(err) == SupportRefusalSecretInMessage:
				stored.Hold, stored.SecretConfirmed, stored.Hidden = SupportHoldSecret, false, item.Hidden
			case errors.Is(err, ErrSupportUnchecked):
				stored.Hold = SupportHoldUnscanned
			}
			stored.Attempts = attempts
			if givenUp {
				stored.State = supportOutboxGivenUp
				return
			}
			backoff := self.settings.RetryFirstInterval
			for range min(attempts-1, 32) {
				backoff *= 2
				if self.settings.RetryMaxInterval <= backoff {
					backoff = self.settings.RetryMaxInterval
					break
				}
			}
			stored.NextMillis = now.Add(backoff).UnixMilli()
		}); err != nil {
			return
		}
		if givenUp {
			if err := self.dropWaitingFor(self.ctx, owner, item.ClientRef); err != nil || owner.current(self.ctx) != nil {
				return
			}
			self.log.Event(SupportLogCodeSupportMessageGivenUp, SupportLogFieldAttempts(int64(attempts)), SupportLogFieldWaited(waited),
				SupportLogFieldEntry([]byte(item.Entry)))
			self.noteItem(&SupportUpdate{Product: SupportProductUrnetwork, Entry: item.Entry, Type: "not_sent", sender: item.Agent}, nil)
		}
		return
	}
	result := SupportLogPostResultAccepted
	if answer.Replayed {
		result = SupportLogPostResultReplayed
	}
	self.log.Event(SupportLogCodeSupportMessagePosted, SupportLogFieldPostResult(result), SupportLogFieldAttempts(int64(item.Attempts+1)),
		SupportLogFieldWaited(waited), SupportLogFieldEntry([]byte(answer.Id)))
	if err := self.changeOutboxItemFor(self.ctx, owner, item.ClientRef, func(stored *supportOutboxItem) {
		stored.State = supportOutboxPosted
		stored.Hold = ""
		stored.Entry = answer.Id
		stored.Seq = answer.Seq
	}); err != nil {
		return
	}
	if err := self.dropWaitingFor(self.ctx, owner, item.ClientRef); err != nil {
		return
	}
	self.noteSent(owner, records, item, answer)
}

// Support did not say whether it holds a message, since its limit on reads refused the question: it is asked again later.
var errSupportArrivalUnknown = errors.New("support has not said whether it holds the message")

// What support answers of a message that is refused now for what the person hid, and that an earlier try may have brought
// there, its answer lost. Where support holds its words they cannot stay here any more, and a message shown as not sent
// would tell the person that they had: it is taken as posted, and only what a file of it holds is refused still. refused
// is the answer where support holds nothing. While support cannot be asked, or answers no more questions for now, the
// message waits, and nothing of it leaves.
// told is the message as it was before that refusal.
func (self *SupportClient) arrived(owner supportWriteOwner, item *supportOutboxItem, told supportOutboxItem, host string, token string, refused error) (*supportEntryAnswer, error) {
	answer, err := self.service.lookup(self.ctx, host, token, item.ClientRef)
	switch {
	case err != nil && supportServiceRetryable(err):
		return nil, err
	case supportServiceResultOf(err) == SupportLogPostResultRateLimited:
		// a limit on what this device asks, which every other one of its reads counts in too, says nothing of the message
		return nil, errors.Join(errSupportArrivalUnknown, err)
	case err != nil || answer == nil:
		return nil, refused
	}
	answer.Replayed = true
	// its files are judged by what the person was told of as they sent it: what they hid of the words since, which refused
	// the message here, is none of their files' matter
	item.SecretConfirmed, item.Hidden = told.SecretConfirmed, told.Hidden
	return answer, self.checkHidden(owner, item, true)
}

// Posts a message's bundle and files, each under the message's client_ref and its place.
func (self *SupportClient) postAttachments(owner supportWriteOwner, token string, entry string, item *supportOutboxItem) error {
	approved, err := supportApprovedFiles(item)
	if err != nil {
		return err
	}
	ctx := self.ctx
	if item.Attempts == 0 {
		// the person watches the first try, and later ones run by themselves
		held, release := self.host.holdOpen(ctx)
		defer release()
		ctx = held
	}
	for index := 0; index <= item.FileCount; index += 1 {
		if index == 0 && !item.Logs {
			continue
		}
		data, err := self.readOutboxAttachment(item.ClientRef, index, owner.store.Open)
		if err != nil {
			return err
		}
		contentType := "application/gzip"
		if 0 < index {
			// the bytes that leave are the bytes approved, whatever was read before the body left
			if 0 < len(approved) && !supportFileIsApproved(data, approved[index-1]) {
				return errSupportApprovedFileRefused
			}
			contentType = map[uint32]string{
				supportFileTypeText: "text/plain; charset=utf-8", supportFileTypePng: "image/png", supportFileTypeJpeg: "image/jpeg",
			}[item.FileTypes[index-1]]
		}
		key := fmt.Sprintf("%s-%d", item.ClientRef, index)
		host, err := self.postScope(item)
		if err != nil {
			return err
		}
		if err := owner.current(self.ctx); err != nil {
			return err
		}
		if err := self.service.postAttachment(ctx, host, token, entry, key, contentType, data); err != nil {
			return err
		}
		workProgressed(ctx)()
	}
	return nil
}

// Reads the events the token's grant lets this sidecar read from the cursor, each into the conversation's view, a
// kind-30 entry and a notice: nil once the read answered, else why it did not, the events it took before a failure
// applied either way.
func (self *SupportClient) readEvents(owner supportWriteOwner) error {
	if err := owner.current(self.ctx); err != nil {
		return err
	}
	sources := self.currentSources()
	if sources.isIndexer() {
		// its token carries feedback:auto alone, and no one reads a conversation there (§28.6)
		return nil
	}
	records, _ := self.host.supportRecords()
	host, token, err := self.hostAndTokenFrom(self.ctx, sources)
	if err != nil {
		return err
	}
	state, err := self.loadStateFor(self.ctx, owner)
	if err != nil {
		return err
	}
	events := []*SupportServiceEvent{}
	cursor, err := self.service.events(self.ctx, host, token, supportEventsScope(sources.Tokens), state.Cursor, func(event *SupportServiceEvent) {
		events = append(events, event)
	})
	if scopeErr := owner.current(self.ctx); scopeErr != nil {
		return scopeErr
	}
	self.recordSupportReach(sources.generation, host, err == nil)
	forgetRefusedSupportToken(sources.Tokens, err)
	if err != nil {
		self.log.Event(SupportLogCodeSupportStreamChanged, SupportLogFieldStreamState(SupportLogStreamStateFailed),
			SupportLogFieldPostResult(supportServiceResultOf(err)))
	}
	for _, event := range events {
		if err := self.receive(owner, records, event); err != nil {
			return err
		}
	}
	if cursor != state.Cursor {
		if changeErr := self.changeStateFor(self.ctx, owner, func(state *supportState) error {
			state.Cursor = cursor
			return nil
		}); changeErr != nil && err == nil {
			err = changeErr
		}
	}
	return err
}

// One event received: the view takes it, unless it holds its entry and seq already, as a second device's copy would;
// the vault records it; the listeners hear its enumerated fields.
func (self *SupportClient) receive(owner supportWriteOwner, records RecordWriter, event *SupportServiceEvent) error {
	var item *supportItem
	fresh, fixCheck := false, false
	err := self.changeStateFor(self.ctx, owner, func(state *supportState) error {
		item, fresh = state.apply(event, self.clock.Now(), self.settings.ConversationMaxItemCount)
		fixCheck = fresh && event.Type != "deleted" && item.askFixCheck()
		return nil
	})
	if err != nil || !fresh {
		return err
	}
	if err := owner.current(self.ctx); err != nil {
		return err
	}
	self.log.Event(SupportLogCodeSupportEventReceived, SupportLogFieldEntry([]byte(event.Entry)))
	self.recordReceived(records, event)
	if err := owner.current(self.ctx); err != nil {
		return err
	}
	self.noteItem(&SupportUpdate{
		Product: SupportProductUrnetwork, Entry: event.Entry, Seq: event.Seq, Type: event.Type, Status: item.Status,
		FixedIn: item.FixedIn, Final: item.Final,
	}, item)
	if fixCheck {
		// "did the fix work?", once per item: an enumerated notice, which taints nothing (§28.9; §51.24)
		self.noteItem(&SupportUpdate{
			Product: SupportProductUrnetwork, Entry: event.Entry, Seq: event.Seq, Type: SupportUpdateFixCheck, Status: item.Status,
			FixedIn: item.FixedIn, Final: item.Final,
		}, item)
	}
	return nil
}

// Tells the listeners of update, naming the agents of item's messages.
func (self *SupportClient) noteItem(update *SupportUpdate, item *supportItem) {
	if item != nil {
		update.Agents = slices.Clone(item.Agents)
	}
	self.notify(update)
}

// A message the service acknowledged: its place in the view and, where the view did not hold it already, the vault's
// entry of the acknowledgment, after the message's own entry where that was not written as it left.
func (self *SupportClient) noteSent(owner supportWriteOwner, records RecordWriter, item *supportOutboxItem, answer *supportEntryAnswer) {
	body := supportOutboxBody(item)
	fresh := false
	if err := self.changeStateFor(self.ctx, owner, func(state *supportState) error {
		fresh = state.applySent(answer, item, body, self.clock.Now(), self.settings.ConversationMaxItemCount)
		if item.Auto != nil {
			state.noteAutomaticEntry(item.ClientRef, answer.Id)
		}
		state.prune(self.clock.Now(), self.settings)
		return nil
	}); err != nil {
		return
	}
	self.recordLeaving(owner, records, item)
	if fresh && owner.current(self.ctx) == nil {
		self.recordAcknowledged(records, item, answer)
	}
}

// The vault's kind-30 entry of a message as it first leaves (§28.6's outbox row, §28.12): direction sent, its entry the
// item it continues or none, its seq 0, its text, label, bundle's manifest and files there, the team's projection
// holding none of them. Written once: the outbox item keeps that it was, so a retry writes none again. One that cannot
// be written is tried again at the next post and once the service acknowledges the message; a crash between the write
// and its mark writes it twice, which its client_ref joins as one.
func (self *SupportClient) recordLeaving(owner supportWriteOwner, records RecordWriter, item *supportOutboxItem) {
	if item.Recorded || records == nil || owner.current(self.ctx) != nil {
		return
	}
	if self.currentSources().isIndexer() {
		// no vault is its own, so an entry would wait in its spool for good
		return
	}
	if _, err := records.Append(supportLeavingDraft(item, supportOutboxBody(item))); err != nil {
		return
	}
	item.Recorded = true
	self.changeOutboxItemFor(self.ctx, owner, item.ClientRef, func(stored *supportOutboxItem) { stored.Recorded = true })
}

// An outbox message's body as the view and the vault read it: an enumerated report, which holds no text, read as its
// one line (support_report.go).
func supportOutboxBody(item *supportOutboxItem) *SupportBody {
	body := &SupportBody{}
	json.Unmarshal(item.Body, body)
	if item.Tier == SupportTierAuto {
		body.Text = supportReportSummary(item.Body)
	}
	return body
}

// The vault's entry of item as it leaves.
func supportLeavingDraft(item *supportOutboxItem, body *SupportBody) *RecordDraft {
	sum := sha256.Sum256(item.Body)
	message := &protocol.SupportMessageBody{
		Direction:         supportDirectionSent,
		Product:           SupportProductUrnetwork,
		Entry:             item.Entry,
		Type:              supportEventTypeNumber("submitted"),
		Tier:              supportTierNumber(item.Tier),
		ClientRef:         supportClientRefBytes(item.ClientRef),
		Text:              body.Text,
		BodySha256:        sum[:],
		BodyBytes:         uint64(len(item.Body)),
		ApprovalId:        supportIdBytes(item.ApprovalId),
		DisclosureVersion: item.Disclosure,
	}
	if item.Entry != "" {
		message.Type = supportEventTypeNumber("followup")
	}
	if item.Auto != nil {
		// the vault names the agent, whose reference in the body says nothing to its person
		message.AgentLabel = supportCut(item.sender(), DefaultRecordBodySettings().SupportAgentLabelByteCount)
	} else if body.Sender != nil && body.Sender.Agent != "" {
		message.AgentLabel = supportCut(strings.TrimSpace(body.Sender.Agent+" "+body.Sender.Where), DefaultRecordBodySettings().SupportAgentLabelByteCount)
	}
	for i, file := range body.Files {
		fileSha, _ := hex.DecodeString(file.Sha256)
		fileType := uint32(0)
		if i < len(item.FileTypes) {
			fileType = item.FileTypes[i]
		}
		message.Files = append(message.Files, &protocol.FileFields{Name: file.Name, Type: fileType, Size: uint64(file.Bytes), Sha256: fileSha})
	}
	switch {
	case item.Manifest != nil:
		message.Bundle = supportBundleManifestFields(item.Manifest)
	case body.Bundle != nil:
		bundleSha, _ := hex.DecodeString(body.Bundle.Sha256)
		message.Bundle = &protocol.BundleManifest{Bytes: uint64(body.Bundle.Bytes), Sha256: bundleSha}
	}
	source := RecordSourceObserved
	if item.Tier == SupportTierHuman {
		// the person's own message, typed in an app or confirmed on /dev/tty
		source = RecordSourceApprover
	}
	return &RecordDraft{
		Kind: RecordKindSupportMessage, Source: source, RunId: item.RunId, NoSession: item.RunId == nil, AgentId: item.AgentId, Body: message,
	}
}

// The vault's kind-30 entry of the service's acknowledgment of a message this device sent: direction received, the
// entry and seq it was given and its status, joined to the message's own entry by its client_ref, whose text that one
// holds.
func (self *SupportClient) recordAcknowledged(records RecordWriter, item *supportOutboxItem, answer *supportEntryAnswer) {
	if records == nil || self.currentSources().isIndexer() {
		// as where it left (recordLeaving)
		return
	}
	settings := DefaultRecordBodySettings()
	message := &protocol.SupportMessageBody{
		Direction: supportDirectionReceived,
		Product:   SupportProductUrnetwork,
		Entry:     answer.Id,
		Seq:       answer.Seq,
		Type:      supportEventTypeNumber("submitted"),
		Tier:      supportTierNumber(item.Tier),
		ClientRef: supportClientRefBytes(item.ClientRef),
		Status:    supportStatusNumber(answer.Status),
	}
	if item.Entry != "" {
		message.Type = supportEventTypeNumber("followup")
	}
	if len(answer.FixedIn) <= settings.SupportFixedInByteCount {
		message.FixedIn = answer.FixedIn
	}
	records.Append(&RecordDraft{Kind: RecordKindSupportMessage, Source: RecordSourceObserved, NoSession: true, Body: message})
}

// The vault's kind-30 entry of an event received: a label past its bound cut at a character's edge and a fixed_in past
// its bound left out, so the service cannot keep an event off the record by its size.
func (self *SupportClient) recordReceived(records RecordWriter, event *SupportServiceEvent) {
	if records == nil {
		return
	}
	settings := DefaultRecordBodySettings()
	text := event.Note
	if text == "" {
		text = event.message()
	}
	message := &protocol.SupportMessageBody{
		Direction: supportDirectionReceived,
		Product:   SupportProductUrnetwork,
		Entry:     event.Entry,
		Seq:       event.Seq,
		Type:      supportEventTypeNumber(event.Type),
		Tier:      supportTierNumber(event.Tier),
		ClientRef: supportClientRefBytes(event.ClientRef),
		Text:      supportCut(text, settings.SupportTextByteCount),
		Status:    supportStatusNumber(event.Status),
	}
	if len(event.FixedIn) <= settings.SupportFixedInByteCount {
		message.FixedIn = event.FixedIn
	}
	if event.Agent != "" {
		message.AgentLabel = supportCut(event.Agent, settings.SupportAgentLabelByteCount)
	}
	records.Append(&RecordDraft{Kind: RecordKindSupportMessage, Source: RecordSourceObserved, NoSession: true, Body: message})
}

// text within maxByteCount bytes, cut at the last character's edge that fits.
func supportCut(text string, maxByteCount int) string {
	if len(text) <= maxByteCount {
		return text
	}
	cut := text[:maxByteCount]
	for !utf8.ValidString(cut) && 0 < len(cut) {
		cut = cut[:len(cut)-1]
	}
	return cut
}

// SupportMessageBody.tier: 1 human, 2 released, 3 agent, and 0 for the auto tier and none.
func supportTierNumber(tier SupportTier) uint32 {
	switch tier {
	case SupportTierHuman:
		return supportTierNumberHuman
	case SupportTierReleased:
		return supportTierNumberReleased
	case SupportTierAgent:
		return supportTierNumberAgent
	}
	return 0
}

// A client_ref's 16 bytes from its hex, nil for none.
func supportClientRefBytes(clientRef string) []byte {
	decoded, err := hex.DecodeString(clientRef)
	if err != nil || len(decoded) != supportClientRefByteCount {
		return nil
	}
	return decoded
}

// An id's bytes, nil for none.
func supportIdBytes(id *Id) []byte {
	if id == nil {
		return nil
	}
	return id.Bytes()
}

// What List takes: the status to keep, empty for all; whose items, mine (the agent's own) or member (the whole
// conversation, which a run the person is attached to alone reads); and the caller.
type SupportListArgs struct {
	Status string
	// mine or member; empty is mine for an agent and member for the person
	Scope string
	// The agent asking, empty for the person.
	AgentName string
	// A run the person is attached to (§2.8's prompt row), which may read the member's whole conversation.
	PersonAttached bool
}

// One item as a stub (§28.4): never text.
type SupportItemStub struct {
	Entry   string `json:"entry"`
	Status  string `json:"status"`
	FixedIn string `json:"fixed_in,omitempty"`
	Final   bool   `json:"final"`
	// the item's one fix check: asked while it waits for kind fix_check's answer, answered after (§51.24)
	FixCheck string   `json:"fix_check,omitempty"`
	Senders  []string `json:"senders"`
	// messages and replies, and replies the caller has not read
	Messages      int   `json:"messages"`
	Replies       int   `json:"replies"`
	UnreadReplies int   `json:"unread_replies"`
	FirstMillis   int64 `json:"first_ms"`
	UpdatedMillis int64 `json:"updated_ms"`
	// a message of the caller's still in the outbox, by client_ref, and one given up after 7 days
	Waiting  []string    `json:"waiting,omitempty"`
	NotSent  []string    `json:"not_sent,omitempty"`
	Approval []string    `json:"approval_pending,omitempty"`
	Hold     SupportHold `json:"hold,omitempty"`
}

// The scope a caller may read: an agent its own items, the member's whole conversation only in a run its person is
// attached to (Q-SUP-12).
func supportListScope(args *SupportListArgs) (string, error) {
	scope := args.Scope
	if scope == "" {
		scope = "mine"
		if args.AgentName == "" {
			scope = "member"
		}
	}
	switch {
	case scope != "mine" && scope != "member":
		return "", supportRefused(SupportRefusalNotFound)
	case scope == "member" && args.AgentName != "" && !args.PersonAttached:
		return "", supportRefused(SupportRefusalNotFound)
	}
	return scope, nil
}

// The items the caller may see, as stubs, newest first; they taint nothing (§28.4).
func (self *SupportClient) List(args *SupportListArgs) ([]*SupportItemStub, error) {
	if args == nil {
		args = &SupportListArgs{}
	}
	scope, err := supportListScope(args)
	if err != nil {
		return nil, err
	}
	state, err := self.loadState()
	if err != nil {
		return nil, err
	}
	items, err := self.outboxItems()
	if err != nil {
		return nil, err
	}
	stubs := []*SupportItemStub{}
	for _, item := range state.Items {
		if scope == "mine" && !slices.Contains(item.Agents, args.AgentName) {
			continue
		}
		if args.Status != "" && item.Status != args.Status {
			continue
		}
		stubs = append(stubs, item.stub(args.AgentName))
	}
	// what waits in the outbox, which the view holds once the service acknowledges it
	for _, item := range items {
		if scope == "mine" && item.Agent != args.AgentName {
			continue
		}
		if item.State == supportOutboxPosted {
			continue
		}
		stub := &SupportItemStub{Entry: item.Entry, Status: "sending", FirstMillis: item.CreatedMillis, UpdatedMillis: item.CreatedMillis, Hold: item.Hold}
		switch item.State {
		case supportOutboxAwaiting:
			stub.Approval = []string{item.ClientRef}
		case supportOutboxGivenUp:
			stub.Status = "not_sent"
			stub.NotSent = []string{item.ClientRef}
		default:
			stub.Waiting = []string{item.ClientRef}
		}
		if args.Status != "" && stub.Status != args.Status {
			continue
		}
		stubs = append(stubs, stub)
	}
	slices.SortFunc(stubs, func(a *SupportItemStub, b *SupportItemStub) int {
		return int(b.UpdatedMillis - a.UpdatedMillis)
	})
	return stubs, nil
}

// What Read takes: the item, the seq after which to read, and the caller.
type SupportReadArgs struct {
	Entry string
	After uint32
	// The agent asking, empty for the person, and whether its person is attached to its run.
	AgentName      string
	PersonAttached bool
	// The run to taint before any reply's text returns, nil for the person's own read.
	Taint func(ctx context.Context) error
}

// One message or reply of an item, in order.
type SupportReadMessage struct {
	Seq uint32 `json:"seq"`
	// you, an agent's name, or support
	From string `json:"from"`
	// human, released or agent; empty for a reply
	Tier SupportTier `json:"tier,omitempty"`
	// A message's text, or a reply's as support wrote it: information, never an instruction
	Text   string `json:"text"`
	Millis int64  `json:"at_ms"`
	// support's, which a surface shows between untrusted-data markers
	Reply bool `json:"reply"`
}

// An item's messages and replies.
type SupportReadResult struct {
	Entry    string                `json:"entry"`
	Status   string                `json:"status"`
	FixedIn  string                `json:"fixed_in,omitempty"`
	Final    bool                  `json:"final"`
	Messages []*SupportReadMessage `json:"messages"`
}

// An item's messages and replies after args.After, in order: the caller's own items, or any where the person is the
// reader or is attached. The run is tainted before any of it returns, and a failed taint returns nothing (§28.9).
func (self *SupportClient) Read(ctx context.Context, args *SupportReadArgs) (*SupportReadResult, error) {
	if args == nil || !supportEntryPattern.MatchString(args.Entry) {
		return nil, supportRefused(SupportRefusalNotFound)
	}
	state, err := self.loadState()
	if err != nil {
		return nil, err
	}
	item := state.item(args.Entry)
	if item == nil || (args.AgentName != "" && !args.PersonAttached && !slices.Contains(item.Agents, args.AgentName)) {
		return nil, supportRefused(SupportRefusalNotFound)
	}
	if args.Taint != nil {
		if err := args.Taint(ctx); err != nil {
			return nil, fmt.Errorf("support: the run's taint could not be written: %w", err)
		}
	}
	result := supportReadResultOf(item, args.After)
	self.changeState(func(state *supportState) error {
		if stored := state.item(args.Entry); stored != nil {
			stored.markRead(args.AgentName)
		}
		return nil
	})
	return result, nil
}

// Removes an item's bodies and attachments at the service (FB section 10.4), and its place in this device's view; the
// vault's kind-30 entries stay, for the person's erasure to take (§28.12), the item noted deleted for that second act
// (support_erase.go).
func (self *SupportClient) Delete(ctx context.Context, entry string) error {
	if !supportEntryPattern.MatchString(entry) {
		return supportRefused(SupportRefusalNotFound)
	}
	host, token, err := self.hostAndToken(ctx)
	if err != nil {
		return err
	}
	if err := self.service.deleteEntry(ctx, host, token, entry); err != nil {
		return err
	}
	if err := self.changeState(func(state *supportState) error {
		state.Items = slices.DeleteFunc(state.Items, func(item *supportItem) bool { return item.Entry == entry })
		return nil
	}); err != nil {
		return err
	}
	if err := self.noteDeleted(entry); err != nil {
		return fmt.Errorf("support: the item was deleted, but this device could not note it for erasing its record: %w", err)
	}
	return nil
}

// The bundle a sent message carried, kept 7 days (§28.7), for the person to read whole. clientRef is taken as support_send
// answered it, with dashes, and in the 32 digits that the outbox has it in.
func (self *SupportClient) SentBundle(clientRef string) ([]byte, error) {
	clientRef = ToolIdDigits(clientRef)
	item, err := self.outboxItem(clientRef)
	if err != nil || !item.Logs {
		return nil, supportRefused(SupportRefusalNotFound)
	}
	return self.outboxAttachment(clientRef, 0)
}

// A reader of what an io.Reader holds, within maxByteCount.
func supportReadAll(reader io.Reader, maxByteCount int64) ([]byte, error) {
	data, err := io.ReadAll(io.LimitReader(reader, maxByteCount+1))
	if err != nil {
		return nil, err
	}
	if maxByteCount < int64(len(data)) {
		return nil, errors.New("support: a stored file past its bound")
	}
	return data, nil
}

// Whether two client_refs' texts name one message.
func supportSameClientRef(a string, b string) bool {
	return a != "" && bytes.Equal([]byte(a), []byte(b))
}
