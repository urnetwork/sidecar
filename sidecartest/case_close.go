// The close every end-to-end case shares (INTEGRATION.md 10.3 and 10.8 item 4): ten checks, each either turned on with
// something to read or left out with a reason, so a case says in one place what it proves and what it does not. A check
// nobody declared fails the case, and so does one that read nothing: a scan of no log and a ledger with no line pass
// every time, and prove nothing.
//
// A case makes its CaseClose before anything else, so its last reading, what is left, runs after everything the case
// opened has closed. It names each check's sources as it opens them, and calls CheckWorld once its steps are done and
// its stores still answer. The receipt it prints says, by check, what was read or why nothing was.
//
// The parts it is made of stand in files of their own: case_close_effects.go (exactly once, the money, the record, the
// screen), case_close_surprises.go and case_close_leftovers.go.

package sidecartest

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"os"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/urnetwork/sidecar/caseexample"
)

// One of 10.3's ten checks.
type CaseCheck string

const (
	// No canary and no key where a server, a log or a push could show it (I-2).
	CaseCheckPrivacy CaseCheck = "privacy"
	// Every stored and carried value has its row in metadata_list.yml (I-18).
	CaseCheckMetadata CaseCheck = "metadata"
	// Each write, message, charge and approval landed once.
	CaseCheckOnce CaseCheck = "once"
	// The ledgers reconcile with what the clients did.
	CaseCheckMoney CaseCheck = "money"
	// The vault and the team record hold what happened, in order, verified, and nothing else.
	CaseCheckRecord CaseCheck = "record"
	// Every device of the person says what happened.
	CaseCheckScreen CaseCheck = "screen"
	// No alarm, error or watchdog the case did not cause.
	CaseCheckSurprises CaseCheck = "surprises"
	// No process, listener, lease, file or goroutine of the case remains.
	CaseCheckLeftovers CaseCheck = "leftovers"
	// The case ended inside its bound.
	CaseCheckBounds CaseCheck = "bounds"
	// What a replay needs is in the run's record.
	CaseCheckReplay CaseCheck = "replay"
)

// The ten, in 10.3's order.
func CaseChecks() []CaseCheck {
	return []CaseCheck{
		CaseCheckPrivacy, CaseCheckMetadata, CaseCheckOnce, CaseCheckMoney, CaseCheckRecord,
		CaseCheckScreen, CaseCheckSurprises, CaseCheckLeftovers, CaseCheckBounds, CaseCheckReplay,
	}
}

// A call a harness piece was not scripted for. Match it with errors.Is; CaseUnscriptedError names the call.
var ErrCaseUnscripted = errors.New("the harness was not scripted for this call")

// One refused call: which piece, which call, and why.
type CaseUnscriptedError struct {
	Piece string
	Call  string
	Why   string
}

func (self *CaseUnscriptedError) Error() string {
	return fmt.Sprintf("%s: %s: %v: %s", self.Piece, self.Call, ErrCaseUnscripted, self.Why)
}

func (self *CaseUnscriptedError) Unwrap() error {
	return ErrCaseUnscripted
}

// One call to a harness piece, as its log keeps it.
type CaseCall struct {
	At     time.Time
	Piece  string
	Call   string
	Detail string
	// What refused or failed it, empty for a call that did what it says.
	Err string
}

func (self *CaseCall) String() string {
	line := fmt.Sprintf("%s %s: %s", self.At.UTC().Format("15:04:05.000"), self.Piece, self.Call)
	if self.Detail != "" {
		line += " " + self.Detail
	}
	if self.Err != "" {
		line += " (" + self.Err + ")"
	}
	return line
}

// Every call to the pieces that share it, in order. Safe for concurrent use.
type CaseLog struct {
	stateLock sync.Mutex
	calls     []*CaseCall
}

func NewCaseLog() *CaseLog {
	return &CaseLog{}
}

// Keeps one call. err nil means it did what it says.
func (self *CaseLog) Add(piece string, call string, detail string, err error) {
	kept := &CaseCall{At: time.Now(), Piece: piece, Call: call, Detail: detail}
	if err != nil {
		kept.Err = err.Error()
	}
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.calls = append(self.calls, kept)
}

// The calls so far, oldest first.
func (self *CaseLog) Calls() []*CaseCall {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	return slices.Clone(self.calls)
}

// What the close needs of a test: a testing.TB, or a recorder in the close's own tests.
type CaseReporter interface {
	Helper()
	Cleanup(func())
	Failed() bool
	Skipped() bool
	Logf(format string, args ...any)
	Errorf(format string, args ...any)
}

type CaseCloseSettings struct {
	// How long the case may run: 10.3's five minutes for a P0 test's leg-run on stack, ten for any other's.
	Bound time.Duration
	// How long one source may take to read.
	ProbeTimeout time.Duration
	// How long what is left may take to go, and how often it is looked at meanwhile: an exiting goroutine and a
	// closing descriptor have no hook to wait on.
	SettleTimeout  time.Duration
	SettleInterval time.Duration
	// Why the case may keep nothing in the object store, "" where it must have. What it does keep is guarded alike.
	NoObjectsReason string
	// The most findings one check prints; the rest are counted.
	FindingLimit int
	// The most calls a failed case prints from the log, its newest.
	DumpCallCount int
	// What counts as left. nil reads nothing, and the check cannot be turned on.
	Leftovers *CaseLeftoversSettings
}

// A P0 case's settings.
func DefaultCaseCloseSettings() *CaseCloseSettings {
	return &CaseCloseSettings{
		Bound:          5 * time.Minute,
		ProbeTimeout:   60 * time.Second,
		SettleTimeout:  30 * time.Second,
		SettleInterval: 20 * time.Millisecond,
		FindingLimit:   20,
		DumpCallCount:  80,
		Leftovers:      DefaultCaseLeftoversSettings(),
	}
}

// What one source showed: how much was looked at, and what is wrong with it.
type CaseReading struct {
	// What had to be there, by name. A count of zero is a finding: the source read nothing.
	counts map[string]int
	// What is worth saying and may be zero.
	notes    map[string]string
	findings []string
}

func NewCaseReading() *CaseReading {
	return &CaseReading{counts: map[string]int{}, notes: map[string]string{}}
}

// Adds count to what was looked at under name.
func (self *CaseReading) Looked(name string, count int) {
	self.counts[name] += count
}

// Something the receipt carries that may be empty.
func (self *CaseReading) Note(name string, value string) {
	self.notes[name] = value
}

// Something wrong.
func (self *CaseReading) Findf(format string, args ...any) {
	self.findings = append(self.findings, fmt.Sprintf(format, args...))
}

func (self *CaseReading) Findings() []string {
	return slices.Clone(self.findings)
}

// Reads one source of a check. An error is a source that did not read, which fails the check as a finding does.
type CaseRead func(ctx context.Context) (*CaseReading, error)

type caseProbe struct {
	check CaseCheck
	name  string
	read  CaseRead
}

// What the receipt says of one check.
type CaseCheckReceipt struct {
	// on, or left_out.
	State  string `json:"state"`
	Reason string `json:"reason,omitempty"`
	// By source and name.
	Looked   map[string]int    `json:"looked,omitempty"`
	Notes    map[string]string `json:"notes,omitempty"`
	Findings int               `json:"findings,omitempty"`
}

// What a case's close found, printed as one line.
type CaseReceipt struct {
	Case    string                          `json:"case"`
	Passed  bool                            `json:"passed"`
	Seconds float64                         `json:"seconds"`
	Checks  map[CaseCheck]*CaseCheckReceipt `json:"checks"`
}

// The receipt's marker at the start of its line, which a runner reads.
const CaseReceiptMarker = "SIDECAR_E2E_CLOSE"

const (
	caseStateOn      = "on"
	caseStateLeftOut = "left_out"
)

// A case's shared close. Safe for concurrent use.
type CaseClose struct {
	reporter CaseReporter
	caseId   string
	settings *CaseCloseSettings
	log      *CaseLog
	start    time.Time

	effects   *CaseEffects
	ledgers   *CaseLedgers
	records   *CaseRecords
	screens   *CaseScreens
	surprises *CaseSurprises
	// nil when the settings read none
	leftovers *CaseLeftovers
	// what the person typed and saw, for the case's example
	steps *caseexample.Recorder

	// fires at the bound, to dump the world while it still stands, and what its firing closes
	stallTimer *time.Timer
	stallDone  chan struct{}

	stateLock sync.Mutex
	// why each check left out is, by check
	checkReasons map[CaseCheck]string
	// what reads while the world stands, and what reads once all of it has closed
	worldProbes []*caseProbe
	afterProbes []*caseProbe
	receipts    map[CaseCheck]*CaseCheckReceipt
	findings    map[CaseCheck][]string
	replays     map[string]string
	// what the case planted in its own words, by kind (Plant)
	kindPlants map[string][]string
	dumps      []func() string
	worldRead  bool
	finished   bool
	stalled    bool
	// what was made off the case's clock (Untimed), how long that took in all, whether some is under way, and whether the
	// stall's timer waits for it
	untimed         []string
	untimedDuration time.Duration
	untiming        bool
	stallHeld       bool
}

// caseId's close, which must be the first thing the case makes: what stands now is not the case's, and what the case
// adds must be gone when it ends. reporter's cleanup reads the last of it and prints the receipt. settings nil takes a
// P0's.
func NewCaseClose(reporter CaseReporter, caseId string, settings *CaseCloseSettings) *CaseClose {
	reporter.Helper()
	if settings == nil {
		settings = DefaultCaseCloseSettings()
	}
	log, steps := NewCaseLog(), caseexample.NewRecorder()
	self := &CaseClose{
		reporter:     reporter,
		caseId:       caseId,
		settings:     settings,
		log:          log,
		start:        time.Now(),
		effects:      newCaseEffects(log),
		ledgers:      newCaseLedgers(log),
		records:      newCaseRecords(log),
		screens:      newCaseScreens(log, steps),
		surprises:    newCaseSurprises(log),
		steps:        steps,
		checkReasons: map[CaseCheck]string{},
		receipts:     map[CaseCheck]*CaseCheckReceipt{},
		findings:     map[CaseCheck][]string{},
		replays:      map[string]string{},
		kindPlants:   map[string][]string{},
		stallDone:    make(chan struct{}),
	}
	if settings.Leftovers != nil {
		self.leftovers = newCaseLeftovers(log, settings.Leftovers)
	}
	self.stallTimer = time.AfterFunc(settings.Bound, self.stall)
	reporter.Cleanup(self.finish)
	return self
}

// Every call the close and its parts took.
func (self *CaseClose) Log() *CaseLog {
	return self.log
}

// What must land exactly once.
func (self *CaseClose) Effects() *CaseEffects {
	return self.effects
}

// What the ledgers must come to.
func (self *CaseClose) Ledgers() *CaseLedgers {
	return self.ledgers
}

// What the vault and the team record must hold.
func (self *CaseClose) Records() *CaseRecords {
	return self.records
}

// What each device showed.
func (self *CaseClose) Screens() *CaseScreens {
	return self.screens
}

// What the person typed at a terminal, for the case's example. What the devices showed it hears from Screens.
func (self *CaseClose) Steps() *caseexample.Recorder {
	return self.steps
}

// The alarms, errors and watchdogs seen, and which of them the case caused.
func (self *CaseClose) Surprises() *CaseSurprises {
	return self.surprises
}

// What must be gone once the case has closed, nil when the settings read none.
func (self *CaseClose) Leftovers() *CaseLeftovers {
	return self.leftovers
}

// Leaves check out of the case. reason says what about the case makes the check empty, or what is missing for it; it is
// printed on the receipt. A check with a source, or one left out twice, is refused.
func (self *CaseClose) LeaveOut(check CaseCheck, reason string) {
	self.reporter.Helper()
	why := func() string {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		if !slices.Contains(CaseChecks(), check) {
			return "10.3 has no such check"
		}
		if strings.TrimSpace(reason) == "" {
			return "a check is left out only with a reason"
		}
		if _, leftOut := self.checkReasons[check]; leftOut {
			return "the check is already left out"
		}
		if self.hasProbeWithLock(check) {
			return "the check already has a source to read"
		}
		self.checkReasons[check] = reason
		return ""
	}()
	self.settle("leave out "+string(check), reason, why)
}

// Says why one source of a check that stays on has nothing to read in this case. The receipt carries it beside the check's
// other sources.
func (self *CaseClose) LeaveSourceOut(check CaseCheck, name string, reason string) {
	self.reporter.Helper()
	why := func() string {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		if !slices.Contains(CaseChecks(), check) {
			return "10.3 has no such check"
		}
		if name == "" || strings.TrimSpace(reason) == "" {
			return "a source is left out by its name and with a reason"
		}
		self.receiptWithLock(check).Notes[name+": "+caseStateLeftOut] = reason
		return ""
	}()
	self.settle("leave out "+string(check)+"'s "+name, reason, why)
}

// Whether the case left check out.
func (self *CaseClose) LeftOut(check CaseCheck) bool {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	_, leftOut := self.checkReasons[check]
	return leftOut
}

// Reads read for check while the world still stands, when the case calls CheckWorld: a store, a ledger, a device's
// screen.
func (self *CaseClose) Probe(check CaseCheck, name string, read CaseRead) {
	self.reporter.Helper()
	self.probe(check, name, read, false)
}

// Reads read for check once everything the case opened has closed: what a process left behind.
func (self *CaseClose) ProbeAfter(check CaseCheck, name string, read CaseRead) {
	self.reporter.Helper()
	self.probe(check, name, read, true)
}

func (self *CaseClose) probe(check CaseCheck, name string, read CaseRead, after bool) {
	self.reporter.Helper()
	why := func() string {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		if !slices.Contains(CaseChecks(), check) {
			return "10.3 has no such check"
		}
		if read == nil || name == "" {
			return "a source needs a name and something to read"
		}
		if reason, leftOut := self.checkReasons[check]; leftOut {
			return "the check is left out: " + reason
		}
		if self.finished || (self.worldRead && !after) {
			return "the check has already been read"
		}
		for _, probe := range slices.Concat(self.worldProbes, self.afterProbes) {
			if probe.check == check && probe.name == name {
				return "the check already has a source of that name"
			}
		}
		probe := &caseProbe{check: check, name: name, read: read}
		if after {
			self.afterProbes = append(self.afterProbes, probe)
		} else {
			self.worldProbes = append(self.worldProbes, probe)
		}
		return ""
	}()
	self.settle("read for "+string(check), name, why)
}

func (self *CaseClose) hasProbeWithLock(check CaseCheck) bool {
	return slices.ContainsFunc(slices.Concat(self.worldProbes, self.afterProbes), func(probe *caseProbe) bool {
		return probe.check == check
	})
}

// Logs a declaration, and fails the case with a CaseUnscriptedError when why refuses it.
func (self *CaseClose) settle(call string, detail string, why string) {
	self.reporter.Helper()
	if why == "" {
		self.log.Add("close", call, detail, nil)
		return
	}
	err := &CaseUnscriptedError{Piece: "close", Call: call + " (" + detail + ")", Why: why}
	self.log.Add("close", call, detail, err)
	self.reporter.Errorf("%s: %v", self.caseId, err)
}

// Turns on the checks whose parts the close holds itself: once, money, record and screen read what the case told
// Effects, Ledgers, Records and Screens; surprises reads Surprises; leftovers, bounds and replay read the process. Only
// those named are turned on, and the rest stay undeclared until a source or a reason is given.
func (self *CaseClose) TurnOn(checks ...CaseCheck) {
	self.reporter.Helper()
	for _, check := range checks {
		switch check {
		case CaseCheckOnce:
			self.Probe(check, "effects", self.effects.read)
		case CaseCheckMoney:
			self.Probe(check, "ledgers", self.ledgers.read)
			self.ProbeAfter(check, "closed ledgers", self.ledgers.readAfter)
		case CaseCheckRecord:
			self.Probe(check, "records", self.records.read)
		case CaseCheckScreen:
			self.Probe(check, "screens", self.screens.read)
		case CaseCheckSurprises:
			self.ProbeAfter(check, "surprises", self.surprises.read)
		case CaseCheckLeftovers:
			if self.leftovers == nil {
				self.settle("turn on "+string(check), "", "the close's settings say nothing of what counts as left")
				continue
			}
			self.ProbeAfter(check, "process", self.readLeftovers)
		case CaseCheckBounds:
			self.ProbeAfter(check, "clock", self.readBounds)
		case CaseCheckReplay:
			self.ProbeAfter(check, "run", self.readReplay)
		default:
			self.settle("turn on "+string(check), "", "the close has no source of its own for it: give one with Probe")
		}
	}
}

// Keeps one fact a replay needs: the seed, a repo's tip, a build, a fixture's version.
func (self *CaseClose) Replay(name string, value string) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.replays[name] = value
}

// What prints when the case stalls past its bound or fails, while the world still stands.
func (self *CaseClose) OnStall(dump func() string) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.dumps = append(self.dumps, dump)
}

// Runs work off the case's clock, and names it with the time it took in the bounds' receipt: a tool or a store of the
// test's own that a worker may as well be handed ready, as a program built from the source beside it. Nothing the product
// does goes in here. One within another is part of the outer.
func (self *CaseClose) Untimed(what string, work func()) {
	outer := func() bool {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		if self.untiming {
			return false
		}
		// not held once the bound has passed, which nothing after it undoes
		self.untiming, self.stallHeld = true, self.stallTimer.Stop()
		return true
	}()
	if !outer {
		work()
		return
	}
	start := time.Now()
	// a work that ends the test ends here too
	defer func() {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		duration := time.Since(start)
		self.untiming = false
		self.untimedDuration += duration
		self.untimed = append(self.untimed, fmt.Sprintf("%s: %s", what, duration.Round(time.Millisecond)))
		if self.stallHeld {
			self.stallHeld = false
			self.stallTimer.Reset(max(self.settings.Bound-self.elapsedWithLock(), 0))
		}
	}()
	work()
}

// How long the case has run, without what it made off its clock.
func (self *CaseClose) elapsedWithLock() time.Duration {
	return time.Since(self.start) - self.untimedDuration
}

// Whether the bound's dump will not run any more, nor has.
func (self *CaseClose) stopStall() bool {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	if self.stallHeld {
		self.stallHeld = false
		return true
	}
	return self.stallTimer.Stop()
}

func (self *CaseClose) stall() {
	defer close(self.stallDone)
	dumps, stalled := func() ([]func() string, bool) {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		if self.finished {
			return nil, false
		}
		self.stalled = true
		return slices.Clone(self.dumps), true
	}()
	if !stalled {
		return
	}
	lines := []string{}
	for _, dump := range dumps {
		lines = append(lines, dump())
	}
	self.reporter.Errorf("%s: still running at its bound of %s\n%s\n%s", self.caseId, self.settings.Bound, strings.Join(lines, "\n"), self.callLines())
}

func (self *CaseClose) callLines() string {
	calls := self.log.Calls()
	if excess := len(calls) - self.settings.DumpCallCount; 0 < excess {
		calls = calls[excess:]
	}
	lines := []string{"the harness's calls:"}
	for _, call := range calls {
		lines = append(lines, "  "+call.String())
	}
	return strings.Join(lines, "\n")
}

// Reads every source that needs the world, once, after the case's last step and before anything closes. A case that
// ends without it fails, unless it had already failed or skipped. One that skips after it is judged. A case whose own time
// ends by then is read like any other, each source for its ProbeTimeout: ctx gives its values, and not its end.
func (self *CaseClose) CheckWorld(ctx context.Context) {
	self.reporter.Helper()
	ctx = context.WithoutCancel(ctx)
	probes, why := func() ([]*caseProbe, string) {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		if self.worldRead {
			return nil, "the world has already been checked"
		}
		self.worldRead = true
		return slices.Clone(self.worldProbes), ""
	}()
	self.settle("check the world", fmt.Sprintf("%d sources", len(probes)), why)
	self.readAll(ctx, probes)
}

// Reads each probe and keeps what it showed.
func (self *CaseClose) readAll(ctx context.Context, probes []*caseProbe) {
	for _, probe := range probes {
		reading, err := func() (*CaseReading, error) {
			probeCtx, cancel := context.WithTimeout(ctx, self.settings.ProbeTimeout)
			defer cancel()
			return probe.read(probeCtx)
		}()
		if reading == nil {
			reading = NewCaseReading()
			if err == nil {
				err = errors.New("the source answered nothing")
			}
		}
		if err != nil {
			reading.Findf("did not read: %v", err)
		} else if len(reading.counts) == 0 {
			reading.Findf("looked at nothing, so it proves nothing")
		}
		for _, name := range slices.Sorted(maps.Keys(reading.counts)) {
			if reading.counts[name] == 0 {
				reading.Findf("looked at no %s, so it proves nothing of them", name)
			}
		}
		self.log.Add("close", "read "+string(probe.check), fmt.Sprintf("%s: %v, %d findings", probe.name, reading.counts, len(reading.findings)), err)
		func() {
			self.stateLock.Lock()
			defer self.stateLock.Unlock()
			receipt := self.receiptWithLock(probe.check)
			for name, count := range reading.counts {
				receipt.Looked[probe.name+": "+name] = count
			}
			for name, value := range reading.notes {
				receipt.Notes[probe.name+": "+name] = value
			}
			for _, finding := range reading.findings {
				self.findings[probe.check] = append(self.findings[probe.check], probe.name+": "+finding)
			}
		}()
	}
}

func (self *CaseClose) receiptWithLock(check CaseCheck) *CaseCheckReceipt {
	receipt := self.receipts[check]
	if receipt == nil {
		receipt = &CaseCheckReceipt{State: caseStateOn, Looked: map[string]int{}, Notes: map[string]string{}}
		self.receipts[check] = receipt
	}
	return receipt
}

// The last reading, in the reporter's cleanup: everything else the case opened has closed by now.
func (self *CaseClose) finish() {
	self.reporter.Helper()
	if !self.stopStall() {
		// the dump is being written: the test may not end under it
		<-self.stallDone
	}
	// a case that skips before its steps are done proves nothing, and one that has read its world and then names the part
	// it does not reach is judged for the rest like any other
	unread := func() bool {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		if self.reporter.Skipped() && !self.worldRead {
			self.finished = true
			return true
		}
		return false
	}()
	if unread {
		return
	}
	// a case that failed has already said why: what it left behind follows from it, and is logged beside it
	failedBefore := self.reporter.Failed()
	probes := func() []*caseProbe {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		return slices.Clone(self.afterProbes)
	}()
	self.readAll(context.Background(), probes)

	report := self.reporter.Errorf
	if failedBefore {
		report = self.reporter.Logf
	}
	receipt, findingLines := self.conclude(failedBefore)
	for _, line := range findingLines {
		report("%s", line)
	}
	if failedBefore || 0 < len(findingLines) {
		self.reporter.Logf("%s", self.callLines())
	}
	encoded, err := json.Marshal(receipt)
	if err != nil {
		self.reporter.Errorf("%s: the close's receipt: %v", self.caseId, err)
		return
	}
	self.reporter.Logf("%s %s", CaseReceiptMarker, encoded)
	self.finishSteps()
}

// Leaves the case's record in the directory that the run names, and holds it to the case's example where the run names
// the examples. A record that isn't written is said, and fails nothing. A case that no longer does what its example says
// fails only in a run that asks for that.
func (self *CaseClose) finishSteps() {
	records, examples := os.Getenv(caseexample.RecordsEnv), os.Getenv(caseexample.ExamplesEnv)
	named, ok := self.reporter.(interface{ Name() string })
	if records == "" && examples == "" || !ok {
		return
	}
	record := self.steps.Record()
	record.Case, record.Test, record.Passed = self.caseId, named.Name(), !self.reporter.Failed() && !self.reporter.Skipped()
	record.Replay = func() map[string]string {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		return maps.Clone(self.replays)
	}()
	if records != "" {
		if err := record.Write(records); err != nil {
			self.reporter.Logf("%s: the case's record: %v", self.caseId, err)
		}
	}
	if examples == "" || !record.Passed {
		return
	}
	differences, err := caseexample.Check(examples, record)
	if err != nil {
		differences = append(differences, err.Error())
	}
	report := self.reporter.Logf
	if os.Getenv(caseexample.ExamplesMustEnv) != "" {
		report = self.reporter.Errorf
	}
	for _, difference := range differences {
		report("%s %s: %s", caseexample.DifferenceMarker, self.caseId, difference)
	}
}

// Judges what was read, check by check, into the receipt and one line a finding.
func (self *CaseClose) conclude(failedBefore bool) (*CaseReceipt, []string) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.finished = true
	lines := []string{}
	if !self.worldRead && !failedBefore {
		lines = append(lines, fmt.Sprintf("%s: the case ended without CheckWorld, so no store, ledger or screen was read", self.caseId))
	}
	for _, check := range CaseChecks() {
		if reason, leftOut := self.checkReasons[check]; leftOut {
			self.receipts[check] = &CaseCheckReceipt{State: caseStateLeftOut, Reason: reason}
			continue
		}
		if !self.hasProbeWithLock(check) {
			if !failedBefore {
				lines = append(lines, fmt.Sprintf("%s: %s: neither turned on nor left out with a reason", self.caseId, check))
			}
			continue
		}
		findings := self.findings[check]
		self.receiptWithLock(check).Findings = len(findings)
		for index, finding := range findings {
			if index == self.settings.FindingLimit {
				lines = append(lines, fmt.Sprintf("%s: %s: and %d more", self.caseId, check, len(findings)-index))
				break
			}
			lines = append(lines, fmt.Sprintf("%s: %s: %s", self.caseId, check, finding))
		}
	}
	return &CaseReceipt{
		Case:    self.caseId,
		Passed:  !failedBefore && len(lines) == 0,
		Seconds: time.Since(self.start).Seconds(),
		Checks:  self.receipts,
	}, lines
}

// What is left, looked at until nothing is or SettleTimeout ends.
func (self *CaseClose) readLeftovers(ctx context.Context) (*CaseReading, error) {
	settleCtx, cancel := context.WithTimeout(ctx, self.settings.SettleTimeout)
	defer cancel()
	for {
		reading, err := self.leftovers.read(ctx)
		if err != nil || len(reading.findings) == 0 {
			return reading, err
		}
		select {
		case <-settleCtx.Done():
			return reading, nil
		case <-time.After(self.settings.SettleInterval):
		}
	}
}

func (self *CaseClose) readBounds(ctx context.Context) (*CaseReading, error) {
	reading := NewCaseReading()
	reading.Looked("cases timed", 1)
	elapsed, stalled, untimed := func() (time.Duration, bool, []string) {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		return self.elapsedWithLock(), self.stalled, slices.Clone(self.untimed)
	}()
	reading.Note("elapsed", elapsed.Round(time.Millisecond).String())
	reading.Note("bound", self.settings.Bound.String())
	if 0 < len(untimed) {
		reading.Note("off the clock", strings.Join(untimed, "; "))
	}
	if stalled || self.settings.Bound < elapsed {
		reading.Findf("the case took %s, over its bound of %s", elapsed.Round(time.Millisecond), self.settings.Bound)
	}
	return reading, nil
}

// The facts a failure replays from. An empty one is a finding: a record that names a seed and holds none replays
// nothing.
func (self *CaseClose) readReplay(ctx context.Context) (*CaseReading, error) {
	replays := func() map[string]string {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		return maps.Clone(self.replays)
	}()
	reading := NewCaseReading()
	reading.Looked("facts", len(replays))
	for _, name := range slices.Sorted(maps.Keys(replays)) {
		reading.Note(name, replays[name])
		if replays[name] == "" {
			reading.Findf("the run's record holds no %s, so a failure does not replay from it", name)
		}
	}
	return reading, nil
}
