// §16.6's run files and write-ahead taint (D-MCP-16, TS1, I-9): runs/<run_id> in the network's local store, file
// class run, one sealed JSON file per run, replaced whole through SidecarStore's atomic replace, which fsyncs the
// file and its directory before Commit returns.
//
// Taint is write-ahead: Taint sets the run's flag in memory first, so a gate racing it reads tainted, then fsyncs
// tainted = true and returns only after that; if the write fails it answers the error, so its caller fails the
// call that would have returned untrusted data. Tainted answers true for a run tainted in memory, a run whose file
// says so, and a run whose file is missing, unreadable or Failed, so a restart cannot reopen egress and an id this
// store never saw reads tainted. tainted never returns to false: every rewrite keeps it, and a Create over an
// existing file refuses.
//
// A new run starts untainted unless its caller says otherwise. When a run is new, and when it inherits another's
// taint (plan-MCP-taint-new-session), is MCP-M3-15's to decide. A nil run id means no harness at all, an app or a typed
// ur command, which this store never sees. record.taint.before and record.taint.after sit around a taint's fsync,
// outside the run's lock, so a held barrier stalls no other run (testhook.go).
//
// Marks (DESIGN-COMPUTE §7.8's private, §25.10's limited_use; HARN-M11-02, CONTRACTS C-32) are kept the same way: Mark
// sets the mark in memory first, then fsyncs it into the run's file before it returns, so the data that gave it leaves
// the daemon only after (§8.9's rule); a mark never clears, every rewrite keeps it, and Marks answers an error for a run
// whose file is missing or unreadable, which its readers take as every mark (the router refuses the call, a container
// tool refuses), so a restart cannot lose one. One store holds them for INFER's router, GW's run handle, CONN's
// limited_use and the Harness's private mark. record.mark.before and record.mark.after sit around a mark's fsync.
//
// The safety classifier decides only for a run whose every untrusted input it saw (DESIGN-COMPUTE §27.4; SAFE-M13-04),
// so the store counts, in this process's memory alone, each time Taint is asked to taint a run with untrusted data,
// and notes each run it saw untainted, created so or read so from its file, after which every taint of it passes
// through Taint here. UntrustedReads answers both; the classifier's inputs (safety_inputs.go) count the reads their
// hooks registered against them, and a run tainted before this process saw it, after a restart above all, is one whose
// inputs it cannot know.
//
// Beside its taint the run file keeps §27.8's count of the run's automatic approvals and its run_flagged flag
// (SAFE-M13-06): TakeAutoApproval counts one under the run's lock and fsyncs it before it answers, refusing past the
// run's limit or once the run is flagged. FlagAuto sets the flag write-ahead as Mark sets a mark, once the classifier
// asks in the run or the person declines one of its actions, and it never clears. The flag is a field of its own, not
// a mark, since a mark this build's Harness does not know reads as every mark (HarnessMarkOf). AutoFlagged answers true
// with an error for a run whose file does not read, so a reader fails closed; a continuation or fork created with the
// flag set starts flagged (§24.7).

package sidecar

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"maps"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"
)

// The run file's name of DESIGN-COMPUTE §25.10's mark, which a read under a limited_use definition gives a run for
// good (MarkServiceRead, CONN-M13-07): what INFER's router, GW's union and the Harness's session entries (bit 0) read.
const RunMarkLimitedUse = "limited_use"

// §5.9's tree and file class for run files.
const (
	runDirectoryName = "runs"
	runClass         = "run"
)

var (
	// Create of a run whose file exists: the caller reads that file instead.
	ErrRunExists = errors.New("run exists")
	// A change to a run with no file.
	ErrRunUnknown = errors.New("run unknown")
	// A rewrite that would clear a run's taint, which only a bug asks for.
	errRunUntaint = errors.New("a run's taint never clears")
	// A rewrite that would clear one of a run's marks, which only a bug asks for.
	errRunUnmark = errors.New("a run's marks never clear")
	// The run's marks do not read: its file is missing or unreadable, so a reader takes it as carrying every mark.
	ErrRunMarksUnread = errors.New("the run's marks do not read")
)

// Why a run was tainted (§16.6's taint row). Callers may add codes; none carries a path or text.
type RunTaintReason string

const (
	// The run read untrusted data through ur: outside mail, files from outside or a tainted run, flagged entries,
	// untrusted search hits' text, the directory's prose.
	RunTaintUntrustedData RunTaintReason = "untrusted_data"
	// A hook reported a web tool (WebFetch, WebSearch, curl).
	RunTaintWebTool RunTaintReason = "web_tool"
	// Hook coverage lapsed: no hook event bound the session, or none came within 60 s of a tool call.
	RunTaintCoverageLapse RunTaintReason = "coverage_lapse"
	// A harness config hash changed.
	RunTaintConfigChanged RunTaintReason = "config_changed"
	// A run of the same harness process was tainted (plan-MCP-taint-new-session).
	RunTaintInherited RunTaintReason = "inherited"
	// The run's file was missing when its session bound again (RECORD.md section 4.3's binding row).
	RunTaintFileMissing RunTaintReason = "run_file_missing"
	// A subagent's run is tainted from its start: its task came over MCP, whose every request counts as a tainted
	// run's (DESIGN-MCP.md §51.11; §15.2; entry 29 item 6).
	RunTaintMcpSubagent RunTaintReason = "mcp_subagent"
)

// What a launched agent runs on, which its run file keeps so that a prompt program's export can name the agents its
// runs launched (DESIGN-COMPUTE §29.4, QD-1647). Its instructions are its run's first prompt, which the record alone
// holds.
type RunLaunch struct {
	// The launching agent's run.
	ParentRunId Id `json:"parent_run_id"`
	// The name it registered, by which the program's page and its other agents know it.
	Name    string `json:"name"`
	Model   string `json:"model"`
	Profile string `json:"profile"`
	// Empty for the profile's whole set.
	Tools []string `json:"tools,omitempty"`
}

// The session that asked a subagent's run (§51.11's record): what its run file names.
type RunAsker struct {
	// The asking session's agent, by label, and its durable id in this network where the session has one.
	Agent   string `json:"agent,omitempty"`
	AgentId *Id    `json:"agent_id,omitempty"`
	// The asking session's harness, as its hello names it: claude, codex, grok.
	Harness string `json:"harness,omitempty"`
	// The asking session's run.
	RunId *Id `json:"run_id,omitempty"`
	// How deep the run is in subagents: 1 for a connected harness's own call (Harness.SubagentDepthMax).
	Depth int `json:"depth"`
}

// A deep copy.
func (self *RunAsker) clone() *RunAsker {
	cloned := *self
	if self.AgentId != nil {
		agentId := *self.AgentId
		cloned.AgentId = &agentId
	}
	if self.RunId != nil {
		runId := *self.RunId
		cloned.RunId = &runId
	}
	return &cloned
}

// The name sidecar's own Harness writes to new run files and records.
const HarnessRunHarnessName = "ur"

// The name carried by older run files and signed coverage.
const legacyHarnessRunName = "ur-harness"

// Matches the two names sidecar's own Harness has written to records. Callers verify provenance separately.
func IsNativeHarnessRunName(name string) bool {
	return name == HarnessRunHarnessName || name == legacyHarnessRunName
}

// §16.6's run file, with the harness process's identity (MCP.md's reading 6). Local only: none of it is shown or
// leaves the device, but for the harness's name and version in a report the person's grant covers (support_report.go).
type RunFile struct {
	RunId   Id     `json:"run_id"`
	Harness string `json:"harness"`
	// The version the harness gave of itself, "" until one did. With its name, what an agent's report of a failure says
	// of it, in the report's format (§28.4).
	HarnessVersion string `json:"harness_version,omitempty"`
	// Set at creation by the embedded Harness, independently of the name.
	NativeHarness bool `json:"native_harness,omitempty"`
	// The program a native run is of and its agent's name in the definition, set at creation by the embedded Harness.
	// They select the runs a program's history export reads, and prove nothing: the run's signed root does (QD-2057).
	Program   *Id    `json:"program,omitempty"`
	AgentName string `json:"agent_name,omitempty"`
	// How another of the program's agents launched the run's, nil for an agent the person or a schedule started.
	Launch *RunLaunch `json:"launch,omitempty"`
	// A scheduled run always waits for a person on its parked approvals,
	// including after the daemon restarts. This marker grants no access.
	Scheduled bool `json:"scheduled,omitempty"`
	// Every session id the run bound, each once.
	SessionIds []string `json:"session_ids"`
	Worktree   string   `json:"worktree"`
	Tainted    bool     `json:"tainted"`
	// Each reason once, in the order first given.
	TaintReasons []RunTaintReason `json:"taint_reasons"`
	// The run's marks (DESIGN-COMPUTE §7.8, §25.10), each once, in the order first given: never cleared.
	Marks []string `json:"marks,omitempty"`
	// RECORD.md section 6.4's codes, each "code" or "code:count".
	Gaps []string `json:"gaps"`
	// The notes of missed hook events the gaps count while their files may still stand, so a daemon that stops between
	// the two counts none again (§16.7; mcp's hook_note.go).
	MissedNotes []string `json:"missed_notes,omitempty"`
	// Its finds and what became of the files opened from it, for its Coverage. Nil for none.
	Files *RunFileCounts `json:"files,omitempty"`
	// The values its calls carried and the private inputs it asked for, for its Coverage. Nil for none.
	Private  *RunPrivateTally `json:"private,omitempty"`
	FirstSeq uint64           `json:"first_seq"`
	LastSeq  uint64           `json:"last_seq"`
	// The harness process, for the ancestry rules: its pid and start time. Zero when unknown.
	ProcessId          int   `json:"process_id"`
	ProcessStartMillis int64 `json:"process_start_millis"`
	// When the run's newest Coverage entry was sealed, in Unix milliseconds; 0 until then. Retention runs from here,
	// and a later Coverage starts it again (MCP.md's reading 8).
	CoverageMillis int64 `json:"coverage_millis"`
	// The run's automatic approvals (DESIGN-COMPUTE §27.8), this device's: only ever counted up.
	AutoApprovalCount int `json:"auto_approval_count,omitempty"`
	// The classifier asked in the run, or the person declined one of its actions: every later taint-driven approval in
	// it, and in its continuations and forks, goes to the person, run_flagged (§27.8). Never cleared.
	AutoFlagged bool `json:"auto_flagged,omitempty"`
	// The outside git repositories the person chose for the run and those it opened, and the runs above it, the one
	// that launched it first (record_run_git_host.go).
	GitHostRepositories []RunGitHostRepository `json:"git_host_repositories,omitempty"`
	GitHostRunIds       []Id                   `json:"git_host_run_ids,omitempty"`
	// Whether the run may use the skill library (skill_library.go), nil for what this device has for new runs. What a run
	// launched goes by the one at the top.
	SkillLibrary *bool `json:"skill_library,omitempty"`
	// The same for the report of the commands that ur bash is missing (missing_commands.go).
	ReportMissingCommands *bool `json:"report_missing_commands,omitempty"`
	// For sidecar's Harness run as a connected harness's subagent (DESIGN-MCP.md §51.11), the session that asked: its
	// agent, its harness and its run, so the run's history reads as any other's. Nil for every other run.
	Asker *RunAsker `json:"asker,omitempty"`
}

// A run's counts, zero for nothing yet.
type RunFileCounts struct {
	// Each tier and linked once, ascending.
	Finds     []RunFindCount `json:"finds,omitempty"`
	Opens     uint64         `json:"opens,omitempty"`
	Saves     uint64         `json:"saves,omitempty"`
	Merges    uint64         `json:"merges,omitempty"`
	Conflicts uint64         `json:"conflicts,omitempty"`
	Drafts    uint64         `json:"drafts,omitempty"`
	Exports   uint64         `json:"exports,omitempty"`
}

// The finds of one tier.
type RunFindCount struct {
	// How the first result's name matched: 6 the whole path, 5 the name, 4 its start, 3 words in it, 2 a part of it, 1
	// the characters in order; 0 a pattern's match, one by history alone, or no result.
	Tier uint32 `json:"tier"`
	// Whether a link from history served one of the results.
	Linked bool   `json:"linked,omitempty"`
	Count  uint64 `json:"count"`
}

// A copy that shares no find with the original; nil for nil.
func (self *RunFileCounts) clone() *RunFileCounts {
	if self == nil {
		return nil
	}
	cloned := *self
	cloned.Finds = slices.Clone(self.Finds)
	return &cloned
}

// What the run's own work adds to its RunPrivateCounts. The values it met are the person's redaction list's to count.
type RunPrivateTally struct {
	Fills         uint64 `json:"fills,omitempty"`
	FillsKeptBack uint64 `json:"fills_kept_back,omitempty"`
	// Stand-ins: asked is every one the person was shown, whatever became of it.
	InputsAsked    uint64 `json:"inputs_asked,omitempty"`
	InputsAnswered uint64 `json:"inputs_answered,omitempty"`
	InputsDeclined uint64 `json:"inputs_declined,omitempty"`
	ValuesInLogs   uint64 `json:"values_in_logs,omitempty"`
	// The calls that wait for the person now, so that one shown again after a restart is not asked twice.
	Waiting []RunPrivateWait `json:"waiting,omitempty"`
	// The store that counts now, which only RunStore.CountPrivate sets.
	storeId Id
}

// One call's stand-ins, still with the person.
type RunPrivateWait struct {
	CallId string `json:"call"`
	Count  uint64 `json:"count"`
	// Set for a call that its caller holds open, as an attached harness does: the run store of the process it waits
	// in. No later process takes it up, so once that one ended it was never answered.
	HeldBy *Id `json:"held_by,omitempty"`
}

// A copy that shares no wait with the original; nil for nil.
func (self *RunPrivateTally) clone() *RunPrivateTally {
	if self == nil {
		return nil
	}
	cloned := *self
	cloned.Waiting = slices.Clone(self.Waiting)
	return &cloned
}

// A deep copy.
func (self *RunFile) clone() *RunFile {
	cloned := *self
	cloned.SessionIds = slices.Clone(self.SessionIds)
	cloned.TaintReasons = slices.Clone(self.TaintReasons)
	cloned.Marks = slices.Clone(self.Marks)
	cloned.Gaps = slices.Clone(self.Gaps)
	cloned.GitHostRepositories = slices.Clone(self.GitHostRepositories)
	cloned.GitHostRunIds = slices.Clone(self.GitHostRunIds)
	cloned.MissedNotes = slices.Clone(self.MissedNotes)
	cloned.Files = self.Files.clone()
	cloned.Private = self.Private.clone()
	if self.Program != nil {
		program := *self.Program
		cloned.Program = &program
	}
	if self.SkillLibrary != nil {
		library := *self.SkillLibrary
		cloned.SkillLibrary = &library
	}
	if self.ReportMissingCommands != nil {
		report := *self.ReportMissingCommands
		cloned.ReportMissingCommands = &report
	}
	if self.Asker != nil {
		cloned.Asker = self.Asker.clone()
	}
	if self.Launch != nil {
		launch := *self.Launch
		launch.Tools = slices.Clone(self.Launch.Tools)
		cloned.Launch = &launch
	}
	return &cloned
}

// gaps with code counted once more: "code" for one, "code:n" for n.
func addRunGap(gaps []string, code string) []string {
	return addRunGapCount(gaps, code, 1)
}

// gaps with each code counted as many times more as codeCounts says: a run file's list, or a Coverage's.
func RecordCoverageGapsAdd(gaps []string, codeCounts map[string]int) []string {
	for _, code := range slices.Sorted(maps.Keys(codeCounts)) {
		gaps = addRunGapCount(gaps, code, codeCounts[code])
	}
	return gaps
}

// gaps with code counted addedCount times more, which is at least one.
func addRunGapCount(gaps []string, code string, addedCount int) []string {
	for i, gap := range gaps {
		gapCode, countText, counted := strings.Cut(gap, ":")
		if gapCode != code {
			continue
		}
		count := 1
		if counted {
			if parsed, err := strconv.Atoi(countText); err == nil && 0 < parsed {
				count = parsed
			}
		}
		gaps[i] = fmt.Sprintf("%s:%d", code, count+addedCount)
		return gaps
	}
	if addedCount == 1 {
		return append(gaps, code)
	}
	return append(gaps, fmt.Sprintf("%s:%d", code, addedCount))
}

// The network's run files and their taint. One per Sidecar (Sidecar.Runs), so a taint set in memory is seen by every
// reader in the process. Safe for concurrent use.
type RunStore struct {
	// runs/, class run
	store    SidecarStore
	settings *SidecarMcpSettings
	clock    Clock

	stateLock sync.Mutex
	// runs tainted in this process, with their reasons, set before their file is written: never cleared
	taintedRunIdReasons map[Id][]RunTaintReason
	// runs whose newest taint's write failed, so their file may read untainted at a restart, until a later write takes
	// it (RewriteTaint)
	unwrittenTaintRunIds map[Id]bool
	// runs marked in this process, with their marks, set before their file is written: never cleared
	markedRunIdMarks map[Id][]string
	// one rewrite of a run's file at a time
	runIdLocks map[Id]*sync.Mutex
	// runs this process saw untainted, created so or read so from their file: every later taint of theirs passes
	// through Taint here. Never cleared.
	witnessedRunIds map[Id]bool
	// how many times Taint was asked to taint each run with untrusted data in this process
	untrustedTaintRunIdCounts map[Id]int
	// runs whose file this process read or wrote: one of these with no file has lost it, where any other id never had
	// one. Never cleared.
	filedRunIds map[Id]bool
	// runs flagged in this process, set before their file is written: never cleared
	autoFlaggedRunIds map[Id]bool
	// the runs of each harness process (record_run_index.go)
	processIndex *runProcessIndex
	// names this store, as one process has it, in the private inputs it counts as waiting (record_run_private.go)
	storeId Id
	// told of each held call's count, by registration; called with no lock held
	countedCallbacks map[int]func(runId Id)
	countedNext      int
}

// A run store over the network's local store (Sidecar.LocalStore).
func NewRunStore(localStore SidecarStore, settings *SidecarMcpSettings, clock Clock) (*RunStore, error) {
	store, err := localStore.Directory(runDirectoryName, runClass)
	if err != nil {
		return nil, err
	}
	return &RunStore{
		store:                     store,
		settings:                  settings,
		clock:                     clockOrReal(clock),
		taintedRunIdReasons:       map[Id][]RunTaintReason{},
		unwrittenTaintRunIds:      map[Id]bool{},
		markedRunIdMarks:          map[Id][]string{},
		runIdLocks:                map[Id]*sync.Mutex{},
		witnessedRunIds:           map[Id]bool{},
		untrustedTaintRunIdCounts: map[Id]int{},
		filedRunIds:               map[Id]bool{},
		autoFlaggedRunIds:         map[Id]bool{},
		processIndex:              newRunProcessIndex(),
		storeId:                   NewId(),
		countedCallbacks:          map[int]func(runId Id){},
	}, nil
}

// Notes that this process saw runId untainted.
func (self *RunStore) witness(runId Id) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.witnessedRunIds[runId] = true
}

// Notes that runId has a file.
func (self *RunStore) filed(runId Id) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.filedRunIds[runId] = true
}

// Whether this process read or wrote a file of runId.
func (self *RunStore) wasFiled(runId Id) bool {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	return self.filedRunIds[runId]
}

// Before runId's first taint in this process: a run neither tainted here nor seen untainted yet is seen so now if its
// file says it is untainted, so the taint that follows counts toward a run whose reads this process knows.
func (self *RunStore) witnessBeforeTaint(runId Id) {
	known := func() bool {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		_, tainted := self.taintedRunIdReasons[runId]
		return tainted || self.witnessedRunIds[runId]
	}()
	if known {
		return
	}
	if run, err := self.Get(runId); err == nil && !run.Tainted {
		self.witness(runId)
	}
}

// Counts one more taint of runId with untrusted data.
func (self *RunStore) countUntrusted(runId Id) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.untrustedTaintRunIdCounts[runId] += 1
}

// How many times this process's Taint was asked to taint runId with untrusted data, and whether this process saw the
// run untainted, after which every taint of it passed through Taint here (see the file comment). A run tainted before
// this process saw it, a missing file's above all, answers false whatever its count.
func (self *RunStore) UntrustedReads(runId Id) (witnessed bool, count int) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	return self.witnessedRunIds[runId], self.untrustedTaintRunIdCounts[runId]
}

// The file's name: the run id, as §5.9's tree names ids.
func runFileName(runId Id) string {
	return runId.String()
}

// runId's rewrite lock.
func (self *RunStore) runLock(runId Id) *sync.Mutex {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	lock, ok := self.runIdLocks[runId]
	if !ok {
		lock = &sync.Mutex{}
		self.runIdLocks[runId] = lock
	}
	return lock
}

// Whether this process tainted runId, and why.
func (self *RunStore) taintedInMemory(runId Id) (bool, []RunTaintReason) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	reasons, tainted := self.taintedRunIdReasons[runId]
	return tainted, slices.Clone(reasons)
}

// Marks runId tainted in memory, for good, with reasons each once.
func (self *RunStore) markTainted(runId Id, reasons ...RunTaintReason) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	kept := self.taintedRunIdReasons[runId]
	if kept == nil {
		kept = []RunTaintReason{}
	}
	for _, reason := range reasons {
		if !slices.Contains(kept, reason) {
			kept = append(kept, reason)
		}
	}
	self.taintedRunIdReasons[runId] = kept
}

// The marks this process gave runId.
func (self *RunStore) marksInMemory(runId Id) []string {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	return slices.Clone(self.markedRunIdMarks[runId])
}

// Marks runId in memory, for good, with marks each once.
func (self *RunStore) markInMemory(runId Id, marks ...string) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	kept := self.markedRunIdMarks[runId]
	if kept == nil {
		kept = []string{}
	}
	for _, mark := range marks {
		if !slices.Contains(kept, mark) {
			kept = append(kept, mark)
		}
	}
	self.markedRunIdMarks[runId] = kept
}

// Writes into run the marks and the flag memory holds for it, which a failed write left out of the file.
func (self *RunStore) applyMemoryMarks(run *RunFile) {
	for _, mark := range self.marksInMemory(run.RunId) {
		if !slices.Contains(run.Marks, mark) {
			run.Marks = append(run.Marks, mark)
		}
	}
	if self.autoFlaggedInMemory(run.RunId) {
		run.AutoFlagged = true
	}
}

// Whether this process flagged runId.
func (self *RunStore) autoFlaggedInMemory(runId Id) bool {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	return self.autoFlaggedRunIds[runId]
}

// Flags runId in memory, for good.
func (self *RunStore) flagAutoInMemory(runId Id) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.autoFlaggedRunIds[runId] = true
}

// Writes into run the taint memory holds for it, which a failed write left out of the file.
func (self *RunStore) applyMemoryTaint(run *RunFile) {
	tainted, reasons := self.taintedInMemory(run.RunId)
	if !tainted {
		return
	}
	run.Tainted = true
	for _, reason := range reasons {
		if !slices.Contains(run.TaintReasons, reason) {
			run.TaintReasons = append(run.TaintReasons, reason)
		}
	}
}

// The run's file as stored. ErrSidecarStoreAbsent when there is none.
func (self *RunStore) Get(runId Id) (*RunFile, error) {
	reader, err := self.store.Open(runFileName(runId))
	if err != nil {
		return nil, err
	}
	defer reader.Close()
	encoded, err := io.ReadAll(io.LimitReader(reader, int64(self.settings.RunFileByteCount)+1))
	if err != nil {
		return nil, err
	}
	if self.settings.RunFileByteCount < len(encoded) {
		return nil, fmt.Errorf("%w: a run file over its bound", ErrSidecarStoreFailed)
	}
	run := &RunFile{}
	if err := json.Unmarshal(encoded, run); err != nil || run.RunId != runId {
		return nil, fmt.Errorf("%w: a run file that does not decode", ErrSidecarStoreFailed)
	}
	self.filed(runId)
	return run, nil
}

// Writes run whole, durable when this returns, and indexes it by its process. The caller holds the run's lock.
func (self *RunStore) write(run *RunFile) error {
	if err := self.writeFile(run); err != nil {
		self.processIndex.unsettle(run.RunId)
		return err
	}
	self.processIndex.set(run)
	return nil
}

// Writes run's file, which Commit fsyncs with its directory.
func (self *RunStore) writeFile(run *RunFile) error {
	encoded, err := json.Marshal(run)
	if err != nil {
		return err
	}
	if self.settings.RunFileByteCount < len(encoded) {
		return fmt.Errorf("%w: a run file over its bound", ErrSidecarStoreFailed)
	}
	writer, err := self.store.Create(runFileName(run.RunId))
	if err != nil {
		return err
	}
	defer writer.Close()
	if _, err := writer.Write(encoded); err != nil {
		return err
	}
	if err := writer.Commit(); err != nil {
		return err
	}
	self.filed(run.RunId)
	return nil
}

// What the file of a run that lost its file says beside the run's identity: what a missing file reads as (§16.6's rejoin
// row, Marks, AutoFlagged), written down, so writing the file anew opens nothing the loss had closed. It is tainted
// whatever the old bit was, carries every mark, sends its automatic approvals to the person, and names the loss for its
// Coverage.
func (self *RunFile) lost() {
	self.Tainted = true
	if !slices.Contains(self.TaintReasons, RunTaintFileMissing) {
		self.TaintReasons = append(self.TaintReasons, RunTaintFileMissing)
	}
	for _, mark := range harnessMarkAll.Names() {
		if !slices.Contains(self.Marks, mark) {
			self.Marks = append(self.Marks, mark)
		}
	}
	self.AutoFlagged = true
	self.Gaps = addRunGap(self.Gaps, RecordCoverageGapRunFileMissing)
}

// Writes anew the file of a run whose session binds again after the file was lost (RECORD.md section 4.3's binding row),
// run giving its identity. ErrRunExists when the run has a file.
func (self *RunStore) CreateLost(ctx context.Context, run *RunFile) error {
	lost := run.clone()
	lost.lost()
	return self.Create(ctx, lost)
}

// Notes a session of a run whose file holds none, as one a taint wrote anew does, with the harness and the worktree
// where the file has none, so a restart finds the run by its session again.
func (self *RunStore) Rejoin(ctx context.Context, runId Id, harness string, sessionId string, worktree string) error {
	return self.update(ctx, runId, func(run *RunFile) {
		if run.Harness == "" {
			run.Harness = harness
		}
		if run.Worktree == "" {
			run.Worktree = worktree
		}
		if !slices.Contains(run.SessionIds, sessionId) {
			run.SessionIds = append(run.SessionIds, sessionId)
		}
	})
}

// Records a new run. Its file must not exist: a run tainted, or created, before keeps its file, and the caller reads
// it. A run this process tainted before its file existed starts tainted.
func (self *RunStore) Create(ctx context.Context, run *RunFile) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	if run.RunId == (Id{}) {
		return errors.New("a run needs an id")
	}
	lock := self.runLock(run.RunId)
	lock.Lock()
	defer lock.Unlock()
	_, err := self.Get(run.RunId)
	if err == nil {
		return ErrRunExists
	}
	if !errors.Is(err, ErrSidecarStoreAbsent) {
		return err
	}
	created := run.clone()
	self.applyMemoryTaint(created)
	if created.Tainted {
		self.markTainted(run.RunId, created.TaintReasons...)
	}
	self.applyMemoryMarks(created)
	if 0 < len(created.Marks) {
		self.markInMemory(run.RunId, created.Marks...)
	}
	if created.AutoFlagged {
		self.flagAutoInMemory(run.RunId)
	}
	if err := self.write(created); err != nil {
		return err
	}
	if !created.Tainted {
		self.witness(run.RunId)
	}
	return nil
}

// Rewrites runId's file by edit, which must keep its taint, and writes in any taint memory holds that the file
// lacks. ErrRunUnknown when it has no file.
func (self *RunStore) update(ctx context.Context, runId Id, edit func(run *RunFile)) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	lock := self.runLock(runId)
	lock.Lock()
	defer lock.Unlock()
	run, err := self.Get(runId)
	if errors.Is(err, ErrSidecarStoreAbsent) {
		return ErrRunUnknown
	}
	if err != nil {
		return err
	}
	edited := run.clone()
	edit(edited)
	if run.Tainted && !edited.Tainted {
		return errRunUntaint
	}
	for _, mark := range run.Marks {
		if !slices.Contains(edited.Marks, mark) {
			return errRunUnmark
		}
	}
	if (run.AutoFlagged && !edited.AutoFlagged) || edited.AutoApprovalCount < run.AutoApprovalCount {
		return errRunUnmark
	}
	self.applyMemoryTaint(edited)
	self.applyMemoryMarks(edited)
	return self.write(edited)
}

// Adds a session the run bound, once.
func (self *RunStore) AddSession(ctx context.Context, runId Id, sessionId string) error {
	return self.update(ctx, runId, func(run *RunFile) {
		if !slices.Contains(run.SessionIds, sessionId) {
			run.SessionIds = append(run.SessionIds, sessionId)
		}
	})
}

// Counts one more of a coverage gap code (RECORD.md section 6.4).
func (self *RunStore) AddGap(ctx context.Context, runId Id, code string) error {
	return self.update(ctx, runId, func(run *RunFile) {
		run.Gaps = addRunGap(run.Gaps, code)
	})
}

// Counts several gaps of the run in one write: each code as many times as codeCounts says.
func (self *RunStore) AddGaps(ctx context.Context, runId Id, codeCounts map[string]int) error {
	return self.update(ctx, runId, func(run *RunFile) {
		run.Gaps = RecordCoverageGapsAdd(run.Gaps, codeCounts)
	})
}

// Counts one more missed_event for each of noteIds that the run has not counted yet, and keeps which it counted, in one
// write, so a daemon that stops at any point counts each note once. standing are the ids of every note whose file
// stands: a counted one of no file is forgotten.
func (self *RunStore) AddMissedNotes(ctx context.Context, runId Id, noteIds []string, standing []string) error {
	return self.update(ctx, runId, func(run *RunFile) {
		counted := slices.DeleteFunc(run.MissedNotes, func(noteId string) bool { return !slices.Contains(standing, noteId) })
		for _, noteId := range noteIds {
			if !slices.Contains(counted, noteId) {
				counted = append(counted, noteId)
				run.Gaps = addRunGap(run.Gaps, RecordCoverageGapMissedEvent)
			}
		}
		run.MissedNotes = counted
	})
}

// Notes the run's newest Coverage entry, sealed at millis over the chain from firstSeq to lastSeq: retention runs
// from here, and a later one starts it again.
func (self *RunStore) Covered(ctx context.Context, runId Id, firstSeq uint64, lastSeq uint64, millis int64) error {
	return self.update(ctx, runId, func(run *RunFile) {
		run.FirstSeq = firstSeq
		run.LastSeq = lastSeq
		run.CoverageMillis = millis
	})
}

// Taints the run for good, write-ahead (D-MCP-16): the flag in memory first, then tainted = true and reason fsynced
// before this returns. An error means the file may not say so, and the caller fails the call that taints, so no
// untrusted data leaves; the run reads tainted here all the same. A run with no file gets one, tainted; one that lost its
// file gets one that says so (lost). A file that already holds the taint and the reason is not written again.
func (self *RunStore) Taint(ctx context.Context, runId Id, reason RunTaintReason) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	if runId == (Id{}) {
		return errors.New("a run needs an id")
	}
	self.witnessBeforeTaint(runId)
	if reason == RunTaintUntrustedData {
		self.countUntrusted(runId)
	}
	self.markTainted(runId, reason)
	key := runId.String()
	testHookBarrier("record.taint.before", key)
	err := self.writeTaint(runId, []RunTaintReason{reason})
	testHookBarrier("record.taint.after", key)
	return err
}

// Writes the taint memory holds for runId into its file, unless the file holds it with each of reasons, and notes
// whether the write is still owed.
func (self *RunStore) writeTaint(runId Id, reasons []RunTaintReason) error {
	lock := self.runLock(runId)
	lock.Lock()
	defer lock.Unlock()
	err := func() error {
		run, err := self.Get(runId)
		if errors.Is(err, ErrSidecarStoreAbsent) {
			run = &RunFile{RunId: runId}
			if self.wasFiled(runId) {
				run.lost()
				self.markTainted(runId, run.TaintReasons...)
			}
		} else if err != nil {
			return err
		} else if run.Tainted && !slices.ContainsFunc(reasons, func(reason RunTaintReason) bool { return !slices.Contains(run.TaintReasons, reason) }) {
			return nil
		}
		tainted := run.clone()
		self.applyMemoryTaint(tainted)
		self.applyMemoryMarks(tainted)
		return self.write(tainted)
	}()
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	if err != nil {
		self.unwrittenTaintRunIds[runId] = true
	} else {
		delete(self.unwrittenTaintRunIds, runId)
	}
	return err
}

// Writes again a taint whose own write failed, so that a restart reads the run tainted too: a hook whose ack failed
// is passed over by its harness, so the web tool it reported ran all the same. Nil where no write is owed. An error
// leaves it owed, the run reading tainted in this process as before.
func (self *RunStore) RewriteTaint(ctx context.Context, runId Id) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	owed := func() bool {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		return self.unwrittenTaintRunIds[runId]
	}()
	if !owed {
		return nil
	}
	_, reasons := self.taintedInMemory(runId)
	return self.writeTaint(runId, reasons)
}

// Whether the run is tainted: true when this process tainted it, when its file says so, and when its file is
// missing, unreadable or Failed, an id this store never saw included. Fails closed by construction.
func (self *RunStore) Tainted(runId Id) bool {
	if tainted, _ := self.taintedInMemory(runId); tainted {
		return true
	}
	run, err := self.Get(runId)
	if err != nil {
		return true
	}
	if run.Tainted {
		self.markTainted(runId, run.TaintReasons...)
		return true
	}
	self.witness(runId)
	return false
}

// Why the run is tainted, each reason once: those this process gave it and those its file holds. Empty for a run that
// is not tainted, and for one that reads tainted only because its file is missing or unreadable.
func (self *RunStore) TaintReasons(runId Id) []RunTaintReason {
	_, reasons := self.taintedInMemory(runId)
	run, err := self.Get(runId)
	if err != nil {
		return reasons
	}
	for _, reason := range run.TaintReasons {
		if !slices.Contains(reasons, reason) {
			reasons = append(reasons, reason)
		}
	}
	return reasons
}

// Marks the run for good, write-ahead (§8.9's rule, as Taint is): the mark in memory first, then fsynced into the
// run's file before this returns, so the caller lets the data that gave it leave only after. An error means the file
// may not say so, and the caller fails the call that marks; the run reads marked here all the same. A run with no
// file answers ErrRunUnknown, since writing one would read the run untainted. A file that already holds the mark is not
// written again.
func (self *RunStore) Mark(ctx context.Context, runId Id, mark string) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	if runId == (Id{}) || mark == "" {
		return errors.New("a mark needs a run and a name")
	}
	self.markInMemory(runId, mark)
	key := runId.String()
	testHookBarrier("record.mark.before", key)
	err := func() error {
		lock := self.runLock(runId)
		lock.Lock()
		defer lock.Unlock()
		run, err := self.Get(runId)
		if errors.Is(err, ErrSidecarStoreAbsent) {
			return ErrRunUnknown
		} else if err != nil {
			return err
		}
		if slices.Contains(run.Marks, mark) {
			return nil
		}
		marked := run.clone()
		self.applyMemoryTaint(marked)
		self.applyMemoryMarks(marked)
		return self.write(marked)
	}()
	testHookBarrier("record.mark.after", key)
	return err
}

// The run's marks: those this process gave it and those its file holds, each once. ErrRunMarksUnread, with the marks
// memory holds, where its file is missing or unreadable, an id this store never saw included: a reader takes that as
// every mark, so fails closed.
func (self *RunStore) Marks(runId Id) ([]string, error) {
	marks := self.marksInMemory(runId)
	run, err := self.Get(runId)
	if err != nil {
		return marks, fmt.Errorf("%w: %w", ErrRunMarksUnread, err)
	}
	for _, mark := range run.Marks {
		if !slices.Contains(marks, mark) {
			marks = append(marks, mark)
		}
	}
	if 0 < len(run.Marks) {
		self.markInMemory(runId, run.Marks...)
	}
	return marks, nil
}

// Flags the run for good, write-ahead (§27.8's run_flagged; see the file comment): in memory first, then fsynced into
// the run's file before this returns. A run with no file answers ErrRunUnknown, its flag in memory all the same; a
// file that already holds it is not written again.
func (self *RunStore) FlagAuto(ctx context.Context, runId Id) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	if runId == (Id{}) {
		return errors.New("a flag needs a run")
	}
	self.flagAutoInMemory(runId)
	key := runId.String()
	testHookBarrier("record.auto_flag.before", key)
	err := func() error {
		lock := self.runLock(runId)
		lock.Lock()
		defer lock.Unlock()
		run, err := self.Get(runId)
		if errors.Is(err, ErrSidecarStoreAbsent) {
			return ErrRunUnknown
		} else if err != nil {
			return err
		}
		if run.AutoFlagged {
			return nil
		}
		flagged := run.clone()
		self.applyMemoryTaint(flagged)
		self.applyMemoryMarks(flagged)
		return self.write(flagged)
	}()
	testHookBarrier("record.auto_flag.after", key)
	return err
}

// Whether the run is flagged: true when this process flagged it or its file says so, and true with
// ErrRunMarksUnread where its file is missing or unreadable, so a reader fails closed.
func (self *RunStore) AutoFlagged(runId Id) (bool, error) {
	if self.autoFlaggedInMemory(runId) {
		return true, nil
	}
	run, err := self.Get(runId)
	if err != nil {
		return true, fmt.Errorf("%w: %w", ErrRunMarksUnread, err)
	}
	if run.AutoFlagged {
		self.flagAutoInMemory(runId)
	}
	return run.AutoFlagged, nil
}

// Past a run's limit of automatic approvals.
var ErrRunAutoLimit = errors.New("the run's automatic approvals are at their limit")

// An ask or decline stopped automatic approval for this run.
var errRunAutoFlagged = errors.New("an ask or a decline ended automatic approvals in this run")

// The run's automatic approvals so far, as its file holds them.
func (self *RunStore) AutoApprovalCount(runId Id) (int, error) {
	run, err := self.Get(runId)
	if err != nil {
		return 0, err
	}
	return run.AutoApprovalCount, nil
}

// Counts one more automatic approval of the run, fsynced before it answers. A flagged run or one at maxCount
// counts none. ErrRunUnknown for a run with no file.
func (self *RunStore) TakeAutoApproval(ctx context.Context, runId Id, maxCount int) (int, error) {
	if err := ctx.Err(); err != nil {
		return 0, err
	}
	lock := self.runLock(runId)
	lock.Lock()
	defer lock.Unlock()
	run, err := self.Get(runId)
	if errors.Is(err, ErrSidecarStoreAbsent) {
		return 0, ErrRunUnknown
	} else if err != nil {
		return 0, err
	}
	if run.AutoFlagged || self.autoFlaggedInMemory(runId) {
		return run.AutoApprovalCount, errRunAutoFlagged
	}
	if maxCount <= run.AutoApprovalCount {
		return run.AutoApprovalCount, ErrRunAutoLimit
	}
	counted := run.clone()
	counted.AutoApprovalCount += 1
	self.applyMemoryTaint(counted)
	self.applyMemoryMarks(counted)
	if err := self.write(counted); err != nil {
		return run.AutoApprovalCount, err
	}
	return counted.AutoApprovalCount, nil
}

// Removes each run file RunFileRetention past its newest Coverage (§16.6's retention row). A run with no Coverage yet,
// or a file that does not read, is kept. A removed run reads tainted from then on. Answers how many went.
func (self *RunStore) Sweep(ctx context.Context) (int, error) {
	entries, err := self.store.List("")
	if err != nil {
		return 0, err
	}
	now := self.clock.Now()
	removedCount := 0
	for _, entry := range entries {
		if err := ctx.Err(); err != nil {
			return removedCount, err
		}
		runId, err := ParseId(entry.Name)
		if err != nil || runFileName(runId) != entry.Name {
			continue
		}
		removed, err := func() (bool, error) {
			lock := self.runLock(runId)
			lock.Lock()
			defer lock.Unlock()
			run, err := self.Get(runId)
			if err != nil || run.CoverageMillis == 0 {
				return false, nil
			}
			if now.Before(time.UnixMilli(run.CoverageMillis).Add(self.settings.RunFileRetention)) {
				return false, nil
			}
			if err := self.store.Remove(runFileName(runId)); err != nil {
				self.processIndex.unsettle(runId)
				return true, err
			}
			self.processIndex.remove(runId)
			return true, nil
		}()
		if err != nil {
			return removedCount, err
		}
		if removed {
			removedCount += 1
		}
	}
	return removedCount, nil
}

// The network's run store. One per Sidecar, so a taint set in memory is every reader's. ErrSidecarStoreLocked before
// enrollment.
func (self *Sidecar) Runs() (*RunStore, error) {
	networkId := self.knownNetworkId()
	if self.instance == nil || networkId == nil {
		return nil, ErrSidecarStoreLocked
	}
	self.records.stateLock.Lock()
	defer self.records.stateLock.Unlock()
	self.records.forNetworkWithLock(*networkId)
	if self.records.runs == nil {
		runs, err := NewRunStore(self.LocalStore(), self.settings.Mcp, self.settings.ClockOrReal())
		if err != nil {
			return nil, err
		}
		self.records.runs = runs
	}
	return self.records.runs, nil
}

// Whether a run is tainted, for EVS2's provenance bit, SEARCH's trust and the record's sealing (RecordRunView): true
// before enrollment and whenever the run store cannot answer.
func (self *Sidecar) RunTainted(runId Id) bool {
	runs, err := self.Runs()
	if err != nil {
		return true
	}
	return runs.Tainted(runId)
}

// A scheduled run never consults the classifier. If its origin cannot be
// recovered, withhold automation and leave the request for the person.
func (self *Sidecar) RunScheduled(runId Id) bool {
	runs, err := self.Runs()
	if err != nil {
		return true
	}
	run, err := runs.Get(runId)
	return err != nil || run == nil || run.Scheduled
}

// Enumerate only sealed local runs that can be read. An unreadable run cannot prove a held write.
func (self *RunStore) readableRuns(ctx context.Context) ([]*RunFile, error) {
	entries, err := self.store.List("")
	if err != nil {
		return nil, err
	}
	runs := []*RunFile{}
	for _, entry := range entries {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		runId, err := ParseId(entry.Name)
		if err != nil || runFileName(runId) != entry.Name {
			continue
		}
		run, err := self.Get(runId)
		if err != nil {
			continue
		}
		runs = append(runs, run)
	}
	return runs, nil
}
