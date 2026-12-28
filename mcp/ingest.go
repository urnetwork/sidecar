//go:build !js && (!ios || macos) && !android && (!sdk_mobile_bind || ((macos || (darwin && !ios)) && !ios_extension))

// §16.7's ingest (R-MCP-2, R-MCP-4, R-MCP-6, R-MCP-8, D-MCP-5, I-9): the Ingested table as RECORD.md section 6.3's
// kinds, each entry a RecordDraft to RecordWriter.Append, which seals it with the writer's chain, a per-entry key and
// salt, the run's tainted label and the mode's routing, and returns once it is durable, with evs down or the daemon
// locked. This package supplies headers and redacted bodies:
//
//	transcript   ingest_transcript.go: transcript_path tailed at Stop, SubagentStop, PreCompact, SessionEnd and
//	             every Ingest.TranscriptTailInterval, line-framed, so a secret never splits across reads
//	tool_call    ingest_tools.go: the PostToolUse family, source hook, and the daemon's own MCP calls, source
//	             observed, each with RECORD.md section 4.4's tool action_id
//	hook_event   ingest_tools.go: PreToolUse, PermissionRequest and the lifecycle events, the payload redacted
//	permission   ingest_tools.go: PermissionRequest events and the modes they ran under
//	context      ingest_context.go: a stage 1 entry at SessionStart, stage 2 when the model or mode changes, with
//	             instruction files by hash and never their text, and the run title; and a stage 2 entry with each
//	             user prompt, redacted, as it arrives, while the run's prompts stay within a card's 2 KiB (QD-900)
//	change, blob ingest_context.go: each hook's scan of MCP-M3-20's restore point, with hashes and attribution, and
//	             the after bytes of each changed file within Ingest.FileByteCount as a blob
//	coverage     ingest_coverage.go: at SessionEnd or after Record.CoverageIdleTimeout idle, naming the sources,
//	             every gap counted where it occurred, and first_seq and last_seq
//
// A harness's copies of the MCP web_search tool's results, in its hook payloads and transcript lines, become their
// stubs before anything of them is redacted or sealed (DESIGN-COMPUTE §24.9, CTXH-M13-01; sidecar.SessionStubber),
// matched by the calls that carried them and by the hashes the tool served in the run.
//
// Limits are Ingest's settings: a payload or tool body over PayloadByteCount is cut, a file over FileByteCount goes by
// its path alone, with no hash, since a hash must be of the bytes as sealed, after redaction (RECORD.md section 5;
// ingest_sealed_hash.go), and a run past RunHourByteCount in an hour drops the rest of that hour's bodies. Every cut, missed
// event, redaction, bypass mode and changed config is a gap on the run's file (RunStore.AddGap), in RECORD.md's codes,
// counted where it occurs and never inferred at the end. Redaction runs before anything is sealed, with the network's
// spool redactor (MCP-M3-17); with none, nothing is sealed and the event is a gap, the closed direction. A run in a
// bypass mode is recorded and gapped bypass_mode; voiding its harness evidence is MCP-M3-10's.
//
// Run-level drafts carry the vault's fields; RECORD's RecordProjectForTeam strips them at M6, so nothing here
// branches on team mode. RunLifecycle is the seam MCP-M6-02 wires to DirectoryRuns; RunCapture and RunCardSchedule
// are the run card's inputs and cadence (ingest_runcard.go), every input redacted before it is sealed.
//
// Safe for concurrent use: stateLock guards the run table, each run's own lock its state, and neither is held across
// Append, a scan or a call out.

package mcp

import (
	"context"
	"encoding/json"
	"errors"
	"maps"
	"slices"
	"sync"
	"sync/atomic"
	"unicode/utf8"

	"google.golang.org/protobuf/proto"

	"github.com/urnetwork/sidecar"
)

// §5.9's directory and class for the ingest's own state, and its file's version: format values.
const (
	ingestDirectoryName = "ingest"
	ingestClass         = "ingest"
	ingestStateVersion  = 1
)

// The MCP tool whose results the ingest stubs (DESIGN-COMPUTE §24.9), on ur's server: an identifier.
const ingestWebSearchTool = "web_search"

// Nothing can be sealed: the network has no redactor (no spool), so the event is a gap.
var ErrIngestNoRedactor = errors.New("ingest has no redactor")

// §16.7's run lifecycle, which MCP-M6-02 wires to RECORD-M6-16's DirectoryRuns (ingest_directory.go): SessionStart's
// title, project and branch, hook activity, and SessionEnd or Coverage. Nothing else of a session reaches it (I-20).
// Nil wires nothing.
type RunLifecycle interface {
	// A run's first bound SessionStart, with what §16.11's announcement takes; again when its title first arrives
	// after that, and when a run its Coverage ended moves again.
	RunStarted(ctx context.Context, networkId sidecar.Id, start *RunLifecycleStart)
	// A hook event of a started run.
	RunMoved(ctx context.Context, networkId sidecar.Id, runId sidecar.Id)
	// SessionEnd, or the run's Coverage after idling.
	RunEnded(ctx context.Context, networkId sidecar.Id, runId sidecar.Id)
}

// What RunStarted carries.
type RunLifecycleStart struct {
	RunId   sidecar.Id
	Harness string
	// §5.8's agent label of the run's project, empty for none, and the model the harness named.
	AgentLabel string
	Model      string
	// §16.10's run title, 120 B after redaction; empty until known.
	Title   string
	Project string
	Branch  string
}

// §16.10's run-card inputs as ingest captured them, all redacted: the values the run's entries carry, which its card
// folds from the stream (ingest_runcard.go), as of one moment.
type RunCapture struct {
	RunId      sidecar.Id
	Harness    string
	AgentLabel string
	Model      string
	Project    string
	Branch     string
	// 120 B after redaction.
	Title string
	// Tool names with their counts.
	ToolCounts map[string]int
	// Up to Ingest.RunCardPathCount touched paths, relative to the worktree.
	TouchedPaths []string
	// The first Ingest.RunCardPromptByteCount of the user prompts, redacted, one a line: the prompts the run's stage 2
	// context entries carry (QD-900).
	Prompts            string
	StartedMillis      int64
	LastActivityMillis int64
	EndedMillis        int64
}

// What Ingest needs.
type IngestArgs struct {
	Server *McpServer
	// The network's record writer: *sidecar.Sidecar's Record().Writer(). Nil reads McpRecordNetwork off the
	// network, and a network that is neither answers an error, so nothing is captured and every event is a gap.
	Writers func(network McpNetwork) (sidecar.RecordWriter, error)
	// The network's redactor, the spool's by default (MCP-M3-17), whose key turns with the spool's epoch. A network
	// with none seals nothing: each of its events is a gap.
	Redactors func(network McpNetwork) (*sidecar.Redactor, error)
	// MCP-M3-20's points; nil scans nothing, so no change or blob entry is written and the scan source is absent.
	Restore *RestorePoints
	// MCP-M6-02's seam; nil wires nothing.
	Lifecycle RunLifecycle
	// The person's home, for the instruction files there and `.ur`; empty reads none.
	Home string
	// A followed folder's watch (ingest_links.go), cli's fsnotify; nil watches nothing.
	FileWatch IngestFileWatch
	// §16.18's file events' watch (ingest_fsevents.go), cli's; nil watches nothing.
	WorktreeWatch IngestWorktreeWatch
	// §16.8's record settings, for CoverageIdleTimeout and CardInterval. Nil takes the defaults.
	Record *sidecar.SidecarRecordSettings
	// What hears each run's card dues (ingest_runcard.go): the record log's companion schedule. Nil hears nothing.
	RunCards RunCardSchedule
}

// A network that keeps the hashes the MCP web_search tool served (DESIGN-COMPUTE §24.9): *sidecar.Sidecar.
type ingestServedNetwork interface {
	SessionServedHashes() (*sidecar.SessionServedHashes, error)
}

// The run's matcher of web_search results, over the network's served set where it has one, else by the calls its
// lines and payloads name alone; one built while the network had no served set, locked say, is built again once it
// has one. The run's lock is held.
func (self *Ingest) stubberWithLock(run *ingestRun) *sidecar.SessionStubber {
	if run.stubber != nil && run.stubberServed {
		return run.stubber
	}
	var served *sidecar.SessionServedHashes
	if network, ok := run.network.(ingestServedNetwork); ok {
		if built, err := network.SessionServedHashes(); err == nil {
			served = built
		}
	}
	if run.stubber == nil || served != nil {
		run.stubber = sidecar.NewSessionStubber(served, run.runId)
		run.stubberServed = served != nil
	}
	return run.stubber
}

// The event's payload with each copy of a web_search result stubbed (DESIGN-COMPUTE §24.9, CTXH-M13-01): a
// PostToolUse of ur's web_search keeps its call and loses its result, and any payload a result of a call the run met,
// or a text the tool served in the run, is stubbed where it stands. A payload the matcher cannot read is kept as an
// empty object and a missed_event, so no result is recorded. The run's lock is held.
func (self *Ingest) stubPayloadWithLock(ctx context.Context, run *ingestRun, event *HookEvent, payload []byte) []byte {
	if len(payload) == 0 {
		return payload
	}
	names := event.ToolServer == urMcpServerName && event.ToolName == ingestWebSearchTool
	stubbed, _, err := self.stubberWithLock(run).StubPayload(payload, names)
	if err != nil {
		self.gap(ctx, run.network, run.networkId, run.runId, sidecar.RecordCoverageGapMissedEvent)
		return []byte("{}")
	}
	return stubbed
}

// A network whose record writer the daemon exposes: *sidecar.Sidecar through Record().Writer().
type McpRecordNetwork interface {
	Record() (*sidecar.SidecarRecord, error)
}

// §16.7's ingest. See the file's header.
type Ingest struct {
	server        *McpServer
	clock         sidecar.Clock
	log           sidecar.Logger
	settings      *sidecar.SidecarIngestSettings
	record        *sidecar.SidecarRecordSettings
	writers       func(network McpNetwork) (sidecar.RecordWriter, error)
	redactors     func(network McpNetwork) (*sidecar.Redactor, error)
	restore       *RestorePoints
	lifecycle     RunLifecycle
	home          string
	fileWatch     IngestFileWatch
	worktreeWatch IngestWorktreeWatch
	// the worktrees watched for file events
	fileEvents ingestFileEvents
	// the run cards' schedule, nil for none, and the kinds a vault's card folds
	runCards    RunCardSchedule
	cardSources []sidecar.RecordKind
	// set by Close: no run waits past it
	closed atomic.Bool

	stateLock sync.Mutex
	runs      map[restorePointKey]*ingestRun
	// events seen while a network was Locked, or whose run's state did not read, by session, each a missed_event once
	// the run binds
	lockedEvents map[restoreLockedKey]int
	// each run's gaps its file has yet to take, by code (countGap)
	runHeldGaps map[restorePointKey]map[string]int
	// each network's answers to its redactor's questions (ingest_private.go)
	answers ingestAnswers
}

// Ingest over the server, installed on it: its hook capture and MCP-M3-20's holds.
func NewIngest(args *IngestArgs) *Ingest {
	server := args.Server
	record := args.Record
	if record == nil {
		record = sidecar.DefaultSidecarSettings().Record
	}
	writers := args.Writers
	if writers == nil {
		writers = func(network McpNetwork) (sidecar.RecordWriter, error) {
			recordNetwork, ok := network.(McpRecordNetwork)
			if !ok {
				return nil, errors.New("the network has no record writer")
			}
			record, err := recordNetwork.Record()
			if err != nil {
				return nil, err
			}
			return record.Writer(), nil
		}
	}
	redactors := args.Redactors
	if redactors == nil {
		redactors = func(network McpNetwork) (*sidecar.Redactor, error) {
			spool, err := network.Spool()
			if err != nil {
				return nil, err
			}
			redactor := spool.Redactor()
			if redactor == nil {
				return nil, ErrIngestNoRedactor
			}
			return redactor, nil
		}
	}
	self := &Ingest{
		server:        server,
		clock:         server.clock,
		log:           server.log,
		settings:      server.settings.Ingest,
		record:        record,
		writers:       writers,
		redactors:     redactors,
		restore:       args.Restore,
		lifecycle:     args.Lifecycle,
		home:          args.Home,
		fileWatch:     args.FileWatch,
		worktreeWatch: args.WorktreeWatch,
		fileEvents:    ingestFileEvents{rootWatches: map[string]*ingestRootWatch{}},
		runCards:      args.RunCards,
		cardSources:   ingestCardSources(),
		runs:          map[restorePointKey]*ingestRun{},
		lockedEvents:  map[restoreLockedKey]int{},
		runHeldGaps:   map[restorePointKey]map[string]int{},
	}
	server.stateLock.Lock()
	server.threadSession = self.threadSession
	server.stateLock.Unlock()
	server.SetHookCapture(self.captureHook)
	server.SetHookOvertaken(self.noteOvertaken)
	server.SetHookMissed(self.noteMissed)
	if self.restore != nil {
		server.SetHookHolds(self.restore.HookHolds())
		// run_restore reads the same points (MCP-M3-22)
		server.SetRestorePoints(self.restore)
	}
	return self
}

// One run's ingest state, in memory and in ingest/<run_id>.
type ingestRun struct {
	// Single-use stage-two rows in the current session, under runLock.
	attached  map[sidecar.AgentThreadId]bool
	networkId sidecar.Id
	runId     sidecar.Id
	network   McpNetwork

	// one event or tail at a time
	runLock sync.Mutex
	// the persisted part
	state *ingestRunState
	// the timers of a live run: the idle coverage and the transcript tail
	idleStop func() bool
	tailStop func() bool
	// the ended run's coverage does not count the person's newest answer yet (ingest_private.go)
	answerDue bool
	// whether the file needs writing
	dirty bool
	// the capture under way follows its hook's answer
	isFollowing bool
	// The verified folder may be larger than the transcript checkpoint.
	fileIds      map[string]sidecar.Id
	fileIdsDirty bool
	// Prompt notices require an access made by the same live process.
	fileCaller sidecar.ProcessIdentity
	fileReads  map[sidecar.Id]uint64
	// the card's cadence (ingest_runcard.go): the moved due's timer, when the last due was, whether a source entry
	// came since, and the dues waiting for the lock to be released
	cardStop      func() bool
	cardDueMillis int64
	cardMoved     bool
	cardDues      []*ingestCardDue
	// the run's matcher of web_search results (DESIGN-COMPUTE §24.9): the calls its lines and payloads named, over the
	// network's served set; built at the run's first need, and again while it has no served set
	stubber       *sidecar.SessionStubber
	stubberServed bool

	// The last assistant answer, only after sealing the redacted transcript.
	threadAssistant string

	// the hash of what stands in the transcript before the tail's place, nil before this process's first tail
	// (ingest_stores.go)
	transcriptPlace []byte

	// ur's own calls in the record, oldest first, whose hooks have not reported them (ingest_tools.go).
	observedCalls []*ingestObservedCall

	// the files the run left a value of the person's list in, and those values' entries that a commit of the run's holds
	// (ingest_sent.go)
	listedFiles       map[string]bool
	committedEntryIds []string
}

// The persisted part of a run's ingest state: enough for a restart to resume the tail, keep the hour's budget and
// write the Coverage's range.
type ingestRunState struct {
	// Digest of the separately sealed folder identities at this checkpoint.
	FileIdsSha256 []byte `json:"file_ids_sha256,omitempty"`
	Version       int    `json:"version"`
	Harness       string `json:"harness"`
	SessionId     string `json:"session_id"`
	Cwd           string `json:"cwd"`
	// The session's own recorded starting folder. A later tool's cwd cannot widen the scan.
	ThreadFolder string `json:"thread_folder,omitempty"`
	// the transcript and how far it was read: a byte offset and the next line's number, from 1
	TranscriptPath string `json:"transcript_path"`
	TranscriptAt   int64  `json:"transcript_at"`
	TranscriptLine uint64 `json:"transcript_line"`
	// the harness's vendor keeps a copy of the session as it goes (ingest_sent.go)
	Synced bool `json:"synced,omitempty"`
	// the run-hour budget: the hour's start and what was captured in it
	HourStartMillis int64 `json:"hour_start_millis"`
	HourByteCount   int64 `json:"hour_byte_count"`
	// the writer's chain across this run's entries
	FirstSeq uint64 `json:"first_seq"`
	LastSeq  uint64 `json:"last_seq"`
	// the context entry's fields, for the stage 2 rule
	HarnessVersion string `json:"harness_version"`
	Model          string `json:"model"`
	PermissionMode string `json:"permission_mode"`
	Started        bool   `json:"started"`
	Bypass         bool   `json:"bypass"`
	// the run card's inputs
	Title              string         `json:"title"`
	AgentLabel         string         `json:"agent_label"`
	Project            string         `json:"project"`
	Branch             string         `json:"branch"`
	ToolCounts         map[string]int `json:"tool_counts"`
	TouchedPaths       []string       `json:"touched_paths"`
	Prompts            string         `json:"prompts"`
	StartedMillis      int64          `json:"started_millis"`
	LastActivityMillis int64          `json:"last_activity_millis"`
	EndedMillis        int64          `json:"ended_millis"`
	// the sources seen, for Coverage
	Sources []string `json:"sources"`
	// whether the newest Coverage is newer than the last event
	Covered bool `json:"covered"`
	// the after hashes already stored as blobs, hex of the bytes as sealed, after redaction, newest last (a state
	// written before that held the bytes' own, which match the sealed ones wherever nothing was redacted)
	BlobHashes []string `json:"blob_hashes"`
	// the transcript's missing path was counted once
	TranscriptGapped bool `json:"transcript_gapped"`
	// the card's start due was heard: the run's first source entry was written
	CardStarted bool `json:"card_started"`
}

// The run's state, made or read on first use: read back from the store after a restart, which counts downtime.
func (self *Ingest) runFor(ctx context.Context, network McpNetwork, networkId sidecar.Id, runId sidecar.Id) (*ingestRun, error) {
	key := restorePointKey{networkId: networkId, runId: runId}
	run, ok := func() (*ingestRun, bool) {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		run, ok := self.runs[key]
		return run, ok
	}()
	if ok {
		return run, nil
	}
	run = &ingestRun{networkId: networkId, runId: runId, network: network}
	store, err := self.store(network)
	if err != nil {
		return nil, err
	}
	state := &ingestRunState{}
	found, err := readRestoreJson(store, runId.String(), state, self.settings.IngestStateByteCount)
	if errors.Is(err, sidecar.ErrSidecarStoreFailed) {
		// a state that does not read would lose the run's every later event: the run starts over, its transcript from the
		// first line, since a line recorded twice loses nothing and one never read does
		self.log.Warningf("[ingest]a run's state starts over: %s", err)
		self.gap(ctx, network, networkId, runId, sidecar.RecordCoverageGapDowntime)
		state = &ingestRunState{}
	} else if err != nil {
		return nil, err
	}
	if found && state.Version == ingestStateVersion {
		run.state = state
		run.loadFileIds(store, self.settings.RestoreManifestByteCount)
		if !state.Covered {
			// a restart while the run lived: whatever came between is lost
			self.gap(ctx, network, networkId, runId, sidecar.RecordCoverageGapDowntime)
		}
	} else {
		run.state = &ingestRunState{Version: ingestStateVersion, ToolCounts: map[string]int{}}
		run.dirty = true
	}
	if run.state.ToolCounts == nil {
		run.state.ToolCounts = map[string]int{}
	}
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	if existing, ok := self.runs[key]; ok {
		return existing, nil
	}
	self.runs[key] = run
	return run, nil
}

// ingest/ under the network's store.
func (self *Ingest) store(network McpNetwork) (sidecar.SidecarStore, error) {
	return network.LocalStore().Directory(ingestDirectoryName, ingestClass)
}

// Writes the run's state when it changed. Once an open one is on the disk, the run's hooks may be answered before their
// entries (hook_follow.go). The run's lock is held.
func (self *Ingest) saveRunWithLock(run *ingestRun) {
	if !run.dirty {
		return
	}
	store, err := self.store(run.network)
	if err != nil {
		return
	}
	if err := run.saveWithLock(store, self.settings.RestoreManifestByteCount, self.settings.IngestStateByteCount); err != nil {
		self.log.Warningf("[ingest]a run's state was not written: %s", err)
		return
	}
	if !run.state.Covered {
		self.server.hooks.followers.noteOpen(restorePointKey{networkId: run.networkId, runId: run.runId})
	}
}

// Counts a gap on the run's file, where it occurred, and, for a gap that can hide a change, tells the restore point its
// next interval is foreign.
func (self *Ingest) gap(ctx context.Context, network McpNetwork, networkId sidecar.Id, runId sidecar.Id, code string) {
	self.countGap(ctx, network, networkId, runId, code)
	if self.restore != nil && ingestGapHidesChange(code) {
		self.restore.NoteGap(networkId, runId)
	}
}

// Counts a gap on the run's file, whether or not the hook that met it still waits. One the file does not take, its
// network Locked or its disk full, is held: the run's next event counts it, and a Coverage before that names it. A
// process that ends holding one leaves the run open, so its next start counts downtime.
func (self *Ingest) countGap(ctx context.Context, network McpNetwork, networkId sidecar.Id, runId sidecar.Id, code string) {
	err := func() error {
		runs, err := network.Runs()
		if err != nil {
			return err
		}
		return runs.AddGap(context.WithoutCancel(ctx), runId, code)
	}()
	if err == nil || errors.Is(err, sidecar.ErrRunUnknown) {
		return
	}
	self.log.Warningf("[ingest]a gap is held, its run's file not written: %s", err)
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	key := restorePointKey{networkId: networkId, runId: runId}
	if self.runHeldGaps[key] == nil {
		self.runHeldGaps[key] = map[string]int{}
	}
	self.runHeldGaps[key][code] += 1
}

// Counts the run's held gaps on its file, answering those it still does not take. The run's lock is held.
func (self *Ingest) takeHeldGapsWithLock(ctx context.Context, run *ingestRun) map[string]int {
	key := restorePointKey{networkId: run.networkId, runId: run.runId}
	held := func() map[string]int {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		held := self.runHeldGaps[key]
		delete(self.runHeldGaps, key)
		return held
	}()
	if len(held) == 0 {
		return nil
	}
	runs, err := run.network.Runs()
	if err == nil {
		err = runs.AddGaps(context.WithoutCancel(ctx), run.runId, held)
	}
	if err == nil || errors.Is(err, sidecar.ErrRunUnknown) {
		return nil
	}
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	if self.runHeldGaps[key] == nil {
		self.runHeldGaps[key] = map[string]int{}
	}
	for code, count := range held {
		self.runHeldGaps[key][code] += count
	}
	return maps.Clone(self.runHeldGaps[key])
}

// Counts a tool of the run that may have begun with captures before it still to come, until done closes: their scans
// may find what it changed, so what they find is foreign. The next tool's own scan is not.
func (self *Ingest) noteOvertaken(ctx context.Context, network McpNetwork, networkId sidecar.Id, runId sidecar.Id, done <-chan struct{}) {
	if self.restore != nil {
		self.restore.NoteOvertaken(networkId, runId, done)
	}
	self.countGap(ctx, network, networkId, runId, sidecar.RecordCoverageGapHookFailure)
}

// Whether a coverage gap can hide a change from §16.7's attribution, which then reads the interval foreign: a missed
// event, a hook that failed, downtime, a changed harness config, a lost run file. A gap that marks only a cut or a
// stand-in in the record (a redaction, an oversize body, a truncated list or transcript, a tool id the harness never
// gives, as Cursor never does, a prompt-skipping mode, a spool drop) hides no hook from the restore point, whose ledger
// keeps every observation itself; were it foreign, no Cursor edit could ever be restored (MCP-M3-27's FS-26).
func ingestGapHidesChange(code string) bool {
	switch code {
	case sidecar.RecordCoverageGapMissedEvent, sidecar.RecordCoverageGapHookFailure, sidecar.RecordCoverageGapDowntime,
		sidecar.RecordCoverageGapConfigChanged, sidecar.RecordCoverageGapRunFileMissing:
		return true
	}
	return false
}

// The network's redactor, as the seam gives it.
func (self *Ingest) redactor(network McpNetwork) (*sidecar.Redactor, error) {
	return self.redactors(network)
}

// Where the list says that a value of an attached session was met. A format value.
const ingestRedactPlace = "attached_harness"

// text redacted, each match a redaction gap on the run and a read of the harness's own model's. The run's lock is held.
func (self *Ingest) redact(ctx context.Context, run *ingestRun, redactor *sidecar.Redactor, text []byte) []byte {
	redacted, matches := redactor.RedactSentAt(&sidecar.RedactWhere{RunId: &run.runId, Place: ingestRedactPlace}, text, self.readersWithLock(run)...)
	for range matches {
		self.gap(ctx, run.network, run.networkId, run.runId, sidecar.RecordCoverageGapRedaction)
	}
	return redacted
}

// One entry to append for a run.
type ingestEntry struct {
	kind   sidecar.RecordKind
	source sidecar.RecordSource
	// 32 bytes, or nil
	actionId []byte
	body     proto.Message
	// what the body costs against the run-hour budget
	byteCount int64
	// the source code the entry adds to Coverage
	coverageSource string
}

// Appends an entry for the run through the network's writer, within the run-hour budget: a budgeted entry past
// RunHourByteCount is dropped, oversize. The seq range the writer answers is kept for the Coverage. The run's lock is
// held. The answer is whether the entry was appended.
func (self *Ingest) appendWithLock(ctx context.Context, run *ingestRun, entry *ingestEntry) bool {
	_, ok := self.appendEntryWithLock(ctx, run, entry)
	return ok
}

// appendWithLock, answering beside it the first copy of the entry the writer sealed, nil where every copy waits in the
// spool.
func (self *Ingest) appendEntryWithLock(ctx context.Context, run *ingestRun, entry *ingestEntry) (*sidecar.RecordEntryRef, bool) {
	now := self.clock.Now()
	state := run.state
	if entry.byteCount != 0 && !self.budgetWithLock(ctx, run, entry.byteCount) {
		return nil, false
	}
	if entry.coverageSource != "" && !slices.Contains(state.Sources, entry.coverageSource) {
		state.Sources = append(state.Sources, entry.coverageSource)
		run.dirty = true
	}
	writer, err := self.writers(run.network)
	if err != nil {
		self.log.Warningf("[ingest]no record writer: %s", err)
		self.gap(ctx, run.network, run.networkId, run.runId, sidecar.RecordCoverageGapMissedEvent)
		return nil, false
	}
	self.linkEntryWithLock(run, entry.body)
	runId := run.runId
	refs, err := writer.Append(&sidecar.RecordDraft{
		Kind:       entry.kind,
		Source:     entry.source,
		RunId:      &runId,
		ActionId:   entry.actionId,
		TimeMillis: now.UnixMilli(),
		Body:       entry.body,
	})
	if err != nil {
		self.log.Warningf("[ingest]an entry was not appended: %s", err)
		self.gap(ctx, run.network, run.networkId, run.runId, sidecar.RecordCoverageGapMissedEvent)
		return nil, false
	}
	// a card source moves the run's card (ingest_runcard.go)
	self.noteCardSourceWithLock(run, entry.kind)
	var sealed *sidecar.RecordEntryRef
	for _, ref := range refs {
		if ref.Spooled {
			continue
		}
		if sealed == nil {
			sealed = ref
		}
		if state.FirstSeq == 0 || ref.Seq < state.FirstSeq {
			state.FirstSeq = ref.Seq
		}
		if state.LastSeq < ref.Seq {
			state.LastSeq = ref.Seq
		}
		run.dirty = true
	}
	return sealed, true
}

// The hook capture the server calls after each event's binding (hook_coverage.go): the event's entries, the
// transcript's tail where due, the scan, the lifecycle and the timers. An error is logged and counted as a gap,
// never returned to the hook, which acked what it needed first.
func (self *Ingest) captureHook(ctx context.Context, captured *HookCaptured) error {
	if captured.Locked || captured.RunId == (sidecar.Id{}) {
		// run files and the writer are closed: the writer would spool, but the run is unknown, so the event is
		// lost and counted at the next event (ingestLocked binds nothing)
		self.noteLockedEvent(captured)
		return nil
	}
	run, err := self.runFor(ctx, captured.Network, captured.NetworkId, captured.RunId)
	if err != nil {
		self.log.Warningf("[ingest]a run's state could not be read: %s", err)
		self.gap(ctx, captured.Network, captured.NetworkId, captured.RunId, sidecar.RecordCoverageGapMissedEvent)
		return nil
	}
	// once the lock below is released
	defer self.deliverCardDues(ctx, run)
	run.runLock.Lock()
	defer run.runLock.Unlock()
	run.isFollowing = captured.IsFollowing
	defer func() { run.isFollowing = false }()
	defer self.saveRunWithLock(run)
	self.takeHeldGapsWithLock(ctx, run)
	self.takeSpoolDropsWithLock(ctx, run)
	now := self.clock.Now()
	event := captured.Event
	state := run.state
	state.LastActivityMillis = now.UnixMilli()
	if state.Harness == "" {
		state.Harness = event.Harness
	}
	// the event's own session among them: a run's first event may follow others seen while Locked
	self.takeLockedGapsWithLock(ctx, run, state.SessionId, event.SessionId)
	state.SessionId = event.SessionId
	if event.Cwd != "" {
		state.Cwd = event.Cwd
	}
	if event.TranscriptPath != "" {
		state.TranscriptPath = event.TranscriptPath
	}
	run.dirty = true
	self.noteStoresWithLock(run, event)
	reopened := state.Covered
	if reopened || event.Kind == HookEventSessionStart || event.Kind == HookEventSessionEnd {
		run.fileReads = nil
	}
	self.reopenWithLock(run)
	if !slices.Contains(state.Sources, sidecar.RecordCoverageSourceHooks) {
		state.Sources = append(state.Sources, sidecar.RecordCoverageSourceHooks)
	}
	redactor, err := self.redactor(captured.Network)
	if err != nil {
		self.gap(ctx, run.network, run.networkId, run.runId, sidecar.RecordCoverageGapMissedEvent)
		self.armIdleWithLock(run)
		return nil
	}
	if event.Kind == HookEventSessionStart || !state.Started {
		if err := redactor.StartSession(); err != nil {
			self.gap(ctx, run.network, run.networkId, run.runId, sidecar.RecordCoverageGapRedaction)
		}
	}
	// a harness's copies of web_search results never reach a capture (§24.9)
	payload := self.stubPayloadWithLock(ctx, run, event, captured.Payload)
	if event.PermissionMode != "" && slices.Contains(self.settings.BypassPermissionModes, event.PermissionMode) {
		if !state.Bypass || state.PermissionMode != event.PermissionMode {
			self.gap(ctx, run.network, run.networkId, run.runId, sidecar.RecordCoverageGapBypassMode)
		}
		state.Bypass = true
	}
	var threadReply string
	if event.Kind == HookEventUserPrompt {
		run.threadAssistant = ""
	}
	self.watchFolderWithLock(run)
	self.captureContextWithLock(ctx, run, redactor, event, payload)
	switch event.Kind {
	case HookEventPostToolUse:
		self.captureToolCallWithLock(ctx, run, redactor, event, payload)
	default:
		captured.EventLeaf, threadReply = self.captureHookEventWithLock(ctx, run, redactor, event, payload)
	}
	self.captureHookModelCallWithLock(ctx, run, redactor, event, payload)
	if event.Kind == HookEventPermissionRequest {
		self.capturePermissionWithLock(ctx, run, redactor, event)
	}
	if event.Kind == HookEventUserPrompt {
		self.capturePromptWithLock(ctx, run, redactor, event, payload)
		if len(captured.EventLeaf) != 0 && ctx.Err() == nil {
			self.filePromptWithLock(run, event, redactor)
		}
	}
	self.captureScanWithLock(ctx, run, redactor, event, payload)
	// after the scan, which finds the commit a push made in the same call sent
	self.notePushWithLock(ctx, run, redactor, event, payload)
	switch event.Kind {
	case HookEventStop, HookEventCompact, HookEventSessionEnd:
		self.tailTranscriptWithLock(ctx, run, redactor)
	}
	if !event.Unknown && !event.Drifted {
		if event.Kind != HookEventSessionEnd && event.SessionId != "" && state.Started && !state.Bypass {
			event.attached = &attachedRecordTarget{ingest: self, run: run, harness: event.Harness, session: event.SessionId}
		}
		self.reportSessionWithLock(run, event.Kind, threadReply)
	}
	if self.lifecycle != nil && state.Started && event.Kind != HookEventSessionStart && event.Kind != HookEventSessionEnd {
		self.lifecycle.RunMoved(ctx, run.networkId, run.runId)
	}
	if event.Kind == HookEventSessionEnd {
		if !self.coverWithLock(ctx, run, redactor) {
			self.armIdleWithLock(run)
		}
		return nil
	}
	if reopened && self.lifecycle != nil && state.Started {
		// a run ended by idling moved again: its next Coverage supersedes (RECORD.md's re-open row), and the
		// lifecycle, which heard its end, hears it start again
		self.lifecycleStartWithLock(ctx, run)
		self.lifecycle.RunMoved(ctx, run.networkId, run.runId)
	}
	self.armIdleWithLock(run)
	self.armTailWithLock(run)
	return nil
}

// The spool's drops since the last event, each a spool_drop gap.
func (self *Ingest) takeSpoolDropsWithLock(ctx context.Context, run *ingestRun) {
	spool, err := run.network.Spool()
	if err != nil {
		return
	}
	for i := spool.TakeDropCount(); 0 < i; i -= 1 {
		self.gap(ctx, run.network, run.networkId, run.runId, sidecar.RecordCoverageGapSpoolDrop)
	}
}

// What the server hands the capture for one hook event, after its binding.
type HookCaptured struct {
	Network   McpNetwork
	NetworkId sidecar.Id
	// Zero while the event bound nothing: a Locked network, or an event naming no session.
	RunId sidecar.Id
	Event *HookEvent
	// As the harness wrote it, within Ingest.PayloadByteCount.
	Payload []byte
	// The network was Locked, so nothing bound.
	Locked bool
	// The hook was answered before this (hook_follow.go).
	IsFollowing bool
	// The leaf of the hook_event entry the capture sealed for the event, nil where it sealed none or the entry waits in
	// the spool: what a harness decision on the event cites (RECORD.md section 5.1; MCP-M3-10).
	EventLeaf []byte
}

// Events seen while the network was Locked, by harness and session, each a missed_event gap on the run once it binds.
func (self *Ingest) noteLockedEvent(captured *HookCaptured) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	key := runSessionKey{harness: captured.Event.Harness, sessionId: captured.Event.SessionId}
	self.lockedEvents[restoreLockedKey{networkId: captured.NetworkId, session: key}] += 1
}

// A Locked event's key.
type restoreLockedKey struct {
	networkId sidecar.Id
	session   runSessionKey
}

// Counts the events of the run's sessions seen while Locked as missed_event gaps, once it binds.
func (self *Ingest) takeLockedGapsWithLock(ctx context.Context, run *ingestRun, sessionIds ...string) {
	count := func() int {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		count := 0
		for _, sessionId := range sessionIds {
			if sessionId == "" {
				// an event that names no session is no run's
				continue
			}
			key := restoreLockedKey{networkId: run.networkId, session: runSessionKey{harness: run.state.Harness, sessionId: sessionId}}
			count += self.lockedEvents[key]
			delete(self.lockedEvents, key)
		}
		return count
	}()
	for i := 0; i < count; i += 1 {
		self.gap(ctx, run.network, run.networkId, run.runId, sidecar.RecordCoverageGapMissedEvent)
	}
}

// The run card's inputs for a run this process ingests, nil for one it does not know.
func (self *Ingest) Capture(networkId sidecar.Id, runId sidecar.Id) *RunCapture {
	run, ok := func() (*ingestRun, bool) {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		run, ok := self.runs[restorePointKey{networkId: networkId, runId: runId}]
		return run, ok
	}()
	if !ok {
		return nil
	}
	run.runLock.Lock()
	defer run.runLock.Unlock()
	return self.captureWithLock(run)
}

// The raw JSON value at name in a payload, as a string where it is one.
func ingestPayloadString(payload []byte, name string) string {
	return hookObjectString(json.RawMessage(payload), name)
}

// The text of a JSON value, as a string where it is one and as its JSON otherwise.
func ingestValueText(raw []byte) []byte {
	if len(raw) == 0 {
		return nil
	}
	text := ""
	if json.Unmarshal(raw, &text) == nil {
		return []byte(text)
	}
	return raw
}

// text cut to byteCount at a rune boundary, and whether it was cut: a rune the cut would split goes whole, so a cut
// string stays valid UTF-8, which a proto string field needs in order to marshal at all. Bytes that are no UTF-8
// where the cut falls are cut where asked; a non-positive byteCount cuts everything.
func ingestCut(text []byte, byteCount int64) ([]byte, bool) {
	if int64(len(text)) <= byteCount {
		return text, false
	}
	if byteCount <= 0 {
		return text[:0], true
	}
	// back to the start of the rune the cut falls in, at most a rune's length less one
	cut := byteCount
	for back := 1; back < utf8.UTFMax && 0 < cut && !utf8.RuneStart(text[cut]); back += 1 {
		cut -= 1
	}
	if !utf8.RuneStart(text[cut]) {
		cut = byteCount
	}
	return text[:cut], true
}

// ingestCut of text the redactor read whole, before a value that is sealed as written and would stand there in part: the
// person may redact it later, and nothing finds half a value (DESIGN-COMPUTE §37.8's cut row).
func ingestCutRedacted(redactor *sidecar.Redactor, redacted []byte, byteCount int64) ([]byte, bool) {
	cut, truncated := ingestCut(redacted, byteCount)
	if truncated {
		cut = cut[:redactor.WholeEnd(redacted, len(cut))]
	}
	return cut, truncated
}
