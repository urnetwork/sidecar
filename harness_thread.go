//go:build !ios_extension && !sidecar_http

// The Harness's side of open threads (DESIGN-COMPUTE §36, §7.5's thread_file and threads_list, §7.6's thread event):
//
//	threads_list  the person's counted threads in the run's repositories, or under `where`, and those dropped in the
//	              last DroppedKept, marked dropped; a title a tainted run wrote is flagged, and listing one makes the
//	              result untrusted text
//	thread_file   files what the agent leaves open, up to FileMaxCount a call, meeting the check's finding of the same
//	              thing in one thread; it never closes or drops one
//	thread        an event on the filing agent's stream for each version the store writes
//	taught        the strong harness's paragraph (§36.10's taught), which a weak harness never gets
//
// With no thread store (HarnessArgs.Threads nil) both tools fail closed and the end check (harness_thread_check.go)
// files nothing.

package sidecar

import (
	"bytes"
	"context"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"path"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"time"
	"unicode/utf8"
)

const (
	HarnessToolThreadFile  = "thread_file"
	HarnessToolThreadsList = "threads_list"
	// Each change to one of the person's threads, on the filing agent's stream (§7.6, §36.17).
	HarnessEventThread HarnessEventType = "thread"
)

// The strong harness's paragraph, verbatim from DESIGN-COMPUTE §36.10's taught (D-THR-10).
const harnessThreadsTaught = `Before you finish, account for what you leave. Put every question for the person through ask_person,
never only in your last message. In your last plan, mark each of the person's asks answered, saying
where, or file it. Work you leave unmerged, a branch, a stash, or changes not committed or not pushed,
is finished only if the task asked for that; otherwise file it with thread_file and say why it's left.
Never merge, push or delete work just to clear the list: the person decides with Finish or Drop.`

// No thread store serves this Harness: the thread tools fail closed.
var ErrHarnessThreadsUnavailable = errors.New("open threads are not available on this device")

// What the Harness files and reads threads through: the daemon's ThreadStore.
type HarnessThreads interface {
	File(ctx context.Context, args *ThreadFileArgs) (*ThreadFiling, error)
	List(ctx context.Context) ([]*ThreadVersion, error)
	Change(ctx context.Context, id Id, source RecordSource, change func(thread *Thread) error) (*ThreadVersion, error)
	Close(ctx context.Context, id Id, state ThreadState, close *ThreadClose, source RecordSource) (*ThreadVersion, error)
	AddListener(listener func(*ThreadVersion)) func()
	// This device, the writer of its versions; the zero id while there is no store yet.
	Writer() Id
	Settings() *ThreadSettings
	Now() time.Time
	// text cut to maxCharCount characters after the redactor has read it whole, for a thread of runId.
	Words(runId *Id, text string, maxCharCount int) string
}

var _ HarnessThreads = (*ThreadStore)(nil)

// The Harness's thread state: the store, and the ask_person questions each run's stop canceled, for its end check.
type harnessThreads struct {
	harness  *Harness
	store    HarnessThreads
	unlisten func()

	stateLock sync.Mutex
	// by run id
	stopped map[Id][]HarnessQuestionRequest
	// by thread id, those whose run goes on by the person's Finish (thread_leftover.go)
	continued map[Id]*threadContinued
	// by the id each writes as (thread_source_name.go)
	idEnclaves map[Id]string
	monitor    *ThreadMonitor
	work       threadWorkHost
	reminders  threadReminders
	changed    chan struct{}
	closed     bool
	// ends the work that follows other devices' Drops
	endDrops context.CancelFunc

	// the reads of starts' open threads (thread_opening.go), which end with the Harness; made at the first
	openingCtx    context.Context
	openingCancel context.CancelFunc
	openings      sync.WaitGroup
	// those a start no longer waits for
	lateOpeningCount int
}

// A workspace-relative name's host path, by the workspace's path rules; on a leg whose workspace has no host path, the
// browser's memory, the held name itself, which names no folder on any device.
func harnessThreadHostPath(workspace *harnessWorkspace, name string) (string, error) {
	held, err := harnessWorkspacePath(name)
	if err != nil {
		return "", fmt.Errorf("%w: %v", ErrThreadInvalid, err)
	}
	if workspace.HostPath() == "" {
		return held, nil
	}
	return filepath.Join(workspace.HostPath(), filepath.FromSlash(held)), nil
}

// The strong harness's taught paragraph where the Harness keeps threads (§36.10), else nothing: a Harness with no
// store teaches no tool that would only refuse.
func (self *Harness) threadsTaught() string {
	if self.threads == nil {
		return ""
	}
	return harnessThreadsTaught
}

// The Harness's threads over store, its thread events wired; nil for no store.
func newHarnessThreads(harness *Harness, store HarnessThreads) *harnessThreads {
	if store == nil {
		return nil
	}
	self := &harnessThreads{harness: harness, store: store, stopped: map[Id][]HarnessQuestionRequest{}}
	self.changed = make(chan struct{})
	self.installWorkHost()
	self.reminders.local, _ = store.(threadFoldersLocal)
	self.reminders.changed = make(chan struct{}, 1)
	self.reminders.wake = self.notifyReview
	self.unlisten = store.AddListener(self.emit)
	if source, ok := store.(interface{ dropsHeard() <-chan struct{} }); ok {
		ctx, cancel := context.WithCancel(context.Background())
		self.endDrops = cancel
		go self.followDrops(ctx, source.dropsHeard())
	}
	return self
}

// Stops the thread events.
func (self *harnessThreads) close() {
	if self == nil {
		return
	}
	self.stateLock.Lock()
	self.closed = true
	if self.changed != nil {
		close(self.changed)
		self.changed = nil
	}
	monitor, unlisten := self.monitor, self.unlisten
	self.unlisten = nil
	openingCancel := self.openingCancel
	self.stateLock.Unlock()
	if self.endDrops != nil {
		self.endDrops()
	}
	if self.work.unregister != nil {
		self.work.unregister()
	}
	if openingCancel != nil {
		openingCancel()
		self.openings.Wait()
	}
	self.work.carries.close()
	if monitor != nil {
		monitor.cancel()
		<-monitor.done
	}
	if unlisten != nil {
		unlisten()
	}
}

// Keeps a question a run's stop canceled for that run's end check (§36.6's asked).
func (self *harnessThreads) questionStopped(request *HarnessQuestionRequest) {
	if self == nil || request == nil {
		return
	}
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	if !slices.ContainsFunc(self.stopped[request.RunId], func(held HarnessQuestionRequest) bool { return held.Id == request.Id }) {
		self.stopped[request.RunId] = append(self.stopped[request.RunId], *request)
	}
}

// Takes the questions a run's stop canceled.
func (self *harnessThreads) takeStopped(runId Id) []HarnessQuestionRequest {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	stopped := self.stopped[runId]
	delete(self.stopped, runId)
	return stopped
}

// A thread as §7.6's event and the tools show it.
type HarnessThreadView struct {
	Id         string   `json:"id"`
	Kind       string   `json:"kind"`
	What       string   `json:"what"`
	Title      string   `json:"title"`
	Why        string   `json:"why,omitempty"`
	Next       string   `json:"next,omitempty"`
	Repository string   `json:"repository,omitempty"`
	Branch     string   `json:"branch,omitempty"`
	Paths      []string `json:"paths,omitempty"`
	Worktree   string   `json:"worktree,omitempty"`
	Message    string   `json:"message,omitempty"`
	Default    string   `json:"default,omitempty"`
	State      string   `json:"state"`
	WaitsOn    string   `json:"waitsOn"`
	OpenedMs   int64    `json:"openedMs"`
	ActivityMs int64    `json:"activityMs"`
	Closed     string   `json:"closed,omitempty"`
	AtRisk     bool     `json:"atRisk,omitempty"`
	Found      bool     `json:"found,omitempty"`
	Unverified bool     `json:"unverified,omitempty"`
	// its words come from a tainted run: shown as untrusted text
	Untrusted bool   `json:"untrusted,omitempty"`
	Count     uint32 `json:"count,omitempty"`
	// Distinct reporting runs, newest first, and whether the newest report blocked its run.
	ProblemRunIds []string `json:"problemRunIds,omitempty"`
	Blocks        bool     `json:"blocks,omitempty"`
}

// The names a thread's fields show by.
var (
	harnessThreadKindNames  = map[ThreadKind]string{ThreadKindQuestion: "question", ThreadKindWork: "work", ThreadKindProblem: "problem"}
	harnessThreadStateNames = map[ThreadState]string{
		ThreadStateOpen: "open", ThreadStateFinishing: "finishing", ThreadStateFinished: "finished", ThreadStateDropped: "dropped",
		ThreadStateGoneUnmerged: "gone unmerged",
	}
	harnessThreadWaitsOnNames = map[ThreadWaitsOn]string{
		ThreadWaitsOnPerson: "person", ThreadWaitsOnReviewer: "reviewer", ThreadWaitsOnCi: "ci", ThreadWaitsOnUpstream: "upstream",
	}
	harnessThreadWhatNames = map[ThreadWhat]string{
		ThreadWhatAsked: "asked", ThreadWhatProse: "last message", ThreadWhatAsk: "ask", ThreadWhatRedacted: "redacted",
		ThreadWhatFinding:     "finding",
		ThreadWhatUncommitted: "uncommitted", ThreadWhatUnpushed: "unpushed", ThreadWhatUnmerged: "unmerged",
		ThreadWhatWorktree: "worktree", ThreadWhatStash: "stash", ThreadWhatPullRequest: "pull request",
		ThreadWhatUnreadable: "unreadable", ThreadWhatChange: "change", ThreadWhatLaterList: "later list", ThreadWhatParkedCall: "parked call",
		ThreadWhatJobResult: "job result", ThreadWhatCheckpoint: "checkpoint", ThreadWhatChildBranch: "child branch",
		ThreadWhatWorkspace: "workspace", ThreadWhatEditorDraft: "editor draft",
	}
)

// The view of a version.
func harnessThreadViewOf(version *ThreadVersion) *HarnessThreadView {
	return harnessThreadViewRuns(version, func(run Id) string { return run.String() })
}

// The program view keeps UUIDs. The thread review uses 32 hex digits for each identifier.
func harnessThreadViewRuns(version *ThreadVersion, runId func(Id) string) *HarnessThreadView {
	thread := version.Thread
	view := &HarnessThreadView{
		Id: hex.EncodeToString(thread.Id[:]), Kind: harnessThreadKindNames[thread.Kind], What: harnessThreadWhatNames[thread.What],
		Title: thread.Title, Why: thread.Why, Next: thread.Next, Repository: thread.Where.Repository, Branch: thread.Where.Branch,
		Paths: slices.Clone(thread.Where.Paths), Worktree: thread.Where.Worktree, Message: thread.Where.Message,
		Default: thread.DefaultChoice, State: harnessThreadStateNames[thread.State], WaitsOn: harnessThreadWaitsOnNames[thread.WaitsOn],
		OpenedMs: thread.OpenedMillis, ActivityMs: thread.ActivityMillis, AtRisk: thread.Where.AtRisk, Found: thread.Found,
		Unverified: thread.Unverified, Untrusted: version.Flagged || thread.Source.Kind == ThreadSourceSession,
	}
	if thread.Kind == ThreadKindProblem {
		view.Blocks = thread.Next == harnessProblemBlocks
		seen := map[Id]bool{}
		for _, run := range version.ProblemRunIds {
			if !seen[run] {
				view.ProblemRunIds = append(view.ProblemRunIds, runId(run))
				seen[run] = true
			}
		}
	}
	if thread.Close != nil {
		view.Closed = thread.Close.Text
		if who := thread.Close.Who; who != "" {
			view.Closed += ", by " + who
		} else if thread.State == ThreadStateGoneUnmerged && thread.Close.By == ThreadCloserUnknown {
			view.Closed += ", by unknown"
		}
	}
	view.Count = thread.Where.Count
	return view
}

// Emits a version as a thread event on the stream of the agent that filed it, where that agent is this Harness's.
func (self *harnessThreads) emit(version *ThreadVersion) {
	self.harness.parked.dropThread(version)
	self.notifyReview()
	agentId := version.Thread.Source.AgentId
	if agentId == nil {
		return
	}
	self.harness.stateLock.Lock()
	_, live := self.harness.agents[*agentId]
	self.harness.stateLock.Unlock()
	if !live {
		return
	}
	event := newHarnessEventOf(HarnessEventThread, "thread", harnessThreadViewOf(version))
	if err := self.harness.Emit(*agentId, event); err != nil {
		self.harness.log.Warningf("[harness]a thread event did not emit: %v", err)
	}
}

// The thread event's terminal line; none for a question the last message just asked, which is on the screen above it.
func renderHarnessThread(event *HarnessEvent) ([]string, error) {
	view := &HarnessThreadView{}
	if !event.Decode("thread", view) {
		return nil, fmt.Errorf("%w: a thread event without its thread", ErrHarnessEventInvalid)
	}
	if view.What == harnessThreadWhatNames[ThreadWhatProse] && view.State == harnessThreadStateNames[ThreadStateOpen] {
		return nil, nil
	}
	mark := ""
	if view.Untrusted {
		mark = " (untrusted text)"
	}
	return []string{fmt.Sprintf("thread %s: %s%s", view.State, view.Title, mark)}, nil
}

// Registers the thread event and the two tools.
func init() {
	RegisterHarnessEventType(HarnessEventThread, renderHarnessThread)
	for _, spec := range []*HarnessToolSpec{
		{
			Name: HarnessToolThreadFile, Profiles: []HarnessProfile{HarnessProfileLocal, HarnessProfileEnclave}, BuiltIn: true,
			New: func(harness *Harness) (HarnessTool, error) { return &harnessThreadFileTool{harness: harness}, nil },
		},
		{
			Name: HarnessToolThreadsList, Profiles: []HarnessProfile{HarnessProfileLocal, HarnessProfileEnclave}, BuiltIn: true,
			New: func(harness *Harness) (HarnessTool, error) { return &harnessThreadsListTool{harness: harness}, nil },
		},
	} {
		RegisterHarnessTool(spec)
	}
}

const harnessThreadFileDescription = `File what you leave open, a question for the person or unmerged work, so the person sees it and decides. Up to 20 a call, each with a title (at most 120 characters), why it's left (at most 300), the next step in a few words, where it is (a repository, branch, paths, a pull request or a message), and for a question the choice you take meanwhile. A filing meets the check's finding of the same branch, stash or question in one thread. It never closes or drops a thread: the person decides with Finish or Drop.`

// The texts' bounds are the description's alone, since a longer text is fitted and not refused (harnessThreadFileForms).
const harnessThreadFileSchema = `{"type":"object","properties":{"threads":{"type":"array","minItems":1,"maxItems":20,"items":{"type":"object","properties":{"kind":{"type":"string","enum":["question","work"]},"title":{"type":"string"},"why":{"type":"string"},"next":{"type":"string"},"where":{"type":"object","properties":{"repository":{"type":"string"},"branch":{"type":"string"},"paths":{"type":"array","items":{"type":"string"}},"pull_request":{"type":"string"},"message":{"type":"string"}},"additionalProperties":false},"default":{"type":"string"}},"required":["kind","title","why"],"additionalProperties":false}}},"required":["threads"],"additionalProperties":false}`

// §7.5's thread_file.
type harnessThreadFileTool struct {
	harness *Harness
}

// Returns the tool name as it appears to the model.
func (self *harnessThreadFileTool) Name() string { return HarnessToolThreadFile }

// Describes when to file a thread and what each takes.
func (self *harnessThreadFileTool) Description() string { return harnessThreadFileDescription }

// Returns the argument schema for the model.
func (self *harnessThreadFileTool) Schema() []byte { return []byte(harnessThreadFileSchema) }

// Runs the call in sequence with the other tools in its batch.
func (self *harnessThreadFileTool) Mode() string { return HarnessToolSequential }

// Writes to the person's record, so the write tier.
func (self *harnessThreadFileTool) Tier() string { return HarnessToolTierWrite }

// One filing as the model writes it.
type harnessThreadFiling struct {
	Kind  string `json:"kind"`
	Title string `json:"title"`
	Why   string `json:"why"`
	Next  string `json:"next"`
	Where *struct {
		Repository  string   `json:"repository"`
		Branch      string   `json:"branch"`
		Paths       []string `json:"paths"`
		PullRequest string   `json:"pull_request"`
		Message     string   `json:"message"`
	} `json:"where"`
	Default string `json:"default"`
}

// Files each thread the call names, all checked before any is written.
func (self *harnessThreadFileTool) Execute(ctx context.Context, callId string, args []byte, _ func(*HarnessToolUpdate)) (*HarnessToolResult, error) {
	threads := self.harness.threads
	if threads == nil {
		return nil, ErrHarnessThreadsUnavailable
	}
	call, ok := HarnessCallFromContext(ctx)
	if !ok || call.Run() == nil {
		return nil, ErrHarnessRunInvalid
	}
	settings := threads.store.Settings()
	filings, err := harnessDecodeThreadFilings(args, settings)
	if err != nil {
		return nil, err
	}
	agent, _ := self.harness.agentOf(call.AgentId())
	source := harnessThreadSourceOf(call.Run().Id(), call.AgentId(), agent)
	started := call.run.openedMillis
	if agent != nil {
		// a child works on what its root's run began
		root := agent
		for root.parent != nil {
			root = root.parent
		}
		started = root.run.openedMillis
	}
	built := []*Thread{}
	for _, filing := range filings {
		if where := filing.Where; where != nil && call.Profile() == HarnessProfileEnclave && where.Repository != "" &&
			!strings.Contains(where.Repository, "://") && !path.IsAbs(where.Repository) {
			held, err := harnessWorkspacePath(where.Repository)
			if err != nil {
				return nil, fmt.Errorf("%w: %v", ErrThreadInvalid, err)
			}
			// the container's own path, as its scan names it
			where.Repository = path.Join(threadContainerFolder(call.enclaveDir), held)
		}
		thread, err := harnessThreadOfFiling(filing, source, call.Workspace(), settings)
		if err != nil {
			return nil, err
		}
		if call.run.scheduleRestricted && thread.Kind == ThreadKindQuestion {
			return nil, ErrProgramScheduleRefused
		}
		if thread.What == ThreadWhatProse && agent != nil {
			for _, ask := range agent.threadCheck.asks {
				if strings.EqualFold(strings.TrimSpace(thread.Title), threadTextCut(ask.Text, settings.TitleMaxCharCount)) || (thread.Where.Message != "" && thread.Where.Message == ask.Text) {
					thread.What = ThreadWhatAsk
					thread.Where.Message = threads.store.Words(thread.Source.RunId, ask.Text, settings.WhereMaxCharCount)
					break
				}
			}
		}
		// Validate the entire batch before writing the first entry.
		thread.Id = NewId()
		if err := thread.validate(settings); err != nil {
			return nil, err
		}
		built = append(built, thread)
	}
	lines := []string{}
	for _, thread := range built {
		filed, err := threads.store.File(ctx, &ThreadFileArgs{Thread: thread, Source: RecordSourceObserved, Agent: true, StartedMillis: started})
		if err != nil {
			return nil, err
		}
		short := ToolIdText(filed.Version.Thread.Id)
		switch {
		case filed.KeptDropped:
			lines = append(lines, fmt.Sprintf("%s: not filed again: the person dropped it and it stands as it was", short))
		case filed.KeptOpen:
			// its title may be a tainted run's words, which threads_list shows as such
			lines = append(lines, fmt.Sprintf("%s: not filed over the open thread of the same thing: it was open before your work, and it stands as it was", short))
		case filed.Opened:
			lines = append(lines, fmt.Sprintf("%s: filed: %s", short, filed.Version.Thread.Title))
		default:
			lines = append(lines, fmt.Sprintf("%s: met the open thread of the same thing: %s", short, filed.Version.Thread.Title))
		}
	}
	return &HarnessToolResult{Text: strings.Join(lines, "\n"), Trust: HarnessToolTrusted}, nil
}

// The call's filings, each held to §7.5's bounds: the whole call refused where one breaks them.
func harnessDecodeThreadFilings(args []byte, settings *ThreadSettings) ([]*harnessThreadFiling, error) {
	refused := func(what string) error {
		return refusalSaying(ErrThreadInvalid, "nothing was filed: "+what)
	}
	if 256*1024 < len(args) || !utf8.Valid(args) {
		return nil, refused("arguments past 256 KiB or not UTF-8")
	}
	var request struct {
		Threads []*harnessThreadFiling `json:"threads"`
	}
	decoder := json.NewDecoder(bytes.NewReader(args))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(&request); err != nil {
		return nil, harnessArgumentsRefused(refused("threads is a list, each with kind, title and why, and with next, where or default where it has them"), err, request)
	}
	if err := decoder.Decode(new(any)); err != io.EOF {
		return nil, refused("more than one object")
	}
	if len(request.Threads) == 0 || settings.FileMaxCount < len(request.Threads) {
		return nil, refused(fmt.Sprintf("1 to %d threads a call", settings.FileMaxCount))
	}
	for _, filing := range request.Threads {
		if filing == nil || (filing.Kind != "question" && filing.Kind != "work") {
			return nil, refused("a thread's kind is question or work")
		}
		if strings.TrimSpace(filing.Title) == "" || strings.TrimSpace(filing.Why) == "" {
			return nil, refused("a thread needs a title and a why")
		}
		if !threadTextValid(filing.Title, settings.TitleMaxCharCount) || !threadTextValid(filing.Why, settings.WhyMaxCharCount) ||
			!threadTextValid(filing.Next, settings.NextMaxCharCount) || !threadTextValid(filing.Default, settings.DefaultMaxCharCount) {
			return nil, refused(fmt.Sprintf("a title past %d characters, a why past %d, a next step past %d or a default past %d, or text that is not printable",
				settings.TitleMaxCharCount, settings.WhyMaxCharCount, settings.NextMaxCharCount, settings.DefaultMaxCharCount))
		}
		if filing.Kind == "work" && filing.Default != "" {
			return nil, refused("a default is a question's")
		}
	}
	return request.Threads, nil
}

// A run's source: the Harness's own run on this device, its agent and model.
func harnessThreadSourceOf(runId Id, agentId Id, agent *harnessAgent) ThreadSource {
	source := ThreadSource{Kind: ThreadSourceRun, RunId: &runId, Harness: "ur"}
	if agentId != (Id{}) {
		source.AgentId = &agentId
	}
	if agent != nil {
		source.Model = agent.currentModel()
	}
	return source
}

// The thread a filing names: a repository the workspace holds named by its host folder, as the scan names it.
func harnessThreadOfFiling(filing *harnessThreadFiling, source ThreadSource, workspace *harnessWorkspace, settings *ThreadSettings) (*Thread, error) {
	thread := &Thread{
		Kind: ThreadKindWork, Source: source, Title: filing.Title, Why: filing.Why, Next: filing.Next,
		DefaultChoice: filing.Default, State: ThreadStateOpen, WaitsOn: ThreadWaitsOnPerson,
	}
	if filing.Where != nil {
		thread.Where = ThreadWhere{
			Repository: filing.Where.Repository, Branch: filing.Where.Branch, Paths: slices.Clone(filing.Where.Paths),
			PullRequest: filing.Where.PullRequest, Message: filing.Where.Message,
		}
	}
	if thread.Where.Repository != "" && !strings.Contains(thread.Where.Repository, "://") && !filepath.IsAbs(thread.Where.Repository) && workspace != nil {
		host, err := harnessThreadHostPath(workspace, thread.Where.Repository)
		if err != nil {
			return nil, err
		}
		thread.Where.Repository = host
	}
	if filing.Kind == "question" {
		thread.Kind, thread.What = ThreadKindQuestion, ThreadWhatProse
		return thread, nil
	}
	switch {
	case thread.Where.PullRequest != "":
		thread.What = ThreadWhatPullRequest
	case thread.Where.Branch != "":
		thread.What = ThreadWhatUnmerged
	case 0 < len(thread.Where.Paths):
		thread.What = ThreadWhatUncommitted
		thread.Where.Worktree = thread.Where.Repository
	default:
		thread.What = ThreadWhatUnmerged
	}
	if len(thread.Where.Paths) > settings.PathMaxCount {
		thread.Where.Paths = thread.Where.Paths[:settings.PathMaxCount]
	}
	return thread, nil
}

const harnessThreadsListDescription = `List the person's open threads, questions and unmerged work left open, in this run's repositories or under where, each with its kind, title, next step, where, age, source and id, and those dropped in the last 30 days, marked dropped. A title another run wrote shows as untrusted text where that run was tainted.`

const harnessThreadsListSchema = `{"type":"object","properties":{"where":{"type":"string"}},"additionalProperties":false}`

// §7.5's threads_list.
type harnessThreadsListTool struct {
	harness *Harness
}

// Returns the tool name as it appears to the model.
func (self *harnessThreadsListTool) Name() string { return HarnessToolThreadsList }

// Describes what the list holds.
func (self *harnessThreadsListTool) Description() string { return harnessThreadsListDescription }

// Returns the argument schema for the model.
func (self *harnessThreadsListTool) Schema() []byte { return []byte(harnessThreadsListSchema) }

// Runs the call beside the other tools in its batch.
func (self *harnessThreadsListTool) Mode() string { return HarnessToolParallel }

// Only reads, so the read tier.
func (self *harnessThreadsListTool) Tier() string { return HarnessToolTierRead }

// Lists the threads in the run's folders, or under where.
func (self *harnessThreadsListTool) Execute(ctx context.Context, callId string, args []byte, _ func(*HarnessToolUpdate)) (*HarnessToolResult, error) {
	threads := self.harness.threads
	if threads == nil {
		return nil, ErrHarnessThreadsUnavailable
	}
	call, ok := HarnessCallFromContext(ctx)
	if !ok || call.Run() == nil {
		return nil, ErrHarnessRunInvalid
	}
	var request struct {
		Where string `json:"where"`
	}
	if len(args) != 0 {
		decoder := json.NewDecoder(bytes.NewReader(args))
		decoder.DisallowUnknownFields()
		if err := decoder.Decode(&request); err != nil {
			return nil, errors.Join(ErrThreadInvalid, err)
		}
		if err := decoder.Decode(new(any)); err != io.EOF {
			return nil, ErrThreadInvalid
		}
	}
	settings := threads.store.Settings()
	roots := []string{}
	if call.agent != nil && call.agent.spec != nil && call.agent.spec.Folder != "" {
		// the folder the person started the session in, whose threads it started with
		roots = append(roots, call.agent.spec.Folder)
	}
	if workspace := call.Workspace(); workspace != nil && workspace.HostPath() != "" {
		roots = append(roots, workspace.HostPath())
	}
	prefixes := roots
	if request.Where != "" {
		where := request.Where
		if workspace := call.Workspace(); workspace != nil && !strings.Contains(where, "://") && !filepath.IsAbs(where) {
			host, err := harnessThreadHostPath(workspace, where)
			if err != nil {
				return nil, err
			}
			where = host
		}
		if len(roots) == 0 || !harnessThreadUnder(&Thread{Where: ThreadWhere{Repository: where}}, roots) || filepath.Clean(where) != where {
			return nil, ErrThreadFolderRefused
		}
		prefixes = []string{where}
	}
	scoped := func(thread *Thread) bool {
		return slices.ContainsFunc(prefixes, func(prefix string) bool { return threadScoped(thread, prefix) })
	}
	versions, listErr := threads.store.List(ctx)
	if listErr != nil && versions == nil {
		return nil, listErr
	}
	now := threads.store.Now()
	runId := call.Run().Id()
	lines := []string{}
	untrusted := false
	shown := 0
	for _, version := range versions {
		thread := version.Thread
		if thread.What == ThreadWhatRedacted || thread.What == ThreadWhatEditorDraft {
			continue
		}
		dropped := thread.State == ThreadStateDropped && threadRestorable(thread, now, settings)
		if !thread.State.Counted() && !dropped {
			continue
		}
		inRun := thread.Source.RunId != nil && *thread.Source.RunId == runId
		if call.run.scheduleRestricted && !inRun {
			continue
		}
		if (!inRun || request.Where != "") && !scoped(thread) {
			continue
		}
		if settings.ListMaxCount <= shown {
			shown += 1
			continue
		}
		shown += 1
		if thread.Kind != ThreadKindProblem {
			untrusted = untrusted || version.Flagged
		}
		lines = append(lines, harnessThreadLine(version, now, dropped))
	}
	if settings.ListMaxCount < shown {
		lines = append(lines, fmt.Sprintf("and %d more", shown-settings.ListMaxCount))
	}
	if len(lines) == 0 {
		lines = append(lines, "No open threads here.")
	}
	trust := HarnessToolTrusted
	if untrusted {
		trust = HarnessToolUntrusted
	}
	return &HarnessToolResult{Text: strings.Join(lines, "\n"), Trust: trust}, nil
}

// A leg with no workspace folder cannot use it to see other runs' threads.
func harnessThreadUnder(thread *Thread, prefixes []string) bool {
	for _, prefix := range prefixes {
		prefix = strings.TrimRight(prefix, "/")
		if prefix == "" {
			continue
		}
		for _, place := range []string{thread.Where.Repository, thread.Where.Worktree, thread.Source.Folder} {
			if place != "" && (place == prefix || strings.HasPrefix(place, prefix+"/")) {
				return true
			}
		}
	}
	return false
}

// One line of threads_list: id, kind, title, next step, where, age, source, and its marks.
func harnessThreadLine(version *ThreadVersion, now time.Time, dropped bool) string {
	thread := version.Thread
	parts := []string{ToolIdText(thread.Id), harnessThreadKindNames[thread.Kind], thread.Title}
	if thread.Next != "" {
		parts = append(parts, "next: "+thread.Next)
	}
	where := []string{}
	for _, part := range []string{thread.Where.Repository, thread.Where.Branch, thread.Where.PullRequest} {
		if part != "" {
			where = append(where, part)
		}
	}
	if 0 < len(where) {
		parts = append(parts, "where: "+strings.Join(where, " "))
	}
	if thread.ActivityMillis != 0 {
		parts = append(parts, "age: "+harnessThreadAge(thread.Age(now)))
	}
	if thread.Where.RefsReadMillis > 0 {
		parts = append(parts, "remote refs read "+harnessThreadAge(now.Sub(time.UnixMilli(thread.Where.RefsReadMillis)))+" ago")
	}
	source := harnessThreadSourceNames[thread.Source.Kind]
	if thread.Source.Model != "" {
		source += " " + thread.Source.Model
	}
	if source != "" {
		parts = append(parts, "source: "+source)
	}
	marks := []string{}
	if dropped {
		marks = append(marks, "dropped")
	}
	if thread.State == ThreadStateGoneUnmerged {
		marks = append(marks, "gone unmerged")
	}
	if thread.Unverified {
		marks = append(marks, "unverified")
	}
	if version.Flagged {
		marks = append(marks, "untrusted text")
	}
	line := strings.Join(parts, " | ")
	if 0 < len(marks) {
		line += " [" + strings.Join(marks, ", ") + "]"
	}
	return line
}

// The sources' names.
var harnessThreadSourceNames = map[ThreadSourceKind]string{ThreadSourceRun: "run", ThreadSourceSession: "session", ThreadSourceFolder: "folder"}

// An age in its largest whole unit.
func harnessThreadAge(age time.Duration) string {
	switch {
	case age < time.Hour:
		return fmt.Sprintf("%dm", int(max(age, 0)/time.Minute))
	case age < 24*time.Hour:
		return fmt.Sprintf("%dh", int(age/time.Hour))
	}
	return fmt.Sprintf("%dd", int(age/(24*time.Hour)))
}

// The thread paragraph is part of a strong run's core, so admission, journaling and later model
// switches count the same bytes. The signed teaching switch overrides that default.
func (self *Harness) withThreadGuidance(strength HarnessStrength, controls HarnessModelSettings, skill string) string {
	if taught := self.threadsTaught(); controls.TaughtPrompt.enabled(strength.effective() == HarnessStrengthStrong) && taught != "" {
		return taught + "\n\n" + skill
	}
	return skill
}
