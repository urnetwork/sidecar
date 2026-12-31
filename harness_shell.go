//go:build !ios_extension && !sidecar_http

// ur_bash, the Harness's shell on a person's own device, a phone or a page (DESIGN-COMPUTE §61.7): a bash script that runs
// inside sidecar, over the network's files, and starts no program. The interpreter is in package scriptevs, which this
// package can't import: a build that links it has the tool, by RegisterHarnessShell.
//
//	files     /evs/<name>, each repository that the agent's own file tools may read or write, under the same guard and
//	          grants, and /tmp, which is the agent's workspace and in no EVS (harness_shell_workspace.go). A Git repository's
//	          files are changed there too, and stay with the run until its git commit and git push (harness_copies.go)
//	commands  bash's and Unix's own, and those of the ur tool by their names, each a call of its typed tool with that tool's
//	          tier, checks, gate and record of taint
//	ifconfig  ur's tunnel and this device's place in the network, within an agent's limits (tunnel_view_agent.go)
//	waits     a command that the person has to allow parks as any call does (§34.6), and the script ends there: what came
//	          before it is done, and what comes after it didn't run
//	plan      a script waits for the run's first plan (§33.6), as any tool that writes. On a model of this device, whose way
//	          to look around it is, only its first change does
//	taint     what any command reads marks the run before the script sees it. The result is then untrusted as a whole
//	limits    ScriptTimeout and ScriptOutputByteCount
//
// The enclaves' bash is another tool (harness_tool_bash.go), with real programs. A name of its own keeps what is said of that
// one from being taken for this one.

package sidecar

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/urnetwork/sidecar/protocol"
)

const HarnessToolUrBash = "ur_bash"

const harnessShellDescription = "Runs a bash script inside sidecar, over the network's files: /evs/<name> is a repository, and " + harnessShellFolderWords +
	"It is the cheapest and fastest way to look through your person's files or change them: one script does many steps in one call. " +
	"For any arithmetic use ur calc, which takes Excel formulas and tables: ur calc 'sum(price)' /evs/<name>/orders.csv --by customer. " +
	"It has bash's own language, the usual Unix commands (ls, cat, grep, find, sed, awk, sort, jq, tar and more) and ur's commands by name, and starts no " +
	"program. A change under /evs is saved when its command ends; between buffer and sync, all of them are saved together. " +
	"git works in the folder of a Git repository as it stands, and what you change there is yours alone until you commit and push it. The script stops at the first command that your person has to allow."

var harnessShellSchema = []byte(`{"type":"object","properties":{` +
	`"command":{"type":"string","minLength":1,"description":"The script, as after bash -c."}},` +
	`"required":["command"],"additionalProperties":false}`)

// What a script of the Harness runs with.
type HarnessScript struct {
	Text string
	// Asks for the network's files: a method of script_files.go with its params and its result.
	Files func(ctx context.Context, method string, params any, result any) error
	// Runs one of ur's commands, by its words, with the folder that the script runs it from in ctx
	// (WithHarnessScriptFolder). An error ends the script.
	Command func(ctx context.Context, words []string, stdin *string) (*HarnessScriptAnswer, error)
	// The first words of those commands.
	CommandNames []string
	// What ifconfig shows, nil where the network can't tell.
	Tunnel func(ctx context.Context) (*TunnelView, error)
	// The agent's workspace, which scripts have as /tmp. Nil where it is on no disk, and /tmp is then Temporary.
	Workspace *HarnessScriptWorkspace
	// /tmp of this agent, as the shell made it for an earlier script, nil for its first.
	Temporary any
	// The folders that earlier scripts of the run made, as the shell answered them (HarnessScriptEnd.Folders), nil for its
	// first.
	Folders HarnessScriptFolders
	Now     func() time.Time
	// The zone of the script's clocks where it names none in TZ, and whose it is. Nil for UTC.
	Zone    *TimeZone
	Timeout time.Duration
	// The most bytes that standard output and standard error keep, each: its first and last half.
	OutputByteCount int
	// Hears what its commands look for and move.
	Watch HarnessScriptWatch
	// Hears each place that a replacement of the agent's own commands left, since its number is part of a longer one there.
	Left func(left *HarnessLeftNumber)
	// Hears what is to be said of a search of those commands that found a number also inside longer ones.
	InNumbers func(text string)
	// Hears of a table that ur calc wrote (harness_calc_table.go).
	Table func(table *HarnessScriptTable)
	// Hears what we say of its changes, which is no part of its output.
	Say func(text string)
	// Hears that a file of the network is open now, and that it is closed again.
	Opened func(place EvsPlace, isOpen bool)
}

type HarnessScriptAnswer struct {
	Stdout string
	Stderr string
	Status int
	// What the Harness says of the command, which the script doesn't see, and what the command changed.
	said, changed string
	// It changed something that is no file, and its own answer says what.
	isOther bool
	// The older version of a file that it read, nil for none.
	older *harnessOlderRead
	// What it gave to read, for a later call that deletes what it speaks of.
	read *harnessReadText
}

type HarnessScriptEnd struct {
	HarnessScriptAnswer
	Temporary any
	Folders   HarnessScriptFolders
	TimedOut  bool
	// What failed where the shell itself did, for the log: nothing of the script is in it. "" for a script that ran.
	Crash string
}

// The folders that scripts made, of which EVS has one only once a file is in it. Safe for concurrent use.
type HarnessScriptFolders interface {
	// Those of a repository's default branch.
	Paths(repoId string) []string
}

// Runs scripts. Safe for concurrent use.
type HarnessShell interface {
	RunScript(ctx context.Context, script *HarnessScript) (*HarnessScriptEnd, error)
}

// Written only by init of the package that has the interpreter.
var harnessShell HarnessShell

func RegisterHarnessShell(shell HarnessShell) {
	harnessShell = shell
}

func init() {
	RegisterHarnessTool(&HarnessToolSpec{
		Name:     HarnessToolUrBash,
		Profiles: []HarnessProfile{HarnessProfileLocal},
		BuiltIn:  true,
		New: func(harness *Harness) (HarnessTool, error) {
			if harness == nil || harness.network == nil || harnessShell == nil {
				return nil, ErrHarnessToolOff
			}
			return &harnessShellTool{harness: harness, shell: harnessShell}, nil
		},
	})
}

type harnessShellTool struct {
	harness *Harness
	shell   HarnessShell
}

func (*harnessShellTool) Name() string        { return HarnessToolUrBash }
func (*harnessShellTool) Description() string { return harnessShellDescription }
func (*harnessShellTool) Schema() []byte      { return harnessShellSchema }

// Sequential: an agent's scripts share its /tmp.
func (*harnessShellTool) Mode() string { return HarnessToolSequential }

// W, since a script may save. What reaches others is judged as each command's own tool is.
func (*harnessShellTool) Tier() string { return HarnessToolTierWrite }

type harnessShellResult struct {
	ExitCode int    `json:"exit_code"`
	TimedOut bool   `json:"timed_out,omitempty"`
	Stdout   string `json:"stdout"`
	Stderr   string `json:"stderr,omitempty"`
	// What the shell says beside them (harness_shell_notes.go), the first of the commands themselves.
	Said    string `json:"said,omitempty"`
	Changed string `json:"changed,omitempty"`
	Near    string `json:"near,omitempty"`
	Files   string `json:"files,omitempty"`
}

// A script that ended at a command which waits for the person: the command's own call, to be parked in the script's place.
type harnessShellParked struct {
	parked   *harnessParkedError
	call     *HarnessCall
	spec     *HarnessToolSpec
	tool     HarnessTool
	toolCall *HarnessPiToolCall
	// What the script had printed, for the model.
	text string
}

func (self *harnessShellParked) Error() string { return self.parked.Error() }

func (self *harnessShellParked) Unwrap() error { return self.parked }

func (self *harnessShellTool) Execute(ctx context.Context, callId string, args []byte, _ func(*HarnessToolUpdate)) (*HarnessToolResult, error) {
	call, ok := HarnessCallFromContext(ctx)
	if !ok || call.run == nil || call.agent == nil {
		return nil, ErrHarnessRunInvalid
	}
	in := struct {
		Command string `json:"command"`
	}{}
	if err := harnessToolArgs(args, &in); err != nil {
		return nil, err
	}
	settings := self.harness.settings
	guard := &harnessShellGuard{network: self.harness.network, call: call}
	seen := &harnessShellSeen{settings: DefaultHarnessShellNoteSettings(), check: call.run.checkedText}
	agentId := call.AgentId()
	files := &scriptFiles{network: self.harness.network, clock: self.harness.clock, settings: DefaultScriptSettings(), agent: true, agentId: &agentId, seen: seen,
		isInstruction: func(repoId Id, path string) bool { return harnessSkillsOwnPath(self.harness.network, repoId, path) }}
	files.maker = RepoMakerTold
	files.held = func(ctx context.Context, params *ScriptSaveParams) *ScriptRefusal {
		look := newHarnessQuietLook(self.harness.network, self.harness.clock, guard)
		if refusal := call.agent.heldSave(ctx, look, seen, params); refusal != nil {
			return refusal
		}
		if refusal := call.agent.headingSave(ctx, look, seen, params); refusal != nil {
			return refusal
		}
		if refusal := call.agent.otherSave(ctx, look, seen, in.Command, params); refusal != nil {
			return refusal
		}
		return call.agent.oddSave(ctx, look, seen, in.Command, params)
	}
	seen.mayMove = func(ctx context.Context, from string, to string) string {
		return call.agent.heldMove(ctx, newHarnessQuietLook(self.harness.network, self.harness.clock, guard), seen, from, to)
	}
	if !harnessCopyAway(call) {
		files.agentCopy = func(ctx context.Context, repoId Id) (scriptCopy, error) {
			copied, err := harnessCopyOf(harnessCallContext(ctx, call), self.harness.network, repoId)
			if err != nil || copied == nil {
				return nil, err
			}
			return copied, nil
		}
		files.makeCopy = func(ctx context.Context, repoId Id) error {
			return harnessMakeCopy(harnessCallContext(ctx, call), call, repoId)
		}
		files.firstUnpushed = call.run.copiesTold.first
	}
	if named, ok := self.harness.network.(harnessNamedNetwork); ok {
		names, err := named.repoNames(ctx)
		if err != nil {
			return nil, err
		}
		files.names = names
	}
	var tunnel func(ctx context.Context) (*TunnelView, error)
	if tunneled, ok := self.harness.network.(harnessTunnelNetwork); ok {
		tunnel = tunneled.tunnelView
	}
	workspace := harnessScriptWorkspace(ctx, call.Workspace())
	defer workspace.changed()
	memory := call.agent.runMemory(call.run.runId)
	var stopped atomic.Pointer[harnessShellParked]
	end, err := self.shell.RunScript(ctx, &HarnessScript{
		Workspace: workspace, Folders: memory.madeFolders(nil),
		Text: in.Command, CommandNames: harnessShellCommandNames(), Tunnel: tunnel, Temporary: call.agent.shellTemporary(nil), Now: self.harness.clock.Now, Zone: self.harness.timeZone(),
		Timeout: settings.ScriptTimeout, OutputByteCount: settings.ScriptOutputByteCount, Watch: seen, Left: seen.left.Add, InNumbers: seen.noteInNumbers,
		Table: seen.noteTable,
		// one line, whatever a name in it holds
		Say: func(text string) { seen.noteSaid(HarnessSanitizeLine(text)) },
		Opened: func(place EvsPlace, isOpen bool) {
			if !scriptIsGitPath(place.Path) {
				call.runCounts().opened(harnessWrittenChange{place: place}, isOpen)
			}
		},
		Files: func(ctx context.Context, method string, params any, result any) error {
			err := files.serve(withEvsContentGuard(ctx, guard), method, params, result)
			if err == nil {
				call.wroteSaved(params, result)
				call.readScripted(params, result)
			}
			return err
		},
		Command: func(ctx context.Context, words []string, stdin *string) (*HarnessScriptAnswer, error) {
			answer, untrusted, err := call.agent.shellCommand(ctx, call, words, stdin)
			if parked := (*harnessShellParked)(nil); errors.As(err, &parked) {
				stopped.Store(parked)
			}
			if untrusted {
				guard.noteTaint()
			}
			if answer != nil {
				seen.noteSaid(answer.said)
				if answer.changed != "" || answer.isOther {
					seen.noteTold(answer.changed)
				}
				seen.noteOlder(answer.older)
				seen.noteText(answer.read)
			}
			return answer, err
		},
	})
	if end != nil {
		call.agent.shellTemporary(end.Temporary)
		memory.madeFolders(end.Folders)
		if end.Crash != "" {
			self.harness.log.Errorf("[harness]a script ended by a fault in ur bash itself: %s", end.Crash)
		}
	}
	parked := stopped.Load()
	if err != nil && parked == nil {
		return nil, err
	}
	result := &harnessShellResult{}
	if end != nil {
		result = &harnessShellResult{ExitCode: end.Status, TimedOut: end.TimedOut, Stdout: end.Stdout, Stderr: end.Stderr}
		noter := &harnessShellNoter{look: newHarnessQuietLook(self.harness.network, self.harness.clock, guard), places: harnessPlacesOf(ctx, self.harness.network, self.harness.clock.Now()), seen: seen, script: in.Command, stdout: end.Stdout,
			stderr: end.Stderr, status: end.Status, agentId: agentId, memory: memory, workspace: workspace, maker: call.agent.repoMaker(ctx)}
		notes := noter.notes(ctx)
		result.Said, result.Changed, result.Near, result.Files = seen.saidText(), notes.changed, notes.near, notes.files
	}
	text, err := self.text(result, guard)
	if err != nil {
		if parked != nil {
			self.harness.parked.release(parked.call)
		}
		return nil, err
	}
	if parked != nil {
		parked.text = strings.TrimSuffix(text, "\n") + "\n" + harnessOwnLinePrefix + " The script ended at this command, which waits for your person. What came before it is done, and what comes after it didn't run:\n"
		return nil, parked
	}
	trust := HarnessToolTrusted
	if guard.contentTainted() {
		trust = HarnessToolUntrusted
	}
	details, err := json.Marshal(result)
	if err != nil {
		return nil, err
	}
	return &HarnessToolResult{Text: text, isQuoted: true, Details: details, Trust: trust}, nil
}

// The result as the model reads it, fenced where something untrusted went into it, and refused where it holds one of the
// daemon's own credentials.
func (self *harnessShellTool) text(result *harnessShellResult, guard *harnessShellGuard) (string, error) {
	matcher, err := self.harness.network.CredentialMatcher()
	if err != nil {
		return "", errHarnessDesignMatcher
	}
	for _, note := range []*string{&result.Said, &result.Changed, &result.Near, &result.Files} {
		if matcher([]byte(*note)) {
			// what the script did stands, and is answered without it
			*note = ""
		}
	}
	text := result.text()
	for _, text := range []string{text, result.Stdout, result.Stderr} {
		if matcher([]byte(text)) {
			return "", errHarnessDesignSecret
		}
	}
	if guard.contentTainted() {
		text = HarnessUntrustedBegin + "\n" + harnessUntrustedBreakMarkers(text) + "\n" + HarnessUntrustedEnd
	}
	return text, nil
}

// A network that knows its repositories' names.
type harnessNamedNetwork interface {
	repoNames(ctx context.Context) (map[Id]string, error)
}

func (self *harnessSidecarNetwork) repoNames(ctx context.Context) (map[Id]string, error) {
	return self.sidecar.PersonRepoNames(ctx)
}

// A network that knows ur's tunnel on this device. TunnelView.ForAgent leaves numbers and our own words alone, so that
// reading them taints nothing.
type harnessTunnelNetwork interface {
	tunnelView(ctx context.Context) (*TunnelView, error)
}

func (self *harnessSidecarNetwork) tunnelView(ctx context.Context) (*TunnelView, error) {
	return self.sidecar.AgentTunnelView(ctx)
}

// One call of a script's files, by the method that ur bash in a terminal would call.
func (self *scriptFiles) serve(ctx context.Context, method string, params any, result any) error {
	encoded, err := json.Marshal(params)
	if err != nil {
		return err
	}
	serve := func(params any, call func() (any, error)) (any, error) {
		if err := json.Unmarshal(encoded, params); err != nil {
			return nil, errScriptParams
		}
		return call()
	}
	var reply any
	switch method {
	case DaemonMethodScriptRepos:
		reply = self.repos(ctx)
	case DaemonMethodScriptList:
		in := &ScriptPlace{}
		reply, err = serve(in, func() (any, error) {
			reply, err := self.list(ctx, in)
			self.seen.noteList(in, reply)
			return reply, err
		})
	case DaemonMethodScriptStat:
		in := &ScriptStatParams{}
		reply, err = serve(in, func() (any, error) { return self.stat(ctx, in) })
	case DaemonMethodScriptRead:
		in := &ScriptReadParams{}
		reply, err = serve(in, func() (any, error) {
			reply, err := self.read(ctx, in)
			self.seen.noteRead(in, reply)
			return reply, err
		})
	case DaemonMethodScriptSave:
		in := &ScriptSaveParams{}
		reply, err = serve(in, func() (any, error) {
			if self.held != nil {
				if refusal := self.held(ctx, in); refusal != nil {
					reply := &ScriptSaveReply{Refusal: refusal}
					self.seen.noteSave(in, reply)
					return reply, nil
				}
			}
			reply, err := self.save(ctx, in)
			self.seen.noteSave(in, reply)
			return reply, err
		})
	case DaemonMethodScriptCopy:
		in := &ScriptCopyParams{}
		reply, err = serve(in, func() (any, error) { return self.copyMade(ctx, in.RepoId) })
	default:
		return errScriptParams
	}
	if err != nil {
		return err
	}
	if encoded, err = json.Marshal(reply); err != nil {
		return err
	}
	return json.Unmarshal(encoded, result)
}

// The guard on what an agent's script opens: the table that its evs tools ask, and its own run's taint and marks.
type harnessShellGuard struct {
	network harnessDesignNetwork
	call    *HarnessCall

	stateLock sync.Mutex
	tainted   bool
}

var _ evsContentGuard = (*harnessShellGuard)(nil)

func (self *harnessShellGuard) admitContent(ctx context.Context, repo *EvsRepo, use evsContentUse, path string) error {
	marks, err := self.judge(ctx, repo.repoId, use, path)
	if err != nil || !marks {
		return err
	}
	return self.call.mark(ctx, HarnessMarkPrivate)
}

// Refuses what the table refuses, and answers whether what it admits marks the run private.
func (self *harnessShellGuard) judge(ctx context.Context, repoId Id, use evsContentUse, path string) (marks bool, err error) {
	operation := harnessRepoRead
	switch use {
	case evsContentName:
		operation = harnessRepoList
	case evsContentWrite:
		operation = harnessRepoWrite
		if agent := self.call.agent; agent != nil {
			if err := agent.firstPlanMissing(agent.deadlineSnapshot(agent.harness.clock.Now())); err != nil {
				return false, err
			}
		}
	case evsContentWhole, evsContentUnnamed:
		if self.network.RepoKind(repoId) != protocol.RepoKind_REPO_KIND_GENERAL {
			return false, errHarnessDesignNotAllowed
		}
	}
	if err := harnessGuard([]harnessGuardTarget{harnessEvsTarget(ctx, self.network, repoId, operation, path)}); err != nil {
		return false, err
	}
	return use != evsContentName && harnessPrivateRepo(self.network.RepoKind(repoId)), nil
}

func (self *harnessShellGuard) taintContent(ctx context.Context) error {
	if err := self.call.run.Taint(ctx, RunTaintUntrustedData); err != nil {
		return errHarnessDesignTaint
	}
	self.noteTaint()
	return nil
}

func (self *harnessShellGuard) noteTaint() {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.tainted = true
}

func (self *harnessShellGuard) contentTainted() bool {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	return self.tainted
}

// The run takes the mark before the script has the bytes, as with evs_read (DESIGN-COMPUTE §25.10).
func (self *harnessShellGuard) limitContent(ctx context.Context) error {
	return self.call.mark(ctx, HarnessMarkLimitedUse)
}

func (self *harnessShellGuard) contentLimited() bool { return self.call.run.LimitedUse() }

func (self *harnessShellGuard) runsProvenance(context.Context) (tainted bool, limitedUse bool) {
	return self.call.run.Tainted(), self.call.run.LimitedUse()
}

// The first word of each command of ur that a script has.
func harnessShellCommandNames() []string {
	names := []string{}
	for _, command := range harnessUrCommands() {
		if name, _, _ := strings.Cut(command.name, " "); !slices.Contains(names, name) {
			names = append(names, name)
		}
	}
	return names
}

// The agent's /tmp, and the one it has from now on where that is given.
func (self *harnessAgent) shellTemporary(next any) any {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	if next != nil {
		self.shellFiles = next
	}
	return self.shellFiles
}

// The whole text that evs_read gave of a file, and what its repository says to whoever works in it. Not of a file that isn't
// text, nor of one whose answer has to say more, as that it is about to be dropped.
func harnessScriptFile(result *HarnessToolResult) (content string, guidance string, ok bool) {
	envelope, out := &harnessDesignEnvelope{}, &harnessEvsReadOut{}
	if json.Unmarshal([]byte(result.Text), envelope) != nil || json.Unmarshal(envelope.Data, out) != nil {
		return "", "", false
	}
	content = harnessWithoutMarks(out.Content)
	if envelope.MarkerBroken || out.Encoding != "utf-8" || out.State != "kept" || uint64(len(content)) != out.Size {
		return "", "", false
	}
	if guidance = out.Guidance; guidance != "" {
		guidance += "\n"
	}
	return content, guidance, true
}

// The answer of a tool that writes one file, as a script's program reads it, and what it changed as a line of ours says it: in
// the answer that stands with its line breaks written out.
func harnessScriptWritten(result *HarnessToolResult, stdout string) (text string, changed string, ok bool) {
	envelope, out := &harnessDesignEnvelope{}, &harnessEvsWriteOut{}
	if result.Trust != HarnessToolTrusted || json.Unmarshal([]byte(stdout), envelope) != nil || json.Unmarshal(envelope.Data, out) != nil || out.Status == "" || out.Path == "" {
		return "", "", false
	}
	if changed = out.changeText(); changed == "" {
		return "", "", false
	}
	out.Changed = ""
	data, err := json.Marshal(out)
	if err != nil {
		return "", "", false
	}
	envelope.Data = data
	encoded, err := json.Marshal(envelope)
	if err != nil {
		return "", "", false
	}
	return string(encoded) + "\n", changed, true
}

// A file's text without the marks that its tool put around a stranger's.
func harnessWithoutMarks(content string) string {
	inside := harnessWithoutBegin(content)
	if inside, isClosed := strings.CutSuffix(inside, "\n"+HarnessUntrustedEnd); isClosed && len(inside) < len(content)-len(HarnessUntrustedEnd)-1 {
		return inside
	}
	return content
}

// The text below the first mark, which may name who the text is from.
func harnessWithoutBegin(content string) string {
	rest, isMarked := strings.CutPrefix(content, HarnessUntrustedBegin)
	sender, inside, isLine := strings.Cut(rest, "\n")
	if !isMarked || !isLine || sender != "" && !(strings.HasPrefix(sender, " (from ") && strings.HasSuffix(sender, ")")) {
		return content
	}
	return inside
}

// What evs_history gave as text, with what each version changed as far as the run may see it as it stands. "" where the answer
// has more to say than that.
func (self *harnessAgent) historyText(ctx context.Context, call *HarnessCall, answer string) string {
	envelope, out := &harnessDesignEnvelope{}, &harnessEvsHistoryOut{}
	if json.Unmarshal([]byte(answer), envelope) != nil || json.Unmarshal(envelope.Data, out) != nil || envelope.MarkerBroken || out.Held || out.Guidance != "" {
		return ""
	}
	network, settings := self.harness.network, DefaultHarnessShellNoteSettings()
	file, err := harnessPlacesOf(ctx, network, self.harness.clock.Now()).Place("", out.Path)
	if err != nil {
		return ""
	}
	ctx, cancel := context.WithTimeout(ctx, settings.Time)
	defer cancel()
	look := newHarnessQuietLook(network, self.harness.clock, &harnessShellGuard{network: network, call: call})
	place, versions := harnessShellPlace{repoId: file.RepoId, ref: file.Ref, path: file.Path}, []*harnessFileVersion{}
	shown := out.Versions[:min(len(out.Versions), settings.HistoryCount)]
	for i, version := range shown {
		if version.State != "kept" {
			return ""
		}
		held := &harnessFileVersion{version: version.Version}
		if !version.Removed && i <= settings.OlderCount*2 {
			held = look.version(ctx, place, version.Version, call.AgentId(), call.run.checkedText)
		}
		held.time, held.removed = version.Time, version.Removed
		versions = append(versions, held)
	}
	return harnessHistoryText(out.Path, versions, len(out.Versions)-len(shown), settings.HarnessNoteSettings)
}

// Runs one of ur's commands for a script, as a call of its typed tool. untrusted is whether its result is.
func (self *harnessAgent) shellCommand(ctx context.Context, outer *HarnessCall, words []string, stdin *string) (answer *HarnessScriptAnswer, untrusted bool, err error) {
	refuse := func(text string) (*HarnessScriptAnswer, bool, error) {
		return &HarnessScriptAnswer{Stderr: harnessBoundToolRefusal(text, self.harness.settings.ToolRefusalByteCount), Status: 1}, false, nil
	}
	if err := self.urRefusal(ctx, words); err != nil {
		return refuse(err.Error())
	}
	words = harnessScriptGitWords(ctx, harnessHelpWords(harnessUrSameWords(words)))
	if words[0] == "help" {
		lines := []string{}
		for _, command := range harnessUrCommands() {
			if _, _, ok := self.commandTool(ctx, command); !ok {
				continue
			}
			if len(words) == 1 {
				lines = append(lines, command.help())
			} else if slices.Equal(strings.Fields(command.name), words[1:]) {
				lines = append(lines, self.harness.commandText(command))
			}
		}
		if len(lines) == 0 {
			return refuse("No such command in this run. Try ur help.")
		}
		return &HarnessScriptAnswer{Stdout: strings.Join(lines, "\n") + "\n"}, false, nil
	}
	for _, command := range harnessUrCommands() {
		prefix := strings.Fields(command.name)
		if len(words) < len(prefix) || !slices.Equal(words[:len(prefix)], prefix) {
			continue
		}
		tool, spec, ok := self.commandTool(ctx, command)
		if !ok {
			continue
		}
		if harnessToolTurnWide(tool) {
			return refuse(fmt.Sprintf("ur %s isn't for a script. Use %s by itself.", command.name, command.tool))
		}
		shape, ok := readHarnessToolSchemaJSON(tool.Schema())
		if !ok {
			return refuse("Unavailable. Usage: " + command.help())
		}
		if command.input == "" {
			// a pipe into a command that reads none is no mistake in a shell
			stdin = nil
		}
		args, err := command.arguments(ctx, self.harness, words[len(prefix):], stdin, compileHarnessToolSchema(shape).taking(command.tool), self.harness.settings.ToolRefusalByteCount)
		if err != nil {
			return refuse(err.Error())
		}
		toolCall := &HarnessPiToolCall{Id: outer.toolCallId, Name: spec.Name, Arguments: args}
		call := self.newLoopCall(outer.run, toolCall)
		// the script's job is begun, and each command is a part of it
		call.timer, call.approvalWait = outer.timer, outer.approvalWait
		if _, reviewed := ctx.Value(harnessReviewBatchKey{}).(harnessReviewBatch); reviewed {
			// the reviewer saw the script and no command of it, so none of them reaches anybody
			call.reviewRequired = true
		}
		ran, err := harnessRunToolCall(ctx, call, spec, tool, args, func(*HarnessToolUpdate) {})
		if parked := (*harnessParkedError)(nil); errors.As(err, &parked) {
			return nil, false, &harnessShellParked{parked: parked, call: call, spec: spec, tool: tool, toolCall: toolCall}
		}
		self.harness.parked.release(call)
		if ctx.Err() != nil {
			return nil, false, ctx.Err()
		}
		if err != nil {
			return refuse(err.Error())
		}
		if command.name == "models show" {
			if err := (&harnessUrInvocation{model: words[len(prefix)]}).selectModel(ran.result); err != nil {
				return refuse(err.Error())
			}
		}
		if call.tier != HarnessToolTierRead && !(spec.BuiltIn && harnessWritesNamed[spec.Name]) {
			outer.wroteUnnamed()
		}
		text := strings.TrimSuffix(harnessWithoutBegin(ran.result.Text), "\n"+HarnessUntrustedEnd)
		if text != "" && !strings.HasSuffix(text, "\n") {
			text += "\n"
		}
		answer := &HarnessScriptAnswer{Stdout: text, Stderr: ran.result.diagnostics, said: strings.TrimSpace(ran.result.said + "\n" + ran.result.note)}
		if command.tool == HarnessToolEvsRead {
			// the file itself, so that a script can keep it
			if content, guidance, ok := harnessScriptFile(ran.result); ok {
				answer.Stdout, answer.Stderr = content, guidance
				answer.older = harnessOlderReadOf(args, ran.result)
			}
		}
		if command.tool == HarnessToolMailList {
			if list, note, ok := harnessMailListText(ran.result); ok {
				answer.Stdout, answer.said = list, strings.TrimSpace(answer.said+"\n"+note)
			}
		}
		if text, changed, ok := harnessScriptWritten(ran.result, answer.Stdout); ok {
			answer.Stdout, answer.changed = text, changed
		} else if call.tier != HarnessToolTierRead {
			answer.isOther = true
		}
		answer.read = harnessTextRead(command.name, words[len(prefix):], answer.Stdout, ran.result.Trust != HarnessToolTrusted)
		if command.tool == HarnessToolEvsHistory {
			if history := self.historyText(ctx, outer, ran.result.Text); history != "" {
				answer.Stdout = history + "\n"
			}
		}
		if command.tool == HarnessToolGit || command.tool == HarnessToolJj {
			// a script goes on by what git ended with
			ended := struct {
				ExitCode    int    `json:"exit_code"`
				Unsupported string `json:"unsupported"`
			}{}
			if json.Unmarshal(ran.result.Details, &ended) == nil {
				answer.Status = ended.ExitCode
			}
			if ended.Unsupported != "" {
				answer.Stdout, answer.Stderr = "", text
			}
		}
		if call.tier != HarnessToolTierRead && answer.Status == 0 {
			outer.changedUnnamed()
		}
		return answer, ran.result.Trust != HarnessToolTrusted, nil
	}
	return refuse(harnessUrUnknown(words, self.harness.settings.ToolRefusalByteCount, func(command harnessUrCommand) bool {
		_, _, ok := self.commandTool(ctx, command)
		return ok
	}))
}
