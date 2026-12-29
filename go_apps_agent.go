//go:build !ios_extension && !sidecar_http

// What a Go app may do that an agent built or runs (DESIGN-COMPUTE.md §58.6, D-WASM-9): what the agent's own run may, and
// nothing more. Each place that decides it is here or named here.
//
//	the run       GoAppAgentRun is the agent's own run: the app's reads taint and mark it, the app's writes seal its taint
//	              and marks, and the gate judges the app's outward acts as that run's
//	its end       GoAppAgentRun.Over is asked before a build and a run, before each call that needs something, before each
//	              try of an act that a person approved, and every AgentInterval meanwhile. A Go app ends with the run
//	the tools     a call needs the agent's own tool for it (goAppAgentTools), and Refusal says why the agent itself couldn't
//	              use that one now. No question goes to the person: only the gate's approvals do, as for the agent's act
//	the folder    a build reads, lists and writes the source's folder and a run reads it, so the agent needs its evs tools
//	              for that, the guard's yes and its device's access. The guard has its say on each file of the source too: a
//	              program carries what it embeds, as a group inbox's mail, which evs_read refuses the agent
//	the file      an agent runs the exact file that it names by its hash, built from the source that is there now. One that
//	              was rebuilt, or whose source changed, is another file
//	its words     a file built from outside words, or with modules, prints outside words: the run is tainted and marked
//	              before the build and before the start, whoever built it
//	downloads     none: no compiler, and no module that the person's own builds haven't kept yet. go.mod is the agent's to
//	              write, and a module's path is an address that reaches whoever has the host, as a URL does (§22.5)
//	nobody else   an agent ends no run of the person's or of another agent's, and adds no module. A scheduled run has nobody
//	              there, and builds and runs nothing
//	where         on a person's own device alone, and nowhere once an admin switched the members' Go apps off
//
// What an agent may never have, whatever its tools: a connection of its own (go_app_dial.go).
//
// Safe for concurrent use.

package sidecar

import (
	"context"
	"path"
	"slices"
	"strings"
	"time"

	"github.com/urnetwork/sidecar/protocol"
)

const (
	// how long an agent's Go app may run where the agent names no time, and the most it can name
	GoAppAgentRunTimeout    = 2 * time.Minute
	GoAppAgentRunMaxTimeout = 10 * time.Minute
	// the most of a run's own output that its end carries, the newest
	goAppAgentLogByteCount = 256 * 1024
)

// The agent whose run a Go app is to run in.
type GoAppAgentRun struct {
	// its own run, with its taint and its marks
	Run  *HarnessRun
	Name string
	// the tools it has
	Tools []string
	// Why the run may do nothing any more, nil while it goes on. Required: a run that can't say so gets nothing
	Over func() error
	// Why the agent couldn't use this tool of its own now, nil where it could. A nil func leaves it to Tools
	Refusal func(ctx context.Context, tool string) error
}

// Why nothing may be built or run for the agent now, nil where it may.
func (self *GoAppAgentRun) stands() error {
	if self == nil || self.Run == nil || self.Over == nil {
		return ErrHarnessRunInvalid
	}
	if err := self.Over(); err != nil {
		return goAppRefusal(GoAppRefusedGone, "the agent's run is over", err)
	}
	if self.Run.Scheduled() {
		return goAppRefusal(GoAppRefusedNotAllowed, "a scheduled run builds and runs no Go app", nil)
	}
	return nil
}

// The agent's own tool for each call that needs something. An agent without it has no such act, and neither does its Go
// app. An agent publishes by ur in its shell, so without a shell it can't.
var goAppAgentTools = map[string]string{
	"evs.read": HarnessToolEvsRead, "evs.list": HarnessToolEvsList, "evs.write": HarnessToolEvsWrite, "evs.remove": HarnessToolEvsDelete,
	"evs.watch": HarnessToolEvsList,
	"mail.send": "mail_send", "tls.listen": harnessToolBash,
}

// Each of an agent's tools that a Go app's call can need, once.
func GoAppAgentToolNames() []string {
	names := []string{}
	for _, name := range goAppAgentTools {
		names = append(names, name)
	}
	slices.Sort(names)
	return slices.Compact(names)
}

var (
	errGoAppAgentTool = newGoAppError(GoAppCodeRefused, "the agent that started this Go app can't do this itself", nil)
	errGoAppAgentOff  = newGoAppError(GoAppCodeRefused, "an admin switched Go apps off in this network", nil)
	// a server's, an enclave's or a short-lived one, where no person sees what runs
	errGoAppAgentDevice = newGoAppError(GoAppCodeRefused, "an agent has Go apps only on a person's own device", nil)
)

// Why the agent's run is over, as the program hears it, nil while it goes on.
func (self *GoAppAgentRun) goesOn() error {
	if err := self.stands(); err != nil {
		return newGoAppError(GoAppCodeClosed, "the run of the agent that started this Go app is over", err)
	}
	return nil
}

// Why a call isn't the agent's own to make now, nil where it is.
func (self *GoAppAgentRun) admit(ctx context.Context, call string) error {
	if err := self.goesOn(); err != nil {
		return err
	}
	tool := goAppAgentTools[call]
	if tool == "" || !slices.Contains(self.Tools, tool) {
		return errGoAppAgentTool
	}
	if self.Refusal != nil {
		if err := self.Refusal(ctx, tool); err != nil {
			return newGoAppError(GoAppCodeRefused, "the agent that started this Go app can't do this now", err)
		}
	}
	return nil
}

// Whether the run is the agent's own.
func (self *goAppLive) isOf(agent *GoAppAgentRun) bool {
	return agent != nil && agent.Run != nil && self.run.agent != nil && self.run.harness.Id() == agent.Run.Id()
}

// Calls end once the agent's run is over, unless done is closed before.
func (self *GoApps) endWithAgent(agent *GoAppAgentRun, done <-chan struct{}, end func()) {
	for {
		select {
		case <-done:
			return
		case <-self.parts.clock.After(self.parts.settings.AgentInterval):
		}
		if agent.stands() != nil {
			end()
			return
		}
	}
}

// Holds the agent to what its own evs tools may in the folder: reading and listing it, and with write what a build
// writes there.
func (self *GoApps) admitAgentFolder(ctx context.Context, record *goAppRecord, agent *GoAppAgentRun, write bool) error {
	if err := agent.stands(); err != nil {
		return err
	}
	refused := func(err error) error {
		return goAppRefusal(GoAppRefusedNotAllowed, "the agent may not do this in the Go app's folder itself", err)
	}
	if err := self.network().agentRefusal(); err != nil {
		return refused(err)
	}
	network := self.network().design()
	if !goAppSourceKind(network.RepoKind(record.RepoId)) {
		return refused(ErrHarnessGuardRefused)
	}
	folder := func(name string) string { return strings.Trim(path.Join(record.Folder, name), "/") }
	tools := []string{HarnessToolEvsList, HarnessToolEvsRead}
	targets := []harnessGuardTarget{
		harnessEvsTarget(ctx, network, record.RepoId, harnessRepoList, folder("")),
		harnessEvsTarget(ctx, network, record.RepoId, harnessRepoRead, folder("go.mod")),
	}
	action := protocol.AclAction_ACL_ACTION_READ
	if write {
		tools, action = append(tools, HarnessToolEvsWrite), protocol.AclAction_ACL_ACTION_WRITE
		for _, name := range []string{record.fileName(), "go.mod", "go.sum"} {
			if harnessAgentConfigPath(network.Ingest(), folder(name)) {
				return refused(ErrHarnessGuardRefused)
			}
			targets = append(targets, harnessEvsTarget(ctx, network, record.RepoId, harnessRepoWrite, folder(name)))
		}
	}
	for _, tool := range tools {
		if !slices.Contains(agent.Tools, tool) {
			return refused(errGoAppAgentTool)
		}
		if agent.Refusal != nil {
			if err := agent.Refusal(ctx, tool); err != nil {
				return refused(err)
			}
		}
	}
	if err := harnessGuard(targets); err != nil {
		return refused(err)
	}
	if err := harnessDesignAllow(network, self.parts.clock.Now(), harnessDesignRepoAccess(record.RepoId, action)); err != nil {
		return refused(err)
	}
	return nil
}

// Refuses a source with a file that the agent's own evs_read would be refused.
func (self *GoApps) admitAgentSource(ctx context.Context, record *goAppRecord, source *goAppSource) error {
	network, targets := self.network().design(), []harnessGuardTarget{}
	for _, file := range source.files {
		targets = append(targets, harnessEvsTarget(ctx, network, record.RepoId, harnessRepoRead, strings.Trim(path.Join(record.Folder, file.Path), "/")))
	}
	if err := harnessGuard(targets); err != nil {
		return goAppRefusal(GoAppRefusedNotAllowed, "the Go app's source has a file that the agent may not read itself", err)
	}
	return nil
}

// Taints and marks the agent's run with what the source holds, before a build of it or its program says anything.
func (self *goAppSource) reach(ctx context.Context, agent *GoAppAgentRun) error {
	if self.limitedUse {
		if err := agent.Run.Mark(ctx, HarnessMarkLimitedUse); err != nil {
			return err
		}
	}
	if self.quotesOutside() {
		return agent.Run.Taint(ctx, RunTaintUntrustedData)
	}
	return nil
}

// Runs the Go app's file with this hash in an agent's own run: under its taint, with its tools and nothing more, and no
// question to the person. GoAppRefusedChanged where the last file is another one, or its source isn't what it was built
// from.
func (self *GoApps) RunForAgent(ctx context.Context, key string, sha256 string, agent *GoAppAgentRun) error {
	_, err := self.runForAgent(ctx, key, sha256, agent)
	return err
}

// See RunForAgent: with the run that it started.
func (self *GoApps) runForAgent(ctx context.Context, key string, sha256 string, agent *GoAppAgentRun) (*goAppLive, error) {
	if err := goAppPersonCalls(ctx); err != nil {
		return nil, err
	}
	if err := agent.stands(); err != nil {
		return nil, err
	}
	if self.theHost().Engine == nil {
		return nil, ErrGoAppNoEngine
	}
	record, err := self.record(ctx, key)
	if err != nil {
		return nil, err
	}
	if record.File == nil {
		return nil, goAppRefusal(GoAppRefusedGone, "there is no file yet: build it first", nil)
	}
	if record.File.Sha256 != sha256 {
		return nil, goAppRefusal(GoAppRefusedChanged, "the last file of this Go app is another one: build it again", nil)
	}
	if err := self.admitAgentFolder(ctx, record, agent, false); err != nil {
		return nil, err
	}
	source, err := self.readSource(ctx, record.RepoId, record.Folder)
	if err != nil {
		return nil, err
	}
	if err := self.admitAgentSource(ctx, record, source); err != nil {
		return nil, err
	}
	if source.moved(record.File) {
		return nil, goAppRefusal(GoAppRefusedChanged, "the source changed since this file was built: build it again", nil)
	}
	if err := source.reach(ctx, agent); err != nil {
		return nil, err
	}
	return self.start(ctx, record, record.File, nil, agent)
}

// Ends a run that the agent started, and no other.
func (self *GoApps) StopForAgent(ctx context.Context, key string, agent *GoAppAgentRun) error {
	if err := goAppPersonCalls(ctx); err != nil {
		return err
	}
	live := self.live(key)
	if live == nil || !live.isOf(agent) {
		return goAppRefusal(GoAppRefusedGone, "this agent runs no such Go app", nil)
	}
	live.run.cancel(errGoAppStopped)
	if !self.awaitEnd(live) {
		return goAppRefusal(GoAppRefusedFailed, "it doesn't end", nil)
	}
	return nil
}

// Builds a Go app for an agent and answers how it ended. The build ends with ctx. One that takes longer than wait goes on,
// with its phase in the answer, and another call waits for it again; 0 waits for its end.
func (self *GoApps) BuildAndWaitForAgent(ctx context.Context, key string, wait time.Duration, agent *GoAppAgentRun) (*GoAppBuild, error) {
	if err := agent.stands(); err != nil {
		return nil, err
	}
	over := (<-chan time.Time)(nil)
	if 0 < wait {
		over = self.parts.clock.After(wait)
	}
	building, err := self.beginBuild(ctx, key, false, agent)
	if err != nil {
		return nil, err
	}
	select {
	case <-building.done:
	case <-over:
	case <-ctx.Done():
		building.cancel()
		return nil, context.Cause(ctx)
	}
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	shown := building.shown
	building.unread = shown.Phase != ""
	return &shown, nil
}

// How a Go app that an agent ran ended, with what it said. The words are the program's own.
type GoAppAgentEnd struct {
	// GoAppStateFinished, GoAppStateFailed or GoAppStateStopped
	State     string
	ErrorText string
	// this run's lines, the oldest first, and whether older ones were left out
	Lines []*GoAppLogLine
	More  bool
	// it was ended since its time was over, and it waited for the person then
	TimedOut  bool
	WasAsking bool
}

// Runs a Go app for an agent as RunForAgent does, and answers how it ended. It is ended with ctx, or once timeout is over,
// at most GoAppAgentRunMaxTimeout and with none GoAppAgentRunTimeout.
func (self *GoApps) RunAndWaitForAgent(ctx context.Context, key string, sha256 string, timeout time.Duration, agent *GoAppAgentRun) (*GoAppAgentEnd, error) {
	if timeout <= 0 {
		timeout = GoAppAgentRunTimeout
	}
	live, err := self.runForAgent(ctx, key, sha256, agent)
	if err != nil {
		return nil, err
	}
	end, isOver, wasAsking := &GoAppAgentEnd{}, false, false
	select {
	case <-live.done:
	case <-self.parts.clock.After(min(timeout, GoAppAgentRunMaxTimeout)):
		isOver, wasAsking = true, live.run.waits()
	case <-ctx.Done():
	}
	live.run.cancel(errGoAppStopped)
	if !self.awaitEnd(live) {
		return nil, goAppRefusal(GoAppRefusedFailed, "it doesn't end", nil)
	}
	if ctx.Err() != nil {
		return nil, context.Cause(ctx)
	}
	func() {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		end.State, end.ErrorText = live.state, live.errorText
	}()
	if isOver && end.State == GoAppStateStopped {
		end.TimedOut, end.WasAsking = true, wasAsking
	}
	end.Lines, end.More = live.run.log.after(live.logSeq, goAppAgentLogByteCount)
	return end, nil
}
