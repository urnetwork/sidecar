//go:build !ios_extension && !sidecar_http && !js

// What a Go app that an agent built or runs may do (go_apps_agent.go): nothing more than the agent's own run, no longer
// than it, and only as the exact file that the agent built.

package sidecar

import (
	"context"
	"errors"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

type goAppTestAnswered[T any] struct {
	value T
	err   error
}

// What call answers, while the clock goes on.
func goAppTestAwait[T any](world *goAppTestWorld, what string, call func() (T, error)) (T, error) {
	world.t.Helper()
	answers := make(chan *goAppTestAnswered[T], 1)
	go func() {
		value, err := call()
		answers <- &goAppTestAnswered[T]{value: value, err: err}
	}()
	world.await(what, func() bool { return len(answers) == 1 })
	answer := <-answers
	return answer.value, answer.err
}

// go_run as the tools call it.
func (self *goAppTestDevice) runAndWait(sha256 string, timeout time.Duration, agent *GoAppAgentRun) (*GoAppAgentEnd, error) {
	self.world.t.Helper()
	return goAppTestAwait(self.world, "the run's end", func() (*GoAppAgentEnd, error) {
		return self.apps.RunAndWaitForAgent(self.world.t.Context(), self.world.key, sha256, timeout, agent)
	})
}

// go_build as the tools call it.
func (self *goAppTestDevice) buildAndWait(wait time.Duration, agent *GoAppAgentRun) (*GoAppBuild, error) {
	self.world.t.Helper()
	return goAppTestAwait(self.world, "the build's answer", func() (*GoAppBuild, error) {
		return self.apps.BuildAndWaitForAgent(self.world.t.Context(), self.world.key, wait, agent)
	})
}

// Every way that an agent has no right to a build or a run, each refused before anything is read, built or started.
func TestGoAppRefusesAnAgentWithoutTheRight(t *testing.T) {
	over := errors.New("closed")
	files := []string{HarnessToolEvsRead, HarnessToolEvsList, HarnessToolEvsWrite}
	for _, c := range []struct {
		what  string
		agent func(agent *GoAppAgentRun, device *goAppTestDevice)
		// what a build and a run answer, "" for a yes
		build, run string
	}{
		{what: "every right", agent: func(agent *GoAppAgentRun, device *goAppTestDevice) {}},
		{what: "a run that is over", agent: func(agent *GoAppAgentRun, device *goAppTestDevice) { agent.Over = func() error { return over } }, build: GoAppRefusedGone, run: GoAppRefusedGone},
		{what: "a scheduled run", agent: func(agent *GoAppAgentRun, device *goAppTestDevice) {
			agent.Run = newHarnessTestRun(t, device.runs, nil)
			agent.Run.scheduleRestricted = true
		}, build: GoAppRefusedNotAllowed, run: GoAppRefusedNotAllowed},
		{what: "no writing", agent: func(agent *GoAppAgentRun, device *goAppTestDevice) { agent.Tools = files[:2] }, build: GoAppRefusedNotAllowed},
		{what: "no listing", agent: func(agent *GoAppAgentRun, device *goAppTestDevice) { agent.Tools = []string{files[0], files[2]} }, build: GoAppRefusedNotAllowed, run: GoAppRefusedNotAllowed},
		{what: "no reading", agent: func(agent *GoAppAgentRun, device *goAppTestDevice) { agent.Tools = files[1:] }, build: GoAppRefusedNotAllowed, run: GoAppRefusedNotAllowed},
		{what: "reading refused now", agent: func(agent *GoAppAgentRun, device *goAppTestDevice) {
			agent.Refusal = func(ctx context.Context, tool string) error {
				if tool == HarnessToolEvsRead {
					return ErrHarnessGuardRefused
				}
				return nil
			}
		}, build: GoAppRefusedNotAllowed, run: GoAppRefusedNotAllowed},
		{what: "Go apps switched off", agent: func(agent *GoAppAgentRun, device *goAppTestDevice) { device.network.switchedOff.Store(true) }, build: GoAppRefusedNotAllowed, run: GoAppRefusedNotAllowed},
	} {
		world := newGoAppTestWorld(t)
		device := world.addDevice("laptop", world.host())
		runCount := atomic.Int64{}
		sha256 := device.build(goAppTestSource, func(program *goAppTestProgram) int { runCount.Add(1); return 0 })
		agent := newGoAppTestAgent(t, device, files...)
		c.agent(agent, device)
		if err := device.apps.RunForAgent(t.Context(), world.key, sha256, agent); c.run == "" && err != nil || c.run != "" && !isGoAppRefusal(err, c.run) {
			t.Errorf("%s: running: %v", c.what, err)
		}
		if c.run == "" {
			device.awaitState(GoAppStateFinished)
		} else if runCount.Load() != 0 || device.view() != nil {
			t.Errorf("%s: it ran", c.what)
		}
		if err := device.apps.Build(t.Context(), world.key, false, agent); c.build == "" && err != nil || c.build != "" && !isGoAppRefusal(err, c.build) {
			t.Errorf("%s: building: %v", c.what, err)
		}
		if isBuilding := device.apps.isBuilding(world.key); c.build != "" && isBuilding {
			t.Errorf("%s: it builds", c.what)
		}
		world.await("the build", func() bool { return !device.apps.isBuilding(world.key) })
	}
	// one that can't say whether its run goes on, and none at all
	world := newGoAppTestWorld(t)
	device := world.addDevice("laptop", world.host())
	sha256 := device.build(goAppTestSource, func(program *goAppTestProgram) int { return 0 })
	mute := newGoAppTestAgent(t, device)
	mute.Over = nil
	for _, agent := range []*GoAppAgentRun{nil, {}, mute} {
		if _, err := device.buildAndWait(0, agent); !errors.Is(err, ErrHarnessRunInvalid) {
			t.Errorf("a build of nobody's: %v", err)
		}
		if _, err := device.runAndWait(sha256, 0, agent); !errors.Is(err, ErrHarnessRunInvalid) {
			t.Errorf("a run of nobody's: %v", err)
		}
	}
}

// An agent runs the file that it built and no other: not one that was built again, and not one whose source was written
// since. Each build is a file of its own.
func TestGoAppAgentRunsTheFileThatItBuilt(t *testing.T) {
	world := newGoAppTestWorld(t)
	device := world.addDevice("laptop", world.host())
	first := device.build(goAppTestSource, func(program *goAppTestProgram) int { return 0 })
	agent := newGoAppTestAgent(t, device)
	refused := func(what string, sha256 string) {
		t.Helper()
		if _, err := device.runAndWait(sha256, 0, agent); !isGoAppRefusal(err, GoAppRefusedChanged) {
			t.Errorf("%s: %v", what, err)
		}
		if device.view() != nil {
			t.Errorf("%s: it ran", what)
		}
	}
	refused("a file that nobody named", "")
	second := goAppTestSource + "// second\n"
	world.stateLock.Lock()
	world.filePrograms["file of "+second] = func(program *goAppTestProgram) int { return 0 }
	world.stateLock.Unlock()
	world.storage.put("notes-api/main.go", second, device.id, &EvsPushProvenance{})
	refused("a file whose source was written since", first)
	build, err := device.buildAndWait(0, agent)
	if err != nil || build.Sha256 == "" || build.Sha256 == first {
		t.Fatalf("the second build is %+v, %v", build, err)
	}
	refused("the file before the last build", first)
	if end, err := device.runAndWait(build.Sha256, 0, agent); err != nil || end.State != GoAppStateFinished {
		t.Errorf("its own file: %+v, %v", end, err)
	}
}

// The Go app has the agent's own run, so what the run has read counts for it: a mail waits for the person in a run that is
// tainted, though the network's rules let its recipient go.
func TestGoAppOfATaintedAgentAsksForItsMail(t *testing.T) {
	for _, tainted := range []bool{false, true} {
		world := newGoAppTestWorld(t)
		device := world.addDevice("laptop", world.host())
		device.network.trusted = []string{"ada@example.com"}
		sha256 := device.build(goAppTestSource, func(program *goAppTestProgram) int {
			want := GoAppCode(0)
			if tainted {
				want = GoAppCodeRefused
			}
			program.call("mail.send", map[string]any{"to": []string{"ada@example.com"}, "text": "x"}, "").want(t, "the mail", want)
			return 0
		})
		agent := newGoAppTestAgent(t, device, HarnessToolEvsRead, HarnessToolEvsList, harnessMailSendName)
		if tainted {
			if err := agent.Run.Taint(t.Context(), RunTaintUntrustedData); err != nil {
				t.Fatal(err)
			}
		}
		if err := device.apps.RunForAgent(t.Context(), world.key, sha256, agent); err != nil {
			t.Fatal(err)
		}
		if tainted {
			device.decide("mail to ", ApprovalStatusDenied)
		}
		device.awaitState(GoAppStateFinished)
		if count := device.network.sentCount(); tainted && count != 0 || !tainted && count != 1 {
			t.Errorf("tainted %v: %d mails", tainted, count)
		}
		if !tainted {
			sent := device.network.sent[0].Action
			if sent.RunId == nil || *sent.RunId != agent.Run.Id() || sent.AgentId == nil || *sent.AgentId != agent.Run.AgentId() {
				t.Errorf("the mail is of %v in %v", sent.AgentId, sent.RunId)
			}
		}
	}
}

// The run's private marks are the Go app's: its writes carry limited_use from a marked run, what it reads marks the run, and
// source that holds such data marks it before anything is built or started.
func TestGoAppSharesTheAgentsMarks(t *testing.T) {
	limited := &EvsPushProvenance{LimitedUse: true}
	world := newGoAppTestWorld(t)
	device := world.addDevice("laptop", world.host())
	world.storage.put("notes-api/notes/service", "a record of a connected service", device.id, limited)
	sha256 := device.build(goAppTestSource, func(program *goAppTestProgram) int {
		program.call("evs.read", map[string]any{"path": "notes/service"}, "").want(t, "reading limited data", 0)
		return 0
	})
	agent := newGoAppTestAgent(t, device)
	if _, err := device.runAndWait(sha256, 0, agent); err != nil || !agent.Run.LimitedUse() {
		t.Errorf("what the Go app read left the agent's run unmarked: %v", err)
	}

	world = newGoAppTestWorld(t)
	device = world.addDevice("laptop", world.host())
	sha256 = device.build(goAppTestSource, func(program *goAppTestProgram) int {
		if marks, err := device.liveRun().harness.Marks(); err != nil || marks&HarnessMarkPrivate == 0 || marks&HarnessMarkLimitedUse == 0 {
			t.Errorf("the Go app's run has the marks %v, %v", marks, err)
		}
		program.call("evs.write", map[string]any{"path": "notes/a"}, "one").want(t, "writing", 0)
		return 0
	})
	agent = newGoAppTestAgent(t, device)
	for _, mark := range []HarnessMark{HarnessMarkPrivate, HarnessMarkLimitedUse} {
		if err := agent.Run.Mark(t.Context(), mark); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := device.runAndWait(sha256, 0, agent); err != nil {
		t.Fatal(err)
	}
	device.repo.stateLock.Lock()
	writes := slices.Clone(device.repo.writes)
	device.repo.stateLock.Unlock()
	if at := slices.IndexFunc(writes, func(write *EvsWriteArgs) bool { return write.Path == "notes-api/notes/a" }); at < 0 || !writes[at].LimitedUse {
		t.Error("the Go app's write lost the run's mark")
	}

	world.storage.put("notes-api/extra.go", "package main\n", device.id, limited)
	marked := newGoAppTestAgent(t, device)
	if build, err := device.buildAndWait(0, marked); err != nil || build.Sha256 == "" || !marked.Run.LimitedUse() {
		t.Errorf("a build of marked source: %+v, %v, marked %v", build, err, marked.Run.LimitedUse())
	}
}

// A program carries what its source embeds, so a group inbox's mail at the root of its repo, which evs_read refuses an agent,
// is in no build of an agent's, and an agent runs no file that holds it, whoever built that.
func TestGoAppEmbedsNothingThatItsAgentMayNotRead(t *testing.T) {
	world := newGoAppTestWorld(t)
	world.key = GoAppKey(world.repoId, "")
	device := world.addDevice("laptop", world.host())
	put := func(name string, content string) { world.storage.put(name, content, device.id, &EvsPushProvenance{}) }
	put("go.mod", "module notes.example\n")
	put("main.go", goAppTestSource+"//go:embed m\nvar mail embed.FS\n")
	put("m/2026-12/one", "a mail to the group")
	built := func(agent *GoAppAgentRun) (*GoAppBuild, error) { return device.buildAndWait(0, agent) }
	build, err := built(newGoAppTestAgent(t, device))
	if err != nil || build.Sha256 == "" {
		t.Fatalf("an ordinary repo's folder of the same name: %+v, %v", build, err)
	}
	device.network.parts.stateLock.Lock()
	device.network.parts.groupInboxes = map[Id]bool{world.repoId: true}
	device.network.parts.stateLock.Unlock()
	agent := newGoAppTestAgent(t, device)
	if _, err := device.runAndWait(build.Sha256, 0, agent); !isGoAppRefusal(err, GoAppRefusedNotAllowed) {
		t.Errorf("running a file that holds the group's mail: %v", err)
	}
	if build, err := built(agent); !isGoAppRefusal(err, GoAppRefusedNotAllowed) {
		t.Errorf("building one: %+v, %v", build, err)
	}
	put("main.go", goAppTestSource)
	if build, err := built(agent); err != nil || build.Sha256 == "" {
		t.Errorf("source beside the mail that embeds none of it: %+v, %v", build, err)
	}
}

// A Go app ends with the run that started it, and so does a build. Its calls are refused from then on, before the end is
// noticed.
func TestGoAppEndsWithTheAgentsRun(t *testing.T) {
	world := newGoAppTestWorld(t)
	device := world.addDevice("laptop", world.host())
	isOver := atomic.Bool{}
	called := make(chan struct{}, 1)
	sha256 := device.build(goAppTestSource, func(program *goAppTestProgram) int {
		program.call("evs.write", map[string]any{"path": "notes/a"}, "one").want(t, "writing in the run", 0)
		isOver.Store(true)
		program.call("evs.write", map[string]any{"path": "notes/b"}, "two").want(t, "writing after the run", GoAppCodeClosed)
		called <- struct{}{}
		<-program.ctx.Done()
		return 0
	})
	agent := newGoAppTestAgent(t, device)
	agent.Over = func() error {
		if isOver.Load() {
			return ErrHarnessAgentClosed
		}
		return nil
	}
	if err := device.apps.RunForAgent(t.Context(), world.key, sha256, agent); err != nil {
		t.Fatal(err)
	}
	world.await("both writes", func() bool { return len(called) == 1 })
	device.awaitState(GoAppStateStopped)
	if content, _ := world.storage.newest("notes-api/notes/b"); content != "" {
		t.Error("it wrote after its agent's run was over")
	}
}

// Two agents and the person don't end each other's runs: one Go app runs once.
func TestGoAppOfAnotherAgentIsLeftAlone(t *testing.T) {
	world := newGoAppTestWorld(t)
	device := world.addDevice("laptop", world.host())
	sha256 := device.build(goAppTestSource, func(program *goAppTestProgram) int { <-program.ctx.Done(); return 0 })
	first, second := newGoAppTestAgent(t, device), newGoAppTestAgent(t, device)
	if err := device.apps.RunForAgent(t.Context(), world.key, sha256, first); err != nil {
		t.Fatal(err)
	}
	if _, err := device.runAndWait(sha256, 0, second); !isGoAppRefusal(err, GoAppRefusedNotAllowed) {
		t.Errorf("a second agent: %v", err)
	}
	if err := device.apps.StopForAgent(t.Context(), world.key, second); !isGoAppRefusal(err, GoAppRefusedGone) {
		t.Errorf("a second agent's stop: %v", err)
	}
	if view := device.view(); view == nil || view.State != GoAppStateRunning || view.RunId != first.Run.Id() {
		t.Errorf("the first agent's run is %+v", view)
	}
	if err := device.apps.StopForAgent(t.Context(), world.key, first); err != nil {
		t.Fatal(err)
	}
}

// go_run waits for the end and answers this run's own words. One that goes on for too long is ended, and so is one whose
// call is given up.
func TestGoAppRunsToItsEndForAnAgent(t *testing.T) {
	world := newGoAppTestWorld(t)
	device := world.addDevice("laptop", world.host())
	sha256 := device.build(goAppTestSource, func(program *goAppTestProgram) int {
		program.run.Output(false, []byte("of the run before\n"), 0)
		return 0
	})
	agent := newGoAppTestAgent(t, device)
	if _, err := device.runAndWait(sha256, 0, agent); err != nil {
		t.Fatal(err)
	}
	sha256 = device.build(goAppTestSource+"// fails\n", func(program *goAppTestProgram) int {
		program.run.Output(false, []byte("one\ntwo\n"), 0)
		program.run.Output(true, []byte("panic: no notes\n"), 0)
		return 2
	})
	end, err := device.runAndWait(sha256, 0, agent)
	if err != nil || end.State != GoAppStateFailed {
		t.Fatalf("it ended as %+v, %v", end, err)
	}
	text := end.AgentText(1024)
	if !strings.HasPrefix(text, "It failed: panic: no notes\n") || !strings.Contains(text, "one\ntwo\npanic: no notes") || strings.Contains(text, "before") {
		t.Errorf("the agent reads %q", text)
	}
	if cut := end.AgentText(len("panic: no notes") + 1); strings.Contains(cut, "one") || !strings.Contains(cut, "Only the end") {
		t.Errorf("cut, it reads %q", cut)
	}

	sha256 = device.build(goAppTestSource+"// goes on\n", func(program *goAppTestProgram) int { <-program.ctx.Done(); return 0 })
	began := world.clock.Now()
	end, err = device.runAndWait(sha256, 5*time.Second, agent)
	if err != nil || !end.TimedOut || end.WasAsking || end.State != GoAppStateStopped || world.clock.Now().Sub(began) < 5*time.Second {
		t.Errorf("it ended as %+v, %v", end, err)
	}
	ctx, giveUp := context.WithCancel(t.Context())
	failed := make(chan error, 1)
	go func() {
		_, err := device.apps.RunAndWaitForAgent(ctx, world.key, sha256, 0, agent)
		failed <- err
	}()
	device.awaitState(GoAppStateRunning)
	giveUp()
	if err := <-failed; !errors.Is(err, context.Canceled) {
		t.Errorf("a call that was given up answers %v", err)
	}
	if view := device.view(); view.State != GoAppStateStopped {
		t.Errorf("after it, the Go app is %s", view.State)
	}
}

// A build that outlasts its call goes on, and the next call answers its end with no other build, once.
func TestGoAppBuildOutlastsItsCall(t *testing.T) {
	world := newGoAppTestWorld(t)
	host := world.host()
	builder := &goAppTestSlowBuilder{goes: make(chan struct{}, 8)}
	host.Builder = builder
	device := world.addDevice("laptop", host)
	world.storage.put("notes-api/go.mod", "module notes.example\n", device.id, &EvsPushProvenance{})
	world.storage.put("notes-api/go.sum", "sums\n", device.id, &EvsPushProvenance{})
	world.storage.put("notes-api/main.go", goAppTestSource, device.id, &EvsPushProvenance{})
	agent := newGoAppTestAgent(t, device)
	build, err := device.buildAndWait(5*time.Second, agent)
	if err != nil || build.Phase == "" || !strings.Contains(build.AgentText(), "still being built") {
		t.Fatalf("the build is %+v, %v", build, err)
	}
	builder.goes <- struct{}{}
	world.await("the build", func() bool { return !device.apps.isBuilding(world.key) })
	if build, err = device.buildAndWait(0, agent); err != nil || build.Sha256 == "" || builder.count.Load() != 1 {
		t.Fatalf("the second call has %+v, %v after %d builds", build, err, builder.count.Load())
	}
	builder.goes <- struct{}{}
	if again, err := device.buildAndWait(0, agent); err != nil || again.Sha256 != build.Sha256 || builder.count.Load() != 2 {
		t.Errorf("the third call has %+v, %v after %d builds", again, err, builder.count.Load())
	}
}

// go.mod is the agent's to write, and a module's path is an address that a download asks for (DESIGN-COMPUTE §22.5). So an
// agent's build downloads nothing, and the person's does.
func TestGoAppBuildOfAnAgentDownloadsNothing(t *testing.T) {
	world := newGoAppTestWorld(t)
	host := world.host()
	builder := &goAppTestModuleBuilder{offline: make(chan bool, 1)}
	host.Builder = builder
	device := world.addDevice("laptop", host)
	device.build(goAppTestSource, func(program *goAppTestProgram) int { return 0 })
	if <-builder.offline {
		t.Error("the person's build may not download")
	}
	world.storage.put("notes-api/go.mod", "module notes.example\n\nrequire words.example/fold v1.0.0\n", device.id, &EvsPushProvenance{})
	if build, err := device.buildAndWait(0, newGoAppTestAgent(t, device)); err != nil || build.Sha256 == "" {
		t.Fatalf("the agent's build: %+v, %v", build, err)
	}
	if !<-builder.offline {
		t.Error("the agent's build may download")
	}
	if text := (&GoAppBuild{MissingModules: []string{"words.example/fold@v1.0.0"}}).AgentText(); !strings.Contains(text, "words.example/fold@v1.0.0") || !strings.Contains(text, "ask your person") {
		t.Errorf("a module that isn't kept reads %q", text)
	}
}

// A builder that notes whether a build may download.
type goAppTestModuleBuilder struct {
	goAppTestBuilder
	offline chan bool
}

func (self *goAppTestModuleBuilder) BuildGoApp(ctx context.Context, run *GoAppBuildRun) (*GoAppBuilt, error) {
	self.offline <- run.Offline
	return self.goAppTestBuilder.BuildGoApp(ctx, run)
}

// A builder that waits before each build's end.
type goAppTestSlowBuilder struct {
	goAppTestBuilder
	goes  chan struct{}
	count atomic.Int64
}

func (self *goAppTestSlowBuilder) BuildGoApp(ctx context.Context, run *GoAppBuildRun) (*GoAppBuilt, error) {
	self.count.Add(1)
	select {
	case <-self.goes:
	case <-ctx.Done():
		return nil, ctx.Err()
	}
	return self.goAppTestBuilder.BuildGoApp(ctx, run)
}

// The two tools' arguments, and how a build reads.
func TestGoAppAgentArgumentsAndTexts(t *testing.T) {
	repo, sha256 := NewId().String(), strings.Repeat("a", 64)
	if key, timeout, err := (&GoAppRunArgs{Repo: repo, Path: "apps/notes/", Sha256: sha256, TimeoutS: 5}).Read(NewEvsPlaces(&EvsPlacesArgs{})); err != nil || !strings.HasSuffix(key, "apps/notes") || timeout != 5*time.Second {
		t.Errorf("read as %q, %s, %v", key, timeout, err)
	}
	for what, args := range map[string]*GoAppRunArgs{
		"no repo": {Sha256: sha256}, "a path out of it": {Repo: repo, Path: "../other", Sha256: sha256}, "no hash": {Repo: repo}, "a short hash": {Repo: repo, Sha256: "aa"},
		"a hash in capitals": {Repo: repo, Sha256: strings.Repeat("A", 64)}, "too long": {Repo: repo, Sha256: sha256, TimeoutS: 601}, "less than nothing": {Repo: repo, Sha256: sha256, TimeoutS: -1},
	} {
		if _, _, err := args.Read(NewEvsPlaces(&EvsPlacesArgs{})); err == nil {
			t.Errorf("%s is taken", what)
		}
	}
	// a folder is named as the evs tools take it, but for a branch
	for _, args := range []*GoAppFolderArgs{{Repo: "plum", Path: "apps/notes"}, {Path: "/evs/plum/apps/notes/"}, {Repo: Id{1}.String(), Path: "apps/notes"}} {
		places := NewEvsPlaces(&EvsPlacesArgs{Names: func() (map[Id]string, error) { return map[Id]string{{1}: "plum"}, nil }})
		if key, err := args.Key(places); err != nil || key != GoAppKey(Id{1}, "apps/notes") {
			t.Errorf("%+v is read as %q, %v", args, key, err)
		}
		if _, err := (&GoAppFolderArgs{Path: "/evs/plum@draft/apps/notes"}).Key(places); !errors.Is(err, ErrGoAppRef) {
			t.Errorf("a branch: %v", err)
		}
	}
	for want, build := range map[string]*GoAppBuild{
		"Built. sha256: " + sha256:                                      {Sha256: sha256},
		"It doesn't build:\nmain.go:2:1: undefined: fault":              {Faults: []*GoAppFault{{Path: "main.go", Line: 2, Column: 1, Message: "undefined: fault"}}},
		"It wasn't built: no room":                                      {ErrorText: "no room"},
		"The build was ended.":                                          {},
		"It is still being built. Call go_build again for how it ends.": {Phase: GoAppPhaseCompile},
	} {
		if got := build.AgentText(); got != want {
			t.Errorf("%+v reads %q", build, got)
		}
	}
	if names := GoAppAgentToolNames(); !slices.IsSorted(names) || slices.Contains(names, "") || !slices.Contains(names, harnessMailSendName) {
		t.Errorf("a Go app's calls need %q", names)
	}
}
