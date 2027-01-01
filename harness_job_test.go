//go:build !ios_extension && !sidecar_http && !js

// Create one configurable tool and its job controls under a bounded local Harness.

package sidecar

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"sync"
	"testing"
	"time"
	"unicode/utf8"
)

// Create one configurable tool and its job controls under a bounded local Harness.
func testHarnessJobWorld(t *testing.T, tool HarnessTool, limit int) (*harnessTestWorld, *harnessAgent) {
	t.Helper()
	settings := DefaultHarnessSettings()
	settings.JobConcurrentCount = limit
	// a call sent to the background is a job at once here, a read's among them
	settings.JobReadForegroundLimit = 0
	specs := map[string]*HarnessToolSpec{tool.Name(): harnessTestSpec(tool, true, HarnessProfileLocal)}
	for _, name := range []string{HarnessToolJobRead, HarnessToolJobWait, HarnessToolJobStop} {
		specs[name] = harnessToolSpecs[name]
	}
	world := newHarnessTestWorld(t, nil, specs, &HarnessArgs{Settings: settings})
	world.router.script(harnessTextCall("Got the job."), harnessTextCall("Another job."))
	return world, world.agent(t, nil).(*harnessAgent)
}

// A promoted call retains the mutation claim after its turn and wakes the agent exactly once.
func TestHarnessJobLimitRetainsKeysAndWakes(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
	defer cancel()
	partial := strings.Repeat("α", 4000) + "\nsecond line\n" + strings.Repeat("ω", 4000)
	started, finish, unlocked := make(chan struct{}), make(chan struct{}), make(chan struct{})
	tool := &harnessTestTool{name: "long_check", tier: HarnessToolTierWrite}
	tool.execute = func(ctx context.Context, id string, args []byte, update func(*HarnessToolUpdate)) (*HarnessToolResult, error) {
		update(&HarnessToolUpdate{Text: partial})
		close(started)
		select {
		case <-finish:
			return &HarnessToolResult{Text: "the answer", Trust: HarnessToolTrusted}, nil
		case <-ctx.Done():
			return nil, ctx.Err()
		}
	}
	world, agent := testHarnessJobWorld(t, tool, 1)
	log := harnessCollect(t, agent)
	call := &HarnessPiToolCall{Id: "check", Name: tool.name, Arguments: json.RawMessage(`{}`)}
	returned := make(chan *harnessCallResult, 1)
	turn, stopTurn := context.WithCancel(ctx)
	defer stopTurn()
	go func() { returned <- agent.runClaimedCall(turn, agent.run, call, func() { close(unlocked) }) }()
	select {
	case <-started:
	case <-ctx.Done():
		t.Fatal(ctx.Err())
	}
	world.clock.Advance(29 * time.Second)
	select {
	case <-returned:
		t.Fatal("call promoted too early")
	default:
	}
	world.clock.Advance(time.Second)
	var view harnessJobView
	select {
	case result := <-returned:
		if err := json.Unmarshal(result.details, &view); err != nil {
			t.Fatal(err)
		}
	case <-ctx.Done():
		t.Fatal(ctx.Err())
	}
	events := log.until(t, HarnessEventJobStart)
	running := events[len(events)-1]
	var status string
	var elapsed int64
	if !running.Decode("status", &status) || status != "running" || !running.Decode("elapsedMs", &elapsed) || elapsed != 30000 || running.Field("so_far") != nil {
		t.Fatalf("unexpected promoted job update %v", running)
	}
	var output, why string
	if !running.Decode("output", &output) || output != view.SoFar || !running.Decode("why", &why) || why != "foreground_limit" {
		t.Fatalf("promotion details %+v", running)
	}
	if view.Job == "" || !strings.HasPrefix(view.SoFar, "α") || !strings.HasSuffix(view.SoFar, "ω") || !utf8.ValidString(view.SoFar) || !agent.run.Tainted() {
		t.Fatalf("job lost its output or trust: %#v", view)
	}
	stopTurn()
	read, err := harnessAgentToolCall(t, world, agent, HarnessToolJobRead, fmt.Sprintf(`{"id":%q,"from":2,"lines":1}`, view.Job))
	if err != nil || !strings.Contains(read.Text, `"so_far":"second line\n"`) || read.Trust != HarnessToolUntrusted {
		t.Fatalf("reading partial output: %+v, %v", read, err)
	}
	select {
	case <-unlocked:
		t.Fatal("keys released before the job ended")
	default:
	}
	close(finish)
	select {
	case <-unlocked:
	case <-ctx.Done():
		t.Fatal(ctx.Err())
	}
	select {
	case request := <-world.router.called:
		events = log.until(t, HarnessEventJobEnd)
		done := events[len(events)-1]
		if !done.Decode("status", &status) || status != "done" || done.Field("result") != nil {
			t.Fatalf("unexpected completed job update %v", done)
		}
		var reason string
		if !done.Decode("output", &output) || output != "the answer" || !done.Decode("stopReason", &reason) || reason != "done" {
			t.Fatalf("completion details %+v", done)
		}
		if !strings.Contains(request.Messages[len(request.Messages)-1].Text(), "the answer") {
			t.Fatal("missing completion message")
		}
	case <-ctx.Done():
		t.Fatal(ctx.Err())
	}
	if err := agent.WaitForIdle(ctx); err != nil {
		t.Fatal(err)
	}
}

// Exercise ordered admission, an unauthorized stop and settled results in request order.
func TestHarnessJobQueueStopAndWait(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
	defer cancel()
	started := make(chan string, 2)
	finish := make(chan struct{})
	tool := &harnessTestTool{name: "compare", tier: HarnessToolTierRead}
	tool.execute = func(ctx context.Context, id string, args []byte, update func(*HarnessToolUpdate)) (*HarnessToolResult, error) {
		if string(args) != `{"path":"x"}` {
			return nil, errors.New("tool saw the loop's flag")
		}
		update(&HarnessToolUpdate{Text: "working"})
		started <- id
		select {
		case <-finish:
			return &HarnessToolResult{Text: "compared", Trust: HarnessToolTrusted}, nil
		case <-ctx.Done():
			return nil, ctx.Err()
		}
	}
	world, agent := testHarnessJobWorld(t, tool, 1)
	other := world.agent(t, &HarnessAgentSpec{Name: "other"})
	launch := func(id string) *harnessJobView {
		t.Helper()
		result := agent.runCall(ctx, agent.run, &HarnessPiToolCall{Id: id, Name: tool.name, Arguments: json.RawMessage(`{"path":"x","background":true}`)})
		var view harnessJobView
		if err := json.Unmarshal(result.details, &view); err != nil || view.Job == "" {
			t.Fatalf("background start: %s, %v", result.text, err)
		}
		return &view
	}
	next := func(want string) {
		t.Helper()
		select {
		case id := <-started:
			if id != want {
				t.Fatalf("ran %s first", id)
			}
		case <-ctx.Done():
			t.Fatal(ctx.Err())
		}
	}
	one := launch("one")
	next("one")
	two := launch("two")
	if two.Status != "queued" {
		t.Fatal("second job did not queue")
	}
	id := fmt.Sprintf(`{"id":%q}`, one.Job)
	if _, err := harnessAgentToolCall(t, world, other, HarnessToolJobStop, id); !errors.Is(err, errHarnessJobUnknown) {
		t.Fatalf("another agent addressed this job: %v", err)
	}
	if _, err := harnessAgentToolCall(t, world, agent, HarnessToolJobStop, id); err != nil {
		t.Fatal(err)
	}
	next("two")
	wait := func(mode string) harnessJobWaitResult {
		t.Helper()
		args := fmt.Sprintf(`{"ids":[%q,%q],"mode":%q,"timeout_ms":0}`, two.Job, one.Job, mode)
		result, err := harnessAgentToolCall(t, world, agent, HarnessToolJobWait, args)
		if err != nil {
			t.Fatal(err)
		}
		var answer harnessJobWaitResult
		if err := json.Unmarshal(result.Details, &answer); err != nil {
			t.Fatal(err)
		}
		return answer
	}
	partial := wait("any")
	if len(partial.Settled) != 1 || partial.Settled[0].Status != "stopped" || partial.Settled[0].SoFar != "working" ||
		len(partial.Working) != 1 || partial.Working[0] != two.Job {
		t.Fatalf("partial settlement %+v", partial)
	}
	close(finish)
	agent.jobs.workers.Wait()
	all := wait("all")
	if len(all.Settled) != 2 || all.Settled[0].Result != "compared" || len(all.Working) != 0 {
		t.Fatalf("ordered settlement %+v", all)
	}
}

// A response's calls all run at once, past the limit on jobs. Each still running at the foreground limit is a job from
// then on, and a job started behind them waits until they are done.
func TestHarnessJobForegroundCallsStartTogether(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), ScaledForTest(10*time.Second))
	defer cancel()
	const callCount = 3
	started, finish := make(chan string, callCount+1), make(chan struct{})
	tool := &harnessTestTool{name: "compare", tier: HarnessToolTierRead}
	tool.execute = func(ctx context.Context, id string, args []byte, update func(*HarnessToolUpdate)) (*HarnessToolResult, error) {
		started <- id
		select {
		case <-finish:
			return &HarnessToolResult{Text: "compared", Trust: HarnessToolTrusted}, nil
		case <-ctx.Done():
			return nil, ctx.Err()
		}
	}
	world, agent := testHarnessJobWorld(t, tool, 1)
	defer agent.jobs.workers.Wait()
	finishAll := sync.OnceFunc(func() { close(finish) })
	defer finishAll()
	run := func(id, args string) *harnessJobView {
		result := agent.runCall(ctx, agent.run, &HarnessPiToolCall{Id: id, Name: tool.name, Arguments: json.RawMessage(args)})
		view := &harnessJobView{}
		if err := json.Unmarshal(result.details, view); err != nil {
			t.Errorf("%s answered %q: %v", id, result.text, err)
		}
		return view
	}
	views := make(chan *harnessJobView, callCount)
	for index := range callCount {
		go func() { views <- run(fmt.Sprintf("read-%d", index), `{}`) }()
	}
	for index := range callCount {
		select {
		case <-started:
		case <-ctx.Done():
			t.Fatalf("%d of %d calls ran at once", index, callCount)
		}
	}
	// each sets its foreground limit just after it starts
	if err := world.clock.AwaitTimers(ctx, callCount); err != nil {
		t.Fatal(err)
	}
	world.clock.Advance(world.harness.settings.JobForegroundLimit)
	for range callCount {
		select {
		case view := <-views:
			if view.Job == "" || view.Status != "running" {
				t.Fatalf("a call past its foreground limit answered %+v", view)
			}
		case <-ctx.Done():
			t.Fatal("a call past its foreground limit did not become a job")
		}
	}
	if view := run("behind", `{"background":true}`); view.Status != "queued" {
		t.Fatalf("a job behind %d others started as %+v", callCount, view)
	}
	finishAll()
	select {
	case <-started:
	case <-ctx.Done():
		t.Fatal("the queued job never ran")
	}
	agent.jobs.workers.Wait()
	agent.jobs.stateLock.Lock()
	defer agent.jobs.stateLock.Unlock()
	if agent.jobs.active != 0 || len(agent.jobs.queued) != 0 {
		t.Fatalf("%d jobs hold a slot and %d wait after the last ended", agent.jobs.active, len(agent.jobs.queued))
	}
}

// SKL-19. A read that the model sent to the background is answered in its turn where it is done in a moment, and is a job
// from then on. A call that writes is a job at once.
func TestHarnessBriefReadIsNoJob(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), harnessTestGuard())
	defer cancel()
	finish := make(chan struct{})
	for _, tier := range []string{HarnessToolTierRead, HarnessToolTierWrite} {
		tool := &harnessTestTool{name: "compare", tier: tier, execute: func(ctx context.Context, id string, args []byte, update func(*HarnessToolUpdate)) (*HarnessToolResult, error) {
			if id == "slow" {
				select {
				case <-finish:
				case <-ctx.Done():
				}
			}
			return &HarnessToolResult{Text: "compared", Trust: HarnessToolTrusted}, nil
		}}
		world, agent := testHarnessJobWorld(t, tool, 4)
		agent.harness.settings.JobReadForegroundLimit = DefaultHarnessSettings().JobReadForegroundLimit
		run := func(id string) *harnessCallResult {
			return agent.runCall(ctx, agent.run, &HarnessPiToolCall{Id: id, Name: tool.name, Arguments: json.RawMessage(`{"background":true}`)})
		}
		if brief := run("brief"); (brief.text == "compared") != (tier == HarnessToolTierRead) {
			t.Errorf("a call of tier %s that is done at once answered %q", tier, brief.text)
		}
		if tier == HarnessToolTierWrite {
			agent.jobs.workers.Wait()
			continue
		}
		slow := make(chan *harnessCallResult, 1)
		go func() { slow <- run("slow") }()
		if err := world.clock.AwaitTimers(ctx, 1); err != nil {
			t.Fatal(err)
		}
		world.clock.Advance(agent.harness.settings.JobReadForegroundLimit)
		view := &harnessJobView{}
		select {
		case result := <-slow:
			if json.Unmarshal(result.details, view) != nil || view.Job == "" || view.Status != "running" {
				t.Errorf("a read that takes longer answered %q", result.text)
			}
		case <-ctx.Done():
			t.Fatal("a read that takes longer never became a job")
		}
		close(finish)
		agent.jobs.workers.Wait()
	}
}

// A read that the model sent to the background and that waits for the person first is still one for the background when its
// parked call runs (DESIGN-COMPUTE 34.6). A plain one is not.
func TestHarnessParkedBackgroundRead(t *testing.T) {
	for _, background := range []bool{false, true} {
		tool := &harnessTestTool{name: "compare", tier: HarnessToolTierRead}
		tool.execute = func(context.Context, string, []byte, func(*HarnessToolUpdate)) (*HarnessToolResult, error) {
			return nil, &harnessParkedError{Dialog: &HarnessUiRequest{Method: HarnessUiConfirm, Title: "Read the ledger?"}}
		}
		_, agent := testHarnessJobWorld(t, tool, 4)
		agent.harness.settings.JobReadForegroundLimit = DefaultHarnessSettings().JobReadForegroundLimit
		answer := agent.runCall(t.Context(), agent.run, &HarnessPiToolCall{Id: "ledger", Name: tool.name,
			Arguments: json.RawMessage(fmt.Sprintf(`{"background":%t}`, background))})
		parked := agent.harness.parked
		parked.stateLock.Lock()
		var kept []bool
		for _, entry := range parked.agents[agent.id] {
			kept = append(kept, entry.background)
		}
		parked.stateLock.Unlock()
		if len(kept) != 1 || kept[0] != background {
			t.Errorf("a read with background %t parked with %v: %q", background, kept, answer.text)
		}
	}
}

// DUE-13. A read that the model sent to the background is a long job to every other call, also in the moment it stays with
// its turn: a quick call of the first pass starts at once on the cores it keeps busy. Its turn waits on it in that moment,
// so a child's starts at once beside another long job too.
func TestHarnessBackgroundReadHoldsNoQuickCallUp(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), harnessTestGuard())
	defer cancel()
	started, finish := make(chan string, 2), make(chan struct{})
	finishAll := sync.OnceFunc(func() { close(finish) })
	defer finishAll()
	tool := &harnessTestTool{name: "grep", tier: HarnessToolTierRead, execute: func(_ context.Context, id string, _ []byte, _ func(*HarnessToolUpdate)) (*HarnessToolResult, error) {
		started <- id
		<-finish
		return &HarnessToolResult{Text: "found", Trust: HarnessToolTrusted}, nil
	}}
	world, agent := testHarnessJobWorld(t, tool, 4)
	limit := DefaultHarnessSettings().JobReadForegroundLimit
	agent.harness.settings.JobReadForegroundLimit = limit
	child := world.agent(t, &HarnessAgentSpec{Name: "child"}).(*harnessAgent)
	child.parent = agent
	sample := testHarnessHostSample(world.clock, Id{1})
	sample.Load = .1
	pool := testHarnessHostPool(t, world.clock, &sample).hosts
	world.harness.hosts = pool
	quick := testHarnessHostWork(sample.SidecarId, "read")
	quick.short, quick.bounded, quick.quick = true, true, true
	check := func(when string) {
		t.Helper()
		sample.At, sample.Load = world.clock.Now(), 1
		if _, err := pool.refresh(ctx, pool.sources[sample.SidecarId], false); err != nil {
			t.Fatal(err)
		}
		answer, err := world.harness.tryHost(ctx, pool, &harnessHostRequest{work: quick})
		if err != nil {
			t.Fatal(err)
		}
		if answer.lease == nil {
			t.Fatalf("%s, a quick call of the first pass waits on %q", when, answer.on)
		}
		answer.lease.close()
	}
	results := make(chan *harnessCallResult, 2)
	run := func(agent *harnessAgent, id string) {
		t.Helper()
		go func() {
			results <- agent.runCall(ctx, agent.run, &HarnessPiToolCall{Id: id, Name: tool.name, Arguments: json.RawMessage(`{"background":true}`)})
		}()
		select {
		case <-started:
		case <-ctx.Done():
			t.Fatalf("%s never started", id)
		}
	}

	run(agent, "archive")
	if err := world.clock.AwaitTimerAt(ctx, world.clock.Now().Add(limit)); err != nil {
		t.Fatal(err)
	}
	check("beside a background read that stays with its turn")
	world.clock.Advance(limit)
	view := &harnessJobView{}
	select {
	case result := <-results:
		if json.Unmarshal(result.details, view) != nil || view.Job == "" {
			t.Fatalf("the read answered %q", result.text)
		}
	case <-ctx.Done():
		t.Fatal("the read never became a job")
	}
	check("beside a background read that became a job")
	run(child, "atlas")
	finishAll()
	agent.jobs.workers.Wait()
	child.jobs.workers.Wait()
}

// DUE-13. A later read that the model sent to the background gives its place to a job of the first pass once it is a job
// itself, though it stayed with its turn for a moment first.
func TestHarnessLaterBackgroundReadYieldsItsPlace(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), harnessTestGuard())
	defer cancel()
	tool := &harnessTestTool{name: "compare", tier: HarnessToolTierRead}
	world, agent := testHarnessJobWorld(t, tool, 1)
	limit := DefaultHarnessSettings().JobReadForegroundLimit
	agent.harness.settings.JobReadForegroundLimit = limit
	run := func(name string, later bool, work func(ctx context.Context) string) <-chan *harnessCallResult {
		answered := make(chan *harnessCallResult, 1)
		call := &HarnessPiToolCall{Id: name, Name: name, Arguments: json.RawMessage(`{}`)}
		go func() {
			answered <- agent.runJobCall(ctx, call, true, func(ctx context.Context, job *harnessJob) *harnessCallResult {
				job.later = later
				if err := job.begin(ctx); err != nil {
					return &harnessCallResult{toolCall: call, isError: true, keep: true, text: err.Error()}
				}
				return &harnessCallResult{toolCall: call, keep: true, text: work(ctx)}
			})
		}()
		return answered
	}
	await := func(what string, answered <-chan *harnessCallResult) {
		t.Helper()
		select {
		case result := <-answered:
			view := &harnessJobView{}
			if json.Unmarshal(result.details, view) != nil || view.Job == "" {
				t.Fatalf("%s answered %q", what, result.text)
			}
		case <-ctx.Done():
			t.Fatalf("%s never became a job", what)
		}
	}

	later := run(tool.name, true, func(ctx context.Context) string {
		<-ctx.Done()
		return "stopped"
	})
	if err := world.clock.AwaitTimerAt(ctx, world.clock.Now().Add(limit)); err != nil {
		t.Fatal(err)
	}
	world.clock.Advance(limit)
	await("the later read", later)
	first := make(chan struct{})
	await("the first pass's write", run("save", false, func(context.Context) string {
		close(first)
		return "saved"
	}))
	select {
	case <-first:
	case <-ctx.Done():
		t.Fatal("the first pass's job waits for a place that a later read holds")
	}
	agent.jobs.workers.Wait()
}

// A tool that keeps the call it runs for, as an enclave's tools are given theirs.
type harnessCrossingTestTool struct {
	*harnessTestTool
	call *HarnessCall
}

// Keeps the call; the tool writes, whatever its input.
func (self *harnessCrossingTestTool) continuationTier(_ context.Context, call *HarnessCall, _ []byte) (string, error) {
	self.call = call
	return HarnessToolTierWrite, nil
}

// A call that waits for its person's yes to a crossing (ENC-3) is no job however long they take, since the run would go
// on from the entry the yes is for. Its foreground limit starts again once they answered.
func TestHarnessJobStaysAtItsCrossing(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), ScaledForTest(10*time.Second))
	defer cancel()
	asked, answer, crossed, finish := make(chan struct{}), make(chan struct{}), make(chan struct{}), make(chan struct{})
	tool := &harnessCrossingTestTool{harnessTestTool: &harnessTestTool{name: "compare", tier: HarnessToolTierWrite}}
	tool.execute = func(ctx context.Context, _ string, _ []byte, _ func(*HarnessToolUpdate)) (*HarnessToolResult, error) {
		turn, err := tool.call.Run().takeCrossing(harnessCallContext(ctx, tool.call))
		if err != nil {
			return nil, err
		}
		release := sync.OnceFunc(turn.release)
		defer release()
		close(asked)
		select {
		case <-answer:
		case <-ctx.Done():
			return nil, ctx.Err()
		}
		release()
		close(crossed)
		<-finish
		return &HarnessToolResult{Text: "compared", Trust: HarnessToolTrusted}, nil
	}
	world, agent := testHarnessJobWorld(t, tool, 1)
	defer agent.jobs.workers.Wait()
	finishOnce := sync.OnceFunc(func() { close(finish) })
	defer finishOnce()
	// a call that did become a job outlives ctx, and a test that fails there does not hold the program
	answerOnce := sync.OnceFunc(func() { close(answer) })
	defer answerOnce()
	results := make(chan *harnessCallResult, 1)
	go func() {
		results <- agent.runCall(ctx, agent.run, &HarnessPiToolCall{Id: "crossing", Name: tool.name, Arguments: json.RawMessage(`{}`)})
	}()
	reach := func(what string, reached <-chan struct{}) {
		t.Helper()
		select {
		case <-reached:
		case <-ctx.Done():
			t.Fatal(what)
		}
	}
	// waits until the call's limit is over, and says whether it became a job
	limited := func() bool {
		t.Helper()
		for {
			agent.jobs.stateLock.Lock()
			over, isJob := tool.call.job.limitOver, tool.call.job.id != ""
			if agent.jobs.changed == nil {
				agent.jobs.changed = make(chan struct{})
			}
			changed := agent.jobs.changed
			agent.jobs.stateLock.Unlock()
			if over || isJob {
				return isJob
			}
			reach("the call's foreground limit never ended", changed)
		}
	}
	limit := world.harness.settings.JobForegroundLimit
	reach("the call asked for no crossing", asked)
	if err := world.clock.AwaitTimers(ctx, 1); err != nil {
		t.Fatal(err)
	}
	world.clock.Advance(3 * limit)
	if limited() {
		t.Fatal("a call became a job while its person was asked")
	}
	answerOnce()
	reach("the crossing never ended", crossed)
	if err := world.clock.AwaitTimers(ctx, 1); err != nil {
		t.Fatal(err)
	}
	world.clock.Advance(limit)
	select {
	case result := <-results:
		view := &harnessJobView{}
		if err := json.Unmarshal(result.details, view); err != nil || view.Job == "" || view.Status != "running" {
			t.Fatalf("a call past its foreground limit after the crossing answered %q: %v", result.text, err)
		}
	case <-ctx.Done():
		t.Fatal("a call past its foreground limit after the crossing did not become a job")
	}
}

// A thread can name an unread job without carrying private tool output.
func TestHarnessJobUnread(t *testing.T) {
	jobs := &harnessJobs{idJobs: map[string]*harnessJob{
		"private": {id: "private", call: &HarnessPiToolCall{Id: "a"}, result: &harnessCallResult{text: "private body", keep: false}},
		"read":    {id: "read", call: &HarnessPiToolCall{Id: "b"}, result: &harnessCallResult{text: "read answer", keep: true}},
		"pending": {id: "pending", call: &HarnessPiToolCall{Id: "c"}},
	}}
	jobs.consume("read")
	jobs.consume("pending")
	notices := jobs.unread(100)
	if len(notices) != 1 || notices[0].id != "private" || strings.Contains(notices[0].text, "private body") {
		t.Fatalf("unread notices %v", notices)
	}
	jobs.idJobs["pending"].result = &harnessCallResult{text: "late answer", keep: true, untrusted: true}
	notices = jobs.unread(100)
	if len(notices) != 2 || notices[0].id != "pending" || !notices[0].untrusted || !strings.Contains(notices[0].text, "late answer") {
		t.Fatalf("late notices %v", notices)
	}
}

// The model reads a waited job's result once, in job_wait's answer: the job's own message comes with that answer, names
// the end without the result, and starts no turn after the run's last one (CACHE-15, DESIGN-COMPUTE 34.6).
func TestHarnessJobWaitGivesTheResultOnce(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), ScaledForTest(10*time.Second))
	defer cancel()
	const answer = "the programme built"
	scripted, finish := make(chan struct{}), make(chan struct{})
	tool := &harnessTestTool{name: "long_check", tier: HarnessToolTierRead}
	tool.execute = func(ctx context.Context, id string, _ []byte, _ func(*HarnessToolUpdate)) (*HarnessToolResult, error) {
		until, text := finish, answer
		if id == "beside" {
			until, text = scripted, "ready"
		}
		select {
		case <-until:
			return &HarnessToolResult{Text: text, Trust: HarnessToolTrusted}, nil
		case <-ctx.Done():
			return nil, ctx.Err()
		}
	}
	world, agent := testHarnessJobWorld(t, &harnessLoopIndependentTool{HarnessTool: tool}, 1)
	world.router.leave()
	log := harnessCollect(t, agent)
	world.router.script(harnessToolsCall([3]string{"build", tool.name, `{"background":true}`}, [3]string{"beside", tool.name, `{}`}))
	if err := agent.Prompt(ctx, "Build the programme.", nil); err != nil {
		t.Fatal(err)
	}
	events := log.until(t, HarnessEventJobStart)
	jobId := ""
	if !events[len(events)-1].Decode("job", &jobId) || jobId == "" {
		t.Fatalf("the build is no job: %+v", events[len(events)-1])
	}
	// the build's id is known only now, so the call beside it holds the turn until the wait is scripted
	world.router.script(harnessToolsCall([3]string{"wait", HarnessToolJobWait, fmt.Sprintf(`{"ids":[%q],"mode":"all","timeout_ms":60000}`, jobId)}),
		harnessTextCall("It is built."))
	close(scripted)
	for waits := false; !waits; {
		events, record := log.until(t, HarnessEventWait), &HarnessWaitRecord{}
		waits = events[len(events)-1].Decode("wait", record) && record.Row == "K-24"
	}
	close(finish)
	log.until(t, HarnessEventAgentSettled)
	if err := agent.WaitForIdle(ctx); err != nil {
		t.Fatal(err)
	}
	requests := world.router.made()
	if len(requests) != 3 {
		t.Fatalf("%d model calls, want 3: the build's end started another turn", len(requests))
	}
	given, notices := 0, []string{}
	for _, message := range requests[2].Messages {
		given += strings.Count(message.Text(), answer)
		if strings.HasPrefix(message.Text(), harnessJobNoticePrefix) {
			notices = append(notices, message.Text())
		}
	}
	if result := testHarnessAskToolText(t, requests[2], "wait"); given != 1 || !strings.Contains(result, answer) {
		t.Fatalf("the request after the wait gives the result %d times, and the wait answered %q", given, result)
	}
	view := &harnessJobView{}
	if len(notices) != 1 || json.NewDecoder(strings.NewReader(strings.TrimPrefix(notices[0], harnessJobNoticePrefix))).Decode(view) != nil ||
		*view != (harnessJobView{Job: jobId, Call: "build", Status: "done", GivenBy: HarnessToolJobWait}) {
		t.Fatalf("the build's own message: %q", notices)
	}
}

// A job that has ended is read in the moment before its own message is queued. job_read answers with that message in the
// queue, so the run's next request carries it and no turn after the last one starts for it (DESIGN-COMPUTE 34.6).
func TestHarnessJobReadAnswersOnceTheJobsMessageIsQueued(t *testing.T) {
	world, agent := testHarnessJobWorld(t, &harnessTestTool{name: "long_check", tier: HarnessToolTierRead}, 1)
	world.router.leave()
	job := &harnessJob{id: "build", agent: agent, call: &HarnessPiToolCall{Id: "a", Name: "long_check"}, done: make(chan struct{}),
		result: &harnessCallResult{text: "the programme built", keep: true}}
	func() {
		agent.jobs.stateLock.Lock()
		defer agent.jobs.stateLock.Unlock()
		agent.jobs.idJobs = map[string]*harnessJob{job.id: job}
	}()
	waits, answered := make(chan struct{}, 1), make(chan error, 1)
	stop := agent.Subscribe(func(event *HarnessEvent) {
		record := &HarnessWaitRecord{}
		if event.Type == HarnessEventWait && event.Decode("wait", record) && record.Row == "K-24" {
			select {
			case waits <- struct{}{}:
			default:
			}
		}
	})
	defer stop()
	go func() {
		read, err := harnessAgentToolCall(t, world, agent, HarnessToolJobRead, `{"id":"build"}`)
		if err == nil && !strings.Contains(read.Text, "the programme built") {
			err = fmt.Errorf("job_read answered %q", read.Text)
		}
		answered <- err
	}()
	select {
	case <-waits:
	case err := <-answered:
		t.Fatalf("job_read answered before the job's own message was queued: %v", err)
	}
	job.tell()
	if err := <-answered; err != nil {
		t.Fatal(err)
	}
	if agent.jobs.consume(job.id) == nil || !job.consumed {
		t.Fatal("the result that job_read gave does not count as given")
	}
}

// Only an answer the model read whole stands for a job's result: some of its lines, a failed call or another job's
// answer leave the job's own message as it is.
func TestHarnessJobGivenNotice(t *testing.T) {
	jobs := &harnessJobs{idJobs: map[string]*harnessJob{
		"build": {id: "build", call: &HarnessPiToolCall{Id: "a"}, result: &harnessCallResult{text: "one\ntwo\n", keep: true}, consumed: true},
		"quiet": {id: "quiet", call: &HarnessPiToolCall{Id: "b"}, result: &harnessCallResult{text: "private body"}, consumed: true},
		"new":   {id: "new", call: &HarnessPiToolCall{Id: "c"}, result: &harnessCallResult{text: "one\ntwo\n", keep: true}},
	}}
	const whole = `{"job":"build","call":"a","status":"done","result":"one\ntwo\n"}`
	message := func(text string, failed bool) []*HarnessPiMessage {
		return []*HarnessPiMessage{NewHarnessPiUserMessage(whole, nil, 1),
			NewHarnessPiToolResultMessage("read", HarnessToolJobRead, []*HarnessPiBlock{NewHarnessPiTextBlock(text)}, nil, failed, 2)}
	}
	for _, c := range []struct {
		id       string
		messages []*HarnessPiMessage
		want     string
	}{
		{id: "build", messages: message(whole, false), want: `Job result
{"job":"build","call":"a","status":"done","given_by":"job_read"}`},
		{id: "build", messages: message(`{"settled":[`+whole+`],"working":[]}`, false), want: `Job result
{"job":"build","call":"a","status":"done","given_by":"job_read"}`},
		{id: "build", messages: message(`{"job":"build","call":"a","status":"done","result":"one\n"}`, false)},
		{id: "build", messages: message(whole, true)},
		{id: "build"},
		{id: "quiet", messages: message(`{"job":"quiet","call":"b","status":"done"}`, false)},
		{id: "new", messages: message(`{"job":"new","call":"c","status":"done","result":"one\ntwo\n"}`, false)},
		{id: "gone", messages: message(whole, false)},
		{messages: message(whole, false)},
	} {
		if got := jobs.givenNotice(c.id, c.messages); got != c.want {
			t.Errorf("job %q's message is %q, want %q", c.id, got, c.want)
		}
	}
}

// Exercise the native Bash capture. The process stays alive through the
// foreground limit, a live read and one five-second refresh before Stop.
func TestHarnessJobBashOutput(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), 15*time.Second)
	defer cancel()
	world, agent := testHarnessJobWorld(t, &harnessTestTool{name: "another_tool", tier: HarnessToolTierRead}, 1)
	bash := newTestHarnessBashWorld(t, nil, nil)
	log := harnessCollect(t, agent)
	started := make(chan *EnclaveContainerExec, 1)
	bash.container.onExec = func(exec *EnclaveContainerExec) error {
		started <- exec
		return nil
	}
	toolCall := &HarnessPiToolCall{Id: "build", Name: harnessToolBash, Arguments: json.RawMessage(`{"command":"make test","timeout_s":1800}`)}
	foreground := make(chan *harnessCallResult, 1)
	go func() {
		foreground <- agent.runJobCall(ctx, toolCall, false, func(ctx context.Context, job *harnessJob) *harnessCallResult {
			call := NewHarnessCall(&HarnessCallArgs{Run: bash.run, AgentName: "builder", Profile: HarnessProfileEnclave,
				ToolCallId: toolCall.Id, ToolName: harnessToolBash})
			call.job = job
			ran, err := harnessRunToolCall(ctx, call, bash.spec, bash.tool, toolCall.Arguments, nil)
			result := &harnessCallResult{toolCall: toolCall, builtIn: true, keep: true}
			if err != nil {
				result.isError = true
				result.text = err.Error()
				return result
			}
			result.text = ran.result.Text
			result.details = ran.result.Details
			result.untrusted = true
			return result
		})
	}()
	var exec *EnclaveContainerExec
	select {
	case exec = <-started:
	case <-ctx.Done():
		t.Fatal(ctx.Err())
	}
	if _, err := exec.Stdout.Write([]byte("launch")); err != nil {
		t.Fatal(err)
	}
	world.clock.Advance(30 * time.Second)
	var view harnessJobView
	select {
	case result := <-foreground:
		if err := json.Unmarshal(result.details, &view); err != nil || view.SoFar != "launch" || !result.untrusted {
			t.Fatalf("partial Bash output %+v, %v", result, err)
		}
	case <-ctx.Done():
		t.Fatal(ctx.Err())
	}
	log.until(t, HarnessEventJobStart)
	if _, err := exec.Stderr.Write([]byte("warning")); err != nil {
		t.Fatal(err)
	}
	world.clock.Advance(4 * time.Second)
	args := fmt.Sprintf(`{"id":%q}`, view.Job)
	read, err := harnessAgentToolCall(t, world, agent, HarnessToolJobRead, args)
	if err != nil || !strings.Contains(read.Text, `"so_far":"launch\nwarning"`) || read.Trust != HarnessToolUntrusted {
		t.Fatalf("job_read of live command %+v, %v", read, err)
	}
	if _, err := exec.Stdout.Write([]byte(" complete")); err != nil {
		t.Fatal(err)
	}
	world.clock.Advance(time.Second)
	events := log.until(t, HarnessEventJobUpdate)
	event := events[len(events)-1]
	var output, reason string
	var elapsed int64
	if !event.Decode("output", &output) || output != "launch complete\nwarning" || !event.Decode("elapsedMs", &elapsed) || elapsed != 35000 {
		t.Fatalf("Bash progress %+v", event)
	}
	if _, err := harnessAgentToolCall(t, world, agent, HarnessToolJobStop, args); err != nil {
		t.Fatal(err)
	}
	events = log.until(t, HarnessEventJobEnd)
	event = events[len(events)-1]
	_, processes := bash.container.started()
	if len(processes) != 1 || processes[0].killCount() != 1 || !event.Decode("output", &output) || output != "launch complete\nwarning" || !event.Decode("stopReason", &reason) || reason != "stopped" {
		t.Fatalf("Bash stop %+v", event)
	}
	agent.jobs.workers.Wait()
	if err := agent.WaitForIdle(ctx); err != nil {
		t.Fatal(err)
	}
}

// The first rendered request advertises the same background parameter
// that admission recognizes. A job waiter can never itself become a job.
func TestHarnessJobFirstRequest(t *testing.T) {
	tool := &harnessTestTool{name: "long_check", tier: HarnessToolTierRead,
		schema: []byte(`{"type":"object","additionalProperties":false}`)}
	world, agent := testHarnessJobWorld(t, tool, 1)
	if err := agent.Prompt(t.Context(), "Show available tools.", nil); err != nil {
		t.Fatal(err)
	}
	if err := agent.WaitForIdle(t.Context()); err != nil {
		t.Fatal(err)
	}
	requests := world.router.made()
	if len(requests) != 1 {
		t.Fatalf("requests %d", len(requests))
	}
	found, waiter := false, false
	for _, declared := range requests[0].Tools {
		switch declared.Name {
		case tool.name:
			found = strings.Contains(string(declared.Schema), `"background"`)
		case HarnessToolJobWait:
			waiter = !strings.Contains(string(declared.Schema), `"background"`)
		}
	}
	if !found || !waiter || strings.Contains(string(tool.Schema()), "background") {
		t.Fatalf("advertised background %v, waiter unchanged %v, native schema %s", found, waiter, tool.Schema())
	}
}

// A background write sends two different receipts. Only the later native
// result lets the new turn verify a claim about the file.
func TestHarnessJobWriteReceipt(t *testing.T) {
	world := newHarnessTestWorld(t, nil, map[string]*HarnessToolSpec{"write": harnessToolSpecs["write"]}, nil)
	agent := world.agent(t, nil).(*harnessAgent)
	log := harnessCollect(t, agent)
	world.router.script(harnessTextCall("Wrote answer.json (2 bytes)"))
	call := &HarnessPiToolCall{Id: "save", Name: "write", Arguments: json.RawMessage(`{"path":"answer.json","content":"{}","background":true}`)}
	launch := agent.runCall(t.Context(), agent.run, call)
	var job harnessJobView
	if launch.isError || json.Unmarshal(launch.details, &job) != nil || job.Job == "" || launch.writtenPath != "" || launch.executed != nil {
		t.Fatalf("expected a pending job, got %q", launch.text)
	}
	events := log.until(t, HarnessEventAgentSettled)
	if err := agent.WaitForIdle(t.Context()); err != nil {
		t.Fatal(err)
	}
	var status, detail string
	for _, event := range events {
		if event.Type == HarnessEventAgentEnd {
			event.Decode("check", &status)
			event.Decode("checkDetail", &detail)
		}
	}
	if status != "passed" || !strings.Contains(detail, "confirmed answer.json") || len(world.router.made()) != 1 {
		t.Fatalf("completed job check %q, %q", status, detail)
	}
}

// The only addition to these tools' original declarations is the optional
// boolean background flag. Keep each native property's bytes unchanged.
func testHarnessJobDeclaration(t *testing.T, schema []byte) []byte {
	t.Helper()
	var shape, properties map[string]json.RawMessage
	if json.Unmarshal(schema, &shape) != nil || json.Unmarshal(shape["properties"], &properties) != nil ||
		properties == nil || properties["background"] != nil {
		t.Fatal("expected native tool properties without a job flag")
	}
	properties["background"] = json.RawMessage(`{"type":"boolean"}`)
	var err error
	shape["properties"], err = json.Marshal(properties)
	if err != nil {
		t.Fatal(err)
	}
	want, err := json.Marshal(shape)
	if err != nil {
		t.Fatal(err)
	}
	return want
}

// The job samples progress on its Harness clock. Changing the cadence
// moves the first update without affecting the foreground timeout.
func TestHarnessJobProgressInterval(t *testing.T) {
	settings := DefaultHarnessSettings()
	if settings.JobProgressInterval != 5*time.Second {
		t.Fatalf("default progress interval %v", settings.JobProgressInterval)
	}
	settings.JobProgressInterval = 37 * time.Millisecond
	world := newHarnessTestWorld(t, nil, nil, &HarnessArgs{Settings: settings})
	agent := world.agent(t, nil).(*harnessAgent)
	job := &harnessJob{agent: agent, id: "job", slot: true, call: &HarnessPiToolCall{Id: "call", Name: "work"}}
	agent.jobs.stateLock.Lock()
	start := job.eventWithLock()
	agent.jobs.stateLock.Unlock()
	if start == nil || start.Type != HarnessEventJobStart {
		t.Fatalf("start event %+v", start)
	}
	defer func() {
		agent.jobs.stateLock.Lock()
		defer agent.jobs.stateLock.Unlock()
		if job.stopProgress != nil {
			job.stopProgress()
		}
	}()
	job.update("working")
	world.clock.Advance(settings.JobProgressInterval - time.Nanosecond)
	agent.jobs.stateLock.Lock()
	before := job.revision
	agent.jobs.stateLock.Unlock()
	world.clock.Advance(time.Nanosecond)
	agent.jobs.stateLock.Lock()
	after, output := job.revision, job.lastOutput
	agent.jobs.stateLock.Unlock()
	if before != 1 || after != 2 || output != "working" {
		t.Fatalf("job revisions %d and %d with output %q", before, after, output)
	}
}
