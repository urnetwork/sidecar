//go:build !ios_extension && !sidecar_http && !js && !ios && !android && !sdk_mobile_bind

// What a command is counted at, what a memory kill does to that figure, and
// how long a writer's copy holds its host's storage (§35.15, DUE-23).
package sidecar

import (
	"context"
	"encoding/json"
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/urnetwork/sidecar/protocol"
)

// Two commands share a measured peak only where they run the same work.
func TestHarnessHostsCommandKinds(t *testing.T) {
	for command, want := range map[string]string{
		"go test ./...": "bash go test",
		"cd app && CGO_ENABLED=0 go test -race .":     "bash go test",
		"set -e\nexport A=b\n/usr/bin/make -j4 check": "bash make",
		"make integration":                            "bash make integration",
		"npm run build:all":                           "bash npm build:all",
		"npm run":                                     "bash npm run",
		"python3 train.py":                            "bash python3",
		"cat notes":                                   "bash cat",
		"$(pick) test":                                "bash",
		`"my tool" build`:                             "bash",
		"cd app":                                      "bash",
		"":                                            "bash",
	} {
		args, err := json.Marshal(map[string]string{"command": command})
		if err != nil {
			t.Fatal(err)
		}
		if got := harnessCommandKind(args); got != want {
			t.Errorf("%q counts as %q, want %q", command, got, want)
		}
	}
	if got := harnessCommandKind([]byte(`{"command":7}`)); got != "bash" {
		t.Errorf("unread arguments count as %q", got)
	}
}

// A small measured command fits beside a large one. An unmeasured command
// starts with the largest command's peak on any host, and where that is more
// than this host could ever hold it is a reason to wait, not to refuse.
func TestHarnessHostsLikeWork(t *testing.T) {
	const gib = int64(1024 * 1024 * 1024)
	clock := newHarnessTestClock()
	small, large := testHarnessHostSample(clock, Id{1}), testHarnessHostSample(clock, Id{2})
	small.Available = 14 * gib
	large.Total, large.Available = 128*gib, 120*gib
	h := testHarnessHostPool(t, clock, &small, &large)
	fit := func(kind string) harnessHostFit {
		h.hosts.stateLock.Lock()
		defer h.hosts.stateLock.Unlock()
		work := testHarnessHostWork(small.SidecarId, kind)
		return h.hosts.fitWithLock(h.hosts.hosts[small.SidecarId], work, work.targets[0], clock.Now())
	}
	for kind, peak := range map[string]int64{"bash make integration": 10 * gib, "bash go vet": gib} {
		if err := h.hosts.measure(small.SidecarId, kind, peak, .2, false); err != nil {
			t.Fatal(err)
		}
	}
	if got := fit("bash go vet"); got.resource != "" || got.memory != harnessHostIncrease(gib, .15) {
		t.Fatalf("a small command %+v", got)
	}
	if got := fit("bash go test"); got.resource != "memory" || got.impossible || got.memory != harnessHostIncrease(10*gib, .15) {
		t.Fatalf("an unmeasured command %+v", got)
	}
	if got := fit("grep"); got.memory != 0 {
		t.Fatalf("a search took a command's peak %+v", got)
	}
	if err := h.hosts.measure(large.SidecarId, "bash cargo build", 90*gib, 1, false); err != nil {
		t.Fatal(err)
	}
	if got := fit("bash go test"); got.impossible || got.memory != harnessHostRoom(small.Total, small.Total, h.hosts.settings.MemoryMargin) {
		t.Fatalf("a guess refused the command %+v", got)
	}
	if got := fit("bash cargo build"); !got.impossible || !strings.Contains(got.resource, "memory") {
		t.Fatalf("a measured command that never fits %+v", got)
	}
	// an hour later both commands' history is gone, and the next one's pushes it out
	clock.Advance(h.hosts.settings.PeakHistory)
	if err := h.hosts.measure(small.SidecarId, "bash go test", gib, .2, false); err != nil {
		t.Fatal(err)
	}
	if n := len(h.hosts.hosts[small.SidecarId].history); n != 1 {
		t.Fatalf("%d kinds kept", n)
	}
}

// Two 20 GB copies fit in the 40 GB over a 100 GB volume's reserve. Once a
// sample shows a finished copy as used space, it is not taken off again.
func TestHarnessHostsCopyCountedOnce(t *testing.T) {
	const gib = int64(1024 * 1024 * 1024)
	clock := newHarnessTestClock()
	sample := testHarnessHostSample(clock, Id{1})
	h := testHarnessHostPool(t, clock, &sample)
	work := testHarnessHostWork(sample.SidecarId, "workspace copy")
	work.writer, work.bytes = true, 20*gib
	measured := func(free int64) {
		t.Helper()
		clock.Advance(time.Second)
		sample.At, sample.Volumes[0].Free = clock.Now(), free
		if _, err := h.hosts.refresh(t.Context(), h.hosts.sources[sample.SidecarId], false); err != nil {
			t.Fatal(err)
		}
	}
	room := func() string {
		h.hosts.stateLock.Lock()
		defer h.hosts.stateLock.Unlock()
		return h.hosts.fitWithLock(h.hosts.hosts[sample.SidecarId], work, work.targets[0], clock.Now()).resource
	}
	var copies []*harnessHostLease
	for _, free := range []int64{30 * gib, 10 * gib} {
		if wait := room(); wait != "" {
			t.Fatalf("copy %d waits for %s", len(copies)+1, wait)
		}
		lease, err := h.reserveHost(t.Context(), work)
		if err != nil {
			t.Fatal(err)
		}
		defer lease.close()
		lease.keepCopy(20 * gib)
		copies = append(copies, lease)
		measured(free)
	}
	if wait := room(); wait != "storage" {
		t.Fatalf("the third copy waits for %q", wait)
	}
	copies[0].close()
	if wait := room(); wait != "storage" {
		t.Fatalf("the third copy did not wait for the space itself: %q", wait)
	}
	measured(30 * gib)
	if wait := room(); wait != "" {
		t.Fatalf("the third copy waits for %s after the first was removed", wait)
	}
}

// A copy that outgrew its measure is counted at what it holds, and refused
// only where it breaks the volume's reserve: 40 GB are free above it here.
func TestHarnessHostsCopyOutgrowsMeasure(t *testing.T) {
	const gib = int64(1024 * 1024 * 1024)
	clock := newHarnessTestClock()
	sample := testHarnessHostSample(clock, Id{1})
	h := testHarnessHostPool(t, clock, &sample)
	work := testHarnessHostWork(sample.SidecarId, "workspace copy")
	work.writer, work.bytes = true, 10*gib
	for _, copied := range []struct {
		used int64
		kept bool
	}{{used: 15*gib + 1, kept: true}, {used: 25 * gib}, {used: 25*gib - 1, kept: true}} {
		lease, err := h.reserveHost(t.Context(), work)
		if err != nil {
			t.Fatal(err)
		}
		if kept := lease.keepCopy(copied.used); kept != copied.kept {
			t.Fatalf("a copy of %d bytes is kept: %t", copied.used, kept)
		}
		if copied.kept {
			defer lease.close()
		} else {
			lease.close()
		}
	}
}

// DUE-21. A first-pass command takes the core of the youngest later test
// shard, which starts over, and never that of a later command with effects.
func TestHarnessHostsLaterShardYields(t *testing.T) {
	clock := newHarnessTestClock()
	sample := testHarnessHostSample(clock, Id{1})
	sample.Physical, sample.Logical = 3, 3
	h := testHarnessHostPool(t, clock, &sample)
	if err := h.hosts.measure(sample.SidecarId, "bash make", 1024*1024, .1, false); err != nil {
		t.Fatal(err)
	}
	reserve := func(rank harnessHostRank, restartable bool) *harnessHostLease {
		t.Helper()
		work := testHarnessHostWork(sample.SidecarId, "bash make")
		work.shell, work.threads, work.rank, work.restartable = true, 1, rank, restartable
		lease, err := h.reserveHost(t.Context(), work)
		if err != nil {
			t.Fatal(err)
		}
		return lease
	}
	older, younger, deploy := reserve(harnessHostLater, true), reserve(harnessHostLater, true), reserve(harnessHostLater, false)
	defer older.close()
	defer deploy.close()
	stopped := context.AfterFunc(younger.ctx, younger.close)
	defer stopped()
	first := reserve(harnessHostFirst, false)
	defer first.close()
	if !younger.interrupted() || older.interrupted() || deploy.interrupted() {
		t.Fatalf("stopped the older %t, the younger %t, the command with effects %t", older.interrupted(), younger.interrupted(), deploy.interrupted())
	}
}

// DUE-22. Heavy work leaves a device on low battery for a host with room,
// before anyone measured it. Light work stays with what it reads.
func TestHarnessHostsHeavyLeavesBattery(t *testing.T) {
	clock := newHarnessTestClock()
	laptop, desktop := testHarnessHostSample(clock, Id{1}), testHarnessHostSample(clock, Id{2})
	laptop.OnBattery, laptop.Battery = true, .25
	h := testHarnessHostPool(t, clock, &laptop, &desktop)
	for _, heavy := range []bool{false, true} {
		work := testHarnessHostWork(laptop.SidecarId, "independent child")
		work.heavy = heavy
		work.targets = append(work.targets, harnessHostTarget{id: desktop.SidecarId, transfer: 100})
		lease, err := h.reserveHost(t.Context(), work)
		if err != nil {
			t.Fatal(err)
		}
		if moved := lease.host.sample.SidecarId == desktop.SidecarId; moved != heavy {
			t.Fatalf("heavy=%t moved=%t", heavy, moved)
		}
		lease.close()
	}
}

// DUE-22. At critical heat the turn the person waits on still reads, while
// its later work and its commands would wait for the device to cool.
func TestHarnessHostsCriticalStep(t *testing.T) {
	world, value := newHarnessWorkEventWorld(t, nil)
	agent := value.(*harnessAgent)
	sample := testHarnessHostSample(world.clock, Id{1})
	sample.Thermal = "critical"
	world.harness.hosts = testHarnessHostPool(t, world.clock, &sample).hosts
	call := &HarnessCall{agent: agent, toolName: "read", toolCallId: "read-1"}
	lease, err := call.toolLease(t.Context(), HarnessToolTierRead, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer lease.completed(false)
	if work := lease.request.work; !work.waiting || !work.bounded || !work.quick || work.rank != harnessHostFirst {
		t.Fatalf("the person's own step is %+v", work)
	}
	pool := world.harness.hosts
	other := lease.request.work
	other.waiting = false
	pool.stateLock.Lock()
	fit := pool.fitWithLock(lease.host, other, other.targets[0], world.clock.Now())
	pool.stateLock.Unlock()
	if fit.resource != "thermal" {
		t.Fatalf("work nobody waits on needs %q", fit.resource)
	}
	sample.Thermal = "nominal"
	if _, err := pool.refresh(t.Context(), pool.sources[sample.SidecarId], false); err != nil {
		t.Fatal(err)
	}
	call = &HarnessCall{agent: agent, toolName: "read", toolCallId: "read-2", job: &harnessJob{agent: agent, later: true}}
	later, err := call.toolLease(t.Context(), HarnessToolTierRead, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer later.completed(false)
	if work := later.request.work; work.waiting || work.rank != harnessHostLater {
		t.Fatalf("later work is %+v", work)
	}
	call = &HarnessCall{agent: agent, toolName: "git", toolCallId: "push-1", parkedInvocation: NewId(), job: &harnessJob{agent: agent, later: true}}
	approved, err := call.toolLease(t.Context(), HarnessToolTierWrite, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer approved.completed(false)
	if work := approved.request.work; !work.waiting || work.rank != harnessHostLater {
		t.Fatalf("later work that the person approved is %+v", work)
	}
	call = &HarnessCall{agent: agent, toolName: "read", toolCallId: "read-3", job: &harnessJob{agent: agent, background: true}}
	job, err := call.toolLease(t.Context(), HarnessToolTierRead, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer job.completed(false)
	if job.request.work.quick {
		t.Fatal("a background job counts as a quick call")
	}
}

// Writers with copies of their own stay fewer than three quarters of the
// host's cores and fewer than 24, and one always runs.
func TestHarnessHostsWriterCap(t *testing.T) {
	for cores, most := range map[int]int{1: 1, 4: 2, 8: 5, 9: 6, 16: 11, 32: 23, 64: 23} {
		clock := newHarnessTestClock()
		sample := testHarnessHostSample(clock, Id{1})
		sample.Physical, sample.Logical = cores, cores
		h := testHarnessHostPool(t, clock, &sample)
		work := testHarnessHostWork(sample.SidecarId, "workspace copy")
		work.writer = true
		writers := 0
		for range cores + 1 {
			h.hosts.stateLock.Lock()
			fit := h.hosts.fitWithLock(h.hosts.hosts[sample.SidecarId], work, work.targets[0], clock.Now())
			h.hosts.stateLock.Unlock()
			if fit.resource != "" {
				if fit.resource != "CPU for writer" {
					t.Fatalf("writer %d on %d cores waits for %s", writers+1, cores, fit.resource)
				}
				break
			}
			lease, err := h.reserveHost(t.Context(), work)
			if err != nil {
				t.Fatal(err)
			}
			defer lease.close()
			lease.keepCopy(0)
			writers++
		}
		if writers != most {
			t.Fatalf("%d writers on %d cores, want %d", writers, cores, most)
		}
	}
}

// An enclave whose commands share the tokens of its root.
type testHarnessHostRootContainer struct{ *testHarnessBashContainer }

// Refused: nothing here opens a real root.
func (self *testHarnessHostRootContainer) RootHandle() (*os.File, error) {
	return nil, errors.New("the test opens no root")
}

// DUE-21. A test run stopped to give its room back, between its admission and
// its first process, is queued again. It isn't taken for one whose enclave is
// gone, which would report a check as over that never ran.
func TestHarnessHostsStoppedBeforeItsProcess(t *testing.T) {
	world, value := newHarnessWorkEventWorld(t, nil)
	agent := value.(*harnessAgent)
	sample := testHarnessHostSample(world.clock, Id{1})
	var pool *HarnessHostPool
	stop := false
	source := HarnessHostSource{Local: true, SidecarId: sample.SidecarId, Enclave: true,
		Sample: func(context.Context) (*HarnessHostSample, error) { return &sample, nil },
		Allowed: func(ctx context.Context) bool {
			if stop {
				stop = false
				pool.pressure(sample.SidecarId, true)
				pool.pressure(sample.SidecarId, false)
			}
			return ctx.Err() == nil
		}}
	pool, err := NewHarnessHostPool(DefaultHarnessSettings().Hosts, world.clock, source)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := pool.refresh(t.Context(), source, false); err != nil {
		t.Fatal(err)
	}
	container := &testHarnessHostRootContainer{testHarnessBashContainer: newTestHarnessBashContainer()}
	world.harness.hosts, world.harness.container, agent.profile = pool, container, HarnessProfileEnclave
	call := NewHarnessCall(&HarnessCallArgs{Run: agent.run, Profile: HarnessProfileEnclave, ToolCallId: "check", ToolName: harnessToolBash})
	call.agent, call.tier = agent, HarnessToolTierWrite
	runs := 0
	tool := &harnessTestTool{name: harnessToolBash, tier: HarnessToolTierWrite, execute: func(ctx context.Context, _ string, _ []byte, _ func(*HarnessToolUpdate)) (*HarnessToolResult, error) {
		runs++
		if runs == 1 {
			stop = true
			_, release, err := call.buildEnvironment(ctx, container)
			release()
			return nil, err
		}
		return &HarnessToolResult{Text: `{"exit_code":0}`, Trust: HarnessToolUntrusted}, nil
	}}
	result, err := call.executeOnHost(t.Context(), tool, []byte(`{"command":"make test"}`), nil)
	if err != nil || runs != 2 || !strings.Contains(result.Text, `"exit_code":0`) {
		t.Fatalf("after it was stopped, %d runs, %+v, %v", runs, result, err)
	}
}

// DUE-21. The harness of an agents' enclave asks its sponsor's settings again before each command. A test run stopped to
// give its room back while it asks is queued again too, and isn't taken for one whose container is gone.
func TestHarnessHostsStoppedAsItsContainerIsAsked(t *testing.T) {
	world, value := newHarnessWorkEventWorld(t, nil)
	agent := value.(*harnessAgent)
	sample := testHarnessHostSample(world.clock, Id{1})
	pool := testHarnessHostPool(t, world.clock, &sample).hosts
	container := newTestHarnessBashContainer()
	container.onExec = func(*EnclaveContainerExec) error { return errors.New("the test starts no process") }
	world.harness.hosts, world.harness.container, agent.profile = pool, container, HarnessProfileEnclave
	asked := 0
	role := &enclaveHarnessRole{active: &enclaveHarnessService{ctx: t.Context(), container: container, mark: func() {}, check: func(context.Context) error {
		asked++
		if asked == 1 {
			pool.pressure(sample.SidecarId, true)
			pool.pressure(sample.SidecarId, false)
		}
		return nil
	}}}
	bash := &harnessBashTool{settings: DefaultHarnessSettings(), clock: world.clock, container: role}
	call := NewHarnessCall(&HarnessCallArgs{Run: agent.run, Profile: HarnessProfileEnclave, ToolCallId: "check", ToolName: harnessToolBash})
	call.agent, call.tier = agent, HarnessToolTierWrite
	runs := 0
	tool := &harnessTestTool{name: harnessToolBash, tier: HarnessToolTierWrite, execute: func(ctx context.Context, _ string, _ []byte, _ func(*HarnessToolUpdate)) (*HarnessToolResult, error) {
		runs++
		_, err := bash.executeCommand(ctx, []string{"make", "test"}, time.Minute)
		return nil, err
	}}
	_, err := call.executeOnHost(t.Context(), tool, []byte(`{"command":"make test"}`), nil)
	if runs != 2 || asked != 2 || err == nil || err.Error() != "the test starts no process" {
		t.Fatalf("after it was stopped, %d runs, %d of them asked, %v", runs, asked, err)
	}
}

// A command killed for memory runs again with its figure raised, and stops
// where the figure is more than any host has.
func TestHarnessHostsMemoryKillQueuesAgain(t *testing.T) {
	const gib = int64(1024 * 1024 * 1024)
	world, value := newHarnessWorkEventWorld(t, nil)
	agent := value.(*harnessAgent)
	sample := testHarnessHostSample(world.clock, Id{1})
	sample.Available = sample.Total
	pool := testHarnessHostPool(t, world.clock, &sample).hosts
	world.harness.hosts, world.harness.container, agent.profile = pool, newTestHarnessBashContainer(), HarnessProfileEnclave
	kills, runs := 1, 0
	call := NewHarnessCall(&HarnessCallArgs{Run: agent.run, Profile: HarnessProfileEnclave, ToolCallId: "build", ToolName: harnessToolBash})
	call.agent, call.tier = agent, HarnessToolTierWrite
	tool := &harnessTestTool{name: harnessToolBash, tier: HarnessToolTierWrite, execute: func(ctx context.Context, _ string, _ []byte, _ func(*HarnessToolUpdate)) (*HarnessToolResult, error) {
		runs++
		if runs <= kills {
			call.memoryKill.set(10 * gib)
			return &HarnessToolResult{Text: `{"exit_code":137}`, Trust: HarnessToolUntrusted}, nil
		}
		return &HarnessToolResult{Text: `{"exit_code":0}`, Trust: HarnessToolUntrusted}, nil
	}}
	run := func() (*HarnessToolResult, error) {
		return call.executeOnHost(t.Context(), tool, []byte(`{"command":"make integration"}`), nil)
	}
	figure := func() int64 {
		pool.stateLock.Lock()
		defer pool.stateLock.Unlock()
		memory, _ := pool.demandWithLock(pool.hosts[sample.SidecarId], "bash make integration", world.clock.Now())
		return memory
	}
	result, err := run()
	if err != nil || runs != 2 || !strings.Contains(result.Text, `"exit_code":0`) {
		t.Fatalf("after one kill: %d runs, %+v, %v", runs, result, err)
	}
	if want := harnessHostIncrease(harnessHostIncrease(10*gib, .15), .20); figure() != want {
		t.Fatalf("the killed command counts %d, want %d", figure(), want)
	}
	kills, runs = 100, 0
	before := figure()
	if _, err := run(); err == nil || !strings.Contains(err.Error(), "no host fits the required memory") {
		t.Fatalf("after %d kills: %v", runs, err)
	}
	tries := 0
	for figure := before; figure <= harnessHostRoom(sample.Total, sample.Total, pool.settings.MemoryMargin); tries++ {
		figure = harnessHostIncrease(figure, pool.settings.OomMargin)
	}
	if runs != tries {
		t.Fatalf("the command ran %d times, want %d", runs, tries)
	}
	if len(pool.hosts[sample.SidecarId].active) != 0 {
		t.Fatal("a killed command kept its room")
	}
	// a small figure grows by at least 100 MiB
	history := &harnessHostHistory{}
	history.raise(50*1024*1024, world.clock.Now(), pool.settings)
	if history.raised != 150*1024*1024 {
		t.Fatalf("a small figure rose to %d", history.raised)
	}
}

// bash reports a kill only for a command that ended by it, never for one
// that passed or that its own limit stopped.
func TestHarnessBashReportsMemoryKill(t *testing.T) {
	for _, test := range []struct {
		code   int
		killed bool
		want   bool
	}{{code: 137, killed: true, want: true}, {code: 2, killed: true, want: true}, {code: 137}, {code: 0, killed: true}} {
		world := newTestHarnessBashWorld(t, nil, nil)
		world.container.memoryKilled = test.killed
		world.container.began = make(chan *testHarnessBashProcess, 1)
		call := NewHarnessCall(&HarnessCallArgs{Run: world.run, Profile: HarnessProfileEnclave, ToolCallId: "build", ToolName: harnessToolBash})
		settled := make(chan error, 1)
		go func() {
			_, err := harnessRunToolCall(t.Context(), call, world.spec, world.tool, []byte(`{"command":"make"}`), nil)
			settled <- err
		}()
		select {
		case process := <-world.container.began:
			process.exit(test.code)
		case err := <-settled:
			t.Fatalf("no command started: %v", err)
		}
		if err := <-settled; err != nil {
			t.Fatal(err)
		}
		if peak, killed := call.memoryKill.take(); killed != test.want || killed && peak != testHarnessBashPeak {
			t.Fatalf("exit %d with a kill %t reported %t at %d", test.code, test.killed, killed, peak)
		}
	}
}

// The leaf's own counters say whether memory ended the command.
func TestEnclaveContainerMemoryKill(t *testing.T) {
	for _, test := range []struct {
		events, peak string
		want         int64
		killed       bool
	}{
		{events: "low 0\nhigh 0\nmax 12\noom 1\noom_kill 1\noom_group_kill 0\n", peak: "4096\n", want: 4096, killed: true},
		{events: "low 0\nhigh 0\nmax 12\noom 1\noom_kill 2\n", killed: true},
		{events: "low 0\nhigh 0\nmax 12\noom 1\noom_kill 0\noom_group_kill 0\n", peak: "4096\n"},
		{},
	} {
		leaf := t.TempDir()
		for name, text := range map[string]string{"memory.events": test.events, "memory.peak": test.peak} {
			if text == "" {
				continue
			}
			if err := os.WriteFile(filepath.Join(leaf, name), []byte(text), 0o600); err != nil {
				t.Fatal(err)
			}
		}
		if peak, killed := enclaveContainerMemoryKill(leaf); peak != test.want || killed != test.killed {
			t.Fatalf("%q reads %d, %t", test.events, peak, killed)
		}
	}
}

// A settled writer's copy goes once every branch it pushed is merged. Work
// that is not pushed, not merged or still running keeps it.
func TestHarnessWriterMergedCopyRemoved(t *testing.T) {
	world := newHarnessLaunchTestWorld(t, newHarnessScriptedRouter(t), nil)
	parent := world.agent(t, &HarnessAgentSpec{Name: "lead"}).(*harnessAgent)
	launched, err := world.harness.Launch(t.Context(), parent.Id(), &HarnessLaunchSpec{Name: "writer", Model: harnessTestModel})
	if err != nil {
		t.Fatal(err)
	}
	child := launched.(*harnessAgent)
	branch := harnessChildBranch{directory: "repo", name: harnessChildBranchName(parent.run.Id(), child.run.Id()), remote: "ur://network/repo"}
	other := harnessChildBranch{directory: "docs", name: branch.name, remote: "ur://network/docs"}
	child.branches = []harnessChildBranch{branch, other}
	present := func() bool {
		_, err := os.Stat(child.workspace.hostPath)
		if err != nil && !errors.Is(err, fs.ErrNotExist) {
			t.Fatal(err)
		}
		return err == nil && !child.isClosed()
	}
	pushed := []harnessChildReport{{Directory: "repo", Status: "pushed"}, {Directory: "docs", Status: "pushed"}}
	for _, keep := range []struct {
		why     string
		merged  harnessChildBranch
		reports []harnessChildReport
		tips    map[harnessChildBranch]string
		running bool
	}{
		{why: "another child's branch was merged", merged: harnessChildBranch{directory: "repo", name: "ur/other"}, reports: pushed},
		{why: "its other branch is not merged", merged: branch, reports: pushed, tips: map[harnessChildBranch]string{other: "tip"}},
		{why: "its other push failed", merged: branch, reports: []harnessChildReport{pushed[0], {Directory: "docs", Status: "push failed"}}},
		{why: "its last turn did not end", merged: branch},
		{why: "it is working", merged: branch, reports: pushed, running: true},
	} {
		parent.childTips = keep.tips
		child.stateLock.Lock()
		child.lastBranches, child.running = keep.reports, keep.running
		child.stateLock.Unlock()
		parent.closeMergedChildren([]harnessChildBranch{keep.merged})
		if !present() {
			t.Fatalf("the copy went although %s", keep.why)
		}
	}
	child.stateLock.Lock()
	child.running = false
	child.stateLock.Unlock()
	// the writer rests, and an agent it launched still works in its run
	launched, err = world.harness.Launch(t.Context(), child.Id(), &HarnessLaunchSpec{Name: "helper", Model: harnessTestModel})
	if err != nil {
		t.Fatal(err)
	}
	helper := launched.(*harnessAgent)
	helper.stateLock.Lock()
	helper.running = true
	helper.stateLock.Unlock()
	parent.closeMergedChildren([]harnessChildBranch{branch})
	if !present() {
		t.Fatal("the copy went although the writer's own child is working")
	}
	helper.stateLock.Lock()
	helper.running = false
	helper.stateLock.Unlock()
	helper.Close()
	parent.closeMergedChildren([]harnessChildBranch{branch})
	if present() {
		t.Fatal("the merged copy still holds its storage")
	}
}

// The end of a run gives back every pushed writer's copy, merged or not. One
// with work that only its own disk holds stays.
func TestHarnessWriterCopyRunEnd(t *testing.T) {
	world := newHarnessLaunchTestWorld(t, newHarnessScriptedRouter(t), nil)
	parent := world.agent(t, &HarnessAgentSpec{Name: "lead"}).(*harnessAgent)
	writer := func(name, status string) *harnessAgent {
		t.Helper()
		launched, err := world.harness.Launch(t.Context(), parent.Id(), &HarnessLaunchSpec{Name: name, Model: harnessTestModel})
		if err != nil {
			t.Fatal(err)
		}
		child := launched.(*harnessAgent)
		child.branches = []harnessChildBranch{{directory: "repo", name: harnessChildBranchName(parent.run.Id(), child.run.Id()), remote: "ur://network/repo"}}
		child.stateLock.Lock()
		defer child.stateLock.Unlock()
		child.running = false
		child.lastBranches = []harnessChildReport{{Directory: "repo", Status: status}}
		return child
	}
	pushed, failed := writer("pushed", "pushed"), writer("failed", "push failed")
	defer failed.Close()
	parent.Close()
	if _, err := os.Stat(pushed.workspace.hostPath); !pushed.isClosed() || !errors.Is(err, fs.ErrNotExist) {
		t.Fatalf("a pushed writer's copy outlived its run: %v", err)
	}
	if _, err := os.Stat(failed.workspace.hostPath); failed.isClosed() || err != nil {
		t.Fatalf("work that was never pushed went with its run: %v", err)
	}
}

// Stands in for EVS, which takes every branch as a writer's turn ends.
type testHarnessPushedWriters struct{}

// Nothing happens as a turn starts.
func (self testHarnessPushedWriters) TurnStart(agent HarnessAgent) {}

// Nothing happens as a turn ends.
func (self testHarnessPushedWriters) TurnEnd(agent HarnessAgent) {}

// Nothing is told of a slow call.
func (self testHarnessPushedWriters) ToolCallSlow(agent HarnessAgent, toolCallId string, toolName string) {
}

// Takes every branch the turn left, as EVS does.
func (self testHarnessPushedWriters) runSettled(agent HarnessAgent) {
	writer := agent.(*harnessAgent)
	writer.stateLock.Lock()
	defer writer.stateLock.Unlock()
	writer.lastBranches = nil
	for _, branch := range writer.branches {
		writer.lastBranches = append(writer.lastBranches, harnessChildReport{Directory: branch.directory, Branch: branch.name, Status: "pushed"})
	}
}

// A writer that ended its turn on a call or a question of the person's is
// still at work (Q-PAR-8). Merging its branch, or closing its parent's run,
// closed it all the same: the parked call was dropped, and an approval that
// came later ran nothing. The answer reaches it now, and its copy goes once
// that has been worked off.
func TestHarnessWriterCopyWaitsForPerson(t *testing.T) {
	for _, asks := range []bool{false, true} {
		approval := newHarnessApprovalWorld(t, nil)
		request := approval.request(t)
		held := harnessTestSpec(&harnessTestOutwardTool{harnessTestTool: &harnessTestTool{name: "held", tier: HarnessToolTierOutward,
			outward: func(*HarnessCall, []byte) (*HarnessAuthorizeRequest, error) { return request, nil }}}, false, HarnessProfileLocal)
		specs := testHarnessAskTools()
		specs[held.Name] = held
		settings := DefaultHarnessSettings()
		settings.PushChildAnswers = false
		world := newHarnessTestWorld(t, nil, specs, &HarnessArgs{Settings: settings, Gate: approval.gate, Approvals: approval.approvals,
			TurnHooks: map[string]HarnessTurnHook{"pushed": testHarnessPushedWriters{}}})
		approval.gate.runs = world.runs
		parent := world.agent(t, &HarnessAgentSpec{Name: "lead"}).(*harnessAgent)
		launched, err := world.harness.Launch(t.Context(), parent.Id(), &HarnessLaunchSpec{Name: "writer", Model: harnessTestModel})
		if err != nil {
			t.Fatal(err)
		}
		child := launched.(*harnessAgent)
		branch := harnessChildBranch{directory: "repo", name: harnessChildBranchName(parent.run.Id(), child.run.Id()), remote: "ur://network/repo"}
		child.branches = []harnessChildBranch{branch}
		log := harnessCollect(t, child)
		call, waits := [3]string{"send", held.Name, "{}"}, HarnessEventCallParked
		if asks {
			call, waits = [3]string{"ask", HarnessToolAskPerson, testHarnessAskArguments}, HarnessEventQuestion
			t.Cleanup(world.harness.UiBroker().AttachPerson(child.run.Id()))
		}
		world.router.script(harnessToolsCall(call), harnessTextCall("waiting"), harnessTextCall("complete"))
		harnessPromptIdle(t, child, "write the page and send it")
		started := log.until(t, waits)
		log.until(t, HarnessEventAgentSettled)
		if err := child.WaitForIdle(t.Context()); err != nil {
			t.Fatal(err)
		}
		gone := make(chan struct{}, 8)
		child.followWork(func() {
			// a closed agent leaves the Harness once its copy is removed
			if _, open := world.harness.agentOf(child.Id()); !open {
				gone <- struct{}{}
			}
		})
		if asks {
			parent.Close()
		} else {
			parent.closeMergedChildren([]harnessChildBranch{branch})
		}
		if _, err := os.Stat(child.workspace.hostPath); child.isClosed() || err != nil {
			t.Fatalf("a writer that waits for the person was closed, asks %t: %v", asks, err)
		}
		if asks {
			question := started[len(started)-1].Question()
			if err := world.harness.AnswerQuestion(child.Id(), child.run.Id(), &HarnessQuestionResponse{Id: question.Id,
				Answers: []HarnessQuestionAnswer{{Question: 0, Choices: []int{1}}}}); err != nil {
				t.Fatal(err)
			}
		} else {
			approval.approvals.decide(approval.gate.approvalId, protocol.ApprovalChannel_APPROVAL_CHANNEL_DEVICE, ApprovalStatusApproved)
			resumed := log.until(t, HarnessEventCallResumed)
			if parked := resumed[len(resumed)-1].ParkedCall(); parked == nil || parked.Outcome != HarnessParkedRan || approval.effect.count() != 1 {
				t.Fatalf("the approved call came to %+v, with %d effects", parked, approval.effect.count())
			}
		}
		select {
		case <-gone:
		case <-time.After(testScaled(60 * time.Second)):
			t.Fatalf("the copy of a writer with nothing left stayed, asks %t", asks)
		}
		if _, err := os.Stat(child.workspace.hostPath); !errors.Is(err, fs.ErrNotExist) {
			t.Fatalf("the copy still holds its storage, asks %t: %v", asks, err)
		}
		if calls := len(world.router.made()); calls != 3 {
			t.Fatalf("the answer did not reach the writer: %d calls, asks %t", calls, asks)
		}
	}
}
