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
	const gib = int64(1) << 30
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
	const gib = int64(1) << 30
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

// A command killed for memory runs again with its figure raised, and stops
// where the figure is more than any host has.
func TestHarnessHostsMemoryKillQueuesAgain(t *testing.T) {
	const gib = int64(1) << 30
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
	history.raise(50<<20, world.clock.Now(), pool.settings)
	if history.raised != 150<<20 {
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
	parent.closeMergedChildren([]harnessChildBranch{branch})
	if present() {
		t.Fatal("the merged copy still holds its storage")
	}
}
