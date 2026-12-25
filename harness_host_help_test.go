//go:build !ios_extension && !sidecar_http && !js && !ios && !android && !sdk_mobile_bind

package sidecar

// Helping work on another host, and its bounds (harness_host_help.go).

import (
	"context"
	"os"
	"path/filepath"
	"testing"
)

// An agent that searches files, on a device its person uses.
func newTestHelpWorld(t *testing.T) (*harnessTestWorld, *harnessAgent, *HarnessHostPool, *HarnessHostSample) {
	t.Helper()
	world := newHarnessTestWorld(t, nil, map[string]*HarnessToolSpec{"read": harnessToolSpecs["read"]}, nil)
	agent := world.agent(t, &HarnessAgentSpec{Name: "searcher"}).(*harnessAgent)
	sample := testHarnessHostSample(world.clock, Id{1})
	source := HarnessHostSource{SidecarId: sample.SidecarId, Local: true, Allowed: func(ctx context.Context) bool { return ctx.Err() == nil },
		Sample: func(context.Context) (*HarnessHostSample, error) {
			fresh := sample.clone()
			fresh.At = world.clock.Now()
			return &fresh, nil
		}}
	pool, err := NewHarnessHostPool(world.harness.settings.Hosts, world.clock, source)
	if err != nil {
		t.Fatal(err)
	}
	world.harness.hosts = pool
	if _, err := pool.refresh(t.Context(), source, false); err != nil {
		t.Fatal(err)
	}
	return world, agent, pool, &sample
}

// Writes text to each of the workspace's files.
func testHelpFiles(t *testing.T, agent *harnessAgent, text string, names ...string) {
	t.Helper()
	for _, name := range names {
		path := filepath.Join(agent.workspace.HostPath(), name)
		if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, []byte(text), 0o600); err != nil {
			t.Fatal(err)
		}
	}
}

// DUE-22. A helper reads the workspace's own files once, in parts no larger
// than its settings, and neither git's folders nor what a link leads to.
func TestHarnessHostsReadAheadStaysInItsBounds(t *testing.T) {
	_, agent, pool, _ := newTestHelpWorld(t)
	const text = "0123456789"
	testHelpFiles(t, agent, text, "a.txt", "b/c.txt", "b/d.txt", ".git/objects/pack")
	outside := filepath.Join(t.TempDir(), "outside.txt")
	if err := os.WriteFile(outside, []byte(text), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(outside, filepath.Join(agent.workspace.HostPath(), "link.txt")); err != nil {
		t.Fatal(err)
	}
	always := func() bool { return true }
	settings := pool.settings
	settings.PrefetchBytes, settings.PrefetchEntries = 15, 5
	// the workspace, git's folder in vain, a.txt, the folder b and part of its first file
	if got := agent.readAhead.read(agent.workspace, settings, always); got != 15 {
		t.Fatalf("the first helper read %d bytes, want 15", got)
	}
	if got := agent.readAhead.read(agent.workspace, settings, func() bool { return false }); got != 0 || agent.readAhead.over() {
		t.Fatalf("a helper that was stopped read %d bytes", got)
	}
	if got := agent.readAhead.read(agent.workspace, settings, always); got != 10 {
		t.Fatalf("the second helper read %d bytes, want 10", got)
	}
	if !agent.readAhead.over() {
		t.Fatalf("still to read: %+v", agent.readAhead.pending)
	}
	if got := agent.readAhead.read(agent.workspace, settings, always); got != 0 {
		t.Fatalf("a helper read the workspace again, %d bytes", got)
	}
}

// DUE-22. Helping work runs on the person's device beside its other work,
// and stops there at serious heat, under pressure and without room.
func TestHarnessHostsHelpOnAPersonsDevice(t *testing.T) {
	_, agent, pool, sample := newTestHelpWorld(t)
	testHelpFiles(t, agent, "0123456789", "a.txt")
	source := pool.sources[sample.SidecarId]
	refresh := func() {
		t.Helper()
		if _, err := pool.refresh(t.Context(), source, false); err != nil {
			t.Fatal(err)
		}
	}
	idle := *sample
	for _, change := range []func(){
		func() { sample.Thermal = "serious" },
		func() { sample.Load = pool.settings.CpuTarget },
		func() { sample.OnBattery, sample.Battery, sample.Load = true, .25, pool.settings.LowerTarget },
		func() { sample.Pressure = true },
	} {
		*sample = idle
		change()
		refresh()
		if got := agent.help(t.Context()); got != 0 || agent.readAhead.started || len(pool.queue) != 0 {
			t.Fatalf("a helper read %d bytes on %+v", got, sample)
		}
	}
	*sample = idle
	refresh()
	if !agent.helps(t.Context()) || agent.help(t.Context()) != 10 || len(pool.hosts[sample.SidecarId].active) != 0 {
		t.Fatal("no helper ran where there is room")
	}
	if agent.helps(t.Context()) {
		t.Fatal("a helper has more to do in a workspace it read")
	}
}

// DUE-22. An enclave, a phone and an agent that reads no files get no
// helper, nor does a run past its deadline.
func TestHarnessHostsHelpOnlyWhereItCounts(t *testing.T) {
	world, agent, pool, sample := newTestHelpWorld(t)
	set := func(enclave, phone bool) {
		source := pool.sources[sample.SidecarId]
		source.Enclave, source.Phone = enclave, phone
		pool.sources[sample.SidecarId] = source
		pool.hosts[sample.SidecarId].source = source
	}
	helps := []bool{}
	for _, change := range []struct{ enclave, phone bool }{{}, {enclave: true}, {phone: true}} {
		set(change.enclave, change.phone)
		helps = append(helps, agent.helps(t.Context()))
	}
	set(false, false)
	held := agent.toolSet
	agent.toolSet = &harnessToolSet{}
	helps = append(helps, agent.helps(t.Context()))
	agent.toolSet = held
	now := world.clock.Now()
	agent.deadline.current = HarnessDeadline{Requested: now, Due: now, FinalizeAt: now, WrapAt: now}
	helps = append(helps, agent.helps(t.Context()))
	if !helps[0] || helps[1] || helps[2] || helps[3] || helps[4] {
		t.Fatalf("helpers on a device, an enclave, a phone, without tools and past the deadline: %v", helps)
	}
}

// Runs a helper in a world of its own at the test's priority, so its code is
// in memory. The first helper of a process otherwise reads that code from
// the disk at the lowest I/O priority, behind whatever else reads there: on
// a loaded device it took longer than a test waits, and no later one did.
func loadTestHelper(t *testing.T) {
	t.Helper()
	_, agent, _, _ := newTestHelpWorld(t)
	testHelpFiles(t, agent, "0123456789", "a.txt")
	if got := agent.help(t.Context()); got != 10 {
		t.Fatalf("a helper at the test's priority read %d bytes, want 10", got)
	}
	harnessPriorityWorker(harnessUtility, func() {})
}

// DUE-22. The helper runs while the model answers, and is gone before the
// turn goes on.
func TestHarnessHostsHelpWhileTheModelAnswers(t *testing.T) {
	loadTestHelper(t)
	world, agent, pool, sample := newTestHelpWorld(t)
	testHelpFiles(t, agent, "0123456789", "a.txt")
	release := make(chan struct{})
	world.router.script(&harnessScriptedCall{events: harnessTextCall("The note is short.").events, release: release})
	if err := agent.Prompt(t.Context(), "Read the note.", nil); err != nil {
		t.Fatal(err)
	}
	awaitTestState(t, "no helper read the workspace", agent.readAhead.over)
	close(release)
	if err := agent.WaitForIdle(t.Context()); err != nil {
		t.Fatal(err)
	}
	pool.stateLock.Lock()
	defer pool.stateLock.Unlock()
	if len(pool.hosts[sample.SidecarId].active) != 0 || agent.run.Tainted() {
		t.Fatal("the helper left something behind")
	}
}
