//go:build !ios_extension && !sidecar_http

// The clock and every host measurement are scripted. No test opens a
// process, invites another host or reads the surrounding machine's load.
package sidecar

import (
	"context"
	"encoding/json"
	"errors"
	"slices"
	"strings"
	"testing"
	"time"
)

// A desktop with two threads per core and one workspace volume.
func testHarnessHostSample(clock Clock, id Id) HarnessHostSample {
	return HarnessHostSample{
		SidecarId: id, At: clock.Now(), Physical: 16, Logical: 32, Model: "desktop", Load: .25,
		Total: 32 << 30, Available: 20 << 30, Volumes: []HarnessHostVolume{{Name: "workspace", Total: 100 << 30, Free: 50 << 30, BytesPerSecond: 1 << 30}},
		Battery: 1, Thermal: "nominal", Foreground: true,
	}
}

// Install authorized samples, keeping source and scheduler copies separate.
func testHarnessHostPool(t *testing.T, clock Clock, samples ...*HarnessHostSample) *Harness {
	t.Helper()
	settings := DefaultHarnessSettings()
	var sources []HarnessHostSource
	for i, sample := range samples {
		source := HarnessHostSource{Local: i == 0, SidecarId: sample.SidecarId, Enclave: true,
			Allowed: func(context.Context) bool { return true }, Sample: func(context.Context) (*HarnessHostSample, error) { return sample, nil }}
		sources = append(sources, source)
	}
	pool, err := NewHarnessHostPool(settings.Hosts, clock, sources...)
	if err != nil {
		t.Fatal(err)
	}
	for _, source := range sources {
		if _, err := pool.refresh(t.Context(), source, false); err != nil {
			t.Fatal(err)
		}
	}
	return &Harness{settings: settings, clock: clock, hosts: pool}
}

// DUE-22. A run's reporter and a step that looks for a host read the same
// host at once. The read the other one overtook goes on with the newer sample
// and does not lose the host.
func TestHarnessHostsOvertakenRead(t *testing.T) {
	clock := newHarnessTestClock()
	id := Id{1}
	first := testHarnessHostSample(clock, id)
	pool := testHarnessHostPool(t, clock, &first).hosts
	for _, lost := range []bool{false, true} {
		var newer HarnessHostSample
		later := pool.sources[id]
		later.Sample = func(context.Context) (*HarnessHostSample, error) { return &newer, nil }
		overtaken := pool.sources[id]
		overtaken.Sample = func(ctx context.Context) (*HarnessHostSample, error) {
			clock.Advance(time.Second)
			older := testHarnessHostSample(clock, id)
			clock.Advance(time.Second)
			newer = testHarnessHostSample(clock, id)
			newer.Load = .5
			if _, err := pool.refresh(ctx, later, false); err != nil {
				t.Fatal(err)
			}
			if lost {
				gone := pool.sources[id]
				gone.Sample = func(context.Context) (*HarnessHostSample, error) { return nil, errors.New("no answer") }
				if _, err := pool.refresh(ctx, gone, false); err == nil {
					t.Fatal("a host that gave no answer was read")
				}
			}
			return &older, nil
		}
		sample, err := pool.refresh(t.Context(), overtaken, false)
		if host := pool.hosts[id]; host.reachable == lost || !host.sample.At.Equal(newer.At) {
			t.Fatalf("lost %t left the host reachable %t with the sample of %s, want %s", lost, host.reachable, host.sample.At, newer.At)
		}
		if lost {
			if err == nil {
				t.Fatalf("an old answer brought back a lost host: %+v", sample)
			}
			continue
		}
		if err != nil || !sample.At.Equal(newer.At) || sample.Load != newer.Load {
			t.Fatalf("the overtaken read answered %+v, %v", sample, err)
		}
	}
}

// DUE-20. Many rounds of shards leave a host's simulated time as short to
// search as one, so an agent's largest plan costs its device little.
func TestHarnessHostsPlanManyRounds(t *testing.T) {
	host := newHarnessScheduleHost(harnessForecastHost{cores: 1, commands: true})
	item := &harnessScheduleStep{commands: true, step: AgentWorkStep{Id: "tests", Estimate: 1, Width: DefaultAgentWorkSettings().StepWidth, Shards: true}}
	if end := harnessSchedulePlace([]*harnessScheduleHost{host}, item, 0); end != item.step.Width || len(host.line) != 2 {
		t.Fatalf("%d rounds on one core ended at %d with %d times kept", item.step.Width, end, len(host.line))
	}
}

// Admission waits are observed by advancing the actual wait helper's
// timer. A fixture guard is not a substitute for acquiring a slot.
func testHarnessHostWork(id Id, kind string) harnessHostWork {
	return harnessHostWork{kind: kind, targets: []harnessHostTarget{{id: id}}, on: HarnessWait{Holds: HarnessWaitHoldsCall, AgentId: Id{10}, RunId: Id{11}, CallId: "call"}}
}

// DUE-23. Wait for memory while a smaller request passes, then release
// the waiter and prove that no host can take a still larger job.
func TestHarnessHostsHeadroomAndAdmission(t *testing.T) {
	clock := newHarnessTestClock()
	id := Id{1}
	sample := testHarnessHostSample(clock, id)
	sample.Available = 14 << 30
	h := testHarnessHostPool(t, clock, &sample)
	for kind, size := range map[string]int64{"large": 10 << 30, "small": 1 << 30, "impossible": 32 << 30} {
		if err := h.hosts.measure(id, kind, size, .2, false); err != nil {
			t.Fatal(err)
		}
	}
	large := testHarnessHostWork(id, "large")
	large.on.Deadline = clock.Now().Add(time.Hour)
	result := make(chan *harnessHostLease, 1)
	go func() { lease, _ := h.reserveHost(t.Context(), large); result <- lease }()
	if err := clock.AwaitTimers(t.Context(), 1); err != nil {
		t.Fatal(err)
	}
	small, err := h.reserveHost(t.Context(), testHarnessHostWork(id, "small"))
	if err != nil {
		t.Fatal(err)
	}
	small.close()
	if _, err := h.reserveHost(t.Context(), testHarnessHostWork(id, "impossible")); err == nil || !strings.Contains(err.Error(), "memory") {
		t.Fatalf("missing impossible admission: %v", err)
	}
	select {
	case <-result:
		t.Fatal("room promised below 10% reserve")
	default:
	}
	sample.Available = 20 << 30
	if _, err := h.hosts.refresh(t.Context(), h.hosts.sources[id], false); err != nil {
		t.Fatal(err)
	}
	lease := <-result
	if lease == nil || lease.memory != harnessHostIncrease(10<<30, .15) {
		t.Fatalf("room available: %+v", lease)
	}
	lease.close()
	if err := h.hosts.measure(id, "large", 0, 0, true); err != nil {
		t.Fatal(err)
	}
	peak, _ := h.hosts.hosts[id].history["large"].demand(clock.Now(), h.hosts.settings)
	if peak != harnessHostIncrease(lease.memory, .20) {
		t.Fatalf("memory kill did not raise demand: %d", peak)
	}
	clock.Advance(time.Hour)
	peak, _ = h.hosts.hosts[id].history["large"].demand(clock.Now(), h.hosts.settings)
	if peak != 0 {
		t.Fatal("peak outlived history")
	}
}

// D-DUE-21. Each class of host takes work up to the target measured for it.
// A person's other device may be a phone, so the lower of the two holds there.
func TestHarnessHostsClassTarget(t *testing.T) {
	clock := newHarnessTestClock()
	fits := func(targets map[HarnessHostClass]float64) map[string]string {
		t.Helper()
		settings := DefaultHarnessSettings().Hosts
		settings.ClassCpuTargets = targets
		names := map[Id]string{{1}: "desktop", {2}: "other device", {3}: "enclave"}
		sources := []HarnessHostSource{}
		for id := range names {
			sample := testHarnessHostSample(clock, id)
			sample.Load = .70
			sources = append(sources, HarnessHostSource{SidecarId: id, Local: id == Id{1}, Phone: id == Id{2}, Enclave: id == Id{3},
				Allowed: func(context.Context) bool { return true }, Sample: func(context.Context) (*HarnessHostSample, error) { return &sample, nil }})
		}
		pool, err := NewHarnessHostPool(settings, clock, sources...)
		if err != nil {
			t.Fatal(err)
		}
		held := map[string]string{}
		for _, source := range sources {
			if _, err := pool.refresh(t.Context(), source, false); err != nil {
				t.Fatal(err)
			}
			if err := pool.measure(source.SidecarId, "job", 1024*1024, .2, false); err != nil {
				t.Fatal(err)
			}
			work := testHarnessHostWork(source.SidecarId, "job")
			held[names[source.SidecarId]] = pool.fitWithLock(pool.hosts[source.SidecarId], work, work.targets[0], clock.Now()).resource
		}
		return held
	}
	for _, test := range []struct {
		targets map[HarnessHostClass]float64
		held    []string
	}{
		{targets: nil, held: nil},
		{targets: map[HarnessHostClass]float64{HarnessHostEnclave: .50}, held: []string{"enclave"}},
		{targets: map[HarnessHostClass]float64{HarnessHostPhone: .60}, held: []string{"other device"}},
		{targets: map[HarnessHostClass]float64{HarnessHostDesktop: .60, HarnessHostPhone: .90, HarnessHostEnclave: 1}, held: []string{"desktop", "other device"}},
	} {
		for name, resource := range fits(test.targets) {
			want := ""
			if slices.Contains(test.held, name) {
				want = "CPU"
			}
			if resource != want {
				t.Errorf("at %v the %s holds work for %q, want %q", test.targets, name, resource, want)
			}
		}
	}
	for _, targets := range []map[HarnessHostClass]float64{{HarnessHostDesktop: 0}, {HarnessHostPhone: 1.01}, {"watch": .5}} {
		settings := DefaultHarnessSettings().Hosts
		settings.ClassCpuTargets = targets
		if _, err := NewHarnessHostPool(settings, clock); err == nil {
			t.Errorf("took the targets %v", targets)
		}
	}
}

// DUE-23. A copy keeps its storage until the lease is released. Unknown
// jobs run alone and inherit only measured peaks from another host.
func TestHarnessHostsWriterCopiesAndUnknownDemand(t *testing.T) {
	clock := newHarnessTestClock()
	a, b := testHarnessHostSample(clock, Id{1}), testHarnessHostSample(clock, Id{2})
	// Three writers fit the measured rate. Only two copies fit the free space after reserve.
	const gib = 1024 * 1024 * 1024
	a.Volumes[0].BytesPerSecond = 12 * gib
	h := testHarnessHostPool(t, clock, &a, &b)
	if err := h.hosts.measure(b.SidecarId, "writer", gib, .1, false); err != nil {
		t.Fatal(err)
	}
	work := testHarnessHostWork(a.SidecarId, "writer")
	work.writer, work.bytes = true, 20*gib
	capacity := a.Volumes[0].BytesPerSecond
	if work.transferRate(capacity, h.hosts.settings.SampleInterval) > capacity/3 {
		t.Fatal("the measured rate would limit concurrent copies")
	}
	room := func() harnessHostFit {
		h.hosts.stateLock.Lock()
		defer h.hosts.stateLock.Unlock()
		return h.hosts.fitWithLock(h.hosts.hosts[a.SidecarId], work, work.targets[0], clock.Now())
	}
	l1, err := h.reserveHost(t.Context(), work)
	if err != nil {
		t.Fatal(err)
	}
	defer l1.close()
	if next := room(); next.resource != "" || next.memory == 0 {
		t.Fatalf("the second writer should fit with the other host's measured demand: %+v", next)
	}
	l2, err := h.reserveHost(t.Context(), work)
	if err != nil {
		t.Fatal(err)
	}
	defer l2.close()
	fit := room()
	if fit.resource != "storage" || fit.impossible {
		t.Fatal(fit)
	}
	l1.close()
	if fit := room(); fit.resource != "" {
		t.Fatal(fit)
	}
	work.kind = "unknown"
	if fit := room(); fit.resource != "memory" {
		t.Fatal(fit)
	}
	l2.close()
	if fit := room(); fit.resource != "" || fit.memory != 0 {
		t.Fatal(fit)
	}
}

// DUE-24. Even when reports change, five seconds is an absolute bound.
func TestHarnessHostsLocalityUsesOneDeadline(t *testing.T) {
	clock := newHarnessTestClock()
	a, b := testHarnessHostSample(clock, Id{1}), testHarnessHostSample(clock, Id{2})
	a.Load = .95
	h := testHarnessHostPool(t, clock, &a, &b)
	work := testHarnessHostWork(a.SidecarId, "build")
	work.shell = true
	work.targets = append(work.targets, harnessHostTarget{id: b.SidecarId, transfer: 128 << 20})
	result := make(chan *harnessHostLease, 1)
	start := func() {
		go func() { lease, _ := h.reserveHost(t.Context(), work); result <- lease }()
		if err := clock.AwaitTimers(t.Context(), 1); err != nil {
			t.Fatal(err)
		}
	}
	start()
	clock.Advance(3 * time.Second)
	a.Load = .8
	a.At = clock.Now()
	if _, err := h.hosts.refresh(t.Context(), h.hosts.sources[a.SidecarId], false); err != nil {
		t.Fatal(err)
	}
	lease := <-result
	if lease == nil || lease.host.source.SidecarId != a.SidecarId {
		t.Fatal("missed local cache")
	}
	lease.close()
	a.Load = .95
	if _, err := h.hosts.refresh(t.Context(), h.hosts.sources[a.SidecarId], false); err != nil {
		t.Fatal(err)
	}
	start()
	clock.Advance(5*time.Second - time.Nanosecond)
	select {
	case <-result:
		t.Fatal("early release")
	default:
	}
	clock.Advance(time.Nanosecond)
	lease = <-result
	if lease == nil || lease.host.source.SidecarId != b.SidecarId {
		t.Fatal("waited too long")
	}
	lease.close()
	work.short = true
	lease, err := h.reserveHost(t.Context(), work)
	if err != nil || lease.host.source.SidecarId != b.SidecarId {
		t.Fatal("short work waited")
	}
	lease.close()
	h.hosts.offline(a.SidecarId)
	work.short = false
	lease, err = h.reserveHost(t.Context(), work)
	if err != nil || lease.host.source.SidecarId != b.SidecarId {
		t.Fatal("waited on unreachable cache")
	}
	lease.close()
}

// DUE-18. A pressure notification stops only the youngest restartable
// shard. A pressured host cannot admit even a tiny job until it clears.
func TestHarnessHostsPressureStopsYoungestShard(t *testing.T) {
	clock := newHarnessTestClock()
	sample := testHarnessHostSample(clock, Id{1})
	h := testHarnessHostPool(t, clock, &sample)
	work := testHarnessHostWork(sample.SidecarId, "test")
	work.restartable = true
	work.threads = 1
	if err := h.hosts.measure(sample.SidecarId, "test", 1<<20, .02, false); err != nil {
		t.Fatal(err)
	}
	var active []*harnessHostLease
	for range sample.Logical {
		lease, err := h.reserveHost(t.Context(), work)
		if err != nil {
			t.Fatal(err)
		}
		active = append(active, lease)
		defer lease.close()
	}
	host := h.hosts.hosts[sample.SidecarId]
	if fit := h.hosts.fitWithLock(host, work, work.targets[0], clock.Now()); fit.resource != "CPU" {
		t.Fatal(fit)
	}
	h.hosts.pressure(sample.SidecarId, true)
	for i, lease := range active {
		if lease.interrupted() != (i == len(active)-1) {
			t.Fatalf("wrong pressure stop %d", i)
		}
	}
	active[len(active)-1].close()
	if fit := h.hosts.fitWithLock(host, work, work.targets[0], clock.Now()); fit.resource != "memory" {
		t.Fatal(fit)
	}
	h.hosts.pressure(sample.SidecarId, false)
	if fit := h.hosts.fitWithLock(host, work, work.targets[0], clock.Now()); fit.resource != "" {
		t.Fatal(fit)
	}
}

// DUE-22 and DUE-30. CPU is soft, engine latency is protected, and
// device heat and low charge take precedence over throughput.
func TestHarnessHostsBatteryHeatAndLocalEngine(t *testing.T) {
	clock := newHarnessTestClock()
	sample := testHarnessHostSample(clock, Id{1})
	h := testHarnessHostPool(t, clock, &sample)
	host := h.hosts.hosts[sample.SidecarId]
	work := testHarnessHostWork(sample.SidecarId, "model")
	work.model, work.localEngine = true, true
	if err := h.hosts.measure(sample.SidecarId, "model", 1<<20, .2, false); err != nil {
		t.Fatal(err)
	}
	engine, err := h.reserveHost(t.Context(), work)
	if err != nil {
		t.Fatal(err)
	}
	defer engine.close()
	if sample.cores(h.hosts.settings) != 20 {
		t.Fatal("counted full hyperthreads")
	}
	engine.startObservation()
	clock.Advance(time.Second)
	engine.firstToken(clock.Now())
	if host.sample.SoloFirstToken != time.Second {
		t.Fatal("first pass had no isolated speed measurement")
	}
	host.sample.FirstToken = 2 * time.Second
	work.rank = harnessHostLater
	check := func(want string) {
		t.Helper()
		fit := h.hosts.fitWithLock(host, work, work.targets[0], clock.Now())
		if fit.resource != want {
			t.Fatalf("%q, want %q", fit.resource, want)
		}
	}
	check("first pass model speed")
	host.sample.FirstToken = time.Second
	check("")
	host.sample.OnBattery, host.sample.Battery, host.sample.Load = true, .25, .60
	check("CPU")
	host.sample.OnBattery = false
	check("")
	host.sample.Thermal = "fair"
	check("CPU")
	host.sample.Load = .2
	host.sample.Thermal = "serious"
	for _, work.rank = range []harnessHostRank{harnessHostWider, harnessHostHelp} {
		check("thermal")
	}
	work.rank = harnessHostFirst
	check("")
	host.sample.Thermal = "critical"
	check("thermal")
	work.waiting = true
	check("")
	if engine.interrupted() {
		t.Fatal("throttled existing model")
	}
}

// DUE-20. A resource-constrained fit must account for independent work
// and dependencies. Adding capacity improves this fixture before any launch.
func TestHarnessHostsPlanBounds(t *testing.T) {
	plan := &AgentWorkPlan{Goal: "build", Steps: []AgentWorkStep{
		{Id: "a", Estimate: 8}, {Id: "b", Estimate: 7}, {Id: "c", Estimate: 6}, {Id: "d", Estimate: 5},
		{Id: "check", Estimate: 3, After: []string{"a", "b", "c", "d"}},
	}}
	single, err := harnessSimulatePlan(plan, []int{1}, 3)
	if err != nil || single.Minutes != 29 || single.Order[0] != "a" {
		t.Fatalf("serial schedule %+v, %v", single, err)
	}
	two, err := harnessSimulatePlan(plan, []int{1, 1}, 3)
	if err != nil || two.Minutes != 16 || two.Floor != 15 || two.Ceiling != 26 || two.Order[len(two.Order)-1] != "check" {
		t.Fatalf("two-core schedule %+v, %v", two, err)
	}
	four, err := harnessSimulatePlan(plan, []int{4}, 3)
	if err != nil || four.Minutes != 11 || four.Floor != 11 {
		t.Fatalf("four-core schedule %+v, %v", four, err)
	}
	plan.Steps[0].After = []string{"check"}
	if _, err := harnessSimulatePlan(plan, []int{2}, 3); err == nil {
		t.Fatal("scheduled a cycle")
	}
}

// DUE-20. Builds that each fill a host run one after another on one host and
// at once on three, and a suite's shards spread over every host's cores. A
// wide step that isn't split sits on one host, longer on a smaller one.
func TestHarnessHostsPlanWidth(t *testing.T) {
	plan := &AgentWorkPlan{Goal: "ship", Steps: []AgentWorkStep{
		{Id: "build-a", Estimate: 10, Width: 16}, {Id: "build-b", Estimate: 10, Width: 16}, {Id: "build-c", Estimate: 10, Width: 16},
		{Id: "tests", Estimate: 20, Width: 48, Shards: true, After: []string{"build-a", "build-b", "build-c"}},
	}}
	check := func(hosts []int, minutes int) {
		t.Helper()
		forecast, err := harnessSimulatePlan(plan, hosts, 3)
		if err != nil || forecast.Minutes != minutes || forecast.Minutes < forecast.Floor || forecast.Ceiling < forecast.Minutes {
			t.Fatalf("on %v wanted %d minutes, got %+v, %v", hosts, minutes, forecast, err)
		}
	}
	// 3 builds of 10 and 3 rounds of 20, then 1 build and 1 round.
	check([]int{16}, 90)
	check([]int{16, 16, 16}, 30)
	// 48 cores in one machine take the same as three of 16.
	check([]int{48}, 30)
	// Without its shards the suite fits no more than one host at a time.
	plan.Steps[3].Shards = false
	check([]int{16, 16, 16}, 70)
	// One long step keeps a build that needs all four cores waiting, unless it
	// can have a smaller host to itself.
	plan.Steps = []AgentWorkStep{{Id: "wide", Estimate: 10, Width: 4}, {Id: "small", Estimate: 10}, {Id: "long", Estimate: 25}}
	check([]int{4}, 35)
	check([]int{4, 1}, 25)
}

// DUE-20. A plan's step says how wide it is, and only within the bounds.
func TestAgentWorkStepWidth(t *testing.T) {
	settings := DefaultAgentWorkSettings()
	declare := func(fields string) (*AgentWorkPlan, error) {
		update, err := decodeAgentWorkUpdate(AgentToolWorkPlan, []byte(`{"goal":"Ship it","steps":[{"id":"tests","title":"Run the tests","state":"todo","estimate":20`+fields+`}]}`), settings)
		if err != nil {
			return nil, err
		}
		return update.Plan, nil
	}
	plan, err := declare(`,"width":48,"shards":true`)
	if err != nil || plan.Steps[0].Width != 48 || !plan.Steps[0].Shards {
		t.Fatalf("a sharded step was read as %+v, %v", plan, err)
	}
	raw, err := encodeProgramDeclaredWork(plan, settings)
	if err != nil {
		t.Fatal(err)
	}
	kept, _, err := decodeProgramDeclaredWork(raw, settings)
	if err != nil || kept.Steps[0].Width != 48 || !kept.Steps[0].Shards {
		t.Fatalf("a program kept the sharded step as %+v, %v", kept, err)
	}
	for _, fields := range []string{`,"width":-1`, `,"width":4097`, `,"shards":true`, `,"width":1,"shards":true`, `,"width":1.5`} {
		if _, err := declare(fields); !errors.Is(err, ErrAgentToolArguments) {
			t.Errorf("a step with %s was taken: %v", fields, err)
		}
	}
}

// A public observer gets the same event stamp and no host payload.
func TestHarnessHostsWithholdSamples(t *testing.T) {
	sample := testHarnessHostSample(newHarnessTestClock(), Id{8})
	event := newHarnessEventOf(HarnessEventHosts, "hosts", []HarnessHostSample{sample})
	event.Agent, event.Seq = "agent", 21
	public := event.WithholdWork()
	if public.Seq != event.Seq || public.Agent != event.Agent || public.Field("hosts") != nil || len(event.Hosts()) != 1 {
		t.Fatal("host payload was shared or mutated")
	}
	if line := harnessHostsLine(event.Hosts(), DefaultHarnessSettings().Hosts); line != "CPU 25% on 1 host" {
		t.Fatal(line)
	}
}

// DUE-18. Nested prompts keep one signal subscription. A warning delivered
// while reading a periodic sample must survive that sample and its save.
func TestHarnessHostsPressureSubscription(t *testing.T) {
	clock := newHarnessTestClock()
	sample := testHarnessHostSample(clock, Id{1})
	h := testHarnessHostPool(t, clock, &sample)
	pool := h.hosts
	id := sample.SidecarId
	source := pool.sources[id]
	var warn func()
	var starts, stops, joins int
	source.openPressure = func(notify func()) *harnessPressureWatch {
		starts++
		warn = notify
		exit := make(chan struct{})
		finished := false
		return newHarnessPressureWatch(func() {
			<-exit
			finished = true
		}, func() {
			stops++
			close(exit)
		}, func() {
			if finished {
				joins++
			}
		})
	}
	pool.sources[id] = source
	first := pool.watchPressure()
	second := pool.watchPressure()
	defer second()
	first()
	first()
	if starts != 1 || stops != 0 || warn == nil {
		t.Fatalf("start=%d stop=%d", starts, stops)
	}
	notify := true
	source.Sample = func(context.Context) (*HarnessHostSample, error) {
		if notify {
			warn()
		}
		return &sample, nil
	}
	var saved HarnessHostSample
	source.Save = func(_ context.Context, sample HarnessHostSample) error {
		saved = sample
		return nil
	}
	observed, err := pool.refresh(t.Context(), source, true)
	if err != nil || !observed.Pressure || !pool.hosts[id].sample.Pressure || !saved.Pressure || sample.Pressure {
		t.Fatalf("warning lost or mutated source: observed=%+v saved=%+v err=%v", observed, saved, err)
	}
	notify = false
	observed, err = pool.refresh(t.Context(), source, true)
	if err != nil || observed.Pressure || pool.hosts[id].sample.Pressure || saved.Pressure {
		t.Fatalf("fresh observation failed to clear: observed=%+v saved=%+v err=%v", observed, saved, err)
	}
	second()
	if stops != 1 || joins != 1 {
		t.Fatalf("stops=%d joins=%d", stops, joins)
	}
	pool.watchPressure()()
	if starts != 2 || stops != 2 || joins != 2 {
		t.Fatalf("restart: starts=%d stops=%d joins=%d", starts, stops, joins)
	}
}

// DUE-22. Desktop attendance is local scheduling input. Only a harmless
// invocation is retried and lowered when the person comes back.
func TestHarnessHostsPersonReturns(t *testing.T) {
	clock := newHarnessTestClock()
	sample := testHarnessHostSample(clock, Id{1})
	sample.LastInput = clock.Now().Add(-time.Hour)
	h := testHarnessHostPool(t, clock, &sample)
	pool := h.hosts
	host := pool.hosts[sample.SidecarId]
	host.source.Enclave = false
	if err := pool.measure(sample.SidecarId, "read", 1<<20, .01, false); err != nil {
		t.Fatal(err)
	}
	work := testHarnessHostWork(sample.SidecarId, "read")
	work.restartable = true
	first, err := h.reserveHost(t.Context(), work)
	if err != nil {
		t.Fatal(err)
	}
	defer first.close()
	if first.priority() != harnessFullSpeed {
		t.Fatal("an idle host was held back")
	}
	work.restartable = false
	held, err := h.reserveHost(t.Context(), work)
	if err != nil {
		t.Fatal(err)
	}
	defer held.close()
	pool.personActive()
	if !first.interrupted() || first.ctx.Err() == nil || held.interrupted() || held.priority() != harnessUtility {
		t.Fatal("person's input failed to lower only restartable work")
	}
	work.rank = harnessHostLater
	later, err := h.reserveHost(t.Context(), work)
	if err != nil {
		t.Fatal(err)
	}
	defer later.close()
	if later.priority() != harnessBackground {
		t.Fatal("later work has first-pass priority")
	}
	clock.Advance(pool.settings.PersonIdle)
	if held.priority() != harnessFullSpeed {
		t.Fatal("idle interval did not expire")
	}
	sample.Screen = true
	sample.At = clock.Now()
	if _, err := pool.refresh(t.Context(), pool.sources[sample.SidecarId], false); err != nil || held.priority() != harnessUtility {
		t.Fatalf("active display did not yield: %v", err)
	}
	data, err := json.Marshal(host.sample)
	if err != nil || strings.Contains(string(data), "last_input") || strings.Contains(string(data), "screen") {
		t.Fatalf("attendance leaked into the private report: %s", data)
	}
}

// DUE-22. What a person sends an agent from their other device doesn't say
// that somebody is at this one. What they type here does.
func TestHarnessHostsPersonElsewhere(t *testing.T) {
	clock := newHarnessTestClock()
	sample := testHarnessHostSample(clock, Id{1})
	sample.LastInput = clock.Now().Add(-time.Hour)
	h := testHarnessHostPool(t, clock, &sample)
	host := h.hosts.hosts[sample.SidecarId]
	host.source.Enclave = false
	agent := &harnessAgent{harness: h}
	for _, check := range []struct {
		origin *HarnessOrigin
		want   time.Time
	}{
		{origin: HarnessPersonOrigin().elsewhere(), want: sample.LastInput},
		{origin: HarnessPersonOrigin(), want: clock.Now()},
	} {
		if err := agent.admit(t.Context(), check.origin, "Go on.", nil); err != nil {
			t.Fatal(err)
		}
		if got := host.sample.LastInput; !got.Equal(check.want) {
			t.Fatalf("after %+v the last input here is %s, want %s", check.origin, got, check.want)
		}
	}
}

// DUE-21. Reclaim only the needed interruptible capacity. Never hand a
// token to the first pass while its previous holder is still cleaning up.
func TestHarnessHostsPreemptHelpers(t *testing.T) {
	clock := newHarnessTestClock()
	sample := testHarnessHostSample(clock, Id{1})
	h := testHarnessHostPool(t, clock, &sample)
	if err := h.hosts.measure(sample.SidecarId, "read", 1<<20, .1, false); err != nil {
		t.Fatal(err)
	}
	work := testHarnessHostWork(sample.SidecarId, "read")
	work.on.Deadline = clock.Now().Add(time.Hour)
	work.threads = 8
	work.restartable = true
	work.rank = harnessHostHelp
	help, err := h.reserveHost(t.Context(), work)
	if err != nil {
		t.Fatal(err)
	}
	defer help.close()
	work.rank = harnessHostLater
	later, err := h.reserveHost(t.Context(), work)
	if err != nil {
		t.Fatal(err)
	}
	defer later.close()
	work.rank = harnessHostFirst
	work.threads = 24
	work.restartable = false
	result := make(chan *harnessHostLease, 1)
	go func() {
		first, _ := h.reserveHost(t.Context(), work)
		result <- first
	}()
	if err := clock.AwaitTimers(t.Context(), 1); err != nil {
		t.Fatal(err)
	}
	if help.ctx.Err() == nil || !help.interrupted() || later.ctx.Err() != nil || later.interrupted() {
		t.Fatal("a later task displaced a low-priority helper")
	}
	select {
	case <-result:
		t.Fatal("reused a token before release")
	default:
	}
	help.close()
	first := <-result
	if first == nil {
		t.Fatal("first pass lost the released capacity")
	}
	first.close()
}

// DUE-13. The host's own counters show the cores of a later search as busy. The first pass takes them back and starts as
// soon as the search has stopped, not at the next sample. What another program keeps busy, no later call can give back.
func TestHarnessHostsPreemptMeasuredLoad(t *testing.T) {
	clock := newHarnessTestClock()
	sample := testHarnessHostSample(clock, Id{1})
	h := testHarnessHostPool(t, clock, &sample)
	pool, id := h.hosts, sample.SidecarId
	host, idle := pool.hosts[id], sample.Load
	observe := func(load float64) {
		t.Helper()
		clock.Advance(pool.settings.SampleInterval)
		sample.At, sample.Load = clock.Now(), load
		if _, err := pool.refresh(t.Context(), pool.sources[id], false); err != nil {
			t.Fatal(err)
		}
	}
	for kind, cores := range map[string]float64{"grep": sample.cores(pool.settings), "read": .1} {
		if err := pool.measure(id, kind, 1024*1024, cores, false); err != nil {
			t.Fatal(err)
		}
	}
	later, first := testHarnessHostWork(id, "grep"), testHarnessHostWork(id, "read")
	later.rank, later.restartable = harnessHostLater, true
	search, err := h.reserveHost(t.Context(), later)
	if err != nil {
		t.Fatal(err)
	}
	defer search.close()
	observe(1)
	first.on.Deadline = clock.Now().Add(time.Hour)
	result := make(chan *harnessHostLease, 1)
	go func() {
		lease, _ := h.reserveHost(t.Context(), first)
		result <- lease
	}()
	if err := clock.AwaitTimers(t.Context(), 1); err != nil {
		t.Fatal(err)
	}
	if !search.interrupted() {
		t.Fatal("the first pass waits for the cores of a later search")
	}
	search.close()
	read := <-result
	if read == nil {
		t.Fatal("the first pass lost the cores given back to it")
	}
	read.close()

	observe(idle)
	later.kind = "read"
	small, err := h.reserveHost(t.Context(), later)
	if err != nil {
		t.Fatal(err)
	}
	defer small.close()
	observe(1)
	pool.stateLock.Lock()
	defer pool.stateLock.Unlock()
	fit := pool.fitWithLock(host, first, first.targets[0], clock.Now())
	if fit.resource != "CPU" || len(pool.yieldWithLock(&harnessHostRequest{work: first}, &fit, clock.Now())) != 0 || small.stopped {
		t.Fatalf("a later read was stopped for cores another program holds: %+v", fit)
	}
}

// K-97, PAR-3. The calls of one response ask at once. Those the host has room for start whatever order they come to it
// in, so none of them is shown queued or answers its turn as a job, and one the calls before it leave no room for waits.
func TestHarnessHostsCallsAskAtOnce(t *testing.T) {
	clock := newHarnessTestClock()
	sample := testHarnessHostSample(clock, Id{1})
	h := testHarnessHostPool(t, clock, &sample)
	pool, id := h.hosts, sample.SidecarId
	for kind, size := range map[string]int64{"read": 1024 * 1024, "build": 9 * 1024 * 1024 * 1024} {
		if err := pool.measure(id, kind, size, .1, false); err != nil {
			t.Fatal(err)
		}
	}
	for _, item := range []struct {
		kind string
		// the most of them the host's memory holds at once
		room int
	}{{kind: "read", room: 9}, {kind: "build", room: 1}} {
		asking := []*harnessHostRequest{}
		for range 9 {
			pool.next++
			asking = append(asking, &harnessHostRequest{work: testHarnessHostWork(id, item.kind), ordinal: pool.next})
		}
		pool.queue = slices.Clone(asking)
		// the last to ask comes first to the pool
		for index, request := range slices.Backward(asking) {
			answer, err := h.tryHost(t.Context(), pool, request)
			if err != nil {
				t.Fatal(err)
			}
			if starts := index < item.room; starts != (answer.lease != nil) || starts == answer.behind {
				t.Fatalf("%s %d of 9 had a lease %t and waits on %q", item.kind, index+1, answer.lease != nil, answer.on)
			}
			defer answer.lease.close()
		}
		held := len(pool.hosts[id].active)
		if held != item.room {
			t.Fatalf("the host holds %d of %s, not the %d it has room for", held, item.kind, item.room)
		}
		for lease := range pool.hosts[id].active {
			lease.close()
		}
		pool.queue = nil
	}
}

// DUE-13. The first pass's quick calls keep a short queue of their own: a few
// start at once on cores a long job of the first pass keeps busy, and none waits
// behind that job in the queue. Later calls, long ones, and quick ones beside
// another program's load wait as before, and later work still gives its cores up.
func TestHarnessHostsQuickCalls(t *testing.T) {
	clock := newHarnessTestClock()
	sample := testHarnessHostSample(clock, Id{1})
	h := testHarnessHostPool(t, clock, &sample)
	pool, id := h.hosts, sample.SidecarId
	observe := func(load float64) {
		t.Helper()
		clock.Advance(pool.settings.SampleInterval)
		sample.At, sample.Load = clock.Now(), load
		if _, err := pool.refresh(t.Context(), pool.sources[id], false); err != nil {
			t.Fatal(err)
		}
	}
	for kind, cores := range map[string]float64{"build": sample.cores(pool.settings), "grep": sample.cores(pool.settings), "read": .1} {
		if err := pool.measure(id, kind, 1024*1024, cores, false); err != nil {
			t.Fatal(err)
		}
	}
	try := func(work harnessHostWork) *harnessHostLease {
		t.Helper()
		answer, err := h.tryHost(t.Context(), pool, &harnessHostRequest{work: work})
		if err != nil {
			t.Fatal(err)
		}
		if answer.lease == nil && !answer.behind && !strings.HasSuffix(answer.on, ": CPU") {
			t.Fatalf("a call waits on %q, want the CPU", answer.on)
		}
		return answer.lease
	}
	quick := testHarnessHostWork(id, "read")
	quick.short, quick.bounded, quick.quick = true, true, true
	plain, later := quick, quick
	plain.quick, later.rank = false, harnessHostLater

	// the queue: a long job that has room stands before other work and not before a quick call
	job := testHarnessHostWork(id, "build")
	pool.queue = []*harnessHostRequest{{work: job}}
	if try(plain) != nil {
		t.Fatal("a call went before one that asked first")
	}
	read := try(quick)
	if read == nil {
		t.Fatal("a quick call waits behind a long job in the queue")
	}
	read.close()
	pool.queue = nil

	// the cores
	observe(1)
	if try(quick) != nil {
		t.Fatal("a quick call took the cores another program holds")
	}
	for _, own := range []harnessHostWork{quick, later} {
		// the person waits on it, also where it was held for them until the run had ended
		own.waiting = true
		read := try(own)
		if read == nil {
			t.Fatalf("the person waits on a call of rank %d for as long as another program holds the cores", own.rank)
		}
		read.close()
	}
	observe(.1)
	build := try(job)
	if build == nil {
		t.Fatal("an idle host has no room for the job")
	}
	defer build.close()
	observe(1)
	if try(plain) != nil || try(later) != nil {
		t.Fatal("a call that is not the first pass's quick kind started over the target")
	}
	fill := func() []*harnessHostLease {
		t.Helper()
		var reads []*harnessHostLease
		for range pool.settings.QuickCount {
			read := try(quick)
			if read == nil {
				t.Fatalf("quick call %d waits behind a long job", len(reads)+1)
			}
			reads = append(reads, read)
		}
		if try(quick) != nil {
			t.Fatalf("more than %d quick calls started over the target", pool.settings.QuickCount)
		}
		return reads
	}
	reads := fill()
	// one that outlives its time is a long job, and holds no quick call up either
	clock.Advance(pool.settings.QuickInterval)
	observe(1)
	reads = append(reads, fill()...)
	if build.interrupted() {
		t.Fatal("a quick call stopped a job of the first pass")
	}
	for _, read := range reads {
		read.close()
	}
	build.close()

	// a later search: the call starts at once, and the search gives its cores back
	observe(.1)
	later.kind, later.restartable = "grep", true
	search := try(later)
	if search == nil {
		t.Fatal("an idle host has no room for the search")
	}
	defer search.close()
	observe(1)
	read = try(quick)
	if read == nil || !search.interrupted() {
		t.Fatalf("beside a later search the quick call started %t and stopped it %t", read != nil, search.interrupted())
	}
	read.close()
}

// DUE-21. Even a first pass cannot preempt a writer or discard work
// that will not resolve the shortage.
func TestHarnessHostsPreemptionLimits(t *testing.T) {
	clock := newHarnessTestClock()
	sample := testHarnessHostSample(clock, Id{2})
	h := testHarnessHostPool(t, clock, &sample)
	if err := h.hosts.measure(sample.SidecarId, "read", 1<<20, .2, false); err != nil {
		t.Fatal(err)
	}
	request := testHarnessHostWork(sample.SidecarId, "read")
	request.rank = harnessHostLater
	request.threads = 8
	request.restartable = true
	request.writer = true
	writer, err := h.reserveHost(t.Context(), request)
	if err != nil {
		t.Fatal(err)
	}
	defer writer.close()
	request.writer = false
	read, err := h.reserveHost(t.Context(), request)
	if err != nil {
		t.Fatal(err)
	}
	defer read.close()
	request.threads = 32
	request.rank = harnessHostCheck
	pool := h.hosts
	pool.stateLock.Lock()
	defer pool.stateLock.Unlock()
	host := pool.hosts[sample.SidecarId]
	fit := pool.fitWithLock(host, request, request.targets[0], clock.Now())
	if fit.resource != "CPU" || len(pool.yieldWithLock(&harnessHostRequest{work: request}, &fit, clock.Now())) != 0 ||
		writer.stopped || read.stopped {
		t.Fatal("interrupted a writer or a request that could not make room")
	}
}

// DUE-21. Expose only this run's pending demand on its eligible hosts.
func TestHarnessHostsReadyMeter(t *testing.T) {
	clock := newHarnessTestClock()
	var samples []HarnessHostSample
	for _, cores := range []int{4, 4, 5} {
		sample := testHarnessHostSample(clock, NewId())
		sample.Logical, sample.Physical, sample.Load = cores, cores, .61
		samples = append(samples, sample)
	}
	h := testHarnessHostPool(t, clock, &samples[0], &samples[1], &samples[2])
	request := testHarnessHostWork(samples[0].SidecarId, "read")
	for _, sample := range samples[1:] {
		request.targets = append(request.targets, harnessHostTarget{id: sample.SidecarId})
	}
	h.hosts.queue = []*harnessHostRequest{{work: request}}
	if h.hosts.idleReady(NewId(), samples) != 0 || h.hosts.idleReady(request.on.RunId, samples[:1]) != 1 {
		t.Fatal("queue disclosed unrelated demand")
	}
	idle := h.hosts.idleReady(request.on.RunId, samples)
	event := newHarnessEventOf(HarnessEventHosts, "run", request.on.RunId, "hosts", samples, "idle_ready", idle)
	if line := event.hostsLine(h.settings.Hosts); line != "CPU 61% on 3 hosts · 5 cores idle with work ready" {
		t.Fatalf("ready line %q", line)
	}
	h.hosts.queue = nil
	if h.hosts.idleReady(request.on.RunId, samples) != 0 {
		t.Fatal("empty queue still ready")
	}
}

// DUE-30. A previous fast sample cannot authorize a burst beside a new
// first pass. The active call supplies its own observation before sharing.
func TestHarnessHostsMeasuredEngineCompanions(t *testing.T) {
	clock := newHarnessTestClock()
	sample := testHarnessHostSample(clock, Id{1})
	sample.FirstToken, sample.SoloFirstToken = time.Second, time.Second
	h := testHarnessHostPool(t, clock, &sample)
	if err := h.hosts.measure(sample.SidecarId, "model", 1<<20, .1, false); err != nil {
		t.Fatal(err)
	}
	first := testHarnessHostWork(sample.SidecarId, "model")
	first.model, first.localEngine = true, true
	engine, err := h.reserveHost(t.Context(), first)
	if err != nil {
		t.Fatal(err)
	}
	defer engine.close()
	engine.startObservation()
	tail := first
	tail.rank = harnessHostLater
	ready := func(work harnessHostWork) bool {
		h.hosts.stateLock.Lock()
		defer h.hosts.stateLock.Unlock()
		return h.hosts.fitWithLock(engine.host, work, work.targets[0], clock.Now()).resource == ""
	}
	if ready(tail) {
		t.Fatal("stale latency admitted later calls")
	}
	clock.Advance(time.Second)
	engine.firstToken(clock.Now())
	if !ready(tail) {
		t.Fatal("first companion refused after fast response")
	}
	other, err := h.reserveHost(t.Context(), tail)
	if err != nil {
		t.Fatal(err)
	}
	defer other.close()
	if ready(tail) || !ready(first) {
		t.Fatal("later calls were admitted together or held out the first pass")
	}
	engine.completed(false)
	if !ready(tail) {
		t.Fatal("first pass ended without releasing the other engine calls")
	}
	engine.host.source.Phone = true
	if ready(first) || ready(tail) {
		t.Fatal("concurrent inference on a single-call device")
	}
	other.close()
	if !ready(first) {
		t.Fatal("single-call engine did not become available")
	}
}

// DUE-20. A report does not authorize a remote launch. Retain only
// additional eligible builders that actually shorten the first pass.
func TestHarnessHostsForecastAdmittedBuilders(t *testing.T) {
	clock := newHarnessTestClock()
	a, b, c := testHarnessHostSample(clock, Id{1}), testHarnessHostSample(clock, Id{2}), testHarnessHostSample(clock, Id{3})
	for _, sample := range []*HarnessHostSample{&a, &b, &c} {
		sample.Physical, sample.Logical = 1, 1
	}
	h := testHarnessHostPool(t, clock, &a, &b, &c)
	plan := &AgentWorkPlan{Goal: "build", Steps: []AgentWorkStep{{Id: "src", Estimate: 6}, {Id: "docs", Estimate: 5}, {Id: "test", Estimate: 3, After: []string{"src", "docs"}}}}
	check := func(cores, minutes int) {
		t.Helper()
		forecast, err := h.hosts.forecast(nil, plan, true, false)
		if err != nil || forecast.Cores != cores || forecast.Minutes != minutes {
			t.Fatalf("wanted %d cores over %d minutes, got %+v, %v", cores, minutes, forecast, err)
		}
	}
	check(1, 14)
	for _, host := range h.hosts.hosts {
		host.source.launch = func(context.Context, *harnessAgent, *HarnessLaunchSpec) (harnessPlacedChild, error) {
			t.Fatal("forecast started a child")
			return nil, nil
		}
	}
	check(2, 9)
	h.hosts.hosts[b.SidecarId].source.Enclave = false
	h.hosts.hosts[c.SidecarId].sample.Pressure = true
	check(1, 14)
	h.hosts.hosts[c.SidecarId].sample.Pressure = false
	h.hosts.hosts[c.SidecarId].source.Allowed = func(context.Context) bool { return false }
	check(1, 14)
}
