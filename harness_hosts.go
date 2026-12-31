//go:build !ios_extension && !sidecar_http

// Device measurements and admission are private to the person's Harness.
// A sample describes capacity. It never authorizes a placement.
package sidecar

import (
	"context"
	"errors"
	"fmt"
	"math"
	"slices"
	"sync"
	"time"
)

// §35.14–19. Defaults live in DefaultHarnessSettings. Fractions are in [0,1].
type HarnessHostSettings struct {
	// Time between reports while active. Positive to enable reporting.
	SampleInterval time.Duration
	// Interval between signed refreshes, at least one sample interval.
	WriteInterval time.Duration
	// Age at which a live report stops authorizing placements.
	MaximumAge time.Duration
	// Maximum delay for the cache owner. Must be positive.
	LocalityWait time.Duration
	// Time between reads of the enclaves a command may run in, while it may wait
	// for the one that holds its data. Zero reads them each sample interval.
	LocalityInterval time.Duration
	// Length of each memory peak window. Must be positive.
	PeakInterval time.Duration
	// Age at which peaks expire. At least one window.
	PeakHistory time.Duration
	// Fraction of total memory reserved. Zero holds no reserve.
	MemoryMargin float64
	// Fraction of each volume reserved. Zero holds no reserve.
	StorageMargin float64
	// Extra fraction over observed memory peaks. Zero uses the peak.
	PeakMargin float64
	// Minimum fractional raise after a memory kill. Must be positive.
	OomMargin float64
	// Minimum additive raise in bytes after a kill. Must be positive.
	OomExtraBytes int64
	// Effective fraction of a sibling thread. Zero counts physical cores.
	ThreadWeight float64
	// Fractional load above which new work waits. Must be positive.
	CpuTarget float64
	// CpuTarget by class of host, where the bench measured one (DESIGN-COMPUTE
	// §35.21). Each must be positive. A class with none has CpuTarget.
	ClassCpuTargets map[HarnessHostClass]float64
	// Fractional load for a warm or unplugged host. Must be positive.
	LowerTarget float64
	// Charge fraction below which work moves away. Zero disables.
	BatteryThreshold float64
	// Writer copies on a host stay fewer than this fraction of its cores.
	WriterFraction float64
	// Writer copies on a host stay fewer than this positive number.
	WriterLimit int
	// The first pass's quick calls that may run at once on cores its long
	// jobs keep busy (§35.13). Zero holds them like other work.
	QuickCount int
	// Time a quick call keeps its place among those. Later it is a long job.
	// Must be positive with a count.
	QuickInterval time.Duration
	// Time since desktop input before yielding is optional.
	PersonIdle time.Duration
	// How long a device may keep a step's call waiting before the step looks
	// for another host. Positive where MoveCount is.
	MoveWait time.Duration
	// Times one step may move. Zero leaves every step where it started.
	MoveCount int
	// Other enclaves one command may name to run in (§35.16). Zero runs every
	// command on the host it names.
	CommandHostCount int
	// Extra first-token latency fraction allowed beside a first pass.
	EngineSlowdown float64
	// Number of list schedules compared. At least one is run.
	FitPassCount int
	// Maximum bytes of read-ahead per admitted build or model call. Zero disables.
	PrefetchBytes int64
	// Maximum directory entries examined per admitted build or model call.
	// Zero disables.
	PrefetchEntries int
	// Bytes a read-ahead on a person's device takes between two looks at whether
	// it may go on. Must be positive where read-ahead is on.
	PrefetchBlockBytes int
}

// A workspace volume is identified within one host. No path travels on the link.
type HarnessHostVolume struct {
	Name           string `json:"name"`
	Total          int64  `json:"total"`
	Free           int64  `json:"free"`
	BytesPerSecond int64  `json:"bytes_per_second"`
}

// The device may report no accelerators.
type HarnessHostAccelerator struct {
	Kind   string `json:"kind"`
	Model  string `json:"model"`
	Memory int64  `json:"memory"`
}

// The latest report from one authenticated device. CPU and battery are
// fractions. Physical and logical counts are retained separately for builds.
type HarnessHostSample struct {
	SidecarId      Id                       `json:"sidecar_id"`
	At             time.Time                `json:"at"`
	Physical       int                      `json:"physical"`
	Logical        int                      `json:"logical"`
	Model          string                   `json:"model"`
	Load           float64                  `json:"load"`
	Total          int64                    `json:"total"`
	Available      int64                    `json:"available"`
	Pressure       bool                     `json:"pressure"`
	Volumes        []HarnessHostVolume      `json:"volumes"`
	Accelerators   []HarnessHostAccelerator `json:"accelerators,omitempty"`
	OnBattery      bool                     `json:"on_battery"`
	Battery        float64                  `json:"battery"`
	Thermal        string                   `json:"thermal"`
	Screen         bool                     `json:"-"`
	LastInput      time.Time                `json:"-"`
	Foreground     bool                     `json:"foreground"`
	FirstToken     time.Duration            `json:"first_token,omitempty"`
	SoloFirstToken time.Duration            `json:"solo_first_token,omitempty"`
	Speed          float64                  `json:"speed,omitempty"`
}

// Keep private slices out of caller-owned state.
func (self HarnessHostSample) clone() HarnessHostSample {
	self.Volumes = slices.Clone(self.Volumes)
	self.Accelerators = slices.Clone(self.Accelerators)
	return self
}

// Refuse ambiguous or inconsistent measurements, including NaN.
func (self HarnessHostSample) valid() bool {
	if self.SidecarId == (Id{}) || self.At.IsZero() || self.Physical < 1 || self.Logical < self.Physical ||
		self.Total <= 0 || self.Available < 0 || self.Available > self.Total || !(0 <= self.Load && self.Load <= 1) ||
		!(0 <= self.Battery && self.Battery <= 1) || !(self.Speed >= 0) || math.IsInf(self.Speed, 0) ||
		self.FirstToken < 0 || self.SoloFirstToken < 0 || len(self.Volumes) == 0 {
		return false
	}
	switch self.Thermal {
	case "", "unknown", "nominal", "fair", "serious", "critical":
	default:
		return false
	}
	seen := map[string]bool{}
	for _, v := range self.Volumes {
		if seen[v.Name] || v.Name == "" || v.Total <= 0 || v.Free < 0 || v.Free > v.Total || v.BytesPerSecond < 0 {
			return false
		}
		seen[v.Name] = true
	}
	for _, a := range self.Accelerators {
		if a.Memory < 0 || a.Kind != "gpu" && a.Kind != "npu" {
			return false
		}
	}
	return true
}

// Count a second thread as a fraction of the physical core.
func (self HarnessHostSample) cores(settings HarnessHostSettings) float64 {
	return float64(self.Physical) + float64(self.Logical-self.Physical)*min(1, max(0, settings.ThreadWeight))
}

// The classes of host the bench measures a CPU target for.
type HarnessHostClass string

const (
	// A person's desktop, laptop or server.
	HarnessHostDesktop HarnessHostClass = "desktop"
	HarnessHostPhone   HarnessHostClass = "phone"
	HarnessHostEnclave HarnessHostClass = "enclave"
)

// Every class, in a fixed order.
func HarnessHostClasses() []HarnessHostClass {
	return []HarnessHostClass{HarnessHostDesktop, HarnessHostPhone, HarnessHostEnclave}
}

// The settings with the CPU target of this host's class. The transport of a
// person's other device does not say whether it is a phone, so the lower of
// the two targets holds there. That device admits by its own class again.
func (self HarnessHostSource) classSettings(settings HarnessHostSettings) HarnessHostSettings {
	classes := []HarnessHostClass{HarnessHostDesktop}
	switch {
	case self.Enclave:
		classes[0] = HarnessHostEnclave
	case !self.Local:
		classes = append(classes, HarnessHostPhone)
	case self.Phone:
		classes[0] = HarnessHostPhone
	}
	target := 1.
	for _, class := range classes {
		measured, ok := settings.ClassCpuTargets[class]
		if !ok {
			measured = settings.CpuTarget
		}
		target = min(target, measured)
	}
	settings.CpuTarget = target
	return settings
}

// Low charge or heat reduces new admissions without throttling work already running.
func (self HarnessHostSample) target(settings HarnessHostSettings) float64 {
	if self.OnBattery && self.Battery < settings.BatteryThreshold || self.Thermal == "fair" || self.Thermal == "serious" || self.Thermal == "critical" {
		return min(settings.LowerTarget, settings.CpuTarget)
	}
	return settings.CpuTarget
}

// Only the native transport supplies eligibility, profile and the current
// sponsor check. Neither a command's arguments nor a status file can set them.
type HarnessHostSource struct {
	launch harnessStepLauncher
	// Whose agents' steps launch takes, nil for every agent of the Harness.
	admits     func(*harnessAgent) bool
	attachment *harnessHostAttachment
	// The run whose own child keeps this link, zero for a person's session.
	run Id
	// Kept for the commands agents place there, which it only reports for.
	commands     bool
	openPressure func(func()) *harnessPressureWatch
	SidecarId    Id
	Local        bool
	Phone        bool
	Enclave      bool
	Sample       func(context.Context) (*HarnessHostSample, error)
	Allowed      func(context.Context) bool
	Save         func(context.Context, HarnessHostSample) error
}

// Whether a step of agent's plan may be launched on the host.
func (self HarnessHostSource) takesStepsOf(agent *harnessAgent) bool {
	return self.launch != nil && (self.admits == nil || self.admits(agent))
}

// One machine's own measurements. The platform's counters supply them
// unless a test installed its script before the Harness was built.
type harnessHostMeter interface {
	// Fill in a sample that already names the device, the time and whether
	// the app is in the foreground.
	Measure(ctx context.Context, sample *HarnessHostSample) error
	// Call notify for each memory warning until the returned function ends
	// the watch.
	WatchPressure(notify func()) func()
}

// The scheduler for the device's current identity, nil before it has one. A
// daemon reads its identity after its components are built, and a new
// enrollment replaces it, so the pool can't be fixed at construction.
func (self *Harness) hostPool() *HarnessHostPool {
	self.hostsLock.Lock()
	defer self.hostsLock.Unlock()
	if self.openHosts != nil {
		self.hosts = self.openHosts(self.hosts)
	}
	return self.hosts
}

// One scheduler per host shared by its own Harness instances.
type HarnessHostPool struct {
	// The enrolled device whose identity opened the pool, zero for a pool a
	// caller built.
	owner           Id
	network         Id
	pressureLock    sync.Mutex
	pressureUsers   int
	pressureWatch   *harnessPressureWatch
	pressureVersion uint64
	links           map[Id][]HarnessHostSource
	stateLock       sync.Mutex
	settings        HarnessHostSettings
	clock           Clock
	sources         map[Id]HarnessHostSource
	hosts           map[Id]*harnessHost
	queue           []*harnessHostRequest
	changed         chan struct{}
	next            uint64
	// When this device's status is next written to the vault, for every run that reports.
	status harnessHostStatus
}

// Only this host's observations can displace the fallback for a new kind.
type harnessHost struct {
	sample    HarnessHostSample
	source    HarnessHostSource
	active    map[*harnessHostLease]bool
	history   map[string]*harnessHostHistory
	reachable bool
	// The cores the last sample counts as busy that calls stopped since then have given back.
	freed float64
	// The cores other programs keep busy, as the last sample without a call here showed them, or a later one that shows less.
	others float64
}

// What a call takes can't be told apart from what another program does meanwhile, so only a sample without a call can
// show that others take more than before.
func (self *harnessHost) observeOthersWithLock(settings HarnessHostSettings) {
	busy := self.sample.Load * self.sample.cores(settings)
	for lease := range self.active {
		if !lease.retained {
			self.others = min(self.others, busy)
			return
		}
	}
	self.others = busy
}

// The cores the calls here take together, as the last sample shows it.
func (self *harnessHost) takenWithLock(settings HarnessHostSettings) float64 {
	return max(0, self.sample.Load*self.sample.cores(settings)-self.others)
}

// A stopped call's cores are free before the next sample can show it. A call admitted after the sample is not in it.
func (self *harnessHost) giveBackWithLock(lease *harnessHostLease) {
	if self.sample.At.After(lease.admitted) {
		self.freed += lease.cpu
	}
}

// How busy the cores are, less what stopped calls have given back since the last sample.
func (self *harnessHost) loadWithLock(settings HarnessHostSettings) float64 {
	return max(0, self.sample.Load-self.freed/self.sample.cores(settings))
}

// One rolling window's largest observed resident size and average CPU.
type harnessHostPeak struct {
	at     time.Time
	memory int64
	cpu    float64
	count  int
}

// A memory kill raises the floor until the next series of observations.
type harnessHostHistory struct {
	soloFirst           time.Duration
	soloTokensPerSecond float64
	slowSharing         bool
	windows             []harnessHostPeak
	raised              int64
	raisedAt            time.Time
}

// Construct after the sidecar identifies the signer. Never admit another
// host on the strength of a self-declared Local flag or a stale status file.
func NewHarnessHostPool(settings HarnessHostSettings, clock Clock, sources ...HarnessHostSource) (*HarnessHostPool, error) {
	if settings.SampleInterval <= 0 || settings.WriteInterval < settings.SampleInterval || settings.MaximumAge < settings.SampleInterval ||
		settings.LocalityWait <= 0 || settings.PeakInterval <= 0 || settings.PeakHistory < settings.PeakInterval ||
		settings.CpuTarget <= 0 || settings.CpuTarget > 1 || settings.LowerTarget <= 0 || settings.LowerTarget > settings.CpuTarget ||
		settings.MemoryMargin < 0 || settings.MemoryMargin >= 1 || settings.StorageMargin < 0 || settings.StorageMargin >= 1 ||
		settings.PeakMargin < 0 || settings.OomMargin <= 0 || settings.OomExtraBytes <= 0 || settings.WriterLimit < 1 || settings.WriterFraction <= 0 ||
		settings.QuickCount < 0 || settings.QuickCount > 0 && settings.QuickInterval <= 0 ||
		settings.MoveCount < 0 || settings.MoveCount > 0 && settings.MoveWait <= 0 || settings.CommandHostCount < 0 || settings.LocalityInterval < 0 ||
		settings.PrefetchBlockBytes < 0 || settings.PrefetchBytes > 0 && settings.PrefetchEntries > 0 && settings.PrefetchBlockBytes == 0 {
		return nil, errors.New("invalid host capacity settings")
	}
	for class, target := range settings.ClassCpuTargets {
		if !slices.Contains(HarnessHostClasses(), class) || !(0 < target && target <= 1) {
			return nil, errors.New("invalid CPU target of a class of host")
		}
	}
	pool := &HarnessHostPool{settings: settings, clock: clockOrReal(clock), sources: map[Id]HarnessHostSource{}, hosts: map[Id]*harnessHost{}, changed: make(chan struct{})}
	local := false
	for _, source := range sources {
		if source.SidecarId == (Id{}) || source.Sample == nil || source.Allowed == nil || !source.Local && source.Save != nil || source.Local && local {
			return nil, errors.New("invalid host access")
		}
		if _, ok := pool.sources[source.SidecarId]; ok {
			return nil, errors.New("duplicate host")
		}
		local = local || source.Local
		pool.sources[source.SidecarId] = source
		pool.hosts[source.SidecarId] = &harnessHost{source: source, active: map[*harnessHostLease]bool{}, history: map[string]*harnessHostHistory{}}
	}
	return pool, nil
}

// A capacity change wakes waiters to consider every eligible host again.
func (self *HarnessHostPool) changedWithLock() {
	close(self.changed)
	self.changed = make(chan struct{})
}

// Bind the sample to its transport and recheck the grant after the read.
func (self *HarnessHostPool) refresh(ctx context.Context, source HarnessHostSource, save bool) (*HarnessHostSample, error) {
	self.stateLock.Lock()
	version := self.pressureVersion
	self.stateLock.Unlock()
	asker, _ := ctx.Value(harnessSchedulerAgent{}).(*harnessAgent)
	// Another host refuses the request of a tainted run (QD-2069).
	barred := func() bool {
		return source.attachment != nil && asker != nil && asker.run != nil && asker.run.Tainted()
	}
	if barred() {
		return nil, errors.New("a tainted run asks no other host")
	}
	var sample *HarnessHostSample
	var err error
	if ctx.Err() == nil && source.Allowed(ctx) {
		sample, err = source.Sample(ctx)
	}
	now := self.clock.Now()
	ok := err == nil && sample != nil && sample.valid() && sample.SidecarId == source.SidecarId &&
		!sample.At.After(now) && now.Sub(sample.At) <= self.settings.MaximumAge && ctx.Err() == nil && source.Allowed(ctx)
	self.stateLock.Lock()
	host := self.activeHostWithLock(source)
	if host == nil {
		self.stateLock.Unlock()
		return nil, errors.New("host connection changed")
	}
	if ok && host.sample.At.After(sample.At) {
		// Two reads crossed and the later one was here first. The host
		// answered both, so the caller goes on with the newer sample.
		newer, reachable := host.sample.clone(), host.reachable
		self.stateLock.Unlock()
		if !reachable {
			return nil, errors.New("stale host sample")
		}
		return &newer, nil
	}
	if !ok && (ctx.Err() != nil || barred()) {
		// The asker gave up, or was refused for what its run read meanwhile.
		// Neither says that the host is out of reach to anyone else.
		self.stateLock.Unlock()
		return nil, errors.New("the asker's read of the host ended")
	}
	host.reachable = ok
	var stop []context.CancelFunc
	if ok {
		previous := host.sample
		if source.Local && self.pressureVersion != version && previous.Pressure {
			// A notification that arrived during the read is newer than
			// the sampled counters. Only a later observation can clear it.
			fresh := sample.clone()
			fresh.Pressure = true
			sample = &fresh
		}
		host.sample, host.freed = sample.clone(), 0
		if previous.LastInput.After(host.sample.LastInput) {
			host.sample.LastInput = previous.LastInput
		}
		stop = host.yieldOnReturnWithLock(previous, now, self.settings.PersonIdle)
		if host.sample.FirstToken == 0 {
			host.sample.FirstToken = previous.FirstToken
		}
		if host.sample.SoloFirstToken == 0 {
			host.sample.SoloFirstToken = previous.SoloFirstToken
		}
		host.observeOthersWithLock(self.settings)
		for lease := range host.active {
			lease.observeWithLock(host.sample)
		}
		self.observeKindWithLock(host, now)
		// A racing notification already interrupted its youngest job.
		// Act again only if a new observation still reports pressure.
		fresh := !source.Local || version == self.pressureVersion
		stop = append(stop, host.brakeWithLock(fresh && host.sample.Pressure && (!previous.Pressure || sample.At.After(previous.At)))...)
	}
	self.changedWithLock()
	self.stateLock.Unlock()
	for _, cancel := range stop {
		cancel()
	}
	if !ok {
		// Each reason is a constant, so a log of it carries nothing the host answered.
		switch {
		case err != nil || sample == nil:
			return nil, errors.New("host sample unavailable")
		case !sample.valid() || sample.SidecarId != source.SidecarId:
			return nil, errors.New("host sample refused")
		case sample.At.After(now) || now.Sub(sample.At) > self.settings.MaximumAge:
			return nil, errors.New("host sample out of date")
		}
		return nil, errors.New("host link ended")
	}
	if save && source.Local && source.Save != nil && source.Allowed(ctx) {
		if err := source.Save(ctx, sample.clone()); err != nil {
			return sample, err
		}
	}
	return sample, nil
}

// Mark a host unavailable before dropping an expired or revoked link.
func (self *HarnessHostPool) offline(id Id) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	if host := self.hosts[id]; host != nil && host.reachable {
		host.reachable = false
		self.changedWithLock()
	}
}

// Status is read only by the owner and the management command. Recheck
// access on each read, including an otherwise fresh cached sample.
func (self *HarnessHostPool) localSample(ctx context.Context) (*HarnessHostSample, error) {
	if self != nil {
		for _, source := range self.sources {
			if source.Local {
				return self.refresh(ctx, source, false)
			}
		}
	}
	return nil, errors.New("no local host")
}

// Saturate instead of wrapping a large footprint into an admission.
func harnessHostIncrease(n int64, fraction float64) int64 {
	delta := math.Ceil(float64(n) * fraction)
	if delta >= float64(math.MaxInt64-n) {
		return math.MaxInt64
	}
	return n + int64(delta)
}

// Return the largest still-live window with margin, and average CPU use.
func (self *harnessHostHistory) demand(now time.Time, settings HarnessHostSettings) (int64, float64) {
	peak, cpu := self.measured(now, settings)
	peak = harnessHostIncrease(peak, settings.PeakMargin)
	if self != nil && now.Sub(self.raisedAt) < settings.PeakHistory {
		peak = max(peak, self.raised)
	}
	return peak, cpu
}

// The largest still-live window as it was measured, and average CPU use.
func (self *harnessHostHistory) measured(now time.Time, settings HarnessHostSettings) (int64, float64) {
	if self == nil {
		return 0, 0
	}
	var peak int64
	var cpu float64
	var n int
	for _, window := range self.windows {
		if now.Sub(window.at) < settings.PeakHistory {
			peak = max(peak, window.memory)
			cpu += window.cpu
			n += window.count
		}
	}
	return peak, cpu / float64(max(n, 1))
}

// Only the running host calls this with observed values. Each completed
// measurement joins its window, including a partial sample at an OOM.
func (self *HarnessHostPool) measure(id Id, kind string, memory int64, cpu float64, oom bool) error {
	if kind == "" || memory < 0 || !(cpu >= 0) || math.IsInf(cpu, 0) {
		return errors.New("invalid host measurement")
	}
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	host := self.hosts[id]
	if host == nil {
		return fmt.Errorf("unknown host %s", id)
	}
	self.measureWithLock(host, kind, memory, cpu, oom)
	return nil
}

// Validate the exact attachment before applying a measurement from its lease.
func (self *HarnessHostPool) measureWithLock(host *harnessHost, kind string, memory int64, cpu float64, oom bool) {
	now := self.clock.Now()
	settings := self.settings
	history := host.history[kind]
	if history == nil {
		host.pruneHistory(now, settings)
		history = &harnessHostHistory{}
		host.history[kind] = history
	}
	windows := history.windows
	for len(windows) > 0 && now.Sub(windows[0].at) >= settings.PeakHistory {
		windows = windows[1:]
	}
	if len(windows) == 0 || now.Sub(windows[len(windows)-1].at) >= settings.PeakInterval {
		windows = append(windows, harnessHostPeak{at: now})
	}
	window := &windows[len(windows)-1]
	window.memory = max(window.memory, memory)
	window.cpu += cpu
	window.count++
	history.windows = windows
	if oom {
		demand, _ := history.demand(now, settings)
		history.raise(demand, now, settings)
	}
	self.changedWithLock()
}

// A job killed for memory needs more than figure, which it had.
func (self *harnessHostHistory) raise(figure int64, now time.Time, settings HarnessHostSettings) {
	self.raised = max(harnessHostIncrease(figure, settings.OomMargin), min(figure, math.MaxInt64-settings.OomExtraBytes)+settings.OomExtraBytes)
	self.raisedAt = now
}
