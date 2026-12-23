//go:build !ios_extension && !sidecar_http

// The history a run's price is estimated from (DESIGN-COMPUTE.md §50.5, §6.6.1; D-CACHE-2): "the run's own history, else
// its program's last run, else the bench's h for the model and the run's task type".
//
//	counts     per run: its turns' input, cached and output tokens as each call's usage reported them, saturating. Only
//	           the run's own turns count, not a hedge's losing copy, a mentor's or a reviewer's calls
//	runs       the newest InferProgramUsageSettings.RunMaxCount runs, and of one program's agent the newest
//	           ProgramRunMaxCount, so a program's last run stays while others run beside it; a run not used for
//	           WindowDayCount days is dropped
//	file       infer-program-usage/runs in the network's sealed store, rewritten whole at each counted call, as the
//	           cached shares' is (infer_cache_share.go)
//	placement  at a run's start, the picked seller's expected price and where its share of cached input came from,
//	           written into the run's first model_change
//
// It holds ids, times, counts and the name a program's manifest gives its agent, never a prompt or the program's name. It
// stays on the device, in no listing: a list of models is read by whoever may use the daemon, and a program's counts are
// the person's. A file that does not read is started again.
//
// Which seller serves a run is not decided here. A run stays with the seller its person picked until another seller's
// price can be checked against that seller itself (§6.6.1, infer_tee_seller.go), which this build has no reader for.

package sidecar

import (
	"cmp"
	"context"
	"encoding/json"
	"errors"
	"io"
	"math"
	"slices"
	"sync"
	"time"
)

// The book's directory and seal class in the network's store, and its file.
const (
	inferProgramUsageDirectory = "infer-program-usage"
	inferProgramUsageClass     = "infer-program-usage"
	inferProgramUsageFileName  = "runs"
)

// The file's format version: an identifier.
const inferProgramUsageVersion = 1

// The book's bounds.
type InferProgramUsageSettings struct {
	// The runs kept in all: 256.
	RunMaxCount int
	// The runs kept of one program's agent: 3, the one running and its last two.
	ProgramRunMaxCount int
	// The days a run is kept after its last counted call: 90, so a monthly program still finds its last run.
	WindowDayCount int
	// The largest file the reader takes: 1 MiB. A larger one does not read.
	FileMaxByteCount int64
}

// The defaults, the only place one is set.
func DefaultInferProgramUsageSettings() *InferProgramUsageSettings {
	return &InferProgramUsageSettings{
		RunMaxCount:        256,
		ProgramRunMaxCount: 3,
		WindowDayCount:     90,
		FileMaxByteCount:   1024 * 1024,
	}
}

// Which program's agent a run's turns count for. The zero program is a run of none, found again by its run alone.
type inferProgramUse struct {
	program Id
	agent   string
}

// One run's counts.
type inferProgramRun struct {
	Run     Id     `json:"run"`
	Program Id     `json:"program"`
	Agent   string `json:"agent,omitempty"`
	// When its first and its last call were counted, in milliseconds since the epoch.
	StartedAt    int64  `json:"started_at"`
	UsedAt       int64  `json:"used_at"`
	InputTokens  uint64 `json:"input_tokens"`
	CachedTokens uint64 `json:"cached_tokens"`
	OutputTokens uint64 `json:"output_tokens"`
}

// The counts as one call's usage.
func (self *inferProgramRun) usage() *InferUsage {
	return &InferUsage{InputTokens: self.InputTokens, CachedTokens: self.CachedTokens, OutputTokens: self.OutputTokens}
}

// The file.
type inferProgramUsageFile struct {
	Version int                `json:"version"`
	Runs    []*inferProgramRun `json:"runs"`
}

// A file the book cannot read.
var errInferProgramUsageFile = errors.New("the device's program usage file does not read")

// See the file header. Safe for concurrent use: each count reads, adds and rewrites the file under stateLock.
type inferProgramUsageBook struct {
	settings *InferProgramUsageSettings
	clock    Clock
	// looked up at each use, so a network enrolled after the router was built is found
	store func() (SidecarStore, error)
	log   Logger

	stateLock sync.Mutex
}

// A book over store; nil settings take the defaults, a nil clock real time.
func newInferProgramUsageBook(settings *InferProgramUsageSettings, clock Clock, store func() (SidecarStore, error), log Logger) *inferProgramUsageBook {
	if settings == nil {
		settings = DefaultInferProgramUsageSettings()
	}
	if clock == nil {
		clock = RealClock{}
	}
	if log == nil {
		log = NewNoopLogger()
	}
	return &inferProgramUsageBook{settings: settings, clock: clock, store: store, log: log}
}

// The book of sidecar's own network.
func newSidecarProgramUsageBook(sidecar *Sidecar, settings *InferSettings) *inferProgramUsageBook {
	return newInferProgramUsageBook(settings.ProgramUsage, sidecar.clock, func() (SidecarStore, error) {
		return sidecar.LocalStore().Directory(inferProgramUsageDirectory, inferProgramUsageClass)
	}, sidecar.log)
}

// Counts one call of a run's turns. A failure to read or write the store is logged and counts nothing: an estimate never
// fails a call.
func (self *inferProgramUsageBook) count(call *InferCall, usage *InferUsage) {
	if usage == nil || call == nil || call.Request == nil || call.Request.programUse == nil || call.Request.RunId == nil {
		return
	}
	if err := self.add(*call.Request.RunId, *call.Request.programUse, usage); err != nil {
		self.log.Infof("[infer]the run's usage was not counted: %v", err)
	}
}

// Adds one call's usage to its run's. A file that does not read is started again.
func (self *inferProgramUsageBook) add(runId Id, use inferProgramUse, usage *InferUsage) error {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	store, err := self.store()
	if err != nil {
		return err
	}
	file, err := self.readWithLock(store)
	if err != nil {
		self.log.Infof("[infer]the program usage file is started again: %v", err)
		file = &inferProgramUsageFile{Version: inferProgramUsageVersion}
	}
	now := self.clock.Now()
	index := slices.IndexFunc(file.Runs, func(run *inferProgramRun) bool { return run.Run == runId })
	if index < 0 {
		file.Runs = append(file.Runs, &inferProgramRun{Run: runId, Program: use.program, Agent: use.agent, StartedAt: now.UnixMilli()})
		index = len(file.Runs) - 1
	}
	run := file.Runs[index]
	run.UsedAt = now.UnixMilli()
	run.InputTokens = inferUsageSum(run.InputTokens, usage.InputTokens)
	run.CachedTokens = inferUsageSum(run.CachedTokens, usage.CachedTokens)
	run.OutputTokens = inferUsageSum(run.OutputTokens, usage.OutputTokens)
	file.Runs = self.kept(file.Runs, now)
	return self.writeWithLock(store, file)
}

// The runs within the bounds, the newest used first.
func (self *inferProgramUsageBook) kept(runs []*inferProgramRun, now time.Time) []*inferProgramRun {
	first := now.Add(-time.Duration(max(self.settings.WindowDayCount, 1)) * 24 * time.Hour).UnixMilli()
	counts := map[inferProgramUse]int{}
	slices.SortStableFunc(runs, func(a, b *inferProgramRun) int { return cmp.Compare(b.UsedAt, a.UsedAt) })
	kept := slices.DeleteFunc(runs, func(run *inferProgramRun) bool {
		use := inferProgramUse{program: run.Program, agent: run.Agent}
		if run.UsedAt < first || use.program != (Id{}) && self.settings.ProgramRunMaxCount <= counts[use] {
			return true
		}
		counts[use]++
		return false
	})
	return kept[:min(len(kept), max(self.settings.RunMaxCount, 1))]
}

// What the book holds for a run about to start: the counts of the first of runs it knows, the run itself and then the one
// it continues, and those of its program's agent's last other run, the one that started last. Nil for each it lacks.
func (self *inferProgramUsageBook) history(runs []Id, use inferProgramUse) (own *InferUsage, last *InferUsage, err error) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	store, err := self.store()
	if err != nil {
		return nil, nil, err
	}
	file, err := self.readWithLock(store)
	if err != nil {
		return nil, nil, err
	}
	kept := self.kept(file.Runs, self.clock.Now())
	for _, runId := range runs {
		if index := slices.IndexFunc(kept, func(run *inferProgramRun) bool { return run.Run == runId }); 0 <= index && own == nil {
			own = kept[index].usage()
		}
	}
	var newest *inferProgramRun
	for _, run := range kept {
		if use.program != (Id{}) && run.Program == use.program && run.Agent == use.agent && !slices.Contains(runs, run.Run) &&
			(newest == nil || newest.StartedAt < run.StartedAt) {
			newest = run
		}
	}
	if newest != nil {
		last = newest.usage()
	}
	return own, last, nil
}

// The file as stored, an empty one where none is.
func (self *inferProgramUsageBook) readWithLock(store SidecarStore) (*inferProgramUsageFile, error) {
	reader, err := store.Open(inferProgramUsageFileName)
	if errors.Is(err, ErrSidecarStoreAbsent) {
		return &inferProgramUsageFile{Version: inferProgramUsageVersion}, nil
	}
	if err != nil {
		return nil, err
	}
	defer reader.Close()
	data, err := io.ReadAll(io.LimitReader(reader, self.settings.FileMaxByteCount+1))
	if err != nil {
		return nil, err
	}
	file := &inferProgramUsageFile{}
	if self.settings.FileMaxByteCount < int64(len(data)) || json.Unmarshal(data, file) != nil || file.Version != inferProgramUsageVersion ||
		slices.Contains(file.Runs, nil) {
		return nil, errInferProgramUsageFile
	}
	return file, nil
}

// Swaps file in whole.
func (self *inferProgramUsageBook) writeWithLock(store SidecarStore, file *inferProgramUsageFile) error {
	data, err := json.Marshal(file)
	if err != nil {
		return err
	}
	writer, err := store.Create(inferProgramUsageFileName)
	if err != nil {
		return err
	}
	defer writer.Close()
	if _, err := writer.Write(data); err != nil {
		return err
	}
	return writer.Commit()
}

// Where a placement's share of cached input came from.
const (
	InferPlacementFromRun     = "run"
	InferPlacementFromProgram = "program"
	InferPlacementFromBench   = "bench"
)

// The first model_change's member that holds the run's placement.
const harnessPlacementMember = "placement"

// E for a run at its start (§6.6.1): the tokens expected of it and their price at the seller it starts on. No charge
// follows from it.
type InferRunPlacement struct {
	Provider string `json:"provider"`
	// InferPlacementFromRun, InferPlacementFromProgram or InferPlacementFromBench: the first that has a share. Empty where
	// none has, which prices all input as uncached.
	From string `json:"from,omitempty"`
	// The input expected, and the part of it the share says comes from the cache; zero where neither the history nor the
	// release's projections say how large the run will be, which leaves no price.
	InputTokens  uint64 `json:"input_tokens"`
	CachedTokens uint64 `json:"cached_tokens"`
	OutputTokens uint64 `json:"output_tokens"`
	// The share itself, in parts per million.
	CachedPpm uint64 `json:"cached_ppm"`
	NanoUsd   uint64 `json:"nano_usd"`
}

// The run's estimate at entry's prices, nil for a model with no price of its own: a local one, a plan's or an attached
// session's.
func (self *InferTaskEstimate) placement(entry *InferCatalogEntry) *InferRunPlacement {
	if entry == nil || entry.Remote == nil || entry.Kind != InferCatalogKindTee && entry.Kind != InferCatalogKindDirect {
		return nil
	}
	h, from := self.cachedShare(entry.BenchCache, entry.HarnessStrength)
	placement := &InferRunPlacement{Provider: entry.Provider, From: from, InputTokens: self.InputTokens, OutputTokens: self.OutputTokens,
		CachedTokens: uint64(math.Round(h * float64(self.InputTokens))), CachedPpm: uint64(math.Round(h * 1_000_000))}
	placement.NanoUsd = uint64(math.Ceil(max(self.price(entry.Remote, entry.BenchCache, entry.HarnessStrength), 0)))
	return placement
}

// A finished task of this kind as the release projects it for model: the tokens of all its attempts, the failed ones too.
// Nil where the release projects none.
func (self *PickerTable) taskEstimate(task PickerTask, model string) *InferTaskEstimate {
	if self == nil {
		return nil
	}
	projection, ok := self.projected[pickerCellId{Task: task, Combination: model}]
	if !ok || projection.Central.SuccessPpm <= 0 {
		return nil
	}
	tokens := projection.Central.Counts.Worker.Tokens
	each := func(count float64) uint64 {
		return uint64(math.Round(count * 1_000_000 / float64(projection.Central.SuccessPpm)))
	}
	return &InferTaskEstimate{TaskType: string(task), InputTokens: each(float64(tokens.Fresh) + float64(tokens.Read) + float64(tokens.Write)),
		OutputTokens: each(float64(tokens.Output)), Solved: 1}
}

// Prices a finished task of this kind on each model listed, at the catalog's prices today and the model's own signed h, and
// names the least expensive TEE seller. The multiples beside them stay the release's, at its frozen prices (§40.5).
func (self *InferModelsListing) placeTask(table *PickerTable, task PickerTask) {
	best := 0.0
	for _, entry := range self.Entries {
		price, ok := entry.ProjectedSolvedTaskNanoUsd(table.taskEstimate(task, entry.Name))
		if !ok || entry.Remote == nil {
			continue
		}
		entry.SolvedTaskNanoUsd = &price
		if entry.Kind == InferCatalogKindTee && !entry.Probe.Refuses() && (self.TaskPlacement == "" || price < best) {
			self.TaskPlacement, best = entry.Name, price
		}
	}
}

// A run about to start: its ids, itself first and then the one it continues, its program's agent and its task type.
type inferRunStart struct {
	runs []Id
	use  inferProgramUse
	task string
}

// A router whose device keeps the history a run's price is estimated from.
type harnessPlacementRouter interface {
	placeRun(ctx context.Context, start inferRunStart, selection *InferCatalogResolution) *InferRunPlacement
}

// The placement of start on the seller its person picked. The tokens are the run's own, else its program's last run's,
// else the release's projection for the task type.
func (self *harnessSidecarRouter) placeRun(ctx context.Context, start inferRunStart, selection *InferCatalogResolution) *InferRunPlacement {
	if selection == nil || selection.Entry == nil {
		return nil
	}
	infer, err := sidecarComputeComponent[sidecarInfer](self.sidecar, computeInferComponentName)
	if err != nil || infer.programs == nil {
		return nil
	}
	estimate := &InferTaskEstimate{Solved: 1}
	table, err := self.sidecar.pickerTable()
	if err != nil {
		self.sidecar.log.Infof("[infer]the run is placed without the release's projections: %v", err)
	}
	if projected := table.taskEstimate(PickerTask(start.task), selection.Entry.Name(selection.Entry.DefaultEffort)); projected != nil {
		estimate = projected
	}
	estimate.TaskType = start.task
	estimate.Run, estimate.PreviousRun, err = infer.programs.history(start.runs, start.use)
	if err != nil {
		self.sidecar.log.Infof("[infer]the run is placed without its history: %v", err)
	}
	for _, usage := range []*InferUsage{estimate.Run, estimate.PreviousRun} {
		if inferUsageShares(usage) {
			estimate.InputTokens, estimate.OutputTokens = usage.InputTokens, usage.OutputTokens
			break
		}
	}
	return estimate.placement(selection.Entry)
}

// The agent's program and name as its turns count, never its registered name, which a second one beside it changes.
func (self *harnessAgent) programUse() *inferProgramUse {
	use := &inferProgramUse{agent: self.spec.Name}
	if self.spec.Program != nil {
		use.program = *self.spec.Program
	}
	return use
}

// The run's placement as it starts, nil where its router keeps no history. A continued run's own history is the run's it
// continues.
func (self *harnessAgent) placement(ctx context.Context, selection *InferCatalogResolution, continuation *HarnessContinuation) *InferRunPlacement {
	router, ok := self.harness.router.(harnessPlacementRouter)
	if !ok {
		return nil
	}
	start := inferRunStart{runs: []Id{self.run.Id()}, use: *self.programUse(), task: cmp.Or(self.spec.Task, string(PickerChat))}
	if continuation != nil {
		start.runs = append(start.runs, continuation.ParentRunId)
	}
	return router.placeRun(ctx, start, selection)
}
