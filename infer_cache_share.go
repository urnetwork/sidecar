//go:build !ios_extension && !sidecar_http

// Each model's cached share on this device (DESIGN-SECOND-PASS.md entry 25 §50.5, §50.13; D-CACHE-1, D-CACHE-24): the
// router counts every call's usage here as its engine or path reports it, the Harness's and the gateway's alike, so
// Settings › Models and `ur compute spend` can show each model's h on this device over the last 30 days.
//
//	counts   per UTC day and model (the canonical name without its effort, <provider>-<model>): the calls, all their
//	         input, the cache's reads and its writes, as each call's usage reported them, saturating at the type's top
//	share    a model's h over the window is its reads summed over its input summed (InferCacheHitRate), never a mean
//	         of days or calls
//	file     infer-cache-share/days in the network's sealed store (SidecarStore: authenticated, swapped in whole at
//	         Commit): its format's version, then the days, each its UTC day number and its models; rewritten whole
//	         at each call's usage, the days past the window dropped
//	bound    InferCacheShareSettings.WindowDayCount days of InferCacheShareSettings.ModelMaxCount models each; a call
//	         of a model past the day's bound is not counted
//
// It stays on the device: no request to a URnetwork server carries it. A file that does not read is reported by the
// reader, and the next call's count starts it again. Before the Sidecar enrolls there is no store, and nothing is
// counted.
//
// Safe for concurrent use: each count reads, adds and rewrites the file under stateLock.

package sidecar

import (
	"cmp"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"slices"
	"sync"
	"time"
)

// The book's directory and seal class in the network's store, and its file.
const (
	inferCacheShareDirectory = "infer-cache-share"
	inferCacheShareClass     = "infer-cache-share"
	inferCacheShareFileName  = "days"
)

// The file's format version: an identifier.
const inferCacheShareVersion = 1

// The book's bounds.
type InferCacheShareSettings struct {
	// The days a share covers, today among them: 30, Settings › Models' window (§50.13). Days before it are dropped.
	WindowDayCount int
	// The models one day counts: 64. A call of another model that day is not counted.
	ModelMaxCount int
	// The largest file the reader takes: 1 MiB, far past WindowDayCount × ModelMaxCount counts. A larger one does not
	// read.
	FileMaxByteCount int64
}

// The defaults, the only place one is set.
func DefaultInferCacheShareSettings() *InferCacheShareSettings {
	return &InferCacheShareSettings{
		WindowDayCount:   30,
		ModelMaxCount:    64,
		FileMaxByteCount: 1024 * 1024,
	}
}

// One model's counts on this device, over a day or the window.
type InferCacheShare struct {
	// <provider>-<model>, the canonical name without its effort.
	Model            string `json:"model"`
	Calls            uint64 `json:"calls"`
	InputTokens      uint64 `json:"input_tokens"`
	CachedTokens     uint64 `json:"cached_tokens"`
	CacheWriteTokens uint64 `json:"cache_write_tokens"`
}

// The model's h: its reads over its input.
func (self *InferCacheShare) HitRate() float64 {
	return InferCacheHitRate(self.CachedTokens, self.InputTokens)
}

// usage's counts added, saturating.
func (self *InferCacheShare) add(other *InferCacheShare) {
	self.Calls = inferUsageSum(self.Calls, other.Calls)
	self.InputTokens = inferUsageSum(self.InputTokens, other.InputTokens)
	self.CachedTokens = inferUsageSum(self.CachedTokens, other.CachedTokens)
	self.CacheWriteTokens = inferUsageSum(self.CacheWriteTokens, other.CacheWriteTokens)
}

// One UTC day's counts by model.
type inferCacheShareDay struct {
	// Days since 1970-01-01 UTC.
	Day    int64              `json:"day"`
	Models []*InferCacheShare `json:"models"`
}

// The file.
type inferCacheShareFile struct {
	Version int                   `json:"version"`
	Days    []*inferCacheShareDay `json:"days"`
}

// A file the book cannot read.
var errInferCacheShareFile = errors.New("the device's cache share file does not read")

// See the file header.
type inferCacheShareBook struct {
	settings *InferCacheShareSettings
	clock    Clock
	// the store the file lives in, looked up at each count, so a network enrolled after the router was built is found
	store func() (SidecarStore, error)
	log   Logger

	stateLock sync.Mutex
}

// A book over store; nil settings take the defaults, a nil clock real time.
func newInferCacheShareBook(settings *InferCacheShareSettings, clock Clock, store func() (SidecarStore, error), log Logger) *inferCacheShareBook {
	if settings == nil {
		settings = DefaultInferCacheShareSettings()
	}
	if clock == nil {
		clock = RealClock{}
	}
	if log == nil {
		log = NewNoopLogger()
	}
	return &inferCacheShareBook{settings: settings, clock: clock, store: store, log: log}
}

// The day number of at, in UTC.
func inferCacheShareDayOf(at time.Time) int64 {
	return at.UTC().Unix() / (24 * 60 * 60)
}

// The model a call's counts go under: its entry's provider and model, without the effort.
func inferCacheShareModel(call *InferCall) string {
	if call == nil || call.Entry == nil {
		return ""
	}
	return call.Entry.Provider + "-" + call.Entry.Model
}

// Counts one call's usage under its model today. A failure to read or write the store is logged and counts nothing:
// a statistic never fails a call.
func (self *inferCacheShareBook) count(call *InferCall, usage *InferUsage) {
	model := inferCacheShareModel(call)
	if usage == nil || model == "" {
		return
	}
	if err := self.add(model, usage); err != nil {
		self.log.Infof("[infer]the call's cache share was not counted: %v", err)
	}
}

// The count under stateLock: the file read (started again where it does not read), the days past the window dropped,
// usage added under model today, and the file rewritten.
func (self *inferCacheShareBook) add(model string, usage *InferUsage) error {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	store, err := self.store()
	if err != nil {
		return err
	}
	file, err := self.readWithLock(store)
	if err != nil {
		self.log.Infof("[infer]the cache share file is started again: %v", err)
		file = &inferCacheShareFile{Version: inferCacheShareVersion}
	}
	today := inferCacheShareDayOf(self.clock.Now())
	file.Days = self.windowDays(file.Days, today)
	var day *inferCacheShareDay
	if 0 < len(file.Days) && file.Days[len(file.Days)-1].Day == today {
		day = file.Days[len(file.Days)-1]
	} else {
		day = &inferCacheShareDay{Day: today}
		file.Days = append(file.Days, day)
	}
	index := slices.IndexFunc(day.Models, func(share *InferCacheShare) bool { return share.Model == model })
	if index < 0 {
		if self.settings.ModelMaxCount <= len(day.Models) {
			return fmt.Errorf("today already counts %d models", len(day.Models))
		}
		day.Models = append(day.Models, &InferCacheShare{Model: model})
		index = len(day.Models) - 1
	}
	day.Models[index].add(&InferCacheShare{Calls: 1, InputTokens: usage.InputTokens, CachedTokens: usage.CachedTokens,
		CacheWriteTokens: usage.CacheWriteTokens})
	return self.writeWithLock(store, file)
}

// days within the window ending today, oldest first; a day after today, from a clock that moved back, is kept.
func (self *inferCacheShareBook) windowDays(days []*inferCacheShareDay, today int64) []*inferCacheShareDay {
	first := today - int64(max(self.settings.WindowDayCount, 1)) + 1
	kept := slices.DeleteFunc(slices.Clone(days), func(day *inferCacheShareDay) bool { return day == nil || day.Day < first })
	slices.SortStableFunc(kept, func(a, b *inferCacheShareDay) int { return cmp.Compare(a.Day, b.Day) })
	return kept
}

// Each model's counts over the window ending today, by model name; none where nothing was counted.
func (self *inferCacheShareBook) shares() ([]*InferCacheShare, error) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	store, err := self.store()
	if err != nil {
		return nil, err
	}
	file, err := self.readWithLock(store)
	if err != nil {
		return nil, err
	}
	byModel := map[string]*InferCacheShare{}
	for _, day := range self.windowDays(file.Days, inferCacheShareDayOf(self.clock.Now())) {
		for _, share := range day.Models {
			if share == nil || share.Model == "" {
				continue
			}
			sum, ok := byModel[share.Model]
			if !ok {
				sum = &InferCacheShare{Model: share.Model}
				byModel[share.Model] = sum
			}
			sum.add(share)
		}
	}
	shares := []*InferCacheShare{}
	for _, share := range byModel {
		shares = append(shares, share)
	}
	slices.SortFunc(shares, func(a, b *InferCacheShare) int { return cmp.Compare(a.Model, b.Model) })
	return shares, nil
}

// The file as stored, an empty one where none is.
func (self *inferCacheShareBook) readWithLock(store SidecarStore) (*inferCacheShareFile, error) {
	reader, err := store.Open(inferCacheShareFileName)
	if errors.Is(err, ErrSidecarStoreAbsent) {
		return &inferCacheShareFile{Version: inferCacheShareVersion}, nil
	}
	if err != nil {
		return nil, err
	}
	defer reader.Close()
	data, err := io.ReadAll(io.LimitReader(reader, self.settings.FileMaxByteCount+1))
	if err != nil {
		return nil, err
	}
	if self.settings.FileMaxByteCount < int64(len(data)) {
		return nil, errInferCacheShareFile
	}
	file := &inferCacheShareFile{}
	if json.Unmarshal(data, file) != nil || file.Version != inferCacheShareVersion {
		return nil, errInferCacheShareFile
	}
	return file, nil
}

// Swaps file in whole.
func (self *inferCacheShareBook) writeWithLock(store SidecarStore, file *inferCacheShareFile) error {
	data, err := json.Marshal(file)
	if err != nil {
		return err
	}
	writer, err := store.Create(inferCacheShareFileName)
	if err != nil {
		return err
	}
	defer writer.Close()
	if _, err := writer.Write(data); err != nil {
		return err
	}
	return writer.Commit()
}

// Each model's cached share on this device over the last InferCacheShareSettings.WindowDayCount days, today among
// them, by model name (entry 25 §50.13: Settings › Models' "each model's cached share on this device over 30 days"):
// its calls, input, reads and writes, whose HitRate is the one h. Errs where the router is not constructed, before the
// Sidecar enrolls, and where the book's file does not read.
func (self *Sidecar) InferCacheShares() ([]*InferCacheShare, error) {
	infer, err := sidecarComputeComponent[sidecarInfer](self, computeInferComponentName)
	if err != nil {
		return nil, err
	}
	if infer.shares == nil {
		return nil, fmt.Errorf("%w: no cache share book", ErrComputeComponentUnavailable)
	}
	return infer.shares.shares()
}
