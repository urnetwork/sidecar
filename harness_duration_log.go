//go:build !ios_extension && !sidecar_http

// The device's duration log across restarts (§35.10, §35.11): one sealed file
// beside the open runs, of each step's, run's and review's measured time. It
// names a model, a host and a kind of step, never the work.
package sidecar

import (
	"cmp"
	"encoding/json"
	"errors"
	"io"
	"maps"
	"slices"
	"time"
)

// The one file of the log.
const harnessDurationLogName = "log"

// The version a log is written in. Another version starts a new log.
const harnessDurationLogVersion = 1

// A finished step's actual time as a percentage of its estimate. The entry of
// the run's record it came from counts once.
type harnessDurationRow struct {
	Id      string    `json:"id"`
	End     time.Time `json:"end"`
	Percent int       `json:"percent"`
}

// One key's rows, oldest first.
type harnessDurationSeries struct {
	Key  harnessDurationKey   `json:"key"`
	Rows []harnessDurationRow `json:"rows"`
}

// The log as the device keeps it.
type harnessDurationDocument struct {
	Version int                     `json:"version"`
	Steps   []harnessDurationSeries `json:"steps,omitempty"`
	Reviews []time.Duration         `json:"reviews,omitempty"`
	Runs    []int                   `json:"runs,omitempty"`
}

// The log's place in the device's sealed registry.
type harnessDurationLog struct {
	open      *harnessStoreOpenRuns
	log       Logger
	byteCount int
	loaded    bool
}

// Nil where the Harness keeps no registry, and then the history lasts as long as the process.
func newHarnessDurationLog(openRuns HarnessOpenRuns, byteCount int, log Logger) *harnessDurationLog {
	open, ok := openRuns.(*harnessStoreOpenRuns)
	if !ok || open == nil || byteCount <= 0 {
		return nil
	}
	return &harnessDurationLog{open: open, log: log, byteCount: byteCount}
}

// Opens the log's directory under the run registry.
func (self *harnessDurationLog) store() (SidecarStore, error) {
	store, err := self.open.store()
	if err != nil {
		return nil, err
	}
	return store.Directory("durations", "")
}

// Reads the log. A device with none has an empty one.
func (self *harnessDurationLog) read() (*harnessDurationDocument, error) {
	store, err := self.store()
	if err != nil {
		return nil, err
	}
	reader, err := store.Open(harnessDurationLogName)
	if errors.Is(err, ErrSidecarStoreAbsent) {
		return &harnessDurationDocument{Version: harnessDurationLogVersion}, nil
	}
	if err != nil {
		return nil, err
	}
	defer reader.Close()
	encoded, err := io.ReadAll(io.LimitReader(reader, int64(self.byteCount)+1))
	if err != nil && !errors.Is(err, ErrSidecarStoreFailed) {
		return nil, err
	}
	document := &harnessDurationDocument{}
	if err != nil || len(encoded) > self.byteCount || json.Unmarshal(encoded, document) != nil || document.Version != harnessDurationLogVersion {
		// a cut or foreign file holds no measure to keep, so the log starts again
		return &harnessDurationDocument{Version: harnessDurationLogVersion}, nil
	}
	return document, nil
}

// Replaces the log, letting go of the series unused for longest where it is over its size.
func (self *harnessDurationLog) write(document *harnessDurationDocument) error {
	encoded, err := json.Marshal(document)
	for err == nil && len(encoded) > self.byteCount && len(document.Steps) > 0 {
		document.Steps = document.Steps[1:]
		encoded, err = json.Marshal(document)
	}
	if err != nil {
		return err
	}
	store, err := self.store()
	if err != nil {
		return err
	}
	writer, err := store.Create(harnessDurationLogName)
	if err != nil {
		return err
	}
	defer writer.Close()
	if _, err := writer.Write(encoded); err != nil {
		return err
	}
	return writer.Commit()
}

// Takes up what the device measured before this process, once. While the
// device's store can't be opened, the log waits and nothing replaces it.
func (self *harnessDurationHistory) loadWithLock(count int) {
	if self.log == nil || self.log.loaded || count <= 0 {
		return
	}
	document, err := self.log.read()
	if err != nil {
		self.log.log.Warningf("[harness]the device's duration log was not read: %v", err)
		return
	}
	self.log.loaded = true
	if self.samples == nil {
		self.samples = map[harnessDurationKey][]harnessDurationRow{}
	}
	if self.seen == nil {
		self.seen = map[string]bool{}
	}
	for _, series := range document.Steps {
		rows := slices.DeleteFunc(series.Rows, func(row harnessDurationRow) bool {
			return row.Id == "" || row.Percent < 1 || self.seen[row.Id]
		})
		for _, row := range rows {
			self.seen[row.Id] = true
		}
		rows = append(rows, self.samples[series.Key]...)
		slices.SortStableFunc(rows, func(a, b harnessDurationRow) int { return a.End.Compare(b.End) })
		self.samples[series.Key] = rows[max(0, len(rows)-count):]
	}
	self.reviews = append(document.Reviews, self.reviews...)
	self.reviews = self.reviews[max(0, len(self.reviews)-count):]
	self.runs = append(document.Runs, self.runs...)
	self.runs = self.runs[max(0, len(self.runs)-count):]
}

// Keeps what the device has measured. A failure costs a later start this measure and nothing else.
func (self *harnessDurationHistory) saveWithLock() {
	if self.log == nil || !self.log.loaded {
		return
	}
	document := &harnessDurationDocument{Version: harnessDurationLogVersion, Reviews: self.reviews, Runs: self.runs}
	for _, key := range slices.SortedFunc(maps.Keys(self.samples), func(a, b harnessDurationKey) int {
		return cmp.Or(cmp.Compare(a.Model, b.Model), cmp.Compare(a.Host, b.Host), cmp.Compare(a.Kind, b.Kind))
	}) {
		if rows := self.samples[key]; len(rows) > 0 {
			document.Steps = append(document.Steps, harnessDurationSeries{Key: key, Rows: rows})
		}
	}
	slices.SortStableFunc(document.Steps, func(a, b harnessDurationSeries) int {
		return a.Rows[len(a.Rows)-1].End.Compare(b.Rows[len(b.Rows)-1].End)
	})
	if err := self.log.write(document); err != nil {
		self.log.log.Warningf("[harness]the device's duration log was not kept: %v", err)
	}
}
