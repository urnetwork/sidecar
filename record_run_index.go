// The run store's index by harness process (DESIGN-COMPUTE §53.3): finding a caller's run reads no files. It is memory
// alone and holds only what a run file says, so there is nothing of it to recover.
//
//	start      a restarted or crashed daemon's first lookup reads each file once
//	change     a run is indexed again, under its own lock, after each write of its file
//	unsettled  a write or removal that failed may or may not have reached the disk, so that run's file is read again at
//	           the next lookup, and at each after it until it reads; an unreadable file names no process, as before
//	reuse      a process is its pid and its start time, so a pid used again finds no earlier run

package sidecar

import (
	"context"
	"errors"
	"slices"
	"strings"
	"sync"
)

// A run's harness process: ProcessIdentity's fields, on every build.
type runProcess struct {
	processId   int
	startMillis int64
}

// A run file's process, false for a run with none known.
func runProcessOf(run *RunFile) (runProcess, bool) {
	return runProcess{processId: run.ProcessId, startMillis: run.ProcessStartMillis}, 0 < run.ProcessId
}

// The runs of each harness process, as their files say.
type runProcessIndex struct {
	// one load or settle at a time; taken before a run's lock
	settleLock sync.Mutex

	stateLock sync.Mutex
	// every file was read once, or written since
	loaded          bool
	processRunIds   map[runProcess]map[Id]bool
	runIdProcesses  map[Id]runProcess
	unsettledRunIds map[Id]bool
}

// An empty index, not loaded.
func newRunProcessIndex() *runProcessIndex {
	return &runProcessIndex{processRunIds: map[runProcess]map[Id]bool{}, runIdProcesses: map[Id]runProcess{},
		unsettledRunIds: map[Id]bool{}}
}

// Takes what run's file says. The caller holds the run's lock.
func (self *runProcessIndex) set(run *RunFile) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.removeWithLock(run.RunId)
	process, known := runProcessOf(run)
	if !known {
		return
	}
	runIds := self.processRunIds[process]
	if runIds == nil {
		runIds = map[Id]bool{}
		self.processRunIds[process] = runIds
	}
	runIds[run.RunId] = true
	self.runIdProcesses[run.RunId] = process
}

// Drops a run whose file is gone. The caller holds the run's lock.
func (self *runProcessIndex) remove(runId Id) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.removeWithLock(runId)
}

// Drops runId's entry.
func (self *runProcessIndex) removeWithLock(runId Id) {
	delete(self.unsettledRunIds, runId)
	process, ok := self.runIdProcesses[runId]
	if !ok {
		return
	}
	delete(self.runIdProcesses, runId)
	delete(self.processRunIds[process], runId)
	if len(self.processRunIds[process]) == 0 {
		delete(self.processRunIds, process)
	}
}

// Has runId's file read again at the next lookup.
func (self *runProcessIndex) unsettle(runId Id) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.unsettledRunIds[runId] = true
}

// The runs to read before a lookup answers, and whether every file was read once.
func (self *runProcessIndex) unsettled() (runIds []Id, loaded bool) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	for runId := range self.unsettledRunIds {
		runIds = append(runIds, runId)
	}
	return runIds, self.loaded
}

// The runs of any of processes.
func (self *runProcessIndex) find(processes []runProcess) []Id {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	runIds := []Id{}
	for _, process := range processes {
		for runId := range self.processRunIds[process] {
			if !slices.Contains(runIds, runId) {
				runIds = append(runIds, runId)
			}
		}
	}
	return runIds
}

// The runs whose files name one of processes, by run id. Locked or unlistable files are an error, as a caller that
// cannot find its run must not go on as having none.
func (self *RunStore) processRuns(ctx context.Context, processes []runProcess) ([]Id, error) {
	if gate, ok := self.store.(interface{ requireOpen() error }); ok {
		if err := gate.requireOpen(); err != nil {
			return nil, err
		}
	}
	if err := self.settleProcesses(ctx); err != nil {
		return nil, err
	}
	runIds := self.processIndex.find(processes)
	slices.SortFunc(runIds, func(a Id, b Id) int { return strings.Compare(runFileName(a), runFileName(b)) })
	return runIds, nil
}

// Loads the index at its first use, and reads again each run whose last write is not known to have taken.
func (self *RunStore) settleProcesses(ctx context.Context) error {
	if runIds, loaded := self.processIndex.unsettled(); loaded && len(runIds) == 0 {
		return nil
	}
	self.processIndex.settleLock.Lock()
	defer self.processIndex.settleLock.Unlock()
	runIds, loaded := self.processIndex.unsettled()
	if !loaded {
		entries, err := self.store.List("")
		if err != nil {
			return err
		}
		for _, entry := range entries {
			if runId, err := ParseId(entry.Name); err == nil && runFileName(runId) == entry.Name {
				runIds = append(runIds, runId)
			}
		}
	}
	for _, runId := range runIds {
		if err := ctx.Err(); err != nil {
			return err
		}
		self.settleProcess(runId)
	}
	self.processIndex.stateLock.Lock()
	defer self.processIndex.stateLock.Unlock()
	self.processIndex.loaded = true
	return nil
}

// Indexes a run by its file as it is now.
func (self *RunStore) settleProcess(runId Id) {
	lock := self.runLock(runId)
	lock.Lock()
	defer lock.Unlock()
	run, err := self.Get(runId)
	switch {
	case err == nil:
		self.processIndex.set(run)
	case errors.Is(err, ErrSidecarStoreAbsent):
		self.processIndex.remove(runId)
	default:
		self.processIndex.remove(runId)
		self.processIndex.unsettle(runId)
	}
}
