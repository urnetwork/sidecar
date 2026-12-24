//go:build !js && !ios && !android && !sdk_mobile_bind

// The run store's index by harness process (DESIGN-COMPUTE §53.3): lookups that read no run files, right after every
// change, a restart, a write that failed either way, and a reused process id.

package sidecar

import (
	"context"
	"errors"
	"io"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
)

// A store that counts the files it opens and may fail a commit or a read.
type runIndexTestStore struct {
	SidecarStore
	faults *runIndexTestFaults
}

// What the stores of one test share.
type runIndexTestFaults struct {
	openCount atomic.Int64

	stateLock sync.Mutex
	// fails the next commit, after the file was swapped in where taken
	commitErr   error
	commitTaken bool
	openErrs    map[string]error
}

func (self *runIndexTestStore) Directory(name string, class string) (SidecarStore, error) {
	store, err := self.SidecarStore.Directory(name, class)
	if err != nil {
		return nil, err
	}
	return &runIndexTestStore{SidecarStore: store, faults: self.faults}, nil
}

func (self *runIndexTestStore) Open(name string) (io.ReadCloser, error) {
	self.faults.openCount.Add(1)
	err := func() error {
		self.faults.stateLock.Lock()
		defer self.faults.stateLock.Unlock()
		return self.faults.openErrs[name]
	}()
	if err != nil {
		return nil, err
	}
	return self.SidecarStore.Open(name)
}

func (self *runIndexTestStore) Create(name string) (SidecarStoreWriter, error) {
	writer, err := self.SidecarStore.Create(name)
	if err != nil {
		return nil, err
	}
	return &runIndexTestWriter{SidecarStoreWriter: writer, faults: self.faults}, nil
}

type runIndexTestWriter struct {
	SidecarStoreWriter
	faults *runIndexTestFaults
}

func (self *runIndexTestWriter) Commit() error {
	err, taken := func() (error, bool) {
		self.faults.stateLock.Lock()
		defer self.faults.stateLock.Unlock()
		err := self.faults.commitErr
		self.faults.commitErr = nil
		return err, self.faults.commitTaken
	}()
	if err == nil {
		return self.SidecarStoreWriter.Commit()
	}
	if taken {
		if err := self.SidecarStoreWriter.Commit(); err != nil {
			return err
		}
	}
	return err
}

// A run store on a counting store over instance.
func newRunIndexTestStore(t *testing.T, instance *SidecarInstance, clock Clock) (*RunStore, *runIndexTestFaults) {
	t.Helper()
	faults := &runIndexTestFaults{openErrs: map[string]error{}}
	runs, err := NewRunStore(&runIndexTestStore{SidecarStore: instance.Store(&testNetworkId), faults: faults}, defaultSidecarMcpSettings(), clock)
	if err != nil {
		t.Fatal(err)
	}
	return runs, faults
}

// Creates a run of the process.
func createRunIndexTestRun(t *testing.T, runs *RunStore, processId int, startMillis int64) Id {
	t.Helper()
	runId := NewId()
	if err := runs.Create(t.Context(), &RunFile{RunId: runId, Harness: "claude", ProcessId: processId, ProcessStartMillis: startMillis}); err != nil {
		t.Fatal(err)
	}
	return runId
}

// Fails unless the process's runs are want.
func checkRunIndex(t *testing.T, runs *RunStore, processId int, startMillis int64, want ...Id) {
	t.Helper()
	runIds, err := runs.processRuns(t.Context(), []runProcess{{processId: processId, startMillis: startMillis}})
	if err != nil {
		t.Fatal(err)
	}
	slices.SortFunc(want, func(a Id, b Id) int { return strings.Compare(a.String(), b.String()) })
	if !slices.Equal(runIds, want) {
		t.Fatalf("process %d@%d has runs %v, not %v", processId, startMillis, runIds, want)
	}
}

// A caller's run is found with no file read, however many runs there are, and stays right through every change.
func TestRunIndexFindsCallersRunWithoutReading(t *testing.T) {
	instance, _, clock := newTestRunStoreOn(t, NewSidecarMemoryBackend())
	runs, faults := newRunIndexTestStore(t, instance, clock)
	const runCount = 50
	runIds := []Id{}
	for i := range runCount {
		runIds = append(runIds, createRunIndexTestRun(t, runs, 1000+i, 1))
	}
	reused := createRunIndexTestRun(t, runs, 1007, 2)
	checkRunIndex(t, runs, 1007, 1, runIds[7])

	// a restarted daemon reads each file once, whatever the last one was doing when it stopped
	runs, faults = newRunIndexTestStore(t, instance, clock)
	checkRunIndex(t, runs, 1007, 1, runIds[7])
	if count := faults.openCount.Load(); count != runCount+1 {
		t.Fatalf("the first lookup read %d files of %d", count, runCount+1)
	}
	faults.openCount.Store(0)
	table := testProcessTable{}
	table.add(1007, 1, 1, "claude")
	table.add(2000, 1007, 9, "ur")
	found := []Id{}
	for range 100 {
		found = found[:0]
		if err := ancestorRunsOn(t.Context(), runs, table, DefaultSidecarSettings().Ingest, 2000, func(runId Id) error {
			found = append(found, runId)
			return nil
		}); err != nil {
			t.Fatal(err)
		}
	}
	if count := faults.openCount.Load(); count != 0 || !slices.Equal(found, []Id{runIds[7]}) {
		t.Fatalf("100 lookups read %d files and found %v", count, found)
	}
	checkRunIndex(t, runs, 1007, 2, reused)
	checkRunIndex(t, runs, 1007, 3)

	// a run that moves is found at its new process alone, and a new run at once
	if err := runs.SetProcess(t.Context(), runIds[7], ProcessIdentity{Pid: 5000, StartMillis: 5}); err != nil {
		t.Fatal(err)
	}
	checkRunIndex(t, runs, 1007, 1)
	added := createRunIndexTestRun(t, runs, 5000, 5)
	checkRunIndex(t, runs, 5000, 5, runIds[7], added)
	if err := runs.Taint(t.Context(), added, RunTaintWebTool); err != nil {
		t.Fatal(err)
	}
	checkRunIndex(t, runs, 5000, 5, runIds[7], added)

	// a swept run is gone
	if err := runs.Covered(t.Context(), added, 1, 2, 1); err != nil {
		t.Fatal(err)
	}
	if removed, err := runs.Sweep(t.Context()); err != nil || removed != 1 {
		t.Fatalf("the sweep removed %d: %v", removed, err)
	}
	checkRunIndex(t, runs, 5000, 5, runIds[7])
}

// A write that fails is read back at the next lookup, whether or not its file was swapped in.
func TestRunIndexSettlesAFailedWrite(t *testing.T) {
	refused := errors.New("the sync failed")
	for _, taken := range []bool{false, true} {
		instance, _, clock := newTestRunStoreOn(t, NewSidecarMemoryBackend())
		runs, faults := newRunIndexTestStore(t, instance, clock)
		runId := createRunIndexTestRun(t, runs, 10, 1)
		checkRunIndex(t, runs, 10, 1, runId)
		faults.stateLock.Lock()
		faults.commitErr, faults.commitTaken = refused, taken
		faults.stateLock.Unlock()
		if err := runs.SetProcess(t.Context(), runId, ProcessIdentity{Pid: 20, StartMillis: 2}); !errors.Is(err, refused) {
			t.Fatalf("the failed write answered %v", err)
		}
		faults.openCount.Store(0)
		if taken {
			checkRunIndex(t, runs, 10, 1)
			checkRunIndex(t, runs, 20, 2, runId)
		} else {
			checkRunIndex(t, runs, 10, 1, runId)
			checkRunIndex(t, runs, 20, 2)
		}
		if count := faults.openCount.Load(); count != 1 {
			t.Fatalf("two lookups after a failed write read %d files", count)
		}
	}
}

// A file that does not read names no process, and is found again once it reads.
func TestRunIndexReadsAnUnreadableFileAgain(t *testing.T) {
	instance, first, clock := newTestRunStoreOn(t, NewSidecarMemoryBackend())
	runId := createRunIndexTestRun(t, first, 10, 1)
	runs, faults := newRunIndexTestStore(t, instance, clock)
	faults.openErrs[runFileName(runId)] = ErrSidecarStoreFailed
	checkRunIndex(t, runs, 10, 1)
	checkRunIndex(t, runs, 10, 1)
	faults.stateLock.Lock()
	delete(faults.openErrs, runFileName(runId))
	faults.stateLock.Unlock()
	checkRunIndex(t, runs, 10, 1, runId)
}

// A lookup while the keychain is locked is an error, not an answer of no runs.
func TestRunIndexLockedIsAnError(t *testing.T) {
	instance, runs, _ := newTestRunStoreOn(t, NewSidecarMemoryBackend())
	createRunIndexTestRun(t, runs, 10, 1)
	checkRunIndex(t, runs, 11, 1)
	instance.Lock()
	if runIds, err := runs.processRuns(t.Context(), []runProcess{{processId: 11, startMillis: 1}}); !errors.Is(err, ErrSidecarStoreLocked) {
		t.Fatalf("a locked lookup answered %v, %v", runIds, err)
	}
}

// Lookups beside creates, moves and sweeps end on what the files say.
func TestRunIndexAgreesWithFilesUnderConcurrentChange(t *testing.T) {
	instance, first, clock := newTestRunStoreOn(t, NewSidecarMemoryBackend())
	for i := range 8 {
		createRunIndexTestRun(t, first, 1+i%3, 1)
	}
	runs, _ := newRunIndexTestStore(t, instance, clock)
	ctx := context.Background()
	workers := sync.WaitGroup{}
	for worker := range 4 {
		workers.Go(func() {
			for i := range 25 {
				runId := NewId()
				if err := runs.Create(ctx, &RunFile{RunId: runId, Harness: "claude", ProcessId: 1 + i%3, ProcessStartMillis: 1}); err != nil {
					t.Error(err)
				}
				if err := runs.SetProcess(ctx, runId, ProcessIdentity{Pid: 1 + (i+worker)%3, StartMillis: 1}); err != nil {
					t.Error(err)
				}
				if i%5 == 0 {
					if err := runs.Covered(ctx, runId, 1, 1, 1); err != nil {
						t.Error(err)
					}
				}
			}
		})
	}
	workers.Go(func() {
		for i := range 60 {
			if _, err := runs.processRuns(ctx, []runProcess{{processId: 1 + i%3, startMillis: 1}}); err != nil {
				t.Error(err)
			}
			if i%20 == 0 {
				if _, err := runs.Sweep(ctx); err != nil {
					t.Error(err)
				}
			}
		}
	})
	workers.Wait()
	files, err := runs.List(ctx)
	if err != nil {
		t.Fatal(err)
	}
	for processId := 1; processId <= 3; processId += 1 {
		want := []Id{}
		for _, file := range files {
			if file.ProcessId == processId {
				want = append(want, file.RunId)
			}
		}
		checkRunIndex(t, runs, processId, 1, want...)
	}
}
