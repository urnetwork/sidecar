//go:build sidecar_testhooks && !ios_extension && !sidecar_http && !js

// What a push and a run's close wait for (DESIGN-COMPUTE §53.2), with the log's sync barrier telling when each stands at
// it.

package sidecar_test

import (
	"errors"
	"slices"
	"sync"
	"sync/atomic"
	"testing"

	"github.com/urnetwork/sidecar"
)

// An entry reaches EVS only once it is durable: with a sync held, a flush pushes nothing of what waits for it.
func TestRecordPushesOnlyWhatIsDurable(t *testing.T) {
	world := newTestManyWorld(t)
	run := testSessionRun()
	first, err := world.toolCall(run, 0)
	if err != nil {
		t.Fatal(err)
	}
	if err := world.record.Flush(t.Context()); err != nil {
		t.Fatal(err)
	}
	var isHeld atomic.Bool
	waiting := make(chan struct{}, 1)
	sidecar.SetTestHooks(&sidecar.TestHooks{Barrier: func(name string, key string) {
		if name == "state.log.sync.before" && isHeld.Load() {
			select {
			case waiting <- struct{}{}:
			default:
			}
		}
	}})
	t.Cleanup(func() { sidecar.SetTestHooks(nil) })
	syncing, release := make(chan struct{}), make(chan struct{})
	world.disk.OnAppendSync(sync.OnceFunc(func() {
		close(syncing)
		<-release
	}), nil)
	answered := make(chan error, 1)
	var second *sidecar.SessionJournaled
	go func() {
		journaled, err := world.toolCall(run, 1)
		second = journaled
		answered <- err
	}()
	<-syncing
	isHeld.Store(true)
	pushedBefore := world.device.tap.pushCount()
	flushed := make(chan error, 1)
	go func() { flushed <- world.record.Flush(t.Context()) }()
	// the flush waits for the entry's sync too; one that did not would push it and return
	select {
	case <-waiting:
	case err := <-flushed:
		t.Fatalf("a flush ended with an entry's sync held, after %d pushes: %v", world.device.tap.pushCount()-pushedBefore, err)
	}
	if pushed := world.device.tap.pushCount(); pushed != pushedBefore {
		t.Errorf("%d pushes while the entry's sync is held", pushed-pushedBefore)
	}
	close(release)
	if err := <-answered; err != nil {
		t.Fatal(err)
	}
	if err := <-flushed; err != nil {
		t.Fatal(err)
	}
	world.disk.OnAppendSync(nil, nil)
	world.check("after the sync", []*sidecar.SessionRun{run}, map[sidecar.Id][]*sidecar.SessionJournaled{run.RunId: {first, second}})
	kinds := []sidecar.RecordKind{}
	_, _, entries := world.stored()
	for _, entry := range entries {
		kinds = append(kinds, entry.Kind())
	}
	if want := []sidecar.RecordKind{sidecar.RecordKindSessionEntry, sidecar.RecordKindToolCall, sidecar.RecordKindSessionEntry, sidecar.RecordKindToolCall}; !slices.Equal(kinds, want) {
		t.Errorf("the entries in order: %v", kinds)
	}
}

// A closed run's state is freed only once its newest node is durable: read again before that, the files would not name
// the node, and the run would take its key twice and refuse its children.
func TestSessionJournalReleaseWaitsForItsAppend(t *testing.T) {
	world := newTestManyWorld(t)
	run := testSessionRun()
	first, err := world.toolCall(run, 0)
	if err != nil {
		t.Fatal(err)
	}
	var isHeld atomic.Bool
	waiting := make(chan struct{}, 1)
	sidecar.SetTestHooks(&sidecar.TestHooks{Barrier: func(name string, key string) {
		if name == "state.log.sync.before" && isHeld.Load() {
			select {
			case waiting <- struct{}{}:
			default:
			}
		}
	}})
	t.Cleanup(func() { sidecar.SetTestHooks(nil) })
	syncing, release := make(chan struct{}), make(chan struct{})
	world.disk.OnAppendSync(sync.OnceFunc(func() {
		close(syncing)
		<-release
	}), nil)
	answered := make(chan error, 1)
	var second *sidecar.SessionJournaled
	go func() {
		journaled, err := world.toolCall(run, 1)
		second = journaled
		answered <- err
	}()
	<-syncing
	isHeld.Store(true)
	freed := make(chan struct{})
	go func() {
		defer close(freed)
		sidecar.NewHarnessRecordForTest(t, world.record, world.journal).Forget(run)
	}()
	select {
	case <-waiting:
	case <-freed:
		t.Error("the state was freed with its newest node's sync held")
	}
	close(release)
	if err := <-answered; err != nil {
		t.Fatal(err)
	}
	<-freed
	world.disk.OnAppendSync(nil, nil)
	if _, err := world.toolCall(run, 1); !errors.Is(err, sidecar.ErrSessionNodeRefused) {
		t.Errorf("the freed run took its node twice: %v", err)
	}
	third, err := world.toolCall(run, 2)
	if err != nil {
		t.Fatal(err)
	}
	world.check("after the free", []*sidecar.SessionRun{run}, map[sidecar.Id][]*sidecar.SessionJournaled{run.RunId: {first, second, third}})
}
