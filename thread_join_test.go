//go:build !ios_extension && !sidecar_http && !js && !ios && !android && !sdk_mobile_bind && !windows

package sidecar

import (
	"slices"
	"testing"
	"time"
)

// Two devices that each changed one version of a thread leave one thread all the same: a decision stands over an
// observation and a close over what is open, whichever came later, and the next version written settles the fork.
func TestThreadVersionsWrittenApartAreJoined(t *testing.T) {
	const decided = 1
	closed := func(state ThreadState, text string) func(*Thread) {
		return func(thread *Thread) {
			thread.State = state
			thread.Close = &ThreadClose{By: ThreadCloserPerson, AtMillis: decided, Evidence: ThreadEvidenceAnswer, Text: text}
		}
	}
	seen := func(thread *Thread) { thread.SeenMillis += 1000; thread.Title = "Seen again" }
	waiting := func(thread *Thread) { thread.DropMillis, thread.Next = decided, "Drop waits for sam-laptop" }
	for _, test := range []struct {
		name string
		// what each device wrote after the version both had, the first device first
		first  []func(*Thread)
		second []func(*Thread)
		state  ThreadState
		title  string
		next   string
		waits  bool
		forked bool
	}{
		{name: "a close, then an observation", first: []func(*Thread){closed(ThreadStateFinished, "yes")}, second: []func(*Thread){seen}, state: ThreadStateFinished, title: "A branch"},
		{name: "an observation, then a close", first: []func(*Thread){seen}, second: []func(*Thread){closed(ThreadStateDropped, "no")}, state: ThreadStateDropped, title: "A branch"},
		{name: "a close, then a waiting drop", first: []func(*Thread){closed(ThreadStateFinished, "yes")}, second: []func(*Thread){waiting}, state: ThreadStateFinished, title: "A branch"},
		{name: "two closes alike", first: []func(*Thread){closed(ThreadStateFinished, "yes")}, second: []func(*Thread){closed(ThreadStateFinished, "yes")}, state: ThreadStateFinished, title: "A branch"},
		{name: "two closes that differ", first: []func(*Thread){closed(ThreadStateFinished, "yes")}, second: []func(*Thread){closed(ThreadStateFinished, "no")}, state: ThreadStateFinished, title: "A branch", forked: true},
		{name: "a waiting drop, then an observation", first: []func(*Thread){waiting}, second: []func(*Thread){seen}, state: ThreadStateOpen, title: "Seen again", next: "Drop waits for sam-laptop", waits: true, forked: true},
		{name: "two observations alike", first: []func(*Thread){seen}, second: []func(*Thread){seen}, state: ThreadStateOpen, title: "Seen again"},
	} {
		clock := newHarnessTestClock()
		store, log := newThreadTestStore(clock)
		ctx, holder := t.Context(), NewId()
		filed := threadActionFixture(t, store, &Thread{
			Kind: ThreadKindWork, What: ThreadWhatUnmerged, Title: "A branch", Why: "The agent's words",
			Source: ThreadSource{Kind: ThreadSourceFolder, Folder: "/home/example/src", SidecarId: &holder}, Where: ThreadWhere{Repository: "/home/example/src/app", Branch: "feature"},
		})
		ends := []Id{}
		for _, changes := range [][]func(*Thread){test.first, test.second} {
			held := filed
			for _, change := range changes {
				clock.Advance(time.Second)
				thread := held.Thread.Clone()
				change(thread)
				written, err := store.Put(ctx, &ThreadPutArgs{Thread: thread, Replaces: held})
				if err != nil {
					t.Fatalf("%s: %v", test.name, err)
				}
				held = written
			}
			ends = append(ends, held.EntryId)
		}
		joined, err := store.Get(ctx, filed.Thread.Id)
		if err != nil || joined.Forked != test.forked || joined.Thread.State != test.state || joined.Thread.Title != test.title ||
			joined.Thread.Next != test.next || (joined.Thread.DropMillis != 0) != test.waits {
			t.Errorf("%s: joined %+v %+v, %v", test.name, joined, joined.Thread, err)
			continue
		}

		settled, err := store.settle(ctx, joined)
		if err != nil || settled.Forked != (test.forked && !test.state.Counted()) || settled.Pending || settled.Thread.State != test.state ||
			settled.Thread.Title != test.title || (settled.Thread.DropMillis != 0) != test.waits {
			t.Errorf("%s: settled %+v, %v", test.name, settled, err)
			continue
		}
		clock.Advance(time.Second)
		next, err := store.Change(ctx, filed.Thread.Id, RecordSourceObserved, func(thread *Thread) error { thread.Why = "Written after"; return nil })
		if err != nil {
			t.Fatalf("%s: %v", test.name, err)
		}
		versions, _, err := log.read(ctx, store.Settings())
		if err != nil {
			t.Fatal(err)
		}
		if before := threadVersionsBefore(versions, next.EntryId); !before[ends[0]] || !before[ends[1]] {
			t.Errorf("%s: the next version leaves one of the two standing", test.name)
		}
		if after, err := store.Get(ctx, filed.Thread.Id); err != nil || after.Forked || len(after.Beside) != 0 || after.EntryId != next.EntryId || after.Thread.Why != "Written after" {
			t.Errorf("%s: after the next version %+v, %v", test.name, after, err)
		}
	}
}

// A drop that its holder answered by asking again does not come back with a version another device wrote while it waited.
func TestThreadDropAskedAgainStaysAnsweredAcrossAFork(t *testing.T) {
	clock := newHarnessTestClock()
	store, _ := newThreadTestStore(clock)
	ctx, holder := t.Context(), NewId()
	filed := threadActionFixture(t, store, &Thread{
		Kind: ThreadKindWork, What: ThreadWhatUnmerged, Title: "A branch",
		Source: ThreadSource{Kind: ThreadSourceFolder, Folder: "/home/example/src", SidecarId: &holder}, Where: ThreadWhere{Repository: "/home/example/src/app", Branch: "feature"},
	})
	put := func(held *ThreadVersion, change func(*Thread)) *ThreadVersion {
		clock.Advance(time.Second)
		thread := held.Thread.Clone()
		change(thread)
		written, err := store.Put(ctx, &ThreadPutArgs{Thread: thread, Replaces: held})
		if err != nil {
			t.Fatal(err)
		}
		return written
	}
	dropped := put(filed, func(thread *Thread) { thread.DropMillis = 1 })
	put(dropped, func(thread *Thread) { thread.DropMillis, thread.Next = 0, threadDropChanged })
	put(dropped, func(thread *Thread) { thread.SeenMillis += 1000 })
	if held, err := store.Get(ctx, filed.Thread.Id); err != nil || held.Thread.DropMillis != 0 || held.Thread.Next != threadDropChanged {
		t.Errorf("the drop waits again: %+v, %v", held.Thread, err)
	}
}

// A report of a problem made after the person closed it, by a run that had not seen the close, opens it again, and every
// run that reported it counts, on whichever side of the fork.
func TestThreadProblemReportedApartFromItsClose(t *testing.T) {
	clock := newHarnessTestClock()
	store, _ := newThreadTestStore(clock)
	ctx := t.Context()
	runs := []Id{NewId(), NewId(), NewId()}
	report := func(run Id) *Thread {
		return &Thread{Kind: ThreadKindProblem, Title: "The proxy refuses npm", Source: ThreadSource{Kind: ThreadSourceRun, RunId: &run}}
	}
	filed := threadActionFixture(t, store, report(runs[0]))
	put := func(source RecordSource, change func(*Thread)) {
		clock.Advance(time.Second)
		thread := filed.Thread.Clone()
		change(thread)
		if _, err := store.Put(ctx, &ThreadPutArgs{Thread: thread, Replaces: filed, Source: source}); err != nil {
			t.Fatal(err)
		}
	}
	put(RecordSourceObserved, func(thread *Thread) { thread.Source.RunId = &runs[1] })
	put(RecordSourceApprover, func(thread *Thread) {
		thread.State = ThreadStateFinished
		thread.Close = &ThreadClose{By: ThreadCloserPerson, AtMillis: 1, Evidence: ThreadEvidenceFinished, Text: "Fixed"}
	})
	if held, err := store.Get(ctx, filed.Thread.Id); err != nil || held.Thread.State != ThreadStateFinished {
		t.Fatalf("closed after a report: %+v, %v", held, err)
	}
	put(RecordSourceObserved, func(thread *Thread) { thread.Source.RunId = &runs[2] })
	held, err := store.Get(ctx, filed.Thread.Id)
	if err != nil || held.Thread.State != ThreadStateOpen || !held.Forked {
		t.Fatalf("reported after its close: %+v, %v", held, err)
	}
	for _, run := range runs {
		if !slices.Contains(held.ProblemRunIds, run) {
			t.Errorf("a reporting run is not counted: %v", held.ProblemRunIds)
		}
	}
}

// The person decides on a thread two devices changed: the sheet settles it first, and the act rests on that version.
func TestThreadDecisionOnAFork(t *testing.T) {
	clock := newHarnessTestClock()
	store, _ := newThreadTestStore(clock)
	h := &Harness{threads: &harnessThreads{store: store}}
	ctx := t.Context()
	filed := threadActionFixture(t, store, &Thread{Kind: ThreadKindQuestion, What: ThreadWhatProse, Title: "Should I merge it?", Source: ThreadSource{Kind: ThreadSourceRun}})
	for _, why := range []string{"left device", "right device"} {
		clock.Advance(time.Second)
		thread := filed.Thread.Clone()
		thread.Why = why
		if _, err := store.Put(ctx, &ThreadPutArgs{Thread: thread, Replaces: filed}); err != nil {
			t.Fatal(err)
		}
	}
	choice := &ThreadChoice{Verb: ThreadDrop, Id: threadReviewId(filed.Thread.Id)}
	sheet, err := h.PreviewThread(ctx, choice)
	if err != nil {
		t.Fatal(err)
	}
	if err := h.ApplyThread(ctx, choice, sheet.Digest, SidecarActConfirmed); err != nil {
		t.Fatal(err)
	}
	if held, err := store.Get(ctx, filed.Thread.Id); err != nil || held.Forked || held.Thread.State != ThreadStateDropped || held.Thread.Why != "right device" {
		t.Fatalf("the dropped thread %+v, %v", held, err)
	}
}
