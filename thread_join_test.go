//go:build !ios_extension && !sidecar_http && !js && !ios && !android && !sdk_mobile_bind && !windows

package sidecar

// Two versions of one thread, joined (thread_join.go).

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

// Of two decisions the later stands, by when the person made each: neither a version that only saw the thread nor the end
// of a Finish or of the work itself makes the earlier one later than it was.
func TestThreadLaterDecisionStandsWhateverCameAfterIt(t *testing.T) {
	finishing := func(thread *Thread) { thread.State, thread.DropMillis = ThreadStateFinishing, 0 }
	stopped := func(thread *Thread) { thread.State, thread.Next = ThreadStateOpen, threadFinishStopped }
	waiting := func(thread *Thread) { thread.DropMillis, thread.Next = 1, "Drop waits for sam-laptop" }
	seen := func(thread *Thread) { thread.SeenMillis += 1000 }
	gone := func(thread *Thread) {
		thread.State, thread.DropMillis = ThreadStateGoneUnmerged, 0
		thread.Close = &ThreadClose{By: ThreadCloserEvidence, AtMillis: 1, Evidence: ThreadEvidenceCleared}
	}
	back := func(thread *Thread) { thread.State, thread.Close = ThreadStateOpen, nil }
	type step struct {
		// the person's phone, or the laptop that holds the work
		phone  bool
		change func(*Thread)
	}
	for _, test := range []struct {
		name string
		// what both had seen before they parted, then what each wrote, in order
		both  []func(*Thread)
		steps []step
		state ThreadState
		waits bool
		next  string
	}{
		{name: "a drop after a Finish the laptop saw since", steps: []step{{change: finishing}, {phone: true, change: waiting}, {change: seen}},
			state: ThreadStateOpen, waits: true, next: "Drop waits for sam-laptop"},
		{name: "a drop after a Finish that stopped since", steps: []step{{change: finishing}, {phone: true, change: waiting}, {change: stopped}},
			state: ThreadStateOpen, waits: true, next: "Drop waits for sam-laptop"},
		{name: "a Finish after a drop, stopped since", steps: []step{{phone: true, change: waiting}, {change: finishing}, {change: stopped}},
			state: ThreadStateOpen, next: threadFinishStopped},
		{name: "a drop of work found gone and back since", steps: []step{{phone: true, change: waiting}, {change: gone}, {change: back}},
			state: ThreadStateOpen, waits: true, next: "Drop waits for sam-laptop"},
		{name: "a Finish that stopped, seen running since", both: []func(*Thread){finishing}, steps: []step{{change: stopped}, {phone: true, change: seen}},
			state: ThreadStateOpen, next: threadFinishStopped},
	} {
		clock := newHarnessTestClock()
		store, _ := newThreadTestStore(clock)
		ctx, holder := t.Context(), NewId()
		put := func(held *ThreadVersion, change func(*Thread)) *ThreadVersion {
			clock.Advance(time.Second)
			thread := held.Thread.Clone()
			change(thread)
			written, err := store.Put(ctx, &ThreadPutArgs{Thread: thread, Replaces: held})
			if err != nil {
				t.Fatalf("%s: %v", test.name, err)
			}
			return written
		}
		filed := threadActionFixture(t, store, &Thread{
			Kind: ThreadKindWork, What: ThreadWhatUnmerged, Title: "A branch",
			Source: ThreadSource{Kind: ThreadSourceFolder, Folder: "/home/example/src", SidecarId: &holder}, Where: ThreadWhere{Repository: "/home/example/src/app", Branch: "feature"},
		})
		for _, change := range test.both {
			filed = put(filed, change)
		}
		ends := map[bool]*ThreadVersion{false: filed, true: filed}
		for _, step := range test.steps {
			ends[step.phone] = put(ends[step.phone], step.change)
		}
		held, err := store.Get(ctx, filed.Thread.Id)
		if err != nil || held.Thread.State != test.state || (held.Thread.DropMillis != 0) != test.waits || held.Thread.Next != test.next {
			t.Errorf("%s: the thread reads %+v, %v", test.name, held.Thread, err)
		}
	}
}

// Which of two acts came later can't be told where the clock of one is told wrong: by a version its device had read, which
// names a later time, or by the store that took it long before. A drop that waits, which the device that holds the work
// carries out unseen, then stands over no other act, and still over what only saw the thread.
func TestThreadWaitingDropOfAWrongClockStandsOverNoOtherAct(t *testing.T) {
	waiting := func(thread *Thread) { thread.DropMillis, thread.Next = 1, "Drop waits for sam-laptop" }
	finishing := func(thread *Thread) { thread.State = ThreadStateFinishing }
	stopped := func(thread *Thread) { thread.State, thread.Next = ThreadStateOpen, threadFinishStopped }
	seen := func(thread *Thread) { thread.SeenMillis += 1000 }
	for _, test := range []struct {
		name string
		// what the person's phone wrote, then the laptop that holds the work, and how far each one's clock is off
		phone, laptop       []func(*Thread)
		phoneOff, laptopOff time.Duration
		waits               bool
	}{
		{name: "clocks that agree", laptop: []func(*Thread){finishing, stopped}, phone: []func(*Thread){waiting}, waits: true},
		{name: "a laptop behind", laptop: []func(*Thread){finishing, stopped}, phone: []func(*Thread){waiting}, laptopOff: -time.Hour},
		{name: "a phone behind", laptop: []func(*Thread){finishing, stopped}, phone: []func(*Thread){waiting}, phoneOff: -time.Hour},
		{name: "a phone ahead", laptop: []func(*Thread){finishing, stopped}, phone: []func(*Thread){waiting}, phoneOff: time.Hour},
		{name: "a phone behind, and a laptop that saw", laptop: []func(*Thread){seen}, phone: []func(*Thread){waiting}, phoneOff: -time.Hour, waits: true},
		{name: "a phone ahead, and a laptop that saw", laptop: []func(*Thread){seen}, phone: []func(*Thread){waiting}, phoneOff: time.Hour, waits: true},
	} {
		clock := newHarnessTestClock()
		store, log := newThreadTestStore(clock)
		ctx, holder := t.Context(), NewId()
		filed := threadActionFixture(t, store, &Thread{
			Kind: ThreadKindWork, What: ThreadWhatUnmerged, Title: "A branch",
			Source: ThreadSource{Kind: ThreadSourceFolder, Folder: "/home/example/src", SidecarId: &holder}, Where: ThreadWhere{Repository: "/home/example/src/app", Branch: "feature"},
		})
		for _, side := range []struct {
			changes []func(*Thread)
			off     time.Duration
		}{{changes: test.laptop, off: test.laptopOff}, {changes: test.phone, off: test.phoneOff}} {
			held := filed
			for _, change := range side.changes {
				clock.Advance(time.Second)
				thread := held.Thread.Clone()
				change(thread)
				written, err := store.Put(ctx, &ThreadPutArgs{Thread: thread, Replaces: held})
				if err != nil {
					t.Fatalf("%s: %v", test.name, err)
				}
				held = written
				// as its vault gives it: the time by the writer's clock, and whether its push told that one ahead
				log.versions[held.EntryId].TimeMillis += side.off.Milliseconds()
				log.versions[held.EntryId].Skewed = 0 < side.off
			}
		}
		held, err := store.Get(ctx, filed.Thread.Id)
		if err != nil || held.Thread.State != ThreadStateOpen || (held.Thread.DropMillis != 0) != test.waits || !held.Forked {
			t.Errorf("%s: the thread reads %+v, %v", test.name, held.Thread, err)
		}
	}
}

// Two devices settled the same fork, and on one of them the person then said Finish, which takes the place of the drop
// that waited: the drop does not come back with the other's version once that Finish stopped.
func TestThreadDecisionAfterTwoDevicesSettledStands(t *testing.T) {
	clock := newHarnessTestClock()
	store, _ := newThreadTestStore(clock)
	ctx, holder := t.Context(), NewId()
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
	filed := threadActionFixture(t, store, &Thread{
		Kind: ThreadKindWork, What: ThreadWhatUnmerged, Title: "A branch",
		Source: ThreadSource{Kind: ThreadSourceFolder, Folder: "/home/example/src", SidecarId: &holder}, Where: ThreadWhere{Repository: "/home/example/src/app", Branch: "feature"},
	})
	put(filed, func(thread *Thread) { thread.DropMillis = 1 })
	put(filed, func(thread *Thread) { thread.SeenMillis += 1000 })
	held, err := store.Get(ctx, filed.Thread.Id)
	if err != nil || !held.Forked || held.Thread.DropMillis == 0 {
		t.Fatalf("the drop beside a scan %+v, %v", held, err)
	}
	settled := put(held, func(*Thread) {})
	put(held, func(*Thread) {})
	finishing := put(settled, func(thread *Thread) { thread.State, thread.DropMillis = ThreadStateFinishing, 0 })
	put(finishing, func(thread *Thread) { thread.State, thread.Next = ThreadStateOpen, threadFinishStopped })
	if held, err := store.Get(ctx, filed.Thread.Id); err != nil || held.Thread.DropMillis != 0 || held.Thread.Next != threadFinishStopped {
		t.Errorf("the drop waits again: %+v, %v", held.Thread, err)
	}
}

// The person closed a problem after its last report. A device that had seen the reports alone settles them later, which
// reports nothing: the problem stays closed.
func TestThreadProblemStaysClosedBesideASettledFork(t *testing.T) {
	clock := newHarnessTestClock()
	store, _ := newThreadTestStore(clock)
	ctx := t.Context()
	filed := threadActionFixture(t, store, &Thread{Kind: ThreadKindProblem, Title: "The proxy refuses npm", Source: ThreadSource{Kind: ThreadSourceRun, RunId: new(NewId())}})
	put := func(held *ThreadVersion, source RecordSource, change func(*Thread)) *ThreadVersion {
		clock.Advance(time.Second)
		thread := held.Thread.Clone()
		change(thread)
		written, err := store.Put(ctx, &ThreadPutArgs{Thread: thread, Replaces: held, Source: source})
		if err != nil {
			t.Fatal(err)
		}
		return written
	}
	report := func(thread *Thread) {
		thread.Source.RunId = new(NewId())
		thread.ActivityMillis, thread.SeenMillis = clock.Now().UnixMilli(), clock.Now().UnixMilli()
	}
	first := put(filed, RecordSourceObserved, report)
	put(filed, RecordSourceObserved, report)
	reports, err := store.Get(ctx, filed.Thread.Id)
	if err != nil || !reports.Forked {
		t.Fatalf("two reports apart %+v, %v", reports, err)
	}
	put(first, RecordSourceApprover, func(thread *Thread) {
		thread.State, thread.ActivityMillis = ThreadStateFinished, clock.Now().UnixMilli()
		thread.Close = &ThreadClose{By: ThreadCloserPerson, AtMillis: clock.Now().UnixMilli(), Evidence: ThreadEvidenceFinished, Text: "Fixed"}
	})
	put(reports, RecordSourceObserved, func(*Thread) {})
	if held, err := store.Get(ctx, filed.Thread.Id); err != nil || held.Thread.State != ThreadStateFinished {
		t.Errorf("opened by no report: %+v, %v", held.Thread, err)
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
