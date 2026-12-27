//go:build !ios_extension && !sidecar_http && !js

package sidecar

import (
	"context"
	"encoding/json"
	"errors"
	"maps"
	"slices"
	"strconv"
	"testing"
	"time"
)

// The seqs of some events as encoded.
func testWatchSeqs(t *testing.T, events []json.RawMessage) []uint64 {
	t.Helper()
	seqs := []uint64{}
	for _, raw := range events {
		event := &HarnessEvent{}
		if err := json.Unmarshal(raw, event); err != nil {
			t.Fatal(err)
		}
		seqs = append(seqs, event.Seq)
	}
	return seqs
}

// A log of eventCount events at most, and what adds the next count of them for one agent.
func testWatchLog(t *testing.T, eventCount int) (view *harnessViewLog, agentId Id, add func(count int), seqNow func() uint64) {
	t.Helper()
	settings := *DefaultHarnessSettings()
	settings.DaemonViewEventCount = eventCount
	view = newHarnessViewLog(&settings)
	view.keepAll()
	agentId = NewId()
	seq := uint64(0)
	return view, agentId, func(count int) {
		for range count {
			seq += 1
			event := NewHarnessAgentStartEvent()
			event.Agent, event.Seq = agentId.String(), seq
			view.add(agentId, event)
		}
	}, func() uint64 { return seq }
}

// A watch from 0 begins at the oldest event kept and says so. Any other cursor whose next event is gone is refused, as is
// one the agent has not reached.
func TestHarnessWatchBeginsAtTheOldestKept(t *testing.T) {
	view, agentId, add, seqNow := testWatchLog(t, 4)
	add(3)
	whole, ok := view.beginWatch(agentId, seqNow(), 0)
	if !ok || whole.after != 0 || whole.next != 3 || !slices.Equal(testWatchSeqs(t, harnessEventJournalEncode(whole.backlog)), []uint64{1, 2, 3}) {
		t.Fatalf("a whole log began at %+v", whole)
	}
	add(7)
	late, ok := view.beginWatch(agentId, seqNow(), 0)
	if !ok || late.after != 6 || late.next != 10 || !slices.Equal(testWatchSeqs(t, harnessEventJournalEncode(late.backlog)), []uint64{7, 8, 9, 10}) {
		t.Fatalf("a log without its first events began at %+v", late)
	}
	for after, want := range map[uint64]bool{1: false, 5: false, 6: true, 9: true, 10: true, 11: false} {
		start, ok := view.beginWatch(agentId, seqNow(), after)
		if ok != want || ok && (start.after != after || start.next != after || len(start.backlog) != 0) {
			t.Fatalf("after %d: %v %+v, want %v", after, ok, start, want)
		}
	}
	// an agent that ran before the log was there has none of its events
	otherId := NewId()
	if none, ok := view.beginWatch(otherId, 40, 0); !ok || none.after != 40 || none.next != 40 || len(none.backlog) != 0 {
		t.Fatalf("an agent whose events were not kept began at %+v", none)
	}
}

// A watch from now on begins with the oldest dialog that still waits on the person, and past the last event where none does
// or the log has let go of it.
func TestHarnessWatchFromNowHasWhatWaits(t *testing.T) {
	view, agentId, _, _ := testWatchLog(t, 16)
	seq := uint64(0)
	say := func(event *HarnessEvent) {
		seq += 1
		event.Agent, event.Seq = agentId.String(), seq
		view.add(agentId, event)
	}
	one, two := &HarnessUiRequest{Id: "one", Method: HarnessUiConfirm}, &HarnessUiRequest{Id: "two", Method: HarnessUiConfirm}
	check := func(what string, want uint64, requests ...*HarnessUiRequest) {
		t.Helper()
		if after := view.beginNow(agentId, seq, requests); after != want {
			t.Errorf("%s: it begins after %d of %d, want %d", what, after, seq, want)
		}
	}
	say(NewHarnessAgentStartEvent())
	say(NewHarnessAgentStartEvent())
	check("nothing waits", 2)
	check("one is about to be said", 2, one)
	say(NewHarnessUiRequestEvent(one))
	say(NewHarnessAgentStartEvent())
	say(NewHarnessUiRequestEvent(two))
	check("two wait", 2, one, two)
	check("the first is answered, and not said to be", 4, two)
	say(NewHarnessUiResponseEvent(&HarnessUiResponse{Id: "one", Cancelled: true}))
	check("the first is said to be answered", 4, one, two)
	for range 16 {
		say(NewHarnessAgentStartEvent())
	}
	check("it is gone from the log", seq, two)
	if after := view.beginNow(NewId(), 40, []*HarnessUiRequest{two}); after != 40 {
		t.Errorf("an agent whose events were not kept begins after %d", after)
	}
}

// What is dropped once a watch has begun was already taken with its start: all of the log may go, and nothing is missed.
func TestHarnessWatchBacklogOutlivesTheLog(t *testing.T) {
	view, agentId, add, seqNow := testWatchLog(t, 4)
	add(10)
	start, ok := view.beginWatch(agentId, seqNow(), 0)
	if !ok || start.after != 6 {
		t.Fatalf("began at %+v", start)
	}
	add(4)
	if oldest, _ := view.beginWatch(agentId, seqNow(), 0); oldest.after != 10 {
		t.Fatal("the log kept what the test drops")
	}
	seqs := testWatchSeqs(t, harnessEventJournalEncode(start.backlog))
	read := view.read(agentId, start.next, 100, 1<<20)
	if read.gap {
		t.Fatal("a second gap")
	}
	seqs = append(seqs, testWatchSeqs(t, read.events)...)
	if !slices.Equal(seqs, []uint64{7, 8, 9, 10, 11, 12, 13, 14}) {
		t.Fatalf("got %v", seqs)
	}
}

// A backlog is sent a reply's worth at a time, in order and each event once, however large one of them is.
func TestHarnessWatchBacklogInPieces(t *testing.T) {
	view, agentId, add, seqNow := testWatchLog(t, 16)
	add(10)
	start, ok := view.beginWatch(agentId, seqNow(), 0)
	if !ok || len(start.backlog) != 10 {
		t.Fatalf("began at %+v", start)
	}
	for _, limit := range []struct{ events, bytes, pieces int }{{events: 3, bytes: 1 << 20, pieces: 4}, {events: 512, bytes: 1, pieces: 10}, {events: 512, bytes: 1 << 20, pieces: 1}} {
		seqs, pieceCount := []uint64{}, 0
		for rest := slices.Clone(start.backlog); 0 < len(rest); pieceCount += 1 {
			var taken []harnessEventJournalRead
			taken, rest = harnessEventJournalTake(rest, limit.events, limit.bytes)
			seqs = append(seqs, testWatchSeqs(t, harnessEventJournalEncode(taken))...)
		}
		if pieceCount != limit.pieces || !slices.Equal(seqs, []uint64{1, 2, 3, 4, 5, 6, 7, 8, 9, 10}) {
			t.Errorf("%+v: %v in %d pieces", limit, seqs, pieceCount)
		}
	}
}

// The start another device says is taken only for what was asked, and an earlier version's silence as no gap.
func TestHarnessWatchStartsOfReply(t *testing.T) {
	a, b := NewId().String(), NewId().String()
	starts := func(name string, seq uint64) string {
		return `{"starts":{` + strconv.Quote(name) + `:` + strconv.FormatUint(seq, 10) + `}}`
	}
	for name, test := range map[string]struct {
		data   string
		agents []string
		from   map[string]uint64
		want   map[string]uint64
	}{
		"silent":           {data: "", agents: []string{a}, from: map[string]uint64{a: 0}, want: map[string]uint64{a: 0}},
		"null":             {data: "null", agents: []string{a}, from: map[string]uint64{a: 7}, want: map[string]uint64{a: 7}},
		"later":            {data: starts(a, 6), agents: []string{a}, from: map[string]uint64{a: 0}, want: map[string]uint64{a: 6}},
		"live edge":        {data: starts(b, 6), want: map[string]uint64{b: 6}},
		"cursor kept":      {data: starts(a, 7), agents: []string{a}, from: map[string]uint64{a: 7}, want: map[string]uint64{a: 7}},
		"cursor moved":     {data: starts(a, 9), agents: []string{a}, from: map[string]uint64{a: 7}},
		"cursor back":      {data: starts(a, 0), agents: []string{a}, from: map[string]uint64{a: 7}},
		"not asked for":    {data: starts(b, 0), agents: []string{a}, from: map[string]uint64{a: 0}},
		"not an id":        {data: starts("all", 0)},
		"not a start":      {data: `{"starts":{"` + a + `":-1}}`, agents: []string{a}},
		"not even a reply": {data: `[]`, agents: []string{a}},
	} {
		options := &HarnessWatchOptions{Agents: test.agents, From: test.from}
		got := map[string]uint64(nil)
		start, ok := harnessWatchStartOf(json.RawMessage(test.data), options)
		if ok {
			got = start.seqs(options)
		}
		if ok != (test.want != nil) || ok && !maps.Equal(got, test.want) {
			t.Errorf("%s: %v %v, want %v", name, got, ok, test.want)
		}
	}
}

// A view told that it had every event since the first is not resumed past ones that are gone; one told of a later start
// goes on from that start.
func TestHarnessManagementStarts(t *testing.T) {
	a := NewId().String()
	host := &harnessManagementHost{owners: map[*HarnessManagement]bool{}}
	watch := func(after uint64) *HarnessManagement {
		owner := &HarnessManagement{host: host, watch: &HarnessWatchOptions{Agents: []string{a}, From: map[string]uint64{a: after}}}
		host.owners[owner] = true
		return owner
	}
	begin := func(seq uint64) {
		t.Helper()
		if err := host.startWithLock(&harnessWatchStarted{Starts: map[string]uint64{a: seq}}, host.unionWithLock()); err != nil {
			t.Fatal(err)
		}
	}
	whole, resumed := watch(0), watch(9)
	if begin(0); whole.starts[a] != 0 || whole.watch.From[a] != 0 ||
		resumed.starts[a] != 9 || resumed.watch.From[a] != 9 {
		t.Fatalf("%v %v", whole.starts, resumed.starts)
	}
	if begin(6); !errors.Is(whole.ended, ErrHarnessRemoteMissed) || whole.watch != nil || resumed.ended != nil || resumed.watch == nil {
		t.Fatalf("a gap after a reconnect: %v %v", whole.ended, resumed.ended)
	}
	late := watch(0)
	if begin(6); late.starts[a] != 6 || late.watch.From[a] != 6 {
		t.Fatalf("%v %v", late.starts, late.watch.From)
	}
}

// Another device's session whose log has lost its first events: a watch from 0 is told where they begin and gets each one
// kept, then what follows. A cursor whose next event is gone is refused, over the management link and a session's.
func TestHarnessRemoteWatchStartsOverSsh(t *testing.T) {
	for _, management := range []bool{true, false} {
		devices := newTestSshDevices(t)
		testHarnessManagementHost(t, devices, false)
		h := devices.server.target
		settings := *h.settings
		settings.DaemonViewEventCount = 4
		h.settings = &settings
		h.viewLog()
		agentId, runId := devices.agent.id, devices.agent.run.Id()
		emit := func(count int) {
			t.Helper()
			for range count {
				if err := h.Emit(agentId, NewHarnessAgentStartEvent()); err != nil {
					t.Fatal(err)
				}
			}
		}
		emit(10)
		sessionId, mode := runId, HarnessRpcModeSession
		if management {
			sessionId, mode = Id{}, HarnessRpcModeManage
		}
		open := func() (session *HarnessRemoteSession, end func()) {
			t.Helper()
			ctx, conn, done := devices.connect(t)
			args, err := devices.local.openSession(ctx, conn, devices.desktop.sidecarId, sessionId, devices.sign)
			if err != nil {
				t.Fatal(err)
			}
			args.targetName, args.sessionId = "device:"+devices.desktop.sidecarId.String(), sessionId
			if session, err = newHarnessRemoteEndpoint(ctx, args, HarnessRpcCaller, mode); err != nil {
				t.Fatal(err)
			}
			return session, func() {
				session.Close()
				if err := <-done; err != nil {
					t.Fatal(err)
				}
			}
		}
		watch := func(session *HarnessRemoteSession, after uint64, deliver func(*HarnessEvent)) (uint64, error) {
			// the watch lives as long as the test, not as long as this call
			if !management {
				return session.WatchSession(t.Context(), &after, deliver)
			}
			name := agentId.String()
			starts, err := session.Watch(t.Context(), &HarnessWatchOptions{Agents: []string{name}, From: map[string]uint64{name: after}}, deliver)
			return starts[name], err
		}
		session, end := open()
		if start, err := watch(session, 3, func(*HarnessEvent) {}); !errors.Is(err, ErrHarnessRpcRefused) || errors.Is(err, ErrHarnessRemoteOutdated) {
			t.Fatalf("a cursor with a gap: %d %v", start, err)
		}
		end()
		session, end = open()
		seqs := make(chan uint64, 16)
		start, err := watch(session, 0, func(event *HarnessEvent) { seqs <- event.Seq })
		if err != nil || start != 6 {
			t.Fatalf("from 0: %d %v", start, err)
		}
		emit(2)
		for want := uint64(7); want <= 12; want += 1 {
			select {
			case seq := <-seqs:
				if seq != want {
					t.Fatalf("event %d, want %d", seq, want)
				}
			case <-session.closed:
				t.Fatal("the watch closed")
			case <-time.After(20 * time.Second):
				t.Fatalf("no event %d", want)
			}
		}
		end()
	}
}

// A device of an earlier version declines a watch from 0 once its first event is gone, and answers everything else: the
// person is told that it needs an update, and the session is not taken for ended.
func TestHarnessJoinedWatchOutdatedHost(t *testing.T) {
	core, devices, name, _, _ := testHarnessRemoteControl(t)
	lease := testJoinLease(t, devices)
	ctx, cancel := context.WithTimeout(t.Context(), 20*time.Second)
	defer cancel()
	control := core.NewHarnessRemoteControl(ctx)
	defer control.Close()
	agent := devices.agent.id.String()
	session := map[string]string{"session": devices.agent.run.Id().String()}
	joined, err := control.Call(ctx, testJoinParams(t, name, "", "join", session))
	if err != nil {
		t.Fatal(err)
	}
	h := devices.server.target
	stamper := h.stamper
	// without its events numbered a host declines every watch, as an earlier version does this one
	h.stamper = nil
	watch := func(after uint64) (*HarnessRemoteReply, error) {
		return control.Call(ctx, testJoinParams(t, name, joined.View, "watch", &HarnessWatchOptions{Agents: []string{agent}, From: map[string]uint64{agent: after}}))
	}
	if _, err := watch(0); !errors.Is(err, ErrHarnessRemoteOutdated) {
		t.Fatalf("an earlier version: %v", err)
	}
	if _, err := watch(5); err == nil || errors.Is(err, ErrHarnessRemoteOutdated) {
		t.Fatalf("a cursor with a gap: %v", err)
	}
	if _, err := control.Call(ctx, testJoinParams(t, name, joined.View, "join", session)); err != nil {
		t.Fatalf("the session was taken for ended: %v", err)
	}
	h.stamper = stamper
	reply, err := watch(0)
	if err != nil || reply.Starts[agent] != 0 || len(reply.Starts) != 1 {
		t.Fatalf("the same session updated: %+v %v", reply, err)
	}
	lease.cancel()
	<-lease.done
	if _, err := watch(0); err == nil || errors.Is(err, ErrHarnessRemoteOutdated) {
		t.Fatalf("a session that ended: %v", err)
	}
}
