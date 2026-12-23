//go:build !ios_extension && !sidecar_http

// Resolve nested and linked paths before declaring two writes independent.

package sidecar

import (
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

// Resolve nested and linked paths before declaring two writes independent.
func TestHarnessBusySeparateFolders(t *testing.T) {
	harnessSeparateFolders := func(one, other string) bool { return newHarnessFolder(one).apart(newHarnessFolder(other)) }
	root := t.TempDir()
	notes, site := filepath.Join(root, "notes"), filepath.Join(root, "site")
	child := filepath.Join(notes, "drafts")
	for _, folder := range []string{child, site} {
		if err := os.MkdirAll(folder, 0700); err != nil {
			t.Fatal(err)
		}
	}
	if !harnessSeparateFolders(child, site) || !harnessSeparateFolders(site, child) {
		t.Fatal("disjoint folders collided")
	}
	for _, folder := range []string{root, notes, child, "", filepath.Join(root, "missing")} {
		if harnessSeparateFolders(notes, folder) || harnessSeparateFolders(folder, notes) {
			t.Fatalf("unsafe separation %s", folder)
		}
	}
	if link := filepath.Join(root, "link"); os.Symlink(child, link) == nil && harnessSeparateFolders(notes, link) {
		t.Fatal("symlink hid nested directory")
	}
}

// Apply the adapter's capabilities and device limit even to an explicit choice.
func TestHarnessBusyAdmission(t *testing.T) {
	pool := NewHarnessSessionQueue(nil)
	facts := HarnessSessionFacts{Session: "claude", Busy: true, CanStart: true, CanPrompt: true, CanReadOnly: true, Program: NewId(), Thread: NewId(), Directory: t.TempDir()}
	other := t.TempDir()
	offer := func(request HarnessSessionRequest) HarnessSessionDecision {
		t.Helper()
		request.Id = NewId()
		decision, err := pool.Offer(facts, request)
		if err != nil {
			t.Fatal(err)
		}
		return decision
	}
	follow := offer(HarnessSessionRequest{Directory: other, Program: facts.Program, ReadOnly: true})
	if !follow.Queued || follow.Reason != "queued: it continues the current work" {
		t.Fatal(follow)
	}
	read := offer(HarnessSessionRequest{Directory: facts.Directory, ReadOnly: true})
	write := offer(HarnessSessionRequest{Directory: facts.Directory})
	separate := offer(HarnessSessionRequest{Directory: other})
	if !read.NewSession || !read.ReadOnly || write.NewSession || !write.Queued || !separate.NewSession {
		t.Fatalf("%#v %#v %#v", read, write, separate)
	}
	// a waiting run holds the session, and another session of the device holds nothing
	if !pool.Holds(facts.Session) || pool.Holds("codex") {
		t.Fatal("the waiting runs are not the session's own")
	}
	extra := offer(HarnessSessionRequest{Directory: t.TempDir()})
	if !extra.Queued || !strings.Contains(extra.Reason, "2 extra sessions") {
		t.Fatal(extra)
	}
	if _, err := pool.Take(extra.Id); !errors.Is(err, ErrHarnessBusyRequest) {
		t.Fatal("queued run taken")
	}
	for _, decision := range []HarnessSessionDecision{read, separate} {
		if _, err := pool.Take(decision.Id); err != nil {
			t.Fatal(err)
		}
		if pool.Withdraw(decision.Id) == nil {
			t.Fatal("withdrew a started run")
		}
		pool.Finish(decision.Id)
	}
	explicit := offer(HarnessSessionRequest{Directory: facts.Directory, WhenBusy: HarnessWhenBusyNew})
	queued := offer(HarnessSessionRequest{Directory: other, WhenBusy: HarnessWhenBusyQueue})
	if !explicit.NewSession || !queued.Queued {
		t.Fatal("explicit choice lost")
	}
	changed, err := pool.Switch(facts, queued.Id, HarnessWhenBusyNew)
	if err != nil || !changed.NewSession {
		t.Fatalf("start now %#v %v", changed, err)
	}
	if changed, err = pool.Switch(facts, queued.Id, HarnessWhenBusyQueue); err != nil || !changed.Queued {
		t.Fatalf("queue instead %#v %v", changed, err)
	}
	if err := pool.Withdraw(follow.Id); err != nil {
		t.Fatal(err)
	}
	if err := pool.Withdraw(explicit.Id); err != nil {
		t.Fatal(err)
	}
	if next, ok := pool.Idle(facts.Session); !ok || next.Id != write.Id || next.Queued {
		t.Fatal("out of order")
	}
	if _, ok := pool.Idle(facts.Session); ok {
		t.Fatal("started another run on an occupied session")
	}
	facts.CanPrompt = false
	if decision := offer(HarnessSessionRequest{WhenBusy: HarnessWhenBusyNew}); !decision.Queued {
		t.Fatal("started without prompt handling")
	}
	facts.CanPrompt = true
	facts.CanStart = false
	if decision := offer(HarnessSessionRequest{WhenBusy: HarnessWhenBusyNew}); !decision.Queued {
		t.Fatal("started unsupported session")
	}
	// Auto says why the work itself waits before what the harness can't do (BOT-6)
	facts.Session = "codex"
	for _, check := range []struct {
		request HarnessSessionRequest
		reason  string
	}{
		{request: HarnessSessionRequest{Directory: facts.Directory}, reason: "queued: it would write in the same folder"},
		{request: HarnessSessionRequest{Program: facts.Program}, reason: "queued: it continues the current work"},
		{request: HarnessSessionRequest{Directory: other}, reason: harnessQueuedNoStart},
		{request: HarnessSessionRequest{Directory: facts.Directory, ReadOnly: true}, reason: harnessQueuedNoStart},
	} {
		if decision := offer(check.request); !decision.Queued || decision.Reason != check.reason {
			t.Fatalf("%+v reads %q, want %q", check.request, decision.Reason, check.reason)
		}
	}
}

// A run the open session can't take as asked never enters it: it starts a
// session of its own, at once for an idle session, and otherwise once its turn
// comes and the device has a place. One the limit alone held back needs only
// the place.
func TestHarnessBusyApart(t *testing.T) {
	settings := DefaultHarnessSettings()
	settings.ExtraSessionCount = 1
	pool := NewHarnessSessionQueue(settings)
	facts := HarnessSessionFacts{Session: "claude", CanStart: true, CanPrompt: true, CanReadOnly: true, Directory: t.TempDir()}
	offer := func(request HarnessSessionRequest) HarnessSessionDecision {
		t.Helper()
		request.Id = NewId()
		decision, err := pool.Offer(facts, request)
		if err != nil {
			t.Fatal(err)
		}
		return decision
	}
	first := offer(HarnessSessionRequest{ReadOnly: true, Apart: true, WhenBusy: HarnessWhenBusyQueue})
	if !first.NewSession || first.Reason != "started in a new session: it only reads" {
		t.Fatalf("an idle session's run reads %+v", first)
	}
	if _, err := pool.Take(first.Id); err != nil {
		t.Fatal(err)
	}
	facts.Busy = true
	queued := offer(HarnessSessionRequest{Directory: t.TempDir(), Apart: true, WhenBusy: HarnessWhenBusyQueue})
	limited := offer(HarnessSessionRequest{ReadOnly: true, Apart: true})
	plain := offer(HarnessSessionRequest{Directory: facts.Directory})
	if !queued.Queued || limited.Reason != "queued: 1 extra sessions already running" || !plain.Queued {
		t.Fatalf("%+v %+v %+v", queued, limited, plain)
	}
	if _, ok := pool.Extra(facts.Session, true); ok {
		t.Fatal("a run passed the device's limit")
	}
	pool.Finish(first.Id)
	next, ok := pool.Extra(facts.Session, false)
	if !ok || next.Id != limited.Id || !next.NewSession || next.Queued || next.Reason != "started in a new session: it only reads" {
		t.Fatalf("a free place went to %+v", next)
	}
	if err := pool.Withdraw(next.Id); err != nil {
		t.Fatal(err)
	}
	if _, ok := pool.Extra(facts.Session, false); ok {
		t.Fatal("a run its sender queued started while the session was busy")
	}
	if next, ok := pool.Idle(facts.Session); !ok || next.Id != plain.Id {
		t.Fatalf("the idle session took %+v", next)
	}
	if _, ok := pool.Extra(facts.Session, true); ok {
		t.Fatal("a queued run started while the session worked on another")
	}
	if _, err := pool.Take(plain.Id); err != nil {
		t.Fatal(err)
	}
	pool.Finish(plain.Id)
	if next, ok := pool.Extra(facts.Session, true); !ok || next.Id != queued.Id || next.Reason != "started in a new session: it works in another folder" {
		t.Fatalf("the idle session's next run reads %+v", next)
	}
}

// A session this device started for a run is as busy as the one it runs beside.
// Auto starts nothing that goes on with its work or writes in its folder, and
// neither a free place nor an idle session does so later. Its end lets the run
// go. The sender's pick stands over all of it.
func TestHarnessBusyBesideAnExtraSession(t *testing.T) {
	pool := NewHarnessSessionQueue(nil)
	notes, site, weekly := t.TempDir(), t.TempDir(), NewId()
	facts := HarnessSessionFacts{Session: "claude", Busy: true, CanStart: true, CanPrompt: true, CanReadOnly: true, Directory: notes}
	offer := func(request HarnessSessionRequest) HarnessSessionDecision {
		t.Helper()
		request.Id = NewId()
		decision, err := pool.Offer(facts, request)
		if err != nil {
			t.Fatal(err)
		}
		return decision
	}
	building := offer(HarnessSessionRequest{Directory: site, Apart: true, Program: weekly})
	if _, err := pool.Take(building.Id); err != nil {
		t.Fatal(err)
	}
	writes := offer(HarnessSessionRequest{Directory: site, Apart: true})
	follows := offer(HarnessSessionRequest{Directory: notes, Program: weekly, ReadOnly: true})
	last := offer(HarnessSessionRequest{Directory: notes, Program: weekly})
	if writes.Reason != "queued: it would write in the same folder" || follows.Reason != "queued: it continues the current work" || !last.Queued {
		t.Fatalf("beside the session at work in site: %+v, %+v and %+v", writes, follows, last)
	}
	// the open session's turn ends while the other goes on
	for _, idle := range []bool{false, true} {
		if next, ok := pool.Extra(facts.Session, idle); ok {
			t.Fatalf("started %+v beside the work it waits for", next)
		}
	}
	if next, ok := pool.Idle(facts.Session); ok {
		t.Fatalf("the open session took %+v beside the work it waits for", next)
	}
	picked := offer(HarnessSessionRequest{Directory: site, Apart: true, WhenBusy: HarnessWhenBusyNew})
	if !picked.NewSession {
		t.Fatalf("the sender's pick reads %+v", picked)
	}
	if err := pool.Withdraw(picked.Id); err != nil {
		t.Fatal(err)
	}
	pool.Finish(building.Id)
	started := []Id{}
	for {
		next, ok := pool.Extra(facts.Session, false)
		if !ok {
			break
		}
		started = append(started, next.Id)
	}
	if !slices.Equal(started, []Id{writes.Id, follows.Id}) {
		t.Fatalf("the end of that work started %v, want %v and %v", started, writes, follows)
	}
	// the program's last run waits for the one sent before it
	if next, ok := pool.Idle(facts.Session); ok {
		t.Fatalf("the open session took %+v before the run it follows ended", next)
	}
	if err := pool.Withdraw(follows.Id); err != nil {
		t.Fatal(err)
	}
	if next, ok := pool.Idle(facts.Session); !ok || next.Id != last.Id {
		t.Fatalf("the open session took %+v", next)
	}

	// an idle session is no way around it
	pool, facts.Busy = NewHarnessSessionQueue(nil), false
	beside := offer(HarnessSessionRequest{Directory: site, Apart: true, Program: weekly})
	follow := offer(HarnessSessionRequest{Directory: notes, Program: weekly})
	if !beside.NewSession || !follow.Queued || follow.Reason != "queued: it continues the current work" {
		t.Fatalf("the idle session's runs read %+v and %+v", beside, follow)
	}
}

// Refuse a full queue without dropping a reservation already accepted.
func TestHarnessBusyQueueFull(t *testing.T) {
	pool := NewHarnessSessionQueue(nil)
	facts := HarnessSessionFacts{Session: "unavailable", Busy: true}
	for i := 0; i < 8; i += 1 {
		if decision, err := pool.Offer(facts, HarnessSessionRequest{Id: NewId()}); err != nil || !decision.Queued {
			t.Fatal(err)
		}
	}
	if _, err := pool.Offer(facts, HarnessSessionRequest{Id: NewId()}); !errors.Is(err, ErrHarnessSessionQueueFull) {
		t.Fatal("ninth run did not return queue full")
	}
	if _, err := pool.Offer(facts, HarnessSessionRequest{Id: NewId(), WhenBusy: "new"}); !errors.Is(err, ErrHarnessBusyChoice) {
		t.Fatal("accepted CLI spelling on wire")
	}
	if mode, err := ParseHarnessWhenBusy("new"); err != nil || mode != HarnessWhenBusyNew {
		t.Fatal("CLI new")
	}
}
