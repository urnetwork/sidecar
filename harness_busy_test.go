//go:build !ios_extension && !sidecar_http

// Resolve nested and linked paths before declaring two writes independent.

package sidecar

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// Resolve nested and linked paths before declaring two writes independent.
func TestHarnessBusySeparateFolders(t *testing.T) {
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
	extra := offer(HarnessSessionRequest{Directory: other})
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
