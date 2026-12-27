//go:build !ios_extension && !sidecar_http && !js && !ios && !android && !sdk_mobile_bind

// Two networks of one computer over the same harness's files (DESIGN-COMPUTE §37.13; D-SCRUB-8): each has its own list
// and its own answers, and neither undoes the other's or takes a session's files from under it.

package sidecar

import (
	"context"
	"strings"
	"testing"
	"time"
)

// Two networks' worlds over one folder.
func newTestStoreWorldPair(t *testing.T) (*testStoreWorld, *testStoreWorld) {
	t.Helper()
	first, second := newTestStoreWorld(t), newTestStoreWorld(t)
	second.folder, second.clock, second.processes, second.written = first.folder, first.clock, first.processes, first.written
	first.homes = NewHarnessHomes()
	second.homes = first.homes
	first.restart()
	second.restart()
	return first, second
}

// A session one network was told of holds its files for the other's rewrites too, however long it was left alone.
func TestHarnessHomesShareTheirSessions(t *testing.T) {
	first, second := newTestStoreWorldPair(t)
	token := "blue-harbor-4417-lamp"
	first.processes[41] = 7
	theirs := first.write(".claude/projects/app/theirs.jsonl", testStoreClaudeLine("1", token))
	own := first.write(".claude/projects/app/own.jsonl", testStoreClaudeLine("1", "nothing"))
	first.note("claude", "theirs", theirs, 41, false)
	second.note("claude", "own", own, 0, true)
	first.clock.run(time.Hour)
	entry, _ := second.redact(token)
	view := second.accept(entry, second.find(entry).Stores...)
	second.at(view, theirs, RedactionStoreWaiting, RedactionStoreReasonOpen)
	first.clock.run(time.Hour)
	if second.read(theirs) != string(first.written[theirs]) {
		t.Fatal("a session open in another network lost its transcript")
	}
	// the other network's end takes its word with it, and the file's own age decides again
	first.stop()
	second.at(second.find(entry), theirs, RedactionStoreRedacted, "")
}

// A bound that runs out exactly where a rewrite comes to wait for another network's: what asks for its end with the
// network's own work token taken.
type testStoreTurnContext struct {
	context.Context
	cancel context.CancelFunc
	stores *redactionStores
}

func (self *testStoreTurnContext) Done() <-chan struct{} {
	if len(self.stores.work) == 0 {
		self.cancel()
	}
	return self.Context.Done()
}

// While one network rewrites, the other waits its turn, and the file then lacks both of their values.
func TestHarnessHomesRewriteOneAtATime(t *testing.T) {
	first, second := newTestStoreWorldPair(t)
	token, other := "blue-harbor-4417-lamp", "green-harbor-9921-lamp"
	file := first.write(".claude/projects/app/s.jsonl", testStoreClaudeLine("1", token+" "+other))
	for _, world := range []*testStoreWorld{first, second} {
		world.note("claude", "s", file, 0, true)
	}
	first.clock.run(time.Hour)
	entry, marker := first.redact(token)
	otherEntry, otherMarker := second.redact(other)
	store := second.at(second.find(otherEntry), file, RedactionStoreOffered, "")

	end, err := first.homes.begin(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	second.stores.bound = func(ctx context.Context, timeout time.Duration) (context.Context, context.CancelFunc) {
		bounded, cancel := context.WithCancel(ctx)
		return &testStoreTurnContext{Context: bounded, cancel: cancel, stores: second.stores}, cancel
	}
	second.at(second.accept(otherEntry, store), file, RedactionStoreWaiting, RedactionStoreReasonOpen)
	if second.read(file) != string(first.written[file]) {
		t.Fatal("two networks rewrote at once")
	}
	end()
	second.stores.bound = context.WithTimeout
	first.at(first.accept(entry, first.find(entry).Stores...), file, RedactionStoreRedacted, "")
	first.clock.run(15 * time.Second)
	if want := strings.NewReplacer(token, marker, other, otherMarker).Replace(string(first.written[file])); second.read(file) != want {
		t.Errorf("after both the file holds\n%s", second.read(file))
	}
}

// A host that shares its homes.
type testHarnessHomesHost struct {
	SidecarHost
	homes *HarnessHomes
}

// See HarnessHomesHost.
func (self *testHarnessHomesHost) HarnessHomes() *HarnessHomes { return self.homes }

// The networks of one host share its homes, and a host with none to share leaves each its own.
func TestSidecarSharesItsHostsHarnessHomes(t *testing.T) {
	homes := NewHarnessHomes()
	for i, host := range []SidecarHost{&testHarnessHomesHost{homes: homes}, &testHarnessHomesHost{homes: homes}, &testHarnessHomesHost{}, nil} {
		running, _, _ := testPinSession(t, Id{byte(9 + i)})
		running.host = host
		stores, err := running.harnessStores()
		if err != nil {
			t.Fatal(err)
		}
		if shared := stores.homes == homes; shared != (i < 2) || stores.homes == nil {
			t.Errorf("host %d shares its homes: %v", i, shared)
		}
	}
	if joined := len(homes.joined()); joined != 2 {
		t.Errorf("%d networks share the homes", joined)
	}
}
