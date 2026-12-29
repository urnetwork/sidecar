//go:build !js && !ios && !android && !sdk_mobile_bind && !ios_extension && !sidecar_http

package sidecar

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"
)

type testMissingNetwork struct {
	runStore *RunStore
	instance *SidecarInstance
	sent     []string
	err      error
}

func (self *testMissingNetwork) runs() (*RunStore, error) { return self.runStore, nil }

func (self *testMissingNetwork) store() (SidecarStore, error) {
	return self.instance.Store(&testNetworkId).Directory(missingCommandsComponentName, missingCommandsComponentName)
}

func (self *testMissingNetwork) send(_ context.Context, report []byte) error {
	if self.err == nil {
		self.sent = append(self.sent, string(report))
	}
	return self.err
}

// Nothing is counted or sent until the person turns it on, who is asked once. Then names that are public go out with their
// counts once a day, and any other is other (SHL-11).
func TestOnlyKnownNamesOfMissingCommandsLeave(t *testing.T) {
	instance, runs, _ := newTestRunStoreOn(t, NewSidecarMemoryBackend())
	clock := newRecordTestClock()
	network := &testMissingNetwork{runStore: runs, instance: instance}
	missing := &MissingCommands{network: network, settings: DefaultMissingCommandsSettings(), clock: clock}
	ctx := t.Context()
	isKnown := func(name string) bool { return name == "ffmpeg" || name == "jq" }
	note := func(runId Id, isPerson bool, names ...string) bool {
		t.Helper()
		offer, err := missing.Note(ctx, runId, names, isPerson, isKnown)
		if err != nil {
			t.Fatal(err)
		}
		return offer
	}
	day := func() {
		t.Helper()
		clock.advance(25 * time.Hour)
		if err := missing.sendDue(ctx); err != nil && network.err == nil {
			t.Fatal(err)
		}
	}
	session, other := NewId(), NewId()
	for _, id := range []Id{session, other} {
		if err := runs.Create(ctx, &RunFile{RunId: id, Harness: "test"}); err != nil {
			t.Fatal(err)
		}
	}
	if note(session, false, "ffmpeg") {
		t.Error("an agent is asked")
	}
	if !note(Id{}, true, "ffmpeg") || note(Id{}, true, "ffmpeg") {
		t.Error("the person isn't asked once")
	}
	if day(); len(network.sent) != 0 {
		t.Errorf("sent while it is off: %v", network.sent)
	}
	if err := missing.Set(ctx, session, true); err != nil {
		t.Fatal(err)
	}
	note(session, false, "ffmpeg", "ffmpeg", "jq", "./canary.sh", "canaryword", "/usr/bin/ffmpeg")
	note(other, false, "jq")
	network.err = errors.New("no network")
	if day(); len(network.sent) != 0 {
		t.Error("sent without a network")
	}
	network.err = nil
	day()
	const want = `{"commands":[{"name":"ffmpeg","count":2},{"name":"jq","count":1}],"other":3}`
	if len(network.sent) != 1 || network.sent[0] != want {
		t.Errorf("sent %v, want %s", network.sent, want)
	}
	if day(); len(network.sent) != 1 {
		t.Errorf("sent again: %v", network.sent)
	}
	view, err := missing.View(session)
	if err != nil || view.On == nil || !*view.On || view.DefaultOn || len(view.Sent) != 1 || view.Sent[0].Report.Other != 3 || len(view.Waiting.Commands) != 0 {
		t.Errorf("the person sees %+v, %v", view, err)
	}
	// off drops what waits
	note(session, false, "jq")
	if err := missing.Set(ctx, session, false); err != nil {
		t.Fatal(err)
	}
	if day(); len(network.sent) != 1 || strings.Contains(strings.Join(network.sent, ""), "canary") {
		t.Errorf("sent after it was turned off: %v", network.sent)
	}
}

// A device that is missing very many names sends no more than the api takes.
func TestAMissingCommandsReportIsBounded(t *testing.T) {
	instance, runs, _ := newTestRunStoreOn(t, NewSidecarMemoryBackend())
	missing := &MissingCommands{network: &testMissingNetwork{runStore: runs, instance: instance}, settings: DefaultMissingCommandsSettings(), clock: newRecordTestClock()}
	if err := missing.Set(t.Context(), Id{}, true); err != nil {
		t.Fatal(err)
	}
	names := []string{}
	for i := range 150 {
		names = append(names, "command"+strings.Repeat("x", i))
	}
	for range 1200 {
		names = append(names, "command")
	}
	if _, err := missing.Note(t.Context(), Id{}, names, false, func(string) bool { return true }); err != nil {
		t.Fatal(err)
	}
	view, err := missing.View(Id{})
	if err != nil || len(view.Waiting.Commands) != 100 || view.Waiting.Other != 50 || view.Waiting.Commands[0].Count != 1000 {
		t.Errorf("%d names, %d other, %v", len(view.Waiting.Commands), view.Waiting.Other, err)
	}
}
