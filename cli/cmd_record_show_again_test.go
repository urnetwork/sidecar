// ur record show-again: it lists what the unchecked erasures of removed devices hide and says both answers, asks on the
// terminal with --device, and sends just what it listed after a yes there. No other run of it shows anything again.

package cli

import (
	"context"
	"os"
	"strings"
	"testing"

	"github.com/urnetwork/sidecar"
)

// A daemon target whose record hides texts, as a test sets it.
type testUrRecordHiddenTarget struct {
	testUrDaemonTarget
	list  *sidecar.RecordHiddenList
	lists []*urRecordHiddenParams
	shown []*urRecordHiddenParams
	// the answer waits to be sent
	waiting bool
}

func (self *testUrRecordHiddenTarget) recordHidden(ctx context.Context, params *urRecordHiddenParams) (*sidecar.RecordHiddenList, error) {
	self.lists = append(self.lists, params)
	return self.list, nil
}

func (self *testUrRecordHiddenTarget) recordShowAgain(ctx context.Context, params *urRecordHiddenParams, pid int, confirmed bool) (*sidecar.RecordShownAgain, error) {
	if !confirmed {
		return nil, sidecar.ErrRecordShowAgainUnconfirmed
	}
	self.shown = append(self.shown, params)
	return &sidecar.RecordShownAgain{LogId: self.list.LogId, EraserSidecarId: *params.Device, EntryIds: params.Entries, Waiting: self.waiting}, nil
}

func TestRecordShowAgainAsksOnTheTerminal(t *testing.T) {
	phoneId, laptopId := sidecar.NewId(), sidecar.NewId()
	entryIds := []sidecar.Id{sidecar.NewId(), sidecar.NewId()}
	target := &testUrRecordHiddenTarget{list: &sidecar.RecordHiddenList{LogId: sidecar.NewId(), CanShow: true, Devices: []*sidecar.RecordHiddenDevice{
		{EraserSidecarId: phoneId, EntryIds: entryIds, RunCount: 1, Review: "one"},
	}}}
	daemon := startTestControlDaemon(t, target, nil)
	cli, stdout, stderr := newTestUrCli(daemon.socketPath)
	run := func(want int, args ...string) string {
		t.Helper()
		stdout.Reset()
		stderr.Reset()
		if code := cli.main(context.Background(), append([]string{"ur", "record", "show-again"}, args...)); code != want {
			t.Fatalf("%v: exit %d and not %d: %s", args, code, want, stderr.String())
		}
		return stdout.String()
	}

	// the list names both answers, and asks nothing
	listed := run(urExitOk)
	for _, want := range []string{"2 texts of 1 conversations", phoneId.String(), entryIds[1].String(), "ur record show-again --log=", "ur record erase --log="} {
		if !strings.Contains(listed, want) {
			t.Errorf("the list lacks %q: %s", want, listed)
		}
	}
	device := "--device=" + phoneId.String()
	run(urExitOk, device, "--dry-run")
	if said := run(urExitOk, "--device="+laptopId.String()); !strings.Contains(said, "hides none") {
		t.Errorf("for a device that hides nothing: %s", said)
	}
	cli.openTty = func() (urTty, error) { return nil, os.ErrNotExist }
	run(urExitFailed, device)
	cli.openTty = func() (urTty, error) { return &testTty{lines: []string{"n"}}, nil }
	run(urExitOk, device)
	target.list.CanShow = false
	cli.openTty = func() (urTty, error) { return &testTty{lines: []string{"yes"}}, nil }
	run(urExitFailed, device)
	target.list.CanShow = true
	if len(target.shown) != 0 {
		t.Fatalf("shown without a yes: %+v", target.shown[0])
	}

	tty := &testTty{lines: []string{"yes"}}
	cli.openTty = func() (urTty, error) { return tty, nil }
	run(urExitOk, device, "--log=vault", "--entry="+entryIds[0].String())
	if len(target.shown) != 1 {
		t.Fatalf("a yes sent %d answers", len(target.shown))
	}
	if asked := target.lists[len(target.lists)-1]; asked.Log != "vault" || len(asked.Entries) != 1 || asked.Entries[0] != entryIds[0] {
		t.Errorf("the list was asked with %+v", asked)
	}
	shown := target.shown[0]
	if shown.Log != target.list.LogId.String() || *shown.Device != phoneId || shown.Review != "one" || len(shown.Entries) != 2 {
		t.Errorf("the answer's params: %+v", shown)
	}
	if !strings.Contains(tty.written.String(), "Show these 2 texts again") {
		t.Errorf("the terminal was asked %q", tty.written.String())
	}
	target.waiting = true
	cli.openTty = func() (urTty, error) { return &testTty{lines: []string{"yes"}}, nil }
	if said := run(urExitOk, device); !strings.Contains(said, "waits to be sent") {
		t.Errorf("an answer that waits says %q", said)
	}
}

// The list is open and the act a Confirm method, by the names and fields that the apps send; the act takes no request
// without the device and the list's review, and a target with no record serves neither.
func TestRecordHiddenMethods(t *testing.T) {
	confirm := map[string]bool{}
	for _, method := range urRecordHiddenMethods(&testUrRecordHiddenTarget{}) {
		confirm[method.Name] = method.Confirm
	}
	if show, ok := confirm["record.hidden.show"]; len(confirm) != 2 || !ok || !show || confirm["record.hidden"] {
		t.Errorf("the methods' confirm flags: %v", confirm)
	}
	if methods := urRecordHiddenMethods(&testUrDaemonTarget{}); len(methods) != 0 {
		t.Error("a target with no record serves the hidden methods")
	}
	target := &testUrRecordHiddenTarget{list: &sidecar.RecordHiddenList{}}
	daemon := startTestControlDaemon(t, target, nil)
	cli, _, _ := newTestUrCli(daemon.socketPath)
	deviceId := sidecar.NewId()
	for _, params := range []*urRecordHiddenParams{{Review: "one"}, {Device: &deviceId}} {
		if err := cli.callDaemon(t.Context(), urMethodRecordHiddenShow, params, true, &sidecar.RecordShownAgain{}); err == nil || len(target.shown) != 0 {
			t.Errorf("answered %+v", params)
		}
	}
}
