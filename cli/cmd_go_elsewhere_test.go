package cli

import (
	"errors"
	"fmt"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/urnetwork/sidecar"
)

// The last lines of a log, of this computer or of a device that the person names, and as of when where that one is off.
func TestUrGoLog(t *testing.T) {
	apps, _ := newTestUrGoApps(t)
	atticId := sidecar.NewId()
	apps.app.Runs = []*sidecar.GoAppRunView{
		{DeviceId: atticId, DeviceName: "attic", State: sidecar.GoAppStateRunning}, {ThisDevice: true, DeviceName: "studio", State: sidecar.GoAppStateFinished},
	}
	apps.lines = nil
	apps.say("here", false)
	apps.deviceLines = map[sidecar.Id][]*sidecar.GoAppLogLine{}
	for i := range 5 {
		apps.deviceLines[atticId] = append(apps.deviceLines[atticId], &sidecar.GoAppLogLine{Seq: uint64(i + 1), Text: fmt.Sprintf("line %d", i)})
	}
	cli, stdout, stderr := newTestUrCli("")
	prints := func(want string, args ...string) {
		t.Helper()
		stdout.Reset()
		if code := cli.main(t.Context(), append([]string{"ur", "go", "log", "notes"}, args...)); code != urExitOk || stdout.String() != want {
			t.Errorf("%v: exit %d, %q, want %q, %s", args, code, stdout, want, stderr)
		}
	}
	prints("here\n")
	prints("line 0\nline 1\nline 2\nline 3\nline 4\n", "--device=attic")
	prints("line 2\nline 3\nline 4\n", "--device="+atticId.String(), "--lines=3")
	prints("line 3\n", "--device=attic", "--search=3")
	if strings.Contains(stderr.String(), "is off") {
		t.Errorf("a device that is on is off: %s", stderr)
	}
	apps.asOfMillis = time.Date(2026, 12, 27, 9, 30, 0, 0, time.Local).UnixMilli()
	prints("line 4\n", "--device=attic", "--lines=1")
	if !strings.Contains(stderr.String(), "attic is off. This is its log as of 2026-12-27 09:30") {
		t.Errorf("nothing says that the device is off: %s", stderr)
	}
	for _, args := range [][]string{{"--device=cellar"}, {"--lines=0"}, {"--lines=all"}} {
		if code := cli.main(t.Context(), append([]string{"ur", "go", "log", "notes"}, args...)); code != urExitFailed {
			t.Errorf("%v: exit %d", args, code)
		}
	}
}

// A start on another device shows what a run here shows, takes one yes for all of it, and waits until that device has
// started it. Nothing starts without a yes, on a device that is off, or for an agent.
func TestUrGoRunOn(t *testing.T) {
	apps, _ := newTestUrGoApps(t)
	atticId, cellarId, barnId := sidecar.NewId(), sidecar.NewId(), sidecar.NewId()
	cli, stdout, stderr := newTestUrCli("")
	tty := &testTty{}
	cli.openTty = func() (urTty, error) { return tty, nil }
	run := func(lines []string, args ...string) int {
		stdout.Reset()
		tty.lines, apps.calls = lines, nil
		tty.written.Reset()
		return cli.main(t.Context(), append([]string{"ur", "go", "run-on", "notes"}, args...))
	}
	if code := run(nil); code != urExitFailed || !strings.Contains(stderr.String(), "ur.io/cli") {
		t.Errorf("without another computer: exit %d, %s", code, stderr)
	}
	apps.places = &sidecar.GoAppPlaces{
		Digest: "places", Names: []*sidecar.GoAppName{{Host: "notes.example.net"}},
		Places: []*sidecar.GoAppPlace{
			{DeviceId: atticId, DeviceName: "attic", Online: true}, {DeviceId: cellarId, DeviceName: "cellar"}, {DeviceId: barnId, DeviceName: "barn", Online: true, Running: true},
		},
		Review: &sidecar.GoAppReview{Areas: []string{"evs"}, Rebuilt: true, Permissions: []*sidecar.GoAppPermission{{Key: "first", Area: "evs", Name: "photos", Access: sidecar.GoAppAccessRead}}},
	}
	want := fmt.Sprintf("attic  %s  online\ncellar  %s  off\nbarn  %s  runs there already\n", atticId, cellarId, barnId)
	if code := run(nil); code != urExitOk || stdout.String() != want {
		t.Errorf("exit %d, %q, want %q", code, stdout, want)
	}

	apps.waitingCount = 2
	if code := run([]string{"1", "y"}, "attic"); code != urExitOk || stdout.String() != "notes runs on attic\n" {
		t.Fatalf("exit %d, %q, %s", code, stdout, stderr)
	}
	call := "goapps.run_on " + atticId.String() + " places first"
	if !slices.Equal(apps.calls, []string{call, call, call}) {
		t.Errorf("calls %q", apps.calls)
	}
	for _, text := range []string{"read and write files", "  1) read the folder photos\n", "This also lets it publish notes.example.net from there.\nRun it on attic? [y/N] "} {
		if !strings.Contains(tty.written.String(), text) {
			t.Errorf("the terminal shows no %q in %q", text, tty.written.String())
		}
	}
	// a file that ran before has nothing to review, and still asks
	apps.places.Review = nil
	if code := run([]string{"y"}, atticId.String()); code != urExitOk || !slices.Equal(apps.calls, []string{"goapps.run_on " + atticId.String() + " places"}) {
		t.Errorf("exit %d, calls %q", code, apps.calls)
	}
	for name, step := range map[string]struct {
		lines  []string
		device string
	}{"no": {[]string{""}, "attic"}, "off": {[]string{"y"}, "cellar"}, "unknown": {[]string{"y"}, "shed"}} {
		if code := run(step.lines, step.device); code != urExitFailed || len(apps.calls) != 0 {
			t.Errorf("%s: exit %d, calls %q", name, code, apps.calls)
		}
	}
	if code := run(nil, "barn"); code != urExitOk || len(apps.calls) != 0 || !strings.Contains(stdout.String(), "already") {
		t.Errorf("where it runs: exit %d, %q", code, stdout)
	}
	cli.openTty = func() (urTty, error) { return nil, errors.New("none") }
	if code := run(nil, "attic"); code != urExitFailed || len(apps.calls) != 0 {
		t.Errorf("without a terminal: exit %d, calls %q", code, apps.calls)
	}
	apps.isAgent = true
	if code := run([]string{"y"}, "attic"); code != urExitFailed || len(apps.calls) != 0 {
		t.Errorf("an agent's: exit %d, calls %q", code, apps.calls)
	}
}
