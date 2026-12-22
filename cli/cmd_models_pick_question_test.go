// The question ur models set asks for a pick.
package main

import (
	"slices"
	"strings"
	"testing"

	"github.com/urnetwork/sidecar"
)

// A pick is asked by its task type, and anything but a yes sends no change. Without a terminal to ask at, ur says so.
func TestUrModelsSetAsksThePickByTask(t *testing.T) {
	const id = "local-gemma-4-e4b-off"
	listing := testUrModelsListing()
	var err error
	listing.Picker, err = sidecar.BuildInferPicker(listing, nil, sidecar.PickerHardBug, true, "")
	if err != nil {
		t.Fatal(err)
	}
	stand := &testUrModelsStand{replies: map[string][]any{
		sidecar.DaemonMethodModelsList:     {listing},
		sidecar.DaemonMethodModelsSettings: {&sidecar.InferModelsSettings{}},
	}}
	cli, output, tty := testUrModelsCli(t, stand, "")
	if code := cli.main(t.Context(), []string{"ur", "models", "set", "--task=hard_bug", "--pick=" + id}); code != urExitOk {
		t.Fatalf("set %d %v", code, output.stderr)
	}
	if shown := tty.written.String(); !strings.HasSuffix(shown, "Pick this for Hard bugs? [y/N] ") {
		t.Errorf("the terminal asked %q", shown)
	}
	if calls, _, _ := stand.recorded(); slices.Contains(calls, sidecar.DaemonMethodModelsSet) || output.stdout.String() != "nothing changed\n" {
		t.Errorf("a bare Enter made the calls %q and printed %q", calls, output.stdout.String())
	}
	cli, output, _ = testUrModelsCli(t, stand)
	if code := cli.main(t.Context(), []string{"ur", "models", "set", "--task=hard_bug", "--pick=" + id}); code == urExitOk || !strings.Contains(output.stderr.String(), "nothing changed: "+errUrNoTty.Error()) {
		t.Errorf("without a terminal: %d, %q", code, output.stderr.String())
	}
	if asked := urModelsSetQuestion(&sidecar.DaemonModelsSetParams{Default: new(string)}); asked != "set the models key?" {
		t.Errorf("another change asks %q", asked)
	}
}
