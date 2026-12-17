package main

import (
	"encoding/json"
	"slices"
	"strings"
	"testing"

	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/picker"
)

// Show and set select the identical host row. Only a confirmed terminal
// gesture writes the task key, and neither command starts a run.
func TestUrModelsPickerShowAndSet(t *testing.T) {
	const id = "local-gemma-4-e4b-off"
	listing := testUrModelsListing()
	var err error
	listing.Picker, err = sidecar.BuildInferPicker(listing, nil, picker.Files, true, "")
	if err != nil {
		t.Fatal(err)
	}
	stand := &testUrModelsStand{replies: map[string][]any{
		sidecar.DaemonMethodModelsList:     {listing},
		sidecar.DaemonMethodModelsSettings: {&sidecar.InferModelsSettings{}},
		sidecar.DaemonMethodModelsSet:      {&sidecar.InferModelsSettings{Picks: map[string]string{"files": id}}},
	}}
	cli, output, _ := testUrModelsCli(t, stand)
	if code := cli.main(t.Context(), []string{"ur", "models", "show", id, "--task", "files", "--json"}); code != urExitOk {
		t.Fatalf("show %d, %v", code, output.stderr)
	}
	var row sidecar.InferPickerRow
	if json.Unmarshal([]byte(output.stdout.String()), &row) != nil || row.Id != id || !row.Own || !row.Free || row.Tag.Task != picker.Files {
		t.Fatalf("CLI lost host picker fields %v", output.stdout)
	}
	args := []string{"ur", "models", "set", "--task=files", "--pick=" + id}
	if code := cli.main(t.Context(), args); code == urExitOk {
		t.Fatal("saved a pick without a terminal")
	}
	if calls, _, _ := stand.recorded(); slices.Contains(calls, sidecar.DaemonMethodModelsSet) {
		t.Fatal("sent the choice before confirmation")
	}
	cli, output, tty := testUrModelsCli(t, stand, "yes")
	if code := cli.main(t.Context(), args); code != urExitOk {
		t.Fatalf("set %d %v", code, output.stderr)
	}
	calls, confirmed, params := stand.recorded()
	last := len(calls) - 1
	var write sidecar.DaemonModelsSetParams
	if last < 0 || calls[last] != sidecar.DaemonMethodModelsSet || !confirmed[last] || json.Unmarshal(params[last], &write) != nil ||
		write.Picks["files"] != id || len(write.Picks) != 1 || write.Default != nil || !strings.Contains(tty.written.String(), "Local · free") ||
		slices.Contains(calls, sidecar.DaemonMethodInferRun) {
		t.Fatalf("wrong pick or missing consent %v %v", calls, confirmed)
	}
}
