// Check the CLI's handling of saved model alternates and invalid choices.
package main

import (
	"context"
	"encoding/json"
	"slices"
	"strings"
	"testing"

	"github.com/urnetwork/sidecar"
)

// Read the ordered provider list and an explicit clearing request.
func TestUrModelsAlternate(t *testing.T) {
	const primary = "engy-glm-5.2-high"
	for _, names := range [][]string{{"saygm-glm-5.2-high", "third-glm-5.2-high"}, {}} {
		stand := &testUrModelsStand{replies: map[string][]any{
			sidecar.DaemonMethodModelsSettings: {&sidecar.InferModelsSettings{Alternates: map[string][]string{primary: {"old-glm-5.2-high"}}}},
			sidecar.DaemonMethodModelsSet:      {&sidecar.InferModelsSettings{Alternates: map[string][]string{primary: names}}},
		}}
		cli, output, tty := testUrModelsCli(t, stand, "yes")
		if code := cli.main(context.Background(), []string{"ur", "models", "set", "--alternate", primary + "=" + strings.Join(names, ",")}); code != urExitOk {
			t.Fatalf("set alternate %d %s", code, output.stderr)
		}
		if shown := tty.written.String(); !strings.Contains(shown, "alternates "+primary+": old-glm-5.2-high -> "+strings.Join(names, ", ")) {
			t.Fatalf("missing confirmation %q", shown)
		}
		calls, confirmed, params := stand.recorded()
		last := len(calls) - 1
		set := &sidecar.DaemonModelsSetParams{}
		if last < 0 || calls[last] != sidecar.DaemonMethodModelsSet || !confirmed[last] || json.Unmarshal(params[last], set) != nil ||
			set.Alternates[primary] == nil || !slices.Equal(set.Alternates[primary], names) {
			t.Fatalf("alternate not confirmed %v %q", calls, params)
		}
	}
}
