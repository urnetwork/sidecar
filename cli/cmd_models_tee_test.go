package main

// ur models' TEE rows (cmd_models.go; TEE-LAUNCH-M12B's catalog track): an AP model shows its serving-code limit beside
// its label, an A1 model does not, and the daemon's listing is printed as it came.

import (
	"context"
	"strings"
	"testing"

	"github.com/urnetwork/sidecar"
)

// The serving-code limit is printed on the AP row alone.
func TestUrModelsShowsTheServingCodeLimitAtAp(t *testing.T) {
	listing := &sidecar.InferModelsListing{Entries: []*sidecar.InferModelsEntry{
		{
			Name: "teetest-test-model-27b-off", Provider: "teetest", Kind: sidecar.InferCatalogKindTee, Label: sidecar.ComputeLabelAp,
			Efforts: []sidecar.InferEffort{sidecar.InferEffortOff}, Signed: true, DisclosureId: "inference:teetest",
			Remote: &sidecar.InferRemoteModel{ProviderModelId: "synthetic-0001", ServingCodeUnmeasured: true, Profiles: []string{"synthetic-profile"}},
		},
		{
			Name: "measuredtee-test-model-8b-off", Provider: "measuredtee", Kind: sidecar.InferCatalogKindTee, Label: sidecar.ComputeLabelA1,
			Efforts: []sidecar.InferEffort{sidecar.InferEffortOff}, Signed: true, DisclosureId: "inference:measuredtee",
			Remote: &sidecar.InferRemoteModel{ProviderModelId: "synthetic-0002", Profiles: []string{"synthetic-profile"}},
		},
	}}
	stand := &testUrModelsStand{replies: map[string][]any{sidecar.DaemonMethodModelsList: {listing}}}
	cli, output, _ := testUrModelsCli(t, stand)
	if code := cli.main(context.Background(), []string{"ur", "models", "--tee"}); code != urExitOk {
		t.Fatalf("ur models --tee: %d %s", code, output.stderr)
	}
	printed := output.stdout.String()
	for _, want := range []string{
		"teetest-test-model-27b-off  AP  off  serving code measured: no\n",
		"measuredtee-test-model-8b-off  A1  off\n",
	} {
		if !strings.Contains(printed, want) {
			t.Errorf("ur models printed no %q:\n%s", want, printed)
		}
	}
	if strings.Count(printed, "serving code measured") != 1 {
		t.Errorf("the limit was printed other than once:\n%s", printed)
	}
}
