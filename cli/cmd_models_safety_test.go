package cli

// The daemon's classifier (local_check.go; DESIGN-COMPUTE §27.5): a network the daemon hosts scores with the instance's
// engine helper over the instance's files, so a tainted action is decided on the device wherever the release's
// classifier is on disk, and asks, unavailable, where it is not.

import (
	"errors"
	"path/filepath"
	"testing"

	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/sidecartest"
)

// A hosted network's safety component runs on the instance's scorer, which reads no file until it scores.
func TestUrDaemonSetsTheClassifierRuntime(t *testing.T) {
	log := sidecar.NewNoopLogger()
	settings := sidecar.DefaultSidecarSettings()
	settings.ApiUrl = "https://api.example"
	local := startUrLocalInference(t.Context(), filepath.Join(t.TempDir(), "state"), settings, &sidecar.Daemon{}, log)
	if local == nil {
		t.Fatal("the instance built no local engine")
	}
	defer local.close()
	if local.check == nil || local.check.scorer == nil || local.check.store == nil {
		t.Fatal("the instance built no classifier")
	}
	net := sidecartest.NewNet(t.Context(), nil)
	defer net.Close()
	started, err := net.StartSidecar("classifier", nil)
	if err != nil {
		t.Fatal(err)
	}
	running := started.Sidecar()
	local.attach(running, log)
	safety, err := running.Safety()
	if err != nil {
		t.Fatal(err)
	}
	if safety.Runtime() != sidecar.SafetyScorer(local.check.scorer) {
		t.Fatal("the hosted network does not score with the instance's classifier")
	}
	if _, err := safety.Scoring(t.Context()); !errors.Is(err, sidecar.ErrSafetyUnavailable) {
		t.Fatalf("a device without the release's files: %v", err)
	}
}
