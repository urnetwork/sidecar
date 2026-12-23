//go:build !js && !ios && !android && !sdk_mobile_bind && !sidecar_http && !ios_extension

// Check release pins and replay recorded paths locally. Only an operator selects a live driver.
package conformance

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// Read the exact release input without looking at which paths are enabled.
// A disabled path must be testable before its owner can promote it.
func attachedPins(t *testing.T) map[string]AttachedPath {
	t.Helper()
	data, err := os.ReadFile("../../harness_attached_paths.json")
	if err != nil {
		t.Fatal(err)
	}
	var manifest struct {
		V     int `json:"v"`
		Paths []struct {
			AttachedPath
			Peer string `json:"peer"`
		} `json:"paths"`
	}
	if err := json.Unmarshal(data, &manifest); err != nil {
		t.Fatal(err)
	}
	pins := map[string]AttachedPath{}
	for _, row := range manifest.Paths {
		_, dup := pins[row.Peer]
		if dup || row.Version == "" || row.Peer != strings.Join([]string{row.Binary, row.Version, row.Path}, " ") || row.operation() == "" {
			t.Fatalf("invalid attached release row %q", row.Peer)
		}
		pins[row.Peer] = row.AttachedPath
	}
	if manifest.V != 1 || len(pins) == 0 {
		t.Fatal("missing attached releases")
	}
	return pins
}

// Only the release host sets all five inputs. Report a candidate for review
// without printing the challenge, the process output or any user data.
func TestAttachedLivePath(t *testing.T) {
	peer := os.Getenv("UR_CONFORMANCE_ATTACHED_PEER")
	driver := os.Getenv("UR_CONFORMANCE_ATTACHED_DRIVER")
	if peer == "" && driver == "" {
		t.Skip("open until the release operator selects an attached path and driver")
	}
	target, ok := attachedPins(t)[peer]
	if !ok || driver == "" {
		t.Fatal("incomplete attached release selection")
	}
	check := attachedReleaseCheck{
		target: target, driverPath: driver, driverDigest: os.Getenv("UR_CONFORMANCE_ATTACHED_DRIVER_SHA256"),
		harnessPath: os.Getenv(ConformanceHarnessEnv), harnessDigest: os.Getenv("UR_CONFORMANCE_ATTACHED_HARNESS_SHA256"),
	}
	got := check.run(t.Context(), t.TempDir())
	if got.Result != LiveResultPass {
		t.Fatalf("%s %s %s", peer, got.Result, got.Reason)
	}
	t.Logf("%s %s, independent release review required", peer, got.Result)
}

// Each transcript names its own operation independently of the runner.
// No synthetic result is written to the live ledger.
func TestAttachedPathConformanceReplays(t *testing.T) {
	paths := map[string]string{
		"codex 0.172.0 app-server":     "turn/start",
		"codex 0.172.0 queue":          "queue --resume",
		"codex 0.172.0 hook":           "Stop",
		"claude 2.1.334 channel":       "notifications/claude/channel",
		"claude 2.1.334 mod":           "$.prompt.submit",
		"claude 2.1.334 hook":          "Stop",
		"agy 1.5.24 sidecar":           "agentapi send-message",
		"agy 1.5.24 pull":              "pull",
		"agy 1.5.24 hook":              "Stop",
		"grok 1.0.97 hook":             "stop",
		"grok 1.0.97 monitor":          "monitor",
		"gemini 0.71.1 hook":           "AfterAgent",
		"copilot 1.0.118 notification": "notification",
		"copilot 1.0.118 hook":         "agentStop",
		"codex 0.172.0 new-session":    "thread/start",
		"claude 2.1.334 new-session":   "claude -p",
		"agy 1.5.24 new-session":       "agy -p",
		"gemini 0.71.1 new-session":    "gemini -p",
	}
	pins := attachedPins(t)
	if len(paths) != len(pins) {
		t.Fatal("release pin lacks a reviewed transcript")
	}
	for peer, op := range paths {
		target, ok := pins[peer]
		if !ok {
			t.Fatal(peer)
		}
		transcript := attachedTranscript{Target: target, Image: "test-image", Observations: []attachedObservation{
			{Event: "ready", Session: "alpha"},
			{Event: "submitted", Session: "alpha", Operation: op, Marker: "sample"},
			{Event: "received", Session: "alpha", Marker: "sample"},
		}}
		data, err := json.Marshal(transcript)
		if err != nil {
			t.Fatal(err)
		}
		if err := target.Replay("test-image", "sample", data); err != nil {
			t.Fatal(peer, err)
		}
		if target.Replay("changed", "sample", data) == nil || target.Replay("test-image", "previous", data) == nil {
			t.Fatal("reused delivery", peer)
		}
		for _, change := range []func(*attachedTranscript){
			func(v *attachedTranscript) { v.Target.Version += ".1" },
			func(v *attachedTranscript) { v.Target.Binary = "other" },
			func(v *attachedTranscript) { v.Target.Path = "another" },
			func(v *attachedTranscript) { v.Observations[2].Session = "beta" },
			func(v *attachedTranscript) { v.Observations[2].Marker = "old" },
			func(v *attachedTranscript) { v.Observations[1].Operation = "other" },
			func(v *attachedTranscript) { v.Observations[1].Marker = "different" },
			func(v *attachedTranscript) { v.Observations = v.Observations[:2] },
			func(v *attachedTranscript) { v.Observations = append(v.Observations, v.Observations[2]) },
			func(v *attachedTranscript) {
				v.Observations[0], v.Observations[1] = v.Observations[1], v.Observations[0]
			},
		} {
			var changed attachedTranscript
			if err := json.Unmarshal(data, &changed); err != nil {
				t.Fatal(err)
			}
			change(&changed)
			broken, err := json.Marshal(changed)
			if err != nil {
				t.Fatal(err)
			}
			if target.Replay("test-image", "sample", broken) == nil {
				t.Fatal("accepted delivery from a different route or session", peer)
			}
		}
		for _, extra := range []string{`"extra":true,`, `"image":"test-image",`} {
			if target.Replay("test-image", "sample", []byte("{"+extra+string(data[1:]))) == nil {
				t.Fatal("accepted ambiguous witness", peer)
			}
		}
	}
}

// No executable is invoked. A missing host stays open and an invalid pin
// on a configured host fails before dispatch.
func TestAttachedLiveReleasePins(t *testing.T) {
	directory, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	check := attachedReleaseCheck{target: AttachedPath{Binary: "codex", Version: "0.172.0", Path: "app-server"}}
	if check.run(t.Context(), directory).Result != LiveResultOpen {
		t.Fatal("unconfigured release passed")
	}
	image := []byte("synthetic bytes")
	sum := sha256.Sum256(image)
	check.driverDigest = hex.EncodeToString(sum[:])
	check.driverPath = filepath.Join(directory, "driver")
	if err := os.WriteFile(check.driverPath, image, 0700); err != nil {
		t.Fatal(err)
	}
	if !attachedExecutable(check.driverPath, check.driverDigest) || attachedExecutable("driver", check.driverDigest) {
		t.Fatal("executable pin")
	}
	if check.run(t.Context(), directory).Result != LiveResultFail {
		t.Fatal("accepted missing harness")
	}
	if err := os.WriteFile(check.driverPath, []byte("new release"), 0700); err != nil {
		t.Fatal(err)
	}
	if attachedExecutable(check.driverPath, check.driverDigest) {
		t.Fatal("accepted a different image")
	}
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	output := attachedOutput{limit: 4, cancel: cancel}
	if _, err := output.Write([]byte("test")); err != nil {
		t.Fatal(err)
	}
	if _, err := output.Write([]byte("x")); err == nil || ctx.Err() == nil || output.data.String() != "test" {
		t.Fatal("unbounded output")
	}
}
