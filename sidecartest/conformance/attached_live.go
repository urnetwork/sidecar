//go:build !js && !ios && !android && !sdk_mobile_bind && !sidecar_http && !ios_extension

// Section 18 checks delivery to the intended open session. A recording can
// exercise the same checks, but only the release operator can witness a live
// delivery. The release runner has no access to the shipping manifest.
package conformance

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	jsonv2 "encoding/json/v2"
	"errors"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
)

// A single reviewed row of the attached delivery manifest.
type AttachedPath struct {
	Binary  string `json:"binary"`
	Version string `json:"version"`
	Path    string `json:"path"`
}

// These are the documented entry points a release operator can observe.
// Keep the witness independent of the adapter's choice of fallback.
func (self AttachedPath) operation() string {
	switch self.Binary + "/" + self.Path {
	case "codex/app-server":
		return "turn/start"
	case "codex/queue":
		return "queue --resume"
	case "claude/channel":
		return "notifications/claude/channel"
	case "claude/mod":
		return "$.prompt.submit"
	case "agy/sidecar":
		return "agentapi send-message"
	case "agy/pull":
		return "pull"
	case "grok/monitor":
		return "monitor"
	case "copilot/notification":
		return "notification"
	case "codex/hook", "claude/hook", "agy/hook":
		return "Stop"
	case "grok/hook":
		return "stop"
	case "copilot/hook":
		return "agentStop"
	case "gemini/hook":
		return "AfterAgent"
	case "codex/new-session":
		return "thread/start"
	case "claude/new-session":
		return "claude -p"
	case "agy/new-session":
		return "agy -p"
	case "gemini/new-session":
		return "gemini -p"
	}
	return ""
}

// The controller observes both the adapter boundary and the receiving
// session. It returns identifiers and the synthetic marker alone.
type attachedObservation struct {
	Event     string `json:"event"`
	Session   string `json:"session"`
	Operation string `json:"operation,omitempty"`
	Marker    string `json:"marker,omitempty"`
}

// The release controller independently identifies the process image,
// installed release and exact operation that carried the marker.
type attachedTranscript struct {
	Target       AttachedPath          `json:"target"`
	Image        string                `json:"image"`
	Observations []attachedObservation `json:"observations"`
}

// A replay is evidence about the shape of one exchange only. In particular,
// a fallback, an unanswered send or a duplicate cannot cover this path.
func (self AttachedPath) Replay(image, marker string, data []byte) error {
	invalid := errors.New("attached delivery did not match the requested release, session and path")
	var transcript attachedTranscript
	if err := jsonv2.Unmarshal(data, &transcript, jsonv2.RejectUnknownMembers(true)); err != nil {
		return invalid
	}
	operation := self.operation()
	if operation == "" || self.Version == "" || transcript.Target != self || marker == "" || image == "" ||
		transcript.Image != image || len(transcript.Observations) != 3 {
		return invalid
	}
	session := transcript.Observations[0].Session
	if strings.TrimSpace(session) == "" || !slices.Equal(transcript.Observations, []attachedObservation{
		{Event: "ready", Session: session},
		{Event: "submitted", Session: session, Operation: operation, Marker: marker},
		{Event: "received", Session: session, Marker: marker},
	}) {
		return invalid
	}
	return nil
}

// Release-operator inputs. Both files are explicitly pinned. The driver
// owns the vendor-specific session setup and observation, outside the app.
type attachedReleaseCheck struct {
	target        AttachedPath
	harnessPath   string
	harnessDigest string
	driverPath    string
	driverDigest  string
}

// Refuse aliases, substitutions and searches on PATH.
func attachedExecutable(name, digest string) bool {
	pin, err := hex.DecodeString(digest)
	if err != nil || len(pin) != sha256.Size || !filepath.IsAbs(name) || filepath.Clean(name) != name {
		return false
	}
	resolved, err := filepath.EvalSymlinks(name)
	if err != nil || resolved != name {
		return false
	}
	info, err := os.Lstat(name)
	if err != nil || !info.Mode().IsRegular() || info.Mode().Perm()&0111 == 0 {
		return false
	}
	file, err := os.Open(name)
	if err != nil {
		return false
	}
	defer file.Close()
	actual, err := file.Stat()
	if err != nil || !os.SameFile(info, actual) {
		return false
	}
	sum := sha256.New()
	_, err = io.Copy(sum, file)
	return err == nil && bytes.Equal(sum.Sum(nil), pin)
}

// Keep the driver's stdout bounded even if it starts logging instead of
// returning its witness. Never copy process output into the test log.
type attachedOutput struct {
	data   bytes.Buffer
	limit  int
	cancel context.CancelFunc
}

// Cancel the release probe on the first oversized write.
func (self *attachedOutput) Write(p []byte) (int, error) {
	if len(p) > self.limit-self.data.Len() {
		self.cancel()
		return 0, errors.New("attached session output exceeded the limit")
	}
	return self.data.Write(p)
}

// Check the release installed on this host. A missing host is open. A
// configured host that cannot prove delivery fails the requested path.
func (self *attachedReleaseCheck) run(ctx context.Context, directory string) *LiveResult {
	if self.driverPath == "" {
		return &LiveResult{Result: LiveResultOpen, Reason: "no attached release driver"}
	}
	fail := func(reason string) *LiveResult { return &LiveResult{Result: LiveResultFail, Reason: reason} }
	pinned := func() bool {
		return self.driverPath != self.harnessPath && attachedExecutable(self.driverPath, self.driverDigest) &&
			attachedExecutable(self.harnessPath, self.harnessDigest)
	}
	if ctx.Err() != nil || self.target.operation() == "" || self.target.Version == "" || !pinned() {
		return fail("invalid attached release pin")
	}
	marker := rand.Text()
	data, err := jsonv2.Marshal(struct {
		Target  AttachedPath `json:"target"`
		Harness string       `json:"harness"`
		Image   string       `json:"image"`
		Marker  string       `json:"marker"`
	}{Target: self.target, Harness: self.harnessPath, Image: self.harnessDigest, Marker: marker})
	if err != nil {
		return fail("cannot encode release probe")
	}
	settings := DefaultLiveSettings()
	probe, cancel := context.WithTimeout(ctx, settings.RunTimeout)
	defer cancel()
	output := &attachedOutput{limit: settings.OutputByteCount, cancel: cancel}
	command := exec.CommandContext(probe, self.driverPath)
	command.Dir = directory
	command.Env = []string{"HOME=" + directory, "TMPDIR=" + directory}
	command.Stdin = bytes.NewReader(data)
	command.Stdout = output
	command.WaitDelay = settings.VersionTimeout
	if err := command.Run(); err != nil || probe.Err() != nil {
		return fail("attached release controller did not complete")
	}
	if err := self.target.Replay(self.harnessDigest, marker, output.data.Bytes()); err != nil || !pinned() || probe.Err() != nil {
		return fail("unconfirmed attached delivery")
	}
	return &LiveResult{Result: LiveResultPass, Version: self.target.Version}
}
