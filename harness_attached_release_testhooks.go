//go:build linux && !android && !sdk_mobile_bind && !sidecar_http && !ios_extension && sidecar_e2e && sidecar_pending && sidecar_localstack && sidecar_testhooks

// §7.12's delivery paths stay closed in a release until a live run against
// the vendor's own binary passes. The private world drives a recorded harness
// in its place, so a test opens exactly the rows its recording implements.
// Every other gate, claim, record and signature on the path stays the product's.
package sidecar

import (
	"context"
	"encoding/json"
	"slices"
	"testing"
)

// One release row a recorded harness implements.
type AttachedReleasePathForTest struct {
	Binary  string
	Version string
	Path    string
}

// Marks the named rows as passed for a nonparallel test, and restores the
// embedded table at cleanup. The caller opens the paths before it starts a
// device and closes every device first. The table still has to parse as a
// release's own would, with each pinned version accounting for all its paths.
//
// The release launches with every harness the named rows are of. Gemini CLI and
// Copilot CLI join only after version 1 (CO-145), whose release
// OpenAttachedLaunchReleaseForTest opens.
func OpenAttachedReleaseForTest(t testing.TB, commit string, open ...AttachedReleasePathForTest) {
	t.Helper()
	openAttachedReleaseForTest(t, commit, true, open)
}

// The same for version 1, which launches with the harnesses it ships with: a
// path of another one stays closed, as a live pass leaves it.
func OpenAttachedLaunchReleaseForTest(t testing.TB, commit string, open ...AttachedReleasePathForTest) {
	t.Helper()
	openAttachedReleaseForTest(t, commit, false, open)
}

// Opens each path in open at commit until the test ends; with later, a harness version 1 does not launch with is launched
// too.
func openAttachedReleaseForTest(t testing.TB, commit string, later bool, open []AttachedReleasePathForTest) {
	t.Helper()
	if !testing.Testing() {
		panic("an attached release opens only in a test binary")
	}
	manifest, err := parseAttachedPaths(attachedRelease)
	if err != nil {
		t.Fatal(err)
	}
	for _, path := range open {
		found := false
		for _, row := range manifest.Paths {
			if row.Binary == path.Binary && row.Version == path.Version && row.Path == path.Path {
				row.State, row.Commit, found = "pass", commit, true
			}
		}
		if !found {
			t.Fatalf("the release pins no %s %s %s path", path.Binary, path.Version, path.Path)
		}
		if later && !slices.Contains(manifest.Launch, path.Binary) {
			manifest.Launch = append(manifest.Launch, path.Binary)
		}
	}
	data, err := json.Marshal(manifest)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := parseAttachedPaths(data); err != nil {
		t.Fatalf("the opened paths are no valid release table: %v", err)
	}
	previous := attachedRelease
	attachedRelease = data
	t.Cleanup(func() { attachedRelease = previous })
}

// Opens a preview path beside the rows already open. The answer closes it
// again, as a live run that finds the vendor's preview changed would.
func OpenAttachedPreviewForTest(t testing.TB, commit string, preview AttachedReleasePathForTest) func() {
	t.Helper()
	before := attachedRelease
	OpenAttachedReleaseForTest(t, commit, preview)
	return func() { attachedRelease = before }
}

// A task as a release before the asking device's own model check sent it: the
// same signed request in the same thread, with no gate read first. The session
// has to be one the vault offers now, so only the daemon's check can refuse it.
func SendAttachedBeforeModelCheckForTest(ctx context.Context, t testing.TB, running *Sidecar, binary string, task string) string {
	t.Helper()
	vault, err := running.attachedVault()
	if err != nil {
		t.Fatal(err)
	}
	offers, err := vault.offers(ctx)
	if err != nil {
		t.Fatal(err)
	}
	for _, offer := range offers {
		if offer.session.Harness != binary || offer.stale {
			continue
		}
		model := offer.session.Models[0]
		sent, err := vault.postPerson(ctx, offer.session.Agent, nil, &AgentAttachedRun{Op: "request", Offer: offer.name(),
			Model: "harness/" + binary + "/" + model.Id, Effort: model.Efforts[len(model.Efforts)-1], Task: task, WhenBusy: "queue"})
		if err != nil {
			t.Fatal(err)
		}
		return sent.Message.Thread.String()
	}
	t.Fatalf("the vault offers no open %s session", binary)
	return ""
}
