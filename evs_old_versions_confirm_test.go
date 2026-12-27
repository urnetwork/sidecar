//go:build !js && !ios && !android && !sdk_mobile_bind && !ios_extension && !sidecar_http

package sidecar

// evs_old_versions_confirm_test.go -- what a browser asks the person's key for as they delete old versions, or stop it
// (harness_save_facts_old_versions.go).

import (
	"bytes"
	"errors"
	"fmt"
	"slices"
	"testing"
)

// In a browser the key is asked for over what the window was told, the place in it. What the check no longer finds asks
// nobody, and neither does an app, whose person confirmed before.
func TestOldVersionsConfirmTellsTheWindow(t *testing.T) {
	world, _, saver := newTestHarnessSaver(t, `{"version":1}`)
	repoId := NewId()
	factsOf := func(path string) func(place *oldVersionsNamedPlace) ([]*ApprovalLine, error) {
		return func(place *oldVersionsNamedPlace) ([]*ApprovalLine, error) {
			return oldVersionsStopFacts(&OldVersionsDrop{RunsAtMs: 1_800_000_000_000, Paths: []string{path}}, place), nil
		}
	}
	acts := world.core.OldVersionActs()
	for i, path := range []string{"a.md", "b.md"} {
		if err := acts.confirm(t.Context(), repoId, "a deletion", factsOf(path)); err != nil {
			t.Fatal(err)
		}
		want := []string{"act: deletion_stopped", fmt.Sprintf("file: content %q", path), fmt.Sprintf("place: code %q", repoId.String()[:8]),
			"runs_at: time 1800000000000"}
		if got := testOldVersionsLines(saver.facts[i]); !slices.Equal(got, want) || saver.asked[i] != HarnessSaveOldVersions {
			t.Errorf("%s: told %q for %q, want %q", path, got, saver.asked[i], want)
		}
	}
	// what the key confirms holds the lines, and so the file
	confirmed := [][]byte{}
	for i, path := range []string{"a.md", "b.md"} {
		content, err := oldVersionsConfirmed(repoId, "a deletion", saver.facts[i])
		if err != nil || !bytes.Contains(content, []byte(path)) {
			t.Errorf("%s: confirmed %q, %v", path, content, err)
		}
		confirmed = append(confirmed, content)
	}
	if bytes.Equal(confirmed[0], confirmed[1]) {
		t.Error("two files are confirmed by the same content")
	}
	gone := func(*oldVersionsNamedPlace) ([]*ApprovalLine, error) { return nil, ErrEvsDropPreviewMissing }
	if err := acts.confirm(t.Context(), repoId, "a deletion", gone); !errors.Is(err, ErrEvsDropPreviewMissing) || len(saver.asked) != 2 {
		t.Errorf("a check that is gone: %v, asked %d times", err, len(saver.asked))
	}
	saver.key = nil
	if err := acts.confirm(t.Context(), repoId, "a deletion", factsOf("a.md")); !errors.Is(err, ErrSidecarActPresence) {
		t.Errorf("without a key: %v", err)
	}
	world.core.SetHarnessSavePresence(nil)
	if err := acts.confirm(t.Context(), repoId, "a deletion", gone); err != nil {
		t.Errorf("an app: %v", err)
	}
}
