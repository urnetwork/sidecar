//go:build !js && !ios && !android && !sdk_mobile_bind && !ios_extension && !sidecar_http

package sidecar

import (
	"bytes"
	"context"
	"errors"
	"slices"
	"strings"
	"testing"
)

// In a browser a copy begins with the person's key alone, over lines that say what is copied and of which network, and each
// asking is another one. No press of theirs takes its place.
func TestTakeoutConfirmAsksInTheSheet(t *testing.T) {
	world, _, saver := newTestHarnessSaver(t, `{"version":1}`)
	for i := range 2 {
		consent, err := world.core.ConfirmTakeout(t.Context(), &TakeoutConfirmArgs{GoesOn: i == 1})
		if err != nil || consent != TakeoutConsentUnlock {
			t.Fatalf("%d: %q %v", i, consent, err)
		}
		lines := testOldVersionsLines(saver.facts[i])
		if saver.asked[i] != HarnessSaveTakeout || !slices.Contains(lines, "act: everything_copied") ||
			!slices.ContainsFunc(lines, func(line string) bool { return strings.HasPrefix(line, "network: ") }) {
			t.Errorf("%d: told %q for %q", i, lines, saver.asked[i])
		}
	}
	if bytes.Equal(saver.seen[0], saver.seen[1]) {
		t.Error("an answer would do for another copy")
	}

	saver.key = nil
	if consent, err := world.core.ConfirmTakeout(t.Context(), &TakeoutConfirmArgs{}); consent != "" || !errors.Is(err, ErrSidecarActPresence) {
		t.Errorf("nobody answered: %q %v", consent, err)
	}
	pressed := false
	world.core.SetHarnessSavePress(func(ctx context.Context, step *HarnessSaveStep) error {
		pressed = true
		return nil
	})
	if consent, err := world.core.ConfirmTakeout(t.Context(), &TakeoutConfirmArgs{}); consent != "" || !errors.Is(err, ErrSidecarActPresence) || pressed {
		t.Errorf("with a press alone: %q %v, asked for one: %t", consent, err, pressed)
	}
}

// An app has asked for its device's unlock itself, so nothing here says yes for it.
func TestTakeoutConfirmIsABrowsers(t *testing.T) {
	world, _, _ := newTestHarnessSaver(t, `{"version":1}`)
	world.core.SetHarnessSavePresence(nil)
	if consent, err := world.core.ConfirmTakeout(t.Context(), &TakeoutConfirmArgs{}); consent != "" || !errors.Is(err, ErrSidecarActPresence) {
		t.Errorf("an app: %q %v", consent, err)
	}
}
