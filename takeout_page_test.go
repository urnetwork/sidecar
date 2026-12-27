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
// asking is another one. Without a key it is their press in the same sheet, which brings no logins.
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
	// nobody to press either
	if consent, err := world.core.ConfirmTakeout(t.Context(), &TakeoutConfirmArgs{NoKey: true}); consent != "" || !errors.Is(err, ErrSidecarActPresence) {
		t.Errorf("no sheet: %q %v", consent, err)
	}
	pressed, answer := []HarnessSave{}, error(nil)
	world.core.SetHarnessSavePress(func(ctx context.Context, step *HarnessSaveStep) error {
		if len(step.Facts) != 0 {
			pressed = append(pressed, step.Save)
		}
		return answer
	})
	if consent, err := world.core.ConfirmTakeout(t.Context(), &TakeoutConfirmArgs{NoKey: true}); err != nil || consent != TakeoutConsentWord {
		t.Errorf("pressed: %q %v", consent, err)
	}
	answer = errors.New("closed")
	if consent, err := world.core.ConfirmTakeout(t.Context(), &TakeoutConfirmArgs{NoKey: true}); consent != "" || !errors.Is(err, ErrSidecarActPresence) {
		t.Errorf("closed: %q %v", consent, err)
	}
	if want := []HarnessSave{HarnessSaveTakeout, HarnessSaveTakeout}; !slices.Equal(pressed, want) {
		t.Errorf("pressed for %q, want %q", pressed, want)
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
