//go:build !ios_extension && !sidecar_http && !js

package sidecar

import (
	"context"
	"errors"
	"testing"
	"time"
)

// The passkey unlocks a sheet of the key origin's from its own document alone, and once: a page of ur.io's that ran the
// ceremony itself, another challenge, a refusal and a browser without a key unlock nothing.
func TestPageUnlockTakesTheKeyOriginsPasskeyAlone(t *testing.T) {
	world := newTestApproverWorld(t)
	t.Cleanup(world.sidecar.InstallApproverLog(world.log))
	channel := newTestPresencePageChannel(t, world)
	if err := channel.Unlock(t.Context(), func(step *PagePresenceStep) { t.Error("asked without a key") }); !errors.Is(err, ErrPresenceNoKey) {
		t.Errorf("without a key: %v", err)
	}
	browser := newTestPageBrowser(t)
	enrollTestPageKey(t, world, channel, browser)
	unlock := func() error {
		ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
		defer cancel()
		return channel.Unlock(ctx, func(step *PagePresenceStep) {
			if step.Ceremony.Operation != PagePresenceDecide {
				t.Errorf("it asks for %s", step.Ceremony.Operation)
			}
			browser.complete(channel, step)
		})
	}
	keyOrigin := testPresenceSubdomainOrigin("sidecar")
	for _, c := range []struct {
		name    string
		change  func()
		unlocks bool
	}{
		{name: "the frame", unlocks: true, change: func() {
			browser.getOrigin, browser.crossOrigin, browser.topOrigin = keyOrigin, true, testPresenceOrigin
		}},
		{name: "Safari's frame", unlocks: true, change: func() { browser.getOrigin, browser.crossOrigin = keyOrigin, true }},
		{name: "a window of its own", unlocks: true, change: func() { browser.getOrigin = keyOrigin }},
		{name: "ur.io's page", change: func() { browser.getOrigin = testPresenceOrigin }},
		{name: "a frame under another page", change: func() {
			browser.getOrigin, browser.crossOrigin, browser.topOrigin = keyOrigin, true, "https://phish.example"
		}},
		{name: "an answer to another question", change: func() { browser.getOrigin, browser.challenge = keyOrigin, make([]byte, 32) }},
	} {
		browser.getOrigin, browser.crossOrigin, browser.topOrigin, browser.challenge = "", false, "", nil
		c.change()
		if err := unlock(); (err == nil) != c.unlocks {
			t.Errorf("%s: %v", c.name, err)
		}
	}
	if err := channel.Unlock(t.Context(), func(step *PagePresenceStep) {
		channel.CancelPresence(t.Context(), step.SessionId)
	}); err == nil {
		t.Error("a refusal unlocked it")
	}
	if posted := postedStatements(t, world.sidecar); len(posted) != 1 || world.decisionCount() != 0 {
		t.Errorf("%d statements posted, %d decisions, beside the key's own", len(posted), world.decisionCount())
	}
}
