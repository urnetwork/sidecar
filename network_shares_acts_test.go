//go:build !js && !ios && !android && !sdk_mobile_bind && !ios_extension && !sidecar_http

// How often a browser asks the presence key for an act on a share (network_shares_acts.go; decision 1438).

package sidecar

import (
	"errors"
	"testing"
	"time"
)

// An act that waits for its approval isn't asked for again, for the very same content, in that screen, for 30 minutes at
// most. A denial, any other failure and success each end that, so the next press asks the key again.
func TestAShareActIsConfirmedOnceWhileItWaits(t *testing.T) {
	const act = "turn_on"
	content := []string{"what was shown", "168h0m0s"}
	pending := &ApprovalPendingError{ApprovalId: testConfigId("a share's approval")}
	for name, c := range map[string]struct {
		// how the first press ended, and the next one
		ended   error
		screen  bool
		act     string
		content []string
		later   time.Duration
		asks    bool
	}{
		"it waits":                         {ended: pending},
		"it waits, half an hour later":     {ended: pending, later: 30 * time.Minute, asks: true},
		"the approval was denied":          {ended: errors.Join(ErrBridgeFileRefused, ErrApprovalDenied), asks: true},
		"the approval was cancelled":       {ended: ErrApprovalCancelled, asks: true},
		"it failed":                        {ended: ErrBridgeFileUncertain, asks: true},
		"it is done":                       {asks: true},
		"it waits, for another time":       {ended: pending, content: []string{"what was shown", "720h0m0s"}, asks: true},
		"it waits, something else shown":   {ended: pending, content: []string{"another share", "168h0m0s"}, asks: true},
		"it waits, another act":            {ended: pending, act: "use", asks: true},
		"it waits, in a screen opened new": {ended: pending, screen: true, asks: true},
	} {
		world, _, saver := newTestHarnessSaver(t, `{"version":1}`)
		clock := &presenceActTestClock{now: world.core.clock.Now()}
		world.core.clock = clock
		acts := world.core.NetworkShareActs()
		done, err := acts.confirm(t.Context(), act, content)
		if err != nil || len(saver.asked) != 1 || saver.asked[0] != HarnessSaveNetworkShare {
			t.Fatalf("%s: the first press asked %v: %v", name, saver.asked, err)
		}
		done(c.ended)
		clock.now = clock.now.Add(c.later)
		if c.screen {
			acts = world.core.NetworkShareActs()
		}
		nextAct, nextContent := act, content
		if c.act != "" {
			nextAct = c.act
		}
		if c.content != nil {
			nextContent = c.content
		}
		if _, err := acts.confirm(t.Context(), nextAct, nextContent); err != nil || (len(saver.asked) == 2) != c.asks {
			t.Errorf("%s: the next press asked the key %t, want %t: %v", name, len(saver.asked) == 2, c.asks, err)
		}
	}
}

// Nobody's press that the key didn't confirm is held for the next one.
func TestAShareActTheKeyRefusedIsAskedAgain(t *testing.T) {
	world, _, saver := newTestHarnessSaver(t, `{"version":1}`)
	acts := world.core.NetworkShareActs()
	saver.message = []byte("another message")
	if _, err := acts.confirm(t.Context(), "end", testConfigId("a share")); err == nil {
		t.Fatal("an answer over something else confirmed the act")
	}
	saver.message = nil
	if _, err := acts.confirm(t.Context(), "end", testConfigId("a share")); err != nil || len(saver.asked) != 2 {
		t.Fatalf("asked %d times: %v", len(saver.asked), err)
	}
}
