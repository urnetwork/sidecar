//go:build !ios_extension && !sidecar_http

// A strict token's presentation apart from its call (oauth_present.go). What it does for a connection and a plan is in
// oauth_strict_test.go and plan_renew_test.go.

package sidecar

import (
	"context"
	"errors"
	"testing"
	"time"
)

// A presentation that panics ends itself alone: its call is told that it was cut off, the device goes on, and nobody waits
// for it any longer.
func TestStrictPresentationThatPanicsEndsAlone(t *testing.T) {
	presentations := newStrictPresentations()
	answer, err := presentStrictToken(t.Context(), presentations, clockOrReal(nil), time.Minute, "connection",
		func(ctx context.Context) *connectionPresented { panic("an answer nobody expected") },
		func(presented *connectionPresented) { t.Error("an answer was dropped where there was none") })
	if answer != nil || !errors.Is(err, errStrictPresentationCut) {
		t.Fatalf("the call was answered %+v, %v", answer, err)
	}
	if err := presentations.wait(t.Context(), "connection"); err != nil {
		t.Fatal(err)
	}
	if count := len(presentations.running); count != 0 {
		t.Fatalf("%d presentations are still under way", count)
	}
}
