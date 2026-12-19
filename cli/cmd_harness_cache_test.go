package main

import (
	"errors"
	"testing"

	"github.com/urnetwork/sidecar"
)

// Piped input cannot enable provider retention. Refuse other modes
// before opening any daemon connection or showing a confirmation.
func TestUrHarnessCacheLonger(t *testing.T) {
	view := &urHarnessView{}
	if err := view.cacheLonger(t.Context(), "auto"); !errors.Is(err, sidecar.ErrHarnessPersonOnly) {
		t.Fatal("accepted piped retention choice")
	}
	view.person = true
	if err := view.cacheLonger(t.Context(), "always"); err == nil {
		t.Fatal("accepted unknown mode")
	}
}
