//go:build !ios_extension && !sidecar_http

package sidecar

import (
	"bytes"
	"os"
	"testing"
)

// The programs carry the list as it lies here, byte for byte. The journeys' programs are built with a stand-in for it (sdk's
// cgo/alone), in which one way counts as passed that nobody has checked live. A program that is released never has that one.
func TestAttachedPathsAreTheShippedList(t *testing.T) {
	shipped, err := os.ReadFile("harness_attached_paths.json")
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(attachedRelease, shipped) {
		t.Fatal("this build carries another list than harness_attached_paths.json")
	}
	if bytes.Contains(attachedRelease, []byte("a10ea10ea10ea10ea10ea10ea10ea10ea10ea10e")) {
		t.Fatal("this build carries the journeys' stand-in for the list")
	}
}
