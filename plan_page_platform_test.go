//go:build !js && !ios_extension && !sidecar_http

// The plans and connection hosts share a platform switch, but never their grants.
package sidecar

import (
	"go/build"
	"testing"
)

// Only a full js/wasm page Worker can enter the page admission checks. The browser extension's read-only leg
// (sidecar_http) reads that it is none, as every other build does, whatever its page tag says, and the iOS extension has
// neither file. A page tag alone on a native app is inert.
func TestPlanPagePlatformConstraints(t *testing.T) {
	for _, target := range []struct {
		goos   string
		goarch string
		tags   []string
		worker bool
		other  bool
	}{
		{goos: "js", goarch: "wasm", tags: []string{"sidecar_page"}, worker: true},
		{goos: "js", goarch: "wasm", tags: []string{"sidecar_page", "sidecar_testhooks"}, worker: true},
		{goos: "js", goarch: "wasm", other: true},
		{goos: "js", goarch: "wasm", tags: []string{"sidecar_http"}, other: true},
		{goos: "js", goarch: "wasm", tags: []string{"sidecar_page", "sidecar_http"}, other: true},
		{goos: "ios", goarch: "arm64", tags: []string{"ios_extension"}},
		{goos: "darwin", goarch: "arm64", other: true},
		{goos: "linux", goarch: "amd64", tags: []string{"sidecar_page"}, other: true},
	} {
		leg := build.Default
		leg.GOOS, leg.GOARCH, leg.BuildTags = target.goos, target.goarch, target.tags
		worker, err := leg.MatchFile(".", "sidecar_page_leg.go")
		if err != nil {
			t.Fatal(err)
		}
		other, err := leg.MatchFile(".", "sidecar_other_leg.go")
		if err != nil {
			t.Fatal(err)
		}
		if worker != target.worker || other != target.other {
			t.Errorf("%s/%s tags %v selected worker %t and other %t", target.goos, target.goarch, target.tags, worker, other)
		}
	}
	if sidecarEnrolledPageLeg {
		t.Fatal("native build enabled the enrolled page host")
	}
}
