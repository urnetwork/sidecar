//go:build !js && !ios_extension && !sidecar_http

// The plans and connection hosts share a platform switch, but never their grants.
package sidecar

import (
	"go/build"
	"testing"
)

// Only a full js/wasm page Worker can enter the page admission checks. The browser extension's read-only leg
// (sidecar_http) reads that it is none from a file of its own, whatever its page tag says, and every other build from
// theirs; the iOS extension has none of the three. A page tag alone on a native app is inert.
func TestPlanPagePlatformConstraints(t *testing.T) {
	const worker, http, other = "sidecar_page_leg.go", "sidecar_other_leg_http.go", "sidecar_other_leg.go"
	for _, target := range []struct {
		goos   string
		goarch string
		tags   []string
		file   string
	}{
		{goos: "js", goarch: "wasm", tags: []string{"sidecar_page"}, file: worker},
		{goos: "js", goarch: "wasm", tags: []string{"sidecar_page", "sidecar_testhooks"}, file: worker},
		{goos: "js", goarch: "wasm", file: other},
		{goos: "js", goarch: "wasm", tags: []string{"sidecar_http"}, file: http},
		{goos: "js", goarch: "wasm", tags: []string{"sidecar_page", "sidecar_http"}, file: http},
		{goos: "ios", goarch: "arm64", tags: []string{"ios_extension"}},
		{goos: "darwin", goarch: "arm64", file: other},
		{goos: "linux", goarch: "amd64", tags: []string{"sidecar_page"}, file: other},
	} {
		leg := build.Default
		leg.GOOS, leg.GOARCH, leg.BuildTags = target.goos, target.goarch, target.tags
		for _, file := range []string{worker, http, other} {
			selected, err := leg.MatchFile(".", file)
			if err != nil {
				t.Fatal(err)
			}
			if selected != (file == target.file) {
				t.Errorf("%s/%s tags %v: %s selected %t", target.goos, target.goarch, target.tags, file, selected)
			}
		}
	}
	if sidecarEnrolledPageLeg {
		t.Fatal("native build enabled the enrolled page host")
	}
}
