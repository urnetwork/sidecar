//go:build !js && !ios_extension && !sidecar_http

// Check which builds expose local session search.
package sidecar

import (
	"go/build"
	"testing"
)

// QD-2118 permits only the signed member method in the page Worker.
// Native generic search must not reach the page, or either reach HTTP,
// a generic JS build or an extension.
func TestSessionSearchBuildBoundaries(t *testing.T) {
	for _, leg := range []struct {
		name    string
		tags    []string
		native  bool
		member  bool
		generic bool
		page    bool
	}{
		{name: "native", native: true, member: true, generic: true},
		{name: "generic"},
		{name: "http", tags: []string{"sidecar_http"}},
		{name: "conflicting roles", tags: []string{"sidecar_page", "sidecar_http"}},
		{name: "extension", native: true, tags: []string{"ios_extension"}},
		{name: "page", tags: []string{"sidecar_page"}, member: true, page: true},
		{name: "page hooks", tags: []string{"sidecar_page", "sidecar_testhooks"}, member: true, page: true},
	} {
		t.Logf("build leg %s", leg.name)
		target := build.Default
		if !leg.native {
			target.GOOS = "js"
			target.GOARCH = "wasm"
			target.CgoEnabled = false
		}
		target.BuildTags = leg.tags
		for name, want := range map[string]bool{
			"session_search.go": leg.member, "session_search_member.go": leg.member,
			"session_search_native.go": leg.generic, "session_search_page.go": leg.page,
			"session_search_files.go": leg.generic,
		} {
			if got, err := target.MatchFile(".", name); err != nil || got != want {
				t.Fatalf("%s matched %v, want %v, error %v", name, got, want, err)
			}
		}
	}
}
