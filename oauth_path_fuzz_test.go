//go:build !ios_extension && !sidecar_http

// FuzzServiceCanonicalPath (DESIGN-COMPUTE §25.9; CONN-M13-03): service_call's canonical path over any input, total,
// idempotent, and holding none of what §25.9 refuses; and the request URL built from it carries it byte for byte, so
// the path the rules matched is the path sent.

package sidecar_test

import (
	"strings"
	"testing"
	"unicode/utf8"

	"github.com/urnetwork/sidecar"
)

func FuzzServiceCanonicalPath(f *testing.F) {
	for _, seed := range []string{
		"/calendar/v3/calendars/primary/events",
		"/v1.0/me/calendarView",
		"/a%2Fb",
		"/a%252Fb",
		"/a/../b",
		"/a/%2e%2E/b",
		"/a b%20c",
		"/acl/user:x@mail.example",
		"/a%7e%41",
		"/a;b",
		"/caf%C3%A9",
		"//",
		"/a%",
		"",
	} {
		f.Add(seed)
	}
	f.Fuzz(func(t *testing.T, path string) {
		canonical, err := sidecar.ServiceCanonicalPath(path)
		if err != nil {
			if sidecar.ServiceErrorCodeOf(err) != sidecar.ServiceCodeInvalidPath {
				t.Fatalf("%q: a refusal that is not invalid_path: %v", path, err)
			}
			return
		}
		again, err := sidecar.ServiceCanonicalPath(canonical)
		if err != nil || again != canonical {
			t.Fatalf("%q gave %q, whose canonical form is %q, %v", path, canonical, again, err)
		}
		if !strings.HasPrefix(canonical, "/") || !utf8.ValidString(canonical) {
			t.Fatalf("%q gave %q", path, canonical)
		}
		for _, refused := range []string{"//", "%2F", "%5C", "%00", "\\", ";", "(", ")", "?", "#"} {
			if strings.Contains(canonical, refused) {
				t.Fatalf("%q gave %q, which holds %q", path, canonical, refused)
			}
		}
		for _, segment := range strings.Split(canonical[1:], "/") {
			if segment == "" || segment == "." || segment == ".." {
				t.Fatalf("%q gave %q, with the segment %q", path, canonical, segment)
			}
		}
		for i := 0; i < len(canonical); i += 1 {
			if b := canonical[i]; b < 0x21 || 0x7e < b {
				t.Fatalf("%q gave %q, holding the byte %#x", path, canonical, b)
			}
		}
		target, err := sidecar.ServiceRequestUrl("api.service.example", canonical, nil)
		if err != nil {
			t.Fatalf("%q's canonical %q built no URL: %v", path, canonical, err)
		}
		if target.EscapedPath() != canonical || target.RequestURI() != canonical {
			t.Fatalf("%q's canonical %q is sent as %q", path, canonical, target.RequestURI())
		}
	})
}
