//go:build !ios_extension && !sidecar_http

// service_call's canonical path (DESIGN-COMPUTE §25.9; CONN-M13-03): percent-encodings decoded once and re-encoded by
// RFC 3986's rules, the refusals §25.9 names, and a request URL whose request line carries the canonical path byte for
// byte.

package sidecar_test

import (
	"net/url"
	"strings"
	"testing"

	"github.com/urnetwork/sidecar"
)

// Each refusal §25.9 names answers invalid_path: an encoded / or \ or NUL, a . or .. segment however written, an
// empty segment, a ;, ( or ), a control or non-ASCII character; and what the file's reading adds, a raw ? or #, a %
// that is no encoding, and a double encoding a server that decodes twice would read as one of the refused.
func TestServiceCanonicalPathRefusals(t *testing.T) {
	for _, path := range []string{
		"",
		"calendar/v3",
		"/",
		"/a%2Fb",
		"/a%2fb",
		"/a%5Cb",
		"/a%5cb",
		"/a\\b",
		"/a%00b",
		"/a/./b",
		"/a/../b",
		"/a/%2E/b",
		"/a/%2e%2E/b",
		"/..",
		"/a//b",
		"/a/",
		"//a",
		"/a;b",
		"/a%3Bb",
		"/a(b",
		"/a%28b",
		"/a)b",
		"/a%29b",
		"/a\x01b",
		"/a%01b",
		"/a\x7fb",
		"/a%7Fb",
		"/café",
		"/caf%C3%A9",
		"/a%zzb",
		"/a%2",
		"/a%",
		"/a?b",
		"/a#b",
		"/a%252Fb",
		"/a%255Cb",
		"/a%2500",
	} {
		canonical, err := sidecar.ServiceCanonicalPath(path)
		if sidecar.ServiceErrorCodeOf(err) != sidecar.ServiceCodeInvalidPath {
			t.Errorf("%q: %q, %v, want invalid_path", path, canonical, err)
		}
	}
}

// What passes is decoded once and re-encoded in one form: unreserved characters and the kept sub-delims as themselves,
// everything else in uppercase hex; and the canonical form of a canonical path is itself.
func TestServiceCanonicalPathForms(t *testing.T) {
	for _, c := range []struct{ path, canonical string }{
		{path: "/calendar/v3/calendars/primary/events", canonical: "/calendar/v3/calendars/primary/events"},
		{path: "/a%7Eb", canonical: "/a~b"},
		{path: "/a%7eb", canonical: "/a~b"},
		{path: "/a%41", canonical: "/aA"},
		{path: "/a b", canonical: "/a%20b"},
		{path: "/a%20b", canonical: "/a%20b"},
		{path: "/a%3fb", canonical: "/a%3Fb"},
		{path: "/a%23b", canonical: "/a%23b"},
		{path: "/acl/user:someone@mail.example", canonical: "/acl/user:someone@mail.example"},
		{path: "/v1.0/$batch", canonical: "/v1.0/$batch"},
		{path: "/a!$&'*+,=b", canonical: "/a!$&'*+,=b"},
		{path: "/a%25", canonical: "/a%25"},
		{path: "/a\"b<c>", canonical: "/a%22b%3Cc%3E"},
		{path: "/...", canonical: "/..."},
	} {
		canonical, err := sidecar.ServiceCanonicalPath(c.path)
		if err != nil || canonical != c.canonical {
			t.Errorf("%q: %q, %v, want %q", c.path, canonical, err, c.canonical)
			continue
		}
		if again, err := sidecar.ServiceCanonicalPath(canonical); err != nil || again != canonical {
			t.Errorf("%q is not its own canonical form: %q, %v", canonical, again, err)
		}
	}
}

// The request URL carries the canonical path as its escaped path, so the request line sends exactly what the rules
// matched, with the daemon's encoding of the query after it; a path that is not canonical builds no URL.
func TestServiceRequestUrlSendsCanonical(t *testing.T) {
	for _, path := range []string{"/a%20b/c", "/calendar/v3/calendars/primary/events", "/a%3Fb", "/acl/user:x@mail.example", "/a%25"} {
		target, err := sidecar.ServiceRequestUrl("www.service.example", path, url.Values{"q": {"a b&c"}})
		if err != nil {
			t.Fatalf("%q: %v", path, err)
		}
		if target.EscapedPath() != path || !strings.HasPrefix(target.RequestURI(), path+"?") || target.Scheme != "https" || target.Host != "www.service.example" {
			t.Errorf("%q: %s, request line %s", path, target, target.RequestURI())
		}
		if target.Query().Get("q") != "a b&c" {
			t.Errorf("%q: the query %q", path, target.RawQuery)
		}
	}
	for _, path := range []string{"/a%7eb", "/a b", "/a/../b", "/a%2Fb"} {
		if _, err := sidecar.ServiceRequestUrl("www.service.example", path, nil); sidecar.ServiceErrorCodeOf(err) != sidecar.ServiceCodeInvalidPath {
			t.Errorf("%q built a URL: %v", path, err)
		}
	}
}
