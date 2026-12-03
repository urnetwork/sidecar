//go:build !ios_extension && !js

// FuzzTlsRouteTable (§13.7; the plan's section 3): a tls block is a person's text and a request path the visitor's, so
// the parse takes any document without a panic, refusing with ErrAclPolicyInvalid and no policy, and every table it
// passes is well formed; and TlsRouteMode takes any table it passed and any path without a panic, answering a mode this
// build names and never a mode more open than the plan's own reading, written apart with net/url
// (testTlsRouteReference): its further closed rules and readings only ever close. go's fuzz corpus reader needs a file
// system, which the js legs have none of, so this file is off them.

package sidecar

import (
	"errors"
	"net/url"
	"regexp"
	"strings"
	"testing"
)

// The plan's own reading of a path against a table, apart from TlsRouteMode: the path decoded by url.PathUnescape;
// required for an encoded "/" or "\", a dot segment or "//", and otherwise the longest segment-boundary prefix, the more
// closed of two alike, required where none takes the path or a mode is none this build names.
func testTlsRouteReference(routes []AclTlsRoute, path string) AclTlsRouteMode {
	lowered := strings.ToLower(path)
	if !strings.HasPrefix(path, "/") || strings.Contains(lowered, "%2f") || strings.Contains(lowered, "%5c") {
		return AclTlsRouteModeRequired
	}
	decoded, err := url.PathUnescape(path)
	if err != nil {
		return AclTlsRouteModeRequired
	}
	segments := strings.Split(decoded[1:], "/")
	for i, segment := range segments {
		if segment == "." || segment == ".." || (segment == "" && i+1 < len(segments)) {
			return AclTlsRouteModeRequired
		}
	}
	mode := AclTlsRouteModeRequired
	longest := -1
	for _, route := range routes {
		takes := decoded == route.Prefix ||
			(strings.HasPrefix(decoded, route.Prefix) && (route.Prefix == "/" || decoded[len(route.Prefix)] == '/'))
		switch {
		case !takes:
		case longest < len(route.Prefix):
			mode, longest = route.Mode, len(route.Prefix)
		case longest == len(route.Prefix):
			mode = min(mode, route.Mode)
		}
	}
	if mode.String() == "" {
		return AclTlsRouteModeRequired
	}
	return mode
}

// A path of lowercase segments alone, which every reading reads alike against a table of lowercase prefixes, so there
// the two answers must be the same.
var testTlsRoutePlainPath = regexp.MustCompile(`^(/[a-z0-9_-]+)*/?$`)

func FuzzTlsRouteTable(f *testing.F) {
	for _, seed := range []struct {
		source string
		path   string
	}{
		{source: testTlsBlockDocument, path: "/admin/users"},
		{source: `{"tls": {"tls/443/wiki": {"routes": {"/": "public", "/admin": "required"}}}}`, path: "/public/..;/admin"},
		{source: `{"tls": {"tls/443/wiki": {"routes": {"/": "public", "/admin": "required"}}}}`, path: "/ADMIN"},
		{source: `{"tls": {"tls/443/wiki": {"routes": {"/api": "optional"}, "invites": ["dana@acme.example"]}}}`, path: "/%61pi/v1"},
		{source: `{"tls": {"tls/8443/@": {"routes": {"/café": "public"}}}}`, path: "/caf%C3%A9"},
		{source: `{"tls": {"tls/443/wiki": {"routes": {"/a": "public"}}}}`, path: "/a%2Fb"},
		{source: `{"tls": {"tls/443/wiki": {"routes": {"/a": "public"}}}}`, path: "/a%00"},
		{source: `{"tls": {"tls/443/wiki": {"routes": {"/a/": "public"}}}}`, path: "/a/"},
		{source: `{"tls": []}`, path: "//"},
		{source: `{"tls": {"tls/443/wiki": {"invites": ["Dana@acme.example"]}}}`, path: "/%"},
	} {
		f.Add(seed.source, seed.path)
	}
	fixed := []AclTlsRoute{
		{Prefix: "/", Mode: AclTlsRouteModePublic},
		{Prefix: "/admin", Mode: AclTlsRouteModeRequired},
		{Prefix: "/api", Mode: AclTlsRouteModeOptional},
	}
	settings := DefaultAclTlsBlockSettings()
	f.Fuzz(func(t *testing.T, source string, path string) {
		tables := [][]AclTlsRoute{fixed}
		policy, err := ParseAclPolicy([]byte(source))
		switch {
		case err != nil:
			if policy != nil || !errors.Is(err, ErrAclPolicyInvalid) {
				t.Fatalf("a refusal with a policy or another error: %v", err)
			}
		case policy.Tls != nil:
			local := &AclLocalPolicy{Tls: policy.Tls}
			for _, endpoint := range policy.Tls.Endpoints {
				if !aclTlsEndpointName(endpoint.Name) || settings.RouteMaxCount < len(endpoint.Routes) || settings.InviteMaxCount < len(endpoint.Invites) {
					t.Fatalf("the parse passed an entry the schema refuses: %d routes, %d invites", len(endpoint.Routes), len(endpoint.Invites))
				}
				for _, route := range endpoint.Routes {
					if !aclTlsRoutePrefixValid(route.Prefix, settings) || route.Mode.String() == "" {
						t.Fatalf("the parse passed a route the grammar refuses: %+v", route)
					}
				}
				for _, invite := range endpoint.Invites {
					if !aclTlsInviteValid(invite, settings) {
						t.Fatal("the parse passed an invite that is no email in lowercase")
					}
				}
				tables = append(tables, endpoint.Routes, local.TlsEndpointRules(endpoint.Name).Routes)
			}
		}
		for i, routes := range tables {
			mode := TlsRouteMode(routes, path)
			if mode.String() == "" {
				t.Fatalf("no mode for %q", path)
			}
			reference := testTlsRouteReference(routes, path)
			if reference < mode {
				t.Fatalf("%q read %v, more open than the plan's reading, %v", path, mode, reference)
			}
			// the first table is the fixed one, every prefix lowercase
			if i == 0 && testTlsRoutePlainPath.MatchString(path) && mode != reference {
				t.Fatalf("a plain path %q read %v and %v", path, mode, reference)
			}
		}
	})
}
