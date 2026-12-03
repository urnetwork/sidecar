package sidecar

// The tls block (§13.7's routes and audience rows; owner decision 811; tls-signin-plan-route-table-store): its parse and
// every refusal, the compile that puts it in the local policy and no row, the block-alone record, the endpoint rules the
// front reads, TlsRouteMode's matching with every closed path rule, and TlsInviteHash's vectors. Pure, on every leg.

import (
	"bytes"
	"errors"
	"slices"
	"strings"
	"testing"

	"google.golang.org/protobuf/proto"

	"github.com/urnetwork/sidecar/protocol/bridge"
)

// A document with a tls block as a person writes one, comments and a trailing comma included.
const testTlsBlockDocument = `{
  "grants": [ { "src": ["autogroup:member"], "dst": ["autogroup:self"], "allow": ["dial"] } ],
  "tls": {
    // the team's wiki: the site and its api open, the admin pages signed in
    "tls/443/wiki": {
      "routes": { "/": "public", "/admin": "required", "/api": "optional" },
      "invites": ["dana@acme.example", "erin.q+site@example.org"],
    },
    "tls/8443/@": { "invites": ["dana@acme.example"] },
    "tls/443/notes": {},
  },
}`

// The document parses into the block as written: endpoints and routes in the order written, invites as given, and an
// entry that writes neither list.
func TestTlsBlockParse(t *testing.T) {
	policy, err := ParseAclPolicy([]byte(testTlsBlockDocument))
	if err != nil {
		t.Fatal(err)
	}
	block := policy.Tls
	if block == nil || len(block.Endpoints) != 3 {
		t.Fatalf("the block: %+v", block)
	}
	wiki := block.Endpoint("tls/443/wiki")
	wantRoutes := []AclTlsRoute{
		{Prefix: "/", Mode: AclTlsRouteModePublic},
		{Prefix: "/admin", Mode: AclTlsRouteModeRequired},
		{Prefix: "/api", Mode: AclTlsRouteModeOptional},
	}
	if wiki == nil || !slices.Equal(wiki.Routes, wantRoutes) ||
		!slices.Equal(wiki.Invites, []string{"dana@acme.example", "erin.q+site@example.org"}) {
		t.Errorf("the wiki's entry: %+v", wiki)
	}
	apex := block.Endpoint("tls/8443/@")
	if apex == nil || len(apex.Routes) != 0 || !slices.Equal(apex.Invites, []string{"dana@acme.example"}) {
		t.Errorf("the apex's entry: %+v", apex)
	}
	if notes := block.Endpoint("tls/443/notes"); notes == nil || len(notes.Routes) != 0 || len(notes.Invites) != 0 {
		t.Errorf("an empty entry: %+v", notes)
	}
	if block.Endpoint("tls/443/elsewhere") != nil || (*AclTlsBlock)(nil).Endpoint("tls/443/wiki") != nil {
		t.Error("an entry the block does not hold")
	}
	// a document without the key has no block
	if policy, err := ParseAclPolicy([]byte(`{"grants": []}`)); err != nil || policy.Tls != nil {
		t.Errorf("no block: %+v, %v", policy, err)
	}
	for _, mode := range []AclTlsRouteMode{AclTlsRouteModeRequired, AclTlsRouteModeOptional, AclTlsRouteModePublic} {
		if parsed, err := ParseAclTlsRouteMode(mode.String()); err != nil || parsed != mode {
			t.Errorf("%v reads as %v, %v", mode, parsed, err)
		}
	}
}

// Every refusal the schema names, each without the value it refused (I-13).
func TestTlsBlockParseRefuses(t *testing.T) {
	block := func(entry string) string { return `{"tls": {"tls/443/wiki": ` + entry + `}}` }
	routes := func(table string) string { return block(`{"routes": ` + table + `}`) }
	invites := func(list string) string { return block(`{"invites": ` + list + `}`) }
	many := func(count int, item func(i int) string) string {
		items := []string{}
		for i := 0; i < count; i += 1 {
			items = append(items, item(i))
		}
		return strings.Join(items, ", ")
	}
	for _, c := range []struct {
		source string
		want   string
	}{
		{source: `{"tls": []}`, want: "not an object"},
		{source: `{"tls": {"tls/443/Wiki": {}}}`, want: "no tls/<port>/<host> name"},
		{source: `{"tls": {"TLS/443/wiki": {}}}`, want: "no tls/<port>/<host> name"},
		{source: `{"tls": {"tls/80/wiki": {}}}`, want: "no tls/<port>/<host> name"},
		{source: `{"tls": {"smtp/25/mx": {}}}`, want: "no tls/<port>/<host> name"},
		{source: `{"tls": {"notes/wiki": {}}}`, want: "no tls/<port>/<host> name"},
		{source: `{"tls": {"tls/443/*": {}}}`, want: "no tls/<port>/<host> name"},
		{source: `{"tls": {"tls/443/wiki": {}, "tls/443/wiki": {}}}`, want: "a key given twice"},
		{source: block(`{"route": {}}`), want: "an unknown key"},
		{source: block(`[]`), want: "not an object"},
		{source: routes(`[]`), want: "not an object"},
		{source: routes(`{"api": "public"}`), want: "not a route prefix"},
		{source: routes(`{"": "public"}`), want: "not a route prefix"},
		{source: routes(`{"/api/": "public"}`), want: "not a route prefix"},
		{source: routes(`{"//api": "public"}`), want: "not a route prefix"},
		{source: routes(`{"/api//v1": "public"}`), want: "not a route prefix"},
		{source: routes(`{"/./api": "public"}`), want: "not a route prefix"},
		{source: routes(`{"/api/..": "public"}`), want: "not a route prefix"},
		{source: routes(`{"/api\\v1": "public"}`), want: "not a route prefix"},
		{source: routes(`{"/api%2Fv1": "public"}`), want: "not a route prefix"},
		{source: routes(`{"/api?v=1": "public"}`), want: "not a route prefix"},
		{source: routes(`{"/api#v1": "public"}`), want: "not a route prefix"},
		{source: routes(`{"/api\u0000": "public"}`), want: "not a route prefix"},
		{source: routes(`{"/` + strings.Repeat("a", 256) + `": "public"}`), want: "not a route prefix"},
		{source: routes(`{"/api": "Public"}`), want: "none of required, optional and public"},
		{source: routes(`{"/api": "open"}`), want: "none of required, optional and public"},
		{source: routes(`{"/api": true}`), want: "not a string"},
		{source: routes(`{"/api": "public", "/api": "required"}`), want: "a key given twice"},
		{source: routes(`{` + many(65, func(i int) string { return `"/r` + string(rune('a'+i%26)) + strings.Repeat("x", i) + `": "public"` }) + `}`), want: "more routes than an endpoint's table holds"},
		{source: invites(`{}`), want: "not a list"},
		{source: invites(`[1]`), want: "not a string"},
		{source: invites(`["Dana@acme.example"]`), want: "no email in lowercase"},
		{source: invites(`["dana"]`), want: "no email in lowercase"},
		{source: invites(`["dana@"]`), want: "no email in lowercase"},
		{source: invites(`["dana smith@acme.example"]`), want: "no email in lowercase"},
		{source: invites(`["` + strings.Repeat("d", 250) + `@acme.example"]`), want: "no email in lowercase"},
		{source: invites(`["dana@acme.example", "dana@acme.example"]`), want: "an invite given twice"},
		{source: invites(`[` + many(65, func(i int) string { return `"visitor` + strings.Repeat("x", i) + `@acme.example"` }) + `]`), want: "more invites than an endpoint holds"},
	} {
		_, err := ParseAclPolicy([]byte(c.source))
		if !errors.Is(err, ErrAclPolicyInvalid) || !strings.Contains(err.Error(), c.want) {
			t.Errorf("%s: %v, want %q", c.source, err, c.want)
			continue
		}
		for _, value := range []string{"wiki", "dana", "acme", "/api", "open", "Public"} {
			if strings.Contains(err.Error(), value) {
				t.Errorf("%s: the refusal names %q: %v", c.source, value, err)
			}
		}
	}
	// exactly the bounds pass
	full := routes(`{` + many(64, func(i int) string { return `"/r` + strings.Repeat("x", i+1) + `": "public"` }) + `}`)
	if _, err := ParseAclPolicy([]byte(full)); err != nil {
		t.Errorf("64 routes: %v", err)
	}
	longest := routes(`{"/` + strings.Repeat("a", 255) + `": "public"}`)
	if _, err := ParseAclPolicy([]byte(longest)); err != nil {
		t.Errorf("a 256-byte prefix: %v", err)
	}
	invited := invites(`[` + many(64, func(i int) string { return `"visitor` + strings.Repeat("x", i) + `@acme.example"` }) + `]`)
	if _, err := ParseAclPolicy([]byte(invited)); err != nil {
		t.Errorf("64 invites: %v", err)
	}
}

// The block enters no row: a document and a network with no document compile to the same rows with it and without
// it, and their local policies hold it as written.
func TestTlsBlockCompileEntersNoRow(t *testing.T) {
	world := newAclCompileWorld("tls block")
	owner := world.member("owner@example.com", bridge.MemberRole_MEMBER_ROLE_OWNER)
	world.device("phone", owner)
	encode := func(input *AclCompileInput) []byte {
		t.Helper()
		rows, err := CompileAcl(input)
		if err != nil {
			t.Fatal(err)
		}
		encoded, err := proto.MarshalOptions{Deterministic: true}.Marshal(rows)
		if err != nil {
			t.Fatal(err)
		}
		return encoded
	}

	world.setPolicy(t, `{"grants": [ { "src": ["autogroup:member"], "dst": ["autogroup:self"], "allow": ["dial"] } ]}`)
	plain := encode(world.input())
	world.setPolicy(t, testTlsBlockDocument)
	withBlock := world.input()
	if !bytes.Equal(encode(withBlock), plain) {
		t.Error("a document's tls block changed its rows")
	}
	local, err := CompileAclLocal(withBlock)
	if err != nil || local.Tls == nil || local.Tls.Endpoint("tls/443/wiki") == nil {
		t.Fatalf("the document's local policy: %+v, %v", local, err)
	}

	implicit := newAclCompileWorld("tls record")
	implicit.device("phone", implicit.member("owner@example.com", bridge.MemberRole_MEMBER_ROLE_OWNER))
	implicitRows := encode(implicit.input())
	recorded := implicit.input()
	recorded.TlsRecord = []byte(`{"tls": {"tls/443/wiki": {"routes": {"/api": "public"}, "invites": ["dana@acme.example"]}}}`)
	if !bytes.Equal(encode(recorded), implicitRows) {
		t.Error("a block-alone record changed the implicit document's rows")
	}
	local, err = CompileAclLocal(recorded)
	if err != nil || local.HasDocument || local.Tls.Endpoint("tls/443/wiki") == nil {
		t.Errorf("the record's local policy: %+v, %v", local, err)
	}
	if local, err := CompileAclLocal(implicit.input()); err != nil || local.Tls != nil {
		t.Errorf("no block: %+v, %v", local, err)
	}
}

// A network with no document keeps its block alone: the record holds the tls key and nothing else, and every reader
// refuses one beside a document, so a block never has two sources.
func TestTlsBlockRecord(t *testing.T) {
	block, err := ParseAclTlsRecord([]byte("// routes\n{\"tls\": {\"tls/443/wiki\": {\"routes\": {\"/\": \"public\"}}},}\n"))
	if err != nil || block.Endpoint("tls/443/wiki").Routes[0].Mode != AclTlsRouteModePublic {
		t.Fatalf("a record: %+v, %v", block, err)
	}
	for _, bad := range []string{`{"tls": {}, "grants": []}`, `{"grants": []}`, `{}`, `{"tls": {"tls/443/Wiki": {}}}`, ``} {
		if _, err := ParseAclTlsRecord([]byte(bad)); !errors.Is(err, ErrAclPolicyInvalid) {
			t.Errorf("%q: %v", bad, err)
		}
	}
	if _, err := ParseAclTlsRecord([]byte(`{"tls": {}, "grants": []}`)); !errors.Is(err, ErrAclTlsRecordInvalid) {
		t.Errorf("a record holding a grant: %v", err)
	}

	world := newAclCompileWorld("tls record beside")
	world.device("phone", world.member("owner@example.com", bridge.MemberRole_MEMBER_ROLE_OWNER))
	world.setPolicy(t, `{"grants": []}`)
	beside := world.input()
	beside.TlsRecord = []byte(`{"tls": {}}`)
	if _, err := CompileAcl(beside); !errors.Is(err, ErrAclCompile) || !strings.Contains(err.Error(), "beside a document") {
		t.Errorf("a record beside a document: %v", err)
	}
	if _, err := CompileAclLocal(beside); !errors.Is(err, ErrAclCompile) {
		t.Errorf("the local policy beside a document: %v", err)
	}
	broken := newAclCompileWorld("tls record broken").input()
	broken.TlsRecord = []byte(`{"tls": {}, "grants": []}`)
	if _, err := CompileAcl(broken); !errors.Is(err, ErrAclCompile) || !errors.Is(err, ErrAclTlsRecordInvalid) {
		t.Errorf("a record holding a grant: %v", err)
	}
	if !configHeadFilePaths[ConfigHeadTlsPath] || ConfigHeadTlsPath != "tls.hujson" {
		t.Errorf("the head's paths: %v", configHeadFilePaths)
	}
}

// What the front reads: a copy, sorted, "/" required unless set, and the default alone for whatever names nothing.
func TestTlsBlockEndpointRules(t *testing.T) {
	policy, err := ParseAclPolicy([]byte(testTlsBlockDocument))
	if err != nil {
		t.Fatal(err)
	}
	local := &AclLocalPolicy{Tls: policy.Tls}
	wiki := local.TlsEndpointRules("tls/443/wiki")
	wantRoutes := []AclTlsRoute{
		{Prefix: "/", Mode: AclTlsRouteModePublic},
		{Prefix: "/admin", Mode: AclTlsRouteModeRequired},
		{Prefix: "/api", Mode: AclTlsRouteModeOptional},
	}
	if wiki.Name != "tls/443/wiki" || !slices.Equal(wiki.Routes, wantRoutes) || len(wiki.Invites) != 2 {
		t.Errorf("the wiki's rules: %+v", wiki)
	}
	apex := local.TlsEndpointRules("tls/8443/@")
	if !slices.Equal(apex.Routes, []AclTlsRoute{{Prefix: "/", Mode: AclTlsRouteModeRequired}}) ||
		!slices.Equal(apex.Invites, []string{"dana@acme.example"}) {
		t.Errorf("an entry with no routes: %+v", apex)
	}
	// the answer is a copy: changing it changes nothing the policy holds
	wiki.Routes[0].Mode = AclTlsRouteModeRequired
	wiki.Invites[0] = "someone@example.org"
	if again := local.TlsEndpointRules("tls/443/wiki"); again.Routes[0].Mode != AclTlsRouteModePublic || again.Invites[0] != "dana@acme.example" {
		t.Errorf("the policy changed under its answer: %+v", again)
	}
	// a table set unsorted answers sorted, "/" among the rest
	unsorted := &AclLocalPolicy{Tls: &AclTlsBlock{Endpoints: []AclTlsEndpoint{{Name: "tls/443/wiki",
		Routes: []AclTlsRoute{{Prefix: "/zeta", Mode: AclTlsRouteModePublic}, {Prefix: "/alpha", Mode: AclTlsRouteModeOptional}}}}}}
	if rules := unsorted.TlsEndpointRules("tls/443/wiki"); !slices.IsSortedFunc(rules.Routes, func(a AclTlsRoute, b AclTlsRoute) int {
		return strings.Compare(a.Prefix, b.Prefix)
	}) || rules.Routes[0] != (AclTlsRoute{Prefix: "/", Mode: AclTlsRouteModeRequired}) {
		t.Errorf("an unsorted table: %+v", rules.Routes)
	}
	// the default: every route required, no invite
	defaultRules := []AclTlsRoute{{Prefix: "/", Mode: AclTlsRouteModeRequired}}
	for name, rules := range map[string]*AclTlsEndpoint{
		"another endpoint": local.TlsEndpointRules("tls/443/elsewhere"),
		"no block":         (&AclLocalPolicy{}).TlsEndpointRules("tls/443/wiki"),
		"no policy":        (*AclLocalPolicy)(nil).TlsEndpointRules("tls/443/wiki"),
	} {
		if !slices.Equal(rules.Routes, defaultRules) || len(rules.Invites) != 0 {
			t.Errorf("%s: %+v", name, rules)
		}
	}
}

// The plan's matching: a segment-boundary prefix, the longest winning, on the decoded path, "/" required unless set.
func TestTlsRouteModeMatches(t *testing.T) {
	routes := []AclTlsRoute{
		{Prefix: "/", Mode: AclTlsRouteModePublic},
		{Prefix: "/admin", Mode: AclTlsRouteModeRequired},
		{Prefix: "/admin/assets", Mode: AclTlsRouteModePublic},
		{Prefix: "/api", Mode: AclTlsRouteModeOptional},
		{Prefix: "/café", Mode: AclTlsRouteModeOptional},
	}
	for path, want := range map[string]AclTlsRouteMode{
		"/":                     AclTlsRouteModePublic,
		"/index.html":           AclTlsRouteModePublic,
		"/admin":                AclTlsRouteModeRequired,
		"/admin/":               AclTlsRouteModeRequired,
		"/admin/users":          AclTlsRouteModeRequired,
		"/admin/assets":         AclTlsRouteModePublic,
		"/admin/assets/app.css": AclTlsRouteModePublic,
		"/admin/assetsx":        AclTlsRouteModeRequired,
		"/administrator":        AclTlsRouteModePublic,
		"/api":                  AclTlsRouteModeOptional,
		"/api/v1/items":         AclTlsRouteModeOptional,
		"/apix":                 AclTlsRouteModePublic,
		"/%61dmin":              AclTlsRouteModeRequired,
		"/%61pi/v1":             AclTlsRouteModeOptional,
		"/caf%C3%A9/menu":       AclTlsRouteModeOptional,
		"/a%20b":                AclTlsRouteModePublic,
		"/search%3Fq":           AclTlsRouteModePublic,
	} {
		if got := TlsRouteMode(routes, path); got != want {
			t.Errorf("%s: %v, want %v", path, got, want)
		}
	}
	// "/" is required unless set, as it is with no table at all
	unset := []AclTlsRoute{{Prefix: "/docs", Mode: AclTlsRouteModePublic}}
	for path, want := range map[string]AclTlsRouteMode{"/": AclTlsRouteModeRequired, "/docs/x": AclTlsRouteModePublic, "/doc": AclTlsRouteModeRequired} {
		if got := TlsRouteMode(unset, path); got != want {
			t.Errorf("%s with no /: %v, want %v", path, got, want)
		}
	}
	if got := TlsRouteMode(nil, "/docs"); got != AclTlsRouteModeRequired {
		t.Errorf("no table: %v", got)
	}
	// the front's own table for an endpoint the block does not name reads every path required
	if got := TlsRouteMode((*AclLocalPolicy)(nil).TlsEndpointRules("tls/443/wiki").Routes, "/anything"); got != AclTlsRouteModeRequired {
		t.Errorf("the default table: %v", got)
	}
}

// Every closed path rule takes required whatever the table says, even where every route is public.
func TestTlsRouteModeClosedPaths(t *testing.T) {
	routes := []AclTlsRoute{{Prefix: "/", Mode: AclTlsRouteModePublic}, {Prefix: "/public", Mode: AclTlsRouteModePublic}}
	for _, path := range []string{
		// the plan's: an encoded slash or backslash, a dot segment, "//"
		"/public%2Fadmin", "/public%2fadmin", "/public%5Cadmin", "/public%5cadmin",
		"/public/./admin", "/public/../admin", "/public/..", "/public/.", "/..", "/.",
		"/public/%2e%2e/admin", "/public/%2E%2E/admin", "/public/.%2e/admin", "/public/%2e/admin",
		"//public", "/public//admin", "//",
		// beside them: a backslash as sent, an encoded "%", a control character, a bad escape, "?" or "#", no "/"
		"/public\\admin", "/public%252Fadmin", "/public%00", "/public%0a", "/public%7f", "/public%1F",
		"/public\x00", "/public%", "/public%4", "/public%zz", "/public?x", "/public#x", "", "public", "*",
		// a dot or empty segment once a segment's path parameters are read off
		"/public/..;/admin", "/public/.;x/admin", "/public/;x/admin",
	} {
		if got := TlsRouteMode(routes, path); got != AclTlsRouteModeRequired {
			t.Errorf("%q: %v, want required", path, got)
		}
	}
	// a trailing "/" and a last segment of path parameters are a path's own
	for _, path := range []string{"/public/", "/public/;x", "/public/a;b"} {
		if got := TlsRouteMode(routes, path); got != AclTlsRouteModePublic {
			t.Errorf("%q: %v, want public", path, got)
		}
	}
}

// Beside the decoded path the match reads it without case and without path parameters, and answers the most closed,
// so neither reading opens what the decoded path's own match closes.
func TestTlsRouteModeReadsCaseAndParameters(t *testing.T) {
	routes := []AclTlsRoute{
		{Prefix: "/", Mode: AclTlsRouteModePublic},
		{Prefix: "/admin", Mode: AclTlsRouteModeRequired},
		{Prefix: "/Docs", Mode: AclTlsRouteModePublic},
	}
	for path, want := range map[string]AclTlsRouteMode{
		// a service routing without case reads these as /admin
		"/ADMIN": AclTlsRouteModeRequired, "/Admin/users": AclTlsRouteModeRequired, "/%41dmin": AclTlsRouteModeRequired,
		// a service stripping path parameters reads these as /admin
		"/admin;jsessionid=1": AclTlsRouteModeRequired, "/admin;x/users": AclTlsRouteModeRequired,
		// and neither reading opens anything
		"/Docs/x": AclTlsRouteModePublic, "/docs/x": AclTlsRouteModePublic, "/page;jsessionid=1": AclTlsRouteModePublic,
	} {
		if got := TlsRouteMode(routes, path); got != want {
			t.Errorf("%s: %v, want %v", path, got, want)
		}
	}
	closed := []AclTlsRoute{{Prefix: "/", Mode: AclTlsRouteModeRequired}, {Prefix: "/Docs", Mode: AclTlsRouteModePublic}}
	if got := TlsRouteMode(closed, "/docs/x"); got != AclTlsRouteModeRequired {
		t.Errorf("a reading without case opened /docs: %v", got)
	}
	if got := TlsRouteMode(closed, "/Docs/x"); got != AclTlsRouteModePublic {
		t.Errorf("the route as written: %v", got)
	}
}

// A table the front builds itself, the system publishes' (TlsFrontTarget.Routes), is held to the grammar: a malformed
// route closes the whole table, and two routes of one prefix give the more closed.
func TestTlsRouteModeHoldsTheTable(t *testing.T) {
	for _, bad := range []AclTlsRoute{
		{Prefix: "/api/", Mode: AclTlsRouteModePublic},
		{Prefix: "api", Mode: AclTlsRouteModePublic},
		{Prefix: "/a/../b", Mode: AclTlsRouteModePublic},
		{Prefix: "/api", Mode: 0},
		{Prefix: "/api", Mode: AclTlsRouteModePublic + 1},
	} {
		routes := []AclTlsRoute{{Prefix: "/", Mode: AclTlsRouteModePublic}, bad}
		if got := TlsRouteMode(routes, "/elsewhere"); got != AclTlsRouteModeRequired {
			t.Errorf("%+v: %v", bad, got)
		}
	}
	ties := []AclTlsRoute{{Prefix: "/api", Mode: AclTlsRouteModePublic}, {Prefix: "/api", Mode: AclTlsRouteModeOptional}}
	if got := TlsRouteMode(ties, "/api/x"); got != AclTlsRouteModeOptional {
		t.Errorf("two routes of one prefix: %v", got)
	}
	// a prefix longer than the parse's bound still matches: the bound is the format's, not the matcher's
	long := "/" + strings.Repeat("a", 300)
	if got := TlsRouteMode([]AclTlsRoute{{Prefix: long, Mode: AclTlsRouteModePublic}}, long+"/x"); got != AclTlsRouteModePublic {
		t.Errorf("a long prefix: %v", got)
	}
}

// Fixed origins and emails, and their digests computed apart from this code (Python's hashlib), so the front and the
// issuer can hold their own builds to them.
func TestTlsInviteHashVectors(t *testing.T) {
	for _, vector := range []struct {
		origin string
		email  string
		want   string
	}{
		{origin: "https://app.acme.ur.example", email: "dana@acme.example", want: "6WhcecgABSoaxDgd3lEiJA"},
		{origin: "https://app.acme.ur.example", email: "Dana@ACME.example", want: "6WhcecgABSoaxDgd3lEiJA"},
		{origin: "https://app.acme.ur.example:8443", email: "dana@acme.example", want: "K0Ex1KNJxuBQ5WAAqLIOlA"},
		{origin: "https://app.acme.ur.example", email: "erin.q+site@example.org", want: "bJXaZvz-lONbqumCle8opw"},
		{origin: "https://blog.acme.ur.example", email: "dana@acme.example", want: "yn0ttIkWPtlGR2hnUdwpkw"},
	} {
		if got := TlsInviteHash(vector.origin, vector.email); got != vector.want {
			t.Errorf("%s, %s: %s, want %s", vector.origin, vector.email, got, vector.want)
		}
	}
	// base64url without padding of 16 bytes: 22 characters from the URL-safe alphabet
	hash := TlsInviteHash("https://app.acme.ur.example", "dana@acme.example")
	if len(hash) != 22 || strings.ContainsAny(hash, "+/=") {
		t.Errorf("the hash's form: %q", hash)
	}
}
