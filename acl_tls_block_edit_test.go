//go:build !ios_extension

package sidecar

// The tls block edited in place (§13.7; tls-signin-plan-route-table-store): an endpoint's routes and invites set entry
// by entry, every other byte as written, comments, trailing commas and order included, in a document or a block-alone
// record; an entry taken out; a record's block carried into a first document; and nothing the readers would refuse.

import (
	"bytes"
	"errors"
	"slices"
	"strings"
	"testing"
)

// A document a person wrote, with a tls block whose routes and invites carry comments.
const testTlsEditDocument = `// the network's policy
{
  "grants": [ { "src": ["autogroup:member"], "dst": ["autogroup:self"], "allow": ["dial"] } ],
  "tls": {
    "tls/443/wiki": {
      "routes": {
        "/": "public", // the site
        "/admin": "required", /* the admins' pages */
        "/api": "optional",
      },
      "invites": ["dana@acme.example", /* the contractor */ "erin@example.org"],
    },
  },
}
`

// The entry's rules as the edited source parses them.
func testTlsEditParsed(t *testing.T, source []byte, name string) *AclTlsEndpoint {
	t.Helper()
	policy, err := ParseAclPolicy(source)
	if err != nil {
		t.Fatalf("the edit does not parse: %v\n%s", err, source)
	}
	endpoint := policy.Tls.Endpoint(name)
	if endpoint == nil {
		t.Fatalf("no entry for the endpoint:\n%s", source)
	}
	return endpoint
}

// Setting a table changes only the routes it changes: a mode replaced in its value's bytes, a route added after the
// last, a route left out taken with its comma; the routes that stand keep their comments and their order.
func TestTlsBlockEditRoutesKeepsBytes(t *testing.T) {
	source := []byte(testTlsEditDocument)
	same, err := SetTlsEndpointRoutes(source, "tls/443/wiki", []AclTlsRoute{
		{Prefix: "/api", Mode: AclTlsRouteModeOptional},
		{Prefix: "/", Mode: AclTlsRouteModePublic},
		{Prefix: "/admin", Mode: AclTlsRouteModeRequired},
	})
	if err != nil || !bytes.Equal(same, source) {
		t.Fatalf("the table set as it stands changed the source: %v\n%s", err, same)
	}

	changed, err := SetTlsEndpointRoutes(source, "tls/443/wiki", []AclTlsRoute{
		{Prefix: "/", Mode: AclTlsRouteModePublic},
		{Prefix: "/admin", Mode: AclTlsRouteModeRequired},
		{Prefix: "/api", Mode: AclTlsRouteModePublic},
	})
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(changed, bytes.Replace(source, []byte(`"/api": "optional"`), []byte(`"/api": "public"`), 1)) {
		t.Errorf("a changed mode changed more than its value:\n%s", changed)
	}

	added, err := SetTlsEndpointRoutes(source, "tls/443/wiki", []AclTlsRoute{
		{Prefix: "/", Mode: AclTlsRouteModePublic},
		{Prefix: "/admin", Mode: AclTlsRouteModeRequired},
		{Prefix: "/api", Mode: AclTlsRouteModeOptional},
		{Prefix: "/hooks", Mode: AclTlsRouteModePublic},
	})
	if err != nil {
		t.Fatal(err)
	}
	if !testComputeEditInserted(source, added, `, "/hooks": "public"`) {
		t.Errorf("an added route changed more than its own bytes:\n%s", added)
	}
	if routes := testTlsEditParsed(t, added, "tls/443/wiki").Routes; len(routes) != 4 || routes[3].Prefix != "/hooks" {
		t.Errorf("the added route: %+v", routes)
	}

	removed, err := SetTlsEndpointRoutes(source, "tls/443/wiki", []AclTlsRoute{
		{Prefix: "/", Mode: AclTlsRouteModePublic},
		{Prefix: "/api", Mode: AclTlsRouteModeOptional},
	})
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(removed, bytes.Replace(source, []byte(`"/admin": "required", /* the admins' pages */
        `), nil, 1)) {
		t.Errorf("a removed route changed more than its own bytes:\n%s", removed)
	}
	if !bytes.Contains(removed, []byte("// the site")) || !bytes.Contains(removed, []byte("/* the contractor */")) {
		t.Errorf("a comment went with the edit:\n%s", removed)
	}
	// every route taken out leaves the table empty, its key standing
	emptied, err := SetTlsEndpointRoutes(source, "tls/443/wiki", nil)
	if err != nil {
		t.Fatal(err)
	}
	if routes := testTlsEditParsed(t, emptied, "tls/443/wiki").Routes; len(routes) != 0 || !bytes.Contains(emptied, []byte(`"routes": {`)) {
		t.Errorf("an emptied table: %+v\n%s", routes, emptied)
	}
}

// Setting a list changes only the invites it changes, each given lowercased and kept once.
func TestTlsBlockEditInvitesKeepsBytes(t *testing.T) {
	source := []byte(testTlsEditDocument)
	same, err := SetTlsEndpointInvites(source, "tls/443/wiki", []string{"Erin@Example.org", "dana@acme.example", "dana@acme.example"})
	if err != nil || !bytes.Equal(same, source) {
		t.Fatalf("the list set as it stands changed the source: %v\n%s", err, same)
	}
	added, err := SetTlsEndpointInvites(source, "tls/443/wiki", []string{"dana@acme.example", "erin@example.org", "Frank@Acme.Example"})
	if err != nil {
		t.Fatal(err)
	}
	if !testComputeEditInserted(source, added, `, "frank@acme.example"`) {
		t.Errorf("an added invite changed more than its own bytes:\n%s", added)
	}
	removed, err := SetTlsEndpointInvites(source, "tls/443/wiki", []string{"erin@example.org"})
	if err != nil {
		t.Fatal(err)
	}
	if invites := testTlsEditParsed(t, removed, "tls/443/wiki").Invites; !slices.Equal(invites, []string{"erin@example.org"}) ||
		!bytes.Contains(removed, []byte(`"invites": [/* the contractor */ "erin@example.org"]`)) {
		t.Errorf("a removed invite: %+v\n%s", invites, removed)
	}
	last, err := SetTlsEndpointInvites(removed, "tls/443/wiki", nil)
	if err != nil {
		t.Fatal(err)
	}
	if invites := testTlsEditParsed(t, last, "tls/443/wiki").Invites; len(invites) != 0 || !bytes.Contains(last, []byte("// the site")) {
		t.Errorf("an emptied list: %+v\n%s", invites, last)
	}
}

// A document with no tls key, or no entry, or an entry with no routes, gains what the edit needs; an empty source
// becomes a block-alone record; setting nothing where nothing stands changes nothing.
func TestTlsBlockEditAddsTheKeys(t *testing.T) {
	routes := []AclTlsRoute{{Prefix: "/api", Mode: AclTlsRouteModePublic}}
	document := []byte(`{"grants": [], /* none yet */}`)
	edited, err := SetTlsEndpointRoutes(document, "tls/443/wiki", routes)
	if err != nil {
		t.Fatal(err)
	}
	if !testComputeEditInserted(document, edited, `, "tls": {"tls/443/wiki": {"routes": {"/api": "public"}}}`) {
		t.Errorf("no tls key: %s", edited)
	}
	another, err := SetTlsEndpointInvites(edited, "tls/8443/@", []string{"dana@acme.example"})
	if err != nil {
		t.Fatal(err)
	}
	if !testComputeEditInserted(edited, another, `, "tls/8443/@": {"invites": ["dana@acme.example"]}`) {
		t.Errorf("no entry: %s", another)
	}
	invited, err := SetTlsEndpointInvites(edited, "tls/443/wiki", []string{"dana@acme.example"})
	if err != nil {
		t.Fatal(err)
	}
	if !testComputeEditInserted(edited, invited, `, "invites": ["dana@acme.example"]`) {
		t.Errorf("no invites: %s", invited)
	}
	record, err := SetTlsEndpointRules(nil, "tls/443/wiki", &AclTlsEndpoint{Routes: routes, Invites: []string{"dana@acme.example"}})
	if err != nil {
		t.Fatal(err)
	}
	block, err := ParseAclTlsRecord(record)
	if err != nil || !slices.Equal(block.Endpoint("tls/443/wiki").Routes, routes) || len(block.Endpoint("tls/443/wiki").Invites) != 1 {
		t.Errorf("a new record: %s, %v", record, err)
	}
	for name, edit := range map[string]func() ([]byte, error){
		"no routes on an empty source":  func() ([]byte, error) { return SetTlsEndpointRoutes(nil, "tls/443/wiki", nil) },
		"no invites on an empty source": func() ([]byte, error) { return SetTlsEndpointInvites(nil, "tls/443/wiki", []string{}) },
		"no routes where none stand":    func() ([]byte, error) { return SetTlsEndpointRoutes(document, "tls/443/wiki", nil) },
		"no invites where none stand":   func() ([]byte, error) { return SetTlsEndpointInvites(edited, "tls/443/wiki", nil) },
	} {
		before := document
		if strings.HasSuffix(name, "empty source") {
			before = nil
		} else if strings.Contains(name, "invites") {
			before = edited
		}
		if got, err := edit(); err != nil || !bytes.Equal(got, before) {
			t.Errorf("%s: %s, %v", name, got, err)
		}
	}
}

// An entry taken out goes with its comma, and the source stays as it was where none stands.
func TestTlsBlockEditRemove(t *testing.T) {
	source := []byte(`{"tls": {"tls/443/wiki": {"routes": {"/": "public"}}, /* the blog */ "tls/443/blog": {}}}`)
	removed, err := RemoveTlsEndpointRules(source, "tls/443/wiki")
	if err != nil {
		t.Fatal(err)
	}
	// the blog's comment stays with the blog
	if !bytes.Equal(removed, []byte(`{"tls": {/* the blog */ "tls/443/blog": {}}}`)) {
		t.Errorf("the first of two: %s", removed)
	}
	last, err := RemoveTlsEndpointRules(removed, "tls/443/blog")
	if err != nil || !bytes.Equal(last, []byte(`{"tls": {/* the blog */ }}`)) {
		t.Errorf("the last: %s, %v", last, err)
	}
	// an entry on lines of its own goes with them, its comment too, and the entry above keeps its comment
	lines := []byte("{\"tls\": {\n  \"tls/443/wiki\": {}, // the wiki\n  \"tls/443/blog\": {}, /* the blog */\n}}")
	if removed, err := RemoveTlsEndpointRules(lines, "tls/443/blog"); err != nil ||
		!bytes.Equal(removed, []byte("{\"tls\": {\n  \"tls/443/wiki\": {}, // the wiki\n}}")) {
		t.Errorf("an entry on its own line: %q, %v", removed, err)
	}
	for _, unchanged := range [][]byte{source, []byte(`{"grants": []}`), nil} {
		if got, err := RemoveTlsEndpointRules(unchanged, "tls/8443/notes"); err != nil || !bytes.Equal(got, unchanged) {
			t.Errorf("removing what is not there from %s: %s, %v", unchanged, got, err)
		}
	}
}

// An edit the readers would refuse is no edit.
func TestTlsBlockEditRefuses(t *testing.T) {
	routes := []AclTlsRoute{{Prefix: "/api", Mode: AclTlsRouteModePublic}}
	tooManyRoutes := []AclTlsRoute{}
	for i := 0; i < 65; i += 1 {
		tooManyRoutes = append(tooManyRoutes, AclTlsRoute{Prefix: "/r" + strings.Repeat("x", i+1), Mode: AclTlsRouteModePublic})
	}
	tooManyInvites := []string{}
	for i := 0; i < 65; i += 1 {
		tooManyInvites = append(tooManyInvites, "visitor"+strings.Repeat("x", i)+"@acme.example")
	}
	for name, edit := range map[string]func() ([]byte, error){
		"a name":        func() ([]byte, error) { return SetTlsEndpointRoutes(nil, "tls/443/Wiki", routes) },
		"a name's form": func() ([]byte, error) { return SetTlsEndpointRoutes(nil, "smtp/25/mx", routes) },
		"a removal's":   func() ([]byte, error) { return RemoveTlsEndpointRules(nil, "tls/80/wiki") },
		"an invite's":   func() ([]byte, error) { return SetTlsEndpointInvites(nil, "wiki", []string{"dana@acme.example"}) },
		"a prefix": func() ([]byte, error) {
			return SetTlsEndpointRoutes(nil, "tls/443/wiki", []AclTlsRoute{{Prefix: "/api/", Mode: AclTlsRouteModePublic}})
		},
		"a mode": func() ([]byte, error) {
			return SetTlsEndpointRoutes(nil, "tls/443/wiki", []AclTlsRoute{{Prefix: "/api", Mode: 0}})
		},
		"a prefix twice":  func() ([]byte, error) { return SetTlsEndpointRoutes(nil, "tls/443/wiki", append(routes, routes...)) },
		"too many routes": func() ([]byte, error) { return SetTlsEndpointRoutes(nil, "tls/443/wiki", tooManyRoutes) },
		"an invite":       func() ([]byte, error) { return SetTlsEndpointInvites(nil, "tls/443/wiki", []string{"dana"}) },
		"too many invites": func() ([]byte, error) {
			return SetTlsEndpointInvites(nil, "tls/443/wiki", tooManyInvites)
		},
		"no rules": func() ([]byte, error) { return SetTlsEndpointRules(nil, "tls/443/wiki", nil) },
		"a source": func() ([]byte, error) { return SetTlsEndpointRoutes([]byte(`{"grants": [}`), "tls/443/wiki", routes) },
		"a tls":    func() ([]byte, error) { return SetTlsEndpointRoutes([]byte(`{"tls": []}`), "tls/443/wiki", routes) },
		"an entry": func() ([]byte, error) {
			return SetTlsEndpointRoutes([]byte(`{"tls": {"tls/443/wiki": []}}`), "tls/443/wiki", routes)
		},
		"a table": func() ([]byte, error) {
			return SetTlsEndpointRoutes([]byte(`{"tls": {"tls/443/wiki": {"routes": []}}}`), "tls/443/wiki", routes)
		},
		"a list": func() ([]byte, error) {
			return SetTlsEndpointInvites([]byte(`{"tls": {"tls/443/wiki": {"invites": {}}}}`), "tls/443/wiki", []string{"dana@acme.example"})
		},
		"a sibling": func() ([]byte, error) {
			return SetTlsEndpointRoutes([]byte(`{"tls": {"tls/443/Blog": {}}}`), "tls/443/wiki", routes)
		},
	} {
		if edited, err := edit(); !errors.Is(err, ErrAclTlsEditInvalid) || edited != nil {
			t.Errorf("%s: %s, %v", name, edited, err)
		}
	}
}

// A network's first document takes its block-alone record's block in, the block's text as the record holds it, and a
// document naming a block of its own is the person's to reconcile.
func TestTlsBlockCarryRecordKeepsItsText(t *testing.T) {
	record := []byte("{\"tls\": { /* set in March */ \"tls/443/wiki\": {\"routes\": {\"/\": \"public\"}} }}\n")
	document := []byte(`{"grants": [], /* none yet */}`)
	carried, err := AclTlsCarryRecord(document, record)
	if err != nil {
		t.Fatal(err)
	}
	if !testComputeEditInserted(document, carried, `, "tls": { /* set in March */ "tls/443/wiki": {"routes": {"/": "public"}} }`) {
		t.Errorf("the carried document: %s", carried)
	}
	if _, err := AclTlsCarryRecord([]byte(`{"tls": {}}`), record); !errors.Is(err, ErrAclTlsRecordBesideDocument) {
		t.Errorf("a document with its own block: %v", err)
	}
	if _, err := AclTlsCarryRecord(document, []byte(`{"tls": {}, "grants": []}`)); !errors.Is(err, ErrAclTlsEditInvalid) {
		t.Errorf("a record that is no record: %v", err)
	}
}

// The compute block's edits, which now share the HuJSON helpers, still take out the only entry with its trailing
// comma, and keep a comma inside a comment beside it.
func TestTlsBlockEditSharedRemovalKeepsComments(t *testing.T) {
	source := []byte(`{"compute": {"disclosures": {"inference:engy": "c2lnbmVk" /* a, b */,}}}`)
	removed, err := RemoveComputeBlockDisclosure(source, "inference:engy")
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(removed, []byte(`{"compute": {"disclosures": { /* a, b */}}}`)) {
		t.Errorf("the only entry: %s", removed)
	}
	list := []byte(`{"tls": {"tls/443/wiki": {"invites": ["dana@acme.example" // a, b` + "\n" + `,]}}}`)
	emptied, err := SetTlsEndpointInvites(list, "tls/443/wiki", nil)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(emptied, []byte(`{"tls": {"tls/443/wiki": {"invites": [ // a, b`+"\n"+`]}}}`)) {
		t.Errorf("the only invite: %s", emptied)
	}
}
