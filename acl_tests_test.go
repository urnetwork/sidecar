//go:build !sidecar_http && !ios_extension

// §8.5's tests and §8.8's save plan, pure (T1): each test's src held to its accepts and denies over the compiled rows,
// a check over a set and an unresolvable name failing rather than passing unseen, ports judged at a sidecar's own
// engine, a group src held for every member; the document's own world when no state is at hand; and PlanAclSave's
// tables keeping ids and drawing new ones, its validation, and its preview naming the readers it changes, the repos
// that cannot seat a reader, and each new resolve row. The writer's flows run on the fake api in acl_save_test.go.

package sidecar

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"maps"
	"net/netip"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/urnetwork/sidecar/protocol"
	"github.com/urnetwork/sidecar/protocol/bridge"
)

// A network for test runs: dana and amir members with a device each, a db socket, a notes and a secrets repo.
type aclTestsWorld struct {
	world *aclCompileWorld
	dana  Id
	amir  Id
	notes Id
}

func newAclTestsWorld(t testing.TB, policy string) *aclTestsWorld {
	world := newAclCompileWorld("tests")
	self := &aclTestsWorld{world: world}
	owner := world.member("owner@tests.example", bridge.MemberRole_MEMBER_ROLE_OWNER)
	world.device("owner laptop", owner)
	self.dana = world.member("dana@tests.example", bridge.MemberRole_MEMBER_ROLE_MEMBER)
	world.device("dana laptop", self.dana)
	self.amir = world.member("amir@tests.example", bridge.MemberRole_MEMBER_ROLE_MEMBER)
	world.device("amir laptop", self.amir)
	world.tag("db")
	world.group("eng")
	self.notes = world.repo("notes", protocol.RepoKind_REPO_KIND_GENERAL, Id{})
	world.repo("secrets", protocol.RepoKind_REPO_KIND_GENERAL, Id{})
	world.setPolicy(t, policy)
	return self
}

// The run's report, failing the test on an error.
func (self *aclTestsWorld) run(t testing.TB) *AclPolicyTestReport {
	t.Helper()
	report, err := AclPolicyTestRun(&AclPolicyTestInput{Compile: self.world.input(), View: self.world.view(), Now: aclTestNow})
	if err != nil {
		t.Fatal(err)
	}
	return report
}

// The failures as lines, sorted.
func aclTestsFailureLines(report *AclPolicyTestReport) []string {
	lines := []string{}
	for _, failure := range report.Failures {
		lines = append(lines, failure.String())
	}
	slices.Sort(lines)
	return lines
}

const aclTestsPolicy = `{
  "groups": { "group:eng": ["dana@tests.example"] },
  "tagOwners": { "tag:db": ["autogroup:admin"] },
  "grants": [
    { "src": ["group:eng"], "dst": ["sock:db"], "allow": ["dial"] },
    { "src": ["tag:db"], "dst": ["sock:db"], "allow": ["listen"] },
    { "src": ["group:eng"], "dst": ["evs:notes"], "allow": ["read"] },
    { "src": ["group:eng"], "dst": ["user:amir@tests.example"], "allow": ["dial"], "ip": ["tcp:22"] },
  ],
  "tests": [
    { "src": "dana@tests.example", "accept": ["sock:db#dial", "evs:notes#read", "user:amir@tests.example#dial:tcp:22"],
      "deny": ["evs:secrets#read", "user:amir@tests.example#dial:tcp:80"] },
    { "src": "tag:db", "accept": ["sock:db#listen"], "deny": ["sock:db#dial"] },
    { "src": "amir@tests.example", "accept": ["sock:db#dial"] },
    { "src": "dana@tests.example", "deny": ["evs:notes#read"] },
    { "src": "dana@tests.example", "accept": ["user:amir@tests.example#dial:tcp:20-22"] },
  ],
}`

// Passing tests pass, and each failing check names its test, list and index with why.
func TestAclPolicyTestRunJudgesEachCheck(t *testing.T) {
	report := newAclTestsWorld(t, aclTestsPolicy).run(t)
	if report.TestCount != 5 || report.CheckCount != 10 || report.Passed() {
		t.Fatalf("%d tests, %d checks, %d failures", report.TestCount, report.CheckCount, len(report.Failures))
	}
	want := []string{
		"tests[2].accept[0]: refused: no_grant",
		"tests[3].deny[0]: allowed by rule",
		"tests[4].accept[0]: refused: no_grant at port 20",
	}
	if got := aclTestsFailureLines(report); !slices.Equal(got, want) {
		t.Errorf("failures %q", got)
	}
	if err := report.Err(); !errors.Is(err, ErrAclPolicyTests) || strings.Contains(err.Error(), "amir") {
		t.Errorf("the error names a value: %v", err)
	}
}

// A check over a set, a name the head does not hold and a group holding no one fail their tests; nothing passes
// unseen.
func TestAclPolicyTestRunFailsWhatItCannotJudge(t *testing.T) {
	policy := `{
  "groups": { "group:eng": ["dana@tests.example"], "group:empty": [], "group:gone": ["nobody@tests.example"] },
  "grants": [ { "src": ["group:eng"], "dst": ["sock:db"], "allow": ["dial"] } ],
  "tests": [
    { "src": "dana@tests.example", "deny": ["sock:db*#dial", "*#dial", "evs:no*#read", "evs:unknown#read", "dns:*-preview#publish"] },
    { "src": "group:empty", "deny": ["sock:db#dial"] },
    { "src": "nobody@tests.example", "deny": ["sock:db#dial"] },
    { "src": "network:*", "deny": ["sock:db#dial"] },
    { "src": "group:gone", "deny": ["sock:db#dial"] },
  ],
}`
	world := newAclTestsWorld(t, policy)
	world.world.group("empty")
	world.world.group("gone")
	world.world.resolve.Members = append(world.world.resolve.Members, &protocol.ConfigMemberResolution{Email: "nobody@tests.example", MemberId: world.world.id("member nobody").Bytes()})
	report := world.run(t)
	want := []string{
		"tests[0].deny[0]: a check over a set of names: name one",
		"tests[0].deny[1]: a check over a set: name one resource",
		"tests[0].deny[2]: a check over a set of repos: name one",
		"tests[0].deny[3]: a repo label the labels file does not hold",
		"tests[0].deny[4]: a check over a set of names: name one",
		"tests[1].src: a group holding no member of the state",
		"tests[2].src: a user the state does not hold",
		"tests[3].src: a check over every network: name one",
		"tests[4].src: a group holding no member of the state",
	}
	if got := aclTestsFailureLines(report); !slices.Equal(got, want) {
		t.Errorf("failures %q", got)
	}
}

// A group src holds for every member: an accept one member lacks fails, and a deny passes only when none has it.
func TestAclPolicyTestRunHoldsAGroupForEveryMember(t *testing.T) {
	policy := `{
  "groups": { "group:eng": ["dana@tests.example", "amir@tests.example"] },
  "grants": [ { "src": ["user:dana@tests.example"], "dst": ["evs:notes"], "allow": ["read"] } ],
  "tests": [
    { "src": "group:eng", "accept": ["evs:notes#read"] },
    { "src": "group:eng", "deny": ["evs:secrets#read"] },
    { "src": "group:eng", "deny": ["evs:notes#read"] },
  ],
}`
	report := newAclTestsWorld(t, policy).run(t)
	want := []string{"tests[0].accept[0]: refused: no_grant", "tests[2].deny[0]: allowed by rule"}
	if got := aclTestsFailureLines(report); !slices.Equal(got, want) {
		t.Errorf("failures %q", got)
	}
}

// With no state, the document's own world: every user it names a member, so its tests check it against itself.
func TestAclPolicyTestOverTheDocumentAlone(t *testing.T) {
	policy := `{
  "groups": { "group:eng": ["dana@tests.example"] },
  "grants": [ { "src": ["group:eng"], "dst": ["user:amir@tests.example"], "allow": ["dial"] } ],
  "tests": [
    { "src": "dana@tests.example", "accept": ["user:amir@tests.example#dial"] },
    { "src": "amir@tests.example", "accept": ["user:dana@tests.example#dial"] },
  ],
}`
	report, err := AclPolicyTestOver([]byte(policy), nil, nil, aclTestNow)
	if err != nil {
		t.Fatal(err)
	}
	if !report.DocumentAlone || report.TestCount != 2 {
		t.Fatalf("%+v", report)
	}
	if got := aclTestsFailureLines(report); !slices.Equal(got, []string{"tests[1].accept[0]: refused: no_grant"}) {
		t.Errorf("failures %q", got)
	}
	if _, err := AclPolicyTestOver([]byte(`{ "grants": [ { "src": ["user:x"] } ] }`), nil, nil, aclTestNow); !errors.Is(err, ErrAclPolicyInvalid) {
		t.Errorf("a document that does not parse: %v", err)
	}
}

// Team's starting document's grant 1 (acl_team_start.hujson): a member's own devices dial each other and route through
// each other, and it names no prefix.
const aclTestsGrant1 = `{ "src": ["autogroup:member", "autogroup:untagged"], "dst": ["autogroup:self"], "via": ["autogroup:self"],
    "allow": ["dial", "route"] }`

// The line a deny of an ip: range fails with under a route rule that names no prefix (owner decision 615).
func aclTestsNoPrefixFailure(test int, check int, grant int) string {
	return fmt.Sprintf("tests[%d].deny[%d]: allowed by grants[%d], which names no prefix: a sidecar among both its via "+
		"subjects and its destinations could serve any range by its routes in force", test, check, grant)
}

// Owner decision 615 under grant 1, which names no prefix: a member's ip: deny fails naming grant 1, for a member with a
// device, a new member and an app device alike, since a device of the member's own could serve any range; an accept of
// the range still fails; a tagged source, which grant 1 does not take, passes; and grant 1's subject checks judge as
// before. The failures name no value.
func TestAclPolicyTestRunFailsAMembersIpDenyUnderGrant1(t *testing.T) {
	policy := `{
  "grants": [ ` + aclTestsGrant1 + ` ],
  "tests": [
    { "src": "dana@tests.example", "deny": ["ip:192.0.2.0/24#route"] },
    { "src": "dana@tests.example", "accept": ["ip:192.0.2.0/24#route"] },
    { "src": "autogroup:member", "deny": ["ip:198.51.100.0/24#route"] },
    { "src": "autogroup:untagged", "deny": ["ip:203.0.113.0/24#route"] },
    { "src": "tag:db", "deny": ["ip:192.0.2.0/24#route"] },
    { "src": "dana@tests.example", "accept": ["autogroup:self#route"], "deny": ["autogroup:member#route"] },
  ],
}`
	report := newAclTestsWorld(t, policy).run(t)
	want := []string{
		aclTestsNoPrefixFailure(0, 0, 0),
		"tests[1].accept[0]: refused: no_grant",
		aclTestsNoPrefixFailure(2, 0, 0),
		aclTestsNoPrefixFailure(3, 0, 0),
	}
	if got := aclTestsFailureLines(report); !slices.Equal(got, want) {
		t.Errorf("failures %q", got)
	}
	if err := report.Err(); !errors.Is(err, ErrAclPolicyTests) || strings.Contains(err.Error(), "tests.example") || strings.Contains(err.Error(), "192.0.2") {
		t.Errorf("the error names a value: %v", err)
	}
}

// Grant 1 narrowed, by an ip: destination, which it is then judged by, or to no route, passes a member's ip: deny of
// another range.
func TestAclPolicyTestRunPassesAnIpDenyOnceGrant1IsNarrowed(t *testing.T) {
	tests := `"tests": [
    { "src": "dana@tests.example", "deny": ["ip:192.0.2.0/24#route"] },
    { "src": "autogroup:member", "deny": ["ip:192.0.2.0/24#route"] },
    { "src": "autogroup:untagged", "deny": ["ip:192.0.2.0/24#route"] },
  ]`
	for _, grant := range []string{
		`{ "src": ["autogroup:member", "autogroup:untagged"], "dst": ["autogroup:self", "ip:198.51.100.0/24"], "via": ["autogroup:self"],
    "allow": ["dial", "route"] }`,
		`{ "src": ["autogroup:member", "autogroup:untagged"], "dst": ["autogroup:self"], "allow": ["dial"] }`,
	} {
		report := newAclTestsWorld(t, `{ "grants": [ `+grant+` ], `+tests+` }`).run(t)
		if !report.Passed() || report.CheckCount != 3 {
			t.Errorf("under %s: %d checks, failures %q", grant, report.CheckCount, aclTestsFailureLines(report))
		}
	}
}

// A route rule with prefixes is judged by them as before: an accept they hold whole passes and a wider one fails, a deny
// they overlap fails, naming no grant, one they miss passes, and a source the rule does not take passes every deny.
func TestAclPolicyTestRunJudgesARouteRuleWithPrefixesByThem(t *testing.T) {
	policy := `{
  "groups": { "group:eng": ["dana@tests.example"] },
  "grants": [ { "src": ["group:eng"], "dst": ["ip:198.51.100.0/25"], "via": ["user:amir@tests.example"], "allow": ["route"] } ],
  "tests": [
    { "src": "dana@tests.example", "accept": ["ip:198.51.100.0/26#route"], "deny": ["ip:198.51.100.128/25#route", "ip:192.0.2.0/24#route"] },
    { "src": "dana@tests.example", "accept": ["ip:198.51.100.0/24#route"] },
    { "src": "dana@tests.example", "deny": ["ip:198.51.100.64/26#route", "ip:198.51.100.0/24#route"] },
    { "src": "amir@tests.example", "deny": ["ip:198.51.100.0/25#route"] },
  ],
}`
	report := newAclTestsWorld(t, policy).run(t)
	want := []string{
		"tests[1].accept[0]: refused: no_grant",
		"tests[2].deny[0]: allowed by rule",
		"tests[2].deny[1]: allowed by rule",
	}
	if got := aclTestsFailureLines(report); !slices.Equal(got, want) {
		t.Errorf("failures %q", got)
	}
}

// A route rule that names no prefix, but names for the source no sidecar among both its via subjects and its
// destinations, opens nothing new (§8.4's readings), so a deny passes: dana routes through her own devices to amir's,
// never hers, and through group:eng's devices to tag:db's, which carry no member's atoms.
func TestAclPolicyTestRunPassesAnIpDenyWhereNoSidecarIsBothViaAndDestination(t *testing.T) {
	policy := `{
  "groups": { "group:eng": ["dana@tests.example"] },
  "tagOwners": { "tag:db": ["autogroup:admin"] },
  "grants": [
    { "src": ["user:dana@tests.example"], "dst": ["user:amir@tests.example"], "via": ["autogroup:self"], "allow": ["route"] },
    { "src": ["user:dana@tests.example"], "dst": ["tag:db"], "via": ["group:eng"], "allow": ["route"] },
  ],
  "tests": [ { "src": "dana@tests.example", "deny": ["ip:192.0.2.0/24#route"] } ],
}`
	if report := newAclTestsWorld(t, policy).run(t); !report.Passed() {
		t.Errorf("failures %q", aclTestsFailureLines(report))
	}
}

// A sidecar of a class the writer's state holds none of still fails a deny (owner decision 615), since one may be
// admitted after the save: a tag:router sidecar, through itself to itself; one carrying both tag:router and tag:db,
// through the one to the other; a device of mei's, whose route may name a rule that names no via; and a tag:router
// sidecar noor sponsors, through noor's own devices.
func TestAclPolicyTestRunFailsAnIpDenyThroughASidecarNoneHoldsYet(t *testing.T) {
	policy := `{
  "tagOwners": { "tag:db": ["autogroup:admin"], "tag:router": ["autogroup:admin"] },
  "grants": [
    { "src": ["user:dana@tests.example"], "dst": ["tag:router"], "via": ["tag:router"], "allow": ["route"] },
    { "src": ["user:amir@tests.example"], "dst": ["tag:db"], "via": ["tag:router"], "allow": ["route"] },
    { "src": ["user:mei@tests.example"], "dst": ["autogroup:self"], "allow": ["route"] },
    { "src": ["user:noor@tests.example"], "dst": ["tag:router"], "via": ["autogroup:self"], "allow": ["route"] },
  ],
  "tests": [
    { "src": "dana@tests.example", "deny": ["ip:192.0.2.0/24#route"] },
    { "src": "amir@tests.example", "deny": ["ip:192.0.2.0/24#route"] },
    { "src": "mei@tests.example", "deny": ["ip:192.0.2.0/24#route"] },
    { "src": "noor@tests.example", "deny": ["ip:192.0.2.0/24#route"] },
  ],
}`
	world := newAclTestsWorld(t, policy)
	world.world.tag("router")
	world.world.member("mei@tests.example", bridge.MemberRole_MEMBER_ROLE_MEMBER)
	world.world.member("noor@tests.example", bridge.MemberRole_MEMBER_ROLE_MEMBER)
	report := world.run(t)
	want := []string{
		aclTestsNoPrefixFailure(0, 0, 0),
		aclTestsNoPrefixFailure(1, 0, 1),
		aclTestsNoPrefixFailure(2, 0, 2),
		aclTestsNoPrefixFailure(3, 0, 3),
	}
	if got := aclTestsFailureLines(report); !slices.Equal(got, want) {
		t.Errorf("failures %q", got)
	}
}

// A tagged source's member is its sponsor: autogroup:self names, for an agent mei sponsors, another device of mei's,
// which may serve any range though mei has none yet, and is the one sidecar both a via and a member destination.
func TestAclPolicyTestRunFailsAnIpDenyThroughAnotherDeviceOfASponsor(t *testing.T) {
	world := newAclTestsWorld(t, `{}`)
	mei := world.world.member("mei@tests.example", bridge.MemberRole_MEMBER_ROLE_MEMBER)
	agent := world.world.agent("mei router", mei, "router")
	world.world.setPolicy(t, `{
  "tagOwners": { "tag:router": ["autogroup:member"] },
  "grants": [ { "src": ["tag:router"], "dst": ["autogroup:member"], "via": ["autogroup:self"], "allow": ["route"] } ],
  "tests": [ { "src": "sidecar:`+agent.String()+`", "deny": ["ip:192.0.2.0/24#route"] } ],
}`)
	report := world.run(t)
	if got := aclTestsFailureLines(report); !slices.Equal(got, []string{aclTestsNoPrefixFailure(0, 0, 0)}) {
		t.Errorf("failures %q", got)
	}
}

// A route rule's ports meet a check's before its prefixes do: grant 1 limited to tcp:22 passes a deny at port 443 and
// fails one at port 22 or at every port.
func TestAclPolicyTestRunMeetsPortsBeforeARuleNamingNoPrefix(t *testing.T) {
	policy := `{
  "grants": [ { "src": ["autogroup:member"], "dst": ["autogroup:self"], "via": ["autogroup:self"], "allow": ["route"], "ip": ["tcp:22"] } ],
  "tests": [
    { "src": "dana@tests.example", "deny": ["ip:192.0.2.0/24#route:tcp:443"] },
    { "src": "dana@tests.example", "deny": ["ip:192.0.2.0/24#route:tcp:22", "ip:192.0.2.0/24#route"] },
  ],
}`
	report := newAclTestsWorld(t, policy).run(t)
	want := []string{aclTestsNoPrefixFailure(1, 0, 0), aclTestsNoPrefixFailure(1, 1, 0)}
	if got := aclTestsFailureLines(report); !slices.Equal(got, want) {
		t.Errorf("failures %q", got)
	}
}

// The line a deny of an ip: range holding a public address fails with under an autogroup:internet rule (QD-1125).
func aclTestsInternetFailure(test int, check int, grant int) string {
	return fmt.Sprintf("tests[%d].deny[%d]: allowed by grants[%d], which names autogroup:internet: an exit among its via "+
		"subjects could serve any public address by its routes in force", test, check, grant)
}

// QD-1125: a rule that names autogroup:internet reaches every public address through an exit among its vias, by routes
// in force no save sees, so a deny of a range holding a public address fails naming the rule, IPv4 or IPv6 and a /0
// alike; a deny of a private range passes, an accept of a public range still fails, a source the rule does not take
// passes, and a rule naming prefixes beside autogroup:internet fails a deny they overlap as before.
func TestAclPolicyTestRunFailsAPublicIpDenyUnderAnInternetRule(t *testing.T) {
	policy := `{
  "groups": { "group:eng": ["dana@tests.example"] },
  "tagOwners": { "tag:exit": ["autogroup:admin"] },
  "grants": [
    { "src": ["group:eng"], "dst": ["autogroup:internet"], "via": ["tag:exit"], "allow": ["route"] },
    { "src": ["user:amir@tests.example"], "dst": ["autogroup:internet", "ip:192.168.0.0/24"], "via": ["tag:exit"], "allow": ["route"] },
  ],
  "tests": [
    { "src": "dana@tests.example", "deny": ["ip:203.0.113.0/24#route", "ip:2001:db8::/32#route", "ip:0.0.0.0/0#route"] },
    { "src": "dana@tests.example", "deny": ["ip:10.0.0.0/8#route", "ip:fc00::/7#route"] },
    { "src": "dana@tests.example", "accept": ["ip:203.0.113.0/24#route"] },
    { "src": "owner@tests.example", "deny": ["ip:203.0.113.0/24#route"] },
    { "src": "amir@tests.example", "deny": ["ip:192.168.0.0/25#route", "ip:198.51.100.0/24#route", "ip:10.0.0.0/8#route"] },
  ],
}`
	world := newAclTestsWorld(t, policy)
	world.world.tag("exit")
	report := world.run(t)
	want := []string{
		aclTestsInternetFailure(0, 0, 0),
		aclTestsInternetFailure(0, 1, 0),
		aclTestsInternetFailure(0, 2, 0),
		"tests[2].accept[0]: refused: no_grant",
		"tests[4].deny[0]: allowed by rule",
		aclTestsInternetFailure(4, 1, 1),
	}
	if got := aclTestsFailureLines(report); !slices.Equal(got, want) {
		t.Errorf("failures %q", got)
	}
}

// A prefix's last address.
func aclTestsLastAddress(prefix netip.Prefix) netip.Addr {
	address := prefix.Masked().Addr().As16()
	for bit := 128 - prefix.Addr().BitLen() + prefix.Bits(); bit < 128; bit += 1 {
		address[bit/8] |= 0x80 >> (bit % 8)
	}
	if prefix.Addr().Is4() {
		return netip.AddrFrom16(address).Unmap()
	}
	return netip.AddrFrom16(address)
}

// A prefix holds a public address exactly where aclAddressPublic takes one of its addresses: none in an unspecified,
// loopback, link-local, multicast or private range or IPv4's broadcast, an IPv4-mapped prefix read as IPv4, two such
// ranges side by side included; some in a documentation range and in any prefix wider than such a range, though its
// first and last address may be no public one. Each such range's first and last address read alone agree with
// aclAddressPublic.
func TestAclPrefixHoldsPublicReadsAddressesAsAclAddressPublic(t *testing.T) {
	cases := []struct {
		prefix string
		public bool
	}{
		{prefix: "192.0.2.0/24", public: true},
		{prefix: "198.51.100.7/32", public: true},
		{prefix: "203.0.113.0/24", public: true},
		{prefix: "2001:db8::/32", public: true},
		{prefix: "0.0.0.0/0", public: true},
		{prefix: "::/0", public: true},
		{prefix: "::ffff:192.0.2.0/120", public: true},
		{prefix: "0.0.0.0/32", public: false},
		{prefix: "10.0.0.0/8", public: false},
		{prefix: "127.0.0.0/8", public: false},
		{prefix: "169.254.0.0/16", public: false},
		{prefix: "172.16.0.0/12", public: false},
		{prefix: "192.168.0.0/16", public: false},
		{prefix: "224.0.0.0/4", public: false},
		{prefix: "255.255.255.255/32", public: false},
		{prefix: "::/128", public: false},
		{prefix: "::1/128", public: false},
		{prefix: "::/127", public: false},
		{prefix: "fc00::/7", public: false},
		{prefix: "fe80::/10", public: false},
		{prefix: "ff00::/8", public: false},
		{prefix: "::ffff:10.0.0.0/104", public: false},
	}
	for _, c := range cases {
		prefix := netip.MustParsePrefix(c.prefix)
		if got := aclPrefixHoldsPublic(prefix); got != c.public {
			t.Errorf("%s holds a public address: %v", c.prefix, got)
		}
		if prefix.Bits() == prefix.Addr().BitLen() && aclAddressPublic(prefix.Addr()) != c.public {
			t.Errorf("%s: aclAddressPublic disagrees", c.prefix)
		}
		if c.public {
			continue
		}
		for _, address := range []netip.Addr{prefix.Addr(), aclTestsLastAddress(prefix)} {
			if aclAddressPublic(address) || aclPrefixHoldsPublic(netip.PrefixFrom(address, address.BitLen())) {
				t.Errorf("%s: %s reads as public", c.prefix, address)
			}
		}
	}
	if aclPrefixHoldsPublic(netip.Prefix{}) {
		t.Error("an invalid prefix holds a public address")
	}
}

// With no state a member the document names has no device, and another of the member's own may still serve any range.
func TestAclPolicyTestOverTheDocumentAloneFailsAnIpDenyUnderGrant1(t *testing.T) {
	policy := `{
  "grants": [ ` + aclTestsGrant1 + ` ],
  "tests": [ { "src": "dana@tests.example", "deny": ["ip:192.0.2.0/24#route"] } ],
}`
	report, err := AclPolicyTestOver([]byte(policy), nil, nil, aclTestNow)
	if err != nil {
		t.Fatal(err)
	}
	if got := aclTestsFailureLines(report); !slices.Equal(got, []string{aclTestsNoPrefixFailure(0, 0, 0)}) {
		t.Errorf("failures %q", got)
	}
}

// autogroup:tagged stands for an admitted tagged sidecar, as a source and as a destination: its accepts pass and its
// denies fail where a grant takes the class. Its stand-in once carried no tag and no member, which is no admission, so
// every such deny passed unseen.
func TestAclPolicyTestRunStandsATaggedSidecarForAutogroupTagged(t *testing.T) {
	policy := `{
  "grants": [
    { "src": ["autogroup:tagged"], "dst": ["sock:db"], "allow": ["dial"] },
    { "src": ["autogroup:member"], "dst": ["autogroup:tagged"], "allow": ["dial"] },
  ],
  "tests": [
    { "src": "autogroup:tagged", "accept": ["sock:db#dial"] },
    { "src": "autogroup:tagged", "deny": ["sock:db#dial"] },
    { "src": "autogroup:member", "accept": ["autogroup:tagged#dial"] },
    { "src": "autogroup:member", "deny": ["autogroup:tagged#dial"] },
  ],
}`
	report := newAclTestsWorld(t, policy).run(t)
	want := []string{"tests[1].deny[0]: allowed by rule", "tests[3].deny[0]: allowed by rule"}
	if got := aclTestsFailureLines(report); !slices.Equal(got, want) {
		t.Errorf("failures %q", got)
	}
}

// A random source that never repeats: each read the next counter, for ids a test can tell apart.
type aclTestCounterReader struct {
	next uint64
}

func (self *aclTestCounterReader) Read(p []byte) (int, error) {
	for i := 0; i < len(p); i += 8 {
		self.next += 1
		block := binary.BigEndian.AppendUint64(nil, self.next|1<<63)
		copy(p[i:], block)
	}
	return len(p), nil
}

// A resolver answering from a map.
type aclTestResolver struct {
	members map[string]Id
}

func (self *aclTestResolver) ResolveMember(ctx context.Context, email string) (Id, bool, error) {
	memberId, found := self.members[email]
	return memberId, found, nil
}

func (self *aclTestResolver) ResolveNetwork(ctx context.Context, text string) (Id, bool, error) {
	return Id{}, false, nil
}

func (self *aclTestResolver) ResolveClient(ctx context.Context, clientId Id) (Id, bool, error) {
	return Id{}, false, nil
}

// A head holding the network's genesis and a labels file.
func aclTestsHead(t testing.TB, net *testConfigNet, labels map[string]Id) *ConfigHead {
	t.Helper()
	table := &protocol.ConfigLabelTable{}
	for _, label := range slices.Sorted(maps.Keys(labels)) {
		table.Labels = append(table.Labels, &protocol.ConfigRepoLabel{Label: label, RepoId: labels[label].Bytes()})
	}
	head, err := NewConfigHead(map[string][]byte{ConfigHeadGenesisPath: net.signedGenesis, ConfigHeadLabelsPath: testConfigMarshal(t, table)})
	if err != nil {
		t.Fatal(err)
	}
	return head
}

// The atom id a table holds for a name.
func aclTestsAtomId(t testing.TB, head *ConfigHead, path string, name string) Id {
	t.Helper()
	table := &protocol.ConfigAtomTable{}
	if err := aclSaveDecode(head, path, table); err != nil {
		t.Fatal(err)
	}
	for _, row := range table.GetAtoms() {
		if row.GetName() == name {
			return Id(row.GetAtomId())
		}
	}
	return Id{}
}

// A save's tables: every name keeps its id across saves, a new name draws one, a dropped name leaves; an unchanged rule
// keeps its id and a changed one draws a new one.
func TestPlanAclSaveKeepsAndDrawsIds(t *testing.T) {
	net := newTestConfigNet(t)
	member, _ := net.consentedMember("plan")
	resolver := &aclTestResolver{members: map[string]Id{"plan@tests.example": member}}
	random := &aclTestCounterReader{}
	first := `{
  "groups": { "group:eng": ["plan@tests.example"] },
  "tagOwners": { "tag:ci": ["autogroup:admin"], "tag:old": ["autogroup:admin"] },
  "grants": [ { "src": ["group:eng"], "dst": ["tag:ci"], "allow": ["dial"] } ],
}`
	plan, err := PlanAclSave(context.Background(), &AclSaveInput{Policy: []byte(first), Head: aclTestsHead(t, net, nil), State: net.log.State(), Resolver: resolver, Random: random, Now: aclTestNow})
	if err != nil {
		t.Fatal(err)
	}
	ci, old := aclTestsAtomId(t, plan.Head, ConfigHeadTagsPath, "ci"), aclTestsAtomId(t, plan.Head, ConfigHeadTagsPath, "old")
	eng := aclTestsAtomId(t, plan.Head, ConfigHeadGroupsPath, "eng")
	if ci == (Id{}) || old == (Id{}) || eng == (Id{}) || ci == old || aclAtomHasAutogroupForm(ci) {
		t.Fatalf("drawn ids %v %v %v", ci, old, eng)
	}
	if len(plan.Rows.GetRules()) != 1 {
		t.Fatalf("%d rules", len(plan.Rows.GetRules()))
	}
	firstRuleId := Id(plan.Rows.GetRules()[0].GetRuleId())

	second := `{
  "groups": { "group:eng": ["plan@tests.example"] },
  "tagOwners": { "tag:ci": ["autogroup:admin"], "tag:db": ["autogroup:admin"] },
  "grants": [
    { "src": ["group:eng"], "dst": ["tag:ci"], "allow": ["dial"] },
    { "src": ["group:eng"], "dst": ["tag:db"], "allow": ["dial"], "ip": ["tcp:5432"] },
  ],
}`
	next, err := PlanAclSave(context.Background(), &AclSaveInput{Policy: []byte(second), Head: plan.Head, State: net.log.State(), Resolver: resolver, Random: random, Now: aclTestNow})
	if err != nil {
		t.Fatal(err)
	}
	if aclTestsAtomId(t, next.Head, ConfigHeadTagsPath, "ci") != ci || aclTestsAtomId(t, next.Head, ConfigHeadGroupsPath, "eng") != eng {
		t.Error("a kept name changed its id")
	}
	if db := aclTestsAtomId(t, next.Head, ConfigHeadTagsPath, "db"); db == (Id{}) || db == ci || db == old {
		t.Errorf("tag:db's id %v", db)
	}
	if aclTestsAtomId(t, next.Head, ConfigHeadTagsPath, "old") != (Id{}) {
		t.Error("a dropped tag kept its row")
	}
	ruleIds := []Id{}
	for _, rule := range next.Rows.GetRules() {
		ruleIds = append(ruleIds, Id(rule.GetRuleId()))
	}
	if len(ruleIds) != 2 || !slices.Contains(ruleIds, firstRuleId) {
		t.Errorf("rule ids %v, the unchanged one %v", ruleIds, firstRuleId)
	}
	// the network's state holds no document yet, so both rules are new to it
	if !slices.Equal(next.Preview.RulesAdded, slices.SortedFunc(slices.Values(ruleIds), Id.Cmp)) || len(next.Preview.RulesRemoved) != 0 {
		t.Errorf("rules added %v, removed %v", next.Preview.RulesAdded, next.Preview.RulesRemoved)
	}
	if next.Digest == plan.Digest {
		t.Error("two plans share a digest")
	}
}

// Validation runs before anything compiles: a label the head does not hold and a user no resolver or row names refuse
// the save, every refusal at once.
func TestPlanAclSaveRefusesWhatValidationRefuses(t *testing.T) {
	net := newTestConfigNet(t)
	policy := `{ "grants": [
  { "src": ["user:stranger@tests.example"], "dst": ["evs:nowhere"], "allow": ["read"] },
] }`
	_, err := PlanAclSave(context.Background(), &AclSaveInput{Policy: []byte(policy), Head: aclTestsHead(t, net, nil), State: net.log.State(), Now: aclTestNow})
	validation := &AclValidationError{}
	if !errors.As(err, &validation) || len(validation.Refusals) != 2 {
		t.Fatalf("%v", err)
	}
}

// The preview: a new resolve row with the member's role and devices, the readers a grant adds, and a data repo whose
// 1,001st reading member device cannot take a seat (§8.12).
func TestPlanAclSavePreviewNamesReadersResolutionsAndAnUnseatableRepo(t *testing.T) {
	net := newTestConfigNet(t)
	member := testConfigId("preview member")
	repoId := testConfigId("preview data repo")
	rows := net.log.State().Rows()
	rows.Members = append(rows.Members, &bridge.MemberRow{MemberId: member.Bytes(), Role: bridge.MemberRole_MEMBER_ROLE_MEMBER})
	for i := range aclRepoSeatCount - 1 {
		device := testConfigId(fmt.Sprintf("preview device %d", i))
		rows.Sidecars = append(rows.Sidecars, &bridge.SidecarRow{
			SidecarId: device.Bytes(), AdmissionSigners: [][]byte{net.owner.sidecarId.Bytes()}, AdmittedAt: 1, LiveSince: 1,
			IdentityKeySha256: testSigningKeyHash(testConfigSigningKey("preview").PublicKey()), IdentityAlg: configIdentityAlgDouble,
			MemberId: member.Bytes(),
		})
	}
	rows.Acl = testConfigMarshal(t, &protocol.AclRows{
		HasDocument: true,
		Repos:       []*protocol.AclRepo{{RepoId: repoId.Bytes(), Kind: protocol.RepoKind_REPO_KIND_GENERAL}},
	})
	if verdict := net.pushBase(net.owner, rows, net.n, 2, 0); !verdict.Accepted() {
		t.Fatalf("the base: %v", verdict.Refusal)
	}
	extra := net.device("preview the 1,001st", member)
	net.admitDevice(net.owner, extra, 0)
	state := net.log.State()
	policy := `{
  "grants": [ { "src": ["autogroup:member"], "dst": ["evs:data"], "allow": ["read"] } ],
  "tests": [ { "src": "member@tests.example", "accept": ["evs:data#read"] } ],
}`
	resolver := &aclTestResolver{members: map[string]Id{"member@tests.example": member}}
	plan, err := PlanAclSave(context.Background(), &AclSaveInput{
		Policy: []byte(policy), Head: aclTestsHead(t, net, map[string]Id{"data": repoId}), State: state, Resolver: resolver,
		Random: &aclTestCounterReader{}, Now: time.UnixMilli(state.TimeMs()),
	})
	if err != nil {
		t.Fatal(err)
	}
	if !plan.Tests.Passed() {
		t.Fatalf("tests: %v", plan.Tests.Err())
	}
	preview := plan.Preview
	if len(preview.Readers) != 1 || preview.Readers[0].RepoId != repoId || len(preview.Readers[0].Added) != aclRepoSeatCount+1 || len(preview.Readers[0].Removed) != 0 {
		t.Errorf("readers %+v", len(preview.Readers))
	}
	if len(preview.Unseated) != 1 || preview.Unseated[0].RepoId != repoId || preview.Unseated[0].ReaderCount != aclRepoSeatCount+1 ||
		!slices.Equal(preview.Unseated[0].SidecarIds, []Id{extra.sidecarId}) {
		t.Errorf("unseated %+v", preview.Unseated)
	}
	if len(preview.Resolutions) != 1 || preview.Resolutions[0].Kind != "user" || preview.Resolutions[0].Id != member ||
		preview.Resolutions[0].Role != bridge.MemberRole_MEMBER_ROLE_MEMBER || len(preview.Resolutions[0].SidecarIds) != aclRepoSeatCount {
		t.Errorf("resolutions %+v", preview.Resolutions)
	}
}
