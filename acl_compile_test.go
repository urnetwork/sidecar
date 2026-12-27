// CompileAcl on hand-built heads: one function for documents and the implicit document alike, deterministic bytes, a
// frozen implicit document, §8.5's worked example, no name in the rows, and the refusals a reader shares with the
// writer. Pure, on every leg.

package sidecar

import (
	"bytes"
	"crypto/sha256"
	"embed"
	"encoding/hex"
	"errors"
	"fmt"
	"math/rand/v2"
	"slices"
	"strings"
	"testing"

	"google.golang.org/protobuf/encoding/protowire"
	"google.golang.org/protobuf/proto"

	"github.com/urnetwork/sidecar/protocol"
	"github.com/urnetwork/sidecar/protocol/bridge"
)

// testdata/acl/vectors, embedded, since the sidecar_http leg's Worker reads no file (§22.6's every-leg vectors).
//
//go:embed testdata/acl/vectors
var testAclVectorFiles embed.FS

// A network as a compile test writes it: the log's rows at the head's fold and the head's tables, every id fixed by a
// label, so a world built twice is the same world.
type aclCompileWorld struct {
	networkId  Id
	policy     []byte
	members    []*bridge.MemberRow
	sidecars   []*bridge.SidecarRow
	ephemeral  map[Id]bool
	tags       *protocol.ConfigAtomTable
	groups     *protocol.ConfigAtomTable
	rules      *protocol.ConfigRuleTable
	labels     *protocol.ConfigLabelTable
	resolve    *protocol.ConfigResolution
	socketKey  *protocol.SocketKeyFile
	statements *protocol.AclRows
	// the routes the head's bridge ledger holds at its fold, which the compile writes the rows' routes from (QD-764)
	routes     []*BridgeLedgerRule
	headTimeMs int64
	position   uint64
	// the authorization features the head turns on, none unless a test sets them
	authFeatures AuthFeature
	// The config repo a test names in the view's Genesis, zero for none: no rows hold its row (QD-719).
	configRepoId Id
}

func newAclCompileWorld(label string) *aclCompileWorld {
	world := &aclCompileWorld{
		ephemeral:  map[Id]bool{},
		tags:       &protocol.ConfigAtomTable{},
		groups:     &protocol.ConfigAtomTable{},
		rules:      &protocol.ConfigRuleTable{},
		labels:     &protocol.ConfigLabelTable{},
		resolve:    &protocol.ConfigResolution{},
		statements: &protocol.AclRows{},
		headTimeMs: aclTestNow.UnixMilli(),
	}
	world.networkId = world.id("network " + label)
	world.socketKey = &protocol.SocketKeyFile{CurrentKey: world.key("k_sock " + label)}
	return world
}

// An id fixed by its label.
func (self *aclCompileWorld) id(label string) Id {
	digest := sha256.Sum256([]byte("acl compile test " + label))
	return Id(digest[:aclAtomByteCount])
}

// 32 bytes fixed by a label.
func (self *aclCompileWorld) key(label string) []byte {
	digest := sha256.Sum256([]byte("acl compile test key " + label))
	return digest[:]
}

// A member with an email resolve names.
func (self *aclCompileWorld) member(email string, role bridge.MemberRole) Id {
	memberId := self.id("member " + email)
	self.members = append(self.members, &bridge.MemberRow{MemberId: memberId.Bytes(), Role: role})
	self.resolve.Members = append(self.resolve.Members, &protocol.ConfigMemberResolution{Email: email, MemberId: memberId.Bytes()})
	return memberId
}

// An untagged sidecar of a member.
func (self *aclCompileWorld) device(label string, memberId Id) Id {
	sidecarId := self.id("sidecar " + label)
	self.position += 1
	self.sidecars = append(self.sidecars, &bridge.SidecarRow{SidecarId: sidecarId.Bytes(), MemberId: memberId.Bytes(), AdmittedAt: self.position})
	return sidecarId
}

// A tagged sidecar a member sponsors.
func (self *aclCompileWorld) agent(label string, sponsorId Id, tagNames ...string) Id {
	sidecarId := self.id("sidecar " + label)
	self.position += 1
	row := &bridge.SidecarRow{SidecarId: sidecarId.Bytes(), Sponsor: sponsorId.Bytes(), AdmittedAt: self.position}
	for _, tagName := range tagNames {
		row.TagIds = append(row.TagIds, self.tag(tagName).Bytes())
	}
	self.sidecars = append(self.sidecars, row)
	return sidecarId
}

// A tag's atom id, its tags row added once.
func (self *aclCompileWorld) tag(name string) Id {
	atomId := self.id("tag " + name)
	if !slices.ContainsFunc(self.tags.Atoms, func(row *protocol.ConfigAtomName) bool { return row.Name == name }) {
		self.tags.Atoms = append(self.tags.Atoms, &protocol.ConfigAtomName{Name: name, AtomId: atomId.Bytes()})
	}
	return atomId
}

// A group's atom id, its groups row added once.
func (self *aclCompileWorld) group(name string) Id {
	atomId := self.id("group " + name)
	if !slices.ContainsFunc(self.groups.Atoms, func(row *protocol.ConfigAtomName) bool { return row.Name == name }) {
		self.groups.Atoms = append(self.groups.Atoms, &protocol.ConfigAtomName{Name: name, AtomId: atomId.Bytes()})
	}
	return atomId
}

// A repo of a kind in the log's rows, with an owner for an owner-bound one, and a label when given.
func (self *aclCompileWorld) repo(label string, kind protocol.RepoKind, ownerId Id) Id {
	repoId := self.id("repo " + label)
	row := &protocol.AclRepo{RepoId: repoId.Bytes(), Kind: kind}
	if ownerId != (Id{}) {
		row.OwnerMemberId = ownerId.Bytes()
	}
	self.statements.Repos = append(self.statements.Repos, row)
	self.labels.Labels = append(self.labels.Labels, &protocol.ConfigRepoLabel{Label: label, RepoId: repoId.Bytes()})
	return repoId
}

// Another network resolve names.
func (self *aclCompileWorld) network(text string) Id {
	networkId := self.id("other network " + text)
	self.resolve.Networks = append(self.resolve.Networks, &protocol.ConfigNetworkResolution{Text: text, NetworkId: networkId.Bytes()})
	return networkId
}

// The document, with a rules row for every rule, each id fixed by its canonical form.
func (self *aclCompileWorld) setPolicy(t testing.TB, source string) {
	t.Helper()
	self.policy = []byte(source)
	policy, err := ParseAclPolicy(self.policy)
	if err != nil {
		t.Fatalf("policy: %v", err)
	}
	keys, err := AclPolicyRuleKeys(policy)
	if err != nil {
		t.Fatal(err)
	}
	for _, key := range keys {
		if slices.ContainsFunc(self.rules.Rules, func(row *protocol.ConfigRuleId) bool { return bytes.Equal(row.CanonicalSha256, key.CanonicalSha256[:]) }) {
			continue
		}
		ruleId := self.id("rule " + hex.EncodeToString(key.CanonicalSha256[:]))
		self.rules.Rules = append(self.rules.Rules, &protocol.ConfigRuleId{CanonicalSha256: bytes.Clone(key.CanonicalSha256[:]), RuleId: ruleId.Bytes()})
	}
}

// The rule id a document rule's rules row gives it.
func (self *aclCompileWorld) documentRuleId(t testing.TB, kind string, index int) Id {
	t.Helper()
	policy, err := ParseAclPolicy(self.policy)
	if err != nil {
		t.Fatal(err)
	}
	keys, _ := AclPolicyRuleKeys(policy)
	for _, key := range keys {
		if key.Kind == kind && key.Index == index {
			return self.id("rule " + hex.EncodeToString(key.CanonicalSha256[:]))
		}
	}
	t.Fatalf("no %s %d", kind, index)
	return Id{}
}

func (self *aclCompileWorld) input() *AclCompileInput {
	return &AclCompileInput{
		NetworkId:  self.networkId,
		Policy:     self.policy,
		Tags:       self.tags,
		Groups:     self.groups,
		Rules:      self.rules,
		Labels:     self.labels,
		Resolve:    self.resolve,
		SocketKey:  self.socketKey,
		HeadTimeMs: self.headTimeMs,
		Members:    self.members,
		Sidecars:   self.sidecars,
		Statements: self.statements,
		// the log's section at the fold, as NewAclCompileInput takes it from the rows
		Bridge: self.statements.GetBridge(),
		// none is the empty ledger, not a head's to read
		BridgeRoutes: append([]*BridgeLedgerRule{}, self.routes...),
		AuthFeatures: self.authFeatures,
	}
}

// A route the head's ledger holds at its fold, of a 10.0.0.0/8 subnet, filed by advertiser for the route rules ruleIds:
// under a decision when approved, else with no approval, in force only where a standing grant covers it (QD-764).
func (self *aclCompileWorld) ledgerRoute(label string, advertiser Id, approved bool, ruleIds ...Id) *BridgeLedgerRule {
	digest := sha256.Sum256([]byte("acl compile test route " + label))
	rule := &BridgeLedgerRule{
		RuleId: digest[:], SignedType: bridge.SignedType_SIGNED_BRIDGE_ROUTE, Owner: advertiser,
		Route: &bridge.BridgeRouteBody{
			Prefixes: []*bridge.BridgeIpv4Prefix{{Address: 10 << 24, Length: 8}}, Weight: 1, Kind: bridge.BridgeRouteKind_BRIDGE_ROUTE_KIND_SUBNET,
		},
		Standing: !approved,
	}
	if approved {
		rule.ApprovalId = self.id("approval " + label)
	}
	for _, ruleId := range ruleIds {
		rule.RouteRuleIds = append(rule.RouteRuleIds, ruleId.Bytes())
	}
	self.routes = append(self.routes, rule)
	return rule
}

func (self *aclCompileWorld) compile(t testing.TB) *protocol.AclRows {
	t.Helper()
	rows, err := CompileAcl(self.input())
	if err != nil {
		t.Fatalf("CompileAcl: %v", err)
	}
	return rows
}

// Names the network's config repo, which the view's Genesis then carries with strangers as its signer and its member,
// so the state adds its row (QD-719).
func (self *aclCompileWorld) configRepo() Id {
	self.configRepoId = self.id("repo config")
	return self.configRepoId
}

// The state's view over the world's members and sidecars, for AclState on the compiled rows.
func (self *aclCompileWorld) view() *aclTestView {
	view := newAclTestFixture().view
	if self.configRepoId != (Id{}) {
		view.genesis = &bridge.Genesis{
			ConfigRepoId:   self.configRepoId.Bytes(),
			OwnerSidecarId: self.id("genesis owner sidecar").Bytes(),
			OwnerMemberId:  self.id("genesis owner member").Bytes(),
		}
	}
	for _, member := range self.members {
		view.members[Id(member.MemberId)] = member
	}
	for _, row := range self.sidecars {
		sidecarId := Id(row.SidecarId)
		facts := &AclSidecar{Row: row, Ephemeral: self.ephemeral[sidecarId]}
		if len(row.MemberId) != 0 {
			facts.MemberId = Id(row.MemberId)
		}
		for _, tagId := range row.TagIds {
			facts.TagIds = append(facts.TagIds, Id(tagId))
		}
		if len(row.Sponsor) != 0 {
			view.sponsors[sidecarId] = Id(row.Sponsor)
		}
		if row.ParkedAt != 0 {
			view.parked[sidecarId] = true
		}
		view.sidecars[sidecarId] = facts
	}
	return view
}

func (self *aclCompileWorld) state(t testing.TB) *AclState {
	t.Helper()
	state, err := NewAclState(self.compile(t), self.view())
	if err != nil {
		t.Fatalf("NewAclState: %v", err)
	}
	return state
}

func aclEncodeRows(t testing.TB, rows *protocol.AclRows) []byte {
	t.Helper()
	encoded, err := proto.MarshalOptions{Deterministic: true}.Marshal(rows)
	if err != nil {
		t.Fatal(err)
	}
	return encoded
}

// §8.5's worked example, its audit block left out: it names a reader only under a k-of-n AuditOptIn, which
// acl_audit_test.go's tests stand.
const aclWorkedExampleSource = `{
  "groups":    { "group:eng": ["dana@acme.example", "amir@acme.example"] },
  "tagOwners": { "tag:sidecar": ["group:eng"], "tag:db": ["autogroup:admin"],
                 "tag:api": ["autogroup:admin"], "tag:audit": ["autogroup:admin"] },
  "grants": [
    { "src": ["autogroup:member", "autogroup:untagged"], "dst": ["autogroup:self"],
      "via": ["autogroup:self"], "allow": ["dial", "route"] },
    { "src": ["tag:sidecar"], "dst": ["evs:repo-x"], "allow": ["write"] },
    { "src": ["group:eng"], "dst": ["sock:db"], "allow": ["dial"] },
    { "src": ["tag:db"],    "dst": ["sock:db"], "allow": ["listen"] },
    { "src": ["network:partner-y"], "dst": ["tag:api"], "allow": ["dial"], "ip": ["tcp:443"],
      "expires": "2026-12-31T00:00:00Z" },
    { "src": ["tag:sidecar"], "dst": ["autogroup:self"], "allow": ["dial"], "ip": ["tcp:443"] },
  ],
  "requests": [
    { "src": ["tag:sidecar"], "dst": ["dns:*-preview", "sock:tls/443/*-preview"], "allow": ["publish", "listen"],
      "approver": ["autogroup:sponsor"], "maxExpiry": "24h", "evidence": ["device", "presence"] },
  ],
  "tests": [ { "src": "dana@acme.example", "accept": ["sock:db#dial"], "deny": ["evs:secrets#read"] } ],
}`

// The worked example's world: an owner, dana and amir in group:eng, their devices, a tag:db and a tag:sidecar agent.
type aclWorkedExample struct {
	world        *aclCompileWorld
	owner        Id
	dana, amir   Id
	ownerDevice  Id
	danaLaptop   Id
	danaPhone    Id
	amirLaptop   Id
	dbAgent      Id
	sidecarAgent Id
	repoX        Id
	partnerY     Id
	secretsRepo  Id
	dbSocketName string
}

func newAclWorkedExample(t testing.TB) *aclWorkedExample {
	world := newAclCompileWorld("worked example")
	example := &aclWorkedExample{world: world, dbSocketName: "db"}
	example.owner = world.member("owner@acme.example", bridge.MemberRole_MEMBER_ROLE_OWNER)
	example.dana = world.member("dana@acme.example", bridge.MemberRole_MEMBER_ROLE_MEMBER)
	example.amir = world.member("amir@acme.example", bridge.MemberRole_MEMBER_ROLE_MEMBER)
	example.ownerDevice = world.device("owner laptop", example.owner)
	example.danaLaptop = world.device("dana laptop", example.dana)
	example.danaPhone = world.device("dana phone", example.dana)
	example.amirLaptop = world.device("amir laptop", example.amir)
	for _, name := range []string{"sidecar", "db", "api", "audit"} {
		world.tag(name)
	}
	world.group("eng")
	example.dbAgent = world.agent("db agent", example.owner, "db")
	example.sidecarAgent = world.agent("sidecar agent", example.dana, "sidecar")
	example.repoX = world.repo("repo-x", protocol.RepoKind_REPO_KIND_GENERAL, Id{})
	example.secretsRepo = world.repo("secrets", protocol.RepoKind_REPO_KIND_GENERAL, Id{})
	example.partnerY = world.network("partner-y")
	world.setPolicy(t, aclWorkedExampleSource)
	return example
}

// The token path of an application socket under the world's K_sock.
func (self *aclCompileWorld) tokenPath(t testing.TB, name string) []byte {
	t.Helper()
	keys, err := NewSocketKeys(self.networkId, self.socketKey.CurrentKey)
	if err != nil {
		t.Fatal(err)
	}
	tokenPath, err := keys.TokenPath(name)
	if err != nil {
		t.Fatal(err)
	}
	return tokenPath
}

// Equal input in any order gives equal bytes: every list of the head's tables and the log's rows shuffled, over many
// seeds (§7.9's BASE row hashes the rows on every reader).
func TestCompileAclIsDeterministic(t *testing.T) {
	example := newAclWorkedExample(t)
	world := example.world
	world.statements.Suspensions = []*protocol.AclSuspension{
		{Subject: example.amirLaptop.Bytes(), SuspendId: world.id("suspend a").Bytes(), SignerClass: AclSuspendClassAdmin, Signer: example.ownerDevice.Bytes(), At: 3},
		{Subject: example.dbAgent.Bytes(), SuspendId: world.id("suspend b").Bytes(), SignerClass: AclSuspendClassOwner, Signer: example.ownerDevice.Bytes(), At: 4},
	}
	world.statements.SpentGrants = []*protocol.AclSpentGrant{
		{GrantId: world.key("grant a"), RetainUntilMs: 0},
		{GrantId: world.key("grant b"), RetainUntilMs: world.headTimeMs + 1},
	}
	want := aclEncodeRows(t, world.compile(t))
	random := rand.New(rand.NewPCG(7, 11))
	shuffle := func(n int, swap func(i int, j int)) {
		random.Shuffle(n, swap)
	}
	for seed := range 64 {
		shuffled := *world
		shuffled.members = slices.Clone(world.members)
		shuffled.sidecars = slices.Clone(world.sidecars)
		shuffled.tags = &protocol.ConfigAtomTable{Atoms: slices.Clone(world.tags.Atoms)}
		shuffled.groups = &protocol.ConfigAtomTable{Atoms: slices.Clone(world.groups.Atoms)}
		shuffled.rules = &protocol.ConfigRuleTable{Rules: slices.Clone(world.rules.Rules)}
		shuffled.labels = &protocol.ConfigLabelTable{Labels: slices.Clone(world.labels.Labels)}
		shuffled.resolve = proto.Clone(world.resolve).(*protocol.ConfigResolution)
		shuffled.statements = proto.Clone(world.statements).(*protocol.AclRows)
		shuffle(len(shuffled.members), func(i int, j int) {
			shuffled.members[i], shuffled.members[j] = shuffled.members[j], shuffled.members[i]
		})
		shuffle(len(shuffled.sidecars), func(i int, j int) {
			shuffled.sidecars[i], shuffled.sidecars[j] = shuffled.sidecars[j], shuffled.sidecars[i]
		})
		for _, list := range [][]*protocol.ConfigAtomName{shuffled.tags.Atoms, shuffled.groups.Atoms} {
			shuffle(len(list), func(i int, j int) { list[i], list[j] = list[j], list[i] })
		}
		shuffle(len(shuffled.rules.Rules), func(i int, j int) {
			shuffled.rules.Rules[i], shuffled.rules.Rules[j] = shuffled.rules.Rules[j], shuffled.rules.Rules[i]
		})
		shuffle(len(shuffled.labels.Labels), func(i int, j int) {
			shuffled.labels.Labels[i], shuffled.labels.Labels[j] = shuffled.labels.Labels[j], shuffled.labels.Labels[i]
		})
		members := shuffled.resolve.Members
		shuffle(len(members), func(i int, j int) { members[i], members[j] = members[j], members[i] })
		repos := shuffled.statements.Repos
		shuffle(len(repos), func(i int, j int) { repos[i], repos[j] = repos[j], repos[i] })
		suspensions := shuffled.statements.Suspensions
		shuffle(len(suspensions), func(i int, j int) { suspensions[i], suspensions[j] = suspensions[j], suspensions[i] })
		spent := shuffled.statements.SpentGrants
		shuffle(len(spent), func(i int, j int) { spent[i], spent[j] = spent[j], spent[i] })
		if got := aclEncodeRows(t, shuffled.compile(t)); !bytes.Equal(got, want) {
			t.Fatalf("seed %d compiles to other bytes", seed)
		}
	}
}

// The implicit document is the binary's, frozen: its source is testdata's, and its compiled rows are the golden's,
// byte for byte, so a change to either fails here before any reader compiles other rows (D-ACL-20, D-PHASE-9).
func TestCompileAclImplicitDocumentIsFrozen(t *testing.T) {
	if !bytes.Equal(AclImplicitPolicySource(), testAclPolicyFixture(t, "implicit_document.hujson")) {
		t.Fatal("acl_implicit.hujson is not §8.5's implicit document as testdata holds it")
	}
	rows := newAclCompileWorld("implicit").compile(t)
	if rows.GetHasDocument() {
		t.Fatal("the implicit document's rows say has_document")
	}
	golden, err := testAclVectorFiles.ReadFile("testdata/acl/vectors/implicit_rows.hex")
	if err != nil {
		t.Fatal(err)
	}
	if got := hex.EncodeToString(aclEncodeRows(t, rows)); got != strings.TrimSpace(string(golden)) {
		t.Fatalf("the implicit document compiles to other rows:\n%s", got)
	}
	// its rules take the fixed ids, grants first, then requests
	for i, rule := range rows.GetRules() {
		if !slices.ContainsFunc([]uint32{0, 1, 2, 3}, func(index uint32) bool { return bytes.Equal(rule.GetRuleId(), aclImplicitRuleId(index).Bytes()) }) {
			t.Errorf("rules[%d] takes no implicit grant's id", i)
		}
	}
	for i, request := range rows.GetRequests() {
		if !slices.ContainsFunc([]uint32{4, 5, 6, 7}, func(index uint32) bool { return bytes.Equal(request.GetRuleId(), aclImplicitRuleId(index).Bytes()) }) {
			t.Errorf("requests[%d] takes no implicit request's id", i)
		}
	}
}

// Without a document every sidecar keeps today's reach, tagged ones the implicit tagged rules, and the first rule's *
// reaches share/ as an application socket does (SOCK-M5-15).
func TestCompileAclImplicitDocumentEvaluates(t *testing.T) {
	world := newAclCompileWorld("implicit evaluates")
	owner := world.member("owner@acme.example", bridge.MemberRole_MEMBER_ROLE_OWNER)
	laptop := world.device("laptop", owner)
	phone := world.device("phone", owner)
	agent := world.agent("agent", owner, "worker")
	general := world.repo("notes", protocol.RepoKind_REPO_KIND_GENERAL, Id{})
	state := world.state(t)
	if decision := state.Reach(AclSidecarSubject(laptop), AclSidecarSubject(phone), aclTestNow); !decision.Allowed {
		t.Errorf("member reach: %s", decision.Reason)
	}
	if decision := state.MayDialSocket(AclSidecarSubject(laptop), world.tokenPath(t, "share/"+strings.Repeat("a", socketShareTokenByteCount)), aclTestNow); !decision.Allowed {
		t.Errorf("share/: %s", decision.Reason)
	}
	if decision := state.Reach(AclSidecarSubject(agent), AclSidecarSubject(laptop), aclTestNow); !decision.Allowed {
		t.Errorf("tagged dial to its sponsor's devices: %s", decision.Reason)
	}
	if access := state.EvsAccess(AclSidecarSubject(laptop), general, AclTokenAudienceEvs, aclTestNow); !access.Rights.Has(AclEvsAdmin) {
		t.Errorf("member rights on a general repo: %b", access.Rights)
	}
	if access := state.EvsAccess(AclSidecarSubject(agent), general, AclTokenAudienceEvs, aclTestNow); access.Rights != AclEvsDeposit {
		t.Errorf("tagged rights on a general repo: %b", access.Rights)
	}
	if decision := state.MayListen(AclSidecarSubject(laptop), AclSocketName{PublicName: "tls/443/blog"}, aclTestNow); decision.Allowed {
		t.Error("a standing tls/ listen without a document")
	}
}

func TestAclImplicitTagInventoryKeepsReservedNames(t *testing.T) {
	buildId := Id{0x22, 1}
	mailWorkerId := Id{0x11, 1}
	mailId := Id{0x41, 1}
	enclaveId := Id{0x52, 1}
	enclaveName := "enclave-" + hex.EncodeToString(enclaveId[:])
	incarnationId := EnclaveIdTagAtom(enclaveId)
	table := &protocol.ConfigAtomTable{Atoms: []*protocol.ConfigAtomName{
		{Name: "build", AtomId: buildId.Bytes()},
		{Name: "enclave", AtomId: EnclaveTagAtom().Bytes()},
		{Name: enclaveName, AtomId: incarnationId.Bytes()},
		{Name: aclMailIndexerTag, AtomId: mailId.Bytes()},
		{Name: "mail-worker", AtomId: mailWorkerId.Bytes()},
	}}
	raw := testConfigMarshal(t, table)
	namespaces := aclImplicitTagNamespaces{
		reservedTagNames: map[Id]string{incarnationId: enclaveName, mailId: aclMailIndexerTag},
	}
	inventory, err := aclReadImplicitTagInventory(Id{0x31}, true, raw, namespaces)
	if err != nil {
		t.Fatal(err)
	}
	if !proto.Equal(inventory.table, table) || !slices.Equal(inventory.admissionTagIds, []Id{mailWorkerId, buildId}) {
		t.Fatalf("reviewed table %v and ordinary IDs %v", inventory.table, inventory.admissionTagIds)
	}
}

func TestAclImplicitTagInventoryCommitment(t *testing.T) {
	networkId := Id{0x31}
	raw := testConfigMarshal(t, &protocol.ConfigAtomTable{Atoms: []*protocol.ConfigAtomName{
		{Name: "build", AtomId: Id{0x22, 1}.Bytes()},
	}})
	cases := []struct {
		present bool
		raw     []byte
		want    string
	}{
		{present: false, raw: nil, want: "02e9560b2e7219b98605d177afd7cef0246769b5fa5aa6c8f85c55ab4cad7028"},
		{present: true, raw: nil, want: "5cc6d6b2ac86d471986c15cc91df29cecb3a6cc09c99e380ecc862d703e5bbc8"},
		{present: true, raw: raw, want: "dbe199734e9cf694ff11cb6598846bdd3830c8e4a609a6107c6a7b4076059797"},
	}
	for _, test := range cases {
		inventory, err := aclReadImplicitTagInventory(networkId, test.present, test.raw, aclImplicitTagNamespaces{})
		if err != nil {
			t.Fatal(err)
		}
		if got := hex.EncodeToString(inventory.commitment[:]); got != test.want {
			t.Errorf("presence %t and %d bytes gave %s, want %s", test.present, len(test.raw), got, test.want)
		}
	}
	first, err := aclReadImplicitTagInventory(networkId, true, raw, aclImplicitTagNamespaces{})
	if err != nil {
		t.Fatal(err)
	}
	other, err := aclReadImplicitTagInventory(Id{0x32}, true, raw, aclImplicitTagNamespaces{})
	if err != nil {
		t.Fatal(err)
	}
	if first.commitment == other.commitment {
		t.Error("two network IDs gave the same reviewed commitment")
	}
}

func TestAclImplicitTagInventoryRefusesNoncanonicalBytes(t *testing.T) {
	build := &protocol.ConfigAtomName{Name: "build", AtomId: Id{0x22, 1}.Bytes()}
	worker := &protocol.ConfigAtomName{Name: "worker", AtomId: Id{0x11, 1}.Bytes()}
	table := func(atoms ...*protocol.ConfigAtomName) []byte {
		return testConfigMarshal(t, &protocol.ConfigAtomTable{Atoms: atoms})
	}
	good := table(build)
	legacy := testConfigMarshal(t, &protocol.AclRows{Atoms: []*protocol.AclAtom{{Atom: build.GetAtomId()}}})
	unknown := protowire.AppendVarint(protowire.AppendTag(nil, 4, protowire.VarintType), 1)
	nested := proto.Clone(build).(*protocol.ConfigAtomName)
	nested.ProtoReflect().SetUnknown(unknown)
	repeatedName := protowire.AppendString(protowire.AppendTag(testConfigMarshal(t, build), 1, protowire.BytesType), "build")
	repeatedAtomId := protowire.AppendBytes(protowire.AppendTag(testConfigMarshal(t, build), 2, protowire.BytesType), build.GetAtomId())
	asEntry := func(row []byte) []byte {
		return protowire.AppendBytes(protowire.AppendTag(nil, 1, protowire.BytesType), row)
	}
	cases := []struct {
		name string
		raw  []byte
	}{
		{name: "bad wire bytes", raw: []byte{0x0a, 0xff}},
		{name: "legacy projection", raw: legacy},
		{name: "mixed table and legacy projection", raw: append(bytes.Clone(good), legacy...)},
		{name: "unknown table field", raw: append(bytes.Clone(good), unknown...)},
		{name: "unknown nested field", raw: table(nested)},
		{name: "repeated singular name", raw: asEntry(repeatedName)},
		{name: "repeated singular atom id", raw: asEntry(repeatedAtomId)},
		{name: "descending names", raw: table(worker, build)},
		{name: "repeated name", raw: table(build, &protocol.ConfigAtomName{Name: "build", AtomId: worker.GetAtomId()})},
	}
	for _, test := range cases {
		if _, err := aclReadImplicitTagInventory(Id{0x31}, true, test.raw, aclImplicitTagNamespaces{}); !errors.Is(err, ErrAclCompile) {
			t.Errorf("%s gave %v", test.name, err)
		}
	}
	if _, err := aclReadImplicitTagInventory(Id{0x31}, false, good, aclImplicitTagNamespaces{}); !errors.Is(err, ErrAclCompile) {
		t.Errorf("bytes for an absent tags file gave %v", err)
	}
}

func TestAclImplicitTagInventoryRefusesAliases(t *testing.T) {
	buildId := Id{0x22, 1}
	build := &protocol.ConfigAtomName{Name: "build", AtomId: buildId.Bytes()}
	mail := &protocol.ConfigAtomName{Name: aclMailIndexerTag, AtomId: buildId.Bytes()}
	foreign := map[Id]struct{}{buildId: {}}
	ownMail := map[Id]string{buildId: aclMailIndexerTag}
	cases := []struct {
		name       string
		atoms      []*protocol.ConfigAtomName
		namespaces aclImplicitTagNamespaces
	}{
		{name: "invalid tag name", atoms: []*protocol.ConfigAtomName{{Name: "invalid tag", AtomId: buildId.Bytes()}}},
		{name: "short atom id", atoms: []*protocol.ConfigAtomName{{Name: "build", AtomId: []byte{1}}}},
		{name: "fixed autogroup", atoms: []*protocol.ConfigAtomName{{Name: "build", AtomId: AclAutogroupAtom(protocol.AclAutogroup_ACL_AUTOGROUP_ADMIN).Bytes()}}},
		{name: "fixed network wildcard", atoms: []*protocol.ConfigAtomName{{Name: "build", AtomId: aclNetworkWildcardAtom().Bytes()}}},
		{name: "reserved enclave atom", atoms: []*protocol.ConfigAtomName{{Name: "build", AtomId: EnclaveTagAtom().Bytes()}}},
		{name: "ordinary name shares mail atom", atoms: []*protocol.ConfigAtomName{build, mail}},
		{name: "verified occupied atom", atoms: []*protocol.ConfigAtomName{build}, namespaces: aclImplicitTagNamespaces{foreignIds: foreign}},
		{name: "mail aliases network wildcard", atoms: []*protocol.ConfigAtomName{{Name: aclMailIndexerTag, AtomId: aclNetworkWildcardAtom().Bytes()}}},
		{name: "mail aliases enclave base atom", atoms: []*protocol.ConfigAtomName{{Name: aclMailIndexerTag, AtomId: EnclaveTagAtom().Bytes()}}},
		{
			name:       "existing mail aliases a verified group",
			atoms:      []*protocol.ConfigAtomName{mail},
			namespaces: aclImplicitTagNamespaces{foreignIds: foreign, reservedTagNames: ownMail},
		},
		{
			name:       "another reserved name aliases mail",
			atoms:      []*protocol.ConfigAtomName{{Name: "enclave-other", AtomId: buildId.Bytes()}},
			namespaces: aclImplicitTagNamespaces{reservedTagNames: ownMail},
		},
		{
			name:       "ordinary name aliases existing mail outside the table",
			atoms:      []*protocol.ConfigAtomName{build},
			namespaces: aclImplicitTagNamespaces{reservedTagNames: ownMail},
		},
	}
	for _, test := range cases {
		raw := testConfigMarshal(t, &protocol.ConfigAtomTable{Atoms: test.atoms})
		if _, err := aclReadImplicitTagInventory(Id{0x31}, true, raw, test.namespaces); !errors.Is(err, ErrAclCompile) {
			t.Errorf("%s gave %v", test.name, err)
		}
	}
}

func TestAclImplicitTagInventoryOrdinaryLimit(t *testing.T) {
	ordinaryTagCount := DefaultAclImplicitTagSettings().AdmissionTagMaxCount
	if ordinaryTagCount != 4096 {
		t.Fatalf("the format's ordinary bound is %d, not 4,096", ordinaryTagCount)
	}
	table := &protocol.ConfigAtomTable{Atoms: []*protocol.ConfigAtomName{
		{Name: aclMailIndexerTag, AtomId: Id{0x41, 1}.Bytes()},
	}}
	for i := range ordinaryTagCount {
		id := Id{0x22, byte(i >> 8), byte(i)}
		tag := &protocol.ConfigAtomName{Name: fmt.Sprintf("tag-%04d", i), AtomId: id.Bytes()}
		table.Atoms = append(table.Atoms, tag)
	}
	raw := testConfigMarshal(t, table)
	inventory, err := aclReadImplicitTagInventory(Id{0x31}, true, raw, aclImplicitTagNamespaces{})
	if err != nil {
		t.Fatal(err)
	}
	if got := len(inventory.admissionTagIds); got != ordinaryTagCount {
		t.Fatalf("an inventory with a reserved name gave %d ordinary IDs, want %d", got, ordinaryTagCount)
	}
	table.Atoms = append(table.Atoms, &protocol.ConfigAtomName{Name: "tag-extra", AtomId: Id{0x52, 1}.Bytes()})
	raw = testConfigMarshal(t, table)
	if _, err := aclReadImplicitTagInventory(Id{0x31}, true, raw, aclImplicitTagNamespaces{}); !errors.Is(err, ErrAclCompile) {
		t.Errorf("an ordinary inventory past the limit gave %v", err)
	}
}

// §8.5's worked example, compiled: its atoms, rules and request, read back through AclState.
func TestCompileAclWorkedExample(t *testing.T) {
	example := newAclWorkedExample(t)
	world := example.world
	rows := world.compile(t)
	if !rows.GetHasDocument() || len(rows.GetRules()) != 6 || len(rows.GetRequests()) != 1 {
		t.Fatalf("%d rules, %d requests", len(rows.GetRules()), len(rows.GetRequests()))
	}
	atoms := map[Id]*protocol.AclAtom{}
	for _, atom := range rows.GetAtoms() {
		atoms[Id(atom.GetAtom())] = atom
	}
	eng := atoms[world.group("eng")]
	if eng == nil || len(eng.GetMemberIds()) != 2 {
		t.Fatalf("group:eng: %v", eng)
	}
	sidecarTag := atoms[world.tag("sidecar")]
	if sidecarTag == nil || len(sidecarTag.GetMemberIds()) != 0 || len(sidecarTag.GetTagOwnerMemberIds()) != 2 ||
		!slices.ContainsFunc(sidecarTag.GetSidecarIds(), func(id []byte) bool { return Id(id) == example.sidecarAgent }) {
		t.Fatalf("tag:sidecar: %v", sidecarTag)
	}
	if db := atoms[world.tag("db")]; db == nil || len(db.GetTagOwnerMemberIds()) != 1 || Id(db.GetTagOwnerMemberIds()[0]) != example.owner {
		t.Fatalf("tag:db's owners: %v", db)
	}
	// tag:audit, which no rule names once the example's audit block is left out, has its atom all the same (QD-901)
	if audit := atoms[world.tag("audit")]; audit == nil || len(audit.GetTagOwnerMemberIds()) != 1 || Id(audit.GetTagOwnerMemberIds()[0]) != example.owner {
		t.Fatalf("tag:audit's owners: %v", audit)
	}
	partner := atoms[AclDerivedAtom(AclDerivedAtomNetwork, example.partnerY.Bytes())]
	if partner == nil || len(partner.GetNetworkIds()) != 1 {
		t.Fatalf("network:partner-y: %v", partner)
	}
	request := rows.GetRequests()[0]
	wantEvidence := []uint32{uint32(protocol.ApprovalChannel_APPROVAL_CHANNEL_DEVICE), uint32(protocol.ApprovalChannel_APPROVAL_CHANNEL_PRESENCE)}
	if request.GetMaxExpirySeconds() != 24*60*60 || request.GetDefaultExpirySeconds() != 60*60 || request.GetApprovers() != 1 ||
		!slices.Equal(request.GetEvidence(), wantEvidence) ||
		!bytes.Equal(request.GetApproverAtoms()[0], AclAutogroupAtom(protocol.AclAutogroup_ACL_AUTOGROUP_SPONSOR).Bytes()) {
		t.Fatalf("the request: %v", request)
	}
	if len(request.GetTargets()) != 2 || request.GetTargets()[0].GetPublicName() == "" || request.GetTargets()[1].GetPublicName() == "" {
		t.Fatalf("the request's targets: %v", request.GetTargets())
	}
	for _, rule := range rows.GetRules() {
		if Id(rule.GetRuleId()) == world.documentRuleId(t, "grant", 4) && (!rule.GetPortsLimited() || rule.GetExpires() == 0) {
			t.Errorf("the share's rule: %v", rule)
		}
	}

	state := world.state(t)
	dbToken := world.tokenPath(t, example.dbSocketName)
	cases := []struct {
		name     string
		decision AclDecision
		allowed  bool
	}{
		{name: "dana dials sock:db", decision: state.MayDialSocket(AclSidecarSubject(example.danaLaptop), dbToken, aclTestNow), allowed: true},
		{name: "the owner dials sock:db", decision: state.MayDialSocket(AclSidecarSubject(example.ownerDevice), dbToken, aclTestNow), allowed: false},
		{name: "tag:db listens on sock:db", decision: state.MayListen(AclSidecarSubject(example.dbAgent), AclSocketName{NameToken: dbToken}, aclTestNow), allowed: true},
		{name: "dana reaches the db listener", decision: state.Reach(AclSidecarSubject(example.danaLaptop), AclSidecarSubject(example.dbAgent), aclTestNow), allowed: true},
		// grant 1 names autogroup:member beside autogroup:untagged, which D-ACL-20 narrowed to app devices, so a member's
		// own sidecars reach each other (owner decision 344), and autogroup:self keeps another member's out
		{name: "dana's laptop reaches her phone", decision: state.Reach(AclSidecarSubject(example.danaLaptop), AclSidecarSubject(example.danaPhone), aclTestNow), allowed: true},
		{name: "amir's laptop reaches dana's phone", decision: state.Reach(AclSidecarSubject(example.amirLaptop), AclSidecarSubject(example.danaPhone), aclTestNow), allowed: false},
		{name: "partner-y dials tag:api", decision: state.Reach(AclRemoteSubject(example.partnerY), AclSidecarSubject(example.dbAgent), aclTestNow), allowed: false},
		{name: "the sidecar agent reaches its sponsor", decision: state.Reach(AclSidecarSubject(example.sidecarAgent), AclSidecarSubject(example.danaPhone), aclTestNow), allowed: true},
	}
	for _, c := range cases {
		if c.decision.Allowed != c.allowed {
			t.Errorf("%s: allowed %t (%s)", c.name, c.decision.Allowed, c.decision.Reason)
		}
	}
	if access := state.EvsAccess(AclSidecarSubject(example.sidecarAgent), example.repoX, AclTokenAudienceEvs, aclTestNow); !access.Rights.Has(AclEvsWrite) {
		t.Errorf("tag:sidecar's write on repo-x: %b", access.Rights)
	}
	if access := state.EvsAccess(AclSidecarSubject(example.danaLaptop), example.secretsRepo, AclTokenAudienceEvs, aclTestNow); access.Allowed {
		t.Errorf("dana reads secrets: %b", access.Rights)
	}
}

// Every tag tagOwners declares and every group the groups block defines compiles to its atom, named by a rule or not
// (§8.8's Atoms, owner decision 353, QD-901): the row a rule naming it would give, its owners for CanApplyTag and the
// sidecars carrying it, so a tag with no rule of its own is applied by its owners and no one else, and its sidecars hold
// what autogroup:tagged gives them and nothing of the tag's own.
func TestCompileAclWritesAnAtomForEveryDeclaredTagAndGroup(t *testing.T) {
	type declaredWorld struct {
		world                                         *aclCompileWorld
		owner, dana, ownerLaptop, danaLaptop, ciAgent Id
		notes                                         Id
	}
	build := func(extraGrants string) *declaredWorld {
		world := newAclCompileWorld("declared atoms")
		declared := &declaredWorld{world: world}
		declared.owner = world.member("owner@acme.example", bridge.MemberRole_MEMBER_ROLE_OWNER)
		declared.dana = world.member("dana@acme.example", bridge.MemberRole_MEMBER_ROLE_MEMBER)
		declared.ownerLaptop = world.device("owner laptop", declared.owner)
		declared.danaLaptop = world.device("dana laptop", declared.dana)
		declared.ciAgent = world.agent("ci agent", declared.owner, "ci")
		declared.notes = world.repo("notes", protocol.RepoKind_REPO_KIND_GENERAL, Id{})
		world.tag("build")
		world.group("ops")
		world.setPolicy(t, `{
  "groups":    { "group:ops": ["dana@acme.example"] },
  "tagOwners": { "tag:ci": ["autogroup:admin"], "tag:build": ["group:ops"] },
  "grants": [
    { "src": ["autogroup:member"], "dst": ["autogroup:self"], "allow": ["dial"] },
    { "src": ["autogroup:tagged"], "dst": ["evs:notes"], "allow": ["read"] },`+extraGrants+`
  ],
}`)
		return declared
	}
	atomsOf := func(rows *protocol.AclRows) map[Id]*protocol.AclAtom {
		atoms := map[Id]*protocol.AclAtom{}
		for _, atom := range rows.GetAtoms() {
			atoms[Id(atom.GetAtom())] = atom
		}
		return atoms
	}

	unnamed := build("")
	world := unnamed.world
	atoms := atomsOf(world.compile(t))
	ci, buildTag, ops := atoms[world.tag("ci")], atoms[world.tag("build")], atoms[world.group("ops")]
	if ci == nil || len(ci.GetMemberIds()) != 0 || !slices.EqualFunc(ci.GetTagOwnerMemberIds(), [][]byte{unnamed.owner.Bytes()}, bytes.Equal) ||
		!slices.EqualFunc(ci.GetSidecarIds(), [][]byte{unnamed.ciAgent.Bytes()}, bytes.Equal) {
		t.Fatalf("tag:ci, which no rule names: %v", ci)
	}
	if buildTag == nil || !slices.EqualFunc(buildTag.GetTagOwnerMemberIds(), [][]byte{unnamed.dana.Bytes()}, bytes.Equal) || len(buildTag.GetSidecarIds()) != 0 {
		t.Fatalf("tag:build, which no rule names: %v", buildTag)
	}
	if ops == nil || !slices.EqualFunc(ops.GetMemberIds(), [][]byte{unnamed.dana.Bytes()}, bytes.Equal) {
		t.Fatalf("group:ops, which no rule names: %v", ops)
	}

	// a rule naming them gives each the same row
	named := build(`
    { "src": ["group:ops"], "dst": ["tag:ci", "tag:build"], "allow": ["dial"] },`)
	namedAtoms := atomsOf(named.world.compile(t))
	for name, atomId := range map[string]Id{"tag:ci": world.tag("ci"), "tag:build": world.tag("build"), "group:ops": world.group("ops")} {
		if !proto.Equal(atoms[atomId], namedAtoms[atomId]) {
			t.Errorf("%s with no rule %v, named by a rule %v", name, atoms[atomId], namedAtoms[atomId])
		}
	}

	state := world.state(t)
	for _, c := range []struct {
		name     string
		signerId Id
		tagId    Id
		applies  bool
	}{
		{name: "the Owner's laptop applies tag:ci, autogroup:admin's", signerId: unnamed.ownerLaptop, tagId: world.tag("ci"), applies: true},
		{name: "dana's laptop applies tag:build, group:ops's", signerId: unnamed.danaLaptop, tagId: world.tag("build"), applies: true},
		{name: "dana's laptop applies tag:ci", signerId: unnamed.danaLaptop, tagId: world.tag("ci"), applies: false},
		{name: "the Owner's laptop applies tag:build", signerId: unnamed.ownerLaptop, tagId: world.tag("build"), applies: false},
		{name: "the tagged agent applies its own tag", signerId: unnamed.ciAgent, tagId: world.tag("ci"), applies: false},
	} {
		if got := state.CanApplyTag(c.signerId, c.tagId); got != c.applies {
			t.Errorf("%s: %t", c.name, got)
		}
	}
	if access := state.EvsAccess(AclSidecarSubject(unnamed.ciAgent), unnamed.notes, AclTokenAudienceEvs, aclTestNow); access.Rights != AclEvsRead {
		t.Errorf("the tagged agent's rights on notes, autogroup:tagged's read alone: %04b", access.Rights)
	}
	if decision := state.Reach(AclSidecarSubject(unnamed.ciAgent), AclSidecarSubject(unnamed.ownerLaptop), aclTestNow); decision.Allowed {
		t.Error("the tagged agent reaches its sponsor's laptop by a rule its tag does not have")
	}
}

// The rows are the log's at the base's fold, below which a save may leave a member who joined since: the document's
// users, groups and tag owners name that member all the same, as resolve does, so the member's devices hold what the
// document gives them once the state holds the member, and not before. An autogroup's people are the fold's.
func TestCompileAclNamesAMemberPastTheFold(t *testing.T) {
	world := newAclCompileWorld("a member past the fold")
	owner := world.member("owner@acme.example", bridge.MemberRole_MEMBER_ROLE_OWNER)
	ownerLaptop := world.device("owner laptop", owner)
	atFold, sidecarsAtFold := world.members, world.sidecars
	dana, amir := world.member("dana@acme.example", bridge.MemberRole_MEMBER_ROLE_MEMBER), world.member("amir@acme.example", bridge.MemberRole_MEMBER_ROLE_MEMBER)
	danaLaptop, amirLaptop := world.device("dana laptop", dana), world.device("amir laptop", amir)
	world.tag("build")
	world.tag("web")
	world.group("ops")
	world.setPolicy(t, `{
  "groups": { "group:ops": ["dana@acme.example"] },
  "tagOwners": { "tag:build": ["group:ops", "user:amir@acme.example"], "tag:web": ["autogroup:member"] },
  "grants": [
    { "src": ["group:ops"], "dst": ["user:amir@acme.example"], "allow": ["dial"] },
    { "src": ["user:amir@acme.example"], "dst": ["user:owner@acme.example"], "allow": ["dial"] },
  ],
}`)
	members, sidecars := world.members, world.sidecars
	world.members, world.sidecars = atFold, sidecarsAtFold
	rows, before := world.compile(t), world.view()
	world.members, world.sidecars = members, sidecars
	atoms := map[Id]*protocol.AclAtom{}
	for _, row := range rows.Atoms {
		atoms[Id(row.Atom)] = row
	}
	for name, want := range map[string]*protocol.AclAtom{
		"group:ops": {Atom: world.group("ops").Bytes(), MemberIds: [][]byte{dana.Bytes()}},
		"amir":      {Atom: AclDerivedAtom(AclDerivedAtomMember, amir.Bytes()).Bytes(), MemberIds: [][]byte{amir.Bytes()}},
		"tag:build": {Atom: world.tag("build").Bytes(), TagOwnerMemberIds: aclSortBytesList([][]byte{dana.Bytes(), amir.Bytes()})},
		"tag:web":   {Atom: world.tag("web").Bytes(), TagOwnerMemberIds: [][]byte{owner.Bytes()}},
	} {
		if !proto.Equal(atoms[Id(want.Atom)], want) {
			t.Errorf("%s compiles to %v, want %v", name, atoms[Id(want.Atom)], want)
		}
	}
	for _, c := range []struct {
		name  string
		view  *aclTestView
		holds bool
	}{
		{name: "before they joined", view: before},
		{name: "once they joined", view: world.view(), holds: true},
	} {
		state, err := NewAclState(rows, c.view)
		if err != nil {
			t.Fatal(err)
		}
		for name, got := range map[string]bool{
			"dana's laptop reaches amir's":      state.Reach(AclSidecarSubject(danaLaptop), AclSidecarSubject(amirLaptop), aclTestNow).Allowed,
			"amir's laptop reaches the owner's": state.Reach(AclSidecarSubject(amirLaptop), AclSidecarSubject(ownerLaptop), aclTestNow).Allowed,
			"dana's laptop applies tag:build":   state.CanApplyTag(danaLaptop, world.tag("build")),
			"amir's laptop applies tag:build":   state.CanApplyTag(amirLaptop, world.tag("build")),
		} {
			if got != c.holds {
				t.Errorf("%s, %s: %t", c.name, name, got)
			}
		}
		if state.Reach(AclSidecarSubject(amirLaptop), AclSidecarSubject(danaLaptop), aclTestNow).Allowed {
			t.Errorf("%s: amir's laptop reaches dana's by no rule", c.name)
		}
	}
}

// No name a member chose reaches the rows a server stores (R-ACL-12, owner decision 72): a canary in every name field
// of a document, its tables and its labels is absent from the encoded rows. tls/ names and dns hosts are in clear by
// design (§8.4), so none carries one.
func TestCompileAclRowsHoldNoNames(t *testing.T) {
	world := newAclCompileWorld("canaries")
	owner := world.member("canary-email@acme.example", bridge.MemberRole_MEMBER_ROLE_OWNER)
	world.device("canary device", owner)
	world.agent("canary agent", owner, "canary-tag")
	world.group("canary-group")
	world.repo("canary-label", protocol.RepoKind_REPO_KIND_GENERAL, Id{})
	world.network("canary-network")
	world.setPolicy(t, `{
  "groups": { "group:canary-group": ["canary-email@acme.example"] },
  "tagOwners": { "tag:canary-tag": ["group:canary-group"] },
  "hosts": { "canary-host": "192.0.2.0/24" },
  "grants": [
    { "id": "canary-rule-id", "note": "canary-note", "src": ["group:canary-group"], "dst": ["sock:canary-socket"], "allow": ["dial"] },
    { "src": ["tag:canary-tag"], "dst": ["evs:canary-label", "mail:canary-alias"], "allow": ["read", "send"] },
    { "src": ["network:canary-network"], "dst": ["ip:canary-host"], "via": ["tag:canary-tag"], "allow": ["route"] },
  ],
}`)
	encoded := aclEncodeRows(t, world.compile(t))
	for _, canary := range []string{"canary-email", "acme.example", "canary-tag", "canary-group", "canary-label", "canary-network",
		"canary-rule-id", "canary-note", "canary-socket", "canary-alias", "canary-host", "192.0.2"} {
		if bytes.Contains(encoded, []byte(canary)) {
			t.Errorf("the rows hold %q", canary)
		}
	}
	if bytes.Contains(encoded, []byte{192, 0, 2}) {
		t.Error("the rows hold the host's prefix")
	}
}

// With no document the directory's readers are the kind default's, every admitted sidecar of the team, which M6 code
// computes alike (D-ACL-24, D-PHASE-9); writers are the ones not read_only.
func TestCompileAclDirectoryReadersFromTheKindDefault(t *testing.T) {
	world := newAclCompileWorld("directory")
	owner := world.member("owner@acme.example", bridge.MemberRole_MEMBER_ROLE_OWNER)
	member := world.member("member@acme.example", bridge.MemberRole_MEMBER_ROLE_MEMBER)
	laptop := world.device("laptop", owner)
	phone := world.device("phone", member)
	burner := world.device("burner", member)
	world.ephemeral[burner] = true
	agent := world.agent("agent", member, "worker")
	viewer := world.device("viewer", member)
	world.sidecars[len(world.sidecars)-1].Capabilities = uint32(bridge.SidecarCapability_SIDECAR_CAPABILITY_READ_ONLY)
	directory := world.repo("directory", protocol.RepoKind_REPO_KIND_DIRECTORY, Id{})
	state := world.state(t)
	all := []Id{laptop, phone, burner, agent, viewer}
	slices.SortFunc(all, Id.Cmp)
	if readers := state.RepoReaders(directory, aclTestNow); !slices.Equal(readers, all) {
		t.Errorf("readers %v, want %v", readers, all)
	}
	writers := slices.DeleteFunc(slices.Clone(all), func(id Id) bool { return id == viewer })
	if got := state.RepoWriters(directory, aclTestNow); !slices.Equal(got, writers) {
		t.Errorf("writers %v, want %v", got, writers)
	}
}

// What the head does not hold refuses, at the writer and every reader alike, so no base compiles from a guess.
func TestCompileAclRefusesWhatTheHeadDoesNotHold(t *testing.T) {
	cases := []struct {
		name   string
		policy string
		edit   func(world *aclCompileWorld)
	}{
		{name: "a tag with no row", policy: `{"grants": [{"src": ["tag:missing"], "dst": ["*"], "allow": ["dial"]}]}`},
		{name: "a group with no row", policy: `{"grants": [{"src": ["group:missing"], "dst": ["*"], "allow": ["dial"]}]}`},
		// a declared tag or a defined group has its atom whether or not a rule names it (QD-901), so it needs its row
		{name: "a declared tag with no row", policy: `{"tagOwners": {"tag:missing": ["autogroup:admin"]}}`},
		{name: "a defined group with no row", policy: `{"groups": {"group:missing": []}}`},
		{name: "a defined group's email with no row", policy: `{"groups": {"group:eng": ["nobody@acme.example"]}}`, edit: func(world *aclCompileWorld) {
			world.group("eng")
		}},
		{name: "an email with no row", policy: `{"grants": [{"src": ["user:nobody@acme.example"], "dst": ["*"], "allow": ["dial"]}]}`},
		{name: "a network with no row", policy: `{"grants": [{"src": ["network:nowhere"], "dst": ["*"], "allow": ["dial"]}]}`},
		{name: "a client with no row", policy: `{"grants": [{"src": ["*"], "dst": ["client:01234567-89ab-cdef-0123-456789abcdef"], "allow": ["dial"]}]}`},
		{name: "a label with no row", policy: `{"grants": [{"src": ["autogroup:member"], "dst": ["evs:nowhere"], "allow": ["read"]}]}`},
		{name: "a ur/ socket", policy: `{"grants": [{"src": ["autogroup:member"], "dst": ["sock:ur/dns"], "allow": ["dial"]}]}`},
		{name: "a reserved socket", policy: `{"grants": [{"src": ["autogroup:member"], "dst": ["sock:sys/x"], "allow": ["dial"]}]}`},
		{name: "an application socket with no K_sock", policy: `{"grants": [{"src": ["autogroup:member"], "dst": ["sock:db"], "allow": ["dial"]}]}`, edit: func(world *aclCompileWorld) {
			world.socketKey = nil
		}},
		{name: "a rule with no rules row", policy: `{"grants": [{"src": ["autogroup:member"], "dst": ["*"], "allow": ["dial"]}]}`, edit: func(world *aclCompileWorld) {
			world.rules.Rules = nil
		}},
		{name: "an AuditOptIn record that does not parse", policy: `{"tagOwners": {"tag:audit": ["autogroup:admin"]}, "audit": {"reader": "tag:audit", "repos": ["kind:vault"]}}`,
			edit: func(world *aclCompileWorld) {
				world.statements.Audit = &protocol.AclAudit{AuditOptIn: []byte{0xff}}
			}},
		{name: "a policy that does not parse", policy: `{"grants": [{"src": ["autogroup:member"]}]}`},
	}
	for _, c := range cases {
		world := newAclCompileWorld("refusals")
		world.tag("audit")
		world.member("owner@acme.example", bridge.MemberRole_MEMBER_ROLE_OWNER)
		world.policy = []byte(c.policy)
		if policy, err := ParseAclPolicy(world.policy); err == nil {
			keys, _ := AclPolicyRuleKeys(policy)
			for _, key := range keys {
				world.rules.Rules = append(world.rules.Rules, &protocol.ConfigRuleId{CanonicalSha256: bytes.Clone(key.CanonicalSha256[:]), RuleId: world.id("rule").Bytes()})
			}
		}
		if c.edit != nil {
			c.edit(world)
		}
		if _, err := CompileAcl(world.input()); !errors.Is(err, ErrAclCompile) {
			t.Errorf("%s: %v", c.name, err)
		}
	}
}

// During a K_sock rotation's overlap each sock: target compiles a second time under the previous key, so listeners on
// either path pass (plan-SOCK-ksock-rotation); a glob's token prefix does too.
func TestCompileAclSocketTargetsDuringARotation(t *testing.T) {
	world := newAclCompileWorld("rotation")
	owner := world.member("owner@acme.example", bridge.MemberRole_MEMBER_ROLE_OWNER)
	world.device("laptop", owner)
	world.setPolicy(t, `{"grants": [{"src": ["autogroup:member"], "dst": ["sock:db", "sock:app/*"], "allow": ["dial"]}]}`)
	current := world.compile(t)
	if targets := current.GetRules()[0].GetTargets(); len(targets) != 2 {
		t.Fatalf("%d targets with one key", len(targets))
	}
	previousKey := world.socketKey.CurrentKey
	world.socketKey = &protocol.SocketKeyFile{CurrentKey: world.key("k_sock next"), PreviousKey: previousKey, RotatedAtMs: world.headTimeMs}
	rotating := world.compile(t)
	targets := rotating.GetRules()[0].GetTargets()
	if len(targets) != 4 {
		t.Fatalf("%d targets during the overlap", len(targets))
	}
	oldKeys, _ := NewSocketKeys(world.networkId, previousKey)
	oldPath, _ := oldKeys.TokenPath("db")
	oldPrefix, _ := oldKeys.TokenPrefix("app")
	newKeys, _ := NewSocketKeys(world.networkId, world.socketKey.CurrentKey)
	newPath, _ := newKeys.TokenPath("db")
	for _, want := range []*protocol.AclTarget{
		{SocketTokens: [][]byte{oldPath}}, {SocketTokens: [][]byte{newPath}}, {SocketTokens: [][]byte{oldPrefix}, SocketPrefix: true},
	} {
		if !slices.ContainsFunc(targets, func(target *protocol.AclTarget) bool { return proto.Equal(target, want) }) {
			t.Errorf("no target %v", want)
		}
	}
}

// The log's activated grants ride the rows while their requests rule stands and they have not expired; a head that
// deletes the rule ends them at that base for every reader (FS-14), and a spent grant id leaves once its retention is
// below the head's newest record time (plan-ACL-folded-grant-state #2, #3).
func TestCompileAclCarriesTheLogsGrants(t *testing.T) {
	world := newAclCompileWorld("grants")
	owner := world.member("owner@acme.example", bridge.MemberRole_MEMBER_ROLE_OWNER)
	laptop := world.device("laptop", owner)
	agent := world.agent("agent", owner, "worker")
	agentAtom := AclDerivedAtom(AclDerivedAtomSidecar, agent.Bytes())
	taggedRequest := aclImplicitRuleId(5)
	grant := func(label string, sourceRuleId Id, expires int64) *protocol.AclRule {
		return &protocol.AclRule{
			RuleId:       world.key(label),
			SrcAtoms:     [][]byte{agentAtom.Bytes()},
			Targets:      []*protocol.AclTarget{{SidecarId: laptop.Bytes()}},
			Actions:      []uint32{uint32(protocol.AclAction_ACL_ACTION_DIAL)},
			Expires:      expires,
			SourceRuleId: sourceRuleId.Bytes(),
		}
	}
	world.statements.Atoms = []*protocol.AclAtom{{Atom: agentAtom.Bytes(), SidecarIds: [][]byte{agent.Bytes()}}}
	world.statements.Rules = []*protocol.AclRule{
		grant("live", taggedRequest, world.headTimeMs+60_000),
		grant("orphaned", world.id("a deleted rule"), world.headTimeMs+60_000),
		grant("expired", taggedRequest, world.headTimeMs),
		// a previous base's own compile, which this one replaces
		{RuleId: aclImplicitRuleId(0).Bytes(), Actions: []uint32{uint32(protocol.AclAction_ACL_ACTION_ADMIN)}},
	}
	world.statements.SpentGrants = []*protocol.AclSpentGrant{
		{GrantId: world.key("kept for life"), RetainUntilMs: 0},
		{GrantId: world.key("kept"), RetainUntilMs: world.headTimeMs},
		{GrantId: world.key("dropped"), RetainUntilMs: world.headTimeMs - 1},
	}
	rows := world.compile(t)
	activated := slices.DeleteFunc(slices.Clone(rows.GetRules()), func(rule *protocol.AclRule) bool { return len(rule.GetSourceRuleId()) == 0 })
	if len(activated) != 1 || !bytes.Equal(activated[0].GetRuleId(), world.key("live")) {
		t.Fatalf("activated grants %v", activated)
	}
	if !slices.ContainsFunc(rows.GetAtoms(), func(atom *protocol.AclAtom) bool { return bytes.Equal(atom.GetAtom(), agentAtom.Bytes()) }) {
		t.Error("the grant's subject atom did not ride")
	}
	if len(rows.GetSpentGrants()) != 2 {
		t.Errorf("spent grants %v", rows.GetSpentGrants())
	}
	for _, rule := range rows.GetRules() {
		if bytes.Equal(rule.GetRuleId(), aclImplicitRuleId(0).Bytes()) && slices.Equal(rule.GetActions(), []uint32{uint32(protocol.AclAction_ACL_ACTION_ADMIN)}) {
			t.Error("a previous base's rule rode")
		}
	}
	state := world.state(t)
	if decision := state.Reach(AclSidecarSubject(agent), AclSidecarSubject(laptop), aclTestNow); !decision.Allowed {
		t.Errorf("the live grant: %s", decision.Reason)
	}
}

// The log's folded access logs ride the rows whole: a RepoDelete's entry time (QD-743) and signer (QD-798), and a
// removed admin's row with its removal's position beside the standing ones, which the base compile's retention rule
// drops (aclRowsKeptAt), never CompileAcl; and the bytes stay equal for equal input.
func TestCompileAclCarriesTheAccessLogsTimesAndRemovals(t *testing.T) {
	world := newAclCompileWorld("access log")
	owner := world.member("owner@acme.example", bridge.MemberRole_MEMBER_ROLE_OWNER)
	laptop := world.device("laptop", owner)
	phone := world.device("phone", owner)
	repoId := world.id("deleted repo")
	world.statements.Repos = []*protocol.AclRepo{{
		RepoId: repoId.Bytes(), Kind: protocol.RepoKind_REPO_KIND_GENERAL,
		Admins: []*protocol.AclRepoAdminRow{
			{SidecarId: laptop.Bytes(), Signer: laptop.Bytes(), At: 3},
			{SidecarId: phone.Bytes(), Signer: laptop.Bytes(), At: 4, RemovedAt: 6},
		},
		Deletion: &protocol.AclRepoDeletionRow{
			DeletionId: world.id("deletion").Bytes(), DeletedAt: 7, DeletedTimeMs: world.headTimeMs - 1000, Signer: laptop.Bytes(),
		},
	}}
	given := proto.Clone(world.statements).(*protocol.AclRows)
	rows := world.compile(t)
	if !proto.Equal(world.statements, given) {
		t.Error("the compile changed its input")
	}
	if len(rows.GetRepos()) != 1 || !proto.Equal(rows.GetRepos()[0], given.GetRepos()[0]) {
		t.Fatalf("the repo rode as %v", rows.GetRepos())
	}
	again := world.compile(t)
	if !bytes.Equal(aclEncodeRows(t, rows), aclEncodeRows(t, again)) {
		t.Error("equal input compiled to other bytes")
	}
	state := world.state(t)
	if !state.RepoAdminAt(repoId, phone, 5) || state.RepoAdminAt(repoId, phone, 6) {
		t.Error("the compiled rows do not tell the removed admin's span")
	}
}

// CompileAclLocal keeps what rows drop on purpose: ports, prefixes, exact socket globs, aliases, a rule's own naming of
// harness, and names for previews.
func TestCompileAclLocalKeepsWhatRowsDrop(t *testing.T) {
	world := newAclCompileWorld("local")
	owner := world.member("owner@acme.example", bridge.MemberRole_MEMBER_ROLE_OWNER)
	world.device("laptop", owner)
	world.agent("router", owner, "router")
	world.setPolicy(t, `{
  "hosts": { "lan": "192.0.2.0/24" },
  "grants": [
    { "id": "lan route", "src": ["autogroup:member"], "dst": ["ip:lan"], "via": ["tag:router"], "allow": ["route"], "ip": ["tcp:22", "udp:53"] },
    { "src": ["autogroup:member"], "dst": ["sock:app/db*", "mail:ops-*"], "allow": ["dial", "send"] },
  ],
  "requests": [
    { "src": ["tag:router"], "dst": ["sock:tls/443/*"], "allow": ["listen"], "evidence": ["harness"] },
  ],
}`)
	local, err := CompileAclLocal(world.input())
	if err != nil {
		t.Fatal(err)
	}
	route := local.Rule(world.documentRuleId(t, "grant", 0).Bytes())
	if route == nil || route.DocumentId != "lan route" || len(route.Cidrs) != 1 || route.Cidrs[0].String() != "192.0.2.0/24" ||
		len(route.Ports) != 2 || route.Ports[0] != (AclPortRange{Protocol: aclIpProtocolTcp, First: 22, Last: 22}) {
		t.Fatalf("the route's detail: %+v", route)
	}
	dial := local.Rule(world.documentRuleId(t, "grant", 1).Bytes())
	if dial == nil || !slices.Equal(dial.Sockets, []string{"app/db*"}) || !slices.Equal(dial.Aliases, []string{"ops-*"}) || dial.Ports != nil {
		t.Fatalf("the dial's detail: %+v", dial)
	}
	request := local.Request(world.documentRuleId(t, "request", 0).Bytes())
	if request == nil || !request.NamesHarness {
		t.Fatalf("the request's detail: %+v", request)
	}
	if !slices.ContainsFunc(local.Names, func(name AclLocalName) bool { return name.Text == "tag:router" && name.Id == world.tag("router") }) {
		t.Errorf("names %v", local.Names)
	}
	// the via rides AclRule.via, apart from the targets, which an ip: destination leaves empty (QD-764)
	rows := world.compile(t)
	for _, rule := range rows.GetRules() {
		if Id(rule.GetRuleId()) == world.documentRuleId(t, "grant", 0) {
			if !rule.GetPortsLimited() || len(rule.GetTargets()) != 0 || len(rule.GetVia()) != 1 || !bytes.Equal(rule.GetVia()[0].GetAtom(), world.tag("router").Bytes()) {
				t.Errorf("the route's row: %v", rule)
			}
		}
	}
}

// The ports of a listener dial grant go from the document to the host's bridge rules (§26.7).
func TestCompileAclCarriesListenerPorts(t *testing.T) {
	world := newAclCompileWorld("listener ports")
	owner := world.member("owner@example.com", bridge.MemberRole_MEMBER_ROLE_OWNER)
	source := world.device("laptop", owner)
	host := world.agent("server", owner, "server")
	world.setPolicy(t, `{
	  "tagOwners": {"tag:server": ["autogroup:admin"]},
	  "grants": [{"src": ["autogroup:member"], "dst": ["listener:tag:server"], "allow": ["dial"], "ip": ["tcp:443", "tcp:8000-8999"]}]
	}`)
	input := world.input()
	input.AuthFeatures = AuthFeatureListeners
	rows, err := CompileAcl(input)
	if err != nil {
		t.Fatal(err)
	}
	local, err := CompileAclLocal(input)
	if err != nil {
		t.Fatal(err)
	}
	state, err := NewAclState(rows, world.view())
	if err != nil {
		t.Fatal(err)
	}
	reach := state.ListenerReach(AclSidecarSubject(source), AclSidecarSubject(host), aclTestNow)
	ruleId := world.documentRuleId(t, "grant", 0)
	if len(reach) != 1 || !bytes.Equal(reach[0].RuleId, ruleId.Bytes()) || !reach[0].PortsLimited {
		t.Fatalf("listener reach: %+v", reach)
	}
	detail := local.Rule(reach[0].RuleId)
	wantPorts := []AclPortRange{
		{Protocol: aclIpProtocolTcp, First: 443, Last: 443},
		{Protocol: aclIpProtocolTcp, First: 8000, Last: 8999},
	}
	if detail == nil || !slices.Equal(detail.Ports, wantPorts) {
		t.Fatalf("the listener rule's local detail: %+v", detail)
	}
	portRows, ok := bridgeCompilePortRows(reach[0], detail)
	if !ok {
		t.Fatal("the listener rule compiled no bridge port ranges")
	}
	for _, c := range []struct {
		protocol uint32
		port     uint32
		allowed  bool
	}{
		{protocol: aclIpProtocolTcp, port: 443, allowed: true},
		{protocol: aclIpProtocolTcp, port: 8000, allowed: true},
		{protocol: aclIpProtocolTcp, port: 8999, allowed: true},
		{protocol: aclIpProtocolTcp, port: 9000, allowed: false},
		{protocol: aclIpProtocolUdp, port: 443, allowed: false},
	} {
		matches := slices.ContainsFunc(portRows, func(row bridgeCompilePortRow) bool {
			return (row.protocol == 0 || row.protocol == c.protocol) && (!row.ranged || row.first <= c.port && c.port <= row.last)
		})
		if matches != c.allowed {
			t.Errorf("listener reach for protocol %d port %d: %t, want %t", c.protocol, c.port, matches, c.allowed)
		}
	}
}

// The tag:mail mail indexers' kind defaults compile as two fixed rules over the log's repos, reading mailcfg and
// depositing to vault and mailbox, and only while the tags file holds mail (owner decision 150).
func TestCompileAclMailIndexerKindRules(t *testing.T) {
	world := newAclCompileWorld("mail")
	owner := world.member("owner@acme.example", bridge.MemberRole_MEMBER_ROLE_OWNER)
	world.device("laptop", owner)
	mailcfg := world.repo("mailcfg", protocol.RepoKind_REPO_KIND_MAILCFG, Id{})
	mailbox := world.repo("mailbox", protocol.RepoKind_REPO_KIND_MAILBOX, owner)
	vault := world.repo("vault", protocol.RepoKind_REPO_KIND_VAULT, owner)
	if rows := world.compile(t); slices.ContainsFunc(rows.GetRules(), func(rule *protocol.AclRule) bool {
		return bytes.Equal(rule.GetRuleId(), aclKindRuleId(0).Bytes())
	}) {
		t.Fatal("kind rules with no tag:mail")
	}
	indexer := world.agent("indexer", owner, aclMailIndexerTag)
	state := world.state(t)
	if access := state.EvsAccess(AclSidecarSubject(indexer), mailcfg, AclTokenAudienceEvs, aclTestNow); access.Rights != AclEvsRead {
		t.Errorf("mailcfg %b", access.Rights)
	}
	for _, repoId := range []Id{mailbox, vault} {
		if access := state.EvsAccess(AclSidecarSubject(indexer), repoId, AclTokenAudienceEvs, aclTestNow); access.Rights != AclEvsDeposit {
			t.Errorf("owner-bound repo %b", access.Rights)
		}
	}
}

// The tag:mail kind default reaches a repo from its creation on, as every kind default does (owner decision 355): on
// rows whose two rules name what stood at the base's fold, a mail indexer deposits into the mailbox and vault a member's
// device creates afterward and reads a mailcfg created afterward, and gains nothing on a scope's own mailcfg or a
// secret; and an agent of another tag gains nothing at all. A Team's indexers refused every letter to a new member with
// 451 until the next base folded past its mailbox.
func TestAclMailIndexersReachReposCreatedSinceTheBase(t *testing.T) {
	world := newAclCompileWorld("mail since the base")
	owner := world.member("owner@acme.example", bridge.MemberRole_MEMBER_ROLE_OWNER)
	dana := world.member("dana@acme.example", bridge.MemberRole_MEMBER_ROLE_MEMBER)
	world.device("laptop", owner)
	world.device("dana laptop", dana)
	first := world.repo("mailbox", protocol.RepoKind_REPO_KIND_MAILBOX, owner)
	indexer := world.agent("indexer", owner, aclMailIndexerTag)
	other := world.agent("other", world.member("amir@acme.example", bridge.MemberRole_MEMBER_ROLE_MEMBER), "db")
	base := world.compile(t)

	mailcfg := world.repo("mailcfg", protocol.RepoKind_REPO_KIND_MAILCFG, Id{})
	mailbox := world.repo("dana mailbox", protocol.RepoKind_REPO_KIND_MAILBOX, dana)
	vault := world.repo("dana vault", protocol.RepoKind_REPO_KIND_VAULT, dana)
	secret := world.repo("dana secret", protocol.RepoKind_REPO_KIND_SECRET, dana)
	scope := world.repo("dana scope", protocol.RepoKind_REPO_KIND_MAILCFG, dana)
	// the log's fold adds the repos to the rows and leaves the base's rules as they are
	rows := proto.Clone(base).(*protocol.AclRows)
	rows.Repos = append([]*protocol.AclRepo{}, world.statements.GetRepos()...)
	slices.SortFunc(rows.Repos, func(a *protocol.AclRepo, b *protocol.AclRepo) int { return bytes.Compare(a.RepoId, b.RepoId) })
	state, err := NewAclState(rows, world.view())
	if err != nil {
		t.Fatal(err)
	}
	for _, c := range []struct {
		name   string
		repoId Id
		rights AclEvsRights
	}{
		{name: "the mailbox the base's rule names", repoId: first, rights: AclEvsDeposit},
		{name: "the network's mailcfg", repoId: mailcfg, rights: AclEvsRead},
		{name: "a new member's mailbox", repoId: mailbox, rights: AclEvsDeposit},
		{name: "a new member's vault", repoId: vault, rights: AclEvsDeposit},
		{name: "a new member's secret", repoId: secret},
		{name: "a scope's own mailcfg", repoId: scope},
	} {
		if rights := aclTestRights(state, indexer, c.repoId, AclTokenAudienceEvs); rights != c.rights {
			t.Errorf("the mail indexer in %s: %b, want %b", c.name, rights, c.rights)
		}
		if rights := aclTestRights(state, other, c.repoId, AclTokenAudienceEvs); rights != 0 {
			t.Errorf("an agent of another tag in %s: %b", c.name, rights)
		}
	}
	if readers := state.RepoReaders(mailcfg, aclTestNow); !slices.Contains(readers, indexer) || slices.Contains(readers, other) {
		t.Errorf("the mailcfg's readers %v", readers)
	}
	if repos := state.ReposGrantedToAtoms([]Id{world.tag(aclMailIndexerTag)}, aclTestNow); !slices.Equal(repos, []Id{mailcfg}) {
		t.Errorf("tag:mail reads %v, want the network's mailcfg alone", repos)
	}
}

// QD-727: rows carry the document's effective evidenceDefault as channel values, sorted, all three where the document
// names none and for the implicit document; a requests rule that names no evidence compiles to the same list, and one
// that names its own keeps it (QD-396). The list is part of the bytes every reader compiles, in any order written.
func TestCompileAclCarriesEvidenceDefault(t *testing.T) {
	device := uint32(protocol.ApprovalChannel_APPROVAL_CHANNEL_DEVICE)
	presence := uint32(protocol.ApprovalChannel_APPROVAL_CHANNEL_PRESENCE)
	harness := uint32(protocol.ApprovalChannel_APPROVAL_CHANNEL_HARNESS)
	all := []uint32{device, presence, harness}
	compile := func(source string) *protocol.AclRows {
		world := newAclCompileWorld("evidence default")
		if source != "" {
			world.setPolicy(t, source)
		}
		return world.compile(t)
	}
	if got := compile("").GetEvidenceDefault(); !slices.Equal(got, all) {
		t.Errorf("the implicit document: %v", got)
	}
	if got := compile(`{}`).GetEvidenceDefault(); !slices.Equal(got, all) {
		t.Errorf("a document naming none: %v", got)
	}
	if got := compile(`{"evidenceDefault": ["device"]}`).GetEvidenceDefault(); !slices.Equal(got, []uint32{device}) {
		t.Errorf("a document naming device: %v", got)
	}

	requests := `"requests": [
		{"src": ["autogroup:member"], "dst": ["autogroup:self"], "allow": ["dial"], "approver": ["autogroup:self"]},
		{"src": ["autogroup:member"], "dst": ["autogroup:self"], "allow": ["route"], "approver": ["autogroup:self"], "evidence": ["presence"]}]`
	narrowed := compile(`{"evidenceDefault": ["harness", "device"], ` + requests + `}`)
	if got := narrowed.GetEvidenceDefault(); !slices.Equal(got, []uint32{device, harness}) {
		t.Errorf("a document naming harness and device: %v", got)
	}
	if len(narrowed.GetRequests()) != 2 {
		t.Fatalf("%d requests rows", len(narrowed.GetRequests()))
	}
	for i, request := range narrowed.GetRequests() {
		want := []uint32{device, harness}
		if slices.Contains(request.GetActions(), uint32(protocol.AclAction_ACL_ACTION_ROUTE)) {
			want = []uint32{presence}
		}
		if !slices.Equal(request.GetEvidence(), want) {
			t.Errorf("requests[%d]'s evidence %v, want %v", i, request.GetEvidence(), want)
		}
	}
	// the list's order in the document does not reach the bytes
	reordered := compile(`{` + requests + `, "evidenceDefault": ["device", "harness"]}`)
	if !bytes.Equal(aclEncodeRows(t, reordered), aclEncodeRows(t, narrowed)) {
		t.Error("the same default written in another order compiles to other bytes")
	}
	if bytes.Equal(aclEncodeRows(t, compile(`{`+requests+`}`)), aclEncodeRows(t, narrowed)) {
		t.Error("a narrowed default compiles to the default document's bytes")
	}

	// a state folds statements over a base's rows without losing the default
	state, err := NewAclState(narrowed, newAclCompileWorld("evidence default").view())
	if err != nil {
		t.Fatal(err)
	}
	if got := aclRowsCopy(state.Rows()).GetEvidenceDefault(); !slices.Equal(got, []uint32{device, harness}) {
		t.Errorf("a fold's copy of the rows: %v", got)
	}
}

// Both compilers refuse auto in either evidence list, even where the network permits automatic approvals.
func TestCompileAclRejectsAutoEvidence(t *testing.T) {
	for _, source := range []string{
		`{"evidenceDefault": ["auto"]}`,
		`{"evidenceDefault": ["device", "auto"], "compute": {"approvals": {"auto": true}}}`,
		`{"requests": [{"src": ["autogroup:member"], "dst": ["autogroup:self"], "allow": ["dial"], "evidence": ["auto"]}]}`,
		`{"requests": [{"src": ["autogroup:member"], "dst": ["autogroup:self"], "allow": ["dial"], "evidence": ["presence", "auto"]}]}`,
	} {
		for _, features := range []AuthFeature{0, AuthFeatureComputePolicy} {
			input := newAclCompileWorld("auto evidence").input()
			input.Policy = []byte(source)
			input.AuthFeatures = features
			_, rowsErr := CompileAcl(input)
			_, localErr := CompileAclLocal(input)
			for _, err := range []error{rowsErr, localErr} {
				if !errors.Is(err, ErrAclCompile) || !errors.Is(err, ErrAclPolicyInvalid) || !strings.Contains(err.Error(), "an unknown evidence channel") {
					t.Errorf("features %d, %s: %v", features, source, err)
				}
			}
		}
	}
}

// The switch stays on devices. Neither channel numbers nor a requests rule's id change when it is set.
func TestCompileAclApprovalSwitchLeavesRowsUnchanged(t *testing.T) {
	const document = `{"evidenceDefault": ["presence"],
		"requests": [{"src": ["autogroup:member"], "dst": ["autogroup:self"], "allow": ["dial"], "evidence": ["harness"]}],
		"compute": {`
	var baseline []byte
	for _, field := range []string{"", `"approvals": {"auto": true}`, `"approvals": {"auto": false}`} {
		input := testComputeBlockInput(newTestComputeBlockWorld(t, document+field+`}}`))
		rows, err := CompileAcl(input)
		if err != nil {
			t.Fatal(err)
		}
		if !slices.Equal(rows.GetEvidenceDefault(), []uint32{uint32(protocol.ApprovalChannel_APPROVAL_CHANNEL_PRESENCE)}) ||
			len(rows.GetRequests()) != 1 || !slices.Equal(rows.GetRequests()[0].GetEvidence(), []uint32{uint32(protocol.ApprovalChannel_APPROVAL_CHANNEL_HARNESS)}) {
			t.Errorf("%s: default %v, requests %v", field, rows.GetEvidenceDefault(), rows.GetRequests())
		}
		encoded := aclEncodeRows(t, rows)
		if field == "" {
			baseline = encoded
		} else if !bytes.Equal(encoded, baseline) {
			t.Errorf("%s changed the compiled rows", field)
		}
	}
}

// A head compiles through §7.9's compile with CompileAcl registered (C-05), to the same rows CompileAcl gives.
func TestCompileProjectionRowsRunsCompileAcl(t *testing.T) {
	net := newTestConfigNet(t)
	head := testConfigHead(t, net)
	var err error
	head, err = head.WithFile(ConfigHeadPolicyPath, []byte(`{"grants": [{"src": ["autogroup:member"], "dst": ["*"], "allow": ["dial"]}]}`))
	if err != nil {
		t.Fatal(err)
	}
	policy, _ := ParseAclPolicy(head.File(ConfigHeadPolicyPath))
	keys, _ := AclPolicyRuleKeys(policy)
	rules := &protocol.ConfigRuleTable{Rules: []*protocol.ConfigRuleId{{CanonicalSha256: keys[0].CanonicalSha256[:], RuleId: NewId().Bytes()}}}
	rulesBytes, _ := proto.MarshalOptions{Deterministic: true}.Marshal(rules)
	if head, err = head.WithFile(ConfigHeadRulesPath, rulesBytes); err != nil {
		t.Fatal(err)
	}
	compileRows := ConfigCompileRowsOf(net.log.State())
	compiled, err := CompileProjectionRows(head, compileRows)
	if err != nil {
		t.Fatal(err)
	}
	projection := &bridge.ProjectionRows{}
	if err := proto.Unmarshal(compiled, projection); err != nil {
		t.Fatal(err)
	}
	input, err := NewAclCompileInput(head, compileRows)
	if err != nil {
		t.Fatal(err)
	}
	want, err := CompileAcl(input)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(projection.GetAcl(), aclEncodeRows(t, want)) || !want.GetHasDocument() {
		t.Fatal("the base's acl part is not CompileAcl's")
	}
}

// A publish's sign-in fields compile into its row, AclRule's open_routes and visitor_pays, 13 and 14, and owner
// decision 811's audiences into 5 and 6 (QD-1510), so a gate's reading and the front's carry what the document says.
func TestCompileAclCarriesSignInFields(t *testing.T) {
	world := newAclCompileWorld("sign-in")
	owner := world.member("owner@acme.example", bridge.MemberRole_MEMBER_ROLE_OWNER)
	world.device("owner laptop", owner)
	world.tag("web")
	world.setPolicy(t, `{"tagOwners": {"tag:web": ["autogroup:admin"]}, "grants": [
  {"src": ["tag:web"], "dst": ["dns:shop", "sock:tls/443/shop"], "allow": ["publish", "listen"], "audience": "accounts",
   "open_routes": true, "visitor_pays": "ask"},
  {"src": ["tag:web"], "dst": ["dns:club", "sock:tls/443/club"], "allow": ["publish", "listen"], "audience": "invited",
   "visitor_pays": "required"},
  {"src": ["tag:web"], "dst": ["dns:blog", "sock:tls/443/blog"], "allow": ["publish", "listen"]},
]}`)
	rows := world.compile(t)
	ruleIdRules := map[Id]*protocol.AclRule{}
	for _, rule := range rows.GetRules() {
		ruleIdRules[Id(rule.GetRuleId())] = rule
	}
	cases := []struct {
		index       int
		audience    protocol.AclAudience
		openRoutes  bool
		visitorPays protocol.AclVisitorPays
	}{
		{index: 0, audience: protocol.AclAudience_ACL_AUDIENCE_ACCOUNTS, openRoutes: true, visitorPays: protocol.AclVisitorPays_ACL_VISITOR_PAYS_ASK},
		{index: 1, audience: protocol.AclAudience_ACL_AUDIENCE_INVITED, visitorPays: protocol.AclVisitorPays_ACL_VISITOR_PAYS_REQUIRED},
		{index: 2},
	}
	for _, c := range cases {
		rule := ruleIdRules[world.documentRuleId(t, "grant", c.index)]
		if rule == nil {
			t.Fatalf("grant %d has no row", c.index)
		}
		if rule.GetAudience() != c.audience || rule.GetOpenRoutes() != c.openRoutes || rule.GetVisitorPays() != c.visitorPays {
			t.Errorf("grant %d compiles to audience %s, open_routes %t, visitor_pays %s", c.index, rule.GetAudience(), rule.GetOpenRoutes(), rule.GetVisitorPays())
		}
	}
	// the row's field 13 and 14 on the wire, as api-7's rows carry them
	encoded := testConfigMarshal(t, ruleIdRules[world.documentRuleId(t, "grant", 0)])
	decoded := &protocol.AclRule{}
	if err := proto.Unmarshal(encoded, decoded); err != nil || !decoded.GetOpenRoutes() || decoded.GetVisitorPays() != protocol.AclVisitorPays_ACL_VISITOR_PAYS_ASK {
		t.Errorf("the row round-trips as %v (%v)", decoded, err)
	}
}

// The canonical form names a publish's sign-in fields and its two new audiences only where set, so every rule written
// before them keeps its id, writing a default out changes none, and a change of either field or audience makes a new
// one (plan-ACL-atom-and-rule-ids #3, FS-14).
func TestAclGrantCanonicalNamesSignInFieldsWhereSet(t *testing.T) {
	canonical := func(fields string) string {
		policy := testParseAclPolicy(t, []byte(`{"grants": [{"src": ["tag:web"], "dst": ["dns:shop"], "allow": ["publish"]`+fields+`}]}`))
		return string(aclGrantCanonical(&policy.Grants[0]))
	}
	bare := canonical(``)
	if want := `{"allow":["publish"],"dst":["dns:shop"],"kind":"grant","src":["tag:web"]}`; bare != want {
		t.Fatalf("a grant with neither field: %s, want %s", bare, want)
	}
	if written := canonical(`, "open_routes": false, "visitor_pays": "off"`); written != bare {
		t.Errorf("the defaults written out: %s", written)
	}
	wants := map[string]string{
		`, "open_routes": true`:                       `{"allow":["publish"],"dst":["dns:shop"],"kind":"grant","open_routes":true,"src":["tag:web"]}`,
		`, "visitor_pays": "ask"`:                     `{"allow":["publish"],"dst":["dns:shop"],"kind":"grant","src":["tag:web"],"visitor_pays":"ask"}`,
		`, "visitor_pays": "required"`:                `{"allow":["publish"],"dst":["dns:shop"],"kind":"grant","src":["tag:web"],"visitor_pays":"required"}`,
		`, "audience": "accounts"`:                    `{"allow":["publish"],"audience":"accounts","dst":["dns:shop"],"kind":"grant","src":["tag:web"]}`,
		`, "audience": "invited"`:                     `{"allow":["publish"],"audience":"invited","dst":["dns:shop"],"kind":"grant","src":["tag:web"]}`,
		`, "via": ["tag:web"], "visitor_pays": "ask"`: `{"allow":["publish"],"dst":["dns:shop"],"kind":"grant","src":["tag:web"],"via":["tag:web"],"visitor_pays":"ask"}`,
	}
	seen := map[string]bool{bare: true}
	for fields, want := range wants {
		got := canonical(fields)
		if got != want {
			t.Errorf("%s: %s, want %s", fields, got, want)
		}
		if seen[got] {
			t.Errorf("%s: a form another grant has", fields)
		}
		seen[got] = true
	}
	// a mode the parse never gives still has a form of its own
	grant := testParseAclPolicy(t, []byte(`{"grants": [{"src": ["tag:web"], "dst": ["dns:shop"], "allow": ["publish"]}]}`)).Grants[0]
	grant.VisitorPays = protocol.AclVisitorPays(9)
	if got := string(aclGrantCanonical(&grant)); !strings.Contains(got, `"visitor_pays":"9"`) || seen[got] {
		t.Errorf("an unnamed mode: %s", got)
	}
}
