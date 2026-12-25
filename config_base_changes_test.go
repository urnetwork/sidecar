// What a base may change by who signed it (config_base_changes.go), on heads and rows made by hand: a reader that opens
// the head refuses a base that changes what its signer's member may not, one that opens none compares the rows, and an
// honest base passes both, whatever the log did since the one before. config_base_signer_test.go has the same through
// api. On every leg.

package sidecar

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"math/rand/v2"
	"slices"
	"testing"

	"google.golang.org/protobuf/proto"

	"github.com/urnetwork/sidecar/protocol"
	"github.com/urnetwork/sidecar/protocol/bridge"
)

// A network with a member of each role that writes config heads, each with one device, and team_roles on or off.
type testBaseChangesNet struct {
	*testConfigNet
	admin, networkAdmin, itAdmin testConfigDevice
}

func newTestBaseChangesNet(t *testing.T, features AuthFeature) *testBaseChangesNet {
	t.Helper()
	net := &testBaseChangesNet{testConfigNet: newTestConfigNet(t)}
	adminSet := &protocol.AdminSet{Owners: [][]byte{net.ownerMemberId.Bytes()}}
	for _, c := range []struct {
		label   string
		device  *testConfigDevice
		members *[][]byte
	}{
		{label: "admin", device: &net.admin, members: &adminSet.Admins},
		{label: "network admin", device: &net.networkAdmin, members: &adminSet.NetworkAdmins},
		{label: "it admin", device: &net.itAdmin, members: &adminSet.ItAdmins},
	} {
		*c.device = net.admitMemberDevice(c.label)
		*c.members = append(*c.members, c.device.memberId.Bytes())
	}
	adminSet.Header = net.header()
	net.mustPost(net.owner, bridge.SignedType_SIGNED_ADMIN_SET, adminSet)
	net.source.settings[[sha256.Size]byte(testConfigHeadSha256(2))] = &protocol.ServiceSettings{AuthFeatures: uint32(features)}
	if verdict := net.fold(net.owner, net.n, 2); !verdict.Accepted() {
		t.Fatal(verdict.Refusal)
	}
	if state := net.log.State(); state.AuthFeatures() != features {
		t.Fatalf("the features on are %s", state.AuthFeatures())
	}
	return net
}

// The state as a reader holds it whose newest base's head is head.
func testBaseChangesHolding(state *ConfigState, head *ConfigHead) *ConfigState {
	holding := testCarryHolding(state, head.recordSha256(ConfigHeadServiceSettingsPath), head.recordSha256(ConfigHeadVersioningRulesPath))
	holding.headPolicySha256, holding.headBridgeAdminSha256 = head.policySha256(), head.bridgeAdminSha256()
	return holding
}

// The files a head may change, by whose base: each file of the policy, a taken share's signer and the versioning rules
// for one with policy, the settings, the address block and a given share's pin for an Owner or an Admin. A record put back that an Owner signed once counts too.
// Everybody's base may leave all as it is, and before team_roles is on everybody's may change it.
func TestAHeadChangesOnlyWhatItsBasesSignerMay(t *testing.T) {
	for _, features := range []AuthFeature{AuthFeatureTeamRoles, 0} {
		net := newTestBaseChangesNet(t, features)
		file := func(head *ConfigHead, path string, data []byte) *ConfigHead {
			t.Helper()
			next, err := head.WithFile(path, data)
			if err != nil {
				t.Fatal(err)
			}
			return next
		}
		older := net.sign(net.owner, bridge.SignedType_SIGNED_SERVICE_SETTINGS, &protocol.ServiceSettings{AuthFeatures: uint32(features), MailStrict: true})
		olderRules := net.sign(net.owner, bridge.SignedType_SIGNED_VERSIONING_RULES, testCarryRules())
		before := testConfigHead(t, net.testConfigNet)
		before = file(before, ConfigHeadServiceSettingsPath, net.sign(net.owner, bridge.SignedType_SIGNED_SERVICE_SETTINGS,
			&protocol.ServiceSettings{AuthFeatures: uint32(features), MailStrict: true, RecordRequired: true}))
		before = file(before, ConfigHeadVersioningRulesPath, net.sign(net.owner, bridge.SignedType_SIGNED_VERSIONING_RULES, ConfigPlatformVersioningRules()))
		before = file(before, ConfigHeadPolicyPath, []byte(`{}`))
		state := testBaseChangesHolding(net.log.State(), before)

		type change struct {
			name string
			head *ConfigHead
			// whether a Network admin's base may make it; an Owner's and an Admin's may make each, an IT admin's none
			networkAdmin bool
		}
		changes := []change{
			{name: "older settings put back", head: file(before, ConfigHeadServiceSettingsPath, older)},
			{name: "no settings", head: file(before, ConfigHeadServiceSettingsPath, nil)},
			{name: "another address block", head: file(before, ConfigHeadBridgeBlockPath, []byte("a block"))},
			{name: "a pin of a share it gave", head: file(before, ConfigHeadBridgeShareGrantPath(NewId()), []byte("a pin"))},
			{name: "a signer of a share it took", head: file(before, ConfigHeadBridgeSharePath(NewId()), []byte("a signer")), networkAdmin: true},
			{name: "older versioning rules put back", head: file(before, ConfigHeadVersioningRulesPath, olderRules), networkAdmin: true},
			{name: "no policy", head: file(before, ConfigHeadPolicyPath, nil), networkAdmin: true},
		}
		for _, path := range configPolicyPaths {
			changes = append(changes, change{name: path, head: file(before, path, []byte("another "+path)), networkAdmin: true})
		}
		for _, c := range changes {
			for _, signer := range []struct {
				name   string
				device testConfigDevice
				may    bool
			}{
				{name: "an Owner's", device: net.owner, may: true},
				{name: "an Admin's", device: net.admin, may: true},
				{name: "a Network admin's", device: net.networkAdmin, may: c.networkAdmin},
				{name: "an IT admin's", device: net.itAdmin},
			} {
				err := configCheckHeadChanges(state, signer.device.sidecarId, c.head)
				if may := signer.may || features == 0; (err == nil) != may || !may && !errors.Is(err, ErrConfigBaseChange) {
					t.Errorf("features %s, %s base, %s: %v", features, signer.name, c.name, err)
				}
				if err := configCheckHeadChanges(state, signer.device.sidecarId, before); err != nil {
					t.Errorf("features %s, %s base over the same head: %v", features, signer.name, err)
				}
			}
		}

		// a state that doesn't know its own base's head waits, since the change may be none
		unknown := testCarryHolding(net.log.State(), nil, nil)
		if err := configCheckHeadChanges(unknown, net.itAdmin.sidecarId, before); features != 0 && !errors.Is(err, ErrConfigHeadUnavailable) || features == 0 && err != nil {
			t.Errorf("features %s, a state without its head's files: %v", features, err)
		}
	}
}

// A member's device refuses the base of an IT admin's device whose head holds another policy or older settings, though
// its rows are that head's compile, byte for byte, and takes the same change by an Owner's, and that device's base over
// the head as it was. It then knows the files of the head it took.
func TestAReaderRefusesAnItAdminsPolicy(t *testing.T) {
	net := newTestBaseChangesNet(t, AuthFeatureTeamRoles)
	settings := func(mailStrict bool) []byte {
		return net.sign(net.owner, bridge.SignedType_SIGNED_SERVICE_SETTINGS, &protocol.ServiceSettings{AuthFeatures: uint32(AuthFeatureTeamRoles), MailStrict: mailStrict})
	}
	before, err := testCarryHead(t, net.testConfigNet, settings(true), nil).WithFold(nil, net.log.State().Base().GetFoldedThrough())
	if err != nil {
		t.Fatal(err)
	}
	if before, err = before.WithFile(ConfigHeadPolicyPath, []byte(`{}`)); err != nil {
		t.Fatal(err)
	}
	older, err := before.WithFile(ConfigHeadServiceSettingsPath, settings(false))
	if err != nil {
		t.Fatal(err)
	}
	policy, err := before.WithFile(ConfigHeadPolicyPath, []byte(`{ "tests": [] }`))
	if err != nil {
		t.Fatal(err)
	}
	state := testBaseChangesHolding(net.log.State(), before)
	rows := ConfigCompileRowsOf(state)
	check := func(signer testConfigDevice, head *ConfigHead) (*ConfigHeadFacts, error) {
		t.Helper()
		compiled, err := CompileProjectionRows(head, rows)
		if err != nil {
			t.Fatal(err)
		}
		return CheckConfigBase(head, &ConfigHeadCheck{
			Previous: state, SignerId: signer.sidecarId, FoldedKnown: true, Rows: compiled,
			Header: &bridge.ProjectionHeader{FoldedThrough: state.Base().GetFoldedThrough()},
		}, rows)
	}
	for name, head := range map[string]*ConfigHead{"another policy": policy, "older settings": older} {
		if _, err := check(net.itAdmin, head); !errors.Is(err, ErrConfigBaseChange) || !errors.Is(err, ErrConfigHeadMismatch) {
			t.Errorf("an IT admin's base with %s: %v", name, err)
		}
		facts, err := check(net.owner, head)
		if err != nil {
			t.Errorf("an Owner's base with %s: %v", name, err)
		} else if !bytes.Equal(facts.policySha256, head.policySha256()) {
			t.Errorf("with %s the reader holds another policy", name)
		}
	}
	if _, err := check(net.itAdmin, before); err != nil {
		t.Errorf("an IT admin's base over the same head: %v", err)
	}
}

// authlog/ keeps this digest, so it stays what it is: each file's SHA-256 after its length, 0 for a file the head lacks,
// in configPolicyPaths' order.
func TestThePolicyDigestStays(t *testing.T) {
	net := newTestConfigNet(t)
	head, err := testConfigHead(t, net).WithFile(ConfigHeadPolicyPath, []byte(`{}`))
	if err != nil {
		t.Fatal(err)
	}
	if head, err = head.WithFile(ConfigHeadTlsPath, []byte(`{"tls": {}}`)); err != nil {
		t.Fatal(err)
	}
	if digest := hex.EncodeToString(head.policySha256()); digest != "4616cfeb413a7d6a8191509cfb031ac916473876c0984083dc805cf4ab2825db" {
		t.Errorf("the policy's digest is %s", digest)
	}
}

// A network whose log goes on under one policy: the rows of its newest base, and the log's since.
type testBaseChangesLog struct {
	example *aclWorkedExample
	before  *bridge.ProjectionRows
	// the acl rows of the base before, and the grants' and people's running number
	beforeAcl *protocol.AclRows
	count     int
}

// §8.5's worked example with a mail indexer, a grant activated under its requests rule for a device and one for a
// share's other network, the two subjects that a grant folds with, one device suspended, one spent grant and one device
// whose egress is set.
func newTestBaseChangesLog(t *testing.T) *testBaseChangesLog {
	t.Helper()
	example := newAclWorkedExample(t)
	self := &testBaseChangesLog{example: example}
	world := example.world
	world.agent("indexer", example.owner, aclMailIndexerTag)
	world.repo("mailcfg", protocol.RepoKind_REPO_KIND_MAILCFG, Id{})
	self.grant(t, 60*60*1000)
	peer := world.id("another network").Bytes()
	self.grantTo(t, AclDerivedAtom(AclDerivedAtomNetwork, peer), &protocol.AclAtom{NetworkIds: [][]byte{peer}}, 60*60*1000)
	world.statements.Suspensions = []*protocol.AclSuspension{{Subject: example.danaPhone.Bytes(), SuspendId: world.id("a suspend").Bytes(), Signer: example.ownerDevice.Bytes(), At: 1}}
	world.statements.SpentGrants = []*protocol.AclSpentGrant{{GrantId: world.key("spent"), RetainUntilMs: world.headTimeMs + 60*60*1000}}
	egress, err := bridgeMarshalRows(&bridge.BridgeRows{Egress: []*bridge.BridgeEgressRow{
		{Subject: example.danaLaptop.Bytes(), Mode: bridge.BridgeEgressMode_BRIDGE_EGRESS_MODE_NONE},
	}})
	if err != nil {
		t.Fatal(err)
	}
	world.statements.Bridge = egress
	self.base(t)
	return self
}

// A base over the log as it stands: the next check compares with it, and the log goes on from its rows.
func (self *testBaseChangesLog) base(t *testing.T) {
	t.Helper()
	world := self.example.world
	self.beforeAcl = world.compile(t)
	self.before = proto.Clone(&bridge.ProjectionRows{Members: world.members, Sidecars: world.sidecars}).(*bridge.ProjectionRows)
	world.statements = proto.Clone(self.beforeAcl).(*protocol.AclRows)
}

// Activates a grant of the sidecar agent under the example's requests rule, for untilMs from the head's time.
func (self *testBaseChangesLog) grant(t *testing.T, untilMs int64) {
	t.Helper()
	agent := self.example.sidecarAgent.Bytes()
	self.grantTo(t, AclDerivedAtom(AclDerivedAtomSidecar, agent), &protocol.AclAtom{SidecarIds: [][]byte{agent}}, untilMs)
}

// Activates a grant of subject, whom atom lists.
func (self *testBaseChangesLog) grantTo(t *testing.T, subject Id, atom *protocol.AclAtom, untilMs int64) {
	t.Helper()
	world := self.example.world
	self.count += 1
	if !slices.ContainsFunc(world.statements.Atoms, func(held *protocol.AclAtom) bool { return bytes.Equal(held.GetAtom(), subject.Bytes()) }) {
		atom.Atom = subject.Bytes()
		world.statements.Atoms = append(world.statements.Atoms, atom)
	}
	world.statements.Rules = append(world.statements.Rules, &protocol.AclRule{
		RuleId:       world.key("grant " + hex.EncodeToString([]byte{byte(self.count)})),
		SrcAtoms:     [][]byte{subject.Bytes()},
		Targets:      []*protocol.AclTarget{{SidecarId: self.example.danaLaptop.Bytes()}},
		Actions:      []uint32{uint32(protocol.AclAction_ACL_ACTION_DIAL)},
		Expires:      world.headTimeMs + untilMs,
		SourceRuleId: world.documentRuleId(t, "request", 0).Bytes(),
	})
}

// The new base's check, as a reader that opens no head makes it for a signer without policy.
func (self *testBaseChangesLog) check(acl *protocol.AclRows) error {
	world := self.example.world
	if err := configCheckCarriedRows(world.statements, world.headTimeMs, acl); err != nil {
		return err
	}
	held := &ConfigCompileRows{Members: world.members, Sidecars: world.sidecars, AclStatements: world.statements}
	return configCheckPolicyRows(self.before, self.beforeAcl, held, world.headTimeMs, acl)
}

// What a log does between two bases while the policy stays, by name.
func (self *testBaseChangesLog) changes(t *testing.T) map[string]func() {
	example := self.example
	world := example.world
	label := func(name string) string {
		self.count += 1
		return name + " " + hex.EncodeToString([]byte{byte(self.count)})
	}
	leaves := func(memberId Id) {
		world.members = slices.DeleteFunc(slices.Clone(world.members), func(row *bridge.MemberRow) bool { return bytes.Equal(row.GetMemberId(), memberId.Bytes()) })
		for i, row := range world.sidecars {
			if bytes.Equal(row.GetMemberId(), memberId.Bytes()) {
				world.sidecars[i] = proto.Clone(row).(*bridge.SidecarRow)
				world.sidecars[i].RevokedAt = world.position + 1
			}
		}
	}
	role := func(memberId Id, role bridge.MemberRole) {
		for i, row := range world.members {
			if bytes.Equal(row.GetMemberId(), memberId.Bytes()) {
				world.members[i] = &bridge.MemberRow{MemberId: row.GetMemberId(), Role: role}
			}
		}
	}
	return map[string]func(){
		"nothing": func() {},
		"a person joins": func() {
			world.members = append(world.members, &bridge.MemberRow{MemberId: world.id(label("a member")).Bytes(), Role: bridge.MemberRole_MEMBER_ROLE_MEMBER})
		},
		"a person of a group leaves": func() { leaves(example.amir) },
		"a person becomes an Admin":  func() { role(example.dana, bridge.MemberRole_MEMBER_ROLE_ADMIN) },
		"an Admin becomes a member":  func() { role(example.dana, bridge.MemberRole_MEMBER_ROLE_MEMBER) },
		"a device joins":             func() { world.device(label("a device"), example.owner) },
		"a tagged device joins":      func() { world.agent(label("an agent"), example.owner, "db") },
		"a tagged device goes": func() {
			for i, row := range world.sidecars {
				if bytes.Equal(row.GetSidecarId(), example.dbAgent.Bytes()) {
					world.sidecars[i] = proto.Clone(row).(*bridge.SidecarRow)
					world.sidecars[i].RevokedAt = world.position + 1
				}
			}
		},
		"a repo is created": func() {
			world.statements.Repos = append(world.statements.Repos, &protocol.AclRepo{RepoId: world.id(label("a repo")).Bytes(), Kind: protocol.RepoKind_REPO_KIND_GENERAL})
		},
		"a mailbox is created": func() {
			world.statements.Repos = append(world.statements.Repos, &protocol.AclRepo{RepoId: world.id(label("a mailbox")).Bytes(),
				Kind: protocol.RepoKind_REPO_KIND_MAILBOX, OwnerMemberId: example.owner.Bytes()})
		},
		"a repo goes": func() {
			world.statements.Repos = slices.DeleteFunc(world.statements.Repos, func(repo *protocol.AclRepo) bool { return bytes.Equal(repo.GetRepoId(), example.secretsRepo.Bytes()) })
		},
		"a grant is activated": func() { self.grant(t, 30*60*1000) },
		"grants end":           func() { world.headTimeMs += 2 * 60 * 60 * 1000 },
		"a grant is revoked": func() {
			world.statements.Rules = slices.DeleteFunc(world.statements.Rules, func(rule *protocol.AclRule) bool { return len(rule.GetSourceRuleId()) != 0 })
		},
		"a device is suspended": func() {
			world.statements.Suspensions = append(world.statements.Suspensions, &protocol.AclSuspension{Subject: example.amirLaptop.Bytes(),
				SuspendId: world.id(label("a suspend")).Bytes(), Signer: example.ownerDevice.Bytes(), At: 2})
		},
		"a suspension is lifted": func() { world.statements.Suspensions = nil },
		"a device's egress":      func() { world.statements.Bridge = nil },
	}
}

// An honest base of a signer without policy passes, whatever the log did since the one before: the compile of the same
// policy is what the check expects, for each change alone and for many at once, base after base.
func TestAnHonestBaseUnderTheSamePolicyPasses(t *testing.T) {
	names := []string{}
	for name := range newTestBaseChangesLog(t).changes(t) {
		names = append(names, name)
	}
	slices.Sort(names)
	for _, name := range names {
		log := newTestBaseChangesLog(t)
		log.changes(t)[name]()
		if err := log.check(log.example.world.compile(t)); err != nil {
			t.Errorf("%s: %v", name, err)
		}
	}
	for seed := range uint64(40) {
		random := rand.New(rand.NewPCG(seed, 0x6261736573))
		log := newTestBaseChangesLog(t)
		changes := log.changes(t)
		for base := range 4 {
			landed := []string{}
			for range 1 + random.IntN(5) {
				name := names[random.IntN(len(names))]
				changes[name]()
				landed = append(landed, name)
			}
			if err := log.check(log.example.world.compile(t)); err != nil {
				t.Fatalf("seed %d, base %d, after %q: %v", seed, base, landed, err)
			}
			log.base(t)
		}
	}
}

// Every field of AclRows is somebody's to change: what the log gives is nobody's, and what the policy gives is one's
// with policy. A field this test doesn't name fails it: whoever adds one says here who may change it.
func TestEveryPartOfABasesAclIsChecked(t *testing.T) {
	log := newTestBaseChangesLog(t)
	example := log.example
	world := example.world
	groupId, databaseId := world.group("eng").Bytes(), world.tag("db").Bytes()
	atom := func(acl *protocol.AclRows, atomId []byte) *protocol.AclAtom {
		t.Helper()
		for _, atom := range acl.GetAtoms() {
			if bytes.Equal(atom.GetAtom(), atomId) {
				return atom
			}
		}
		t.Fatalf("no atom %x", atomId)
		return nil
	}
	bridgeRows := func(acl *protocol.AclRows, edit func(rows *bridge.BridgeRows)) {
		t.Helper()
		rows, err := ParseBridgeRows(acl.GetBridge())
		if err != nil {
			t.Fatal(err)
		}
		edit(rows)
		if acl.Bridge, err = bridgeMarshalRows(rows); err != nil {
			t.Fatal(err)
		}
	}
	activated := func(acl *protocol.AclRows) *protocol.AclRule {
		t.Helper()
		i := slices.IndexFunc(acl.GetRules(), func(rule *protocol.AclRule) bool { return len(rule.GetSourceRuleId()) != 0 })
		if i < 0 {
			t.Fatal("no activated grant")
		}
		return acl.GetRules()[i]
	}
	type edits map[string]func(acl *protocol.AclRows)
	changes := map[string]edits{
		"has_document": {"none": func(acl *protocol.AclRows) { acl.HasDocument = false }},
		"atoms": {
			"one more in a group": func(acl *protocol.AclRows) {
				group := atom(acl, groupId)
				group.MemberIds = aclSortBytesList(append(group.MemberIds, example.owner.Bytes()))
			},
			"one fewer in a group": func(acl *protocol.AclRows) { group := atom(acl, groupId); group.MemberIds = group.MemberIds[1:] },
			"one more owner of a tag": func(acl *protocol.AclRows) {
				tag := atom(acl, databaseId)
				tag.TagOwnerMemberIds = aclSortBytesList(append(tag.TagOwnerMemberIds, example.dana.Bytes()))
			},
			"no owner of a tag": func(acl *protocol.AclRows) { atom(acl, databaseId).TagOwnerMemberIds = nil },
			"one more device of a tag": func(acl *protocol.AclRows) {
				tag := atom(acl, databaseId)
				tag.SidecarIds = aclSortBytesList(append(tag.SidecarIds, example.danaLaptop.Bytes()))
			},
			"no device of a tag":  func(acl *protocol.AclRows) { atom(acl, databaseId).SidecarIds = nil },
			"a client in a group": func(acl *protocol.AclRows) { atom(acl, groupId).ClientIds = [][]byte{world.id("a client").Bytes()} },
			"another network in a tag": func(acl *protocol.AclRows) {
				atom(acl, databaseId).NetworkIds = [][]byte{world.id("a network").Bytes()}
			},
			"a new one": func(acl *protocol.AclRows) {
				acl.Atoms = append(acl.Atoms, &protocol.AclAtom{Atom: world.id("a new atom").Bytes()})
			},
			"one twice": func(acl *protocol.AclRows) { acl.Atoms = append(acl.Atoms, atom(acl, groupId)) },
			"one fewer": func(acl *protocol.AclRows) {
				acl.Atoms = slices.DeleteFunc(acl.Atoms, func(atom *protocol.AclAtom) bool { return bytes.Equal(atom.GetAtom(), groupId) })
			},
		},
		"rules": {
			"one more": func(acl *protocol.AclRows) {
				acl.Rules = append(acl.Rules, &protocol.AclRule{RuleId: world.id("a new rule").Bytes(), SrcAtoms: [][]byte{groupId},
					Targets: []*protocol.AclTarget{{Atom: databaseId}}, Actions: []uint32{uint32(protocol.AclAction_ACL_ACTION_DIAL)}})
			},
			"one more, as an activated grant": func(acl *protocol.AclRows) {
				acl.Rules = append(acl.Rules, &protocol.AclRule{RuleId: world.key("no such grant"), SrcAtoms: [][]byte{groupId}, Targets: []*protocol.AclTarget{{Atom: databaseId}},
					Actions: []uint32{uint32(protocol.AclAction_ACL_ACTION_DIAL)}, SourceRuleId: activated(acl).GetSourceRuleId()})
			},
			"one fewer":                func(acl *protocol.AclRows) { acl.Rules = acl.Rules[1:] },
			"a grant that ends later":  func(acl *protocol.AclRows) { activated(acl).Expires += 1 },
			"a rule for more subjects": func(acl *protocol.AclRows) { acl.Rules[0].SrcAtoms = append(acl.Rules[0].SrcAtoms, databaseId) },
		},
		"requests": {
			"others approve": func(acl *protocol.AclRows) { acl.Requests[0].ApproverAtoms = [][]byte{groupId} },
			"none":           func(acl *protocol.AclRows) { acl.Requests = nil },
		},
		"repos": {
			"one fewer":     func(acl *protocol.AclRows) { acl.Repos = acl.Repos[1:] },
			"another owner": func(acl *protocol.AclRows) { acl.Repos[0].OwnerMemberId = example.dana.Bytes() },
		},
		"bridge": {
			"an egress mode gone": func(acl *protocol.AclRows) { bridgeRows(acl, func(rows *bridge.BridgeRows) { rows.Egress = nil }) },
			"a route": func(acl *protocol.AclRows) {
				bridgeRows(acl, func(rows *bridge.BridgeRows) {
					rows.Routes = []*bridge.BridgeRouteRow{{RouteId: world.key("a route"), Advertiser: example.danaLaptop.Bytes(), RouteRuleIds: [][]byte{acl.Rules[0].GetRuleId()}}}
				})
			},
		},
		"audit":            {"a reader": func(acl *protocol.AclRows) { acl.Audit = &protocol.AclAudit{ReaderAtoms: [][]byte{groupId}} }},
		"suspensions":      {"none": func(acl *protocol.AclRows) { acl.Suspensions = nil }},
		"spent_grants":     {"none": func(acl *protocol.AclRows) { acl.SpentGrants = nil }},
		"evidence_default": {"one fewer": func(acl *protocol.AclRows) { acl.EvidenceDefault = acl.EvidenceDefault[1:] }},
		"compute_rows":     {"some": func(acl *protocol.AclRows) { acl.ComputeRows = &protocol.AclComputeRows{} }},
		"implicit_admission_tag_ids": {"one more": func(acl *protocol.AclRows) {
			acl.ImplicitAdmissionTagIds = append(acl.ImplicitAdmissionTagIds, databaseId)
		}},
	}
	honest := world.compile(t)
	if err := log.check(proto.Clone(honest).(*protocol.AclRows)); err != nil {
		t.Fatalf("the honest base: %v", err)
	}
	fields := (&protocol.AclRows{}).ProtoReflect().Descriptor().Fields()
	for i := range fields.Len() {
		name := string(fields.Get(i).Name())
		if len(changes[name]) == 0 {
			t.Errorf("AclRows.%s: who may change it in a base?", name)
		}
		for edit, change := range changes[name] {
			acl := proto.Clone(honest).(*protocol.AclRows)
			change(acl)
			if proto.Equal(acl, honest) {
				t.Errorf("%s: %s changes nothing", name, edit)
			}
			if err := log.check(acl); err == nil {
				t.Errorf("%s: %s passes", name, edit)
			}
		}
	}
}
