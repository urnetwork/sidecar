//go:build !ios_extension && !sidecar_http

// The signed listeners repo feature fence and its fixed ACL and group schema.

package sidecar

import (
	"errors"
	"slices"
	"testing"

	"google.golang.org/protobuf/proto"

	"github.com/urnetwork/sidecar/protocol"
	"github.com/urnetwork/sidecar/protocol/bridge"
)

// A new binary keeps the full feature off. A signed test base can exercise the exact creation gate in isolation.
func TestListenersRepoSignedFeatureFence(t *testing.T) {
	if AuthFeaturesImplemented()&AuthFeatureListeners != 0 {
		t.Fatal("the repo foundation alone must not activate listeners publishing or reach")
	}
	net := newTestConfigNet(t)
	net.log.authFeatures = AuthFeatureListeners
	repoId := testConfigId("listeners repo")
	create := func(id Id) *protocol.RepoCreate {
		return &protocol.RepoCreate{Header: net.header(), RepoId: id.Bytes(), Kind: protocol.RepoKind_REPO_KIND_LISTENERS}
	}
	net.mustRefuse(net.owner, bridge.SignedType_SIGNED_REPO_CREATE, create(repoId), ErrAuthFeatureOff)

	older := net.newReader()
	older.authFeatures = 0
	base := testFeatureBase(t, net, AuthFeatureListeners)
	verdict, err := net.log.Apply(base, net.source)
	if err != nil || !verdict.Accepted() {
		t.Fatalf("base setting listeners in the test log: %v, %v", verdict.Refusal, err)
	}
	net.statesAt[net.n], net.verdicts[net.n] = net.log.State(), verdict
	if _, err := older.Apply(base, net.source); !errors.Is(err, ErrConfigUpgradeRequired) {
		t.Fatalf("older reader did not hold at the feature base: %v", err)
	}

	net.mustPost(net.owner, bridge.SignedType_SIGNED_REPO_CREATE, create(repoId))
	net.mustRefuse(net.owner, bridge.SignedType_SIGNED_REPO_CREATE, create(testConfigId("second listeners repo")), ErrConfigRule)
	state := net.log.State()
	row := state.Repo(repoId)
	if row == nil || !aclListenersRepoRowFits(row) || row.GetKind() != protocol.RepoKind_REPO_KIND_LISTENERS ||
		!gkmGroupLeafRanked(row) || EvsRepoKindRecordClass(row.GetKind()) || GkmRepoKindTakesDeposits(row.GetKind()) {
		t.Fatalf("listeners repo schema differs: %v", row)
	}
	if err := GkmFormSignerAllowed(state, repoId, net.owner.sidecarId); err != nil {
		t.Fatalf("standing config writer cannot form the ownerless group: %v", err)
	}
	if !slices.Contains(state.RepoReaders(repoId), net.owner.sidecarId) {
		t.Fatal("config writer missing from the roster")
	}
	group := &MlsUrGroup{NetworkId: net.networkId, RepoId: repoId, Kind: row.GetKind()}
	if err := mlsCheckUrGroup(group); err != nil {
		t.Fatalf("ownerless group: %v", err)
	}
	group.OwnerMemberId = &net.ownerMemberId
	if err := mlsCheckUrGroup(group); err == nil {
		t.Fatal("owners must not be attached to listeners MLS groups")
	}
}

// The projection grants read to all admitted sidecars. It neither grants deposit nor widens writes by rule.
func TestListenersRepoAclUsesAdmissionAndFixedRights(t *testing.T) {
	cast := newAclStatementCast()
	fixture := cast.fixture
	kind := protocol.RepoKind_REPO_KIND_LISTENERS
	repoId := testConfigId("listeners repo")
	create := &protocol.RepoCreate{RepoId: repoId.Bytes(), Kind: kind}
	initial := fixture.state(t)
	for _, signerId := range []Id{cast.laptop, cast.agent} {
		if _, err := initial.CheckStatement(fixture.statement(bridge.SignedType_SIGNED_REPO_CREATE, create, signerId), nil); !errors.Is(err, ErrConfigAuthority) {
			t.Errorf("non-config writer create %s: %v", signerId, err)
		}
	}
	fixture.apply(t, initial, fixture.statement(bridge.SignedType_SIGNED_REPO_CREATE, create, cast.ownerDevice))
	ephemeral := fixture.device(cast.member)
	fixture.admission(ephemeral).Ephemeral = true
	parked := fixture.device(cast.member)
	fixture.view.parked[parked] = true
	suspended := fixture.device(cast.member)
	fixture.rows.Suspensions = append(fixture.rows.Suspensions, &protocol.AclSuspension{Subject: suspended.Bytes()})
	fixture.rule(autogroupAtoms(protocol.AclAutogroup_ACL_AUTOGROUP_SIDECAR),
		[]*protocol.AclTarget{aclRepoTarget(repoId), aclWildcardRepoTarget()},
		protocol.AclAction_ACL_ACTION_DEPOSIT, protocol.AclAction_ACL_ACTION_ADMIN)

	state := fixture.state(t)
	read, write, admin := AclEvsRead, AclEvsRead|AclEvsWrite, AclEvsRead|AclEvsWrite|AclEvsAdmin
	for _, test := range []struct {
		id     Id
		rights AclEvsRights
	}{
		{id: cast.ownerDevice, rights: admin},
		{id: cast.adminDevice, rights: admin},
		{id: cast.laptop, rights: write},
		{id: cast.phone, rights: write},
		{id: cast.agent, rights: write},
		{id: ephemeral, rights: write},
		{id: cast.pageWorker, rights: read},
		{id: cast.revoked, rights: 0},
		{id: parked, rights: 0},
		{id: suspended, rights: 0},
		{id: testConfigId("unadmitted listener reader"), rights: 0},
	} {
		for _, audience := range []AclTokenAudience{AclTokenAudienceEvs, AclTokenAudienceGkm} {
			if rights := aclTestRights(state, test.id, repoId, audience); rights != test.rights {
				t.Errorf("sidecar %s audience %d rights %b != %b", test.id, audience, rights, test.rights)
			}
		}
	}
	if decision := state.CheckRepoMember(repoId, AclRepoMember{SidecarId: cast.agent, Form: AclRepoMemberWrap}, aclTestNow); !decision.Allowed {
		t.Fatalf("admitted tagged sidecar should get a wrap: %v", decision)
	}
}

// No ACL statement or folded row can widen the singleton's fixed policy.
func TestListenersRepoRefusesRepoAdministration(t *testing.T) {
	cast := newAclStatementCast()
	fixture := cast.fixture
	kind := protocol.RepoKind_REPO_KIND_LISTENERS
	repoId := testConfigId("listeners repo")
	state, _ := fixture.apply(t, fixture.state(t), fixture.statement(bridge.SignedType_SIGNED_REPO_CREATE,
		&protocol.RepoCreate{RepoId: repoId.Bytes(), Kind: kind}, cast.ownerDevice))
	for _, test := range []struct {
		signedType bridge.SignedType
		body       proto.Message
	}{
		{signedType: bridge.SignedType_SIGNED_REPO_CREATE, body: &protocol.RepoCreate{RepoId: testConfigId("another listeners repo").Bytes(), Kind: kind}},
		{signedType: bridge.SignedType_SIGNED_REPO_ADMIN, body: &protocol.RepoAdmin{RepoId: repoId.Bytes(), SidecarId: cast.laptop.Bytes(), Change: protocol.RepoAdminChange_REPO_ADMIN_CHANGE_ADD}},
		{signedType: bridge.SignedType_SIGNED_REPO_GRANT, body: &protocol.RepoGrant{RepoId: repoId.Bytes(), Subject: cast.laptop.Bytes(), Role: protocol.RepoGrantRole_REPO_GRANT_ROLE_WRITER}},
		{signedType: bridge.SignedType_SIGNED_REPO_REVOKE, body: &protocol.RepoRevoke{RepoId: repoId.Bytes(), Subject: cast.laptop.Bytes()}},
		{signedType: bridge.SignedType_SIGNED_REPO_VERSIONING, body: &protocol.RepoVersioning{RepoId: repoId.Bytes(), Lock: protocol.RepoVersioningLock_REPO_VERSIONING_LOCK_LOCKED}},
		{signedType: bridge.SignedType_SIGNED_REPO_DELETE, body: &protocol.RepoDelete{RepoId: repoId.Bytes(), DeletionId: testConfigId("listeners deletion").Bytes()}},
	} {
		if _, err := state.CheckStatement(fixture.statement(test.signedType, test.body, cast.ownerDevice), nil); !errors.Is(err, ErrConfigRule) {
			t.Errorf("%s: %v", test.signedType, err)
		}
	}

	row := &protocol.AclRepo{RepoId: repoId.Bytes(), Kind: kind, OwnerMemberId: cast.owner.Bytes()}
	rows := proto.Clone(fixture.rows).(*protocol.AclRows)
	rows.Repos[0] = row
	if _, err := NewAclState(rows, fixture.view); err == nil {
		t.Fatal("the listener repo must remain ownerless at the projection boundary")
	}
}
