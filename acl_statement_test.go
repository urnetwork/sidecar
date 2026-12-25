// §8.8's statement rules on the fake view (T1): a table per statement of each allowed and refused signer, §22.5's
// non-admin RepoGrant and a config writer's RepoRevoke winning, an admin's vault EvsShare refused by a reader, Suspend
// and Unsuspend in both orders, FS-95's format-1 lock, and ReapplyStatement folding every statement type as
// ApplyStatement does from the body's verdict alone (QD-954). Then the same rules through TEAM's ConfigLog: a k-of-n
// Suspend by proposal, effects on §7's rows, and ReapplyStatement keeping a revocation past an authority change at
// every kind of reader, and folding one alike where its check refuses on the rebuilt rows. Pure, on every leg.

package sidecar

import (
	"bytes"
	"errors"
	"reflect"
	"slices"
	"testing"
	"time"

	"google.golang.org/protobuf/proto"

	"github.com/urnetwork/sidecar/protocol"
	"github.com/urnetwork/sidecar/protocol/bridge"
)

// One statement signed by one sidecar at the fixture's next position, at aclTestNow.
func (self *aclTestFixture) statement(signedType bridge.SignedType, body proto.Message, signer Id) *AclStatement {
	return &AclStatement{
		Type:    signedType,
		Body:    body,
		Signers: []ConfigSigner{{Kind: ConfigSignerSidecar, SidecarId: signer}},
		N:       self.next(),
		TimeMs:  aclTestNow.UnixMilli(),
	}
}

// A k-of-n statement, its signers already counted.
func (self *aclTestFixture) authorityStatement(signedType bridge.SignedType, body proto.Message, signers ...Id) *AclStatement {
	statement := self.statement(signedType, body, signers[0])
	statement.Signers = nil
	for _, signer := range signers {
		statement.Signers = append(statement.Signers, ConfigSigner{Kind: ConfigSignerSidecar, SidecarId: signer})
	}
	statement.Authority = true
	return statement
}

// Checks and folds a statement, failing the test unless it takes effect, and returns the next state over the same
// view.
func (self *aclTestFixture) apply(t *testing.T, state *AclState, statement *AclStatement) (*AclState, AclStatementEffect) {
	t.Helper()
	verdict, err := state.CheckStatement(statement, nil)
	if err != nil {
		t.Fatalf("%s: %v", statement.Type, err)
	}
	rows, effect, err := state.ApplyStatement(statement, verdict)
	if err != nil {
		t.Fatalf("%s fold: %v", statement.Type, err)
	}
	self.rows = rows
	return self.state(t), effect
}

// A refusal's class, the narrowest first, or nil.
func aclTestRefusal(err error) error {
	return testConfigRefusalClass(err)
}

// A member device of a member with a role, consented by the member's invite, and a config writer when its role signs
// config heads.
func (self *aclTestFixture) memberWithDevice(role bridge.MemberRole) (Id, Id) {
	memberId := self.member(role)
	device := self.invitedDevice(memberId)
	if configRoleInAdminSet(role) {
		self.view.configWriters[device] = true
	}
	return memberId, device
}

// The cast most tables share: an Owner and an Admin, each with a consented config writer device; a Member with a
// consented laptop and a second device its laptop admitted; a tagged agent the Member sponsors; a read_only device of
// the Admin; and a revoked device of the Member.
type aclStatementCast struct {
	fixture      *aclTestFixture
	owner        Id
	ownerDevice  Id
	admin        Id
	adminDevice  Id
	member       Id
	laptop       Id
	phone        Id
	agent        Id
	pageWorker   Id
	revoked      Id
	stranger     Id
	strangerUser Id
}

func newAclStatementCast() *aclStatementCast {
	fixture := newAclTestFixture()
	cast := &aclStatementCast{fixture: fixture}
	cast.owner, cast.ownerDevice = fixture.memberWithDevice(bridge.MemberRole_MEMBER_ROLE_OWNER)
	cast.admin, cast.adminDevice = fixture.memberWithDevice(bridge.MemberRole_MEMBER_ROLE_ADMIN)
	cast.member, cast.laptop = fixture.memberWithDevice(bridge.MemberRole_MEMBER_ROLE_MEMBER)
	cast.phone = fixture.device(cast.member, cast.laptop.Bytes())
	tagId := fixture.tag(cast.member)
	cast.agent = fixture.agent(cast.member, tagId)
	cast.pageWorker = fixture.device(cast.admin, cast.adminDevice.Bytes())
	fixture.admission(cast.pageWorker).Row.Capabilities = uint32(bridge.SidecarCapability_SIDECAR_CAPABILITY_READ_ONLY)
	cast.revoked = fixture.device(cast.member, cast.laptop.Bytes())
	fixture.admission(cast.revoked).Row.RevokedAt = fixture.next()
	cast.strangerUser, cast.stranger = fixture.memberWithDevice(bridge.MemberRole_MEMBER_ROLE_MEMBER)
	return cast
}

// A Suspend's or Unsuspend's ids.
func aclTestSuspendId(label string) []byte {
	return testConfigId("suspend " + label).Bytes()
}

// Suspend's signer classes: an admin over a member's devices, the owner or sponsor over its own, k of n over anyone,
// and for an AdminSet member's device no admin class; never a stranger, a read_only or revoked device, a repeated
// suspend_id or ids of the wrong size.
func TestAclSuspendSigners(t *testing.T) {
	cast := newAclStatementCast()
	state := cast.fixture.state(t)
	suspend := func(subject Id, label string) *bridge.Suspend {
		return &bridge.Suspend{Subject: subject.Bytes(), SuspendId: aclTestSuspendId(label)}
	}
	cases := []struct {
		name      string
		statement *AclStatement
		class     uint32
		refusal   error
	}{
		{name: "admin over a member's device", statement: cast.fixture.statement(bridge.SignedType_SIGNED_SUSPEND, suspend(cast.phone, "a"), cast.adminDevice), class: AclSuspendClassAdmin},
		{name: "owner over its own device", statement: cast.fixture.statement(bridge.SignedType_SIGNED_SUSPEND, suspend(cast.phone, "b"), cast.laptop), class: AclSuspendClassOwner},
		{name: "sponsor over its agent", statement: cast.fixture.statement(bridge.SignedType_SIGNED_SUSPEND, suspend(cast.agent, "c"), cast.laptop), class: AclSuspendClassOwner},
		{name: "admin over its agent too", statement: cast.fixture.statement(bridge.SignedType_SIGNED_SUSPEND, suspend(cast.agent, "d"), cast.ownerDevice), class: AclSuspendClassAdmin},
		{name: "admin over an AdminSet member's device", statement: cast.fixture.statement(bridge.SignedType_SIGNED_SUSPEND, suspend(cast.ownerDevice, "e"), cast.adminDevice), refusal: ErrConfigAuthority},
		{name: "owner over its own AdminSet device", statement: cast.fixture.statement(bridge.SignedType_SIGNED_SUSPEND, suspend(cast.adminDevice, "f"), cast.adminDevice), class: AclSuspendClassOwner},
		{name: "k of n over an AdminSet member's device", statement: cast.fixture.authorityStatement(bridge.SignedType_SIGNED_SUSPEND, suspend(cast.ownerDevice, "g"), cast.adminDevice, cast.laptop), class: AclSuspendClassAuthority},
		{name: "k of n with the subject among its signers", statement: cast.fixture.authorityStatement(bridge.SignedType_SIGNED_SUSPEND, suspend(cast.ownerDevice, "h"), cast.adminDevice, cast.ownerDevice), refusal: ErrConfigAuthority},
		{name: "a stranger", statement: cast.fixture.statement(bridge.SignedType_SIGNED_SUSPEND, suspend(cast.phone, "i"), cast.stranger), refusal: ErrConfigAuthority},
		{name: "a read_only device", statement: cast.fixture.statement(bridge.SignedType_SIGNED_SUSPEND, suspend(cast.phone, "j"), cast.pageWorker), refusal: ErrConfigReadOnly},
		{name: "a revoked device", statement: cast.fixture.statement(bridge.SignedType_SIGNED_SUSPEND, suspend(cast.phone, "k"), cast.revoked), refusal: ErrConfigAuthority},
		{name: "an unknown signer", statement: cast.fixture.statement(bridge.SignedType_SIGNED_SUSPEND, suspend(cast.phone, "l"), NewId()), refusal: ErrConfigSigner},
		{name: "an agent suspending another", statement: cast.fixture.statement(bridge.SignedType_SIGNED_SUSPEND, suspend(cast.phone, "m"), cast.agent), refusal: ErrConfigAuthority},
		{name: "a client subject by an admin", statement: cast.fixture.statement(bridge.SignedType_SIGNED_SUSPEND, suspend(NewId(), "n"), cast.adminDevice), class: AclSuspendClassAdmin},
		{name: "a short suspend_id", statement: cast.fixture.statement(bridge.SignedType_SIGNED_SUSPEND, &bridge.Suspend{Subject: cast.phone.Bytes(), SuspendId: []byte{1}}, cast.adminDevice), refusal: ErrConfigRule},
		{name: "a short subject", statement: cast.fixture.statement(bridge.SignedType_SIGNED_SUSPEND, &bridge.Suspend{Subject: []byte{1}, SuspendId: aclTestSuspendId("o")}, cast.adminDevice), refusal: ErrConfigRule},
	}
	for _, c := range cases {
		verdict, err := state.CheckStatement(c.statement, nil)
		if c.refusal != nil {
			if err == nil || aclTestRefusal(err) != c.refusal {
				t.Errorf("%s: %v, want %v", c.name, err, c.refusal)
			}
			continue
		}
		if err != nil || verdict.Class != c.class {
			t.Errorf("%s: %v, class %v, want %d", c.name, err, verdict, c.class)
		}
	}

	// a suspend_id in force is not taken twice
	state, _ = cast.fixture.apply(t, state, cast.fixture.statement(bridge.SignedType_SIGNED_SUSPEND, suspend(cast.phone, "twice"), cast.adminDevice))
	if _, err := state.CheckStatement(cast.fixture.statement(bridge.SignedType_SIGNED_SUSPEND, suspend(cast.phone, "twice"), cast.laptop), nil); !errors.Is(err, ErrConfigRule) {
		t.Errorf("a suspend_id in force again: %v", err)
	}
}

// Unsuspend lifts only its own suspend_id, from the class that suspended it or a higher one, never by the subject;
// a stale id lifts nothing; and Suspend and Unsuspend arrive in either order (§8.8).
func TestAclSuspendAndUnsuspendInBothOrders(t *testing.T) {
	cast := newAclStatementCast()
	fixture := cast.fixture
	state := fixture.state(t)
	suspend := &bridge.Suspend{Subject: cast.phone.Bytes(), SuspendId: aclTestSuspendId("admin")}
	unsuspend := &bridge.Unsuspend{Subject: cast.phone.Bytes(), SuspendId: aclTestSuspendId("admin")}

	// Unsuspend first: a stale id, a no-op that leaves the later Suspend in force
	verdict, err := state.CheckStatement(fixture.statement(bridge.SignedType_SIGNED_UNSUSPEND, unsuspend, cast.adminDevice), nil)
	if err != nil || verdict.Lifts {
		t.Fatalf("a stale Unsuspend: %v, %+v", err, verdict)
	}
	state, _ = fixture.apply(t, state, fixture.statement(bridge.SignedType_SIGNED_UNSUSPEND, unsuspend, cast.adminDevice))
	state, effect := fixture.apply(t, state, fixture.statement(bridge.SignedType_SIGNED_SUSPEND, suspend, cast.adminDevice))
	if !state.Suspended(cast.phone) || len(effect.SuspendedSubjectIds) != 1 {
		t.Fatal("the Suspend after a stale Unsuspend is not in force")
	}
	if access := state.EvsAccess(AclSidecarSubject(cast.phone), NewId(), AclTokenAudienceEvs, aclTestNow); access.Reason != AclReasonSuspended {
		t.Errorf("a suspended subject: %v", access.Reason)
	}
	suspension := state.Rows().GetSuspensions()[0]
	if suspension.GetSignerClass() != AclSuspendClassAdmin || !bytes.Equal(suspension.GetSigner(), cast.adminDevice.Bytes()) || suspension.GetAt() == 0 {
		t.Errorf("the suspension row %+v", suspension)
	}

	// lower class and the subject itself are refused; another id lifts nothing
	if _, err := state.CheckStatement(fixture.statement(bridge.SignedType_SIGNED_UNSUSPEND, unsuspend, cast.laptop), nil); !errors.Is(err, ErrConfigAuthority) {
		t.Errorf("the owner lifting an admin's Suspend: %v", err)
	}
	if _, err := state.CheckStatement(fixture.statement(bridge.SignedType_SIGNED_UNSUSPEND, unsuspend, cast.phone), nil); err == nil {
		t.Error("the subject lifted its own Suspend")
	}
	other := &bridge.Unsuspend{Subject: cast.phone.Bytes(), SuspendId: aclTestSuspendId("other")}
	state, effect = fixture.apply(t, state, fixture.statement(bridge.SignedType_SIGNED_UNSUSPEND, other, cast.ownerDevice))
	if !state.Suspended(cast.phone) || len(effect.UnsuspendedSubjectIds) != 0 {
		t.Error("an Unsuspend of another id lifted the Suspend")
	}

	// Suspend then Unsuspend: an admin's by an admin, and a k-of-n Suspend only by k of n
	state, effect = fixture.apply(t, state, fixture.statement(bridge.SignedType_SIGNED_UNSUSPEND, unsuspend, cast.ownerDevice))
	if state.Suspended(cast.phone) || len(effect.UnsuspendedSubjectIds) != 1 {
		t.Error("the Unsuspend did not lift its Suspend")
	}
	authoritySuspend := &bridge.Suspend{Subject: cast.phone.Bytes(), SuspendId: aclTestSuspendId("authority")}
	state, _ = fixture.apply(t, state, fixture.authorityStatement(bridge.SignedType_SIGNED_SUSPEND, authoritySuspend, cast.ownerDevice, cast.adminDevice))
	authorityUnsuspend := &bridge.Unsuspend{Subject: cast.phone.Bytes(), SuspendId: aclTestSuspendId("authority")}
	if _, err := state.CheckStatement(fixture.statement(bridge.SignedType_SIGNED_UNSUSPEND, authorityUnsuspend, cast.adminDevice), nil); !errors.Is(err, ErrConfigAuthority) {
		t.Errorf("an admin lifting k of n: %v", err)
	}
	state, _ = fixture.apply(t, state, fixture.authorityStatement(bridge.SignedType_SIGNED_UNSUSPEND, authorityUnsuspend, cast.ownerDevice, cast.adminDevice))
	if state.Suspended(cast.phone) {
		t.Error("k of n did not lift its own Suspend")
	}
}

// A grant activated for the Member's laptop, folded as ACL-M2-07 folds one: its rule, its subject's atom and its spent
// row, at a requests rule an admin approves.
func (self *aclStatementCast) activatedGrant(t *testing.T) ([]byte, []byte) {
	t.Helper()
	fixture := self.fixture
	requestId := testConfigId("requests rule").Bytes()
	fixture.rows.Requests = append(fixture.rows.Requests, &protocol.AclRequestRule{
		RuleId:        requestId,
		SrcAtoms:      [][]byte{AclAutogroupAtom(protocol.AclAutogroup_ACL_AUTOGROUP_MEMBER).Bytes()},
		Targets:       []*protocol.AclTarget{aclAutogroupTarget(protocol.AclAutogroup_ACL_AUTOGROUP_MEMBER)},
		Actions:       []uint32{uint32(protocol.AclAction_ACL_ACTION_DIAL)},
		ApproverAtoms: [][]byte{AclAutogroupAtom(protocol.AclAutogroup_ACL_AUTOGROUP_ADMIN).Bytes()},
	})
	grantId := bytes.Repeat([]byte{7}, 32)
	atom := AclDerivedAtom(AclDerivedAtomSidecar, self.laptop.Bytes())
	fixture.rows.Atoms = append(fixture.rows.Atoms, &protocol.AclAtom{Atom: atom.Bytes(), SidecarIds: [][]byte{self.laptop.Bytes()}})
	fixture.rows.Rules = append(fixture.rows.Rules, &protocol.AclRule{
		RuleId: grantId, SrcAtoms: [][]byte{atom.Bytes()}, Targets: []*protocol.AclTarget{aclSidecarTarget(self.stranger)},
		Actions: []uint32{uint32(protocol.AclAction_ACL_ACTION_DIAL)}, SourceRuleId: requestId,
	})
	fixture.rows.SpentGrants = append(fixture.rows.SpentGrants, &protocol.AclSpentGrant{GrantId: grantId, RetainUntilMs: 99})
	return grantId, requestId
}

// GrantRevoke: the grant's subject, an approver its requests rule names, or an admin; an id no active grant carries
// only by an admin, spent then for the network's life; never a stranger or a read_only device.
func TestAclGrantRevokeSigners(t *testing.T) {
	cast := newAclStatementCast()
	grantId, _ := cast.activatedGrant(t)
	state := cast.fixture.state(t)
	unknownId := bytes.Repeat([]byte{9}, 32)
	cases := []struct {
		name    string
		signer  Id
		grantId []byte
		refusal error
	}{
		{name: "the subject", signer: cast.laptop, grantId: grantId},
		{name: "an approver, an admin here", signer: cast.adminDevice, grantId: grantId},
		{name: "the owner, an admin", signer: cast.ownerDevice, grantId: grantId},
		{name: "a stranger", signer: cast.stranger, grantId: grantId, refusal: ErrConfigAuthority},
		{name: "the subject's other device", signer: cast.phone, grantId: grantId, refusal: ErrConfigAuthority},
		{name: "a read_only device", signer: cast.pageWorker, grantId: grantId, refusal: ErrConfigReadOnly},
		{name: "an unknown id by an admin", signer: cast.adminDevice, grantId: unknownId},
		{name: "an unknown id by the subject", signer: cast.laptop, grantId: unknownId, refusal: ErrConfigAuthority},
		{name: "a short id", signer: cast.adminDevice, grantId: []byte{1}, refusal: ErrConfigRule},
	}
	for _, c := range cases {
		_, err := state.CheckStatement(cast.fixture.statement(bridge.SignedType_SIGNED_GRANT_REVOKE, &bridge.GrantRevoke{GrantId: c.grantId}, c.signer), nil)
		if c.refusal == nil && err != nil || c.refusal != nil && aclTestRefusal(err) != c.refusal {
			t.Errorf("%s: %v, want %v", c.name, err, c.refusal)
		}
	}

	// the subject's revocation ends the grant and keeps its id spent with its activation's retention
	if reach := state.Reach(AclSidecarSubject(cast.laptop), AclSidecarSubject(cast.stranger), aclTestNow); !reach.Allowed {
		t.Fatalf("before the revoke: %v", reach.Reason)
	}
	state, _ = cast.fixture.apply(t, state, cast.fixture.statement(bridge.SignedType_SIGNED_GRANT_REVOKE, &bridge.GrantRevoke{GrantId: grantId}, cast.laptop))
	if reach := state.Reach(AclSidecarSubject(cast.laptop), AclSidecarSubject(cast.stranger), aclTestNow); reach.Allowed {
		t.Error("the revoked grant still reaches")
	}
	if spent := state.spentGrant(grantId); spent == nil || spent.GetRetainUntilMs() != 99 {
		t.Errorf("the spent row %+v", spent)
	}
	// an admin's revocation of an id never activated spends it for the network's life
	state, _ = cast.fixture.apply(t, state, cast.fixture.statement(bridge.SignedType_SIGNED_GRANT_REVOKE, &bridge.GrantRevoke{GrantId: unknownId}, cast.adminDevice))
	if spent := state.spentGrant(unknownId); spent == nil || spent.GetRetainUntilMs() != 0 {
		t.Errorf("the unknown id's spent row %+v", spent)
	}
}

// An owner-bound repo of the Member's, with its laptop as its admin and consented device.
func (self *aclStatementCast) vault() (Id, *protocol.AclRepo) {
	repoId, row := self.fixture.repo(protocol.RepoKind_REPO_KIND_VAULT, self.member)
	row.ConsentedSidecarIds = [][]byte{self.laptop.Bytes(), self.phone.Bytes()}
	row.Admins = []*protocol.AclRepoAdminRow{{SidecarId: self.laptop.Bytes(), Signer: self.laptop.Bytes(), At: 1}}
	return repoId, row
}

// EvsShare: only a consented device of the owner-bound repo's owner, so every reader refuses an admin's vault share
// (FS-85); never a general repo's, an expired one or a read_only device's.
func TestAclEvsShareSigners(t *testing.T) {
	cast := newAclStatementCast()
	vaultId, _ := cast.vault()
	generalId, _ := cast.fixture.repo(protocol.RepoKind_REPO_KIND_GENERAL, Id{})
	state := cast.fixture.state(t)
	share := func(repoId Id, expires int64) *protocol.EvsShare {
		return &protocol.EvsShare{RepoId: repoId.Bytes(), Subject: cast.stranger.Bytes(), Expires: expires}
	}
	cases := []struct {
		name    string
		signer  Id
		share   *protocol.EvsShare
		refusal error
	}{
		{name: "the owner's laptop", signer: cast.laptop, share: share(vaultId, 0)},
		{name: "the owner's phone, consented by the laptop", signer: cast.phone, share: share(vaultId, aclTestNow.Add(time.Hour).UnixMilli())},
		{name: "an admin", signer: cast.adminDevice, share: share(vaultId, 0), refusal: ErrConfigAuthority},
		{name: "the Owner of the network", signer: cast.ownerDevice, share: share(vaultId, 0), refusal: ErrConfigAuthority},
		{name: "the owner's agent", signer: cast.agent, share: share(vaultId, 0), refusal: ErrConfigAuthority},
		{name: "a general repo", signer: cast.laptop, share: share(generalId, 0), refusal: ErrConfigRule},
		{name: "expired when it lands", signer: cast.laptop, share: share(vaultId, aclTestNow.UnixMilli()), refusal: ErrConfigRule},
		{name: "an unknown repo", signer: cast.laptop, share: share(NewId(), 0), refusal: ErrConfigRule},
	}
	for _, c := range cases {
		_, err := state.CheckStatement(cast.fixture.statement(bridge.SignedType_SIGNED_EVS_SHARE, c.share, c.signer), nil)
		if c.refusal == nil && err != nil || c.refusal != nil && aclTestRefusal(err) != c.refusal {
			t.Errorf("%s: %v, want %v", c.name, err, c.refusal)
		}
	}

	// the owner's share opens exactly its repo to the subject, with its signer and position
	state, _ = cast.fixture.apply(t, state, cast.fixture.statement(bridge.SignedType_SIGNED_EVS_SHARE, share(vaultId, 0), cast.laptop))
	if rights := aclTestRights(state, cast.stranger, vaultId, AclTokenAudienceEvs); rights != AclEvsRead|AclEvsDeposit {
		t.Errorf("the shared subject: %b", rights)
	}
	shares := state.Repo(vaultId).GetShares()
	if len(shares) != 1 || !bytes.Equal(shares[0].GetSigner(), cast.laptop.Bytes()) || shares[0].GetAt() == 0 {
		t.Errorf("the share row %+v", shares)
	}
	// a reader refuses an admin's share the rows hold anyway (FS-85)
	cast.fixture.rows.Repos[0].Shares = []*protocol.AclRepoShareRow{{Subject: cast.stranger.Bytes(), Signer: cast.adminDevice.Bytes(), At: cast.fixture.next()}}
	if rights := aclTestRights(cast.fixture.state(t), cast.stranger, vaultId, AclTokenAudienceEvs); rights != 0 {
		t.Errorf("an admin's share opened the vault: %b", rights)
	}
}

// OwnerConfirm: a consented device of the confirmed sidecar's member, of another of its untagged devices; never an
// admin of another member, the device itself, a tagged or revoked one. Its effect names the signer, and it lists the
// device among the member's owner-bound repos' consented ids.
func TestAclOwnerConfirmSigners(t *testing.T) {
	cast := newAclStatementCast()
	vaultId, vault := cast.vault()
	adminAdmitted := cast.fixture.device(cast.member, cast.adminDevice.Bytes())
	vault.ConsentedSidecarIds = [][]byte{cast.laptop.Bytes()}
	state := cast.fixture.state(t)
	cases := []struct {
		name    string
		signer  Id
		target  Id
		refusal error
	}{
		{name: "the member's laptop", signer: cast.laptop, target: adminAdmitted},
		{name: "an admin", signer: cast.adminDevice, target: adminAdmitted, refusal: ErrConfigAuthority},
		{name: "the device itself", signer: cast.laptop, target: cast.laptop, refusal: ErrConfigRule},
		{name: "a tagged sidecar", signer: cast.laptop, target: cast.agent, refusal: ErrConfigRule},
		{name: "a revoked sidecar", signer: cast.laptop, target: cast.revoked, refusal: ErrConfigRule},
		{name: "another member's device", signer: cast.laptop, target: cast.stranger, refusal: ErrConfigAuthority},
		{name: "an unknown sidecar", signer: cast.laptop, target: NewId(), refusal: ErrConfigRule},
	}
	for _, c := range cases {
		_, err := state.CheckStatement(cast.fixture.statement(bridge.SignedType_SIGNED_OWNER_CONFIRM, &protocol.OwnerConfirm{SidecarId: c.target.Bytes()}, c.signer), nil)
		if c.refusal == nil && err != nil || c.refusal != nil && aclTestRefusal(err) != c.refusal {
			t.Errorf("%s: %v, want %v", c.name, err, c.refusal)
		}
	}
	state, effect := cast.fixture.apply(t, state, cast.fixture.statement(bridge.SignedType_SIGNED_OWNER_CONFIRM, &protocol.OwnerConfirm{SidecarId: adminAdmitted.Bytes()}, cast.laptop))
	if effect.OwnerConfirmed == nil || effect.OwnerConfirmed.SidecarId != adminAdmitted || effect.OwnerConfirmed.Signer != cast.laptop {
		t.Errorf("the effect %+v", effect.OwnerConfirmed)
	}
	if listed := state.Repo(vaultId).GetConsentedSidecarIds(); len(listed) != 2 || !bytes.Equal(listed[1], adminAdmitted.Bytes()) {
		t.Errorf("the vault's consented ids %x", listed)
	}
}

// §22.5: a non-admin's RepoGrant is refused, a repo admin's and a config writer's take effect, and none lands in an
// owner-bound repo, the directory or a deleted repo.
func TestAclRepoGrantSigners(t *testing.T) {
	cast := newAclStatementCast()
	fixture := cast.fixture
	repoId, row := fixture.repo(protocol.RepoKind_REPO_KIND_GENERAL, Id{})
	row.Admins = []*protocol.AclRepoAdminRow{{SidecarId: cast.laptop.Bytes(), Signer: cast.laptop.Bytes(), At: 1}}
	vaultId, _ := cast.vault()
	directoryId, _ := fixture.repo(protocol.RepoKind_REPO_KIND_DIRECTORY, Id{})
	deletedId, deleted := fixture.repo(protocol.RepoKind_REPO_KIND_RECORD, Id{})
	deleted.Admins = row.Admins
	deleted.Deletion = &protocol.AclRepoDeletionRow{DeletionId: NewId().Bytes(), DeletedAt: fixture.next()}
	state := fixture.state(t)
	grant := func(repoId Id, role protocol.RepoGrantRole) *protocol.RepoGrant {
		return &protocol.RepoGrant{RepoId: repoId.Bytes(), Subject: cast.stranger.Bytes(), Role: role}
	}
	reader := protocol.RepoGrantRole_REPO_GRANT_ROLE_READER
	cases := []struct {
		name    string
		signer  Id
		grant   *protocol.RepoGrant
		refusal error
	}{
		{name: "the repo admin", signer: cast.laptop, grant: grant(repoId, reader)},
		{name: "a config writer", signer: cast.adminDevice, grant: grant(repoId, reader)},
		{name: "a member who is neither", signer: cast.phone, grant: grant(repoId, reader), refusal: ErrConfigAuthority},
		{name: "a stranger", signer: cast.stranger, grant: grant(repoId, reader), refusal: ErrConfigAuthority},
		{name: "an owner-bound repo", signer: cast.laptop, grant: grant(vaultId, reader), refusal: ErrConfigRule},
		{name: "the directory", signer: cast.adminDevice, grant: grant(directoryId, reader), refusal: ErrConfigRule},
		{name: "a deleted repo", signer: cast.laptop, grant: grant(deletedId, reader), refusal: ErrConfigRule},
		{name: "no role", signer: cast.laptop, grant: grant(repoId, protocol.RepoGrantRole_REPO_GRANT_ROLE_UNSPECIFIED), refusal: ErrConfigRule},
		{name: "a read_only device", signer: cast.pageWorker, grant: grant(repoId, reader), refusal: ErrConfigReadOnly},
	}
	for _, c := range cases {
		_, err := state.CheckStatement(fixture.statement(bridge.SignedType_SIGNED_REPO_GRANT, c.grant, c.signer), nil)
		if c.refusal == nil && err != nil || c.refusal != nil && aclTestRefusal(err) != c.refusal {
			t.Errorf("%s: %v, want %v", c.name, err, c.refusal)
		}
	}
}

// §22.5: a config writer's RepoRevoke wins over a repo admin's grant and stands until a config writer grants the
// subject again; a repo admin's revoke takes the grant out without standing.
func TestAclConfigWritersRepoRevokeWins(t *testing.T) {
	cast := newAclStatementCast()
	fixture := cast.fixture
	repoId, row := fixture.repo(protocol.RepoKind_REPO_KIND_GENERAL, Id{})
	row.Admins = []*protocol.AclRepoAdminRow{{SidecarId: cast.laptop.Bytes(), Signer: cast.laptop.Bytes(), At: 1}}
	state := fixture.state(t)
	grant := &protocol.RepoGrant{RepoId: repoId.Bytes(), Subject: cast.stranger.Bytes(), Role: protocol.RepoGrantRole_REPO_GRANT_ROLE_READER}
	revoke := &protocol.RepoRevoke{RepoId: repoId.Bytes(), Subject: cast.stranger.Bytes()}
	reads := func(state *AclState) bool {
		return aclTestRights(state, cast.stranger, repoId, AclTokenAudienceEvs).Has(AclEvsRead)
	}

	state, _ = fixture.apply(t, state, fixture.statement(bridge.SignedType_SIGNED_REPO_GRANT, grant, cast.laptop))
	if !reads(state) {
		t.Fatal("the repo admin's grant opens nothing")
	}
	state, _ = fixture.apply(t, state, fixture.statement(bridge.SignedType_SIGNED_REPO_REVOKE, revoke, cast.adminDevice))
	if reads(state) || len(state.Repo(repoId).GetRevokes()) != 1 {
		t.Fatal("the config writer's revoke did not win or does not stand")
	}
	state, _ = fixture.apply(t, state, fixture.statement(bridge.SignedType_SIGNED_REPO_GRANT, grant, cast.laptop))
	if reads(state) {
		t.Error("a repo admin's grant lifted a config writer's standing revoke")
	}
	state, _ = fixture.apply(t, state, fixture.statement(bridge.SignedType_SIGNED_REPO_GRANT, grant, cast.ownerDevice))
	if !reads(state) || len(state.Repo(repoId).GetRevokes()) != 0 {
		t.Error("a config writer's grant did not lift the standing revoke")
	}
	state, _ = fixture.apply(t, state, fixture.statement(bridge.SignedType_SIGNED_REPO_REVOKE, revoke, cast.laptop))
	if reads(state) || len(state.Repo(repoId).GetRevokes()) != 0 {
		t.Error("a repo admin's revoke stood or left the grant")
	}
}

// In an owner-bound repo a RepoRevoke never names its owner or one of its owner's consented devices, a config
// writer's revoke of a share subject takes the share out and stands, and the owner's later EvsShare lifts it
// (plan-ACL-owner-bound-standing-revoke).
func TestAclOwnerBoundStandingRevoke(t *testing.T) {
	cast := newAclStatementCast()
	fixture := cast.fixture
	vaultId, _ := cast.vault()
	state := fixture.state(t)
	share := &protocol.EvsShare{RepoId: vaultId.Bytes(), Subject: cast.stranger.Bytes()}
	revoke := func(subject Id) *protocol.RepoRevoke {
		return &protocol.RepoRevoke{RepoId: vaultId.Bytes(), Subject: subject.Bytes()}
	}
	for _, subject := range []Id{cast.laptop, cast.phone, cast.member} {
		if _, err := state.CheckStatement(fixture.statement(bridge.SignedType_SIGNED_REPO_REVOKE, revoke(subject), cast.adminDevice), nil); !errors.Is(err, ErrConfigRule) {
			t.Errorf("a revoke of the owner's own: %v", err)
		}
	}
	state, _ = fixture.apply(t, state, fixture.statement(bridge.SignedType_SIGNED_EVS_SHARE, share, cast.laptop))
	state, _ = fixture.apply(t, state, fixture.statement(bridge.SignedType_SIGNED_REPO_REVOKE, revoke(cast.stranger), cast.adminDevice))
	if rights := aclTestRights(state, cast.stranger, vaultId, AclTokenAudienceEvs); rights != 0 || len(state.Repo(vaultId).GetRevokes()) != 1 {
		t.Fatalf("after the revoke: %b", rights)
	}
	state, _ = fixture.apply(t, state, fixture.statement(bridge.SignedType_SIGNED_EVS_SHARE, share, cast.phone))
	if rights := aclTestRights(state, cast.stranger, vaultId, AclTokenAudienceEvs); rights != AclEvsRead|AclEvsDeposit || len(state.Repo(vaultId).GetRevokes()) != 0 {
		t.Errorf("the owner's share after the revoke: %b", rights)
	}
}

// A config writer's standing RepoRevoke of a sidecar ends its read of an owner-bound repo however the owner's share
// names it, by a tag here, while the share's other subjects read on; an owner's share naming the sidecar lifts it.
func TestAclOwnerBoundRevokeVoidsAShareByTag(t *testing.T) {
	cast := newAclStatementCast()
	fixture := cast.fixture
	vaultId, _ := cast.vault()
	tagId := fixture.tag(cast.strangerUser)
	revoked, other := fixture.agent(cast.strangerUser, tagId), fixture.agent(cast.strangerUser, tagId)
	state := fixture.state(t)
	reads := func(sidecarId Id) bool {
		return aclTestRights(state, sidecarId, vaultId, AclTokenAudienceEvs).Has(AclEvsRead)
	}
	state, _ = fixture.apply(t, state, fixture.statement(bridge.SignedType_SIGNED_EVS_SHARE, &protocol.EvsShare{RepoId: vaultId.Bytes(), Subject: tagId.Bytes()}, cast.laptop))
	if !reads(revoked) || !reads(other) {
		t.Fatal("the share by tag opens nothing")
	}
	state, _ = fixture.apply(t, state, fixture.statement(bridge.SignedType_SIGNED_REPO_REVOKE, &protocol.RepoRevoke{RepoId: vaultId.Bytes(), Subject: revoked.Bytes()}, cast.adminDevice))
	if reads(revoked) || slices.Contains(state.RepoReaders(vaultId, aclTestNow), revoked) {
		t.Error("a share by tag outlived a config writer's revoke of the sidecar")
	}
	if !reads(other) {
		t.Error("the revoke ended another sidecar's share")
	}
	state, _ = fixture.apply(t, state, fixture.statement(bridge.SignedType_SIGNED_EVS_SHARE, &protocol.EvsShare{RepoId: vaultId.Bytes(), Subject: revoked.Bytes()}, cast.phone))
	if !reads(revoked) {
		t.Error("the owner's share naming the sidecar did not lift the revoke")
	}
}

// One Team inbox stands at a time: a deleted one is restored only while no other stands, at its check and at a base's
// re-application alike, so a network's rows always build.
func TestAclTeamInboxRestoreWhileAnotherStands(t *testing.T) {
	cast := newAclStatementCast()
	fixture := cast.fixture
	state := fixture.state(t)
	create := func() Id {
		t.Helper()
		repoId := NewId()
		state, _ = fixture.apply(t, state, fixture.statement(bridge.SignedType_SIGNED_REPO_CREATE,
			&protocol.RepoCreate{RepoId: repoId.Bytes(), Kind: protocol.RepoKind_REPO_KIND_GENERAL, Inbox: protocol.RepoInbox_REPO_INBOX_TEAM}, cast.adminDevice))
		return repoId
	}
	remove := func(repoId Id) *protocol.RepoRestore {
		t.Helper()
		deletionId := NewId()
		state, _ = fixture.apply(t, state, fixture.statement(bridge.SignedType_SIGNED_REPO_DELETE,
			&protocol.RepoDelete{RepoId: repoId.Bytes(), DeletionId: deletionId.Bytes()}, cast.adminDevice))
		return &protocol.RepoRestore{RepoId: repoId.Bytes(), DeletionId: deletionId.Bytes()}
	}
	first := create()
	restoreFirst := remove(first)
	second := create()
	restore := fixture.statement(bridge.SignedType_SIGNED_REPO_RESTORE, restoreFirst, cast.adminDevice)
	if _, err := state.CheckStatement(restore, nil); !errors.Is(err, ErrConfigRule) {
		t.Fatalf("a restore beside a standing Team inbox: %v", err)
	}
	if rows, _, err := state.ReapplyStatement(restore, aclBodyVerdict(restore)); !errors.Is(err, ErrConfigRule) {
		t.Fatalf("a restore re-applied beside a standing Team inbox: %v, %v", rows.GetRepos(), err)
	}
	remove(second)
	state, _ = fixture.apply(t, state, fixture.statement(bridge.SignedType_SIGNED_REPO_RESTORE, restoreFirst, cast.adminDevice))
	if !aclTeamInboxStands(state.Rows().GetRepos()) || !aclTestRights(state, cast.laptop, first, AclTokenAudienceEvs).Has(AclEvsRead|AclEvsWrite) {
		t.Error("the first Team inbox did not come back once the second was gone")
	}
}

// A signed inbox role selects group key and file slot behavior. Only a config writer creates the unique admin inbox.
func TestAclInboxCreationBindsItsRoleAndAuthority(t *testing.T) {
	cast := newAclStatementCast()
	fixture := cast.fixture
	state := fixture.state(t)
	statement := func(kind protocol.RepoKind, role protocol.RepoInbox, signer Id) *AclStatement {
		create := &protocol.RepoCreate{RepoId: NewId().Bytes(), Kind: kind, Inbox: role}
		return fixture.statement(bridge.SignedType_SIGNED_REPO_CREATE, create, signer)
	}
	for _, invalid := range []*AclStatement{
		statement(protocol.RepoKind_REPO_KIND_MAILBOX, protocol.RepoInbox_REPO_INBOX_GROUP, cast.laptop),
		statement(protocol.RepoKind_REPO_KIND_GENERAL, protocol.RepoInbox(18), cast.laptop),
		statement(protocol.RepoKind_REPO_KIND_GENERAL, protocol.RepoInbox_REPO_INBOX_ADMIN, cast.laptop),
	} {
		if _, err := state.CheckStatement(invalid, nil); err == nil {
			t.Fatalf("invalid inbox creation accepted: %v", invalid.Body)
		}
	}
	group := statement(protocol.RepoKind_REPO_KIND_GENERAL, protocol.RepoInbox_REPO_INBOX_GROUP, cast.laptop)
	state, _ = fixture.apply(t, state, group)
	row := state.Repo(Id(group.Body.(*protocol.RepoCreate).GetRepoId()))
	if !AclRepoIsInbox(row) || !gkmRepoTakesDeposits(row) || !evsRepoSlotKeyed(row) {
		t.Fatalf("group inbox lost its drop key or file slots: %v", row)
	}
	plain := &protocol.AclRepo{Kind: protocol.RepoKind_REPO_KIND_GENERAL}
	if AclRepoIsInbox(plain) || gkmRepoTakesDeposits(plain) || evsRepoSlotKeyed(plain) {
		t.Fatal("a general repo without an inbox role was treated as mail")
	}
	admin := statement(protocol.RepoKind_REPO_KIND_GENERAL, protocol.RepoInbox_REPO_INBOX_ADMIN, cast.adminDevice)
	state, _ = fixture.apply(t, state, admin)
	second := statement(protocol.RepoKind_REPO_KIND_GENERAL, protocol.RepoInbox_REPO_INBOX_ADMIN, cast.ownerDevice)
	if _, err := state.CheckStatement(second, nil); !errors.Is(err, ErrConfigRule) {
		t.Fatalf("second admin inbox: %v", err)
	}
}

// Creating a vault keeps the signed compute policy when its statement folds or
// is replayed on a base.
func TestAclRepoCreatePreservesComputeRows(t *testing.T) {
	cast := newAclStatementCast()
	fixture := cast.fixture
	compute := &protocol.AclComputeRows{SearchEnabled: true, SearchDayMax: 6}
	expected := proto.CloneOf(compute)
	fixture.rows.ComputeRows = compute
	state := fixture.state(t)
	create := fixture.statement(bridge.SignedType_SIGNED_REPO_CREATE,
		&protocol.RepoCreate{RepoId: NewId().Bytes(), Kind: protocol.RepoKind_REPO_KIND_VAULT}, cast.ownerDevice)
	verdict, err := state.CheckStatement(create, nil)
	if err != nil {
		t.Fatal(err)
	}
	folded, _, err := state.ApplyStatement(create, verdict)
	if err != nil || !proto.Equal(folded.GetComputeRows(), expected) {
		t.Fatalf("apply RepoCreate returned compute rows %v, want %v: %v", folded.GetComputeRows(), expected, err)
	}
	replayed, _, err := state.ReapplyStatement(create, aclBodyVerdict(create))
	if err != nil || !proto.Equal(replayed.GetComputeRows(), expected) || !proto.Equal(state.ComputeRows(), expected) {
		t.Fatalf("replay RepoCreate returned compute rows %v, base %v, want %v: %v", replayed.GetComputeRows(), state.ComputeRows(), expected, err)
	}
}

// RepoCreate by kind: a member device makes a general repo and becomes its admin; a tagged agent only under an admin
// rule; a config writer makes the team record, mailcfg and one directory; an owner-bound repo by a consented device of
// its owner, listing the owner's consented devices; never the config or a repo the rows hold.
func TestAclRepoCreateSigners(t *testing.T) {
	cast := newAclStatementCast()
	fixture := cast.fixture
	existingId, _ := fixture.repo(protocol.RepoKind_REPO_KIND_GENERAL, Id{})
	adminRuleAgent := cast.fixture.agent(cast.member, fixture.tag(cast.member))
	fixture.rule([]Id{fixture.sidecarAtom(adminRuleAgent)}, []*protocol.AclTarget{aclWildcardRepoTarget()}, protocol.AclAction_ACL_ACTION_ADMIN)
	state := fixture.state(t)
	create := func(kind protocol.RepoKind) *protocol.RepoCreate {
		return &protocol.RepoCreate{RepoId: NewId().Bytes(), Kind: kind}
	}
	cases := []struct {
		name    string
		signer  Id
		create  *protocol.RepoCreate
		refusal error
	}{
		{name: "general by a member device", signer: cast.phone, create: create(protocol.RepoKind_REPO_KIND_GENERAL)},
		{name: "record by a tagged agent", signer: cast.agent, create: create(protocol.RepoKind_REPO_KIND_RECORD), refusal: ErrConfigAuthority},
		{name: "record by a tagged agent under an admin rule", signer: adminRuleAgent, create: create(protocol.RepoKind_REPO_KIND_RECORD)},
		{name: "team record by a config writer", signer: cast.adminDevice, create: create(protocol.RepoKind_REPO_KIND_TEAM_RECORD)},
		{name: "team record by a member", signer: cast.laptop, create: create(protocol.RepoKind_REPO_KIND_TEAM_RECORD), refusal: ErrConfigAuthority},
		{name: "mailcfg by a config writer", signer: cast.ownerDevice, create: create(protocol.RepoKind_REPO_KIND_MAILCFG)},
		{name: "a vault by its owner's consented device", signer: cast.laptop, create: create(protocol.RepoKind_REPO_KIND_VAULT)},
		{name: "a vault by an agent", signer: cast.agent, create: create(protocol.RepoKind_REPO_KIND_VAULT), refusal: ErrConfigAuthority},
		{name: "the directory by a config writer", signer: cast.ownerDevice, create: create(protocol.RepoKind_REPO_KIND_DIRECTORY)},
		{name: "the directory by a member", signer: cast.laptop, create: create(protocol.RepoKind_REPO_KIND_DIRECTORY), refusal: ErrConfigAuthority},
		{name: "the config", signer: cast.ownerDevice, create: create(protocol.RepoKind_REPO_KIND_CONFIG), refusal: ErrConfigRule},
		{name: "a repo the rows hold", signer: cast.laptop, create: &protocol.RepoCreate{RepoId: existingId.Bytes(), Kind: protocol.RepoKind_REPO_KIND_GENERAL}, refusal: ErrConfigRule},
		{name: "no kind", signer: cast.laptop, create: create(protocol.RepoKind_REPO_KIND_UNSPECIFIED), refusal: ErrConfigRule},
		{name: "the wildcard id", signer: cast.laptop, create: &protocol.RepoCreate{RepoId: make([]byte, 16), Kind: protocol.RepoKind_REPO_KIND_GENERAL}, refusal: ErrConfigRule},
	}
	for _, c := range cases {
		_, err := state.CheckStatement(fixture.statement(bridge.SignedType_SIGNED_REPO_CREATE, c.create, c.signer), nil)
		if c.refusal == nil && err != nil || c.refusal != nil && aclTestRefusal(err) != c.refusal {
			t.Errorf("%s: %v, want %v", c.name, err, c.refusal)
		}
	}

	vault := create(protocol.RepoKind_REPO_KIND_VAULT)
	state, _ = fixture.apply(t, state, fixture.statement(bridge.SignedType_SIGNED_REPO_CREATE, vault, cast.laptop))
	row := state.Repo(Id(vault.GetRepoId()))
	if Id(row.GetOwnerMemberId()) != cast.member || len(row.GetAdmins()) != 1 || !bytes.Equal(row.GetAdmins()[0].GetSidecarId(), cast.laptop.Bytes()) ||
		len(row.GetConsentedSidecarIds()) != 2 {
		t.Errorf("the vault's row %+v", row)
	}
	if rights := aclTestRights(state, cast.phone, Id(vault.GetRepoId()), AclTokenAudienceEvs); rights != AclEvsRead|AclEvsWrite|AclEvsDeposit {
		t.Errorf("the owner's phone in its new vault: %b", rights)
	}
	directory := create(protocol.RepoKind_REPO_KIND_DIRECTORY)
	state, _ = fixture.apply(t, state, fixture.statement(bridge.SignedType_SIGNED_REPO_CREATE, directory, cast.ownerDevice))
	second := create(protocol.RepoKind_REPO_KIND_DIRECTORY)
	if _, err := state.CheckStatement(fixture.statement(bridge.SignedType_SIGNED_REPO_CREATE, second, cast.adminDevice), nil); !errors.Is(err, ErrConfigRule) {
		t.Errorf("a second directory: %v", err)
	}
	// a deleted one leaves room for the next, and comes back no more beside it
	deletionId := NewId().Bytes()
	state, _ = fixture.apply(t, state, fixture.statement(bridge.SignedType_SIGNED_REPO_DELETE, &protocol.RepoDelete{RepoId: directory.GetRepoId(), DeletionId: deletionId}, cast.adminDevice))
	restore := &protocol.RepoRestore{RepoId: directory.GetRepoId(), DeletionId: deletionId}
	if _, err := state.CheckStatement(fixture.statement(bridge.SignedType_SIGNED_REPO_RESTORE, restore, cast.adminDevice), nil); err != nil {
		t.Errorf("a restore of the only directory: %v", err)
	}
	state, _ = fixture.apply(t, state, fixture.statement(bridge.SignedType_SIGNED_REPO_CREATE, second, cast.adminDevice))
	if _, err := state.CheckStatement(fixture.statement(bridge.SignedType_SIGNED_REPO_RESTORE, restore, cast.adminDevice), nil); !errors.Is(err, ErrConfigRule) {
		t.Errorf("a restore beside the next directory: %v", err)
	}
}

// The config repo's row is the state's own (QD-719), so with no row in the rows a RepoCreate of the Genesis's config
// repo is a second one, whatever kind it asks, and every access-log statement naming the config is refused: no
// statement moves the config onto another kind's rules or gives it an admin, a grant or a deletion.
func TestAclNoStatementMovesTheConfigRepo(t *testing.T) {
	cast := newAclStatementCast()
	fixture := cast.fixture
	configId := fixture.configRepo(Id{}, Id{})
	state := fixture.state(t)
	if len(state.Rows().GetRepos()) != 0 {
		t.Fatalf("the rows hold %d repos", len(state.Rows().GetRepos()))
	}
	for kind := protocol.RepoKind_REPO_KIND_GENERAL; kind <= protocol.RepoKind_REPO_KIND_SECRET; kind += 1 {
		for _, signer := range []Id{cast.ownerDevice, cast.laptop} {
			create := &protocol.RepoCreate{RepoId: configId.Bytes(), Kind: kind}
			_, err := state.CheckStatement(fixture.statement(bridge.SignedType_SIGNED_REPO_CREATE, create, signer), nil)
			if aclTestRefusal(err) != ErrConfigRule {
				t.Errorf("a RepoCreate of the config repo as %s: %v", kind, err)
			}
		}
	}
	statements := []struct {
		name       string
		signedType bridge.SignedType
		body       proto.Message
	}{
		{name: "RepoAdmin", signedType: bridge.SignedType_SIGNED_REPO_ADMIN, body: &protocol.RepoAdmin{RepoId: configId.Bytes(), SidecarId: cast.laptop.Bytes(),
			Change: protocol.RepoAdminChange_REPO_ADMIN_CHANGE_ADD}},
		{name: "RepoGrant", signedType: bridge.SignedType_SIGNED_REPO_GRANT, body: &protocol.RepoGrant{
			RepoId: configId.Bytes(), Subject: cast.laptop.Bytes(), Role: protocol.RepoGrantRole_REPO_GRANT_ROLE_WRITER}},
		{name: "RepoRevoke", signedType: bridge.SignedType_SIGNED_REPO_REVOKE, body: &protocol.RepoRevoke{RepoId: configId.Bytes(), Subject: cast.laptop.Bytes()}},
		{name: "RepoDelete", signedType: bridge.SignedType_SIGNED_REPO_DELETE, body: &protocol.RepoDelete{RepoId: configId.Bytes(), DeletionId: NewId().Bytes()}},
	}
	for _, c := range statements {
		_, err := state.CheckStatement(fixture.statement(c.signedType, c.body, cast.ownerDevice), nil)
		if aclTestRefusal(err) != ErrConfigRule {
			t.Errorf("%s of the config repo: %v", c.name, err)
		}
	}
}

// RepoAdmin: a repo admin or a config writer adds and removes; never an add in the directory; in an owner-bound repo
// an add only by a consented device of its owner, of one.
func TestAclRepoAdminSigners(t *testing.T) {
	cast := newAclStatementCast()
	fixture := cast.fixture
	repoId, row := fixture.repo(protocol.RepoKind_REPO_KIND_GENERAL, Id{})
	row.Admins = []*protocol.AclRepoAdminRow{{SidecarId: cast.laptop.Bytes(), Signer: cast.laptop.Bytes(), At: 1}}
	vaultId, _ := cast.vault()
	directoryId, _ := fixture.repo(protocol.RepoKind_REPO_KIND_DIRECTORY, Id{})
	state := fixture.state(t)
	admin := func(repoId Id, sidecarId Id, change protocol.RepoAdminChange) *protocol.RepoAdmin {
		return &protocol.RepoAdmin{RepoId: repoId.Bytes(), SidecarId: sidecarId.Bytes(), Change: change}
	}
	add, remove := protocol.RepoAdminChange_REPO_ADMIN_CHANGE_ADD, protocol.RepoAdminChange_REPO_ADMIN_CHANGE_REMOVE
	cases := []struct {
		name    string
		signer  Id
		admin   *protocol.RepoAdmin
		refusal error
	}{
		{name: "the repo admin adds", signer: cast.laptop, admin: admin(repoId, cast.phone, add)},
		{name: "a config writer removes", signer: cast.adminDevice, admin: admin(repoId, cast.laptop, remove)},
		{name: "a member adds", signer: cast.phone, admin: admin(repoId, cast.phone, add), refusal: ErrConfigAuthority},
		{name: "an add in the directory", signer: cast.ownerDevice, admin: admin(directoryId, cast.phone, add), refusal: ErrConfigRule},
		{name: "the owner's phone adds itself to its vault", signer: cast.phone, admin: admin(vaultId, cast.phone, add)},
		{name: "a config writer adds to a vault", signer: cast.adminDevice, admin: admin(vaultId, cast.adminDevice, add), refusal: ErrConfigAuthority},
		{name: "the owner adds an admin's device to its vault", signer: cast.laptop, admin: admin(vaultId, cast.adminDevice, add), refusal: ErrConfigRule},
		{name: "a config writer removes from a vault", signer: cast.adminDevice, admin: admin(vaultId, cast.laptop, remove)},
		{name: "an add of an unknown sidecar", signer: cast.laptop, admin: admin(repoId, NewId(), add), refusal: ErrConfigRule},
		{name: "no change", signer: cast.laptop, admin: admin(repoId, cast.phone, protocol.RepoAdminChange_REPO_ADMIN_CHANGE_UNSPECIFIED), refusal: ErrConfigRule},
	}
	for _, c := range cases {
		_, err := state.CheckStatement(fixture.statement(bridge.SignedType_SIGNED_REPO_ADMIN, c.admin, c.signer), nil)
		if c.refusal == nil && err != nil || c.refusal != nil && aclTestRefusal(err) != c.refusal {
			t.Errorf("%s: %v, want %v", c.name, err, c.refusal)
		}
	}
	state, _ = fixture.apply(t, state, fixture.statement(bridge.SignedType_SIGNED_REPO_ADMIN, admin(repoId, cast.phone, add), cast.laptop))
	if rights := aclTestRights(state, cast.phone, repoId, AclTokenAudienceEvs); !rights.Has(AclEvsAdmin) {
		t.Errorf("the added admin: %b", rights)
	}
	state, _ = fixture.apply(t, state, fixture.statement(bridge.SignedType_SIGNED_REPO_ADMIN, admin(repoId, cast.phone, remove), cast.adminDevice))
	if rights := aclTestRights(state, cast.phone, repoId, AclTokenAudienceEvs); rights.Has(AclEvsAdmin) {
		t.Errorf("the removed admin: %b", rights)
	}
}

// RepoDelete by a repo admin, folded with its entry's time (QD-743), and RepoRestore of its deletion_id within 7 days of
// that time, the window's last millisecond included, judged from the row alone, since the fixture's view keeps no log:
// never a RepoDelete with now, another deletion's id, a row carrying no time, or past the window.
func TestAclRepoDeleteAndRestore(t *testing.T) {
	cast := newAclStatementCast()
	fixture := cast.fixture
	repoId, row := fixture.repo(protocol.RepoKind_REPO_KIND_GENERAL, Id{})
	row.Admins = []*protocol.AclRepoAdminRow{{SidecarId: cast.laptop.Bytes(), Signer: cast.laptop.Bytes(), At: 1}}
	state := fixture.state(t)
	deletionId := NewId().Bytes()
	deletion := &protocol.RepoDelete{RepoId: repoId.Bytes(), DeletionId: deletionId}
	if _, err := state.CheckStatement(fixture.statement(bridge.SignedType_SIGNED_REPO_DELETE, deletion, cast.ownerDevice), nil); !errors.Is(err, ErrConfigAuthority) {
		t.Errorf("a config writer that is no repo admin deletes: %v", err)
	}
	statement := fixture.statement(bridge.SignedType_SIGNED_REPO_DELETE, deletion, cast.laptop)
	statement.TimeMs = aclTestNow.Add(-time.Hour).UnixMilli()
	state, _ = fixture.apply(t, state, statement)
	if row := state.Repo(repoId).GetDeletion(); row.GetDeletedAt() != statement.N || row.GetDeletedTimeMs() != statement.TimeMs {
		t.Fatalf("the deletion row %+v", row)
	}
	// its admin keeps admin alone, which §11.12's DELETE and restore take, and no one else holds anything (QD-880)
	if rights := aclTestRights(state, cast.laptop, repoId, AclTokenAudienceEvs); rights != AclEvsAdmin {
		t.Errorf("a deleted repo's admin: %b", rights)
	}
	if rights := aclTestRights(state, cast.phone, repoId, AclTokenAudienceEvs); rights != 0 {
		t.Errorf("a deleted repo, to a sidecar that is no admin of it: %b", rights)
	}

	window := DefaultAclAccessLogSettings().RepoRestoreWindow.Milliseconds()
	restore := &protocol.RepoRestore{RepoId: repoId.Bytes(), DeletionId: deletionId}
	restoreAt := func(timeMs int64, signer Id) *AclStatement {
		restoreStatement := fixture.statement(bridge.SignedType_SIGNED_REPO_RESTORE, restore, signer)
		restoreStatement.TimeMs = timeMs
		return restoreStatement
	}
	cases := []struct {
		name      string
		statement *AclStatement
		refusal   error
	}{
		{name: "a millisecond past 7 days", statement: restoreAt(statement.TimeMs+window+1, cast.laptop), refusal: ErrConfigRule},
		{name: "another deletion", statement: fixture.statement(bridge.SignedType_SIGNED_REPO_RESTORE, &protocol.RepoRestore{RepoId: repoId.Bytes(), DeletionId: NewId().Bytes()}, cast.laptop), refusal: ErrConfigRule},
		{name: "not a repo admin", statement: restoreAt(statement.TimeMs+time.Hour.Milliseconds(), cast.phone), refusal: ErrConfigAuthority},
		{name: "within 7 days", statement: restoreAt(statement.TimeMs+time.Hour.Milliseconds(), cast.laptop)},
		{name: "the window's last millisecond", statement: restoreAt(statement.TimeMs+window, cast.laptop)},
	}
	for _, c := range cases {
		_, err := state.CheckStatement(c.statement, nil)
		if c.refusal == nil && err != nil || c.refusal != nil && aclTestRefusal(err) != c.refusal {
			t.Errorf("%s: %v, want %v", c.name, err, c.refusal)
		}
	}

	// a deletion row with no time, which no fold writes, cannot be dated, so its restore is refused as missing
	undatedRows := proto.Clone(fixture.rows).(*protocol.AclRows)
	for _, repo := range undatedRows.GetRepos() {
		if bytes.Equal(repo.GetRepoId(), repoId.Bytes()) {
			repo.Deletion.DeletedTimeMs = 0
		}
	}
	undated, err := NewAclState(undatedRows, fixture.view)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := undated.CheckStatement(restoreAt(statement.TimeMs+time.Hour.Milliseconds(), cast.laptop), nil); !errors.Is(err, ErrConfigRuleMissing) {
		t.Errorf("a restore whose delete the row does not date: %v", err)
	}

	state, _ = fixture.apply(t, state, restoreAt(statement.TimeMs+time.Hour.Milliseconds(), cast.laptop))
	if rights := aclTestRights(state, cast.laptop, repoId, AclTokenAudienceEvs); !rights.Has(AclEvsAdmin) {
		t.Errorf("a restored repo: %b", rights)
	}
	// a RepoDelete with now is never restored
	nowDeletion := &protocol.RepoDelete{RepoId: repoId.Bytes(), DeletionId: NewId().Bytes(), Now: true}
	state, _ = fixture.apply(t, state, fixture.statement(bridge.SignedType_SIGNED_REPO_DELETE, nowDeletion, cast.laptop))
	if _, err := state.CheckStatement(fixture.statement(bridge.SignedType_SIGNED_REPO_RESTORE, &protocol.RepoRestore{RepoId: repoId.Bytes(), DeletionId: nowDeletion.GetDeletionId()}, cast.laptop), nil); !errors.Is(err, ErrConfigRule) {
		t.Errorf("a restore of a delete with now: %v", err)
	}
}

// FS-95's format-1 case: a RepoVersioning's signer is verified, its lock folded, and nothing enforced: every right on
// the repo stays as it was, its rules skipped unread.
func TestAclRepoVersioningFoldsTheLockAndEnforcesNothing(t *testing.T) {
	cast := newAclStatementCast()
	fixture := cast.fixture
	repoId, row := fixture.repo(protocol.RepoKind_REPO_KIND_GENERAL, Id{})
	row.Admins = []*protocol.AclRepoAdminRow{{SidecarId: cast.laptop.Bytes(), Signer: cast.laptop.Bytes(), At: 1}}
	vaultId, _ := cast.vault()
	state := fixture.state(t)
	versioning := func(repoId Id, lock protocol.RepoVersioningLock) *protocol.RepoVersioning {
		return &protocol.RepoVersioning{RepoId: repoId.Bytes(), Lock: lock, SealedRules: []byte("sealed rules no format-1 reader opens")}
	}
	locked := protocol.RepoVersioningLock_REPO_VERSIONING_LOCK_LOCKED
	cases := []struct {
		name       string
		signer     Id
		versioning *protocol.RepoVersioning
		refusal    error
	}{
		{name: "the repo admin", signer: cast.laptop, versioning: versioning(repoId, locked)},
		{name: "a config writer", signer: cast.adminDevice, versioning: versioning(repoId, locked)},
		{name: "a member", signer: cast.phone, versioning: versioning(repoId, locked), refusal: ErrConfigAuthority},
		{name: "the vault's owner", signer: cast.phone, versioning: versioning(vaultId, locked)},
		{name: "a config writer on a vault", signer: cast.adminDevice, versioning: versioning(vaultId, locked), refusal: ErrConfigAuthority},
		{name: "no lock", signer: cast.laptop, versioning: versioning(repoId, protocol.RepoVersioningLock_REPO_VERSIONING_LOCK_UNSPECIFIED), refusal: ErrConfigRule},
	}
	for _, c := range cases {
		_, err := state.CheckStatement(fixture.statement(bridge.SignedType_SIGNED_REPO_VERSIONING, c.versioning, c.signer), nil)
		if c.refusal == nil && err != nil || c.refusal != nil && aclTestRefusal(err) != c.refusal {
			t.Errorf("%s: %v, want %v", c.name, err, c.refusal)
		}
	}
	before := aclTestRights(state, cast.laptop, repoId, AclTokenAudienceEvs)
	state, _ = fixture.apply(t, state, fixture.statement(bridge.SignedType_SIGNED_REPO_VERSIONING, versioning(repoId, locked), cast.laptop))
	if state.Repo(repoId).GetLock() != locked {
		t.Error("the lock did not fold")
	}
	if after := aclTestRights(state, cast.laptop, repoId, AclTokenAudienceEvs); after != before {
		t.Errorf("a format-1 lock changed rights: %b to %b", before, after)
	}
	state, _ = fixture.apply(t, state, fixture.statement(bridge.SignedType_SIGNED_REPO_VERSIONING, versioning(repoId, protocol.RepoVersioningLock_REPO_VERSIONING_LOCK_UNLOCKED), cast.adminDevice))
	if state.Repo(repoId).GetLock() != protocol.RepoVersioningLock_REPO_VERSIONING_LOCK_UNLOCKED {
		t.Error("the newest RepoVersioning's lock did not win")
	}
}

// Every acl statement refuses a body of another type, k-of-n signers on a type that takes none, and the audit
// statements until ACL-M6-02.
func TestAclStatementShapeRefusals(t *testing.T) {
	cast := newAclStatementCast()
	state := cast.fixture.state(t)
	cases := []struct {
		name      string
		statement *AclStatement
		refusal   error
	}{
		{name: "a body of another type", statement: cast.fixture.statement(bridge.SignedType_SIGNED_REPO_GRANT, &protocol.RepoRevoke{}, cast.laptop), refusal: ErrConfigRule},
		{name: "k of n on a RepoGrant", statement: cast.fixture.authorityStatement(bridge.SignedType_SIGNED_REPO_GRANT, &protocol.RepoGrant{}, cast.laptop, cast.ownerDevice), refusal: ErrConfigRule},
		{name: "one signer's AuditOptIn", statement: cast.fixture.statement(bridge.SignedType_SIGNED_AUDIT_OPT_IN, &protocol.AuditOptIn{}, cast.ownerDevice), refusal: ErrConfigAuthority},
		{name: "two signers on one statement", statement: &AclStatement{Type: bridge.SignedType_SIGNED_REPO_GRANT, Body: &protocol.RepoGrant{},
			Signers: []ConfigSigner{{Kind: ConfigSignerSidecar, SidecarId: cast.laptop}, {Kind: ConfigSignerSidecar, SidecarId: cast.phone}}}, refusal: ErrConfigRule},
		{name: "a recovery key's signature", statement: &AclStatement{Type: bridge.SignedType_SIGNED_REPO_GRANT, Body: &protocol.RepoGrant{},
			Signers: []ConfigSigner{{Kind: ConfigSignerRecovery, MemberId: cast.member}}}, refusal: ErrConfigSigner},
	}
	for _, c := range cases {
		if _, err := state.CheckStatement(c.statement, nil); aclTestRefusal(err) != c.refusal {
			t.Errorf("%s: %v, want %v", c.name, err, c.refusal)
		}
	}
}

// ReapplyStatement, given only what a statement's body and signers give (aclBodyVerdict), reaches the AclRows and the
// effect ApplyStatement reaches on the check's verdict, byte for byte, for every statement type and each place a fold
// input is derived: a GrantActivate's fold at the rule's default end and at its own, a GrantRevoke's retention, each
// Suspend class, an Unsuspend that lifts and a stale one, an owner-bound RepoCreate's owner and consented devices, an
// OwnerConfirm's member, and a config writer's RepoGrant and RepoRevoke beside a repo admin's (QD-954). Where a derived
// input matters, the body's verdict taken as it is folds otherwise or not at all, as TEAM's fallback did, and
// ApplyStatement refuses it.
func TestAclReapplyFoldsAsApplyForEveryStatementType(t *testing.T) {
	cast := newAclStatementCast()
	fixture := cast.fixture
	member := AclAutogroupAtom(protocol.AclAutogroup_ACL_AUTOGROUP_MEMBER)
	selfRule := fixture.requestRule([]Id{member}, []*protocol.AclTarget{aclAutogroupTarget(protocol.AclAutogroup_ACL_AUTOGROUP_SELF)},
		[]protocol.AclAction{protocol.AclAction_ACL_ACTION_DIAL}, []Id{AclAutogroupAtom(protocol.AclAutogroup_ACL_AUTOGROUP_SELF)}, 0)
	activatedId, _ := cast.activatedGrant(t)
	vaultId, _ := cast.vault()
	adminAdmitted := fixture.device(cast.member, cast.adminDevice.Bytes())
	repoId, repo := fixture.repo(protocol.RepoKind_REPO_KIND_GENERAL, Id{})
	repo.Admins = []*protocol.AclRepoAdminRow{{SidecarId: cast.laptop.Bytes(), Signer: cast.laptop.Bytes(), At: 1}}
	repo.Grants = []*protocol.AclRepoGrantRow{{Subject: cast.phone.Bytes(), Role: protocol.RepoGrantRole_REPO_GRANT_ROLE_READER, Signer: cast.laptop.Bytes(), At: 1}}
	repo.Revokes = []*protocol.AclRepoRevokeRow{{Subject: cast.stranger.Bytes(), Signer: cast.adminDevice.Bytes(), At: 1}}
	deletionId := NewId()
	deletedId, deleted := fixture.repo(protocol.RepoKind_REPO_KIND_GENERAL, Id{})
	deleted.Admins = repo.Admins
	deleted.Deletion = &protocol.AclRepoDeletionRow{DeletionId: deletionId.Bytes(), DeletedAt: fixture.next(), DeletedTimeMs: aclTestNow.Add(-time.Hour).UnixMilli(),
		Signer: cast.laptop.Bytes()}
	suspended := fixture.device(cast.member, cast.laptop.Bytes())
	fixture.rows.Suspensions = []*protocol.AclSuspension{{Subject: suspended.Bytes(), SuspendId: aclTestSuspendId("lift"),
		SignerClass: AclSuspendClassAdmin, Signer: cast.adminDevice.Bytes(), At: fixture.next()}}
	auditReader := fixture.tag(cast.admin)
	fixture.rows.Audit = &protocol.AclAudit{AuditOptIn: testConfigMarshal(t, &protocol.AuditOptIn{
		ReaderAtoms: [][]byte{auditReader.Bytes()}, NotAfter: aclTestNow.Add(time.Hour).UnixMilli()})}
	state := fixture.state(t)

	device := protocol.ApprovalChannel_APPROVAL_CHANNEL_DEVICE
	grant := func(expiresMs int64) *protocol.GrantActivate {
		return newAclTestGrant(t, selfRule, cast.laptop, []string{aclTestDst(cast.phone) + ":tcp:22"}, []string{"dial"}, expiresMs).
			approve(t, cast.member, device, aclTestDecisionNotAfter).activate()
	}
	suspend := func(subject Id, label string) *bridge.Suspend {
		return &bridge.Suspend{Subject: subject.Bytes(), SuspendId: aclTestSuspendId(label)}
	}
	unsuspend := func(subject Id, label string) *bridge.Unsuspend {
		return &bridge.Unsuspend{Subject: subject.Bytes(), SuspendId: aclTestSuspendId(label)}
	}
	reader := protocol.RepoGrantRole_REPO_GRANT_ROLE_READER
	cases := []struct {
		name      string
		statement *AclStatement
		// whether a fold input is derived beyond the signer, so the body's verdict as it is folds otherwise
		derives bool
	}{
		{name: "GrantActivate at the rule's default end", statement: fixture.statement(bridge.SignedType_SIGNED_GRANT_ACTIVATE, grant(0), cast.laptop), derives: true},
		{name: "GrantActivate at its own end", statement: fixture.statement(bridge.SignedType_SIGNED_GRANT_ACTIVATE, grant(aclTestNow.Add(30*time.Minute).UnixMilli()), cast.laptop), derives: true},
		{name: "GrantRevoke of an activated grant", statement: fixture.statement(bridge.SignedType_SIGNED_GRANT_REVOKE, &bridge.GrantRevoke{GrantId: activatedId}, cast.laptop), derives: true},
		{name: "GrantRevoke of an id no grant carries", statement: fixture.statement(bridge.SignedType_SIGNED_GRANT_REVOKE, &bridge.GrantRevoke{GrantId: bytes.Repeat([]byte{9}, 32)}, cast.adminDevice)},
		{name: "Suspend by an admin", statement: fixture.statement(bridge.SignedType_SIGNED_SUSPEND, suspend(cast.phone, "admin"), cast.adminDevice), derives: true},
		{name: "Suspend by the subject's owner", statement: fixture.statement(bridge.SignedType_SIGNED_SUSPEND, suspend(cast.phone, "owner"), cast.laptop), derives: true},
		{name: "Suspend by its sponsor", statement: fixture.statement(bridge.SignedType_SIGNED_SUSPEND, suspend(cast.agent, "sponsor"), cast.laptop), derives: true},
		{name: "Suspend by k of n", statement: fixture.authorityStatement(bridge.SignedType_SIGNED_SUSPEND, suspend(cast.ownerDevice, "k of n"), cast.adminDevice, cast.laptop), derives: true},
		{name: "Unsuspend that lifts", statement: fixture.statement(bridge.SignedType_SIGNED_UNSUSPEND, unsuspend(suspended, "lift"), cast.ownerDevice)},
		{name: "Unsuspend with a stale id", statement: fixture.statement(bridge.SignedType_SIGNED_UNSUSPEND, unsuspend(suspended, "stale"), cast.adminDevice)},
		{name: "Unsuspend by k of n", statement: fixture.authorityStatement(bridge.SignedType_SIGNED_UNSUSPEND, unsuspend(suspended, "lift"), cast.ownerDevice, cast.adminDevice)},
		{name: "EvsShare", statement: fixture.statement(bridge.SignedType_SIGNED_EVS_SHARE, &protocol.EvsShare{RepoId: vaultId.Bytes(), Subject: cast.stranger.Bytes()}, cast.laptop)},
		{name: "OwnerConfirm", statement: fixture.statement(bridge.SignedType_SIGNED_OWNER_CONFIRM, &protocol.OwnerConfirm{SidecarId: adminAdmitted.Bytes()}, cast.laptop), derives: true},
		{name: "RepoCreate of an admin inbox", statement: fixture.statement(bridge.SignedType_SIGNED_REPO_CREATE, &protocol.RepoCreate{RepoId: NewId().Bytes(), Kind: protocol.RepoKind_REPO_KIND_GENERAL, Inbox: protocol.RepoInbox_REPO_INBOX_ADMIN}, cast.adminDevice)},
		{name: "RepoCreate of a general repo", statement: fixture.statement(bridge.SignedType_SIGNED_REPO_CREATE, &protocol.RepoCreate{RepoId: NewId().Bytes(), Kind: protocol.RepoKind_REPO_KIND_GENERAL}, cast.phone)},
		{name: "RepoCreate of a vault", statement: fixture.statement(bridge.SignedType_SIGNED_REPO_CREATE, &protocol.RepoCreate{RepoId: NewId().Bytes(), Kind: protocol.RepoKind_REPO_KIND_VAULT}, cast.laptop), derives: true},
		{name: "RepoAdmin", statement: fixture.statement(bridge.SignedType_SIGNED_REPO_ADMIN, &protocol.RepoAdmin{RepoId: repoId.Bytes(), SidecarId: cast.phone.Bytes(),
			Change: protocol.RepoAdminChange_REPO_ADMIN_CHANGE_ADD}, cast.laptop)},
		{name: "a config writer's RepoGrant lifting a standing revoke", statement: fixture.statement(bridge.SignedType_SIGNED_REPO_GRANT, &protocol.RepoGrant{RepoId: repoId.Bytes(),
			Subject: cast.stranger.Bytes(), Role: reader}, cast.adminDevice), derives: true},
		{name: "a repo admin's RepoGrant lifting none", statement: fixture.statement(bridge.SignedType_SIGNED_REPO_GRANT, &protocol.RepoGrant{RepoId: repoId.Bytes(),
			Subject: cast.stranger.Bytes(), Role: reader}, cast.laptop)},
		{name: "a config writer's RepoRevoke, standing", statement: fixture.statement(bridge.SignedType_SIGNED_REPO_REVOKE, &protocol.RepoRevoke{RepoId: repoId.Bytes(),
			Subject: cast.phone.Bytes()}, cast.adminDevice), derives: true},
		{name: "a repo admin's RepoRevoke", statement: fixture.statement(bridge.SignedType_SIGNED_REPO_REVOKE, &protocol.RepoRevoke{RepoId: repoId.Bytes(),
			Subject: cast.phone.Bytes()}, cast.laptop)},
		{name: "RepoDelete", statement: fixture.statement(bridge.SignedType_SIGNED_REPO_DELETE, &protocol.RepoDelete{RepoId: repoId.Bytes(), DeletionId: NewId().Bytes()}, cast.laptop)},
		{name: "RepoRestore", statement: fixture.statement(bridge.SignedType_SIGNED_REPO_RESTORE, &protocol.RepoRestore{RepoId: deletedId.Bytes(), DeletionId: deletionId.Bytes()}, cast.laptop)},
		{name: "RepoVersioning", statement: fixture.statement(bridge.SignedType_SIGNED_REPO_VERSIONING, &protocol.RepoVersioning{RepoId: repoId.Bytes(),
			Lock: protocol.RepoVersioningLock_REPO_VERSIONING_LOCK_LOCKED}, cast.laptop)},
		{name: "ApprovalDelivery", statement: fixture.statement(bridge.SignedType_SIGNED_APPROVAL_DELIVERY, aclTestDelivery(cast.agent, 1), cast.adminDevice)},
		{name: "RepoPrefixRules", statement: fixture.statement(bridge.SignedType_SIGNED_REPO_PREFIX_RULES, aclTestPrefixRules(repoId), cast.laptop)},
		{name: "AuditOptIn", statement: fixture.authorityStatement(bridge.SignedType_SIGNED_AUDIT_OPT_IN, &protocol.AuditOptIn{ReaderAtoms: [][]byte{auditReader.Bytes()},
			NotAfter: aclTestNow.Add(2 * time.Hour).UnixMilli()}, cast.ownerDevice, cast.adminDevice)},
		{name: "AuditOptOut", statement: fixture.authorityStatement(bridge.SignedType_SIGNED_AUDIT_OPT_OUT, &protocol.AuditOptOut{}, cast.ownerDevice, cast.adminDevice)},
	}
	signedTypes := map[bridge.SignedType]bool{}
	for _, c := range cases {
		signedTypes[c.statement.Type] = true
		verdict, err := state.CheckStatement(c.statement, &aclTestSpendCheck{})
		if err != nil {
			t.Errorf("%s: the check: %v", c.name, err)
			continue
		}
		applied, appliedEffect, err := state.ApplyStatement(c.statement, verdict)
		if err != nil {
			t.Errorf("%s: ApplyStatement: %v", c.name, err)
			continue
		}
		body := aclBodyVerdict(c.statement)
		reapplied, reappliedEffect, err := state.ReapplyStatement(c.statement, body)
		if err != nil {
			t.Errorf("%s: ReapplyStatement: %v", c.name, err)
			continue
		}
		if !bytes.Equal(testConfigMarshal(t, applied), testConfigMarshal(t, reapplied)) {
			t.Errorf("%s: ReapplyStatement's rows differ from ApplyStatement's", c.name)
		}
		if !reflect.DeepEqual(appliedEffect, reappliedEffect) {
			t.Errorf("%s: the effects %+v and %+v", c.name, appliedEffect, reappliedEffect)
		}
		if _, _, err := state.ApplyStatement(c.statement, body); !errors.Is(err, ErrConfigRule) {
			t.Errorf("%s: ApplyStatement on the body's verdict: %v", c.name, err)
		}
		// the body's verdict taken as it is, as TEAM's fallback did where the check refused on rebuilt rows
		asIs := *body
		asIs.bodyOnly = false
		naive, _, err := state.ApplyStatement(c.statement, &asIs)
		if differs := err != nil || !bytes.Equal(testConfigMarshal(t, naive), testConfigMarshal(t, applied)); differs != c.derives {
			t.Errorf("%s: the body's verdict as it is folds otherwise: %v, want %v (%v)", c.name, differs, c.derives, err)
		}
	}
	for signedType := bridge.SignedType_SIGNED_GRANT_ACTIVATE; signedType <= bridge.SignedType_SIGNED_REPO_PREFIX_RULES; signedType += 1 {
		if _, ok := ConfigStatementPurpose(signedType); ok && !signedTypes[signedType] {
			t.Errorf("no case of %s", signedType)
		}
	}
}

// A member made an Admin by an AdminSet of the owner and it, at k = 1, and its one device, a config writer.
func (self *testConfigNet) admitAdmin(label string) testConfigDevice {
	self.t.Helper()
	memberId := testConfigId(label + " admin member")
	self.admitMember(self.owner, memberId, bridge.MemberRole_MEMBER_ROLE_MEMBER)
	self.mustPost(self.owner, bridge.SignedType_SIGNED_ADMIN_SET, &protocol.AdminSet{
		Header: self.header(), Owners: [][]byte{self.ownerMemberId.Bytes()}, Admins: [][]byte{memberId.Bytes()},
	})
	device := self.device(label+" admin device", memberId)
	self.admitDevice(self.owner, device, 0)
	if !self.log.State().IsConfigWriter(device.sidecarId) {
		self.t.Fatal("the admin's device writes no config heads")
	}
	return device
}

// A Suspend of an AdminSet member's device needs its owner or k of n: an admin alone is refused, a proposal and one
// cosign suspend it at class 3, only k of n lifts it, and the Unsuspend makes the device live again at its position
// (§8.8, §7.9's leaves row), all through TEAM's log.
func TestAclKOfNSuspendThroughTheLog(t *testing.T) {
	team := newTestConfigTeam(t)
	suspendId := aclTestSuspendId("k of n")
	subject := team.adminC.sidecarId
	team.mustRefuse(team.adminB, bridge.SignedType_SIGNED_SUSPEND, &bridge.Suspend{Header: team.header(), Subject: subject.Bytes(), SuspendId: suspendId}, ErrConfigAuthority)

	verdict, proposalId := team.propose(team.owner, bridge.SignedType_SIGNED_SUSPEND, &bridge.Suspend{Header: team.header(), Subject: subject.Bytes(), SuspendId: suspendId})
	if !verdict.Accepted() || team.log.State().Suspended(subject) {
		t.Fatalf("the open proposal: %v", verdict.Refusal)
	}
	if verdict := team.cosign(team.adminB, proposalId); !verdict.Accepted() {
		t.Fatalf("the completing cosign: %v", verdict.Refusal)
	}
	state := team.log.State()
	if !state.Suspended(subject) || state.aclRows.GetSuspensions()[0].GetSignerClass() != AclSuspendClassAuthority {
		t.Fatal("the k-of-n Suspend is not in force at class 3")
	}

	unsuspend := func() *bridge.Unsuspend {
		return &bridge.Unsuspend{Header: team.header(), Subject: subject.Bytes(), SuspendId: suspendId}
	}
	team.mustRefuse(team.adminB, bridge.SignedType_SIGNED_UNSUSPEND, unsuspend(), ErrConfigAuthority)
	_, proposalId = team.propose(team.owner, bridge.SignedType_SIGNED_UNSUSPEND, unsuspend())
	if verdict := team.cosign(team.adminB, proposalId); !verdict.Accepted() {
		t.Fatalf("the k-of-n Unsuspend: %v", verdict.Refusal)
	}
	state = team.log.State()
	if state.Suspended(subject) || state.SidecarRow(subject).GetLiveSince() != team.n {
		t.Errorf("after the Unsuspend: suspended %v, live_since %d at %d", state.Suspended(subject), state.SidecarRow(subject).GetLiveSince(), team.n)
	}
}

// An OwnerConfirm writes its signer and position on the confirmed sidecar's row, which then counts as consented
// (§8.5's confirmed clause), through TEAM's log.
func TestAclOwnerConfirmWritesTheRow(t *testing.T) {
	net := newTestConfigNet(t)
	admin := net.admitAdmin("admin")
	member, first := net.consentedMember("confirming member")
	second := net.device("admin admitted device", member)
	net.admitDevice(admin, second, 0)
	acl, err := net.log.State().Acl()
	if err != nil || acl.ConsentedFor(second.sidecarId, member) {
		t.Fatalf("an admin's admission consents: %v", err)
	}
	net.mustRefuse(admin, bridge.SignedType_SIGNED_OWNER_CONFIRM, &protocol.OwnerConfirm{Header: net.header(), SidecarId: second.sidecarId.Bytes()}, ErrConfigAuthority)
	net.mustPost(first, bridge.SignedType_SIGNED_OWNER_CONFIRM, &protocol.OwnerConfirm{Header: net.header(), SidecarId: second.sidecarId.Bytes()})
	state := net.log.State()
	row := state.SidecarRow(second.sidecarId)
	if !bytes.Equal(row.GetOwnerConfirmSigner(), first.sidecarId.Bytes()) || row.GetOwnerConfirmedAt() != net.n {
		t.Errorf("the confirmed row: %x at %d", row.GetOwnerConfirmSigner(), row.GetOwnerConfirmedAt())
	}
	if acl, err := state.Acl(); err != nil || !acl.ConsentedFor(second.sidecarId, member) {
		t.Errorf("the confirmed device is not consented: %v", err)
	}
}

// A Suspend of an agent a live Delegation admitted drops that Delegation's shared reader key at its position (§8.6's
// one switch, §10.5), through TEAM's log.
func TestAclSuspendDropsTheDelegationsKey(t *testing.T) {
	net := newTestConfigNet(t)
	state := net.log.State()
	rows := state.Rows()
	delegationId := bytes.Repeat([]byte{0xd1}, 32)
	agent := net.device("delegated agent", Id{})
	tagId := testConfigId("ci tag")
	rows.Delegations = append(rows.Delegations, &bridge.DelegationRow{
		DelegationId: delegationId, Signer: net.owner.sidecarId.Bytes(), At: net.n, TagAtoms: [][]byte{tagId.Bytes()},
		NotAfter: testConfigStartMs + 30*24*60*60*1000,
	})
	rows.Sidecars = append(rows.Sidecars, &bridge.SidecarRow{
		SidecarId: agent.sidecarId.Bytes(), AdmissionSigners: [][]byte{delegationId}, AdmittedAt: net.n,
		IdentityKeySha256: testSigningKeyHash(agent.publicKey()), IdentityAlg: configIdentityAlgDouble, TagIds: [][]byte{tagId.Bytes()},
		Sponsor: net.ownerMemberId.Bytes(), DelegationId: delegationId, NotAfter: testConfigStartMs + 24*60*60*1000,
	})
	if verdict := net.pushBase(net.owner, rows, net.n, state.Base().GetConfigVersion()+1, state.threshold); !verdict.Accepted() {
		t.Fatal(verdict.Refusal)
	}
	net.mustPost(net.owner, bridge.SignedType_SIGNED_SUSPEND, &bridge.Suspend{Header: net.header(), Subject: agent.sidecarId.Bytes(), SuspendId: aclTestSuspendId("agent")})
	if dropped := net.log.State().Delegation(delegationId).GetKeyDroppedAt(); dropped != net.n {
		t.Errorf("key_dropped_at %d at %d", dropped, net.n)
	}
}

// ReapplyStatement keeps a revocation past an authority change: a config writer's standing RepoRevoke still stands
// once a base folds below it and re-applies its tail, the AdminSet that then took its signer's role among it, where a
// fresh check refuses the same signer; a second long-running reader, a new device and a rows-only gate started at the
// base reach the same rows. The authority change is the log's own, since a re-application derives what an effect needs
// on the rows it rebuilds (DESIGN-DETAILS 5.2.3), and rows at the fold are the log's there.
func TestAclReapplyKeepsARevocationPastAnAuthorityChange(t *testing.T) {
	net := newTestConfigNet(t)
	writer := net.admitAdmin("revoking")
	reader := net.admitMemberDevice("revoked reader")
	repoId := testConfigId("general repo")
	net.mustPost(net.owner, bridge.SignedType_SIGNED_REPO_CREATE, &protocol.RepoCreate{Header: net.header(), RepoId: repoId.Bytes(), Kind: protocol.RepoKind_REPO_KIND_GENERAL})
	net.mustPost(net.owner, bridge.SignedType_SIGNED_REPO_GRANT, &protocol.RepoGrant{
		Header: net.header(), RepoId: repoId.Bytes(), Subject: reader.sidecarId.Bytes(), Role: protocol.RepoGrantRole_REPO_GRANT_ROLE_READER,
	})
	reads := func() bool {
		acl, err := net.log.State().Acl()
		if err != nil {
			t.Fatal(err)
		}
		return acl.EvsAccess(AclSidecarSubject(reader.sidecarId), repoId, AclTokenAudienceEvs, time.UnixMilli(net.timeMs)).Rights.Has(AclEvsRead)
	}
	if !reads() {
		t.Fatal("the grant opens nothing")
	}
	revoke := &protocol.RepoRevoke{Header: net.header(), RepoId: repoId.Bytes(), Subject: reader.sidecarId.Bytes()}
	revokedAt := net.mustPost(writer, bridge.SignedType_SIGNED_REPO_REVOKE, revoke).Pin.GetVersion()
	// the writer's member no longer an Admin, then a base below the revoke whose tail re-applies both
	net.mustPost(net.owner, bridge.SignedType_SIGNED_ADMIN_SET, &protocol.AdminSet{
		Header: net.header(), Owners: [][]byte{net.ownerMemberId.Bytes()},
	})
	folded := net.statesAt[revokedAt-1]
	if verdict := net.pushBase(net.owner, folded.Rows(), revokedAt-1, 2, folded.threshold); !verdict.Accepted() {
		t.Fatal(verdict.Refusal)
	}
	if net.log.State().IsConfigWriter(writer.sidecarId) {
		t.Fatal("the base left the writer a config writer")
	}

	state := net.log.State()
	revokes := state.Repo(repoId).GetRevokes()
	if len(revokes) != 1 || !bytes.Equal(revokes[0].GetSigner(), writer.sidecarId.Bytes()) || revokes[0].GetAt() != revokedAt {
		t.Fatalf("the standing revoke after the base: %+v", revokes)
	}
	if reads() {
		t.Error("the re-applied revocation let the reader back")
	}
	acl, _ := state.Acl()
	fresh := &AclStatement{Type: bridge.SignedType_SIGNED_REPO_REVOKE, Body: revoke, Signers: []ConfigSigner{{Kind: ConfigSignerSidecar, SidecarId: writer.sidecarId}},
		N: net.n + 1, TimeMs: net.timeMs}
	if _, err := acl.CheckStatement(fresh, nil); !errors.Is(err, ErrConfigAuthority) {
		t.Errorf("the revoked writer's revoke judged fresh: %v", err)
	}
	if !bytes.Equal(testConfigRowsBytes(t, state), testConfigRowsBytes(t, net.newReader().State())) {
		t.Error("a second reader holds other rows")
	}
	net.everyReaderAgrees()
}

// The variant whose check refuses on the rebuilt rows: a base below a config writer's RepoRevoke whose rows already
// hold its signer's member out of the AdminSet, so the revoke's check refuses on the rows it re-applies on. The
// revocation still takes effect, judged nothing: the subject's grant leaves at every reader. Its standing is what the
// rows give at its position, where its signer writes no config heads, so no standing row folds, and a long-running
// reader, a new device and a rows-only gate fold it alike (QD-954).
func TestAclReapplyFoldsARevocationAlikeWhereItsCheckRefuses(t *testing.T) {
	net := newTestConfigNet(t)
	writer := net.admitAdmin("revoking")
	reader := net.admitMemberDevice("revoked reader")
	repoId := testConfigId("general repo")
	net.mustPost(net.owner, bridge.SignedType_SIGNED_REPO_CREATE, &protocol.RepoCreate{Header: net.header(), RepoId: repoId.Bytes(), Kind: protocol.RepoKind_REPO_KIND_GENERAL})
	net.mustPost(net.owner, bridge.SignedType_SIGNED_REPO_GRANT, &protocol.RepoGrant{
		Header: net.header(), RepoId: repoId.Bytes(), Subject: reader.sidecarId.Bytes(), Role: protocol.RepoGrantRole_REPO_GRANT_ROLE_READER,
	})
	revoke := &protocol.RepoRevoke{Header: net.header(), RepoId: repoId.Bytes(), Subject: reader.sidecarId.Bytes()}
	revokedAt := net.mustPost(writer, bridge.SignedType_SIGNED_REPO_REVOKE, revoke).Pin.GetVersion()
	if len(net.log.State().Repo(repoId).GetRevokes()) != 1 {
		t.Fatal("the config writer's revoke does not stand at its own position")
	}

	folded := net.statesAt[revokedAt-1]
	rows := folded.Rows()
	for _, member := range rows.GetMembers() {
		if bytes.Equal(member.GetMemberId(), writer.memberId.Bytes()) {
			member.Role = bridge.MemberRole_MEMBER_ROLE_MEMBER
		}
	}
	if verdict := net.pushBase(net.owner, rows, revokedAt-1, folded.Base().GetConfigVersion()+1, folded.threshold); !verdict.Accepted() {
		t.Fatal(verdict.Refusal)
	}
	state := net.log.State()
	acl, err := state.Acl()
	if err != nil {
		t.Fatal(err)
	}
	fresh := &AclStatement{Type: bridge.SignedType_SIGNED_REPO_REVOKE, Body: revoke, Signers: []ConfigSigner{{Kind: ConfigSignerSidecar, SidecarId: writer.sidecarId}},
		N: net.n + 1, TimeMs: net.timeMs}
	if _, err := acl.CheckStatement(fresh, nil); !errors.Is(err, ErrConfigAuthority) {
		t.Fatalf("the revoke judged on the rebuilt rows: %v", err)
	}
	if kept := net.log.keptEntry(revokedAt); kept == nil || !kept.verdict.Accepted() {
		t.Error("the revoke's own verdict changed at the base")
	}
	if acl.EvsAccess(AclSidecarSubject(reader.sidecarId), repoId, AclTokenAudienceEvs, time.UnixMilli(net.timeMs)).Rights.Has(AclEvsRead) {
		t.Error("the re-applied revocation let the reader back")
	}
	if revokes := acl.Repo(repoId).GetRevokes(); len(revokes) != 0 {
		t.Errorf("a revoke stands by a signer the rows hold no config writer: %+v", revokes)
	}
	net.everyReaderAgrees()
}

// api alone refuses a directory RepoCreate outside the team tier: AclStatementNeedsTeamTier names exactly that
// statement, whatever else arrives.
func TestAclStatementNeedsTeamTier(t *testing.T) {
	net := newTestConfigNet(t)
	create := func(kind protocol.RepoKind) []byte {
		return net.sign(net.owner, bridge.SignedType_SIGNED_REPO_CREATE, &protocol.RepoCreate{Header: net.header(), RepoId: NewId().Bytes(), Kind: kind})
	}
	cases := []struct {
		name   string
		signed []byte
		team   bool
	}{
		{name: "the directory", signed: create(protocol.RepoKind_REPO_KIND_DIRECTORY), team: true},
		{name: "a general repo", signed: create(protocol.RepoKind_REPO_KIND_GENERAL)},
		{name: "the team record", signed: create(protocol.RepoKind_REPO_KIND_TEAM_RECORD), team: true},
		{name: "another type", signed: net.sign(net.owner, bridge.SignedType_SIGNED_MEMBER_ADMIT, net.memberAdmitStatement("tier"))},
		{name: "no Signed", signed: []byte{0x0A, 0xFF}},
	}
	for _, c := range cases {
		if team := AclStatementNeedsTeamTier(c.signed); team != c.team {
			t.Errorf("%s: %v", c.name, team)
		}
	}
}
