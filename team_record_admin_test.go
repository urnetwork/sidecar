//go:build !ios_extension && !sidecar_http

package sidecar

// The team record's administration once its maker is gone.

import (
	"crypto/sha256"
	"errors"
	"slices"
	"testing"
	"time"

	"google.golang.org/protobuf/proto"

	"github.com/urnetwork/sidecar/protocol"
	"github.com/urnetwork/sidecar/protocol/bridge"
)

// A Team's record goes on being administered once the device that made it is gone, though no RepoAdmin was ever filed
// (§8.8's team_record row; owner decision 303): each consented device of an Owner or Admin deletes and restores it, and
// api's exchange, the gates of evs and gkm, gkm's form rule and a reader say so of the same devices. A Network or IT
// admin's device writes config heads too and gets nothing of the record but its deposit (§8.5).
func TestTeamRecordKeepsItsAdminsOnceItsCreatorIsGone(t *testing.T) {
	net := newTestConfigNetOf(t, "a team record's admins")
	second := net.device("the owner's second computer", net.ownerMemberId)
	net.admitDevice(net.owner, second, 0)
	readOnly := net.device("the owner's read-only computer", net.ownerMemberId)
	net.admitDevice(net.owner, readOnly, uint32(bridge.SidecarCapability_SIDECAR_CAPABILITY_READ_ONLY))
	adminId, admin := net.consentedMember("an admin")
	networkAdminId, networkAdmin := net.consentedMember("a network admin")
	itAdminId, itAdmin := net.consentedMember("an IT admin")
	_, member := net.consentedMember("a member")
	unconsented := net.admitAdmin("an admin's new computer")
	net.mustPost(net.owner, bridge.SignedType_SIGNED_ADMIN_SET, &protocol.AdminSet{
		Header: net.header(), Owners: [][]byte{net.ownerMemberId.Bytes()}, Admins: [][]byte{adminId.Bytes(), unconsented.memberId.Bytes()},
		NetworkAdmins: [][]byte{networkAdminId.Bytes()}, ItAdmins: [][]byte{itAdminId.Bytes()},
	})
	recordId := testConsentRowsRepo(net, net.owner, "the team's record", protocol.RepoKind_REPO_KIND_TEAM_RECORD)

	check := func(when string, deleted bool, admins ...testConfigDevice) {
		t.Helper()
		state := net.apiAtTip().State()
		acl, err := state.Acl()
		if err != nil {
			t.Fatal(err)
		}
		now := time.UnixMilli(state.TimeMs())
		scope := aclExchangeScope(recordId, "admin")
		for _, device := range []testConfigDevice{net.owner, second, readOnly, admin, networkAdmin, itAdmin, member, unconsented} {
			want := slices.ContainsFunc(admins, func(one testConfigDevice) bool { return one.sidecarId == device.sidecarId })
			name := device.sidecarId.String()
			// a revoked device's own row still answers there, for what it signed before
			if state.SidecarRow(device.sidecarId).GetRevokedAt() == 0 && want != EvsRepoAdminIn(state, recordId, device.sidecarId) {
				t.Errorf("%s: a reader takes %s as an admin: %t", when, name, !want)
			}
			for _, audience := range []AclTokenAudience{AclTokenAudienceEvs, AclTokenAudienceGkm} {
				rights := acl.EvsAccess(AclSidecarSubject(device.sidecarId), recordId, audience, now).Rights
				if rights.Has(AclEvsAdmin) != want || deleted && want && rights != AclEvsAdmin {
					t.Errorf("%s: %s holds %b at audience %d", when, name, rights, audience)
				}
				if answer := AclHonorScope(acl, device.sidecarId, recordId, AclEvsAdmin, audience, now); (answer == AclScopeHonored) != want {
					t.Errorf("%s: the gate of audience %d answers %s %d", when, audience, name, answer)
				}
				grant, err := AclExchangeScopes(state, &AclExchangeRequest{SidecarId: device.sidecarId, Audience: audience, Scopes: []string{scope}, Now: now})
				if err == nil && slices.Contains(grant.Scopes, scope) != want || err != nil && want {
					t.Errorf("%s: api gives %s %+v, %v", when, name, grant, err)
				}
			}
			if err := GkmFormSignerAllowed(state, recordId, device.sidecarId); want && err != nil {
				t.Errorf("%s: %s may not form the record's group again: %v", when, name, err)
			}
			if !deleted && slices.Contains(state.RepoWriters(recordId), device.sidecarId) != want {
				t.Errorf("%s: %s commits the record's group: %t", when, name, !want)
			}
		}
	}
	keeps := func(when string, keepers ...testConfigDevice) {
		t.Helper()
		state := net.apiAtTip().State()
		auth := newConfigRecordAuth(state, time.UnixMilli(state.TimeMs()))
		for _, device := range []testConfigDevice{net.owner, second, readOnly, admin, networkAdmin, itAdmin, member, unconsented} {
			want := slices.ContainsFunc(keepers, func(one testConfigDevice) bool { return one.sidecarId == device.sidecarId })
			if recordKeepsStream(auth, device.sidecarId, recordId) != want || recordIngests(auth, device.sidecarId, recordId) != want ||
				(recordEraseAdmin(auth, device.sidecarId, recordId) == nil) != want {
				t.Errorf("%s: %s keeps the record: %t", when, device.sidecarId, !want)
			}
			if deposit, ok := recordLogMode(auth, device.sidecarId, recordId); ok && deposit == want {
				t.Errorf("%s: %s deposits: %t", when, device.sidecarId, deposit)
			}
		}
	}
	check("while its maker's computer stands", false, net.owner, second, admin)
	// the others administer it and go on depositing, as before
	keeps("while its maker's computer stands", net.owner)

	// signed out for good, which it says itself
	net.mustPost(net.owner, bridge.SignedType_SIGNED_SIDECAR_REVOKE, net.revocation(net.owner, bridge.SidecarRevokeReason_SIDECAR_REVOKE_REASON_REMOVED))
	check("once its maker's computer is gone", false, second, admin)
	keeps("once its maker's computer is gone", second, admin)

	// a device a grant lets write takes deposits in and expires nothing, so it relieves no admin of the record (§5.4)
	net.mustPost(admin, bridge.SignedType_SIGNED_REPO_GRANT, &protocol.RepoGrant{
		Header: net.header(), RepoId: recordId.Bytes(), Subject: member.sidecarId.Bytes(), Role: protocol.RepoGrantRole_REPO_GRANT_ROLE_WRITER,
	})
	state := net.apiAtTip().State()
	auth := newConfigRecordAuth(state, time.UnixMilli(state.TimeMs()))
	for _, device := range []testConfigDevice{second, admin, member} {
		if !recordKeepsStream(auth, device.sidecarId, recordId) {
			t.Errorf("%s keeps the record no more beside a device that only writes it", device.sidecarId)
		}
	}
	net.mustPost(admin, bridge.SignedType_SIGNED_REPO_REVOKE, &protocol.RepoRevoke{
		Header: net.header(), RepoId: recordId.Bytes(), Subject: member.sidecarId.Bytes(),
	})

	deletionId := testConfigId("the record's deletion")
	deletion := func() proto.Message {
		return &protocol.RepoDelete{Header: net.header(), RepoId: recordId.Bytes(), DeletionId: deletionId.Bytes()}
	}
	for _, other := range []testConfigDevice{networkAdmin, itAdmin, member, unconsented} {
		net.mustRefuse(other, bridge.SignedType_SIGNED_REPO_DELETE, deletion(), ErrConfigAuthority)
	}
	net.mustPost(admin, bridge.SignedType_SIGNED_REPO_DELETE, deletion())
	check("deleted", true, second, admin)
	restore := &protocol.RepoRestore{Header: net.header(), RepoId: recordId.Bytes(), DeletionId: deletionId.Bytes()}
	net.mustRefuse(networkAdmin, bridge.SignedType_SIGNED_REPO_RESTORE, restore, ErrConfigAuthority)
	restore.Header = net.header()
	net.mustPost(second, bridge.SignedType_SIGNED_REPO_RESTORE, restore)
	check("restored", false, second, admin)

	// a device its own row names keeps the record, and the others deposit again
	net.mustPost(admin, bridge.SignedType_SIGNED_REPO_ADMIN, &protocol.RepoAdmin{
		Header: net.header(), RepoId: recordId.Bytes(), SidecarId: admin.sidecarId.Bytes(), Change: protocol.RepoAdminChange_REPO_ADMIN_CHANGE_ADD,
	})
	keeps("once an admin's computer has a row", admin)
}

// An erasure entry names something gone only from the own stream of a writer that administered the log at its push: a
// member's names nothing, nor does an admin's that came by deposit, whose position is its header's word.
func TestRecordErasureStandsByAnAdminAlone(t *testing.T) {
	net := newTestConfigNetOf(t, "whose erasure stands")
	_, member := net.consentedMember("a member")
	recordId := testConsentRowsRepo(net, net.owner, "the team's record", protocol.RepoKind_REPO_KIND_TEAM_RECORD)
	state := net.apiAtTip().State()
	auth := newConfigRecordAuth(state, time.UnixMilli(state.TimeMs()))
	stands := func(writer testConfigDevice, streams ...testConfigDevice) bool {
		entry := &RecordReadEntry{LogId: recordId, Header: &StoredRecordHeader{Header: &protocol.RecordHeader{
			WriterSidecarId: writer.sidecarId.Bytes(), PolicyVersion: state.Pin().GetVersion(),
		}}}
		for _, stream := range streams {
			entry.Copies = append(entry.Copies, &RecordEntryCopy{StreamSidecarId: stream.sidecarId, AuthPin: state.Pin()})
		}
		return recordErasureStands(auth, recordId, entry)
	}
	if !stands(net.owner, net.owner) || !stands(net.owner, member, net.owner) {
		t.Error("the owner's own erasure names nothing")
	}
	if stands(net.owner) || stands(net.owner, member) {
		t.Error("an erasure stands with no push of its writer's")
	}
	if stands(member, member) || stands(member, net.owner) || stands(member, net.owner, member) {
		t.Error("a member's erasure stands")
	}
}

// The right goes with what it stands on, at the statement that takes it away and for every judge at once: the member's
// role, the member, or the device; whether the device had it by its role alone, by a row it filed for itself as it first
// erased there, or by the row of the RepoCreate it signed, which both go on standing in the log. What the device erased
// before goes on standing; what it pushes from then on names nothing, by a pin of before the end or of after it as the
// log's order has them. The record is kept by the Owner's device from then on, and not by one that administers it no more.
func TestTeamRecordAdminEndsWithItsRole(t *testing.T) {
	ends := []struct {
		name string
		// whether a device with a row of its own goes on: it writes config heads, so it could file the row again
		rowStays bool
		end      func(net *testConfigNet, adminId Id, admin testConfigDevice)
	}{
		{name: "the role", end: func(net *testConfigNet, adminId Id, admin testConfigDevice) {
			net.mustPost(net.owner, bridge.SignedType_SIGNED_ADMIN_SET, &protocol.AdminSet{Header: net.header(), Owners: [][]byte{net.ownerMemberId.Bytes()}})
		}},
		{name: "the role for a network admin's", rowStays: true, end: func(net *testConfigNet, adminId Id, admin testConfigDevice) {
			net.mustPost(net.owner, bridge.SignedType_SIGNED_ADMIN_SET, &protocol.AdminSet{
				Header: net.header(), Owners: [][]byte{net.ownerMemberId.Bytes()}, NetworkAdmins: [][]byte{adminId.Bytes()},
			})
		}},
		{name: "the member", end: func(net *testConfigNet, adminId Id, admin testConfigDevice) {
			net.mustPost(net.owner, bridge.SignedType_SIGNED_MEMBER_REVOKE, &bridge.MemberRevoke{Header: net.header(), MemberId: adminId.Bytes()})
		}},
		{name: "the device", end: func(net *testConfigNet, adminId Id, admin testConfigDevice) {
			net.mustPost(net.owner, bridge.SignedType_SIGNED_SIDECAR_REVOKE, net.revocation(admin, bridge.SidecarRevokeReason_SIDECAR_REVOKE_REASON_REMOVED))
		}},
	}
	for _, by := range []string{"its role", "its own row", "its creation"} {
		for _, one := range ends {
			testTeamRecordAdminEnds(t, by, one.name, one.rowStays && by != "its role", one.end)
		}
	}
}

// An admin of the team record by the act named by, whose role ends as end has it, which name says, keeps the record's
// admin's rights exactly where stays says so.
func testTeamRecordAdminEnds(t *testing.T, by string, name string, stays bool, end func(net *testConfigNet, adminId Id, admin testConfigDevice)) {
	net := newTestConfigNetOf(t, "whose role ends")
	adminId, admin := net.consentedMember("an admin")
	net.mustPost(net.owner, bridge.SignedType_SIGNED_ADMIN_SET, &protocol.AdminSet{
		Header: net.header(), Owners: [][]byte{net.ownerMemberId.Bytes()}, Admins: [][]byte{adminId.Bytes()},
	})
	creator := net.owner
	if by == "its creation" {
		creator = admin
	}
	recordId := testConsentRowsRepo(net, creator, "the team's record", protocol.RepoKind_REPO_KIND_TEAM_RECORD)
	if by == "its own row" {
		net.mustPost(admin, bridge.SignedType_SIGNED_REPO_ADMIN, &protocol.RepoAdmin{
			Header: net.header(), RepoId: recordId.Bytes(), SidecarId: admin.sidecarId.Bytes(), Change: protocol.RepoAdminChange_REPO_ADMIN_CHANGE_ADD,
		})
	}
	before := net.apiAtTip().State()
	judged := func(state *ConfigState) map[string]bool {
		acl, err := state.Acl()
		if err != nil {
			t.Fatalf("%s until the end of %s: %v", by, name, err)
		}
		now := time.UnixMilli(state.TimeMs())
		scope := aclExchangeScope(recordId, "admin")
		grant, err := AclExchangeScopes(state, &AclExchangeRequest{SidecarId: admin.sidecarId, Audience: AclTokenAudienceEvs, Scopes: []string{scope}, Now: now})
		return map[string]bool{
			"evs":        acl.EvsAccess(AclSidecarSubject(admin.sidecarId), recordId, AclTokenAudienceEvs, now).Rights.Has(AclEvsAdmin),
			"gkm":        acl.EvsAccess(AclSidecarSubject(admin.sidecarId), recordId, AclTokenAudienceGkm, now).Rights.Has(AclEvsAdmin),
			"api":        err == nil && slices.Contains(grant.Scopes, scope),
			"a reader":   EvsRepoAdminIn(state, recordId, admin.sidecarId),
			"gkm's form": GkmFormSignerAllowed(state, recordId, admin.sidecarId) == nil,
			"the eraser": recordEraseAdmin(newConfigRecordAuth(state, now), admin.sidecarId, recordId) == nil,
		}
	}
	for judge, admits := range judged(before) {
		// one that has it by its role alone erases once its row is filed, while the record's maker keeps it
		if want := judge != "the eraser" || by != "its role"; admits != want {
			t.Errorf("%s until the end of %s: before the end, %s takes the device for an admin: %t", by, name, judge, admits)
		}
	}
	end(net, adminId, admin)
	after := net.apiAtTip().State()
	for judge, admits := range judged(after) {
		if admits != stays {
			t.Errorf("%s until the end of %s: after the end, %s takes the device for an admin: %t", by, name, judge, admits)
		}
	}
	if row := evsRepoAdminRowStands(after.Repo(recordId), admin.sidecarId); row != (by != "its role") || EvsRepoAdminOnce(after, recordId, admin.sidecarId) != row {
		t.Errorf("%s until the end of %s: the device's row stands: %t, and vouches for what it brought here: %t", by, name, row, EvsRepoAdminOnce(after, recordId, admin.sidecarId))
	}
	auth := newConfigRecordAuth(after, time.UnixMilli(after.TimeMs()))
	if keeps := recordKeepsStream(auth, admin.sidecarId, recordId); keeps != stays {
		t.Errorf("%s until the end of %s: after the end, the device keeps the record: %t", by, name, keeps)
	}
	if keeps := recordKeepsStream(auth, net.owner.sidecarId, recordId); keeps != (by != "its creation" || !stays) {
		t.Errorf("%s until the end of %s: after the end, the Owner's device keeps the record: %t", by, name, keeps)
	}
	for _, pushed := range []*ConfigState{before, after} {
		entry := &RecordReadEntry{LogId: recordId, Header: &StoredRecordHeader{Header: &protocol.RecordHeader{WriterSidecarId: admin.sidecarId.Bytes()}},
			Copies: []*RecordEntryCopy{{StreamSidecarId: admin.sidecarId, AuthPin: pushed.Pin()}}}
		if stands := recordErasureStands(auth, recordId, entry); stands != (pushed == before || stays) {
			t.Errorf("%s until the end of %s: the erasure pushed at %d stands: %t", by, name, pushed.Pin().GetVersion(), stands)
		}
	}
	deletion := &protocol.RepoDelete{Header: net.header(), RepoId: recordId.Bytes(), DeletionId: NewId().Bytes()}
	if net.post(admin, bridge.SignedType_SIGNED_REPO_DELETE, deletion).Accepted() != stays {
		t.Errorf("%s until the end of %s: after the end, the device deletes the record: %t", by, name, !stays)
	}
}

// A config state whose log retains no pin before its tip any more.
type testPrunedConfigView struct {
	*ConfigState
}

// The state at auth is no longer kept.
func (self *testPrunedConfigView) At(auth *bridge.AuthPin) (GkmAuthView, error) {
	return nil, ErrGkmAuthNotRetained
}

// The team record that an Admin's device made and brought here reads on once that person is an Admin no more, also where
// the log no longer retains the import's pin; and what a member's device signed brings nothing.
func TestAnImportedTeamRecordOutlivesItsBringersRole(t *testing.T) {
	net := newTestConfigNetOf(t, "who brought the record")
	adminId, admin := net.consentedMember("an admin")
	_, member := net.consentedMember("a member")
	net.mustPost(net.owner, bridge.SignedType_SIGNED_ADMIN_SET, &protocol.AdminSet{
		Header: net.header(), Owners: [][]byte{net.ownerMemberId.Bytes()}, Admins: [][]byte{adminId.Bytes()},
	})
	recordId := testConsentRowsRepo(net, admin, "the team's record", protocol.RepoKind_REPO_KIND_TEAM_RECORD)
	at := net.apiAtTip().State()
	chain := sha256.Sum256([]byte("the source's chain"))
	broughtBy := func(device testConfigDevice) *EvsImportedStatement {
		imported, err := SignEvsImported(func(purpose string, signedType bridge.SignedType, body []byte, agentId *Id) (*bridge.Signed, error) {
			return &bridge.Signed{
				Body: body, SignerId: device.sidecarId.Bytes(), Type: uint32(signedType),
				Signature: device.signingKey().Sign(purpose, signedType, body),
			}, nil
		}, recordId, at.Pin(), &EvsImportedArgs{
			MigrationId: NewId(), SourceGenesisSha256: chain[:], ExportTime: time.UnixMilli(at.TimeMs()),
			Refs: evsImportedTestRows(&EvsPin{RefId: NewId(), Version: 1, Chain: chain}),
		})
		if err != nil {
			t.Fatal(err)
		}
		statement, err := ParseEvsImported(imported, int64(proto.Size(imported)))
		if err != nil {
			t.Fatal(err)
		}
		return statement
	}
	net.mustPost(net.owner, bridge.SignedType_SIGNED_ADMIN_SET, &protocol.AdminSet{Header: net.header(), Owners: [][]byte{net.ownerMemberId.Bytes()}})
	state := net.apiAtTip().State()
	for name, view := range map[string]GkmAuthView{"that retains the pin": state, "past the pin": &testPrunedConfigView{ConfigState: state}} {
		if err := broughtBy(admin).Verify(view); err != nil {
			t.Errorf("a reader %s refuses the record: %v", name, err)
		}
		if err := broughtBy(member).Verify(view); !errors.Is(err, ErrEvsStatementRefused) {
			t.Errorf("a reader %s takes a member's import: %v", name, err)
		}
	}
}
