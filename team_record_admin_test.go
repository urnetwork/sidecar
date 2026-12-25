//go:build !ios_extension && !sidecar_http

package sidecar

// The team record's administration once its maker is gone.

import (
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
// role, the member, or the device. What the device erased before goes on standing; what it pushes from then on names
// nothing, by a pin of before the end or of after it as the log's order has them.
func TestTeamRecordAdminEndsWithItsRole(t *testing.T) {
	for name, end := range map[string]func(net *testConfigNet, adminId Id, admin testConfigDevice){
		"the role": func(net *testConfigNet, adminId Id, admin testConfigDevice) {
			net.mustPost(net.owner, bridge.SignedType_SIGNED_ADMIN_SET, &protocol.AdminSet{Header: net.header(), Owners: [][]byte{net.ownerMemberId.Bytes()}})
		},
		"the role for a network admin's": func(net *testConfigNet, adminId Id, admin testConfigDevice) {
			net.mustPost(net.owner, bridge.SignedType_SIGNED_ADMIN_SET, &protocol.AdminSet{
				Header: net.header(), Owners: [][]byte{net.ownerMemberId.Bytes()}, NetworkAdmins: [][]byte{adminId.Bytes()},
			})
		},
		"the member": func(net *testConfigNet, adminId Id, admin testConfigDevice) {
			net.mustPost(net.owner, bridge.SignedType_SIGNED_MEMBER_REVOKE, &bridge.MemberRevoke{Header: net.header(), MemberId: adminId.Bytes()})
		},
		"the device": func(net *testConfigNet, adminId Id, admin testConfigDevice) {
			net.mustPost(net.owner, bridge.SignedType_SIGNED_SIDECAR_REVOKE, net.revocation(admin, bridge.SidecarRevokeReason_SIDECAR_REVOKE_REASON_REMOVED))
		},
	} {
		t.Run(name, func(t *testing.T) {
			net := newTestConfigNetOf(t, "whose role ends")
			adminId, admin := net.consentedMember("an admin")
			net.mustPost(net.owner, bridge.SignedType_SIGNED_ADMIN_SET, &protocol.AdminSet{
				Header: net.header(), Owners: [][]byte{net.ownerMemberId.Bytes()}, Admins: [][]byte{adminId.Bytes()},
			})
			maker := net.device("the owner's second computer", net.ownerMemberId)
			net.admitDevice(net.owner, maker, 0)
			recordId := testConsentRowsRepo(net, maker, "the team's record", protocol.RepoKind_REPO_KIND_TEAM_RECORD)
			// beside its maker's computer the role alone erases nothing (TestTeamRecordKeepsItsAdminsOnceItsCreatorIsGone)
			net.mustPost(net.owner, bridge.SignedType_SIGNED_SIDECAR_REVOKE, net.revocation(maker, bridge.SidecarRevokeReason_SIDECAR_REVOKE_REASON_REMOVED))
			before := net.apiAtTip().State()
			judged := func(state *ConfigState) map[string]bool {
				acl, err := state.Acl()
				if err != nil {
					t.Fatal(err)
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
				if !admits {
					t.Errorf("before the end, %s takes the device for no admin", judge)
				}
			}
			end(net, adminId, admin)
			after := net.apiAtTip().State()
			for judge, admits := range judged(after) {
				if admits {
					t.Errorf("after the end, %s still takes the device for an admin", judge)
				}
			}
			deletion := &protocol.RepoDelete{Header: net.header(), RepoId: recordId.Bytes(), DeletionId: NewId().Bytes()}
			if net.post(admin, bridge.SignedType_SIGNED_REPO_DELETE, deletion).Accepted() {
				t.Error("after the end, the device deletes the record")
			}
			auth := newConfigRecordAuth(after, time.UnixMilli(after.TimeMs()))
			for _, pushed := range []*ConfigState{before, after} {
				entry := &RecordReadEntry{LogId: recordId, Header: &StoredRecordHeader{Header: &protocol.RecordHeader{WriterSidecarId: admin.sidecarId.Bytes()}},
					Copies: []*RecordEntryCopy{{StreamSidecarId: admin.sidecarId, AuthPin: pushed.Pin()}}}
				if stands := recordErasureStands(auth, recordId, entry); stands != (pushed == before) {
					t.Errorf("the erasure pushed at %d stands: %t", pushed.Pin().GetVersion(), stands)
				}
			}
		})
	}
}
