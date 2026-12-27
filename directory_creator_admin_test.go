//go:build !ios_extension && !sidecar_http

package sidecar

// Who administers a Team's directory once the role of the person whose device made it ends.

import (
	"slices"
	"testing"
	"time"

	"github.com/urnetwork/sidecar/protocol"
	"github.com/urnetwork/sidecar/protocol/bridge"
)

// The device that made the directory administers it as every config writer does (§8.8's directory row): while its person
// is an Owner, an Admin or a Network admin, and not from the AdminSet on that ends the role, though the row of its
// RepoCreate goes on standing in the log. Each judge says so at once, and what that device brought here before goes on
// standing (EvsRepoAdminOnce).
func TestDirectoryCreatorAdministersItOnlyWhileItWritesConfigHeads(t *testing.T) {
	net := newTestConfigNetOf(t, "a directory's maker")
	adminId, admin := net.consentedMember("an admin")
	setRoles := func(roles *protocol.AdminSet) {
		t.Helper()
		roles.Header, roles.Owners = net.header(), [][]byte{net.ownerMemberId.Bytes()}
		net.mustPost(net.owner, bridge.SignedType_SIGNED_ADMIN_SET, roles)
	}
	setRoles(&protocol.AdminSet{Admins: [][]byte{adminId.Bytes()}})
	directoryId := testConsentRowsRepo(net, admin, "the team's directory", protocol.RepoKind_REPO_KIND_DIRECTORY)
	check := func(when string, device testConfigDevice, want bool) {
		t.Helper()
		state := net.apiAtTip().State()
		acl, err := state.Acl()
		if err != nil {
			t.Fatal(err)
		}
		directoryAdmins, err := NewDirectoryAuthView(state).DirectoryAdmins(state.Pin())
		if err != nil {
			t.Fatal(err)
		}
		now := time.UnixMilli(state.TimeMs())
		scope := aclExchangeScope(directoryId, "admin")
		grant, err := AclExchangeScopes(state, &AclExchangeRequest{SidecarId: device.sidecarId, Audience: AclTokenAudienceEvs, Scopes: []string{scope}, Now: now})
		for judge, admits := range map[string]bool{
			"evs":           acl.EvsAccess(AclSidecarSubject(device.sidecarId), directoryId, AclTokenAudienceEvs, now).Rights.Has(AclEvsAdmin),
			"gkm":           acl.EvsAccess(AclSidecarSubject(device.sidecarId), directoryId, AclTokenAudienceGkm, now).Rights.Has(AclEvsAdmin),
			"api":           err == nil && slices.Contains(grant.Scopes, scope),
			"a reader":      EvsRepoAdminIn(state, directoryId, device.sidecarId),
			"gkm's form":    GkmFormSignerAllowed(state, directoryId, device.sidecarId) == nil,
			"the directory": slices.Contains(directoryAdmins, device.sidecarId),
		} {
			if admits != want {
				t.Errorf("%s, %s takes the device for an admin: %t", when, judge, admits)
			}
		}
	}
	check("while an Admin's", admin, true)
	setRoles(&protocol.AdminSet{NetworkAdmins: [][]byte{adminId.Bytes()}})
	check("while a Network admin's", admin, true)

	setRoles(&protocol.AdminSet{})
	check("once a member's", admin, false)
	check("the Owner's, beside it", net.owner, true)
	if state := net.apiAtTip().State(); !evsRepoAdminRowStands(state.Repo(directoryId), admin.sidecarId) || !EvsRepoAdminOnce(state, directoryId, admin.sidecarId) {
		t.Error("the maker's row vouches no more for what it brought here")
	}
	deletionId := NewId().Bytes()
	deletion := func() *protocol.RepoDelete {
		return &protocol.RepoDelete{Header: net.header(), RepoId: directoryId.Bytes(), DeletionId: deletionId}
	}
	restore := func() *protocol.RepoRestore {
		return &protocol.RepoRestore{Header: net.header(), RepoId: directoryId.Bytes(), DeletionId: deletionId}
	}
	net.mustRefuse(admin, bridge.SignedType_SIGNED_REPO_DELETE, deletion(), ErrConfigAuthority)
	net.mustPost(net.owner, bridge.SignedType_SIGNED_REPO_DELETE, deletion())
	net.mustRefuse(admin, bridge.SignedType_SIGNED_REPO_RESTORE, restore(), ErrConfigAuthority)
	net.mustPost(net.owner, bridge.SignedType_SIGNED_REPO_RESTORE, restore())

	setRoles(&protocol.AdminSet{Admins: [][]byte{adminId.Bytes()}})
	check("an Admin's again", admin, true)
}
