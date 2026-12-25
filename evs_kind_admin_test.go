package sidecar

// Who administers a repo by its kind.

import (
	"testing"

	"github.com/urnetwork/sidecar/protocol"
	"github.com/urnetwork/sidecar/protocol/bridge"
)

// A re-seed's statement over the config repo, a team's directory or a Team's record stands by whoever may re-seed it: api
// gives every config writer `admin` there, at the last two each that its person consented to (owner decisions 303 and
// 352, D-ACL-24), and none of these repos holds a row that says so (LIFE-5).
func TestEvsRepoAdminsByKindAreItsConfigWriters(t *testing.T) {
	net := newTestConfigNetOf(t, "repo admins by kind")
	memberId, member := net.consentedMember("a member")
	unconsented := net.admitAdmin("an admin's new computer")
	configRepoId, err := IdFromBytes(net.log.State().Genesis().GetConfigRepoId())
	if err != nil {
		t.Fatal(err)
	}
	directoryId := testConsentRowsRepo(net, net.owner, "the directory", protocol.RepoKind_REPO_KIND_DIRECTORY)
	recordId := testConsentRowsRepo(net, net.owner, "the Team's record", protocol.RepoKind_REPO_KIND_TEAM_RECORD)
	plainId := testConsentRowsRepo(net, net.owner, "an ordinary repo", protocol.RepoKind_REPO_KIND_GENERAL)

	// team is what it is at the directory and at the Team's record
	check := func(when string, sidecarId Id, config bool, team bool) {
		t.Helper()
		state := net.apiAtTip().State()
		acl, err := state.Acl()
		if err != nil {
			t.Fatal(err)
		}
		for repoId, want := range map[Id]bool{configRepoId: config, directoryId: team, recordId: team, plainId: sidecarId == net.owner.sidecarId} {
			kind := state.Repo(repoId).GetKind()
			if got := EvsRepoAdminIn(state, repoId, sidecarId); got != want {
				t.Errorf("%s: its statement over the %s repo counts as an admin's: %t", when, kind, got)
			}
			rights := acl.EvsAccess(AclSidecarSubject(sidecarId), repoId, AclTokenAudienceEvs, aclTime(state.TimeMs())).Rights
			if rights.Has(AclEvsAdmin) != want {
				t.Errorf("%s: api gives it %v on the %s repo", when, rights, kind)
			}
		}
	}
	setAdmins := func(adminIds ...[]byte) {
		t.Helper()
		net.mustPost(net.owner, bridge.SignedType_SIGNED_ADMIN_SET, &protocol.AdminSet{Header: net.header(), Owners: [][]byte{net.ownerMemberId.Bytes()}, Admins: adminIds})
	}
	check("the owner's computer", net.owner.sidecarId, true, true)
	check("an admin's computer nobody consented to", unconsented.sidecarId, true, false)
	check("a member's computer", member.sidecarId, false, false)
	setAdmins(memberId.Bytes())
	check("the computer of a member made an admin", member.sidecarId, true, true)
	check("the computer of an admin no more", unconsented.sidecarId, false, false)
	setAdmins()
	check("the computer of the member, an admin no more", member.sidecarId, false, false)
}
