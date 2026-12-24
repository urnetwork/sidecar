//go:build !sidecar_http && !ios_extension

// Who the mail's groups are, under the policy engine that the http build doesn't have.

package sidecar

import (
	"testing"

	"github.com/urnetwork/sidecar/protocol"
	"github.com/urnetwork/sidecar/protocol/bridge"
)

// mail:autogroup:groups (§15.8; owner decision 1224): with the default policies an Owner's or Admin's devices make, send
// as and receive for a group's address and admin's group inbox, and no Member, Auditor or agent does. It takes no
// address that leads to anybody's mailbox, and an address may be written before its group's repo is made. A Team that
// names the form for a Member gives groups alone: admin's names stay an Owner's or Admin's.
func TestAclMailGroupsAreAnOwnersOrAdmins(t *testing.T) {
	for _, c := range []struct {
		name   string
		policy string
		// the Member a rule of the document names the groups for
		named bool
	}{
		{name: "a network with no document"},
		{name: "Team's starting document", policy: string(AclTeamStartDocumentFor(AuthFeatureMailRules))},
		{name: "a document that names the groups for dana", named: true, policy: `{ "grants": [
			{ "src": ["autogroup:member"], "dst": ["mail:autogroup:self"], "allow": ["send", "listen"] },
			{ "src": ["autogroup:admin", "user:dana@team.example"], "dst": ["mail:autogroup:groups"], "allow": ["send", "listen"] },
		] }`},
	} {
		world := newAclCompileWorld("mail groups")
		world.authFeatures = AuthFeatureMailRules
		world.tag("sidecar")
		olga, amir := world.member("olga@team.example", bridge.MemberRole_MEMBER_ROLE_OWNER), world.member("amir@team.example", bridge.MemberRole_MEMBER_ROLE_ADMIN)
		dana, uma := world.member("dana@team.example", bridge.MemberRole_MEMBER_ROLE_MEMBER), world.member("uma@team.example", bridge.MemberRole_MEMBER_ROLE_AUDITOR)
		devices := map[string]Id{
			"olga": world.device("olga laptop", olga), "amir": world.device("amir laptop", amir), "dana": world.device("dana laptop", dana),
			"uma": world.device("uma laptop", uma), "olga's agent": world.agent("olga agent", olga, "worker"),
		}
		olgaMailbox, danaMailbox := world.repo("olga mailbox", protocol.RepoKind_REPO_KIND_MAILBOX, olga), world.repo("dana mailbox", protocol.RepoKind_REPO_KIND_MAILBOX, dana)
		inbox := func(label string, role protocol.RepoInbox) Id {
			repoId := world.repo(label, protocol.RepoKind_REPO_KIND_GENERAL, Id{})
			world.statements.Repos[len(world.statements.Repos)-1].Inbox = role
			return repoId
		}
		support, admins := inbox("support", protocol.RepoInbox_REPO_INBOX_GROUP), inbox("admins", protocol.RepoInbox_REPO_INBOX_ADMIN)
		plain, deleted := inbox("notes", protocol.RepoInbox_REPO_INBOX_NONE), inbox("old", protocol.RepoInbox_REPO_INBOX_GROUP)
		world.statements.Repos[len(world.statements.Repos)-1].Deletion = &protocol.AclRepoDeletionRow{DeletedAt: 1}
		if c.policy != "" {
			world.setPolicy(t, c.policy)
		}
		engine := testAclMailEngine(t, world, devices["olga"])
		for _, address := range []struct {
			name  string
			alias string
			repo  Id
			// whether whom the groups are given to, and whether an Owner or Admin alone, holds it
			group bool
			admin bool
			// the one person whose mailbox it leads to
			own string
		}{
			{name: "a group's", alias: "support", repo: support, group: true},
			{name: "a group's before its repo is made", alias: "sales", repo: NewId(), group: true},
			{name: "admin@ to admin's inbox", alias: "admin", repo: admins, admin: true},
			{name: "postmaster@ to a group", alias: "postmaster", repo: support, admin: true},
			{name: "admin@ to a repo not made yet", alias: "admin", repo: NewId(), admin: true},
			{name: "one to a repo that is no inbox", alias: "notes", repo: plain},
			{name: "one to a deleted group", alias: "old", repo: deleted},
			{name: "one that leads nowhere", alias: "support"},
			{name: "olga's own", alias: "olga", repo: olgaMailbox, own: "olga"},
			{name: "dana's own", alias: "dana", repo: danaMailbox, own: "dana"},
			{name: "mailer-daemon", alias: "mailer-daemon", repo: support},
			{name: "a reserved name", alias: "r-k5mzq7x2", repo: support},
		} {
			for person, device := range devices {
				isAdmin := person == "olga" || person == "amir"
				want := address.own == person || address.admin && isAdmin || address.group && (isAdmin || c.named && person == "dana")
				mail := AclMailAddress{Alias: address.alias, MailboxRepoId: address.repo}
				for _, action := range []protocol.AclAction{protocol.AclAction_ACL_ACTION_SEND, protocol.AclAction_ACL_ACTION_LISTEN} {
					if decision := engine.AllowAlias(AclSidecarSubject(device), action, mail, aclTestNow); decision.Allowed != want {
						t.Errorf("%s: %s, %s by %s: %+v", c.name, address.name, action, person, decision)
					}
				}
				if honored := engine.HonorsMailcfgRecord(device, mail, aclTestNow); honored != want {
					t.Errorf("%s: %s, a record by %s is honored %t", c.name, address.name, person, honored)
				}
			}
		}
	}
}
