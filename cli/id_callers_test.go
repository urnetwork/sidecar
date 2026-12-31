package cli

import (
	"strings"
	"testing"

	"github.com/urnetwork/sidecar"
)

// A command finds what an id names in either form of it, and nothing by an id's start (owner decision 1740).
func TestUrCommandsTakeAnIdInEachForm(t *testing.T) {
	id := sidecar.NewId()
	other := sidecar.NewId()
	access := &sidecar.TeamAccess{
		Roles: []*sidecar.TeamAccessRole{{Kind: sidecar.TeamAccessRoleOwn, Name: "Other", RoleId: &other}, {Kind: sidecar.TeamAccessRoleOwn, Name: "Design", RoleId: &id}},
		Rules: []*sidecar.TeamAccessRule{{RuleId: other}, {RuleId: id}},
	}
	directory := &sidecar.DirectoryRoles{Roles: []*sidecar.DirectoryRole{{RoleId: &other}, {RoleId: &id}}}
	networks := []urNetworkStatus{{NetworkId: other}, {NetworkId: id, Reason: string(sidecar.SidecarReasonKeystoreLost)}}
	migration := &sidecar.DaemonStorageMigration{State: string(sidecar.SidecarMigrationPaused), NeedsReview: true,
		Repos: []*sidecar.DaemonStorageMigrationRepo{{RepoId: other}, {RepoId: id}}}
	readers := map[string]func(text string) bool{
		"a role": func(text string) bool {
			role, err := urAclRoleOf(access, text)
			return err == nil && role == access.Roles[1]
		},
		"a role with its kind": func(text string) bool {
			role, err := urAclRoleOf(access, "role:"+text)
			return err == nil && role == access.Roles[1]
		},
		"a rule": func(text string) bool {
			rule, err := urAclRuleOf(access, text)
			return err == nil && rule == access.Rules[1]
		},
		"a group's role": func(text string) bool {
			role, err := urGroupRoleOf(directory, text)
			return err == nil && role == directory.Roles[1]
		},
		"a network that lost its keys": func(text string) bool {
			return urLostNetwork(networks, text) == &networks[1]
		},
		"a repository in review": func(text string) bool {
			return urStorageRepoInReview(migration, text) == migration.Repos[1]
		},
	}
	for name, reads := range readers {
		for _, text := range []string{id.String(), sidecar.ToolIdDigits(id.String()), strings.ToUpper(id.String()), strings.ToUpper(sidecar.ToolIdDigits(id.String()))} {
			if !reads(text) {
				t.Errorf("%s isn't found by %s", name, text)
			}
		}
		if start := id.String()[:8]; reads(start) {
			t.Errorf("%s is found by the start of its id", name)
		}
	}
}
