//go:build !ios_extension && !sidecar_http

package sidecar

import (
	"bytes"
	"errors"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/urnetwork/sidecar/protocol"
	"github.com/urnetwork/sidecar/protocol/bridge"
)

// The folders' page of the repo access test's network as one of its devices reads it: the reader reads, the writer writes,
// and a server with the tag ci and somebody in the group design may write too.
type testRepoFolders struct {
	*testRepoAccess
	t        *testing.T
	ci       Id
	group    Id
	designer Id
	server   Id
}

func newTestRepoFolders(t *testing.T) *testRepoFolders {
	t.Helper()
	test := &testRepoFolders{testRepoAccess: newTestRepoAccess(t), t: t, ci: testConfigId("folders tag"), group: testConfigId("folders group"), server: testConfigId("folders server")}
	net := test.net
	test.designer, _ = net.consentedMember("a designer")
	net.withTagOwner(test.ci, net.ownerMemberId)
	net.withAclRows(func(rows *protocol.AclRows) {
		rows.Atoms = append(rows.Atoms, &protocol.AclAtom{Atom: test.group.Bytes(), MemberIds: [][]byte{test.designer.Bytes()}})
	})
	server := testConfigDevice{sidecarId: test.server, key: testConfigDeviceKey("folders server")}
	net.mustPost(net.owner, bridge.SignedType_SIGNED_SIDECAR_ADMIT, net.admission(server, []Id{test.ci}, false, net.log.State().TimeMs()+int64(24*time.Hour/time.Millisecond), 0))
	for _, subject := range []Id{test.designer, test.ci} {
		net.mustPost(net.owner, bridge.SignedType_SIGNED_REPO_GRANT, &protocol.RepoGrant{
			Header: net.header(), RepoId: test.repoId.Bytes(), Subject: subject.Bytes(), Role: protocol.RepoGrantRole_REPO_GRANT_ROLE_WRITER,
		})
	}
	test.authority.setState(net.log.State())
	return test
}

func (self *testRepoFolders) view(sidecarId Id, memberId Id) *repoFoldersView {
	self.t.Helper()
	state := self.net.log.State()
	acl, err := state.Acl()
	if err != nil {
		self.t.Fatal(err)
	}
	clock := newIdentityTestClock()
	clock.current = time.UnixMilli(state.TimeMs())
	view := &repoFoldersView{
		running: &Sidecar{clock: clock}, state: state, acl: acl, repo: state.Repo(self.repoId), repoId: self.repoId, sidecarId: sidecarId, memberId: memberId,
		names: &teamProjectNames{
			members: map[Id]string{self.reader: "Reader@example.com", self.writer: "writer@example.com", self.designer: "designer@example.com", self.net.ownerMemberId: "owner@example.com"},
			devices: map[Id]string{self.server: "build-1", self.net.owner.sidecarId: "Owner's laptop"},
		},
		atoms: map[Id]string{self.group: "Design", self.ci: "ci"},
	}
	view.open()
	return view
}

func testRepoFoldersPeople(people []*RepoFolderPerson) string {
	texts := []string{}
	for _, person := range people {
		texts = append(texts, strings.TrimSpace(strings.Join(append([]string{person.Name, person.Writes, person.Why}, person.Folders...), " ")))
	}
	return strings.Join(texts, "; ")
}

// The page says of each person where they may change files and why, by the rules in force: to whoever may change the rules of
// everybody, to somebody else of themself and of whom the rules name.
func TestRepoFoldersSayWhatEachPersonMayDo(t *testing.T) {
	test := newTestRepoFolders(t)
	owner := test.view(test.net.owner.sidecarId, test.net.ownerMemberId)
	if people := testRepoFoldersPeople(owner.people(nil, true)); people !=
		"designer@example.com all others; owner@example.com all others; Reader@example.com none reads; writer@example.com all others" {
		t.Errorf("without rules: %s", people)
	}
	set := aclTestOpenedSet(9, test.net.owner.sidecarId,
		aclTestPrefixRule(test.writer, "docs"), aclTestPrefixRule(test.writer, "docs/old"), aclTestPrefixRule(test.writer, "src/app"),
		aclTestPrefixRule(test.net.ownerMemberId, "notes"), aclTestPrefixRule(test.net.owner.sidecarId, ""))
	set.Roles = []*protocol.PrefixRole{aclTestPrefixRole(test.group, []Id{test.designer}, "design")}
	set.OthersWrite = true
	all := owner.people(set, true)
	if people := testRepoFoldersPeople(all); people !=
		"designer@example.com some role design; owner@example.com some rule notes; Reader@example.com none reads; writer@example.com some rule docs src/app" {
		t.Errorf("with rules: %s", people)
	}
	if !all[1].Own || !all[1].DeviceDiffers || all[0].DeviceDiffers || all[3].DeviceDiffers {
		t.Errorf("the owner's own laptop may change everything: %+v", all[1])
	}
	set.OthersWrite = false
	set.Rules = set.Rules[:0]
	if people := testRepoFoldersPeople(owner.people(set, true)); people !=
		"designer@example.com some role design; owner@example.com none others; Reader@example.com none reads; writer@example.com none others" {
		t.Errorf("where nobody else writes: %s", people)
	}
	set.OthersWrite = true
	elsewhere := test.view(NewId(), test.writer)
	if people := testRepoFoldersPeople(elsewhere.people(set, false)); people != "designer@example.com some role design; writer@example.com all others" {
		t.Errorf("a teammate reads %s", people)
	}
}

// The rules as a page lists them: one for each subject with whom it names, and none for the line that the filer writes in
// for an admin's device.
func TestRepoFoldersListTheRules(t *testing.T) {
	test := newTestRepoFolders(t)
	view := test.view(test.net.owner.sidecarId, test.net.ownerMemberId)
	owners, gone := AclAutogroupAtom(protocol.AclAutogroup_ACL_AUTOGROUP_OWNER), testConfigId("folders gone")
	set := aclTestOpenedSet(9, test.net.owner.sidecarId,
		aclTestPrefixRule(test.net.owner.sidecarId, ""), aclTestPrefixRule(test.writer, "docs"), aclTestPrefixRule(test.ci, "build"),
		aclTestPrefixRule(test.server, "logs"), aclTestPrefixRule(gone, "old"), aclTestPrefixRule(AclAutogroupAtom(protocol.AclAutogroup_ACL_AUTOGROUP_MEMBER), "notes"))
	set.Roles = []*protocol.PrefixRole{aclTestPrefixRole(test.group, []Id{test.designer}, "design"), aclTestPrefixRole(owners, []Id{test.net.ownerMemberId}, "")}
	want := map[Id]RepoFolderRule{
		test.writer: {RepoFolderWho: RepoFolderWho{Kind: RepoFolderWhoPerson, Name: "writer@example.com"}, Folders: []string{"docs"}},
		test.ci:     {RepoFolderWho: RepoFolderWho{Kind: RepoFolderWhoTag, Name: "ci", Devices: 1}, Folders: []string{"build"}},
		test.server: {RepoFolderWho: RepoFolderWho{Kind: RepoFolderWhoDevice, Name: "build-1"}, Folders: []string{"logs"}},
		gone:        {RepoFolderWho: RepoFolderWho{Kind: RepoFolderWhoTag, Gone: true}, Folders: []string{"old"}},
		AclAutogroupAtom(protocol.AclAutogroup_ACL_AUTOGROUP_MEMBER): {RepoFolderWho: RepoFolderWho{Kind: RepoFolderWhoPeople}, Folders: []string{"notes"}},
		test.group: {RepoFolderWho: RepoFolderWho{Kind: RepoFolderWhoRole, Name: "Design", People: 1}, Folders: []string{"design"}},
		owners:     {RepoFolderWho: RepoFolderWho{Kind: RepoFolderWhoRole, Role: "owner", People: 1, ChangesRules: true}, Everywhere: true},
	}
	rules := view.rules(set)
	if len(rules) != len(want) {
		t.Errorf("%d rules, not %d", len(rules), len(want))
	}
	for _, rule := range rules {
		wanted, ok := want[rule.Subject]
		who := rule.RepoFolderWho
		who.Subject = Id{}
		if !ok || who != wanted.RepoFolderWho || rule.Everywhere != wanted.Everywhere || !slices.Equal(rule.Folders, wanted.Folders) {
			t.Errorf("the rule %+v, not %+v", rule, wanted)
		}
	}
	chosen := map[Id]bool{}
	for _, choice := range view.choices() {
		if chosen[choice.Subject] || choice.Gone {
			t.Errorf("the choice %+v is there twice, or gone", choice)
		}
		chosen[choice.Subject] = true
	}
	for name, subject := range map[string]Id{"who writes": test.writer, "a tag of a server that writes": test.ci, "the server": test.server, "a group": test.group, "the owners": owners} {
		if !chosen[subject] {
			t.Errorf("no choice of %s", name)
		}
	}
	if chosen[test.reader] {
		t.Error("somebody who only reads can be held to a folder")
	}
}

func TestRepoFolderPaths(t *testing.T) {
	names := func(paths ...string) [][][]byte {
		split := [][][]byte{}
		for _, path := range paths {
			split = append(split, aclTestNames(path))
		}
		return split
	}
	if folders, everywhere := repoFolderPaths(names("b/c", "a", "b", "a-1", "a/b")); everywhere || !slices.Equal(folders, []string{"a", "a-1", "b"}) {
		t.Errorf("folders inside others: %v", folders)
	}
	if folders, everywhere := repoFolderPaths(names("a", "")); !everywhere || folders != nil {
		t.Errorf("every folder: %v", folders)
	}
	for folder, want := range map[string]string{"/design/logos/": "design|logos", "über uns": "über uns"} {
		if path, err := repoFolderPath(folder); err != nil || string(bytes.Join(path, []byte("|"))) != want {
			t.Errorf("%q: %q, %v", folder, path, err)
		}
	}
	for _, folder := range []string{"", "/", "a//b", "a/../b", ".", "a/\x00"} {
		if path, err := repoFolderPath(folder); !errors.Is(err, ErrAclPrefixSetInvalid) {
			t.Errorf("%q: %q, %v", folder, path, err)
		}
	}
}

// Every act is a person's own: an agent's, an unconfirmed one and one by a device without evs file nothing.
func TestRepoFoldersArePersonsOwn(t *testing.T) {
	test := newTestRepoFolders(t)
	ctx := t.Context()
	agent := harnessCallContext(ctx, &HarnessCall{})
	args := func(confirmed bool) *RepoFoldersChangeArgs {
		return &RepoFoldersChangeArgs{RepoId: test.repoId, Change: RepoFoldersLift, Confirmed: confirmed}
	}
	for name, err := range map[string]error{
		"an unconfirmed change": test.sidecar.ChangeRepoFolders(ctx, args(false)),
		"an agent's change":     test.sidecar.ChangeRepoFolders(agent, args(true)),
		"an unconfirmed repair": func() error { _, err := test.sidecar.PutBackRepoFolders(ctx, test.repoId, false); return err }(),
		"an agent's repair":     func() error { _, err := test.sidecar.PutBackRepoFolders(agent, test.repoId, true); return err }(),
		"an unconfirmed reset":  func() error { _, err := test.sidecar.ResetRepoBranch(ctx, test.repoId, NewId(), false); return err }(),
		"an agent's reset":      func() error { _, err := test.sidecar.ResetRepoBranch(agent, test.repoId, NewId(), true); return err }(),
	} {
		if !errors.Is(err, ErrDirectoryPersonOnly) {
			t.Errorf("%s: %v", name, err)
		}
	}
	if posts := test.deltaApi.postsSoFar(); len(posts) != 0 {
		t.Errorf("%d statements posted", len(posts))
	}
}
