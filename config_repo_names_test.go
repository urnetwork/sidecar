//go:build !ios_extension && !sidecar_http && !js

package sidecar

// The repos' display names in the config's names file (config_repo_names.go).

import (
	"errors"
	"maps"
	"strings"
	"testing"
	"time"

	"google.golang.org/protobuf/proto"

	"github.com/urnetwork/sidecar/protocol"
)

// §11.12's display names: a head keeps each repo's under its id beside the devices' and the auth keys' names, which a
// change to one never touches; an empty name removes it, a head at its bound takes no more, and a row this release
// cannot show is left out without refusing the head.
func TestConfigRepoNamesLiveInTheNamesFile(t *testing.T) {
	net := newTestConfigNet(t)
	head, err := testConfigHead(t, net).WithFile(ConfigHeadNamesPath, testConfigMarshal(t, &protocol.ConfigNameTable{
		Names:    []*protocol.ConfigName{{SidecarId: net.owner.sidecarId.Bytes(), Name: "laptop"}},
		AuthKeys: []*protocol.ConfigAuthKeyName{{AuthKeyId: Id{9}.Bytes(), Name: "CI runners"}},
	}))
	if err != nil {
		t.Fatal(err)
	}
	repoIds := []Id{{1}, {2}, {3}}
	settings := &ConfigRepoNameSettings{NameMaxByteCount: 128, MaxCount: 2}
	requireNames := func(head *ConfigHead, want map[Id]string) {
		t.Helper()
		got, err := head.RepoNames()
		if err != nil || !maps.Equal(got, want) {
			t.Errorf("the head names %v, not %v: %v", got, want, err)
		}
		table := testConfigNameTable(t, head)
		if len(table.GetNames()) != 1 || table.GetNames()[0].GetName() != "laptop" || len(table.GetAuthKeys()) != 1 {
			t.Errorf("the other names changed: %v", table)
		}
	}
	both, err := head.withRepoNames(map[Id]string{repoIds[1]: "notes", repoIds[0]: "notes"}, settings)
	if err != nil {
		t.Fatal(err)
	}
	requireNames(both, map[Id]string{repoIds[0]: "notes", repoIds[1]: "notes"})
	if table := testConfigNameTable(t, both); string(table.GetRepos()[0].GetRepoId()) != string(repoIds[0].Bytes()) {
		t.Error("the names are not in repo id order")
	}
	if same, err := both.withRepoNames(map[Id]string{repoIds[1]: "notes"}, settings); err != nil || same != both {
		t.Errorf("the name a repo has already changed the head: %v", err)
	}
	if _, err := both.withRepoNames(map[Id]string{repoIds[2]: "photos"}, settings); !errors.Is(err, ErrConfigRepoNamesFull) {
		t.Errorf("a name past the bound: %v", err)
	}
	swapped, err := both.withRepoNames(map[Id]string{repoIds[1]: "", repoIds[2]: "photos"}, settings)
	if err != nil {
		t.Fatal(err)
	}
	requireNames(swapped, map[Id]string{repoIds[0]: "notes", repoIds[2]: "photos"})
	unnamed, err := swapped.withRepoNames(map[Id]string{repoIds[0]: "", repoIds[2]: ""}, settings)
	if err != nil {
		t.Fatal(err)
	}
	if !proto.Equal(testConfigNameTable(t, unnamed), testConfigNameTable(t, head)) {
		t.Error("a head whose last repo name went is not the head before the first")
	}
	// an auth key's change keeps them, down to the last key
	keyless, err := both.withAuthKeyName(Id{9}, nil, "", DefaultConfigAuthKeyNameSettings())
	if err != nil {
		t.Fatal(err)
	}
	if names, err := keyless.RepoNames(); err != nil || len(names) != 2 {
		t.Errorf("removing a key's name left %v: %v", names, err)
	}

	odd, err := head.WithFile(ConfigHeadNamesPath, testConfigMarshal(t, &protocol.ConfigNameTable{
		Names: testConfigNameTable(t, head).GetNames(), AuthKeys: testConfigNameTable(t, head).GetAuthKeys(),
		Repos: []*protocol.ConfigRepoName{
			{RepoId: []byte{9}, Name: "short id"}, {RepoId: repoIds[0].Bytes(), Name: strings.Repeat("n", 129)},
			{RepoId: repoIds[2].Bytes(), Name: "photos"},
		},
	}))
	if err != nil {
		t.Fatal(err)
	}
	requireNames(odd, map[Id]string{repoIds[2]: "photos"})
}

// A repo's name is one line a person can read, and only a person's own act on an Owner's or Admin's device gives one,
// to a repo the network holds.
func TestConfigRepoNameRefusals(t *testing.T) {
	for name, want := range map[string]string{" field notes ": "field notes", "": "", "notes (Pixel)": "notes (Pixel)", strings.Repeat("n", 128): strings.Repeat("n", 128)} {
		if got, err := ConfigRepoNameOf(name, nil); err != nil || got != want {
			t.Errorf("%q reads %q: %v", name, got, err)
		}
	}
	for _, name := range []string{"two\nlines", "a\x00b", string([]byte{0xff}), strings.Repeat("é", 65)} {
		if got, err := ConfigRepoNameOf(name, nil); !errors.Is(err, ErrConfigRepoNameInvalid) || got != "" {
			t.Errorf("%q reads %q: %v", name, got, err)
		}
	}
	world := newTestImplicitTagPreviewWorld(t, "repo names", testImplicitTagPreviewTags(t))
	running := testImplicitTagPreviewSidecar(world, world.net.owner)
	ref := world.activationWriter(world.net.owner)
	state := running.authority().(*ConfigAuthority).client.State()
	acl, err := state.Acl()
	if err != nil || len(acl.RepoIds()) == 0 {
		t.Fatalf("the world's repos: %v", err)
	}
	repoId := acl.RepoIds()[0]
	for _, origin := range []SidecarActOrigin{0, SidecarActMcp, SidecarActHook, SidecarActUnconfirmed} {
		if err := running.SetRepoNames(t.Context(), map[Id]string{repoId: "notes"}, origin); !errors.Is(err, ErrSidecarActMode) {
			t.Errorf("a name from origin %d: %v", origin, err)
		}
	}
	for _, names := range []map[Id]string{{repoId: "two\nlines"}, {testConfigId("no repo"): "notes"}} {
		if err := running.SetRepoNames(t.Context(), names, SidecarActConfirmed); !errors.Is(err, ErrConfigRepoNameInvalid) {
			t.Errorf("naming %v: %v", names, err)
		}
	}
	if names, ok := running.RepoNames(); !ok || len(names) != 0 {
		t.Errorf("the verified config names %v, %t", names, ok)
	}
	if len(ref.prepared) != 0 {
		t.Fatal("a refused name prepared a head")
	}
	// the writer takes the head with the name in it and nothing else changed
	if err := running.SetRepoNames(t.Context(), map[Id]string{repoId: " notes "}, SidecarActConfirmed); !errors.Is(err, errTestImplicitTagActivationPrepared) || len(ref.prepared) != 1 {
		t.Fatalf("a confirmed name prepared %d heads: %v", len(ref.prepared), err)
	}
	if names, err := ref.prepared[0].RepoNames(); err != nil || len(names) != 1 || names[repoId] != "notes" {
		t.Errorf("the prepared head names %v: %v", names, err)
	}
	for _, path := range world.head.Paths() {
		if path != ConfigHeadNamesPath && string(ref.prepared[0].File(path)) != string(world.head.File(path)) {
			t.Errorf("naming a repo changed %s", path)
		}
	}

	admin := world.admitAdmin()
	member := testImplicitTagPreviewSidecar(world, admin)
	world.setAdmin(admin.memberId, false)
	world.publish()
	if err := member.SetRepoNames(t.Context(), map[Id]string{repoId: "notes"}, SidecarActConfirmed); !errors.Is(err, ErrServiceSettingsSigner) {
		t.Errorf("a member's device named a repo: %v", err)
	}
}

// What a name a person types may mean: the repos the config names, less one the network's log does not hold, whose row
// a config may keep.
func TestStandingRepoNames(t *testing.T) {
	world := newTestImplicitTagPreviewWorld(t, "standing repo names", testImplicitTagPreviewTags(t))
	running := testImplicitTagPreviewSidecar(world, world.net.owner)
	acl, err := running.authority().(*ConfigAuthority).client.State().Acl()
	if err != nil || len(acl.RepoIds()) == 0 {
		t.Fatalf("the world's repos: %v", err)
	}
	standing, gone := acl.RepoIds()[0], testConfigId("a repo that is gone")
	if names, known := running.StandingRepoNames(); !known || len(names) != 0 {
		t.Errorf("a config that names nothing names %v, %t", names, known)
	}
	head, err := world.head.withRepoNames(map[Id]string{standing: "notes", gone: "notes"}, DefaultConfigRepoNameSettings())
	if err != nil {
		t.Fatal(err)
	}
	world.advanceHead(head)
	if names, ok := running.RepoNames(); !ok || len(names) != 2 {
		t.Fatalf("the config names %v, %t", names, ok)
	}
	if names, known := running.StandingRepoNames(); !known || len(names) != 1 || names[standing] != "notes" {
		t.Errorf("the repos that stand are named %v, %t", names, known)
	}
}

// A process that has just started holds no head until something reads one, and a person who picks files to bring back is
// waiting for the names: they are read then, from the head the newest base names, and one that does not read is said to be
// so, never taken for a config that names nothing.
func TestStandingRepoNamesAreReadAfterAStart(t *testing.T) {
	world := newTestImplicitTagPreviewWorld(t, "repo names after a start", testImplicitTagPreviewTags(t))
	running := testImplicitTagPreviewSidecar(world, world.net.owner)
	client := running.authority().(*ConfigAuthority).client
	acl, err := client.State().Acl()
	if err != nil || len(acl.RepoIds()) == 0 {
		t.Fatalf("the world's repos: %v", err)
	}
	standing, gone := acl.RepoIds()[0], testConfigId("a repo that is gone")
	head, err := world.head.withRepoNames(map[Id]string{standing: "notes", gone: "notes"}, DefaultConfigRepoNameSettings())
	if err != nil {
		t.Fatal(err)
	}
	world.advanceHead(head)
	client.localHead.Store(nil)
	if names, known := running.StandingRepoNames(); known {
		t.Fatalf("a device that holds no head names %v", names)
	}
	if names, err := running.readStandingRepoNames(t.Context()); err != nil || len(names) != 1 || names[standing] != "notes" {
		t.Errorf("the repos that stand are named %v, %v", names, err)
	}
	version := client.State().Base().GetConfigVersion()
	delete(world.heads, version)
	if names, err := running.readStandingRepoNames(t.Context()); err == nil {
		t.Errorf("a head that does not read names %v", names)
	}
}

// A clock on which each wait passes at once, after doing what the wait was for.
type testRepoNamesClock struct {
	RealClock
	waits  int
	during func()
}

// Counts the wait, does what it was for, and ends it at once.
func (self *testRepoNamesClock) After(time.Duration) <-chan time.Time {
	self.waits++
	self.during()
	passed := make(chan time.Time, 1)
	passed <- time.Time{}
	return passed
}

// A git session that names its repo while the daemon still opens the network's config waits for it (STORE-1's push on
// an island whose daemon git itself started again). Past the bound it says that the names are not read yet, never that
// there is no such repo, and an id waits for nothing.
func TestEvsGitSessionByNameWaitsForTheConfig(t *testing.T) {
	world := newTestImplicitTagPreviewWorld(t, "git by name", testImplicitTagPreviewTags(t))
	running := testImplicitTagPreviewSidecar(world, world.net.owner)
	acl, err := running.authority().(*ConfigAuthority).client.State().Acl()
	if err != nil || len(acl.RepoIds()) == 0 {
		t.Fatalf("the world's repos: %v", err)
	}
	repoId := acl.RepoIds()[0]
	head, err := world.head.withRepoNames(map[Id]string{repoId: "notes"}, DefaultConfigRepoNameSettings())
	if err != nil {
		t.Fatal(err)
	}
	world.advanceHead(head)
	authority := running.authority()
	hold := func(authority SidecarAuthority) {
		running.authorities.stateLock.Lock()
		defer running.authorities.stateLock.Unlock()
		running.authorities.authority = authority
	}
	hold(nil)
	clock := &testRepoNamesClock{during: func() {}}
	client := &EvsClient{settings: DefaultEvsSettings(), clock: clock}
	session := func(repo string) *DaemonGitSession { return &DaemonGitSession{Sidecar: running, Repo: repo} }

	if got, err := client.gitRepoOf(t.Context(), session("id:"+repoId.String())); err != nil || got != repoId || clock.waits != 0 {
		t.Errorf("an id before the config: %v %v after %d waits", got, err, clock.waits)
	}
	bound := int(client.settings.GitNamesWaitTimeout / client.settings.GitNamesPollInterval)
	if _, err := client.gitRepoOf(t.Context(), session("notes")); !errors.Is(err, ErrEvsGitNamesUnknown) || clock.waits != bound {
		t.Errorf("a name with no config at all: %v after %d waits, want %d", err, clock.waits, bound)
	}
	clock.waits, clock.during = 0, func() {
		if clock.waits == 3 {
			hold(authority)
		}
	}
	if got, err := client.gitRepoOf(t.Context(), session("notes")); err != nil || got != repoId || clock.waits != 3 {
		t.Errorf("a name whose config opened at the third look: %v %v after %d waits", got, err, clock.waits)
	}
	if _, err := client.gitRepoOf(t.Context(), session("other")); !errors.Is(err, ErrEvsGitRepoName) {
		t.Errorf("a name nobody gave: %v", err)
	}
}
