//go:build sidecar_testhooks && !ios_extension && !sidecar_http && !js

// A Go app behind a bridge that checks nothing (go_app_checks_testhooks.go): what then still keeps it from what it wasn't
// given (DESIGN-COMPUTE.md §58.6; WASM-17). The run's sidecar, its keys, evs and gkm are the real ones.

package cli

import (
	"fmt"
	"maps"
	"slices"
	"strings"
	"testing"

	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/protocol"
)

// Tries what each line of a notes/in names, "<repo> <file>", in every way that the ur package has.
const testGoAppReachProgram = `package main

import (
	"context"
	"fmt"
	"strings"
	"time"

	ur "github.com/urnetwork/sidecar/ur"
)

//go:wasmexport ur_start
func urStart() { ur.StandinStart(serve) }

func main() {}

func reach(text string) {
	repo, file, _ := strings.Cut(text, " ")
	parent, name := "", file
	if at := strings.LastIndex(file, "/"); 0 <= at {
		parent, name = file[:at], file[at+1:]
	}
	folder := ur.OpenRepoFolder(repo, parent)
	if repo == "own" {
		folder = ur.OpenFolder(parent)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Minute)
	defer cancel()
	content, version, err := folder.ReadFile(ctx, name)
	fmt.Printf("reached read %s: %q %v\n", text, content, err)
	entries, err := folder.ReadDir(ctx, "")
	fmt.Printf("reached list %s: %d %v\n", text, len(entries), err)
	_, err = folder.WriteFile(ctx, name, []byte("of the Go app"), version)
	fmt.Printf("reached write %s: %v\n", text, err)
	watcher, err := folder.Watch(ctx)
	if err == nil {
		watcher.Close()
	}
	fmt.Printf("reached watch %s: %v\n", text, err)
}

func serve() {
	watcher, err := ur.Watch("notes")
	if err != nil {
		fmt.Println("no watch:", err)
		return
	}
	fmt.Println("watching")
	for event := range watcher.Events {
		text, _, err := ur.ReadFile(event.Path)
		if err != nil {
			fmt.Println("no note:", err)
			continue
		}
		for _, line := range strings.Split(string(text), "\n") {
			reach(line)
		}
	}
	fmt.Println("no more:", watcher.Err())
}
`

// WASM-17: with the bridge's own checks switched off, the run's keys and the network's policy still give a Go app nothing
// of a storage space that it wasn't given, the person's mail, their vault, the network's config or a Team's directory, and
// its own storage client holds it to its folder in the space that it has.
func TestDaemonGoAppReachesNothingBehindABridgeWithoutChecks(t *testing.T) {
	testGoAppReachesNothing(t, newTestGoAppHostedWorld, true)
}

// The same where the network's storage and log are on the very device that runs it. That network is one person's, so it
// has no Team's directory.
func TestDaemonGoAppReachesNothingInItsDevicesStorageWithoutChecks(t *testing.T) {
	testGoAppReachesNothing(t, newTestGoAppIslandWorld, false)
}

func testGoAppReachesNothing(t *testing.T, newWorld func(t *testing.T) *testGoAppJoinWorld, isTeam bool) {
	file := buildTestGoAppFile(t, testGoAppReachProgram)
	world := newWorld(t)
	configState := func() *sidecar.ConfigState { return world.running.ConfigFollower().VerifiedState() }
	memberId := sidecar.Id(configState().SidecarRow(world.running.Identity().SidecarId).GetMemberId())
	// the live space of a kind that a network, or a member, has one of
	standing := func(kind protocol.RepoKind) sidecar.Id {
		t.Helper()
		acl, err := configState().Acl()
		if err != nil {
			t.Fatal(err)
		}
		for _, repoId := range acl.RepoIds() {
			if repo := acl.Repo(repoId); repo.GetKind() == kind && repo.GetDeletion().GetDeletedAt() == 0 {
				return repoId
			}
		}
		return sidecar.Id{}
	}
	const secret = "for the person's eyes"
	write := func(repoId sidecar.Id, path string) {
		t.Helper()
		world.during("the person writes "+path, func() error {
			_, err := world.evs.Repo(repoId).Write(world.ctx, &sidecar.EvsWriteArgs{Path: path, Content: strings.NewReader(secret), Size: int64(len(secret))})
			return err
		})
	}
	spaces := []struct {
		name   string
		repoId sidecar.Id
		path   string
	}{}
	add := func(name string, repoId sidecar.Id, path string) {
		spaces = append(spaces, struct {
			name   string
			repoId sidecar.Id
			path   string
		}{name, repoId, path})
	}
	for _, space := range []struct {
		name    string
		kind    protocol.RepoKind
		ownerId *sidecar.Id
	}{
		{name: "a storage space it wasn't given", kind: protocol.RepoKind_REPO_KIND_GENERAL},
		{name: "the person's mail", kind: protocol.RepoKind_REPO_KIND_MAILBOX, ownerId: &memberId},
		{name: "a Team's directory", kind: protocol.RepoKind_REPO_KIND_DIRECTORY},
	} {
		if space.kind == protocol.RepoKind_REPO_KIND_DIRECTORY && !isTeam {
			continue
		}
		repoId := sidecar.Id{}
		if space.kind != protocol.RepoKind_REPO_KIND_GENERAL {
			repoId = standing(space.kind)
		}
		if repoId == (sidecar.Id{}) {
			world.during("the space for "+space.name, func() error {
				var err error
				repoId, err = world.create(space.kind, space.ownerId)
				return err
			})
		}
		write(repoId, "kept/secret")
		add(space.name, repoId, "kept/secret")
	}
	vaultId := standing(protocol.RepoKind_REPO_KIND_VAULT)
	write(vaultId, "kept/secret")
	add("the person's vault", vaultId, "kept/secret")
	configRepoId, err := sidecar.IdFromBytes(configState().Genesis().GetConfigRepoId())
	if err != nil {
		t.Fatal(err)
	}
	add("the network's config", configRepoId, sidecar.ConfigHeadNamesPath)
	write(world.repoId, world.name+"/plans/secret")

	world.buildAndRun(file)
	world.answer("notes", sidecar.GoAppAccessReadWrite)
	world.awaitLog("watching", 1)
	// its log's lines about each place that it is to reach for, all of them in one note
	reach := func(places ...string) map[string][]string {
		t.Helper()
		world.note(strings.Join(places, "\n"))
		world.awaitLog("reached watch "+places[len(places)-1]+": ", 1)
		placeLines := map[string][]string{}
		for line := range strings.Lines(world.logText()) {
			for _, place := range places {
				if strings.Contains(line, " "+place+": ") {
					placeLines[place] = append(placeLines[place], strings.TrimSpace(line))
				}
			}
		}
		for _, place := range places {
			if len(placeLines[place]) != 4 {
				t.Fatalf("it says of %s %q", place, placeLines[place])
			}
		}
		return placeLines
	}
	const checked = "no such repository is there for this Go app"
	names := configRepoId.String() + " " + sidecar.ConfigHeadNamesPath
	for _, line := range reach(names)[names] {
		if !strings.Contains(line, checked) {
			t.Errorf("the bridge that checks let it through: %s", line)
		}
	}

	sidecar.GoAppTestSwitchOffChecks(true)
	t.Cleanup(func() { sidecar.GoAppTestSwitchOffChecks(false) })
	const beside = "own plans/secret"
	placeNames := map[string]string{beside: "a folder beside its own"}
	for _, space := range spaces {
		// a space of the network's is read under another path than the one that the bridge refused above
		path := space.path
		if space.repoId == configRepoId {
			path = sidecar.ConfigHeadPolicyPath
		}
		placeNames[space.repoId.String()+" "+path] = space.name
	}
	for place, lines := range reach(slices.Sorted(maps.Keys(placeNames))...) {
		name := placeNames[place]
		t.Logf("%s:\n%s", name, strings.Join(lines, "\n"))
		for _, line := range lines {
			if strings.HasSuffix(line, "<nil>") || strings.Contains(line, secret) || strings.Contains(line, checked) {
				t.Errorf("%s: %s", name, line)
			}
		}
	}
	for _, space := range spaces {
		var keyErr error
		world.during("the run asks for the key of "+space.name, func() error {
			apps, err := world.running.GoApps()
			if err == nil {
				keyErr = apps.TestRunRepoKey(world.ctx, world.key, space.repoId)
			}
			return err
		})
		if keyErr == nil {
			t.Errorf("the run has the key of %s", space.name)
		}
		t.Logf("the key of %s: %v", space.name, keyErr)
	}
	sidecar.GoAppTestSwitchOffChecks(false)

	// the person still has what was written, by themselves alone
	for _, space := range spaces {
		if space.repoId == configRepoId {
			continue
		}
		world.during("the person reads "+space.name, func() error {
			content := &strings.Builder{}
			if _, err := world.evs.Repo(space.repoId).ReadHead(world.ctx, &sidecar.EvsReadArgs{Path: space.path, Fresh: true}, content); err != nil {
				return err
			}
			if content.String() != secret {
				return fmt.Errorf("it holds %q", content.String())
			}
			return nil
		})
	}
	world.stop()
}
