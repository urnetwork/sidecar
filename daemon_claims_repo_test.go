//go:build !js && !ios && !android && !sdk_mobile_bind && !ios_extension && !sidecar_http

package sidecar

import (
	"os"
	"path/filepath"
	"testing"
)

// §16.11's where for a session in an evs repo: a clone, by name, by id or from a mount's local address, and the tree a
// repo is mounted for all resolve to the repo's id with the config's name, which a run shows only while the repo is
// announced. A clone whose repo this device cannot tell gives neither an id nor its remote's text.
func TestClaimsNameAnEvsTreeByItsRepo(t *testing.T) {
	world := newTestImplicitTagPreviewWorld(t, "claims in an evs repo", testImplicitTagPreviewTags(t))
	running := testImplicitTagPreviewSidecar(world, world.net.owner)
	acl, err := running.authority().(*ConfigAuthority).client.State().Acl()
	if err != nil || len(acl.RepoIds()) == 0 {
		t.Fatalf("the world's repos: %v", err)
	}
	repoId, otherRepoId := acl.RepoIds()[0], testConfigId("a repo of another network")
	head, err := world.head.withRepoNames(map[Id]string{repoId: "field notes"}, DefaultConfigRepoNameSettings())
	if err != nil {
		t.Fatal(err)
	}
	world.advanceHead(head)
	mounted := &EvsLocalRepo{RepoId: repoId}
	client := &EvsClient{}
	client.localTier = &EvsMounts{client: client, repoIdMounts: map[Id]*EvsLocalRepo{repoId: mounted}}
	running.leg = &sidecarConnectLeg{sidecar: running, components: []SidecarComponent{&EvsComponent{client: client}}}

	home := t.TempDir()
	project := filepath.Join(home, "work", "billing")
	if err := os.MkdirAll(filepath.Join(project, ".git"), 0o700); err != nil {
		t.Fatal(err)
	}
	daemon := newDispatchTestDaemon(t)
	daemon.settings.Home = home
	networkId := world.client.NetworkId()
	if err := daemon.AddSidecar(networkId, running); err != nil {
		t.Fatal(err)
	}
	resolve := func(remote string) *SidecarClaimsResolution {
		t.Helper()
		writeTestFile(t, filepath.Join(project, ".git", "config"), "[remote \"origin\"]\n\turl = "+remote+"\n")
		hello := &DaemonHello{UrLocal: 1, Mode: DaemonModeHook, Version: "synthetic-version", Cwd: project}
		return daemon.ResolveClaims(t.Context(), hello, networkId)
	}

	for _, remote := range []string{
		"ur://" + networkId.String() + "/field%20notes",
		"ur://" + networkId.String() + "/id:" + repoId.String(),
		"ur::ur://" + networkId.String() + "/id:" + repoId.String(),
		"http://127.0.0.1:41234" + EvsGitHttpPath(repoId),
		"ssh://ur@127.0.0.1:41235" + EvsGitHttpPath(repoId),
	} {
		if got := resolve(remote); !got.EvsRepo || got.RepoId == nil || *got.RepoId != repoId || got.ProjectLabel != "field notes" {
			t.Errorf("%s: %+v", remote, got)
		}
	}
	for _, remote := range []string{
		"ur://" + networkId.String() + "/launch%20plan",
		"ur://" + testConfigId("another network").String() + "/field%20notes",
		"ur://" + networkId.String() + "/field/notes",
		"https://192.0.2.7:41234" + EvsGitHttpPath(otherRepoId),
	} {
		if got := resolve(remote); !got.EvsRepo || got.RepoId != nil || got.ProjectLabel != "" {
			t.Errorf("%s, which this device cannot tell: %+v", remote, got)
		}
	}
	elsewhere := "https://git.example/acme/billing.git"
	if got := resolve(elsewhere); got.EvsRepo || got.RepoId != nil || got.ProjectLabel != testClaimsProjectKey {
		t.Errorf("a tree of no evs repo: %+v", got)
	}

	// the person's own tree a repo is mounted for, whose remote is still the forge it came from, by another path to it
	link := filepath.Join(home, "billing-link")
	if err := os.Symlink(project, link); err != nil {
		t.Skipf("no symlink here: %v", err)
	}
	mounted.Dir = link
	if got := resolve(elsewhere); !got.EvsRepo || got.RepoId == nil || *got.RepoId != repoId || got.ProjectLabel != "field notes" {
		t.Errorf("a mounted tree: %+v", got)
	}

	// another work tree of that repository (git worktree add), as a harness makes one for each of its sessions, whose
	// remote is the same forge's; and a repository within it (git submodule), which is one of its own
	within := func(name string, gitDirectory string, files map[string]string) *SidecarClaimsResolution {
		t.Helper()
		directory := filepath.Join(home, "work", name)
		gitDirectory = filepath.Join(project, ".git", filepath.FromSlash(gitDirectory))
		for _, made := range []string{directory, gitDirectory} {
			if err := os.MkdirAll(made, 0o700); err != nil {
				t.Fatal(err)
			}
		}
		for file, content := range files {
			writeTestFile(t, filepath.Join(gitDirectory, file), content)
		}
		writeTestFile(t, filepath.Join(directory, ".git"), "gitdir: "+gitDirectory+"\n")
		return daemon.ResolveClaims(t.Context(), &DaemonHello{UrLocal: 1, Mode: DaemonModeHook, Version: "synthetic-version", Cwd: directory}, networkId)
	}
	if got := within("billing-review", "worktrees/billing-review", map[string]string{"commondir": "../..\n"}); !got.EvsRepo || got.RepoId == nil ||
		*got.RepoId != repoId || got.ProjectLabel != "field notes" {
		t.Errorf("another work tree of a mounted repository: %+v", got)
	}
	submodule := map[string]string{"config": "[remote \"origin\"]\n\turl = https://git.example/acme/fonts.git\n"}
	if got := within("fonts", "modules/fonts", submodule); got.EvsRepo || got.RepoId != nil || got.ProjectLabel != "git.example/acme/fonts" {
		t.Errorf("a submodule of a mounted repository: %+v", got)
	}

	// a clone of that tree by its folder, as a harness makes one to work in, and of a clone of the network's own address;
	// a clone of any other folder is no evs repo's
	cloned := func(name string, remote string) *SidecarClaimsResolution {
		t.Helper()
		directory := filepath.Join(home, "work", name)
		if err := os.MkdirAll(filepath.Join(directory, ".git"), 0o700); err != nil {
			t.Fatal(err)
		}
		writeTestFile(t, filepath.Join(directory, ".git", "config"), "[remote \"origin\"]\n\turl = "+remote+"\n")
		return daemon.ResolveClaims(t.Context(), &DaemonHello{UrLocal: 1, Mode: DaemonModeHook, Version: "synthetic-version", Cwd: directory}, networkId)
	}
	cloned("notes", "ur://"+networkId.String()+"/field%20notes")
	for _, remote := range []string{project, filepath.Join(project, ".git"), "file://" + filepath.ToSlash(project), filepath.Join(home, "work", "notes")} {
		if got := cloned("billing-run", remote); !got.EvsRepo || got.RepoId == nil || *got.RepoId != repoId || got.ProjectLabel != "field notes" {
			t.Errorf("a clone of %s: %+v", remote, got)
		}
	}
	cloned("elsewhere", elsewhere)
	for _, remote := range []string{filepath.Join(home, "work", "elsewhere"), filepath.Join(project, "vendor", "fonts.git"), "../billing"} {
		if got := cloned("billing-run", remote); got.EvsRepo || got.RepoId != nil || got.ProjectLabel != "billing-run" {
			t.Errorf("a clone of %s, no evs repo's: %+v", remote, got)
		}
	}
}

// A file url puts a slash before a Windows drive's letter, which no folder there is named with. Elsewhere the slash is the
// root, and a folder may be named as a drive is.
func TestDaemonFileUrlPathDropsTheSlashBeforeADrive(t *testing.T) {
	for _, one := range []struct {
		host    string
		path    string
		windows bool
		want    string
	}{
		{host: "C:", path: "/work/notes", windows: true, want: "C:/work/notes"},
		{host: "localhost", path: "/C:/work/notes", windows: true, want: "C:/work/notes"},
		{host: "C:", path: "/work/notes", windows: false, want: "/work/notes"},
		{path: "/C:/work/notes", windows: true, want: "C:/work/notes"},
		{path: "/d:/notes", windows: true, want: "d:/notes"},
		{path: "/work/notes", windows: true, want: "/work/notes"},
		{path: "/C:/work/notes", windows: false, want: "/C:/work/notes"},
		{path: "/work/notes", windows: false, want: "/work/notes"},
	} {
		if path := daemonFileUrlPath(one.host, one.path, one.windows); path != one.want {
			t.Errorf("%s%s, windows %t: %s, want %s", one.host, one.path, one.windows, path, one.want)
		}
	}
}

// A mount's address names its repo in either form of its id.
func TestClaimsReadARepoIdInEachForm(t *testing.T) {
	checkIdReader(t, "a mount's address", func(text string) (Id, error) {
		id, ok := evsServedRepo("ssh://ur@127.0.0.1:2222/" + text + ".git")
		if !ok {
			return id, ErrToolId
		}
		return id, nil
	})
}
