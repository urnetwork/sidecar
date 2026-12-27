package cli

import (
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/urnetwork/sidecar"
)

// ur mount listen's file: none is every interface, and one that can't be read, or that names what is no address, keeps git's
// listeners on this computer.
func TestUrGitListenFile(t *testing.T) {
	directory := t.TempDir()
	if addresses, err := readUrGitListen(directory); err != nil || len(addresses) != 0 {
		t.Fatalf("no file: %v %v", addresses, err)
	}
	if err := writeUrGitListen(directory, []string{"127.0.0.1", "::1"}); err != nil {
		t.Fatal(err)
	}
	if addresses, err := readUrGitListen(directory); err != nil || !slices.Equal(addresses, []string{"127.0.0.1", "::1"}) {
		t.Fatalf("two addresses: %v %v", addresses, err)
	}
	for _, content := range []string{"", "{", "{}", `{"addresses":[]}`, `{"addresses":["0.0.0.0"]}`, `{"addresses":["a name"]}`} {
		if err := os.WriteFile(filepath.Join(directory, urGitListenFileName), []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
		if addresses, err := readUrGitListen(directory); err == nil || !slices.Equal(addresses, []string{"127.0.0.1"}) {
			t.Errorf("%q: %v %v", content, addresses, err)
		}
	}
	for range 2 {
		if err := writeUrGitListen(directory, nil); err != nil {
			t.Fatal(err)
		}
	}
	if entries, err := os.ReadDir(directory); err != nil || len(entries) != 0 {
		t.Errorf("left behind %v %v", entries, err)
	}
}

// What ur says of a mount: an agent's is served by neither listener and says how the person serves it, and one that others
// on the network can reach says so and how to narrow it.
func TestUrMountSaysWhoReachesIt(t *testing.T) {
	for _, c := range []struct {
		name     string
		http     *urMountHttpReply
		ssh      *urMountSshReply
		unserved bool
		says     []string
		not      []string
	}{
		{name: "an agent's", unserved: true, says: []string{"isn't served", "ur mount add --repo=0190a0a0-0000-7000-8000-000000000001 /home/dana/shared"}, not: []string{"Other devices"}},
		{name: "reached over https", http: &urMountHttpReply{Url: "http://127.0.0.1:17000/a", LanExposed: true, Pin: "sha256//pin"},
			says: []string{"Other devices", "ur mount listen 127.0.0.1"}, not: []string{"isn't served"}},
		{name: "reached over ssh", ssh: &urMountSshReply{Port: "17001", Path: "/a", LanExposed: true, HostKey: "ssh-ed25519 AAAAsynthetic"},
			says: []string{"Other devices", "ur mount listen 127.0.0.1"}},
		{name: "on this computer", http: &urMountHttpReply{Url: "http://127.0.0.1:17000/a"}, not: []string{"Other devices", "isn't served"}},
	} {
		cli, stdout, _ := newTestUrCli(filepath.Join(t.TempDir(), "s"))
		printUrMountServed(cli, "/home/dana/shared", "0190a0a0-0000-7000-8000-000000000001", c.http, c.ssh, c.unserved)
		for _, words := range c.says {
			if !strings.Contains(stdout.String(), words) {
				t.Errorf("%s: no %q in %s", c.name, words, stdout)
			}
		}
		for _, words := range c.not {
			if strings.Contains(stdout.String(), words) {
				t.Errorf("%s: %q in %s", c.name, words, stdout)
			}
		}
	}
}

// The person's own ur mount add marks the mount as theirs, over the daemon's socket.
func TestUrMountAddAtTheTerminalIsThePersons(t *testing.T) {
	device := newTestUrRepoDevice(t, urMountMethods, urMountListenMethods)
	directory := filepath.Join(t.TempDir(), "work")
	// a mount with no mark, as an agent's
	if _, err := device.mounts().Add(t.Context(), device.repoId, &sidecar.EvsMountArgs{Dir: directory, AgentLabel: "agent one"}); err != nil {
		t.Fatal(err)
	}
	mount := func() *sidecar.EvsLocalRepo {
		mount, ok := device.mounts().Get(device.repoId)
		if !ok {
			t.Fatal("the repo is not mounted")
		}
		return mount
	}
	if mount().Served() {
		t.Fatal("a mount with no mark is served")
	}
	if _, stderr, code := device.ur("", "mount", "add", directory, "--repo="+device.repoId.String()); code != urExitOk || !mount().Served() {
		t.Fatalf("the person's own: %d, served %t: %s", code, mount().Served(), stderr)
	}
	if stdout, _, code := device.ur("", "mount", "listen"); code != urExitOk || !strings.Contains(stdout, "127.0.0.1") || !strings.Contains(stdout, "--listen") {
		t.Errorf("ur mount listen: %d %s", code, stdout)
	}
}

// A directory that only an agent mounted: the person's ur mount add without --repo asks about the agent's repo by its id,
// also by another name of the directory, and serves it after their yes alone; the share says that an agent mounted it. A
// person's own mount asks nothing again.
func TestUrMountAddAsksAboutAnAgentsRepo(t *testing.T) {
	device := newTestUrRepoDevice(t, urMountMethods, urMountListenMethods)
	directory := filepath.Join(t.TempDir(), "work")
	if err := os.Mkdir(directory, 0o700); err != nil {
		t.Fatal(err)
	}
	link := filepath.Join(t.TempDir(), "link")
	if err := os.Symlink(directory, link); err != nil {
		t.Fatal(err)
	}
	if _, err := device.mounts().Add(t.Context(), device.repoId, &sidecar.EvsMountArgs{Dir: directory, AgentLabel: "agent one"}); err != nil {
		t.Fatal(err)
	}
	ur := func(answers []string, args ...string) (asked string, code int) {
		cli, _, _ := newTestUrCli(filepath.Join(device.git.directory, "s"))
		tty := &testTty{lines: answers}
		cli.openTty = func() (urTty, error) { return tty, nil }
		code = cli.main(device.world.ctx, append([]string{"ur", "mount"}, args...))
		return tty.written.String(), code
	}
	served := func() bool {
		mount, ok := device.mounts().Get(device.repoId)
		return ok && mount.Served()
	}
	for _, name := range []string{directory, link} {
		if asked, code := ur([]string{"no"}, "add", name); code != urExitOk || !strings.Contains(asked, "An agent mounted repo "+device.repoId.String()) || served() {
			t.Fatalf("a no at %s: %d, served %t, asked %q", name, code, served(), asked)
		}
	}
	if asked, _ := ur([]string{"no"}, "share", directory, sidecar.NewId().String()); !strings.Contains(asked, "which an agent mounted") || !strings.Contains(asked, device.repoId.String()) {
		t.Errorf("the share asked %q", asked)
	}
	if asked, code := ur([]string{"yes"}, "add", link); code != urExitOk || !served() {
		t.Fatalf("a yes: %d, served %t, asked %q", code, served(), asked)
	}
	if asked, code := ur(nil, "add", directory); code != urExitOk || asked != "" {
		t.Errorf("the person's own mount: %d, asked %q", code, asked)
	}
}

// A share is of the repo that the person was asked about: one that the directory isn't mounted for is refused, and nothing
// is filed.
func TestUrMountShareIsOfTheRepoAskedAbout(t *testing.T) {
	device := newTestUrRepoDevice(t, urMountMethods)
	directory := filepath.Join(t.TempDir(), "work")
	if _, stderr, code := device.ur("", "mount", "add", directory, "--repo="+device.repoId.String()); code != urExitOk {
		t.Fatalf("ur mount add: %d %s", code, stderr)
	}
	for _, repoId := range []string{"", sidecar.NewId().String()} {
		cli, _, _ := newTestUrCli(filepath.Join(device.git.directory, "s"))
		params := &urMountShareParams{Dir: directory, MemberId: sidecar.NewId().String(), RepoId: repoId}
		if err := cli.callDaemon(t.Context(), urMethodMountShare, params, true, &urMountShareReply{}); err == nil || !strings.Contains(err.Error(), "nothing is shared") {
			t.Errorf("a share of %q: %v", repoId, err)
		}
	}
}
