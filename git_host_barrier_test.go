//go:build sidecar_testhooks && !ios_extension && !sidecar_http && !js && !ios && !android && !sdk_mobile_bind && !windows

// The app ending at each step of a clone and a fetch from an outside host (DESIGN-THIRD-PASS.md entry 6, §57): the disk
// as it is there is kept and put back, and the same command run on it makes everything whole.

package sidecar

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// Runs command and answers the device's disk at the first pass of each step, by its name.
func (self *testGitHostDevice) disks(command func()) map[string]string {
	self.t.Helper()
	disks := map[string]string{}
	SetTestHooks(&TestHooks{Barrier: func(name string, key string) {
		if disks[name] != "" || !strings.HasPrefix(name, "git.") {
			return
		}
		disks[name] = self.t.TempDir()
		if err := os.CopyFS(disks[name], os.DirFS(self.root)); err != nil {
			self.t.Error(err)
		}
	}})
	defer SetTestHooks(nil)
	command()
	return disks
}

// Puts a disk back, as the next start of the app finds it.
func (self *testGitHostDevice) restore(disk string) {
	self.t.Helper()
	if disk == "" {
		self.t.Fatal("a step that nothing passed")
	}
	if err := os.RemoveAll(self.root); err != nil {
		self.t.Fatal(err)
	}
	if err := os.CopyFS(self.root, os.DirFS(disk)); err != nil {
		self.t.Fatal(err)
	}
}

func TestGitHostKilledAtEveryStep(t *testing.T) {
	steps := []string{"git.store_pack", "git.store_index", "git.host_fetch_registered"}
	device := newTestGitHostDevice(t, true)
	gitStock(t, device.hosted(), "config", "uploadpack.allowFilter", "true")
	device.source.write("README.md", "one\n")
	device.source.commit("First")
	device.source.write("README.md", "two\n")
	second := device.source.commit("Second")
	device.publish("main:main")
	whole := func(step string, tip string) {
		t.Helper()
		dir := filepath.Join(device.root, "work")
		if head := strings.TrimSpace(gitStock(t, dir, "rev-parse", "refs/remotes/origin/main")); head != tip {
			t.Errorf("%s: the worktree follows %s", step, head)
		}
		if status := gitStock(t, dir, "status", "--porcelain"); status != "" {
			t.Errorf("%s: %q", step, status)
		}
		repository := device.open("work")
		defer repository.Close()
		if log, err := repository.Log(context.Background(), &GitLogArgs{Rev: "origin/main"}); err != nil || len(log) < 2 {
			t.Errorf("%s: %d commits, %v", step, len(log), err)
		}
	}
	clone := func() {
		t.Helper()
		repository, _, err := device.clone("work", "")
		if err != nil {
			t.Fatal(err)
		}
		repository.Close()
	}
	disks := device.disks(clone)
	for _, step := range steps {
		device.restore(disks[step])
		clone()
		whole("a clone cut at "+step, second)
	}

	device.source.write("README.md", "three\n")
	third := device.source.commit("Third")
	device.publish("main:main")
	fetch := func() {
		t.Helper()
		repository := device.open("work")
		defer repository.Close()
		if _, err := repository.Fetch(context.Background(), nil); err != nil {
			t.Fatal(err)
		}
	}
	disks = device.disks(fetch)
	for _, step := range steps {
		device.restore(disks[step])
		fetch()
		whole("a fetch cut at "+step, third)
	}
}

// A push whose app ended before the host answered is settled by asking the host where the branch stands
// (TestGitHostPushEffect has every case); a directory with anything of a person's in it is never cleared for a clone.
func TestGitHostCloneClearsOnlyItsOwn(t *testing.T) {
	device := newTestGitHostDevice(t, false)
	device.source.write("README.md", "one\n")
	first := device.source.commit("First")
	device.publish("main:main")
	disks := device.disks(func() {
		if _, _, err := device.clone("work", ""); err != nil {
			t.Fatal(err)
		}
	})
	dir := filepath.Join(device.root, "work")
	for name, change := range map[string]func(){
		"a file beside it":  func() { os.WriteFile(filepath.Join(dir, "notes.txt"), []byte("mine\n"), 0o600) },
		"a staged file":     func() { os.WriteFile(filepath.Join(dir, ".git/index"), []byte("index"), 0o600) },
		"a branch":          func() { os.WriteFile(filepath.Join(dir, ".git/refs/heads/mine"), []byte(first+"\n"), 0o600) },
		"another remote":    func() { replaceTestGitHostFile(t, filepath.Join(dir, ".git/ur/state"), "acme/app", "acme/other") },
		"stock git's state": func() { os.Remove(filepath.Join(dir, ".git/ur/state")) },
	} {
		device.restore(disks["git.store_pack"])
		change()
		if _, _, err := device.clone("work", ""); err != ErrGitCloneTargetNotEmpty {
			t.Errorf("%s: %v", name, err)
		}
	}
}

func replaceTestGitHostFile(t *testing.T, name string, old string, new string) {
	t.Helper()
	content, err := os.ReadFile(name)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(name, []byte(strings.ReplaceAll(string(content), old, new)), 0o600); err != nil {
		t.Fatal(err)
	}
}
