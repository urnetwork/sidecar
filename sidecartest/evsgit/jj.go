//go:build !sidecar_http && !js && !ios && !android && !sdk_mobile_bind && !windows

// Stock jj as a device's client (§22.9's jj row, DESIGN-THIRD-PASS.md 52.3): jj runs the world's git, which finds the
// world's git-remote-ur, so a repo cloned from its ur:// remote is fetched and pushed through the device's daemon as a
// person's is. jj keeps a repo's settings under the device's own home, never this process's.

package evsgit

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"

	"github.com/urnetwork/sidecar"
)

// The environment the device's jj and its git run in.
func (self *Device) JjEnvironment() []string {
	t := self.world.t
	t.Helper()
	home := filepath.Join(self.directory, "jj-home")
	if err := os.MkdirAll(home, 0o700); err != nil {
		t.Fatal(err)
	}
	// jj takes git from its PATH, so the world's own git goes first
	path := filepath.Dir(self.world.gitPath) + string(os.PathListSeparator) + self.gitSearchPath()
	environment := []string{"HOME=" + home, "XDG_CONFIG_HOME=" + filepath.Join(home, "config"), "GIT_CONFIG_NOSYSTEM=1", "PATH=" + path, "LC_ALL=C"}
	return append(environment, self.remoteEnvironment()...)
}

// The device's jj at jjPath, as ur opens the person's.
func (self *Device) OpenJj(jjPath string) *sidecar.EvsJj {
	t := self.world.t
	t.Helper()
	jj, err := sidecar.OpenEvsJj(self.world.ctx, &sidecar.EvsJjArgs{Path: jjPath, Environment: self.JjEnvironment(), Evs: self.clientSettings, Clock: self.world.clock})
	if err != nil {
		t.Fatal(err)
	}
	return jj
}

// Whom the device's jj commits as.
func (self *Device) JjIdentity() *sidecar.EvsJjIdentity {
	return &sidecar.EvsJjIdentity{ClientId: self.ClientId, SidecarId: self.SidecarId, AgentLabel: self.Label}
}

// The repo's ur:// remote on this device.
func (self *Device) UrRemote() string {
	self.world.t.Helper()
	return self.serveUr().url
}

// Runs jj in dir, answering its combined output and whether it succeeded.
func (self *Device) JjIn(jjPath string, dir string, args ...string) (string, bool) {
	self.world.t.Helper()
	command := exec.Command(jjPath, append([]string{"--no-pager", "--color=never"}, args...)...)
	command.Dir = dir
	command.Env = self.JjEnvironment()
	out, err := command.CombinedOutput()
	return string(out), err == nil
}

// jj in dir that must succeed, its output.
func (self *Device) MustJj(jjPath string, dir string, args ...string) string {
	self.world.t.Helper()
	out, ok := self.JjIn(jjPath, dir, args...)
	if !ok {
		self.world.t.Fatalf("jj %s: %s", strings.Join(args, " "), out)
	}
	return out
}
