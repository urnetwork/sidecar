//go:build !ios_extension && !sidecar_http

package sidecar

import (
	"encoding/base64"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"testing"
	"time"
)

// TestEnclaveImageDefinitionLint checks the source recipe without assembling or booting an image.
func TestEnclaveImageDefinitionLint(t *testing.T) {
	read := func(name string) string {
		t.Helper()
		content, err := os.ReadFile(filepath.Join("enclave/image", name))
		if err != nil {
			t.Fatal(err)
		}
		return string(content)
	}
	requires := func(file string, content string, fields ...string) {
		t.Helper()
		for _, field := range fields {
			if !strings.Contains(content, field) {
				t.Errorf("%s needs %q", file, field)
			}
		}
	}

	snapshot := read("snapshot.conf")
	pin := regexp.MustCompile(`(?m)^Mirror=https://snapshot\.debian\.org/archive/debian/([0-9]{8}T[0-9]{6}Z)/$`).FindStringSubmatch(snapshot)
	epochText := regexp.MustCompile(`(?m)^Environment=SOURCE_DATE_EPOCH=([0-9]+)$`).FindStringSubmatch(snapshot)
	if len(pin) != 2 || len(epochText) != 2 {
		t.Fatalf("the mirror and build timestamp must be pinned: %q", snapshot)
	}
	snapTime, err := time.Parse("20060102T150405Z", pin[1])
	if err != nil {
		t.Fatal(err)
	}
	if strconv.FormatInt(snapTime.Unix(), 10) != epochText[1] {
		t.Fatal("the build epoch differs from the snapshot")
	}
	requires("snapshot.conf", snapshot, "RepositoryKeyCheck=yes")

	for _, role := range []string{"guest", "container"} {
		config := read(role + "/mkosi.conf")
		requires(role+"/mkosi.conf", config, "Distribution=debian", "Release=trixie", "WithRecommends=no")
		if strings.Contains(config, "Packages=") || strings.Contains(config, "Mirror=") {
			t.Errorf("%s bypasses the package lock or snapshot", role)
		}
		for _, pkg := range strings.Fields(read(role + "/packages")) {
			switch pkg {
			case "openssh-server", "dropbear", "cloud-init", "qemu-guest-agent", "waagent":
				t.Errorf("%s packages include %q", role, pkg)
			}
		}
	}

	script := read("build.sh")
	requires("build.sh", script, "sha256sum --check --strict artifacts.sha256", "sort -cu",
		"Packages=%s", "profile/packages.lock", "openssh-server|dropbear", "export SOURCE_DATE_EPOCH", "\"$recipe/snapshot.conf\"",
		"usr/lib/ur/container/rootfs", "ur-agents.nspawn", "ur-edit.nspawn")
	finalize := read("mkosi.finalize")
	requires("mkosi.finalize", finalize, "cmp -s", "dpkg-query", "getty@.service", "serial-getty@.service",
		"container-getty@.service", "console-getty.service", "systemd-getty-generator",
		"systemd-ssh-generator", "sshd.socket", "ssh.service", "systemd-networkd.service",
		"usr/lib/systemd/system/*.socket", "ln -sf /dev/null", "multi-user.target.wants/ur-enclave-boot.service")
	boot := read("ur-enclave-boot.service")
	requires("ur-enclave-boot.service", boot, "DefaultDependencies=no", "Before=multi-user.target",
		"ExecStart=/usr/bin/ur enclave boot\n", "ro,nodev,nosuid,noexec", "StandardInput=null", "LimitCORE=0")
	if strings.Contains(boot, "provideremu") || strings.Contains(boot, "ExecStart=/usr/bin/ur enclave boot --") {
		t.Fatal("boot must use the measured image's default sources")
	}
	requires("guest/mkosi.conf", read("guest/mkosi.conf"), "Bootloader=uki", "systemd.getty_auto=0", "rd.shell=0")
	requires("guest/repart/10-root.conf", read("guest/repart/10-root.conf"), "Verity=data", "ReadOnly=yes")
	requires("guest/repart/20-root-verity.conf", read("guest/repart/20-root-verity.conf"), "Verity=hash", "VerityMatchKey=root")

	kernel := read("kernel.config")
	requires("kernel.config", kernel, "CONFIG_INTEL_TDX_GUEST=y", "CONFIG_SEV_GUEST=y", "CONFIG_TSM_REPORTS=y",
		"CONFIG_DM_CRYPT=y", "CONFIG_DM_INTEGRITY=y", "CONFIG_DM_VERITY=y", "CONFIG_NF_TABLES=y",
		"CONFIG_USER_NS=y", "CONFIG_BPF_UNPRIV_DEFAULT_OFF=y", "# CONFIG_IO_URING is not set")
	if strings.Contains(kernel, "CONFIG_IO_URING=y") {
		t.Fatal("the guest enables io_uring")
	}

	lock := strings.Split(strings.TrimSpace(read("pig.lock")), "\n")
	if len(lock) != 3 || lock[0] != "module=github.com/MichaelKinsy/PiG" ||
		!regexp.MustCompile(`^version=v[0-9]+\.[0-9]+\.[0-9]+$`).MatchString(lock[1]) || !strings.HasPrefix(lock[2], "sum=h1:") {
		t.Fatal("pig.lock must name a released module and its checksum")
	}
	digest, err := base64.StdEncoding.DecodeString(strings.TrimPrefix(lock[2], "sum=h1:"))
	if err != nil || len(digest) != 32 {
		t.Fatalf("invalid PiG checksum: %v", err)
	}
}
