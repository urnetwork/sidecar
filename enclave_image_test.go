//go:build !ios_extension && !sidecar_http

// Verify the local measured image recipe and its negative controls.
package sidecar

import (
	"bytes"
	"compress/gzip"
	"crypto/md5"
	"encoding/binary"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"runtime"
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
	requires("build.sh", script, "(cd \"$staged\" && sha256sum --check --strict artifacts.sha256)", "sort -cu",
		"cp \"$input/$artifact\" \"$staged/$artifact\"", "chmod 0400 \"$staged\"/*",
		"Packages=%s", "profile/packages.lock", "openssh-server|dropbear", "export SOURCE_DATE_EPOCH", "\"$recipe/snapshot.conf\"",
		"usr/lib/ur/container/rootfs", "ur-agents.nspawn", "ur-edit.nspawn")
	verifyUKI := strings.Index(script, `python3 "$recipe/verify-built-uki.py" "$publish" "$recipe"`)
	publish := strings.Index(script, `mv -fT -- "$publish" "$output/ur-enclave.raw"`)
	if verifyUKI < 0 || publish < verifyUKI {
		t.Fatal("the raw guest disk must be verified before publication")
	}
	finalize := read("mkosi.finalize")
	requires("mkosi.finalize", finalize, "cmp -s", "dpkg-query", "getty@.service", "serial-getty@.service",
		"container-getty@.service", "console-getty.service", "systemd-getty-generator",
		"systemd-ssh-generator", "sshd.socket", "ssh.service", "systemd-networkd.service",
		"usr/lib/systemd/system/*.socket", "ln -sf /dev/null", "multi-user.target.wants/ur-enclave-boot.service",
		"verify-staged-image.sh")
	boot := read("ur-enclave-boot.service")
	requires("ur-enclave-boot.service", boot, "DefaultDependencies=no", "Before=multi-user.target",
		"ExecStart=/usr/bin/ur enclave boot\n", "ro,nodev,nosuid,noexec", "StandardInput=null", "LimitCORE=0",
		"/run/initramfs/ur-enclave-firewall.ready", "ExecStartPre=/usr/sbin/nft list table inet ur_enclave")
	if strings.Contains(boot, "provideremu") || strings.Contains(boot, "ExecStart=/usr/bin/ur enclave boot --") {
		t.Fatal("boot must use the measured image's default sources")
	}
	requires("guest/mkosi.conf", read("guest/mkosi.conf"), "Bootloader=uki", "systemd.getty_auto=0", "rd.shell=0 rd.emergency=poweroff", "rd.neednet=1 ip=dhcp")
	requires("guest/repart/10-root.conf", read("guest/repart/10-root.conf"), "Verity=data", "ReadOnly=yes")
	requires("guest/repart/20-root-verity.conf", read("guest/repart/20-root-verity.conf"), "Verity=hash", "VerityMatchKey=root")
	requires("dracut/ur-enclave.conf", read("dracut/ur-enclave.conf"), `compress="gzip"`, `early_microcode="no"`, " systemd-veritysetup ")
	// mkosi has an initrd of its own, without the early firewall, unless finalize leaves it one
	requires("mkosi.finalize", finalize, `mkosi-chroot dracut --force --no-hostonly --reproducible --kver "$kernel" "$ARTIFACTDIR/io.mkosi.initrd/ur-enclave.initrd"`)
	for _, config := range []string{"guest/mkosi.conf", "ubuntu/guest/mkosi.conf"} {
		requires(config, read(config), "KernelModulesInitrd=no")
	}

	kernel := read("kernel.config")
	requires("kernel.config", kernel, "CONFIG_INTEL_TDX_GUEST=y", "CONFIG_SEV_GUEST=y", "CONFIG_TSM_REPORTS=y",
		"CONFIG_DM_CRYPT=y", "CONFIG_DM_INTEGRITY=y", "CONFIG_DM_VERITY=y", "CONFIG_NF_TABLES=y",
		"CONFIG_BLK_DEV_INITRD=y", `CONFIG_INITRAMFS_SOURCE=""`, "CONFIG_RD_GZIP=y",
		"CONFIG_USER_NS=y", "CONFIG_BPF_UNPRIV_DEFAULT_OFF=y", "# CONFIG_IO_URING is not set",
		"CONFIG_NETFILTER=y", "CONFIG_NF_TABLES_INET=y", "# CONFIG_IP_PNP is not set")
	if strings.Contains(kernel, "CONFIG_IO_URING=y") {
		t.Fatal("the guest enables io_uring")
	}

	// The container's jj is held to the recipe's own pin before it is unpacked (DESIGN-THIRD-PASS.md 52.3);
	// TestEvsJjImagePin holds the pin to the newest release tested.
	lock := read("jj.lock")
	const releases = "https://github.com/jj-vcs/jj/releases/download/"
	if !regexp.MustCompile(`^version=[0-9.]+\nurl=` + regexp.QuoteMeta(releases) + `v[0-9.]+/jj-v[0-9.]+-x86_64-unknown-linux-musl\.tar\.gz\nsha256=[0-9a-f]{64}\n$`).MatchString(lock) {
		t.Errorf("the jj pin is not a release's archive and digest: %q", lock)
	}
	requires("build.sh", script, `"$(sed -n 's/^sha256=//p' "$recipe/jj.lock")"`, `sha256sum --check --strict "$work/jj.sha256"`,
		`"$container/usr/local/bin/jj"`, `"$container/usr/share/doc/jj/LICENSE"`)
	requires("build.sh", script, `'*-updates' '*-security' '*-debug'`)

	// HIMP-12: the image carries no PiG (DESIGN-SECOND-PASS entry 22, D-HIMP-7, D-HIMP-20). Its staged inputs are ur, the
	// Rust toolchain, jj's archive, the templates' check tools, the kernel package and the two package locks alone, no pin
	// of PiG is left, and no file of the recipe or of the containers' definitions, the package lists among them, names it.
	requires("build.sh", script,
		"for artifact in ur rust-toolchain.tar jj.tar.gz template-tools.tar linux-image-ur-enclave.deb guest.packages.lock container.packages.lock; do",
		`test "$(wc -l < "$staged/artifacts.sha256")" -eq 7`)
	if _, err := os.Stat(filepath.Join("enclave/image", "pig.lock")); !errors.Is(err, fs.ErrNotExist) {
		t.Errorf("the image still pins PiG: %v", err)
	}
	pig := regexp.MustCompile(`(?i)\bpig\b`)
	for _, root := range []string{"enclave/image", "enclave/container"} {
		err := filepath.WalkDir(root, func(path string, entry fs.DirEntry, err error) error {
			if err != nil {
				return err
			}
			if pig.MatchString(entry.Name()) {
				t.Errorf("%s names PiG", path)
			}
			if entry.IsDir() {
				return nil
			}
			content, err := os.ReadFile(path)
			if err != nil {
				return err
			}
			if pig.Match(content) {
				t.Errorf("%s names PiG", path)
			}
			return nil
		})
		if err != nil {
			t.Fatal(err)
		}
	}
}

// TestEnclaveImageStagedPolicyRefusesWidening runs the packaging check over directory fixtures only.
func TestEnclaveImageStagedPolicyRefusesWidening(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("an enclave's image is built and checked on Linux")
	}
	if _, err := exec.LookPath("python3"); err != nil {
		t.Skip("the image verifier requires Python 3")
	}
	const (
		unitPath  = "etc/systemd/system/ur-enclave-boot.service"
		hookPath  = "usr/lib/dracut/modules.d/32ur-enclave-firewall/module-setup.sh"
		rulesPath = "usr/lib/dracut/modules.d/32ur-enclave-firewall/early-firewall.nft"
		vendor    = "usr/lib/systemd/system/"
	)
	files := map[string]string{
		unitPath:  "ur-enclave-boot.service",
		hookPath:  "dracut/module-setup.sh",
		rulesPath: "dracut/early-firewall.nft",
		"usr/lib/dracut/modules.d/32ur-enclave-firewall/early-firewall.sh": "dracut/early-firewall.sh",
		"etc/dracut.conf.d/90-ur-enclave.conf":                             "dracut/ur-enclave.conf",
	}
	recipe := filepath.Join("enclave", "image")
	for _, example := range []struct {
		name      string
		file      string
		content   string
		change    func([]byte) []byte
		refusal   string
		mask      string
		alias     string
		bootAlias bool
		cloud     string
	}{
		{name: "measured guest"},
		{name: "GCP guest", cloud: "gcp"},
		{name: "AWS guest", cloud: "aws"},
		{name: "cross-cloud command", cloud: "aws", file: unitPath, change: func(input []byte) []byte {
			return bytes.ReplaceAll(input, []byte("cloud:aws"), []byte("cloud:gcp"))
		}, refusal: "boot must check the early firewall"},
		{name: "broker volume on cloud", cloud: "gcp", file: unitPath, change: func(input []byte) []byte {
			return append(input, []byte("\nExecStopPost=-/usr/bin/umount /run/ur-enclave/launch\n")...)
		}, refusal: "broker launch in a measured cloud image"},
		{
			name: "enabled provider service", file: "usr/lib/systemd/system/multi-user.target.wants/provider.service",
			content: "[Service]\nExecStart=/usr/bin/provider\n", refusal: "outside the enabled unit policy",
		},
		{
			name: "external listening socket", file: "usr/lib/systemd/system/dbus.socket",
			content: "[Socket]\nListenStream=0.0.0.0:23\n", refusal: "listener outside the staged unit policy",
		},
		{
			name: "regular unit activation", file: vendor + "systemd-sysctl.service",
			content: "[Unit]\nWants = systemd-binfmt.service \\\n# continuation\n    \"provider.service\"\n",
			refusal: "provider.service is outside the enabled unit policy",
		},
		{
			name: "masked regular unit activation", file: vendor + "systemd-sysctl.service",
			content: "[Unit]\nWants=provider.service\n", mask: "provider.service",
		},
		{
			name: "dependency in prefix drop-in", file: "etc/systemd/system/systemd-.service.d/60-extra.conf",
			content: "[Unit]\nOnFailure=provider.service\n", refusal: "provider.service is outside the enabled unit policy",
		},
		{
			name: "dependency in the active unit's alias drop-in", file: "etc/systemd/system/platform-settings.service.d/60-extra.conf",
			content: "[Unit]\nOnFailure=provider.service\n", refusal: "provider.service is outside the enabled unit policy",
			alias: "platform-settings.service",
		},
		{
			name: "ordinary installed alias", alias: "platform-settings.service",
		},
		{
			name: "higher-priority alias replaces measured boot", bootAlias: true,
			refusal: "the staged boot service is missing or overridden",
		},
		{
			name: "local active unit replacement", file: "etc/systemd/system/systemd-sysctl.service",
			content: "[Service]\nExecStart=/usr/bin/provider\n", refusal: "overrides a vendor unit fragment",
		},
		{
			name: "dependency in type drop-in", file: "etc/systemd/system/target.d/60-extra.conf",
			content: "[Unit]\nUpholds=provider.service\n", refusal: "provider.service is outside the enabled unit policy",
		},
		{
			name: "service command drop-in", file: "etc/systemd/system/systemd-sysctl.service.d/60-extra.conf",
			content: "[Service]\nExecStartPost=/usr/bin/provider\n", refusal: "overrides an executable command",
		},
		{
			name: "local socket activates a forbidden service", file: vendor + "dbus.socket",
			content: "[Socket]\nListenStream=/run/dbus/system_bus_socket\nService=provider.service\n",
			refusal: "provider.service is outside the enabled unit policy",
		},
		{
			name: "local socket falls back to an unapproved service", file: vendor + "systemd-journald-dev-log.socket",
			content: "[Socket]\nListenDatagram=/run/systemd/journal/dev-log\n",
			refusal: "systemd-journald-dev-log.service is outside the enabled unit policy",
		},
		{
			name: "late early firewall", file: hookPath,
			change: func(input []byte) []byte {
				return []byte(strings.ReplaceAll(string(input), "cmdline 00", "initqueue 99"))
			},
			refusal: "early firewall must precede network setup",
		},
		{
			name: "open forward chain", file: rulesPath,
			change: func(input []byte) []byte {
				return []byte(strings.ReplaceAll(string(input), "policy drop", "policy accept"))
			},
			refusal: "early packet filter differs",
		},
		{
			name: "boot without firewall marker", file: unitPath,
			change: func(input []byte) []byte {
				return []byte(strings.ReplaceAll(string(input), "ExecStartPre=/usr/bin/test -f /run/initramfs/ur-enclave-firewall.ready\n", ""))
			},
			refusal: "boot must check the early firewall",
		},
	} {
		root := t.TempDir()
		write := func(path string, content []byte) {
			t.Helper()
			target := filepath.Join(root, path)
			if err := os.MkdirAll(filepath.Dir(target), 0o755); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(target, content, 0o755); err != nil {
				t.Fatal(err)
			}
		}
		write(vendor+"multi-user.target", []byte("[Unit]\nRequires=basic.target\n"))
		write(vendor+"systemd-sysctl.service", []byte("[Service]\nExecStart=/usr/lib/systemd/systemd-sysctl\n"))
		for path, source := range files {
			content, err := os.ReadFile(filepath.Join(recipe, source))
			if err != nil {
				t.Fatal(err)
			}
			if path == unitPath && example.cloud != "" {
				content = testMeasuredCloudUnit(t, recipe, example.cloud)
			}
			if path == example.file && example.change != nil {
				content = example.change(content)
			}
			write(path, content)
		}
		if example.file != "" && example.change == nil {
			write(example.file, []byte(example.content))
		}
		units := filepath.Join(root, "etc/systemd/system")
		if err := os.Symlink("/"+vendor+"multi-user.target", filepath.Join(units, "default.target")); err != nil {
			t.Fatal(err)
		}
		if example.alias != "" {
			if err := os.Symlink("/"+vendor+"systemd-sysctl.service", filepath.Join(units, example.alias)); err != nil {
				t.Fatal(err)
			}
		}
		if example.bootAlias {
			higher := filepath.Join(root, "etc/systemd/system.control")
			if err := os.MkdirAll(higher, 0o755); err != nil {
				t.Fatal(err)
			}
			if err := os.Symlink("/"+vendor+"systemd-sysctl.service", filepath.Join(higher, filepath.Base(unitPath))); err != nil {
				t.Fatal(err)
			}
		}
		if example.mask != "" {
			if err := os.Symlink("/dev/null", filepath.Join(units, example.mask)); err != nil {
				t.Fatal(err)
			}
		}
		wants := filepath.Join(units, "multi-user.target.wants")
		if err := os.MkdirAll(wants, 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.Symlink("../ur-enclave-boot.service", filepath.Join(wants, "ur-enclave-boot.service")); err != nil {
			t.Fatal(err)
		}
		verifier := recipe
		if example.cloud != "" {
			verifier = t.TempDir()
			for _, file := range []string{"verify-staged-image.sh", "verify-staged-units.py"} {
				data, err := os.ReadFile(filepath.Join(recipe, file))
				if err != nil {
					t.Fatal(err)
				}
				if err := os.WriteFile(filepath.Join(verifier, file), data, 0600); err != nil {
					t.Fatal(err)
				}
			}
			for file, data := range map[string][]byte{"cloud-launch": []byte("cloud:" + example.cloud + "\n"), "ur-enclave-boot.service": testMeasuredCloudUnit(t, recipe, example.cloud)} {
				if err := os.WriteFile(filepath.Join(verifier, file), data, 0600); err != nil {
					t.Fatal(err)
				}
			}
		}
		command := exec.CommandContext(t.Context(), "sh", filepath.Join(verifier, "verify-staged-image.sh"), "guest", root)
		output, err := command.CombinedOutput()
		if example.refusal == "" {
			if err != nil {
				t.Errorf("%s was refused: %v: %s", example.name, err, output)
			}
		} else if err == nil || !strings.Contains(string(output), example.refusal) {
			t.Errorf("%s: expected %q refusal, got %v: %s", example.name, example.refusal, err, output)
		}
	}
}

type testEnclaveImagePESection struct {
	name string
	data []byte
}

func testEnclaveImagePE(sections ...testEnclaveImagePESection) []byte {
	const peOffset, fileHeaderSize, optionalHeaderSize, sectionHeaderSize = 64, 24, 112, 40
	headerEnd := peOffset + fileHeaderSize + optionalHeaderSize + sectionHeaderSize*len(sections)
	image := make([]byte, headerEnd)
	copy(image, "MZ")
	binary.LittleEndian.PutUint32(image[60:], peOffset)
	copy(image[peOffset:], "PE\x00\x00")
	binary.LittleEndian.PutUint16(image[peOffset+4:], 0x8664)
	binary.LittleEndian.PutUint16(image[peOffset+6:], uint16(len(sections)))
	binary.LittleEndian.PutUint16(image[peOffset+20:], optionalHeaderSize)
	binary.LittleEndian.PutUint16(image[peOffset+22:], 2)
	optional := image[peOffset+fileHeaderSize:]
	binary.LittleEndian.PutUint16(optional, 0x20b)
	binary.LittleEndian.PutUint32(optional[16:], 4096)
	binary.LittleEndian.PutUint16(optional[68:], 10)
	for i, section := range sections {
		offset := peOffset + fileHeaderSize + optionalHeaderSize + sectionHeaderSize*i
		fields := image[offset : offset+sectionHeaderSize]
		copy(fields, section.name)
		binary.LittleEndian.PutUint32(fields[8:], uint32(len(section.data)))
		binary.LittleEndian.PutUint32(fields[12:], uint32(4096*(i+1)))
		binary.LittleEndian.PutUint32(fields[16:], uint32(len(section.data)))
		binary.LittleEndian.PutUint32(fields[20:], uint32(len(image)))
		flags := uint32(0x40000040)
		if section.name == ".text" {
			flags = 0x60000020
		}
		binary.LittleEndian.PutUint32(fields[36:], flags)
		image = append(image, section.data...)
	}
	return image
}

// The archive tools are faked below, while the section and archive boundaries are parsed from fixture bytes.
func testEnclaveImageCPIOEntry(name string, data []byte) []byte {
	header := fmt.Sprintf("070701%s%08x%s%08x%s", strings.Repeat("0", 48), len(data), strings.Repeat("0", 32), len(name)+1, strings.Repeat("0", 8))
	entry := []byte(header + name + "\x00")
	for len(entry)%4 != 0 {
		entry = append(entry, 0)
	}
	entry = append(entry, data...)
	for len(entry)%4 != 0 {
		entry = append(entry, 0)
	}
	return entry
}

func testEnclaveImageGzip(t *testing.T, data []byte) []byte {
	t.Helper()
	var buffer bytes.Buffer
	compressed := gzip.NewWriter(&buffer)
	if _, err := compressed.Write(data); err != nil {
		t.Fatal(err)
	}
	if err := compressed.Close(); err != nil {
		t.Fatal(err)
	}
	return buffer.Bytes()
}

// TestEnclaveImageVerifiesBootUKIFromDisk uses synthetic package and PE data with fake disk and archive tools.
func TestEnclaveImageVerifiesBootUKIFromDisk(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("an enclave's image is built and checked on Linux")
	}
	python, err := exec.LookPath("python3")
	if err != nil {
		t.Skip("the image verifier requires Python 3")
	}
	recipe, err := filepath.Abs(filepath.Join("enclave", "image"))
	if err != nil {
		t.Fatal(err)
	}
	fixture := t.TempDir()
	write := func(relative string, data []byte) {
		t.Helper()
		name := filepath.Join(fixture, relative)
		if err := os.MkdirAll(filepath.Dir(name), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(name, data, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	const target = "usr/lib/systemd/system/initrd.target"
	const unit = "usr/lib/systemd/system/dracut-cmdline.service"
	const systemd = "usr/lib/systemd/systemd"
	const nft = "usr/sbin/nft"
	const runner = "usr/bin/dracut-cmdline"
	const library = "usr/lib/dracut-lib.sh"
	cpio := append(testEnclaveImageCPIOEntry("etc/initrd-release", []byte("ID=example\n")), testEnclaveImageCPIOEntry("TRAILER!!!", nil)...)
	initrd := testEnclaveImageGzip(t, cpio)
	write("checked-initrd.gz", initrd)
	elf := []byte("\x7fELF\x02\x01\x01\x00\x00\x00\x00\x00\x00\x00\x00\x00\x03\x00\x3e\x00")
	stubCode := testEnclaveImagePESection{name: ".text", data: []byte("fixture EFI stub")}
	kernel := []byte("fixture kernel")
	initrdFiles := map[string][]byte{
		target:         []byte("[Unit]\nDescription=fixture initrd target\n"),
		unit:           []byte("[Service]\nExecStart=-/usr/bin/dracut-cmdline\n"),
		systemd:        append(append([]byte{}, elf...), []byte("fixture init")...),
		nft:            append(append([]byte{}, elf...), []byte("fixture nft")...),
		runner:         []byte("#!/bin/sh\n. /usr/lib/dracut-lib.sh\nsource_hook cmdline\n"),
		library:        []byte("fixture Dracut library"),
		"usr/bin/bash": append(append([]byte{}, elf...), []byte("fixture bash")...),
	}
	for path, data := range initrdFiles {
		write("initrd/"+path, data)
	}
	write("initrd/etc/initrd-release", []byte("ID=example\n"))
	for path, target := range map[string]string{
		"init":                                  "usr/lib/systemd/systemd",
		"bin":                                   "usr/bin",
		"usr/bin/sh":                            "bash",
		"usr/lib/systemd/system/default.target": "initrd.target",
		"usr/lib/systemd/system/initrd.target.wants/dracut-cmdline.service": "../dracut-cmdline.service",
	} {
		name := filepath.Join(fixture, "initrd", path)
		if err := os.MkdirAll(filepath.Dir(name), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.Symlink(target, name); err != nil {
			t.Fatal(err)
		}
	}
	packages := map[string]map[string][]byte{
		"bash":                   {"usr/bin/bash": initrdFiles["usr/bin/bash"]},
		"dash":                   {"usr/bin/dash": append(append([]byte{}, elf...), []byte("fixture dash")...)},
		"systemd":                {target: initrdFiles[target], systemd: initrdFiles[systemd]},
		"systemd-boot-efi":       {"usr/lib/systemd/boot/efi/linuxx64.efi.stub": testEnclaveImagePE(stubCode)},
		"linux-image-ur-enclave": {"boot/vmlinuz-fixture-ur-enclave": kernel},
		"nftables":               {nft: initrdFiles[nft]},
		"dracut-core": {
			"usr/lib/dracut/modules.d/98dracut-systemd/dracut-cmdline.service": initrdFiles[unit],
			"usr/lib/dracut/modules.d/98dracut-systemd/dracut-cmdline.sh":      initrdFiles[runner],
			"usr/lib/dracut/modules.d/99base/dracut-lib.sh":                    initrdFiles[library],
		},
	}
	for pkg, files := range packages {
		var sums strings.Builder
		for path, data := range files {
			write("staged/"+path, data)
			fmt.Fprintf(&sums, "%x  %s\n", md5.Sum(data), path)
		}
		write("staged/var/lib/dpkg/info/"+pkg+".md5sums", []byte(sums.String()))
	}
	verifier := filepath.Join(recipe, "verify-built-uki.py")
	reference := filepath.Join(fixture, "reference.json")
	command := exec.CommandContext(t.Context(), python, verifier, "--record-reference", filepath.Join(fixture, "staged"), reference)
	if output, err := command.CombinedOutput(); err != nil {
		t.Fatalf("the locked package fixture was refused: %v: %s", err, output)
	}
	raw := filepath.Join(fixture, "ur-enclave.raw")
	write("ur-enclave.raw", make([]byte, 16384))
	write("ur-enclave.efi", []byte("detached fixture"))
	tools := filepath.Join(fixture, "tools")
	for name, script := range map[string]string{
		"sfdisk": `
test "$1" = --json
test "$2" = "$UR_ENCLAVE_TEST_RAW"
cat <<'TABLE'
{"partitiontable":{"label":"gpt","unit":"sectors","sectorsize":512,"partitions":[
    {"start":2,"size":3,"type":"C12A7328-F81F-11D2-BA4B-00A0C93EC93B","uuid":"415b7f34-db47-4b9f-9b97-6ca603d2fa0a"},
    {"start":8,"size":8,"type":"4F68BCE3-E8CD-4DB1-96E7-FBCAF984B709","uuid":"11111111-1111-1111-1111-111111111111"},
    {"start":18,"size":2,"type":"2C7357ED-EBD2-46D9-AEC1-23D437EC2BF5","uuid":"22222222-2222-2222-2222-222222222222"}
]}}
TABLE
`,
		"mcopy": `
test "$1" = -s
test "$2" = -i
test "$3" = "$UR_ENCLAVE_TEST_RAW@@1024"
test "$4" = '::/*'
mkdir -p "$5/EFI/BOOT"
if test "$UR_ENCLAVE_TEST_CASE" != detached; then
    cp "$UR_ENCLAVE_TEST_UKI" "$5/EFI/BOOT/BOOTX64.EFI"
fi
if test "$UR_ENCLAVE_TEST_CASE" = alternate; then
    printf 'alternate fixture' > "$5/EFI/BOOT/alternate.efi"
fi
`,
		"lsinitrd": `
test "$1" = --unpack
cmp -s "$2" "$UR_ENCLAVE_TEST_INITRD_ARCHIVE"
cp -RP "$UR_ENCLAVE_TEST_INITRD/." .
hooks=usr/lib/dracut/hooks/cmdline
mkdir -p "$hooks"
if test "$UR_ENCLAVE_TEST_CASE" != missing-hook; then
    cp "$UR_ENCLAVE_TEST_RECIPE/dracut/early-firewall.sh" "$hooks/00-early-firewall.sh"
    chmod 0755 "$hooks/00-early-firewall.sh"
fi
cp "$UR_ENCLAVE_TEST_RECIPE/dracut/early-firewall.nft" etc/ur-enclave-early-firewall.nft
if test "$UR_ENCLAVE_TEST_CASE" = changed-rules; then
    printf '# different rules\n' >> etc/ur-enclave-early-firewall.nft
fi
case "$UR_ENCLAVE_TEST_CASE" in
    missing-init) rm init ;;
    missing-activation) rm usr/lib/systemd/system/initrd.target.wants/dracut-cmdline.service ;;
    ordinary-initrd-alias)
        ln -s dracut-cmdline.service usr/lib/systemd/system/early-runner.service ;;
    runner-alias-override)
        ln -s dracut-cmdline.service usr/lib/systemd/system/early-runner.service
        mkdir -p etc/systemd/system/early-runner.service.d
        printf '[Service]\nExecStart=\n' > etc/systemd/system/early-runner.service.d/80-extra.conf ;;
    target-alias-override)
        ln -s initrd.target usr/lib/systemd/system/early-start.target
        mkdir -p etc/systemd/system/early-start.target.d
        printf '[Unit]\nConditionPathExists=/fixture/missing\n' > etc/systemd/system/early-start.target.d/80-extra.conf ;;
    missing-shell) rm usr/bin/sh ;;
    changed-runner) printf '# different runner\n' >> usr/bin/dracut-cmdline ;;
    changed-nft) printf 'executable fixture text' > usr/sbin/nft ;;
esac
`,
	} {
		write("tools/"+name, []byte("#!/bin/sh\nset -eu\n"+script))
	}
	for _, example := range []struct{ name, refusal string }{
		{name: "embedded"},
		{name: "detached", refusal: "single x86-64 fallback UKI"},
		{name: "alternate", refusal: "single x86-64 fallback UKI"},
		{name: "wrong-stub", refusal: "does not use the locked systemd EFI stub"},
		{name: "wrong-verity", refusal: "roothash does not bind the disk"},
		{name: "mapped-root"},
		{name: "raw-root-partuuid", refusal: "root selector bypasses the verity mapping"},
		{name: "raw-root-path", refusal: "root selector bypasses the verity mapping"},
		{name: "noncanonical-mapper", refusal: "root selector bypasses the verity mapping"},
		{name: "unapproved-argument", refusal: "unapproved or repeated kernel argument"},
		{name: "duplicate-root", refusal: "unapproved or repeated kernel argument"},
		{name: "missing-init", refusal: "does not select the systemd initrd manager"},
		{name: "missing-activation", refusal: "does not activate the Dracut command line runner"},
		{name: "ordinary-initrd-alias"},
		{name: "runner-alias-override", refusal: "overrides the Dracut startup units"},
		{name: "target-alias-override", refusal: "overrides the Dracut startup units"},
		{name: "separate-microcode", refusal: "contains a separate early initramfs archive"},
		{name: "leading-cpio", refusal: "unexpected leading archive or compression"},
		{name: "second-gzip", refusal: "needs exactly one gzip member"},
		{name: "second-cpio", refusal: "data after its CPIO trailer"},
		{name: "missing-shell", refusal: "initrd sh differs from the locked guest package"},
		{name: "changed-runner", refusal: "runner differs from the locked guest package"},
		{name: "changed-nft", refusal: "nft differs from the locked guest package"},
		{name: "missing-hook", refusal: "lacks the measured early-firewall.sh"},
		{name: "changed-rules", refusal: "lacks the measured early-firewall.nft"},
	} {
		arguments := "ro systemd.getty_auto=0 rd.shell=0 rd.emergency=poweroff rd.neednet=1 ip=dhcp roothash="
		if example.name == "wrong-verity" {
			arguments += strings.Repeat("0", 64)
		} else {
			arguments += strings.Repeat("1", 32) + strings.Repeat("2", 32)
		}
		switch example.name {
		case "unapproved-argument":
			arguments += " rd.shell=1"
		case "duplicate-root":
			arguments += " root=gpt-auto root=gpt-auto"
		case "mapped-root":
			arguments += " root=/dev/mapper/root"
		case "raw-root-partuuid":
			arguments += " root=PARTUUID=11111111-1111-1111-1111-111111111111"
		case "raw-root-path":
			arguments += " root=/dev/disk/by-partuuid/11111111-1111-1111-1111-111111111111"
		case "noncanonical-mapper":
			arguments += " root=/dev/mapper/ROOT"
		}
		code := stubCode
		if example.name == "wrong-stub" {
			code.data = []byte("other EFI application")
		}
		archive := initrd
		switch example.name {
		case "leading-cpio":
			archive = append(bytes.Clone(cpio), initrd...)
		case "second-gzip":
			archive = append(bytes.Clone(initrd), initrd...)
		case "second-cpio":
			archive = testEnclaveImageGzip(t, append(bytes.Clone(cpio), cpio...))
		}
		sections := []testEnclaveImagePESection{code,
			{name: ".linux", data: kernel},
			{name: ".initrd", data: archive},
			{name: ".cmdline", data: []byte(arguments + "\x00")},
		}
		if example.name == "separate-microcode" {
			sections = append(sections, testEnclaveImagePESection{name: ".ucode", data: cpio})
		}
		write("uki-"+example.name+".efi", testEnclaveImagePE(sections...))
		command := exec.CommandContext(t.Context(), python, verifier, raw, recipe, reference)
		command.Env = append(os.Environ(), "PATH="+tools+string(os.PathListSeparator)+os.Getenv("PATH"),
			"UR_ENCLAVE_TEST_RAW="+raw, "UR_ENCLAVE_TEST_RECIPE="+recipe, "UR_ENCLAVE_TEST_CASE="+example.name,
			"UR_ENCLAVE_TEST_INITRD_ARCHIVE="+filepath.Join(fixture, "checked-initrd.gz"),
			"UR_ENCLAVE_TEST_UKI="+filepath.Join(fixture, "uki-"+example.name+".efi"), "UR_ENCLAVE_TEST_INITRD="+filepath.Join(fixture, "initrd"))
		output, err := command.CombinedOutput()
		if example.refusal == "" {
			want := strings.Repeat("1", 32) + strings.Repeat("2", 32) + "\n"
			if err != nil || string(output) != want {
				t.Errorf("%s did not return the verified root: %v: %s", example.name, err, output)
			}
		} else if err == nil || !strings.Contains(string(output), example.refusal) {
			t.Errorf("%s: expected %q refusal, got %v: %s", example.name, example.refusal, err, output)
		}
	}
}
