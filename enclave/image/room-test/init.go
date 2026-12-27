//go:build linux && !android

// The initramfs of a room under test (room-test.sh): it mounts the built image's own root read-only, puts the test program
// into its /run and hands over to the image's systemd, which runs that program in place of ur enclave boot. The image's
// launch, evidence and verity are no part of it, so nothing that starts this way is a room that a device would admit.
package main

import (
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"time"

	"golang.org/x/sys/unix"
)

const unitName = "ur-room-test.service"

// The arguments come from the initramfs, a line each.
const unit = `[Unit]
Description=The tests of the agents' container
SuccessAction=poweroff-force
FailureAction=poweroff-force

[Service]
Type=oneshot
Environment=TMPDIR=/run/ur-room-test HOME=/run/ur-room-test UR_TUN_TEST_DEVICE=room
StandardInput=null
StandardOutput=tty
StandardError=tty
TTYPath=/dev/ttyS0
Delegate=yes
ExecStart=/run/ur-room-test/test %s
`

func main() {
	err := start()
	fmt.Printf("ur-room-test: %v\n", err)
	unix.Reboot(unix.LINUX_REBOOT_CMD_POWER_OFF)
}

func start() error {
	for _, each := range [][2]string{{"proc", "/proc"}, {"devtmpfs", "/dev"}} {
		if err := os.MkdirAll(each[1], 0o755); err != nil {
			return err
		}
		if err := unix.Mount(each[0], each[1], each[0], 0, ""); err != nil {
			return fmt.Errorf("%s: %w", each[1], err)
		}
	}
	modules, err := filepath.Glob("/modules/*.ko")
	if err != nil {
		return err
	}
	for _, name := range modules {
		module, err := os.Open(name)
		if err != nil {
			return err
		}
		if err := unix.FinitModule(int(module.Fd()), "", 0); err != nil {
			return fmt.Errorf("%s: %w", name, err)
		}
	}
	// the image's second partition is its root (guest/repart), the other drive an empty scratch volume
	if err := mountDrive("/dev/vda2", "/room", unix.MS_RDONLY); err != nil {
		return err
	}
	if err := mountDrive("/dev/vdb", "/room/var/lib/ur/scratch", 0); err != nil {
		return err
	}
	if err := unix.Mount("tmpfs", "/room/run", "tmpfs", unix.MS_NOSUID|unix.MS_NODEV, "mode=755"); err != nil {
		return fmt.Errorf("/run: %w", err)
	}
	if err := install(); err != nil {
		return err
	}
	for _, each := range []string{"/proc", "/dev"} {
		if err := unix.Mount(each, "/room"+each, "", unix.MS_MOVE, ""); err != nil {
			return fmt.Errorf("move %s: %w", each, err)
		}
	}
	if err := os.Chdir("/room"); err != nil {
		return err
	}
	if err := unix.Mount(".", "/", "", unix.MS_MOVE, ""); err != nil {
		return fmt.Errorf("move the root: %w", err)
	}
	if err := unix.Chroot("."); err != nil {
		return err
	}
	return unix.Exec("/lib/systemd/systemd", []string{"/lib/systemd/systemd", "--unit=" + unitName}, []string{"PATH=/usr/sbin:/usr/bin"})
}

// A drive appears a moment after its driver.
func mountDrive(drive string, target string, flags uintptr) error {
	if err := os.MkdirAll(target, 0o755); err != nil {
		return err
	}
	for end := time.Now().Add(20 * time.Second); ; time.Sleep(50 * time.Millisecond) {
		err := unix.Mount(drive, target, "ext4", flags, "")
		if err == nil {
			return nil
		}
		if end.Before(time.Now()) {
			return fmt.Errorf("%s at %s: %w", drive, target, err)
		}
	}
}

func install() error {
	arguments, err := os.ReadFile("/arguments")
	if err != nil {
		return err
	}
	quoted := []string{}
	for _, argument := range strings.Split(strings.TrimSpace(string(arguments)), "\n") {
		quoted = append(quoted, `"`+strings.NewReplacer(`\`, `\\`, `"`, `\"`, "$", "$$", "%", "%%").Replace(argument)+`"`)
	}
	for _, directory := range []string{"/room/run/ur-room-test", "/room/run/systemd/system"} {
		if err := os.MkdirAll(directory, 0o755); err != nil {
			return err
		}
	}
	if err := os.WriteFile("/room/run/systemd/system/"+unitName, fmt.Appendf(nil, unit, strings.Join(quoted, " ")), 0o644); err != nil {
		return err
	}
	from, err := os.Open("/test")
	if err != nil {
		return err
	}
	defer from.Close()
	to, err := os.OpenFile("/room/run/ur-room-test/test", os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o755)
	if err != nil {
		return err
	}
	_, err = io.Copy(to, from)
	if closeErr := to.Close(); err == nil {
		err = closeErr
	}
	return err
}
