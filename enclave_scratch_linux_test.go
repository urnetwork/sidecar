//go:build linux && ur_enclave

// The scratch volume on a real kernel (enclave_scratch_linux.go): formatted on a loop device over a file of the test's,
// under keys that reach the tools by pipe alone; a file written there and then changed beneath dm-integrity, on the
// backing file, reads as an error, never as other bytes (§11.9: a host that changes a block makes reads fail, not lie).
// It needs root, losetup, integritysetup, cryptsetup and mkfs.ext4, which a privileged Linux runner gives, and skips
// with the reason elsewhere.
//
// By hand: no script here has such a machine. The kernel of Docker's machine on a Mac, where local/tagged.sh --linux runs
// this build's other tests, has no dm-integrity, and enclave/image/room-test.sh doesn't name this test. As root on Linux:
//
//	go test -count=1 -tags ur_enclave -run '^TestEnclaveScratchAlteredBlockReadsError$' .

package sidecar

import (
	"bytes"
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

// A changed block of the volume's backing file reads as an error through the mounted file system.
func TestEnclaveScratchAlteredBlockReadsError(t *testing.T) {
	settings := DefaultEnclaveScratchSettings()
	testEnclaveLiveNeeds(t, "/usr/sbin/losetup", settings.IntegritySetupPath, settings.CryptSetupPath, settings.MkfsPath, settings.MountCommandPath)
	run := func(argv ...string) string {
		output, err := exec.Command(argv[0], argv[1:]...).CombinedOutput()
		if err != nil {
			t.Fatalf("%s: %v: %s", strings.Join(argv, " "), err, output)
		}
		return strings.TrimSpace(string(output))
	}
	backing := filepath.Join(t.TempDir(), "scratch.img")
	backingFile, err := os.Create(backing)
	if err != nil {
		t.Fatal(err)
	}
	if err := backingFile.Truncate(128 * 1024 * 1024); err != nil {
		t.Fatal(err)
	}
	backingFile.Close()
	loop := run("/usr/sbin/losetup", "--find", "--show", backing)
	mountPath := t.TempDir()
	t.Cleanup(func() {
		exec.Command("/usr/bin/umount", mountPath).Run()
		exec.Command(settings.CryptSetupPath, "close", enclaveScratchCryptName).Run()
		exec.Command(settings.IntegritySetupPath, "close", enclaveScratchIntegrityName).Run()
		exec.Command("/usr/sbin/losetup", "--detach", loop).Run()
	})
	settings.DevicePath = loop
	settings.MountPath = mountPath
	if _, err := NewEnclaveScratchVolume(&EnclaveScratchVolumeArgs{Settings: settings}).Format(context.Background()); err != nil {
		t.Fatal(err)
	}
	content := bytes.Repeat([]byte("synthetic scratch block "), 2*1024*1024/24)
	path := filepath.Join(mountPath, "work")
	if err := os.WriteFile(path, content, 0o600); err != nil {
		t.Fatal(err)
	}
	run("/usr/bin/sync")
	run("/usr/bin/umount", mountPath)
	// the host's change: everything past the volume's first 16 MiB rewritten beneath it, its data and its tags alike
	backingFile, err = os.OpenFile(backing, os.O_RDWR, 0)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := backingFile.WriteAt(bytes.Repeat([]byte{0xa5}, 112*1024*1024), 16*1024*1024); err != nil {
		t.Fatal(err)
	}
	backingFile.Close()
	if err := os.WriteFile("/proc/sys/vm/drop_caches", []byte("3"), 0o200); err != nil {
		t.Fatal(err)
	}
	cryptDevice := enclaveScratchMapperPath + enclaveScratchCryptName
	if err := exec.Command(settings.MountCommandPath, cryptDevice, mountPath).Run(); err != nil {
		// the file system's own blocks read as errors: the mount fails, which is the read failing
		return
	}
	read, err := os.ReadFile(path)
	if err == nil {
		t.Fatalf("a changed volume read back %d bytes, equal to what was written: %t", len(read), bytes.Equal(read, content))
	}
}
