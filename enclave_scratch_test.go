//go:build !ios_extension && !sidecar_http

package sidecar

import (
	"bytes"
	"context"
	"encoding/hex"
	"errors"
	"runtime"
	"slices"
	"strings"
	"sync"
	"testing"
)

// A runner that records each command and the keys it was handed, failing the step a test names.
type testEnclaveScratchRunner struct {
	stateLock sync.Mutex
	runs      []testEnclaveScratchRun
	failAt    int
}

// One command as the runner saw it.
type testEnclaveScratchRun struct {
	argv          []string
	stdinKey      []byte
	descriptorKey []byte
}

func (self *testEnclaveScratchRunner) Run(ctx context.Context, argv []string, stdinKey []byte, descriptorKey []byte) error {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.runs = append(self.runs, testEnclaveScratchRun{argv: slices.Clone(argv), stdinKey: bytes.Clone(stdinKey), descriptorKey: bytes.Clone(descriptorKey)})
	if self.failAt == len(self.runs) {
		return errors.New("synthetic failure")
	}
	return nil
}

// An enclave's disks are its Linux guest's, and so are the paths they are named and mounted by.
func skipEnclaveDisksOnWindows(t *testing.T) {
	t.Helper()
	if runtime.GOOS == "windows" {
		t.Skip("an enclave's disks are its Linux guest's")
	}
}

// The volume's commands, the dm-integrity format and open, the dm-crypt open over it, the file system and the mount,
// with the integrity key on descriptor 3 and the crypt key on stdin alone: no key in argv, LUKS nowhere (§11.9,
// D-ENC-4).
func TestEnclaveScratchPlan(t *testing.T) {
	skipEnclaveDisksOnWindows(t)
	settings := DefaultEnclaveScratchSettings()
	plan, err := NewEnclaveScratchPlan(settings)
	if err != nil {
		t.Fatal(err)
	}
	want := []string{
		"/usr/sbin/integritysetup format /dev/disk/by-label/ur-scratch --batch-mode --sector-size 4096 --integrity hmac-sha256 --integrity-key-file /dev/fd/3 --integrity-key-size 32",
		"/usr/sbin/integritysetup open /dev/disk/by-label/ur-scratch ur-scratch-integrity --integrity hmac-sha256 --integrity-key-file /dev/fd/3 --integrity-key-size 32",
		"/usr/sbin/cryptsetup open --type plain --cipher aes-xts-plain64 --key-size 512 --hash plain --key-file - --keyfile-size 64 --sector-size 4096 --batch-mode /dev/mapper/ur-scratch-integrity ur-scratch",
		"/usr/sbin/mkfs.ext4 -q -F /dev/mapper/ur-scratch",
		"/usr/bin/mount -o nodev,nosuid /dev/mapper/ur-scratch /var/lib/ur/scratch",
	}
	got := []string{}
	for _, command := range plan.Commands {
		got = append(got, strings.Join(command.Argv, " "))
	}
	if !slices.Equal(got, want) {
		t.Fatalf("the commands:\n%s", strings.Join(got, "\n"))
	}
	keys := []EnclaveScratchKey{}
	for _, command := range plan.Commands {
		keys = append(keys, command.StdinKey+"/"+command.DescriptorKey)
	}
	if !slices.Equal(keys, []EnclaveScratchKey{"/integrity", "/integrity", "crypt/", "/", "/"}) {
		t.Errorf("which key reaches which command how: %v", keys)
	}
	for _, line := range got {
		if strings.Contains(line, "luks") {
			t.Errorf("a LUKS command: %s", line)
		}
	}

	// a format hands each key over its pipe alone, never in argv, and makes no key twice
	runner := &testEnclaveScratchRunner{}
	volume := NewEnclaveScratchVolume(&EnclaveScratchVolumeArgs{Settings: settings, Runner: runner})
	mounted, err := volume.Format(context.Background())
	if err != nil || mounted != settings.MountPath {
		t.Fatalf("format: %q, %v", mounted, err)
	}
	if len(runner.runs) != len(plan.Commands) {
		t.Fatalf("%d commands ran", len(runner.runs))
	}
	cryptKey, integrityKey := runner.runs[2].stdinKey, runner.runs[0].descriptorKey
	if len(cryptKey) != settings.CryptKeyByteCount || len(integrityKey) != settings.IntegrityKeyByteCount ||
		!bytes.Equal(runner.runs[1].descriptorKey, integrityKey) || bytes.Equal(cryptKey[:len(integrityKey)], integrityKey) {
		t.Fatalf("the keys handed over: crypt %d bytes, integrity %d bytes", len(cryptKey), len(integrityKey))
	}
	for i, run := range runner.runs {
		joined := strings.Join(run.argv, " ")
		for _, key := range [][]byte{cryptKey, integrityKey} {
			if strings.Contains(joined, string(key)) || strings.Contains(joined, hex.EncodeToString(key)) {
				t.Errorf("command %d carries a key in its argv", i+1)
			}
		}
		if (run.stdinKey != nil) != (i == 2) || (run.descriptorKey != nil) != (i < 2) {
			t.Errorf("command %d took a key it should not: stdin %t, descriptor %t", i+1, run.stdinKey != nil, run.descriptorKey != nil)
		}
	}

	// once an incarnation
	if _, err := volume.Format(context.Background()); !errors.Is(err, ErrEnclaveScratchFailed) {
		t.Errorf("a second format: %v", err)
	}
}

// A step that fails ends the format there, failed, and the volume formats no more; a build with no runner refuses;
// settings no volume can be made with refuse before anything runs.
func TestEnclaveScratchFailsClosed(t *testing.T) {
	skipEnclaveDisksOnWindows(t)
	runner := &testEnclaveScratchRunner{failAt: 2}
	volume := NewEnclaveScratchVolume(&EnclaveScratchVolumeArgs{Runner: runner})
	if _, err := volume.Format(context.Background()); !errors.Is(err, ErrEnclaveScratchFailed) {
		t.Fatalf("a failing step: %v", err)
	}
	if len(runner.runs) != 2 {
		t.Errorf("%d commands ran past a failed one", len(runner.runs))
	}
	if _, err := volume.Format(context.Background()); !errors.Is(err, ErrEnclaveScratchFailed) {
		t.Errorf("a format after a failure: %v", err)
	}
	if enclaveScratchBuildRunner == nil {
		if _, err := NewEnclaveScratchVolume(nil).Format(context.Background()); !errors.Is(err, ErrEnclaveScratchUnsupported) {
			t.Errorf("no runner: %v", err)
		}
	}
	for name, change := range map[string]func(settings *EnclaveScratchSettings){
		"relative device":    func(settings *EnclaveScratchSettings) { settings.DevicePath = "vdb" },
		"crypt key of 48":    func(settings *EnclaveScratchSettings) { settings.CryptKeyByteCount = 48 },
		"integrity key of 8": func(settings *EnclaveScratchSettings) { settings.IntegrityKeyByteCount = 8 },
		"sector of 1000":     func(settings *EnclaveScratchSettings) { settings.SectorByteCount = 1000 },
	} {
		settings := DefaultEnclaveScratchSettings()
		change(settings)
		runner := &testEnclaveScratchRunner{}
		if _, err := NewEnclaveScratchVolume(&EnclaveScratchVolumeArgs{Settings: settings, Runner: runner}).Format(context.Background()); !errors.Is(err, ErrEnclaveScratchSettings) {
			t.Errorf("%s: %v", name, err)
		}
		if len(runner.runs) != 0 {
			t.Errorf("%s: %d commands ran", name, len(runner.runs))
		}
	}
}
