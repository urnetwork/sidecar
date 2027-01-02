//go:build !ios_extension && !sidecar_http

// The store's data disk (STORAGE-814's T71) on a runner that records each command and answers what the test says the
// disk holds: an empty disk formatted once and mounted, a reattached one checked and mounted as it is, anything else
// refused before it is touched.

package sidecar

import (
	"context"
	"errors"
	"slices"
	"strings"
	"sync"
	"testing"
)

// Records each command and answers by its tool: the probe's output and status, and the check's status.
type testEnclaveDataDiskRunner struct {
	stateLock   sync.Mutex
	runs        [][]string
	probeOutput string
	probeExit   int
	checkExit   int
	failTool    string
}

// See EnclaveDataDiskRunner.
func (self *testEnclaveDataDiskRunner) Run(ctx context.Context, argv []string) (*EnclaveDataDiskRun, error) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.runs = append(self.runs, slices.Clone(argv))
	tool := argv[0][strings.LastIndex(argv[0], "/")+1:]
	switch {
	case tool == self.failTool:
		return &EnclaveDataDiskRun{Output: []byte(tool + ": no"), ExitCode: 1}, nil
	case tool == "blkid":
		return &EnclaveDataDiskRun{Output: []byte(self.probeOutput), ExitCode: self.probeExit}, nil
	case tool == "e2fsck":
		return &EnclaveDataDiskRun{ExitCode: self.checkExit}, nil
	}
	return &EnclaveDataDiskRun{}, nil
}

// The tools run, in order.
func (self *testEnclaveDataDiskRunner) tools() []string {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	tools := []string{}
	for _, argv := range self.runs {
		tools = append(tools, argv[0][strings.LastIndex(argv[0], "/")+1:])
	}
	return tools
}

// The plan names each cloud's device, mounts ext4 nodev, nosuid and noexec on <state>/store/<network_id>/ and formats
// with the ur-store label; a relative path or a cloud of no one's is refused.
func TestEnclaveDataDiskPlan(t *testing.T) {
	skipEnclaveDisksOnWindows(t)
	settings := DefaultEnclaveDataDiskSettings()
	networkId := testConfigId("data disk network")
	directory := EnclaveDataDiskStoreDirectory("/var/lib/ur", networkId)
	if directory != "/var/lib/ur/store/"+networkId.String() {
		t.Fatalf("the store directory %s", directory)
	}
	for cloud, device := range map[string]string{EnclaveProviderGcp: settings.GcpDevicePath, EnclaveProviderAws: settings.AwsDevicePath} {
		plan, err := NewEnclaveDataDiskPlan(settings, cloud, directory)
		if err != nil {
			t.Fatal(err)
		}
		if plan.DevicePath != device ||
			!slices.Equal(plan.Probe, []string{settings.BlkidPath, "-p", "-o", "export", device}) ||
			!slices.Equal(plan.Format, []string{settings.MkfsPath, "-q", "-L", "ur-store", device}) ||
			!slices.Equal(plan.Check, []string{settings.E2fsckPath, "-p", device}) ||
			!slices.Equal(plan.MakeDirectory, []string{settings.MkdirPath, "-p", "-m", "0700", directory}) ||
			!slices.Equal(plan.Mount, []string{settings.MountCommandPath, "-t", "ext4", "-o", "nodev,nosuid,noexec", device, directory}) ||
			!slices.Equal(plan.SetMode, []string{settings.ChmodPath, "0700", directory}) {
			t.Fatalf("%s: the plan %+v", cloud, plan)
		}
	}
	if _, err := NewEnclaveDataDiskPlan(settings, "azure", directory); !errors.Is(err, ErrEnclaveDataDiskSettings) {
		t.Errorf("another cloud: %v", err)
	}
	if _, err := NewEnclaveDataDiskPlan(settings, EnclaveProviderGcp, "store/x"); !errors.Is(err, ErrEnclaveDataDiskSettings) {
		t.Errorf("a relative directory: %v", err)
	}
	relative := DefaultEnclaveDataDiskSettings()
	relative.MkfsPath = "mkfs.ext4"
	if _, err := NewEnclaveDataDiskPlan(relative, EnclaveProviderGcp, directory); !errors.Is(err, ErrEnclaveDataDiskSettings) {
		t.Errorf("a relative tool: %v", err)
	}
}

// FS-142's reattach across incarnations, on the disk alone: an empty disk is formatted at the first incarnation and
// never checked; the next finds the store's file system, checks it (its fixes allowed) and mounts it unformatted; a
// disk holding anything else, a check that will not fix it, or a failed command refuses, mounting nothing; and a disk
// mounts once.
func TestEnclaveDataDiskReattachesAndNeverFormatsAgain(t *testing.T) {
	skipEnclaveDisksOnWindows(t)
	directory := EnclaveDataDiskStoreDirectory("/var/lib/ur", testConfigId("data disk network"))
	mount := func(runner *testEnclaveDataDiskRunner) (bool, error) {
		return NewEnclaveDataDisk(&EnclaveDataDiskArgs{Cloud: EnclaveProviderAws, StoreDirectory: directory, Runner: runner}).Mount(context.Background())
	}
	first := &testEnclaveDataDiskRunner{probeExit: 2}
	if formatted, err := mount(first); err != nil || !formatted {
		t.Fatalf("the first incarnation: %t, %v", formatted, err)
	}
	if tools := first.tools(); !slices.Equal(tools, []string{"blkid", "mkfs.ext4", "mkdir", "mount", "chmod"}) {
		t.Fatalf("the first incarnation ran %q", tools)
	}
	for _, checkExit := range []int{0, 1} {
		next := &testEnclaveDataDiskRunner{probeOutput: "DEVNAME=/dev/sdf\nUUID=5a1c\nLABEL=ur-store\nTYPE=ext4\n", checkExit: checkExit}
		if formatted, err := mount(next); err != nil || formatted {
			t.Fatalf("a reattached disk, check %d: %t, %v", checkExit, formatted, err)
		}
		if tools := next.tools(); !slices.Equal(tools, []string{"blkid", "e2fsck", "mkdir", "mount", "chmod"}) {
			t.Fatalf("a reattached disk ran %q", tools)
		}
	}

	for name, runner := range map[string]*testEnclaveDataDiskRunner{
		"another file system": {probeOutput: "LABEL=ur-store\nTYPE=xfs\n"},
		"another label":       {probeOutput: "LABEL=data\nTYPE=ext4\n"},
		"a partition table":   {probeOutput: "PTUUID=1\nPTTYPE=gpt\n"},
		"a second signature":  {probeOutput: "LABEL=ur-store\nTYPE=ext4\nTYPE=crypto_LUKS\n"},
		"no signature line":   {probeOutput: "ext4\n"},
	} {
		if _, err := mount(runner); !errors.Is(err, ErrEnclaveDataDiskForeign) {
			t.Errorf("%s: %v", name, err)
		}
		if tools := runner.tools(); !slices.Equal(tools, []string{"blkid"}) {
			t.Errorf("%s ran %q", name, tools)
		}
	}
	for name, runner := range map[string]*testEnclaveDataDiskRunner{
		"a check it will not fix": {probeOutput: "LABEL=ur-store\nTYPE=ext4\n", checkExit: 4},
		"a probe that failed":     {probeExit: 8},
		"a format that failed":    {probeExit: 2, failTool: "mkfs.ext4"},
		"a mount that failed":     {probeExit: 2, failTool: "mount"},
	} {
		if _, err := mount(runner); !errors.Is(err, ErrEnclaveDataDiskFailed) {
			t.Errorf("%s: %v", name, err)
		}
		if slices.Contains(runner.tools(), "chmod") {
			t.Errorf("%s went on to %q", name, runner.tools())
		}
	}

	disk := NewEnclaveDataDisk(&EnclaveDataDiskArgs{Cloud: EnclaveProviderGcp, StoreDirectory: directory, Runner: &testEnclaveDataDiskRunner{probeExit: 2}})
	if _, err := disk.Mount(context.Background()); err != nil {
		t.Fatal(err)
	}
	if _, err := disk.Mount(context.Background()); !errors.Is(err, ErrEnclaveDataDiskFailed) {
		t.Errorf("a second mount: %v", err)
	}
	// only where the build has no runner of its own: the enclave build's would run the image's tools on a real device
	if enclaveDataDiskBuildRunner == nil {
		if _, err := NewEnclaveDataDisk(&EnclaveDataDiskArgs{Cloud: EnclaveProviderGcp, StoreDirectory: directory}).Mount(context.Background()); !errors.Is(err, ErrEnclaveDataDiskUnsupported) {
			t.Errorf("no runner: %v", err)
		}
	}
}
