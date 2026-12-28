//go:build !ios_extension && !sidecar_http

// The store's data disk in the person's own cloud (DESIGN-COMPUTE §11.9's store's volume, §11.10, §11.3's EPC-10 row;
// D-ENC-19; owner decisions 816 and 817; STORAGE-814's T71): the disk a cloud enclave's stack attaches beside its boot
// disk, a Persistent Disk on Google Cloud or an EBS volume on AWS, which outlives the VM and is reattached to the next
// incarnation. It holds only the network's store directory, <state>/store/<network_id>/, and nothing else of the
// incarnation's, which stays on the scratch volume (enclave_scratch.go).
//
//	no key     the store's objects are sealed and authenticated already, so the disk is not under the scratch volume's
//	           in-memory dm-crypt key, which dies with the incarnation and would strand the store; the cloud's own key
//	           seals it at rest, and devices' verified heads and pins catch a host that rolls it back
//	device     the stable name the cloud gives the attached disk, per cloud a setting the image carries (the device name
//	           the stack gives it), never one the host hands the boot
//	probe      blkid's low-level probe of the whole device: only a disk with no signature at all is formatted, once, at
//	           the first incarnation, as ext4 labeled ur-store; a disk holding that file system is reattached as it is;
//	           any other file system, label, partition table or signature refuses and touches nothing
//	reattach   e2fsck -p first, its own fixes allowed (exit 1), anything worse refusing the mount, so a crash's half
//	           write is mended and a damaged disk is not served from
//	mount      ext4, nodev, nosuid and noexec, on the store directory, made 0700 beforehand and set 0700 after, so the
//	           file system's own root takes the same mode
//
// The plan is data on every leg (TestEnclaveDataDiskPlan holds its commands); running it is the enclave leg's
// (enclave_datadisk_linux.go: the commands as processes), a test's runner elsewhere. The guest's cloud boot
// (enclave_guest_cloud.go) mounts it through EnclaveGuestCloudArgs.MountDataDisk before the join. Held: the file
// system's owner, which is the enclave daemon's user once the cloud boot runs it unprivileged (cloud-boot), so it stays
// root's here. QD-2184 confines the mount to the admitted indexer and its own network store.

package sidecar

import (
	"bufio"
	"bytes"
	"context"
	"errors"
	"fmt"
	"path/filepath"
	"strings"
	"sync"
	"time"
)

// The label the first incarnation writes and each later one requires, and the file system: identifiers.
const (
	enclaveDataDiskLabel      = "ur-store"
	enclaveDataDiskFileSystem = "ext4"
	// blkid's exit status when the probe finds no signature: an identifier of the tool's.
	enclaveDataDiskProbeNothing = 2
	// e2fsck's exit status once it fixed what it found: an identifier of the tool's.
	enclaveDataDiskCheckFixed = 1
)

var (
	// A setting the disk cannot be mounted with: a relative path, a cloud of no one's.
	ErrEnclaveDataDiskSettings = errors.New("invalid enclave data disk settings")
	// The disk holds something other than this image's store file system: nothing was formatted or mounted.
	ErrEnclaveDataDiskForeign = errors.New("the data disk holds something that is not the store's file system")
	// The disk could not be mounted: a command failed or timed out, the check found what it would not fix, or it was
	// mounted once already. The store is not served from it.
	ErrEnclaveDataDiskFailed = errors.New("the store's data disk was not mounted")
	// This build mounts no data disk: only the enclave's (linux && ur_enclave) has a runner for it.
	ErrEnclaveDataDiskUnsupported = errors.New("this build mounts no data disk")
)

// The disk's settings (QD-702).
type EnclaveDataDiskSettings struct {
	// The attached disk on Google Cloud, by the device name the stack gives it.
	GcpDevicePath string
	// On AWS, by the block device mapping the stack's template gives the EBS volume, which the image's udev rules name.
	AwsDevicePath string
	// The tools, in the image.
	BlkidPath        string
	E2fsckPath       string
	MkfsPath         string
	MkdirPath        string
	ChmodPath        string
	MountCommandPath string
	// How long one command may take: 10 minutes, a first format or a check of a large disk.
	CommandTimeout time.Duration
	// The most of a tool's output a run keeps, and of its words an error carries, in bytes: 4 KiB.
	CommandOutputMaxByteCount int
}

// The design's values.
func DefaultEnclaveDataDiskSettings() *EnclaveDataDiskSettings {
	return &EnclaveDataDiskSettings{
		GcpDevicePath:             "/dev/disk/by-id/google-ur-store",
		AwsDevicePath:             "/dev/sdf",
		BlkidPath:                 "/usr/sbin/blkid",
		E2fsckPath:                "/usr/sbin/e2fsck",
		MkfsPath:                  "/usr/sbin/mkfs.ext4",
		MkdirPath:                 "/usr/bin/mkdir",
		ChmodPath:                 "/usr/bin/chmod",
		MountCommandPath:          "/usr/bin/mount",
		CommandTimeout:            10 * time.Minute,
		CommandOutputMaxByteCount: 4 * 1024,
	}
}

// The device for cloud.
func (self *EnclaveDataDiskSettings) devicePath(cloud string) (string, error) {
	switch cloud {
	case EnclaveProviderGcp:
		return self.GcpDevicePath, nil
	case EnclaveProviderAws:
		return self.AwsDevicePath, nil
	}
	return "", fmt.Errorf("%w: cloud %q", ErrEnclaveDataDiskSettings, cloud)
}

// <state>/store/<network_id>/, the one directory the disk holds (§11.9).
func EnclaveDataDiskStoreDirectory(stateDirectory string, networkId Id) string {
	return filepath.Join(stateDirectory, "store", networkId.String())
}

// The disk's commands: the probe, and what follows each answer.
type EnclaveDataDiskPlan struct {
	DevicePath     string
	StoreDirectory string
	Probe          []string
	// Only after a probe that found nothing; none where the disk holds a store already.
	Format []string
	// Only after a probe that found the store's file system.
	Check []string
	// Then, either way.
	MakeDirectory []string
	Mount         []string
	SetMode       []string
}

// The plan for cloud's disk mounted on storeDirectory (EnclaveDataDiskStoreDirectory), an absolute path.
func NewEnclaveDataDiskPlan(settings *EnclaveDataDiskSettings, cloud string, storeDirectory string) (*EnclaveDataDiskPlan, error) {
	if settings == nil {
		return nil, fmt.Errorf("%w: no settings", ErrEnclaveDataDiskSettings)
	}
	device, err := settings.devicePath(cloud)
	if err != nil {
		return nil, err
	}
	for _, path := range []string{device, storeDirectory, settings.BlkidPath, settings.E2fsckPath, settings.MkfsPath,
		settings.MkdirPath, settings.ChmodPath, settings.MountCommandPath} {
		if !filepath.IsAbs(path) || filepath.Clean(path) != path {
			return nil, fmt.Errorf("%w: a relative or unclean path", ErrEnclaveDataDiskSettings)
		}
	}
	return &EnclaveDataDiskPlan{
		DevicePath:     device,
		StoreDirectory: storeDirectory,
		Probe:          []string{settings.BlkidPath, "-p", "-o", "export", device},
		Format:         []string{settings.MkfsPath, "-q", "-L", enclaveDataDiskLabel, device},
		Check:          []string{settings.E2fsckPath, "-p", device},
		MakeDirectory:  []string{settings.MkdirPath, "-p", "-m", "0700", storeDirectory},
		Mount:          []string{settings.MountCommandPath, "-t", enclaveDataDiskFileSystem, "-o", "nodev,nosuid,noexec", device, storeDirectory},
		SetMode:        []string{settings.ChmodPath, "0700", storeDirectory},
	}, nil
}

// What one command did: its output, at most CommandOutputMaxByteCount bytes, and its exit status.
type EnclaveDataDiskRun struct {
	Output   []byte
	ExitCode int
}

// Runs one command under its timeout. An error means it did not run to an exit: not started, killed or timed out; a
// non-zero exit is a run, not an error. The enclave leg's runs the process; a test's records. Safe for concurrent use.
type EnclaveDataDiskRunner interface {
	Run(ctx context.Context, argv []string) (*EnclaveDataDiskRun, error)
}

// The build's runner: the enclave's leg sets it (enclave_datadisk_linux.go); nil elsewhere.
var enclaveDataDiskBuildRunner func(settings *EnclaveDataDiskSettings) EnclaveDataDiskRunner

// What NewEnclaveDataDisk takes.
type EnclaveDataDiskArgs struct {
	// Nil is DefaultEnclaveDataDiskSettings.
	Settings *EnclaveDataDiskSettings
	// B's cloud, whose device the disk is.
	Cloud string
	// The store directory it holds (EnclaveDataDiskStoreDirectory).
	StoreDirectory string
	// Nil is the build's, and on a build with none Mount refuses (ErrEnclaveDataDiskUnsupported).
	Runner EnclaveDataDiskRunner
	// The disk holds a store already (enclave_store_reopen.go): one with no file system is refused, never formatted.
	Kept bool
}

// See the file header.
type EnclaveDataDisk struct {
	args     *EnclaveDataDiskArgs
	settings *EnclaveDataDiskSettings
	runner   EnclaveDataDiskRunner

	stateLock sync.Mutex
	mounted   bool
}

// A disk not yet mounted.
func NewEnclaveDataDisk(args *EnclaveDataDiskArgs) *EnclaveDataDisk {
	if args == nil {
		args = &EnclaveDataDiskArgs{}
	}
	settings := args.Settings
	if settings == nil {
		settings = DefaultEnclaveDataDiskSettings()
	}
	runner := args.Runner
	if runner == nil && enclaveDataDiskBuildRunner != nil {
		runner = enclaveDataDiskBuildRunner(settings)
	}
	return &EnclaveDataDisk{args: args, settings: settings, runner: runner}
}

// Mounts the disk on the store directory (the file header), formatting it only where it holds nothing, and answers
// whether it was formatted now, which a first incarnation's store starts empty on. Once an incarnation: a second
// call, or one after a failure, refuses (ErrEnclaveDataDiskFailed).
func (self *EnclaveDataDisk) Mount(ctx context.Context) (bool, error) {
	started := func() bool {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		started := self.mounted
		self.mounted = true
		return started
	}()
	if started {
		return false, fmt.Errorf("%w: mounted once already", ErrEnclaveDataDiskFailed)
	}
	if self.runner == nil {
		return false, ErrEnclaveDataDiskUnsupported
	}
	plan, err := NewEnclaveDataDiskPlan(self.settings, self.args.Cloud, self.args.StoreDirectory)
	if err != nil {
		return false, err
	}
	probe, err := self.run(ctx, plan.Probe)
	if err != nil {
		return false, err
	}
	formatted := false
	switch probe.ExitCode {
	case enclaveDataDiskProbeNothing:
		if self.args.Kept {
			return false, fmt.Errorf("%w: the disk is blank, and its store was to be opened again", ErrEnclaveDataDiskForeign)
		}
		if err := self.runOk(ctx, plan.Format); err != nil {
			return false, err
		}
		formatted = true
	case 0:
		if err := enclaveDataDiskProbeOwn(probe.Output); err != nil {
			return false, err
		}
		check, err := self.run(ctx, plan.Check)
		if err != nil {
			return false, err
		}
		if check.ExitCode != 0 && check.ExitCode != enclaveDataDiskCheckFixed {
			return false, fmt.Errorf("%w: the file system check answered %d", ErrEnclaveDataDiskFailed, check.ExitCode)
		}
	default:
		return false, fmt.Errorf("%w: the probe answered %d", ErrEnclaveDataDiskFailed, probe.ExitCode)
	}
	for _, argv := range [][]string{plan.MakeDirectory, plan.Mount, plan.SetMode} {
		if err := self.runOk(ctx, argv); err != nil {
			return false, err
		}
	}
	return formatted, nil
}

// One command under the settings' timeout.
func (self *EnclaveDataDisk) run(ctx context.Context, argv []string) (*EnclaveDataDiskRun, error) {
	runCtx, cancel := context.WithTimeout(ctx, self.settings.CommandTimeout)
	defer cancel()
	run, err := self.runner.Run(runCtx, argv)
	if err != nil {
		return nil, fmt.Errorf("%w: %s: %w", ErrEnclaveDataDiskFailed, filepath.Base(argv[0]), err)
	}
	return run, nil
}

// One command that must exit 0.
func (self *EnclaveDataDisk) runOk(ctx context.Context, argv []string) error {
	run, err := self.run(ctx, argv)
	if err != nil {
		return err
	}
	if run.ExitCode != 0 {
		said := strings.TrimSpace(string(run.Output))
		if max(self.settings.CommandOutputMaxByteCount, 0) < len(said) {
			said = said[:max(self.settings.CommandOutputMaxByteCount, 0)]
		}
		return fmt.Errorf("%w: %s answered %d: %s", ErrEnclaveDataDiskFailed, filepath.Base(argv[0]), run.ExitCode, said)
	}
	return nil
}

// Whether blkid's export of a whole device names this image's store file system alone: TYPE ext4 and LABEL ur-store,
// with no partition table and no second signature, each key once.
func enclaveDataDiskProbeOwn(output []byte) error {
	values := map[string]string{}
	scanner := bufio.NewScanner(bytes.NewReader(output))
	for scanner.Scan() {
		line := strings.TrimSpace(scanner.Text())
		if line == "" {
			continue
		}
		key, value, ok := strings.Cut(line, "=")
		if !ok {
			return fmt.Errorf("%w: the probe's line %q", ErrEnclaveDataDiskForeign, line)
		}
		if _, seen := values[key]; seen {
			return fmt.Errorf("%w: the probe names %s twice", ErrEnclaveDataDiskForeign, key)
		}
		values[key] = value
	}
	if err := scanner.Err(); err != nil {
		return fmt.Errorf("%w: the probe's output: %w", ErrEnclaveDataDiskForeign, err)
	}
	if _, partitioned := values["PTTYPE"]; partitioned {
		return fmt.Errorf("%w: a partition table", ErrEnclaveDataDiskForeign)
	}
	if values["TYPE"] != enclaveDataDiskFileSystem || values["LABEL"] != enclaveDataDiskLabel {
		return fmt.Errorf("%w: %q labeled %q", ErrEnclaveDataDiskForeign, values["TYPE"], values["LABEL"])
	}
	return nil
}
