//go:build linux && ur_enclave && !android && !sdk_mobile_bind && !sidecar_page && !sidecar_http && !ios_extension

// Only the measured Linux guest can use the provider's fixed block device.
// The root under /run is private to this invocation of the service.
package sidecar

import (
	"context"
	"os"
	"path/filepath"

	"golang.org/x/sys/unix"
)

// Prepare both measured volume recipes without probing the devices.
// Boot installs the closed firewall before either block probe runs.
func NewEnclaveCloudVolumes(cloud string, log Logger) (*EnclaveScratchVolume, *EnclaveCloudStore, error) {
	data := enclaveCloudDiskSettings()
	scratch, scratchErr := enclaveCloudScratchSettings(cloud)
	mapping, err := data.devicePath(cloud)
	if err != nil || scratchErr != nil || !EnclaveCloudKnown(cloud) || enclaveScratchBuildRunner == nil || enclaveDataDiskBuildRunner == nil {
		return nil, nil, ErrEnclaveBootRefused
	}
	devices := &enclaveCloudDevices{mapping: mapping, scratchMapping: scratch.DevicePath, fresh: isEnclaveCloudDiskFresh, inspect: inspectEnclaveCloudDisk,
		scratchRunner: enclaveScratchBuildRunner(scratch), dataRunner: enclaveDataDiskBuildRunner(data)}
	return NewEnclaveScratchVolume(&EnclaveScratchVolumeArgs{Settings: scratch, Runner: devices, Log: log}), &EnclaveCloudStore{bind: devices.mount}, nil
}

// The disk is chosen by the provider's own name for it, but the selected device
// must remain the same real block device throughout the mount.
func (self *enclaveCloudDevices) mount(ctx context.Context, plan *EnclaveDataDiskPlan, cloud string, authorized func() bool) (func() (os.FileInfo, error), error) {
	if os.Geteuid() != 0 || ctx.Err() != nil || plan.DevicePath != self.mapping || self.bindData(ctx) != nil || !self.current(ctx, false, true) || !authorized() {
		return nil, ErrEnclaveDataDiskFailed
	}
	parent := filepath.Dir(plan.StoreDirectory)
	if parent != filepath.Join(enclaveCloudRuntimeDirectory, "store") || !enclaveCloudPrivateDirectory(enclaveCloudRuntimeDirectory) {
		return nil, ErrEnclaveDataDiskFailed
	}
	if err := os.Mkdir(parent, 0700); err != nil && !os.IsExist(err) {
		return nil, ErrEnclaveDataDiskFailed
	}
	if !enclaveCloudPrivateDirectory(parent) {
		return nil, ErrEnclaveDataDiskFailed
	}
	if _, err := os.Lstat(plan.StoreDirectory); !os.IsNotExist(err) {
		return nil, ErrEnclaveDataDiskFailed
	}
	probe := func() (os.FileInfo, error) {
		var mounted unix.Stat_t
		var fs unix.Statfs_t
		const required = unix.ST_NODEV | unix.ST_NOSUID | unix.ST_NOEXEC
		if !self.current(ctx, false, false) || !enclaveCloudPrivateDirectory(plan.StoreDirectory) ||
			unix.Stat(plan.StoreDirectory, &mounted) != nil || mounted.Dev != self.data.number ||
			unix.Statfs(plan.StoreDirectory, &fs) != nil || fs.Type != unix.EXT4_SUPER_MAGIC ||
			fs.Flags&required != required || fs.Flags&unix.ST_RDONLY != 0 {
			return nil, ErrEnclaveDataDiskFailed
		}
		return os.Lstat(plan.StoreDirectory)
	}
	runner := &enclaveCloudDiskRunner{devices: self, authorized: authorized, mounted: func() bool {
		var mounted unix.Stat_t
		return unix.Lstat(plan.StoreDirectory, &mounted) == nil && mounted.Mode&unix.S_IFMT == unix.S_IFDIR && mounted.Dev == self.data.number
	}}
	volume := NewEnclaveDataDisk(&EnclaveDataDiskArgs{Settings: enclaveCloudDiskSettings(), Cloud: cloud, StoreDirectory: plan.StoreDirectory, Runner: runner, Kept: len(plan.Format) == 0})
	if _, err := volume.Mount(ctx); err != nil {
		return nil, err
	}
	return probe, nil
}

// A link at any level is a different directory than the measured one.
func enclaveCloudPrivateDirectory(name string) bool {
	resolved, err := filepath.EvalSymlinks(name)
	var info unix.Stat_t
	return err == nil && resolved == name && unix.Lstat(name, &info) == nil && info.Mode == unix.S_IFDIR|0700 && info.Uid == 0
}
