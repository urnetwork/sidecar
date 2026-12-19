//go:build (linux || darwin || windows) && !js && !ios && !android && !sdk_mobile_bind && !sidecar_http && !ios_extension && !sidecar_page

// QD-2191. Select only fixed image devices. Both must already be
// identified before scratch can change and must remain distinct.
package sidecar

import (
	"context"
	"path/filepath"
	"slices"
)

// The Google device follows the instance's deviceName. The ext4 label
// remains ur-store, independently of the provider mapping.
func enclaveCloudDiskSettings() *EnclaveDataDiskSettings {
	settings := DefaultEnclaveDataDiskSettings()
	settings.GcpDevicePath = "/dev/disk/by-id/google-" + cloudGcpDataDeviceName
	return settings
}

// A kernel attachment, including its sequence number across hotplug.
type enclaveCloudDiskIdentity struct {
	path     string
	number   uint64
	sequence uint64
}

// A canonical block node and a positive, non-recycled identity.
func (self enclaveCloudDiskIdentity) valid() bool {
	return self.number != 0 && self.sequence != 0 && filepath.Dir(self.path) == "/dev" && filepath.Clean(self.path) == self.path
}

// The measured guest binds a single disk pair for its lifetime. The
// scratch runner completes before enrollment can use the store.
type enclaveCloudDevices struct {
	scratch       enclaveCloudDiskIdentity
	data          enclaveCloudDiskIdentity
	mapping       string
	inspect       func(path string, unused bool) (enclaveCloudDiskIdentity, error)
	scratchRunner EnclaveScratchRunner
	dataRunner    EnclaveDataDiskRunner
}

// Both inputs must be independently proved unused whole disks before
// the first destructive action. A label alone never proves either one.
func (self *enclaveCloudDevices) prepare(ctx context.Context) error {
	if self.inspect == nil || ctx.Err() != nil || self.scratch.valid() || self.data.valid() {
		return ErrEnclaveScratchFailed
	}
	scratch, err := self.inspect(DefaultEnclaveScratchSettings().DevicePath, true)
	if err != nil || !scratch.valid() {
		return ErrEnclaveScratchFailed
	}
	data, err := self.inspect(self.mapping, true)
	if err != nil || !data.valid() || data.path == scratch.path || data.number == scratch.number || data.sequence == scratch.sequence {
		return ErrEnclaveScratchFailed
	}
	self.scratch, self.data = scratch, data
	return nil
}

// Re-read the selected attachment and its resolved node. Once scratch
// is formatted its label need no longer be visible to udev.
func (self *enclaveCloudDevices) current(ctx context.Context, unusedScratch, unusedData bool) bool {
	if ctx.Err() != nil || self.inspect == nil || !self.scratch.valid() || !self.data.valid() {
		return false
	}
	scratch, err := self.inspect(self.scratch.path, unusedScratch)
	if err != nil || scratch != self.scratch {
		return false
	}
	data, err := self.inspect(self.mapping, unusedData)
	if err != nil || data != self.data {
		return false
	}
	actual, err := self.inspect(self.data.path, unusedData)
	return err == nil && actual == self.data && ctx.Err() == nil
}

// Run the measured scratch recipe on its verified node. Requiring
// the fixed source at both integrity commands prevents an override.
func (self *enclaveCloudDevices) Run(ctx context.Context, argv []string, stdinKey, descriptorKey []byte) error {
	if len(argv) < 2 || self.scratchRunner == nil {
		return ErrEnclaveScratchFailed
	}
	settings := DefaultEnclaveScratchSettings()
	integrity := argv[0] == settings.IntegritySetupPath
	if integrity {
		if len(argv) < 3 || argv[2] != settings.DevicePath {
			return ErrEnclaveScratchFailed
		}
		if argv[1] == "format" {
			if err := self.prepare(ctx); err != nil {
				return err
			}
		} else if argv[1] != "open" {
			return ErrEnclaveScratchFailed
		}
	}
	if !self.current(ctx, integrity, true) {
		return ErrEnclaveScratchFailed
	}
	if integrity {
		argv = slices.Clone(argv)
		argv[2] = self.scratch.path
	}
	return self.scratchRunner.Run(ctx, argv, stdinKey, descriptorKey)
}

// The mount is the last command that can require an unused device.
// After mounting only the verified directory may have its mode set.
type enclaveCloudDiskRunner struct {
	devices    *enclaveCloudDevices
	authorized func() bool
	mounted    func() bool
}

// Check the exact disk and signed role before every step, including
// between the blank probe and a new filesystem's format.
func (self *enclaveCloudDiskRunner) Run(ctx context.Context, argv []string) (*EnclaveDataDiskRun, error) {
	devices := self.devices
	settings := enclaveCloudDiskSettings()
	if devices == nil || devices.dataRunner == nil || len(argv) == 0 || self.authorized == nil || !self.authorized() {
		return nil, ErrEnclaveDataDiskFailed
	}
	chmod := argv[0] == settings.ChmodPath
	if !devices.current(ctx, false, !chmod) || chmod && (self.mounted == nil || !self.mounted()) {
		return nil, ErrEnclaveDataDiskFailed
	}
	args := slices.Clone(argv)
	for i, value := range args {
		if value == devices.mapping {
			args[i] = devices.data.path
		}
	}
	return devices.dataRunner.Run(ctx, args)
}
