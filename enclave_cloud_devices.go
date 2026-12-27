//go:build (linux || darwin || windows) && !js && !ios && !android && !sdk_mobile_bind && !sidecar_http && !ios_extension && !sidecar_page

// QD-2191. Select only fixed image devices. Both must already be
// identified before scratch can change and must remain distinct.
package sidecar

import (
	"bufio"
	"context"
	"errors"
	"io"
	"path/filepath"
	"slices"
	"strings"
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

// Whether this is a disk, and another one than other.
func (self enclaveCloudDiskIdentity) distinct(other enclaveCloudDiskIdentity) bool {
	return self.valid() && self.path != other.path && self.number != other.number && self.sequence != other.sequence
}

// The measured guest binds a single disk pair for its lifetime. The
// scratch runner completes before enrollment can use the store.
type enclaveCloudDevices struct {
	scratch enclaveCloudDiskIdentity
	data    enclaveCloudDiskIdentity
	// The cloud's own names for the two.
	scratchMapping string
	mapping        string
	// Whether the disk at path is empty or was scratch before. No other is ever wiped.
	fresh         func(path string) bool
	inspect       func(path string, unused bool) (enclaveCloudDiskIdentity, error)
	scratchRunner EnclaveScratchRunner
	dataRunner    EnclaveDataDiskRunner
}

// The scratch disk must be proved an unused whole disk, distinct from the
// data disk and empty of anything but scratch, before the first destructive
// action. The data disk may come later: a machine that takes over from an
// earlier one gets its disk only once it is admitted. It is bound at its mount.
func (self *enclaveCloudDevices) prepare(ctx context.Context) error {
	if self.inspect == nil || self.fresh == nil || ctx.Err() != nil || self.scratch.valid() || self.data.valid() {
		return ErrEnclaveScratchFailed
	}
	scratch, err := self.inspect(self.scratchMapping, true)
	if err != nil || !scratch.valid() {
		return ErrEnclaveScratchFailed
	}
	data, err := self.inspect(self.mapping, true)
	if errors.Is(err, errEnclaveCloudDiskAbsent) {
		data = enclaveCloudDiskIdentity{}
	} else if err != nil || !data.distinct(scratch) {
		return ErrEnclaveScratchFailed
	}
	if !self.fresh(scratch.path) {
		return ErrEnclaveScratchFailed
	}
	self.scratch, self.data = scratch, data
	return nil
}

// Binds a data disk that wasn't there when scratch was made. One that was
// there stays the one it is.
func (self *enclaveCloudDevices) bindData(ctx context.Context) error {
	if self.inspect == nil || ctx.Err() != nil || !self.scratch.valid() {
		return ErrEnclaveDataDiskFailed
	}
	if self.data.valid() {
		return nil
	}
	data, err := self.inspect(self.mapping, true)
	if err != nil || !data.distinct(self.scratch) {
		return ErrEnclaveDataDiskFailed
	}
	self.data = data
	return nil
}

// Re-read the selected attachment and its resolved node.
func (self *enclaveCloudDevices) current(ctx context.Context, unusedScratch, unusedData bool) bool {
	if !self.scratchCurrent(ctx, unusedScratch) || !self.data.valid() {
		return false
	}
	data, err := self.inspect(self.mapping, unusedData)
	if err != nil || data != self.data {
		return false
	}
	actual, err := self.inspect(self.data.path, unusedData)
	return err == nil && actual == self.data && ctx.Err() == nil
}

// The scratch disk is still the one that was proved.
func (self *enclaveCloudDevices) scratchCurrent(ctx context.Context, unused bool) bool {
	if ctx.Err() != nil || self.inspect == nil || !self.scratch.valid() {
		return false
	}
	scratch, err := self.inspect(self.scratch.path, unused)
	return err == nil && scratch == self.scratch
}

// Both integrity commands must name the fixed scratch device before
// the verified node can replace it in the measured recipe.
func (self *enclaveCloudDevices) Run(ctx context.Context, argv []string, stdinKey, descriptorKey []byte) error {
	if len(argv) < 2 || self.scratchRunner == nil {
		return ErrEnclaveScratchFailed
	}
	settings := DefaultEnclaveScratchSettings()
	integrity := argv[0] == settings.IntegritySetupPath
	if integrity {
		if len(argv) < 3 || argv[2] != self.scratchMapping {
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
	if self.data.valid() && !self.current(ctx, integrity, true) || !self.scratchCurrent(ctx, integrity) {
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

// The candidate must be absent from every mount, including bind
// mounts, and from the swap table. An unreadable alias is inconclusive.
func enclaveCloudDiskFree(number string, mounts, swaps io.Reader, separate func(name string, partition bool) bool) bool {
	if number == "" || mounts == nil || swaps == nil || separate == nil {
		return false
	}
	scanner := bufio.NewScanner(mounts)
	root := false
	for scanner.Scan() {
		fields := strings.Fields(scanner.Text())
		if len(fields) < 10 || fields[2] == number || fields[len(fields)-4] != "-" {
			return false
		}
		if fields[4] == "/" {
			root = true
		}
	}
	if !root || scanner.Err() != nil {
		return false
	}
	scanner = bufio.NewScanner(swaps)
	if !scanner.Scan() || strings.Join(strings.Fields(scanner.Text()), " ") != "Filename Type Size Used Priority" {
		return false
	}
	for scanner.Scan() {
		fields := strings.Fields(scanner.Text())
		if len(fields) != 5 || !strings.HasPrefix(fields[0], "/") || fields[1] != "partition" && fields[1] != "file" || !separate(fields[0], fields[1] == "partition") {
			return false
		}
	}
	return scanner.Err() == nil
}
