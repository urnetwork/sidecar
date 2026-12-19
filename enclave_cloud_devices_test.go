//go:build (linux || darwin || windows) && !js && !ios && !android && !sdk_mobile_bind && !sidecar_http && !ios_extension && !sidecar_page

// Exercise the real two volume recipes and their authority guards
// through synthetic attachment identities and recording runners only.
package sidecar

import (
	"context"
	"slices"
	"strings"
	"testing"
)

// The same synthetic block pair on each provider. Any unexpected
// fallback name or physical probe fails this test.
type testCloudDevices struct {
	scratch       enclaveCloudDiskIdentity
	data          enclaveCloudDiskIdentity
	devices       *enclaveCloudDevices
	scratchRunner *testEnclaveScratchRunner
	dataRunner    *testEnclaveDataDiskRunner
	absent        bool
}

// The probe never consults the system device tree.
func newTestCloudDevices(t *testing.T, cloud string) *testCloudDevices {
	t.Helper()
	settings := enclaveCloudDiskSettings()
	mapping, err := settings.devicePath(cloud)
	if err != nil {
		t.Fatal(err)
	}
	world := &testCloudDevices{
		scratch:       enclaveCloudDiskIdentity{path: "/dev/synthetic-a", number: 1, sequence: 12},
		data:          enclaveCloudDiskIdentity{path: "/dev/synthetic-b", number: 2, sequence: 23},
		scratchRunner: &testEnclaveScratchRunner{},
		dataRunner:    &testEnclaveDataDiskRunner{probeExit: enclaveDataDiskProbeNothing},
	}
	world.devices = &enclaveCloudDevices{scratchRunner: world.scratchRunner, dataRunner: world.dataRunner, mapping: mapping, inspect: func(name string, unused bool) (enclaveCloudDiskIdentity, error) {
		switch name {
		case settings.GcpDevicePath, settings.AwsDevicePath:
			if name != mapping {
				t.Fatal("switched provider", name)
			}
			if world.absent {
				return enclaveCloudDiskIdentity{}, ErrEnclaveDataDiskFailed
			}
			return world.data, nil
		case DefaultEnclaveScratchSettings().DevicePath:
			if !unused {
				t.Fatal("scratch label reused")
			}
			return world.scratch, nil
		case "/dev/synthetic-a":
			return world.scratch, nil
		case "/dev/synthetic-b":
			return world.data, nil
		default:
			t.Fatal("alternate path", name)
		}
		return enclaveCloudDiskIdentity{}, ErrEnclaveDataDiskFailed
	}}
	return world
}

// Missing, ambiguous or aliased device proofs refuse before the first
// step of the encrypted scratch recipe, including for an agent.
func TestEnclaveCloudScratchRefusal(t *testing.T) {
	for _, name := range []string{"missing", "node", "alias", "series", "unverified", "unclean", "cancelled"} {
		world := newTestCloudDevices(t, EnclaveProviderGcp)
		ctx, cancel := context.WithCancel(t.Context())
		switch name {
		case "missing":
			world.absent = true
		case "node":
			world.data.path = world.scratch.path
		case "alias":
			world.data.number = world.scratch.number
		case "series":
			world.data.sequence = world.scratch.sequence
		case "unverified":
			world.scratch.sequence = 0
		case "unclean":
			world.scratch.path = "/dev/../dev/synthetic-a"
		case "cancelled":
			cancel()
		}
		volume := NewEnclaveScratchVolume(&EnclaveScratchVolumeArgs{Runner: world.devices})
		_, err := volume.Format(ctx)
		cancel()
		if err == nil || len(world.scratchRunner.runs) != 0 || len(world.dataRunner.runs) != 0 {
			t.Fatal(name, err)
		}
	}
}

// The signed role and exact attachments are checked after the blank
// probe too. No operation ever relies on the vanished scratch label.
func TestEnclaveCloudDiskBinding(t *testing.T) {
	for _, cloud := range []string{EnclaveProviderGcp, EnclaveProviderAws} {
		for _, name := range []string{"blank", "reattached", "revoked", "replaced", "foreign", "missing"} {
			world := newTestCloudDevices(t, cloud)
			want := "/dev/sdf"
			if cloud == EnclaveProviderGcp {
				want = "/dev/disk/by-id/google-ur-data"
			}
			if world.devices.mapping != want {
				t.Fatal(cloud, world.devices.mapping)
			}
			scratch := NewEnclaveScratchVolume(&EnclaveScratchVolumeArgs{Runner: world.devices})
			if _, err := scratch.Format(t.Context()); err != nil {
				t.Fatal(cloud, name, err)
			}
			if len(world.scratchRunner.runs) != 5 || world.scratchRunner.runs[0].argv[2] != world.scratch.path || world.scratchRunner.runs[1].argv[2] != world.scratch.path {
				t.Fatal("unbound scratch")
			}
			if name == "reattached" || name == "foreign" {
				world.dataRunner.probeExit = 0
				world.dataRunner.probeOutput = "LABEL=ur-store\nTYPE=ext4\n"
				if name == "foreign" {
					world.dataRunner.probeOutput = "LABEL=ur-scratch\nTYPE=ext4\n"
				}
			}
			runner := &enclaveCloudDiskRunner{devices: world.devices, authorized: func() bool {
				if len(world.dataRunner.runs) == 1 {
					switch name {
					case "revoked":
						return false
					case "replaced":
						world.data.sequence++
					case "missing":
						world.absent = true
					}
				}
				return true
			}, mounted: func() bool { return slices.Contains(world.dataRunner.tools(), "mount") }}
			disk := NewEnclaveDataDisk(&EnclaveDataDiskArgs{Cloud: cloud, StoreDirectory: "/synthetic/store/fixture", Settings: enclaveCloudDiskSettings(), Runner: runner})
			formatted, err := disk.Mount(t.Context())
			wantTools := []string{"blkid"}
			if name == "blank" {
				wantTools = append(wantTools, "mkfs.ext4", "mkdir", "mount", "chmod")
			}
			if name == "reattached" {
				wantTools = append(wantTools, "e2fsck", "mkdir", "mount", "chmod")
			}
			if (err == nil) != (name == "blank" || name == "reattached") || formatted != (name == "blank") || !slices.Equal(world.dataRunner.tools(), wantTools) {
				t.Fatal(cloud, name, world.dataRunner.tools(), err)
			}
			for _, argv := range world.dataRunner.runs {
				if slices.Contains(argv, want) || slices.Contains(argv, world.scratch.path) {
					t.Fatal("unbound data step")
				}
			}
		}
	}
}

// Exercise the measured mount and swap checks without consulting a
// real kernel or resolving any host paths.
func TestEnclaveCloudDiskFree(t *testing.T) {
	const boot = "11 1 8:1 / / rw shared:1 - ext4 /dev/boot rw\n"
	const header = "Filename\tType Size Used Priority\n"
	other := func(name string, partition bool) bool {
		return name == "/dev/other" && partition || name == "/other/file" && !partition
	}
	for _, test := range []struct {
		mounts string
		swaps  string
		free   bool
	}{
		{mounts: boot, swaps: header, free: true},
		{mounts: boot, swaps: header + "/dev/other partition 8 0 -3\n/other/file file 8 0 -2\n", free: true},
		{mounts: boot + "12 11 8:2 / /mnt rw - ext4 /dev/alias rw\n", swaps: header},
		{mounts: boot + "12 11 8:2 /dir /other rw - ext4 /dev/alias rw\n", swaps: header},
		{mounts: boot + "incomplete\n", swaps: header},
		{mounts: boot},
		{swaps: header},
		{mounts: boot, swaps: header + "/dev/alias partition 8 0 -2\n"},
		{mounts: boot, swaps: header + "/other/file partition 8 0 -2\n"},
		{mounts: boot, swaps: header + "/dev/other file 8 0 -2\n"},
		{mounts: boot, swaps: header + "/unknown/file file 8 0 -2\n"},
		{mounts: boot, swaps: header + "/dev/other unknown 8 0 -2\n"},
		{mounts: boot, swaps: header + "incomplete\n"},
	} {
		if got := enclaveCloudDiskFree("8:2", strings.NewReader(test.mounts), strings.NewReader(test.swaps), other); got != test.free {
			t.Fatalf("mounts %q swaps %q gave free %v", test.mounts, test.swaps, got)
		}
	}
}
