//go:build (linux || darwin || windows) && !js && !ios && !android && !sdk_mobile_bind && !sidecar_http && !ios_extension && !sidecar_page

// The names a person's own cloud gives an enclave's two disks beside the boot disk: the data disk, which outlives the
// machine, and the scratch disk, which is made and deleted with it. A new disk is blank, so no label tells them apart,
// and the measured image carries neither cloud's udev rules. The guest therefore asks every NVMe disk for the name that
// the cloud attached it by, as those rules' own programs do. Exactly one disk may answer to a name. A disk's place in a
// list never counts, and a disk of the cloud's that gives no answer refuses the start.
//
//	Google  the namespace's vendor bytes, from 384 on, hold JSON with "device_name"; the controller's model is
//	        nvme_card-pd (GoogleCloudPlatform/guest-configs, google_nvme_id)
//	AWS     the controller's vendor bytes, from 3072 on, hold the block device mapping in 32 bytes, with or without
//	        /dev/; its vendor is 0x1d0f and its model Amazon Elastic Block Store (amazonlinux/amazon-ec2-utils, ebsnvme)
package sidecar

import (
	"bytes"
	"encoding/binary"
	"encoding/json"
	"fmt"
	"path/filepath"
	"strings"
)

const (
	enclaveCloudGcpScratchPath = "/dev/disk/by-id/google-" + cloudGcpScratchDeviceName
	// The template's block device mapping (cloud_aws_stack.json).
	enclaveCloudAwsScratchPath = "/dev/sdg"

	enclaveCloudGcpDiskModel = "nvme_card-pd"
	enclaveCloudAwsDiskModel = "Amazon Elastic Block Store"

	enclaveCloudIdentifyByteCount = 4096
	// How much of a scratch disk's start must be zero for it to count as empty: a file system has its mark there.
	enclaveCloudFreshByteCount = 64 * 1024
)

// The scratch recipe on cloud: the broker's, on the disk by the cloud's own name for it.
func enclaveCloudScratchSettings(cloud string) (*EnclaveScratchSettings, error) {
	settings := DefaultEnclaveScratchSettings()
	switch cloud {
	case EnclaveProviderGcp:
		settings.DevicePath = enclaveCloudGcpScratchPath
	case EnclaveProviderAws:
		settings.DevicePath = enclaveCloudAwsScratchPath
	default:
		return nil, ErrEnclaveScratchSettings
	}
	return settings, nil
}

// The cloud whose own name for a disk path is, and that name; "" for any other path.
func enclaveCloudDiskAttachedName(path string) (cloud string, name string) {
	if name, ok := strings.CutPrefix(path, "/dev/disk/by-id/google-"); ok {
		return EnclaveProviderGcp, name
	}
	if name, ok := strings.CutPrefix(path, "/dev/sd"); ok && len(name) == 1 {
		return EnclaveProviderAws, "sd" + name
	}
	return "", ""
}

// No disk has the name. Any other failure is a doubt about which disk has it.
var errEnclaveCloudDiskAbsent = fmt.Errorf("%w: the cloud attached no disk of the name", ErrEnclaveDataDiskFailed)

// An NVMe disk of the guest: its node, its controller's model, and the answer to its cloud's identify command.
type enclaveCloudNvmeDisk struct {
	path     string
	model    string
	identify func() ([]byte, error)
}

// The node of the one disk that its cloud attached by the name in path.
func enclaveCloudDiskByName(path string, disks []*enclaveCloudNvmeDisk) (string, error) {
	cloud, want := enclaveCloudDiskAttachedName(path)
	model, read := "", (func([]byte) (string, bool))(nil)
	switch cloud {
	case EnclaveProviderGcp:
		model, read = enclaveCloudGcpDiskModel, enclaveCloudGcpDiskName
	case EnclaveProviderAws:
		model, read = enclaveCloudAwsDiskModel, enclaveCloudAwsDiskName
	default:
		return "", ErrEnclaveDataDiskFailed
	}
	found := ""
	for _, disk := range disks {
		if strings.TrimSpace(disk.model) != model {
			continue
		}
		answer, err := disk.identify()
		if err != nil || len(answer) != enclaveCloudIdentifyByteCount {
			return "", ErrEnclaveDataDiskFailed
		}
		name, ok := read(answer)
		if !ok || name == want && found != "" {
			return "", ErrEnclaveDataDiskFailed
		}
		if name == want {
			found = disk.path
		}
	}
	if found == "" {
		return "", errEnclaveCloudDiskAbsent
	}
	if filepath.Dir(found) != "/dev" {
		return "", ErrEnclaveDataDiskFailed
	}
	return found, nil
}

// Google's name in the answer to identify namespace.
func enclaveCloudGcpDiskName(answer []byte) (string, bool) {
	named := struct {
		DeviceName string `json:"device_name"`
	}{}
	if err := json.NewDecoder(bytes.NewReader(answer[384:])).Decode(&named); err != nil || named.DeviceName == "" {
		return "", false
	}
	return named.DeviceName, true
}

// AWS's name in the answer to identify controller.
func enclaveCloudAwsDiskName(answer []byte) (string, bool) {
	if binary.LittleEndian.Uint16(answer) != 0x1d0f || strings.TrimRight(string(answer[24:64]), " \x00") != enclaveCloudAwsDiskModel {
		return "", false
	}
	name := strings.TrimPrefix(strings.TrimRight(string(answer[3072:3072+32]), " \x00"), "/dev/")
	return name, name != ""
}

// Whether a disk that starts with these bytes may be wiped: it is empty, or an earlier start of this machine made it
// scratch. A disk with a file system is never wiped, whatever name the cloud gives it.
func isEnclaveCloudScratchFresh(start []byte) bool {
	if len(start) != enclaveCloudFreshByteCount {
		return false
	}
	return bytes.HasPrefix(start, []byte("integrt\x00")) || len(bytes.Trim(start, "\x00")) == 0
}
