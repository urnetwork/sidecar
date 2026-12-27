//go:build linux && ur_enclave && !android && !sdk_mobile_bind && !sidecar_page && !sidecar_http && !ios_extension

// Asks the guest's NVMe disks for the names that the cloud attached them by (enclave_cloud_disk_names.go).
package sidecar

import (
	"io"
	"os"
	"path/filepath"
	"regexp"
	"runtime"
	"unsafe"

	"golang.org/x/sys/unix"
)

// linux/nvme_ioctl.h's struct nvme_passthru_cmd.
type enclaveNvmeCommand struct {
	opcode         uint8
	flags          uint8
	reserved       uint16
	namespace      uint32
	cdw2, cdw3     uint32
	metadata       uint64
	address        uint64
	metadataLength uint32
	dataLength     uint32
	cdw10          uint32
	cdw11To15      [5]uint32
	timeoutMs      uint32
	result         uint32
}

const (
	enclaveNvmeNamespaceId  = 0x4e40     // NVME_IOCTL_ID
	enclaveNvmeAdminCommand = 0xc0484e41 // NVME_IOCTL_ADMIN_CMD
	enclaveNvmeIdentify     = 0x06

	enclaveNvmeIdentifyNamespace  = 0
	enclaveNvmeIdentifyController = 1

	enclaveNvmeTimeoutMs = 10_000
)

// A whole NVMe namespace as the kernel names it, no partition and no path of a multipath device.
var enclaveNvmeDiskName = regexp.MustCompile(`^nvme[0-9]+n[0-9]+$`)

// The node behind name: the disk that the cloud attached by it, or the node that name itself is.
func enclaveCloudDiskNode(name string) (string, error) {
	cloud, _ := enclaveCloudDiskAttachedName(name)
	if cloud == "" {
		return filepath.EvalSymlinks(name)
	}
	entries, err := os.ReadDir("/sys/block")
	if err != nil {
		return "", ErrEnclaveDataDiskFailed
	}
	disks := []*enclaveCloudNvmeDisk{}
	for _, entry := range entries {
		if !enclaveNvmeDiskName.MatchString(entry.Name()) {
			continue
		}
		model, err := os.ReadFile(filepath.Join("/sys/block", entry.Name(), "device", "model"))
		if err != nil {
			return "", ErrEnclaveDataDiskFailed
		}
		path := "/dev/" + entry.Name()
		disks = append(disks, &enclaveCloudNvmeDisk{path: path, model: string(model), identify: func() ([]byte, error) {
			return identifyEnclaveNvmeDisk(path, cloud == EnclaveProviderAws)
		}})
	}
	return enclaveCloudDiskByName(name, disks)
}

// The disk's answer to identify: its controller's, or its namespace's.
func identifyEnclaveNvmeDisk(path string, controller bool) ([]byte, error) {
	fd, err := unix.Open(path, unix.O_RDONLY|unix.O_CLOEXEC|unix.O_NOFOLLOW, 0)
	if err != nil {
		return nil, err
	}
	defer unix.Close(fd)
	answer := make([]byte, enclaveCloudIdentifyByteCount)
	command := &enclaveNvmeCommand{opcode: enclaveNvmeIdentify, dataLength: uint32(len(answer)), cdw10: enclaveNvmeIdentifyController, timeoutMs: enclaveNvmeTimeoutMs}
	if !controller {
		namespace, _, errno := unix.Syscall(unix.SYS_IOCTL, uintptr(fd), enclaveNvmeNamespaceId, 0)
		if errno != 0 {
			return nil, errno
		}
		command.namespace, command.cdw10 = uint32(namespace), enclaveNvmeIdentifyNamespace
	}
	pinner := runtime.Pinner{}
	pinner.Pin(&answer[0])
	defer pinner.Unpin()
	command.address = uint64(uintptr(unsafe.Pointer(&answer[0])))
	// a positive result is the disk's own refusal
	if result, _, errno := unix.Syscall(unix.SYS_IOCTL, uintptr(fd), enclaveNvmeAdminCommand, uintptr(unsafe.Pointer(command))); errno != 0 || result != 0 {
		return nil, ErrEnclaveDataDiskFailed
	}
	return answer, nil
}

// Whether the disk at path may be wiped as scratch.
func isEnclaveCloudDiskFresh(path string) bool {
	disk, err := os.OpenFile(path, os.O_RDONLY|unix.O_NOFOLLOW, 0)
	if err != nil {
		return false
	}
	defer disk.Close()
	start := make([]byte, enclaveCloudFreshByteCount)
	_, err = io.ReadFull(disk, start)
	return err == nil && isEnclaveCloudScratchFresh(start)
}
