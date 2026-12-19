//go:build linux && ur_enclave && !android && !sdk_mobile_bind && !sidecar_page && !sidecar_http && !ios_extension

// The measured kernel's own block graph is the witness for both fixed
// mappings. Never search a device list for a replacement disk.
package sidecar

import (
	"bufio"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"

	"golang.org/x/sys/unix"
)

// Resolve the one configured node back through both kernel indexes.
// A device with a parent, a partition, a virtual layer or an in-use
// child cannot be a dedicated blank disk on this measured boot.
func inspectEnclaveCloudDisk(name string, unused bool) (enclaveCloudDiskIdentity, error) {
	var zero enclaveCloudDiskIdentity
	path, err := filepath.EvalSymlinks(name)
	var disk, root unix.Stat_t
	if err != nil || os.Geteuid() != 0 || filepath.Dir(path) != "/dev" || unix.Lstat(path, &disk) != nil || disk.Mode&unix.S_IFMT != unix.S_IFBLK ||
		unix.Stat("/", &root) != nil || disk.Rdev == 0 || disk.Rdev == root.Dev {
		return zero, ErrEnclaveDataDiskFailed
	}
	number := fmt.Sprintf("%d:%d", unix.Major(disk.Rdev), unix.Minor(disk.Rdev))
	node, err := filepath.EvalSymlinks("/sys/dev/block/" + number)
	if err != nil || !strings.HasPrefix(node, "/sys/devices/") || strings.HasPrefix(node, "/sys/devices/virtual/") {
		return zero, ErrEnclaveDataDiskFailed
	}
	block, err := filepath.EvalSymlinks("/sys/block/" + filepath.Base(path))
	if err != nil || block != node || filepath.Base(node) != filepath.Base(path) {
		return zero, ErrEnclaveDataDiskFailed
	}
	if _, err := os.Lstat(filepath.Join(node, "partition")); !os.IsNotExist(err) {
		return zero, ErrEnclaveDataDiskFailed
	}
	entries, err := os.ReadDir(node)
	if err != nil {
		return zero, ErrEnclaveDataDiskFailed
	}
	for _, entry := range entries {
		if !entry.IsDir() {
			continue
		}
		if _, err := os.Lstat(filepath.Join(node, entry.Name(), "partition")); !os.IsNotExist(err) {
			return zero, ErrEnclaveDataDiskFailed
		}
	}
	slaves, err := os.ReadDir(filepath.Join(node, "slaves"))
	if err != nil || len(slaves) != 0 {
		return zero, ErrEnclaveDataDiskFailed
	}
	if unused {
		holders, err := os.ReadDir(filepath.Join(node, "holders"))
		if err != nil || len(holders) != 0 || !enclaveCloudUnmounted(number) {
			return zero, ErrEnclaveDataDiskFailed
		}
	}
	seq, err := os.ReadFile(filepath.Join(node, "diskseq"))
	if err != nil {
		return zero, ErrEnclaveDataDiskFailed
	}
	serial, err := strconv.ParseUint(strings.TrimSpace(string(seq)), 10, 64)
	if err != nil || serial == 0 {
		return zero, ErrEnclaveDataDiskFailed
	}
	return enclaveCloudDiskIdentity{path: path, number: disk.Rdev, sequence: serial}, nil
}

// A mounted disk has no users in the kernel's holders directory on
// some guests. Check every mount, including bind mounts, separately.
func enclaveCloudUnmounted(number string) bool {
	file, err := os.Open("/proc/self/mountinfo")
	if err != nil {
		return false
	}
	defer file.Close()
	scanner := bufio.NewScanner(file)
	root := false
	for scanner.Scan() {
		fields := strings.Fields(scanner.Text())
		if len(fields) < 10 || fields[2] == number {
			return false
		}
		if fields[4] == "/" {
			root = true
		}
	}
	return root && scanner.Err() == nil
}
