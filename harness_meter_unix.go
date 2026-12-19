//go:build !ios_extension && !sidecar_http && (linux || darwin)

package sidecar

import "golang.org/x/sys/unix"

// Use the workspace filesystem's unprivileged free count. The status
// never includes a mount point or the absolute path of a workspace.
func harnessVolume(parent string) (HarnessHostVolume, error) {
	var stat unix.Statfs_t
	if err := unix.Statfs(parent, &stat); err != nil {
		return HarnessHostVolume{}, err
	}
	block := int64(stat.Bsize)
	return HarnessHostVolume{Name: "workspace", Total: int64(stat.Blocks) * block, Free: max(0, int64(stat.Bavail)) * block}, nil
}
