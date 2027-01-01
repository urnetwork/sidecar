//go:build !windows

package cli

import (
	"fmt"
	"os"
	"runtime"
	"strings"
	"syscall"
)

const urSystemToolSuffix = ""

func urSystemToolFolders() []string { return urSystemToolFoldersOf(runtime.GOOS) }

// NixOS has all its programs in two folders of its own, which root alone can make: the one whose sudo may become root is
// first. Elsewhere nothing is there.
func urSystemToolFoldersOf(goos string) []string {
	folders := []string{"/usr/bin", "/bin", "/usr/sbin", "/sbin"}
	if goos == "linux" {
		folders = append(folders, "/run/wrappers/bin", "/run/current-system/sw/bin")
	}
	return folders
}

func urSystemToolEnvironment() []string {
	// for what a tool starts itself, as tar starts gzip
	return []string{"PATH=" + strings.Join(urSystemToolFolders(), ":"), "LANG=C", "LC_ALL=C", "TERM=dumb"}
}

// A link counts as what it leads to: a distribution may keep several tools in one program.
func urSystemToolCheck(path string) error {
	info, err := os.Stat(path)
	if err != nil {
		return err
	}
	stat, ok := info.Sys().(*syscall.Stat_t)
	if !ok || !info.Mode().IsRegular() || info.Mode().Perm()&0o111 == 0 {
		return fmt.Errorf("%s is no program", path)
	}
	if stat.Uid != 0 || info.Mode().Perm()&0o022 != 0 {
		return fmt.Errorf("%s can be changed by others than root, so ur doesn't start it", path)
	}
	return nil
}
