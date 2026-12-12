//go:build (darwin || linux) && !ios_extension && !sidecar_http

// Reads worktree link spellings through held directory descriptors with a fixed buffer.

package sidecar

import (
	"errors"
	"io/fs"
	"os"
	"strings"

	"golang.org/x/sys/unix"
)

// Selects the bounded platform reader before any snapshot runs.
func init() {
	harnessSituationOpenLink = harnessSituationOpenUnixLink
}

// Holds the link's original directory and its no-follow stat for identity validation.
type harnessSituationUnixLink struct {
	root      *os.Root
	relative  string
	directory *os.File
	name      string
	before    unix.Stat_t
}

// Measures a link whose parent is reached through the exact held root.
func harnessSituationOpenUnixLink(root *os.Root, relative string) (harnessSituationGitLink, error) {
	directory, name, err := harnessSituationUnixLinkDirectory(root, relative)
	if err != nil {
		return nil, err
	}
	var before unix.Stat_t
	if err := unix.Fstatat(int(directory.Fd()), name, &before, unix.AT_SYMLINK_NOFOLLOW); err != nil {
		directory.Close()
		return nil, err
	}
	if before.Mode&unix.S_IFMT != unix.S_IFLNK {
		directory.Close()
		return nil, fs.ErrPermission
	}
	return &harnessSituationUnixLink{root: root, relative: relative, directory: directory, name: name, before: before}, nil
}

// Walks one plain directory component at a time. The platform call cannot follow a replaced parent into another root.
func harnessSituationUnixLinkDirectory(root *os.Root, relative string) (*os.File, string, error) {
	if relative == "." || !fs.ValidPath(relative) || strings.ContainsAny(relative, "\\:") {
		return nil, "", fs.ErrInvalid
	}
	directory, err := root.Open(".")
	if err != nil {
		return nil, "", err
	}
	components := strings.Split(relative, "/")
	for _, component := range components[:len(components)-1] {
		fd, err := unix.Openat(int(directory.Fd()), component, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
		directory.Close()
		if err != nil {
			return nil, "", err
		}
		directory = os.NewFile(uintptr(fd), ".")
	}
	return directory, components[len(components)-1], nil
}

// Returns the no-follow stat's expected spelling size.
func (self *harnessSituationUnixLink) size() int64 {
	return self.before.Size
}

// Reads the final component with one bounded syscall and verifies that its directory and link still stand.
func (self *harnessSituationUnixLink) read(buffer []byte) (int, error) {
	count, err := unix.Readlinkat(int(self.directory.Fd()), self.name, buffer)
	if errors.Is(err, unix.ERANGE) {
		return len(buffer), errHarnessSituationWorktreeBudget
	}
	if err != nil || len(buffer) <= count {
		return max(0, count), err
	}
	currentDirectory, _, err := harnessSituationUnixLinkDirectory(self.root, self.relative)
	if err != nil {
		return count, err
	}
	defer currentDirectory.Close()
	previous, err := self.directory.Stat()
	if err != nil {
		return count, err
	}
	current, err := currentDirectory.Stat()
	if err != nil || !os.SameFile(previous, current) {
		return count, fs.ErrPermission
	}
	var after unix.Stat_t
	if err := unix.Fstatat(int(currentDirectory.Fd()), self.name, &after, unix.AT_SYMLINK_NOFOLLOW); err != nil {
		return count, err
	}
	if after.Dev != self.before.Dev || after.Ino != self.before.Ino || after.Mode != self.before.Mode ||
		after.Size != self.before.Size || after.Ctim != self.before.Ctim || after.Mtim != self.before.Mtim {
		return count, fs.ErrPermission
	}
	return count, nil
}

// Releases the held parent directory after the attempt.
func (self *harnessSituationUnixLink) Close() error {
	return self.directory.Close()
}
