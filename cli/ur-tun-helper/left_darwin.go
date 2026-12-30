// What outlives a tunnel if this program dies: the routes round it, which leave by another interface, and the files of
// names. Each run keeps a locked file in /var/run, which the system empties at a restart, that lists those routes, and
// puts the file's owner, <uid>.<pid>, into the first line of each file of names. A run that finds a file whose lock is
// free, or a name whose owner has no file, takes them off.

package main

import (
	"encoding/json"
	"errors"
	"fmt"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strings"

	"golang.org/x/sys/unix"
)

const (
	leftPrefix = "network.ur.tun-helper."
	// a file of names begins with this, the owner and nameSuffix. ur itself knows its own by "# ur tun "
	namePrefix = "# ur tun helper "
	nameSuffix = ": removed when that tunnel ends"
	// more than any first line of ours has
	nameLineByteCount = 128
)

// This run's owner.
func (self *helper) owner() string {
	return fmt.Sprintf("%d.%d", self.uid, os.Getpid())
}

func (self *helper) leftPath(owner string) string {
	return filepath.Join(self.runDirectory, leftPrefix+owner)
}

// Makes this run's file, locked from the moment it is there.
func (self *helper) createLeft() (*os.File, error) {
	return os.OpenFile(self.leftPath(self.owner()), os.O_RDWR|os.O_CREATE|os.O_EXCL|unix.O_EXLOCK, 0o600)
}

func (self *helper) removeLeft(left *os.File) {
	os.Remove(left.Name())
	left.Close()
}

// Writes the routes among routes that leave by another interface. A reader takes the first list alone, so a write cut
// short between its two steps still reads.
func (self *tunnel) rememberLeft(routes []route) {
	outside := slices.DeleteFunc(slices.Clone(routes), func(route route) bool { return route.Index == self.index })
	list, err := json.Marshal(outside)
	if err != nil {
		return
	}
	list = append(list, '\n')
	self.left.WriteAt(list, 0)
	self.left.Truncate(int64(len(list)))
}

// Takes off what runs of this person's that died left.
func (self *helper) clearLeft() {
	paths, _ := filepath.Glob(self.leftPath(fmt.Sprintf("%d.*", self.uid)))
	for _, path := range paths {
		left, err := os.OpenFile(path, os.O_RDWR|unix.O_EXLOCK|unix.O_NONBLOCK|unix.O_NOFOLLOW, 0)
		if err != nil {
			// its run lives
			continue
		}
		// the group daemon may write to /var/run too: a file that isn't this account's own, root's, is no run's
		if info := (unix.Stat_t{}); unix.Fstat(int(left.Fd()), &info) != nil || info.Uid != uint32(os.Geteuid()) {
			left.Close()
			continue
		}
		routes := []route{}
		if json.NewDecoder(left).Decode(&routes) == nil {
			for _, route := range routes {
				self.kernel.route(route, false)
			}
		}
		self.removeLeft(left)
	}
	self.removeNames(func(zone string, owner string) bool {
		_, err := os.Lstat(self.leftPath(owner))
		return strings.HasPrefix(owner, fmt.Sprintf("%d.", self.uid)) && os.IsNotExist(err)
	})
}

// The owner a file of names has, empty for a file that is not ours.
func nameOwner(path string) string {
	file, err := os.Open(path)
	if err != nil {
		return ""
	}
	defer file.Close()
	start := make([]byte, nameLineByteCount)
	count, _ := file.Read(start)
	line, _, _ := strings.Cut(string(start[:count]), "\n")
	owner, ours := strings.CutPrefix(line, namePrefix)
	owner, whole := strings.CutSuffix(owner, nameSuffix)
	if !ours || !whole {
		return ""
	}
	return owner
}

// Removes the files of names, all of them ours, that gone picks by their zone and owner.
func (self *helper) removeNames(gone func(zone string, owner string) bool) {
	entries, _ := os.ReadDir(self.namesDirectory)
	for _, entry := range entries {
		path := filepath.Join(self.namesDirectory, entry.Name())
		if !entry.Type().IsRegular() {
			continue
		}
		if owner := nameOwner(path); owner != "" && gone(entry.Name(), owner) {
			os.Remove(path)
		}
	}
}

// Has the system ask resolver for the names of zones and of no other: a file each in /etc/resolver (resolver(5)), whose
// names Check has held to letters, digits, hyphens and dots. Answers whether every zone has its file. Another program's
// file for a zone stays.
func (self *tunnel) setNames(zones []string, resolver netip.Addr) bool {
	helper, owner := self.helper, self.helper.owner()
	if !slices.Equal(zones, self.zones) || resolver != self.resolver {
		helper.removeNames(func(zone string, nameOwner string) bool {
			return nameOwner == owner && !slices.Contains(zones, zone)
		})
		self.zones, self.resolver = slices.Clone(zones), resolver
	}
	content := []byte(namePrefix + owner + nameSuffix + "\nnameserver " + resolver.String() + "\n")
	all := true
	for _, zone := range zones {
		path := filepath.Join(helper.namesDirectory, zone)
		if held, err := os.Lstat(path); err == nil {
			if !held.Mode().IsRegular() || nameOwner(path) != owner {
				all = false
				continue
			}
			if ours, err := os.ReadFile(path); err == nil && string(ours) == string(content) {
				continue
			}
		}
		// whole or not at all: a file beside it, renamed over it
		staged := filepath.Join(helper.namesDirectory, "."+leftPrefix+owner)
		os.Remove(staged)
		if os.MkdirAll(helper.namesDirectory, 0o755) != nil || writeNew(staged, content) != nil || os.Rename(staged, path) != nil {
			os.Remove(staged)
			all = false
		}
	}
	return all
}

// Writes a file that was not there. It follows no link, should somebody else be able to write to the folder.
func writeNew(path string, content []byte) error {
	file, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o644)
	if err != nil {
		return err
	}
	_, err = file.Write(content)
	return errors.Join(err, file.Close())
}
