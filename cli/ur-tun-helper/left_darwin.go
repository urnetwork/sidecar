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

// Publish a complete, locked replacement before releasing the old inode.
func (self *helper) storeLeft(left **os.File, path string, routes []route) error {
	file, err := os.CreateTemp(self.runDirectory, ".tun-routes-*")
	if err != nil {
		return err
	}
	defer os.Remove(file.Name())
	if err = unix.Flock(int(file.Fd()), unix.LOCK_EX); err == nil {
		err = json.NewEncoder(file).Encode(routes)
	}
	if err == nil {
		err = os.Rename(file.Name(), path)
	}
	if err != nil {
		file.Close()
		return err
	}
	(*left).Close()
	*left = file
	return nil
}

// Only physical routes outlive the tunnel.
func (self *tunnel) rememberLeft(routes []route) error {
	// Current helpers install no physical exceptions. Do not rewrite a
	// recovery file on every route refresh. Retain recovery for older runs.
	physical := func(r route) bool { return r.Index != self.index }
	if !slices.ContainsFunc(routes, physical) && !slices.ContainsFunc(self.routes, physical) {
		return nil
	}
	outside := slices.DeleteFunc(slices.Clone(routes), func(r route) bool { return r.Index == self.index })
	return self.helper.storeLeft(&self.left, self.helper.leftPath(self.helper.owner()), outside)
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
		// the group daemon may write to /var/run too: a file that isn't root's is no run's
		if info := (unix.Stat_t{}); unix.Fstat(int(left.Fd()), &info) != nil || info.Uid != self.root {
			left.Close()
			continue
		}
		var routes []route
		info, statErr := left.Stat()
		if statErr != nil || info.Size() != 0 && json.NewDecoder(left).Decode(&routes) != nil {
			left.Close()
			continue
		}
		held, err := self.kernel.table()
		if err != nil && len(routes) > 0 {
			left.Close()
			continue
		}
		var pending []route
		for _, r := range routes {
			if !r.To.IsSingleIP() || !slices.ContainsFunc(held, func(h heldRoute) bool { return h.is(r) && h.flags&unix.RTF_STATIC != 0 }) {
				continue
			}
			if err := self.kernel.route(r, false); err != nil && !errors.Is(err, unix.ESRCH) {
				pending = append(pending, r)
			}
		}
		if len(pending) == 0 {
			os.Remove(path)
		} else {
			self.storeLeft(&left, path, pending)
		}
		left.Close()
	}
	directory, err := self.lockNames()
	if err != nil {
		return
	}
	defer directory.Close()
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

// The directory inode coordinates launchd processes during lookup, publication and removal.
func (self *helper) lockNames() (*os.File, error) {
	if err := os.MkdirAll(self.namesDirectory, 0o755); err != nil {
		return nil, err
	}
	return os.OpenFile(self.namesDirectory, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_NOFOLLOW|unix.O_EXLOCK, 0)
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
	directory, err := helper.lockNames()
	if err != nil {
		return false
	}
	defer directory.Close()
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
		held, err := os.Lstat(path)
		if err != nil && !os.IsNotExist(err) {
			all = false
			continue
		}
		if err == nil {
			if !held.Mode().IsRegular() || nameOwner(path) != owner {
				all = false
				continue
			}
			if ours, err := os.ReadFile(path); err == nil && string(ours) == string(content) {
				continue
			}
		}
		// Only a verified owner may replace a file. A new claim must fail if a file appeared meanwhile.
		staged := filepath.Join(helper.namesDirectory, "."+leftPrefix+owner)
		os.Remove(staged)
		if err := writeNew(staged, content); err != nil {
			all = false
			continue
		}
		err = publishName(staged, path, held != nil)
		os.Remove(staged)
		if err != nil {
			all = false
		}
	}
	return all
}

// A newly staged claim cannot overwrite a competing publication, even outside the helper lock.
func publishName(staged, path string, replace bool) error {
	if replace {
		return os.Rename(staged, path)
	}
	return os.Link(staged, path)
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
