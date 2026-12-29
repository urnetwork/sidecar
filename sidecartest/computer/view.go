package computer

import (
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"syscall"
)

// What a link that stands for the machine's own file or folder starts with; the machine's path follows. No program sees
// one.
const machineMark = "/.machine!"

// A computer's file names: which file of the machine each path of the computer is.
type view struct {
	// The computer's / on the machine.
	root string
	// Who has an account, the computer's person first.
	accounts []*account
	// A folder of the machine, on the root's file system, where a folder is put together before it takes its place.
	scratch   string
	linkCount int
	// Whether a \ in a name is a /, as on Windows.
	windows bool

	// Held to write while a lent folder becomes the computer's own.
	stateLock sync.RWMutex
	made      int
}

// Who asks for a path, for /proc/self.
type asker struct {
	process int
	thread  int
}

// Where a path ends.
type place struct {
	// Its path in the computer, with no link before its last name.
	guest string
	// Its path on the machine.
	host string
	// It is the machine's, not the computer's own.
	lent bool
	// What is there, the link itself for a link; nil where nothing is.
	info fs.FileInfo
}

// The links of /proc a program reads another path from. The kernel follows them to a file, not to a name.
var procLinks = regexp.MustCompile(`^/proc/[0-9]+(?:/task/[0-9]+)?/(exe|cwd|root|fd/[0-9]+)$`)

// Finds a path as the computer's kernel would: each name after the last, links followed inside the computer. dir is
// where a relative path starts, already found. The last name may be missing, which place.info says; where follow is
// not set, a link at the last name is the answer. Errors are the kernel's (syscall.Errno).
func (self *view) resolve(dir string, name string, follow bool, who *asker) (*place, error) {
	self.stateLock.RLock()
	defer self.stateLock.RUnlock()
	if name == "" {
		return nil, syscall.ENOENT
	}
	if self.windows {
		name = strings.ReplaceAll(name, `\`, "/")
	}
	if !strings.HasPrefix(name, "/") {
		name = dir + "/" + name
	}
	parts := strings.Split(name, "/")
	// a last / asks for a folder, through a link too
	folder := parts[len(parts)-1] == "" || parts[len(parts)-1] == "."
	stack := []*place{{guest: "/", host: self.root}}
	links := 0
	for 0 < len(parts) {
		part := parts[0]
		parts = parts[1:]
		at := stack[len(stack)-1]
		switch part {
		case "", ".":
			continue
		case "..":
			if 1 < len(stack) {
				stack = stack[:len(stack)-1]
			}
			continue
		}
		last := true
		for _, rest := range parts {
			last = last && (rest == "" || rest == ".")
		}
		next := &place{guest: path.Join(at.guest, part), host: at.host + "/" + part, lent: at.lent}
		info, err := os.Lstat(next.host)
		if err == nil && !next.lent && info.Mode()&fs.ModeSymlink != 0 {
			target, readErr := os.Readlink(next.host)
			if machine, ok := strings.CutPrefix(target, machineMark); ok && readErr == nil {
				next.lent = true
				next.host = machine
				info, err = os.Lstat(next.host)
			}
		}
		if err != nil {
			if last && errors.Is(err, fs.ErrNotExist) {
				return next, nil
			}
			return nil, errnoOf(err)
		}
		next.info = info
		if info.Mode()&fs.ModeSymlink != 0 && (follow || !last || folder) {
			target, native, err := self.target(next, who)
			if err != nil {
				return nil, errnoOf(err)
			}
			if native && last {
				return next, nil
			}
			links += 1
			if self.linkCount < links {
				return nil, syscall.ELOOP
			}
			if strings.HasPrefix(target, "/") {
				stack = stack[:1]
			}
			parts = append(strings.Split(target, "/"), parts...)
			continue
		}
		if !info.IsDir() && (!last || folder) && info.Mode()&fs.ModeSymlink == 0 {
			return nil, syscall.ENOTDIR
		}
		stack = append(stack, next)
	}
	end := *stack[len(stack)-1]
	if end.info == nil {
		info, err := os.Lstat(end.host)
		if err != nil {
			return nil, errnoOf(err)
		}
		end.info = info
	}
	return &end, nil
}

// What a link says, as the computer's programs read it; native is set where only the kernel can follow it.
func (self *view) target(link *place, who *asker) (target string, native bool, err error) {
	if who != nil {
		switch link.guest {
		case "/proc/self":
			return strconv.Itoa(who.process), false, nil
		case "/proc/thread-self":
			return fmt.Sprintf("%d/task/%d", who.process, who.thread), false, nil
		}
	}
	target, err = os.Readlink(link.host)
	if err != nil || !link.lent {
		return target, false, err
	}
	kind := procLinks.FindStringSubmatch(link.guest)
	if kind == nil {
		return target, false, nil
	}
	if kind[1] == "root" {
		return "/", false, nil
	}
	target = self.guestOf(target)
	// a file with no name left, or none ever, and a descriptor, which may be open on another file than its name's
	return target, strings.HasPrefix(kind[1], "fd/") || !strings.HasPrefix(target, "/") || strings.HasSuffix(target, " (deleted)"), nil
}

// The computer's path of a path of the machine: what the kernel calls an open file or a folder.
func (self *view) guestOf(host string) string {
	if host == self.root {
		return "/"
	}
	if name, ok := strings.CutPrefix(host, self.root+"/"); ok {
		return "/" + name
	}
	return host
}

// Whether a path is a folder or in it.
func within(guest string, folder string) bool {
	return guest == folder || strings.HasPrefix(guest, folder+"/")
}

// Whether somebody may write at a path: in their home folder, the temporary folders and their session's.
func (self *view) personal(guest string, asker *account) bool {
	return within(guest, asker.home) || within(guest, asker.session()) || strings.HasPrefix(guest, "/tmp/") || strings.HasPrefix(guest, "/var/tmp/")
}

// The owner somebody sees of a file of the computer's own, by its place. What is in a temporary folder they see as
// their own.
func (self *view) owner(guest string, asker *account) uint32 {
	for _, account := range self.accounts {
		if within(guest, account.home) || within(guest, account.session()) {
			return account.id
		}
	}
	if self.personal(guest, asker) {
		return asker.id
	}
	return 0
}

// The folder of another person's that a path is in, their home or their session's; empty for none.
func (self *view) anothers(guest string, asker *account) string {
	for _, account := range self.accounts {
		for _, folder := range []string{account.home, account.session()} {
			if account != asker && within(guest, folder) {
				return folder
			}
		}
	}
	return ""
}

// Whether another person keeps a folder above a path closed to everybody else.
func (self *view) closed(found *place, asker *account) bool {
	folder := self.anothers(found.guest, asker)
	for folder != "" && found.guest != folder {
		info, err := os.Stat(filepath.Join(self.root, folder))
		if err != nil || info.Mode()&0o001 == 0 {
			return true
		}
		name, rest, more := strings.Cut(strings.TrimPrefix(found.guest, folder+"/"), "/")
		if !more || rest == "" {
			return false
		}
		folder += "/" + name
	}
	return false
}

// Whether another person keeps what is at a path from being read.
func (self *view) secret(found *place, asker *account) bool {
	return self.anothers(found.guest, asker) != "" && found.info.Mode()&0o004 == 0
}

// Whether a path is the running machine's, not a file: its processes and devices.
func device(guest string) bool {
	for _, folder := range []string{"/proc", "/dev", "/sys"} {
		if guest == folder || strings.HasPrefix(guest, folder+"/") {
			return true
		}
	}
	return false
}

// Makes what is at a path the computer's own, so a program may change it: every folder above it, each still showing the
// machine's entries, and where whole is set the file or folder itself. The path is one resolve found.
func (self *view) own(guest string, whole bool) error {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	names := strings.Split(strings.Trim(guest, "/"), "/")
	for i := range names {
		if i == len(names)-1 && !whole {
			return nil
		}
		host := filepath.Join(self.root, filepath.Join(names[:i+1]...))
		target, err := os.Readlink(host)
		if errors.Is(err, fs.ErrNotExist) && i == len(names)-1 {
			return nil
		}
		if err != nil && !errors.Is(err, syscall.EINVAL) {
			return err
		}
		machine, lent := strings.CutPrefix(target, machineMark)
		if err != nil || !lent {
			continue
		}
		if err := self.copyHere(machine, host); err != nil {
			return fmt.Errorf("computer: %s as the computer's own: %w", guest, err)
		}
	}
	return nil
}

// Puts a copy of the machine's entry where a link lent it; a folder's own entries are lent in turn.
func (self *view) copyHere(machine string, host string) error {
	info, err := os.Lstat(machine)
	if err != nil {
		return err
	}
	self.made += 1
	made := filepath.Join(self.scratch, fmt.Sprintf("own-%d", self.made))
	switch {
	case info.Mode()&fs.ModeSymlink != 0:
		target, err := os.Readlink(machine)
		if err != nil {
			return err
		}
		if err := os.Symlink(target, made); err != nil {
			return err
		}
	case info.IsDir():
		entries, err := os.ReadDir(machine)
		if err != nil {
			return err
		}
		if err := os.Mkdir(made, 0o755); err != nil {
			return err
		}
		if err := os.Chmod(made, info.Mode().Perm()|0o700); err != nil {
			return err
		}
		for _, entry := range entries {
			if err := os.Symlink(machineMark+machine+"/"+entry.Name(), filepath.Join(made, entry.Name())); err != nil {
				return err
			}
		}
	case info.Mode().IsRegular():
		if err := copyFile(machine, made, info.Mode().Perm()); err != nil {
			return err
		}
		if err := os.Chtimes(made, info.ModTime(), info.ModTime()); err != nil {
			return err
		}
	default:
		return fmt.Errorf("%s is no file, folder or link", machine)
	}
	if err := os.Remove(host); err != nil {
		return err
	}
	return os.Rename(made, host)
}

func copyFile(from string, to string, mode fs.FileMode) error {
	source, err := os.Open(from)
	if err != nil {
		return err
	}
	defer source.Close()
	target, err := os.OpenFile(to, os.O_WRONLY|os.O_CREATE|os.O_EXCL, mode|0o200)
	if err != nil {
		return err
	}
	_, err = io.Copy(target, source)
	return errors.Join(err, target.Close(), os.Chmod(to, mode))
}

// The kernel's error inside err.
func errnoOf(err error) syscall.Errno {
	var errno syscall.Errno
	if errors.As(err, &errno) {
		return errno
	}
	return syscall.EIO
}
