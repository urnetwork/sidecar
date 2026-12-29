package computer

import (
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"syscall"
	"testing"
)

// A view over a folder of its own, with a stand-in machine beside it.
func newTestView(t *testing.T) (*view, string) {
	directory, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	tested := &view{root: filepath.Join(directory, "root"), accounts: []*account{{name: "dana", id: 1000, home: "/home/dana"}, {name: "sam", id: 1001, home: "/home/sam"}}, scratch: filepath.Join(directory, "scratch"), linkCount: 8}
	machine := filepath.Join(directory, "machine")
	for _, folder := range []string{tested.root + "/home/dana/work", tested.root + "/usr/bin", tested.root + "/etc", tested.scratch, machine + "/share/man"} {
		if err := os.MkdirAll(folder, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	for name, data := range map[string]string{tested.root + "/etc/hosts": "computer", machine + "/share/man/page": "page", machine + "/tool": "tool"} {
		if err := os.WriteFile(name, []byte(data), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	for name, target := range map[string]string{
		tested.root + "/bin":             "usr/bin",
		tested.root + "/usr/bin/tool":    machineMark + machine + "/tool",
		tested.root + "/usr/share":       machineMark + machine + "/share",
		tested.root + "/usr/bin/current": "/home/dana/work/../missing",
		tested.root + "/home/dana/round": "round",
		machine + "/share/link":          "man/page",
		machine + "/share/up":            "../../etc/hosts",
	} {
		if err := os.Symlink(target, name); err != nil {
			t.Fatal(err)
		}
	}
	return tested, machine
}

func TestViewFindsPathsAsTheComputersKernelWould(t *testing.T) {
	tested, machine := newTestView(t)
	for _, test := range []struct {
		dir, name string
		follow    bool
		guest     string
		host      string
		lent      bool
		missing   bool
	}{
		{"/", "/", true, "/", tested.root, false, false},
		{"/home/dana", "work/../../..//etc/./hosts", true, "/etc/hosts", tested.root + "/etc/hosts", false, false},
		// above / is /
		{"/", "/../../etc/hosts", true, "/etc/hosts", tested.root + "/etc/hosts", false, false},
		// a link to a folder, and the machine's program in it
		{"/", "/bin/tool", true, "/usr/bin/tool", machine + "/tool", true, false},
		{"/", "/usr/share/link", true, "/usr/share/man/page", machine + "/share/man/page", true, false},
		{"/", "/usr/share/link", false, "/usr/share/link", machine + "/share/link", true, false},
		// a link out of the machine's folder ends in the computer, not the machine
		{"/", "/usr/share/up", true, "/etc/hosts", tested.root + "/etc/hosts", false, false},
		// a link to nothing is where a new file goes
		{"/", "/usr/bin/current", true, "/home/dana/missing", tested.root + "/home/dana/missing", false, true},
		{"/", "/usr/bin/current", false, "/usr/bin/current", tested.root + "/usr/bin/current", false, false},
		{"/", "/usr/share/new", true, "/usr/share/new", machine + "/share/new", true, true},
		{"/", "/bin/", false, "/usr/bin", tested.root + "/usr/bin", false, false},
	} {
		found, err := tested.resolve(test.dir, test.name, test.follow, nil)
		if err != nil {
			t.Fatalf("%s: %v", test.name, err)
		}
		if found.guest != test.guest || found.host != test.host || found.lent != test.lent || (found.info == nil) != test.missing {
			t.Fatalf("%s: got %+v, want %s at %s, lent %t, missing %t", test.name, found, test.guest, test.host, test.lent, test.missing)
		}
	}
}

// A \ is part of a name, except where the computer's folders are Windows'.
func TestViewReadsWindowsPaths(t *testing.T) {
	tested, _ := newTestView(t)
	const name = `/usr\bin\..\../etc\hosts`
	if found, err := tested.resolve("/", name, true, nil); !errors.Is(err, syscall.ENOENT) {
		t.Fatalf("got %+v and %v, want no such folder", found, err)
	}
	tested.windows = true
	if found, err := tested.resolve("/home/dana", name, true, nil); err != nil || found.guest != "/etc/hosts" {
		t.Fatalf("got %+v and %v", found, err)
	}
	if found, err := tested.resolve("/home/dana", `work\new`, true, nil); err != nil || found.guest != "/home/dana/work/new" || found.info != nil {
		t.Fatalf("got %+v and %v", found, err)
	}
}

func TestViewRefusesAsTheKernelDoes(t *testing.T) {
	tested, _ := newTestView(t)
	for name, want := range map[string]syscall.Errno{
		"":                        syscall.ENOENT,
		"/nowhere/file":           syscall.ENOENT,
		"/etc/hosts/file":         syscall.ENOTDIR,
		"/etc/hosts/":             syscall.ENOTDIR,
		"/home/dana/round":        syscall.ELOOP,
		"/usr/share/man/page/one": syscall.ENOTDIR,
	} {
		if found, err := tested.resolve("/", name, true, nil); !errors.Is(err, want) {
			t.Fatalf("%q: got %+v and %v, want %v", name, found, err, want)
		}
	}
}

func TestViewMakesAFolderTheComputersOwn(t *testing.T) {
	tested, machine := newTestView(t)
	if err := tested.own("/usr/share/man/new", false); err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"/usr/share", "/usr/share/man"} {
		if found, err := tested.resolve("/", name, true, nil); err != nil || found.lent || found.host != tested.root+name {
			t.Fatalf("%s: got %+v and %v, want the computer's own", name, found, err)
		}
	}
	// what was in it is still the machine's, until a program changes it
	if found, err := tested.resolve("/", "/usr/share/man/page", true, nil); err != nil || !found.lent || found.host != machine+"/share/man/page" {
		t.Fatalf("got %+v and %v, want the machine's page", found, err)
	}
	if err := tested.own("/usr/share/man/page", true); err != nil {
		t.Fatal(err)
	}
	host := tested.root + "/usr/share/man/page"
	if info, err := os.Lstat(host); err != nil || !info.Mode().IsRegular() {
		t.Fatalf("got %v and %v, want a copy of the page", info, err)
	}
	if err := os.WriteFile(host, []byte("changed"), 0o644); err != nil {
		t.Fatal(err)
	}
	if data, err := os.ReadFile(machine + "/share/man/page"); err != nil || string(data) != "page" {
		t.Fatalf("the machine's page is %q, %v", data, err)
	}
	if entries, err := os.ReadDir(tested.scratch); err != nil || 0 < len(entries) {
		t.Fatalf("got %v left in the scratch folder, %v", entries, err)
	}
}

func TestViewKnowsWhereThePersonWrites(t *testing.T) {
	tested, _ := newTestView(t)
	for name, want := range map[string]bool{
		"/home/dana": true, "/home/dana/x": true, "/home/danae": false, "/home": false, "/tmp": false, "/tmp/x": true, "/run/user/1000/ur": true, "/usr/local/bin/ur": false, "/var/cache/ur": false,
	} {
		if got := tested.personal(name, tested.accounts[0]); got != want {
			t.Fatalf("%s: got %t", name, got)
		}
	}
	for name, want := range map[string]uint32{"/home/dana/x": 1000, "/home/sam": 1001, "/run/user/1001/ur": 1001, "/tmp/x": 1001, "/tmp": 0, "/etc/hosts": 0, "/home": 0} {
		if got := tested.owner(name, tested.accounts[1]); got != want {
			t.Fatalf("%s: sam sees %d as its owner", name, got)
		}
	}
	if got := tested.guestOf(tested.root + "/usr/bin"); got != "/usr/bin" {
		t.Fatalf("got %s", got)
	}
	if got := tested.guestOf("/usr/bin"); got != "/usr/bin" {
		t.Fatalf("got %s", got)
	}
}

func TestComputerSettingsAreChecked(t *testing.T) {
	settings := DefaultSettings()
	settings.SlotByteCount = 0
	for _, args := range []*Args{nil, {}, {Directory: "relative", Family: Debian}, {Directory: t.TempDir(), Family: "beos"}, {Directory: t.TempDir(), Family: Plain, Settings: settings}} {
		if _, err := newComputer(args); !errors.Is(err, ErrArgs) {
			t.Fatalf("%+v: got %v, want ErrArgs", args, err)
		}
	}
	full := t.TempDir()
	if err := os.WriteFile(filepath.Join(full, "file"), nil, 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := newComputer(&Args{Directory: full, Family: Plain}); !errors.Is(err, ErrArgs) {
		t.Fatalf("got %v for a folder that is not empty, want ErrArgs", err)
	}
}

// The layout is the same on every machine, so it is held here too, where nothing can run in it.
func TestComputerLaysOutItsRoot(t *testing.T) {
	made, err := newComputer(&Args{Directory: t.TempDir(), Family: Plain, Person: "ines", Hosts: map[string]string{"ur.example": "127.0.0.9"}, Lacks: []string{"python3"}, RootPem: []byte("pem"),
		Programs: map[string][]byte{"/usr/bin/pkgutil": []byte("#!/bin/sh\n")}})
	if err != nil {
		t.Fatal(err)
	}
	if hosts, err := made.ReadFile("/etc/hosts"); err != nil || string(hosts) != "127.0.0.1\tlocalhost\n::1\tlocalhost\n127.0.0.9\tur.example\n" {
		t.Fatalf("got %q and %v", hosts, err)
	}
	if made.Home() != "/home/ines" || !made.Exists("/home/ines") || !made.Exists("/usr/bin/pkgutil") || !made.Exists("/usr/bin/sudo") {
		t.Fatal("the home, the test's program or sudo is missing")
	}
	for _, name := range []string{"/usr/bin/dpkg", "/usr/bin/rpm", "/usr/bin/pacman", "/usr/bin/python3"} {
		if made.Exists(name) {
			t.Fatalf("a plain computer without python3 has %s", name)
		}
	}
	files, err := made.Files("/usr")
	if err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(files["/usr/bin/pkgutil"], "-rwxr-xr-x 10 ") || files["/usr/bin/env"] != "" {
		t.Fatalf("got %v, want the computer's own files alone", files)
	}
	if _, err := made.Resolve("/usr/bin/pkgutil"); err != nil {
		t.Fatal(err)
	}
	if _, err := made.Resolve("/usr/bin/dpkg"); !errors.Is(err, fs.ErrNotExist) {
		t.Fatalf("got %v, want nothing there", err)
	}
	if err := made.Symlink("/nowhere", "/usr/local/bin/ur"); err != nil {
		t.Fatal(err)
	}
	if target, err := made.Readlink("/usr/local/bin/ur"); err != nil || target != "/nowhere" {
		t.Fatalf("got %q and %v", target, err)
	}
	if names := made.RootSteps(); !slices.Equal(names, []string{}) {
		t.Fatalf("got %v before anything ran", names)
	}
}

func TestComputerRefusalsNeedAPathAndAnError(t *testing.T) {
	made, err := newComputer(&Args{Directory: t.TempDir(), Family: Plain})
	if err != nil {
		t.Fatal(err)
	}
	for _, refusal := range []*Refusal{nil, {Path: "/x"}, {Path: "x", Error: "ENOSPC"}, {Path: "/[", Error: "ENOSPC"}, {Path: "/x", Error: "ENOSPC", Count: -1}} {
		if _, err := made.Refuse(refusal); !errors.Is(err, ErrArgs) {
			t.Fatalf("%+v: got %v, want ErrArgs", refusal, err)
		}
	}
	refusal, err := made.Refuse(&Refusal{Path: "/var/cache/ur/", Error: "ENOSPC", Count: 1})
	if err != nil {
		t.Fatal(err)
	}
	if made.refused("/var/cache/other") != 0 || made.refused("/var/cache/ur/a/b") != 28 || made.refused("/var/cache/ur/c") != 0 || refusal.Acted() != 1 {
		t.Fatalf("the refusal acted %d times", refusal.Acted())
	}
}
