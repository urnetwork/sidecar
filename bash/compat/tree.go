package compat

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io/fs"
	"net/netip"
	"os"
	"path"
	"path/filepath"
	"time"

	"github.com/urnetwork/sidecar/bash"
)

// When the cases run, where one writes a file and shows when.
var RunTime = time.Date(2026, 12, 20, 12, 0, 0, 0, time.UTC)

// What a case's script finds in its environment.
var Environment = map[string]string{"HOME": "/tmp", "PATH": "/usr/bin:/bin", "LC_ALL": "C", "TZ": "UTC"}

// Where a case starts.
const StartFolder = "/evs/plum"

// The tunnel that ifconfig shows in the cases, made up. Its counts of errors are none, as those of the container's lo are.
func Interfaces(context.Context) ([]*bash.Interface, error) {
	notes := []string{
		"tunnel up  since 2026-12-29T15:00:00Z",
		"bridge enforcing_doc: the network's rules are in force, with an access list that says who reaches what",
		"network plum-home  0193f1a2-0000-0000-0000-000000000001",
		"block 100.72.0.0/16",
		"ipv6 none: the network's addresses are IPv4, and IPv6 traffic is refused, as no exit carries it, and programs fall back to IPv4",
		"resolver 100.72.0.53  zones plum-home.example 72.100.in-addr.arpa  names 2",
		"route 100.72.0.0/16",
		"egress exits  default egress on  route local on",
		"default via lantern",
		"device lantern  100.72.1.9  exit  link up  round trip 24 ms  last used 2026-12-29T15:12:00Z  direct or by relay",
	}
	return []*bash.Interface{{Name: "ur-main", IsUp: true, Mtu: 1280, Addresses: []netip.Prefix{netip.MustParsePrefix("100.72.3.7/16")},
		Received: &bash.Traffic{PacketCount: 5120, ByteCount: 4193280}, Sent: &bash.Traffic{PacketCount: 3001, ByteCount: 412009}, Notes: notes, AllNotes: notes}}, nil
}

// A repository as EVS keeps one, without modes, links and files of several names. The time of a file can be set here, since
// the tree has to be the same in each run.
type repositoryFiles struct {
	bash.Files
}

func (self repositoryFiles) Symlink(_ context.Context, _ string, name string) error {
	return &fs.PathError{Op: "symlink", Path: name, Err: bash.ErrUnsupported}
}

// A repository whose name is there and nothing else of it, as one of keys is under /evs.
type lockedFiles struct {
	bash.Files
}

func (self lockedFiles) refuse(operation string, name string) error {
	return &fs.PathError{Op: operation, Path: name, Err: fs.ErrPermission}
}

func (self lockedFiles) Open(_ context.Context, name string, _ int) (bash.File, error) {
	return nil, self.refuse("open", name)
}

func (self lockedFiles) ReadDir(_ context.Context, name string) ([]fs.DirEntry, error) {
	return nil, self.refuse("open", name)
}

func (self lockedFiles) Mkdir(_ context.Context, name string) error {
	return self.refuse("mkdir", name)
}

func (self lockedFiles) Symlink(_ context.Context, _ string, name string) error {
	return self.refuse("symlink", name)
}

func (self lockedFiles) Remove(_ context.Context, name string) error {
	return self.refuse("remove", name)
}

func (self lockedFiles) Rename(_ context.Context, from string, _ string) error {
	return self.refuse("rename", from)
}

func (self lockedFiles) Readlink(_ context.Context, name string) (string, error) {
	return "", self.refuse("readlink", name)
}

func (self lockedFiles) SetTime(_ context.Context, name string, _ time.Time) error {
	return self.refuse("chtimes", name)
}

func (self lockedFiles) Stat(ctx context.Context, name string) (fs.FileInfo, error) {
	if name != "/" {
		return nil, self.refuse("stat", name)
	}
	info, err := self.Files.Stat(ctx, name)
	if err != nil {
		return nil, err
	}
	// nobody may do anything with it
	return &bash.Info{EntryName: info.Name(), FileMode: fs.ModeDir, Changed: info.ModTime()}, nil
}

func (self lockedFiles) Lstat(ctx context.Context, name string) (fs.FileInfo, error) {
	return self.Stat(ctx, name)
}

// What every case starts from, in memory, as tree.sh of the cases' folder makes it: /evs with its repositories, where
// nothing can be made beside them, and /tmp.
func Tree(ctx context.Context, folder string) (bash.Files, error) {
	settings, now := bash.DefaultSettings(), func() time.Time { return RunTime }
	memory := func() bash.Files { return bash.NewMemoryFiles(settings, now) }
	evs := bash.NewTreeFiles(settings, map[string]bash.Files{"plum": repositoryFiles{Files: memory()}, "lamps": repositoryFiles{Files: memory()}, "keys": lockedFiles{Files: memory()}}, now)
	files := bash.NewTreeFiles(settings, map[string]bash.Files{"evs": evs, "tmp": memory()}, now)
	text, err := os.ReadFile(filepath.Join(folder, "tree.sh"))
	if err != nil {
		return nil, err
	}
	if answer := Run(ctx, files, "/", string(text)); answer.Status != 0 || answer.Stdout != "" || answer.Stderr != "" {
		return nil, fmt.Errorf("the tree: %+v", answer)
	}
	return files, nil
}

// Runs a script over some files, from a folder of them.
func Run(ctx context.Context, files bash.Files, folder string, script string) *Answer {
	stdout, stderr := &bytes.Buffer{}, &bytes.Buffer{}
	ctx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	settings := bash.DefaultSettings()
	settings.RunTimeout = 10 * time.Second
	status, err := bash.Run(ctx, &bash.Args{Settings: settings, Files: files, Dir: folder, Env: Environment, Interfaces: Interfaces,
		Now: func() time.Time { return RunTime }, Zone: time.UTC, Stdout: stdout, Stderr: stderr}, script)
	if err != nil {
		stderr.WriteString(err.Error() + "\n")
	}
	return &Answer{Stdout: Text(stdout.Bytes()), Stderr: Text(stderr.Bytes()), Status: status}
}

// Lets the user read all below a folder that a script left, as root does where the real answers are taken.
func Unlock(ctx context.Context, files bash.Files, folder string) error {
	modes, ok := files.(bash.DiskFiles)
	if !ok {
		return errors.New("these files have no modes")
	}
	entries, err := files.ReadDir(ctx, folder)
	if err != nil {
		return err
	}
	for _, entry := range entries {
		info, err := entry.Info()
		if err != nil {
			return err
		}
		name := path.Join(folder, entry.Name())
		if info.IsDir() || info.Mode().IsRegular() {
			if err := modes.SetMode(ctx, name, info.Mode()|0o700); err != nil {
				return err
			}
		}
		if info.IsDir() {
			if err := Unlock(ctx, files, name); err != nil {
				return err
			}
		}
	}
	return nil
}
