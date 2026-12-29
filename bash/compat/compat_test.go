package compat

import (
	"bytes"
	"context"
	"flag"
	"io/fs"
	"maps"
	"os"
	"path"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/urnetwork/sidecar/bash"
)

var updateOurs = flag.Bool("update-ours", false, "record what ur bash answers for the cases that are marked as different")

const casesFolder = "../testdata/compat"

// The time of the runs, where a case writes a file and shows when.
var testNow = time.Date(2026, 12, 20, 12, 0, 0, 0, time.UTC)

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

// The tree of the cases in memory: /evs with its repositories, where nothing can be made beside them, and /tmp.
func testTree(t *testing.T) bash.Files {
	t.Helper()
	settings, now := bash.DefaultSettings(), func() time.Time { return testNow }
	memory := func() bash.Files { return bash.NewMemoryFiles(settings, now) }
	evs := bash.NewTreeFiles(settings, map[string]bash.Files{"plum": repositoryFiles{Files: memory()}, "lamps": repositoryFiles{Files: memory()}, "keys": lockedFiles{Files: memory()}}, now)
	files := bash.NewTreeFiles(settings, map[string]bash.Files{"evs": evs, "tmp": memory()}, now)
	text, err := os.ReadFile(casesFolder + "/tree.sh")
	if err != nil {
		t.Fatal(err)
	}
	if answer := testRun(t, files, "/", string(text)); answer.Status != 0 || answer.Stdout != "" || answer.Stderr != "" {
		t.Fatalf("the tree: %+v", answer)
	}
	return files
}

func testRun(t *testing.T, files bash.Files, folder string, script string) *Answer {
	t.Helper()
	stdout, stderr := &bytes.Buffer{}, &bytes.Buffer{}
	ctx, cancel := context.WithTimeout(t.Context(), 30*time.Second)
	defer cancel()
	settings := bash.DefaultSettings()
	settings.RunTimeout = 10 * time.Second
	status, err := bash.Run(ctx, &bash.Args{Settings: settings, Files: files, Dir: folder, Env: map[string]string{"HOME": "/tmp", "PATH": "/usr/bin:/bin", "LC_ALL": "C", "TZ": "UTC"},
		Now: func() time.Time { return testNow }, Zone: time.UTC, Stdout: stdout, Stderr: stderr}, script)
	if err != nil {
		stderr.WriteString(err.Error() + "\n")
	}
	return &Answer{Stdout: Text(stdout.Bytes()), Stderr: Text(stderr.Bytes()), Status: status}
}

// Lets the user read all that a script left, as root does where the real answers are taken.
func unlock(t *testing.T, files bash.Files, folder string) {
	t.Helper()
	modes := files.(bash.DiskFiles)
	entries, err := files.ReadDir(t.Context(), folder)
	if err != nil {
		t.Fatal(err)
	}
	for _, entry := range entries {
		info, err := entry.Info()
		if err != nil {
			t.Fatal(err)
		}
		name := path.Join(folder, entry.Name())
		if info.IsDir() || info.Mode().IsRegular() {
			if err := modes.SetMode(t.Context(), name, info.Mode()|0o700); err != nil {
				t.Fatal(err)
			}
		}
		if info.IsDir() {
			unlock(t, files, name)
		}
	}
}

func testAnswer(t *testing.T, script string) *Answer {
	t.Helper()
	files := testTree(t)
	before, err := Snapshot(t.Context(), files, "/evs", "/tmp")
	if err != nil {
		t.Fatal(err)
	}
	answer := testRun(t, files, "/evs/plum", script)
	unlock(t, files, "/tmp")
	after, err := Snapshot(t.Context(), files, "/evs", "/tmp")
	if err != nil {
		t.Fatal(err)
	}
	answer.Changes = Changes(before, after)
	return answer
}

func testFamilies(t *testing.T) []*Family {
	t.Helper()
	families, err := ReadFamilies(casesFolder)
	if err != nil {
		t.Fatal(err)
	}
	return families
}

// Every case does here what it did with real bash and the real commands: the same output, words of failure, status and
// changed files. One that has to be different does what was recorded for it, and says why.
func TestCommandsDoAsTheRealOnes(t *testing.T) {
	for _, family := range testFamilies(t) {
		scriptEntries, err := family.Entries()
		if err != nil {
			t.Fatal(err)
		}
		for _, one := range family.Cases {
			entry := scriptEntries[one.Script]
			if entry == nil || entry.Real == nil {
				t.Errorf("%s: %s\nhas no answer yet: go run ./tools/bashcompat", family.Path, one.Script)
				continue
			}
			ours := testAnswer(t, one.Script)
			difference := Difference(entry.Real, ours)
			switch {
			case one.Differs == "" && difference != "":
				t.Errorf("%s, %s\n%s\n%s", one.Command, one.Class, one.Script, difference)
			case one.Differs != "" && difference == "":
				t.Errorf("%s, %s\n%s\nis marked as different, and isn't: %s", one.Command, one.Class, one.Script, one.Differs)
			case one.Differs != "" && *updateOurs:
				entry.Ours = ours
			case one.Differs != "" && entry.Ours == nil:
				t.Errorf("%s, %s\n%s\nis different, and ours isn't recorded: go test ./bash/compat -update-ours", one.Command, one.Class, one.Script)
			case one.Differs != "":
				if moved := Difference(entry.Ours, ours); moved != "" {
					t.Errorf("%s, %s\n%s\nno longer does what was recorded for ours: %s", one.Command, one.Class, one.Script, moved)
				}
			}
		}
		if *updateOurs {
			if err := family.WriteEntries(scriptEntries); err != nil {
				t.Fatal(err)
			}
		}
	}
}

// What bash itself does, beside the commands: each has cases as a command has.
var languageParts = []string{"arithmetic", "arrays", "case", "cd", "expansion", "for", "functions", "here-documents", "if", "pipes", "quoting", "read", "redirections", "set", "status", "test", "trap", "while"}

// Every command of ur bash, and every part of the language, has normal, empty, error and corner cases, or says why not.
func TestEveryCommandHasCasesOfEachClass(t *testing.T) {
	commandClasses := map[string]map[string]int{}
	for _, family := range testFamilies(t) {
		for _, one := range family.Cases {
			for name := range strings.SplitSeq(one.Command, " ") {
				if commandClasses[name] == nil {
					commandClasses[name] = map[string]int{}
				}
				commandClasses[name][one.Class]++
			}
		}
		for command, classes := range family.None {
			for name := range strings.SplitSeq(command, " ") {
				if commandClasses[name] == nil {
					commandClasses[name] = map[string]int{}
				}
				for class := range classes {
					commandClasses[name][class]++
				}
			}
		}
	}
	// one whose name holds a space is the shell's own, which no script means
	wanted := slices.DeleteFunc(slices.Concat(bash.CommandNames(), languageParts), func(name string) bool { return strings.Contains(name, " ") })
	for _, name := range wanted {
		for _, class := range Classes {
			if commandClasses[name][class] == 0 {
				t.Errorf("%s has no %s case", name, class)
			}
		}
	}
	for _, name := range slices.Sorted(maps.Keys(commandClasses)) {
		if !slices.Contains(wanted, name) {
			t.Errorf("%s is no command of ur bash", name)
		}
	}
}
