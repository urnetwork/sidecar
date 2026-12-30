package bash

import (
	"bytes"
	"fmt"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"
)

type testWatch struct {
	stateLock sync.Mutex
	heard     []string
}

func (self *testWatch) hear(format string, values ...any) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.heard = append(self.heard, fmt.Sprintf(format, values...))
}

func (self *testWatch) Search(search *Search) SearchWatch {
	self.hear("search %q names:%t bars:%t in %q", search.Patterns, search.Names, search.PlainBars, search.Places)
	return self
}
func (self *testWatch) File(name string)             { self.hear("file %s", name) }
func (self *testWatch) Line(number int, line []byte) { self.hear("%d %s", number, line) }
func (self *testWatch) End(found bool)               { self.hear("found %t", found) }
func (self *testWatch) Moved(from string, to string) { self.hear("moved %s to %s", from, to) }

const testWatchFiles = `mkdir -p /shed/old; printf 'a lamp\na ladder\n' > /shed/a.md; printf 'paint\n' > /shed/old/b.md; cd /shed; `

func testWatched(t *testing.T, script string, watch Watch) (stdout string, stderr string, status int) {
	t.Helper()
	now := func() time.Time { return time.Unix(1700000000, 0) }
	out, errs := &bytes.Buffer{}, &bytes.Buffer{}
	status, err := Run(t.Context(), &Args{Files: NewMemoryFiles(DefaultSettings(), now), Dir: "/", Stdout: out, Stderr: errs, Now: now, Watch: watch}, testWatchFiles+script)
	if err != nil {
		t.Fatal(err)
	}
	return out.String(), errs.String(), status
}

// What a search passes by is heard, whole names and all, until it finds something.
func TestWatchHearsASearch(t *testing.T) {
	for script, want := range map[string][]string{
		"grep -r torch .":            {`search ["torch"] names:false bars:false in ["/shed"]`, "file /shed/a.md", "1 a lamp", "2 a ladder", "file /shed/old/b.md", "1 paint", "found false"},
		"grep lad a.md":              {`search ["lad"] names:false bars:false in ["/shed/a.md"]`, "file /shed/a.md", "1 a lamp", "found true"},
		`grep 'torch|lad' a.md`:      {`search ["torch|lad"] names:false bars:true in ["/shed/a.md"]`, "file /shed/a.md", "1 a lamp", "2 a ladder", "found false"},
		`grep 'torch\|oak' old/b.md`: {`search ["torch\\|oak"] names:false bars:false in ["/shed/old/b.md"]`, "file /shed/old/b.md", "1 paint", "found false"},
		"cat a.md | grep torch":      {`search ["torch"] names:false bars:false in ["-"]`, "file -", "1 a lamp", "2 a ladder", "found false"},
		"rg --sort path torch":       {`search ["torch"] names:false bars:false in []`, "file /shed/a.md", "1 a lamp", "2 a ladder", "file /shed/old/b.md", "1 paint", "found false"},
		"rg lamp a.md":               {`search ["lamp"] names:false bars:false in ["/shed/a.md"]`, "file /shed/a.md", "found true"},
		"find . -name '*torch*'":     {`search ["*torch*"] names:true bars:false in ["/shed"]`, "file /shed/", "file /shed/a.md", "file /shed/old/", "file /shed/old/b.md", "found false"},
		// a folder isn't looked at where only files are asked for
		"find . -type f -name '*torch*'": {`search ["*torch*"] names:true bars:false in ["/shed"]`, "file /shed/a.md", "file /shed/old/b.md", "found false"},
		"find . -name '*.md' -empty":     {`search ["*.md"] names:true bars:false in ["/shed"]`, "file /shed/", "file /shed/a.md", "found true"},
		"find . ! -name '*.md'":          {`search ["*.md"] names:true bars:false in ["/shed"]`, "file /shed/", "found true"},
		"mv a.md old/c.md; mv old new":   {"moved /shed/a.md to /shed/old/c.md", "moved /shed/old to /shed/new"},
		// one that only asks, or looks for what isn't there, has nothing near
		"grep -q torch a.md; grep -v lamp a.md; grep -L torch a.md; rg -q torch; rg -v lamp; find . -empty": {},
	} {
		watch := &testWatch{heard: []string{}}
		testWatched(t, script, watch)
		if !slices.Equal(watch.heard, want) {
			t.Errorf("%s: heard\n%s", script, strings.Join(watch.heard, "\n"))
		}
	}
}

// A command prints the same bytes and ends the same, whether somebody hears it or not.
func TestWatchChangesNoCommand(t *testing.T) {
	for _, script := range []string{
		"grep -rn torch .", "grep -rn a .", "grep -c torch a.md old/b.md", "grep -B1 -A1 lad a.md", "grep -m1 -A3 lamp a.md", "grep torch nowhere.md", "grep -rl a . | sort",
		"rg --sort path -C1 a", "rg torch", "rg -c a a.md", "rg --json torch a.md | head -c 40", "rg --passthru torch a.md", "rg -U 'lamp\\na' a.md",
		"find . -name '*torch*'", "find . -name '*.md' -o -name old | sort", "find . -name '*.md' -exec cat {} +", "find . -name a.md -delete; ls",
		"mv -v a.md c.md", "mv a.md nowhere/c.md", "mv old a.md",
	} {
		stdout, stderr, status := testWatched(t, script, nil)
		watchedStdout, watchedStderr, watchedStatus := testWatched(t, script, &testWatch{})
		if stdout != watchedStdout || stderr != watchedStderr || status != watchedStatus {
			t.Errorf("%s: %d %q %q, and watched %d %q %q", script, status, stdout, stderr, watchedStatus, watchedStdout, watchedStderr)
		}
	}
}
