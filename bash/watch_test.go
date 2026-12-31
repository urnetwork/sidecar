package bash

import (
	"bytes"
	"context"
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
	// It hears what is asked of the files too.
	changes bool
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

// A file named held stays where it is.
func (self *testWatch) MayMove(_ context.Context, from string, to string) bool {
	if !strings.Contains(from, "held") {
		return true
	}
	self.hear("%s may not go to %s", from, to)
	return false
}
func (self *testWatch) Moved(from string, to string) { self.hear("moved %s to %s", from, to) }
func (self *testWatch) Replaced(name string, number int, line []byte, start int, end int) {
	self.hear("replaced %s:%d %s[%s]%s", name, number, line[:start], line[start:end], line[end:])
}
func (self *testWatch) Unchanged(name string, commands string, patterns []string) {
	self.hear("unchanged %s by %q of %q", name, commands, patterns)
}
func (self *testWatch) Skipped(ranCount int, count int) {
	self.hear("%d of %d ran", ranCount, count)
}
func (self *testWatch) Unclosed(mark string, line int, text string) {
	self.hear("%s never closed in line %d before %q", mark, line, text)
}

func (self *testWatch) Changing(command string) {
	if self.changes {
		self.hear("%s begins", command)
	}
}

func (self *testWatch) Asked(change *Change) {
	if !self.changes {
		return
	}
	text := fmt.Sprintf("%s %s", change.Kind, change.Name)
	if change.To != "" {
		text += " to " + change.To
	}
	if change.Stood != nil && change.Stood.IsDir() {
		text += ", a folder"
	}
	if change.Err != nil {
		text += ": " + errorText(change.Err)
	}
	self.hear("%s", text)
}

func (self *testWatch) Kept(name string, reason string) {
	if self.changes {
		self.hear("%s %s", name, reason)
	}
}

func (self *testWatch) Changes(commands []string) {
	if self.changes {
		self.hear("meant %q", commands)
	}
}

func (self *testWatch) Empty([]string) {}

func (self *testWatch) Failed(command string, names []string, reason string) {
	self.hear("%s of %q failed: %s", command, names, reason)
}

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

// A change that a command couldn't make is heard with whole names, and what it prints stays as it is.
func TestWatchHearsAChangeThatFailed(t *testing.T) {
	for script, want := range map[string]struct {
		heard  []string
		stderr string
	}{
		"mv a.md gone/":              {heard: []string{`mv of ["/shed/a.md" "/shed/gone"] failed: Not a directory`}, stderr: "mv: cannot move 'a.md' to 'gone/': Not a directory\n"},
		"mv a.md old/b.md gone 2>&-": {heard: []string{`mv of ["/shed/gone"] failed: No such file or directory`}},
		"cp a.md gone/x.md":          {heard: []string{`cp of ["/shed/gone/x.md"] failed: No such file or directory`}, stderr: "cp: cannot create regular file 'gone/x.md': No such file or directory\n"},
		"mkdir old":                  {heard: []string{`mkdir of ["/shed/old"] failed: File exists`}, stderr: "mkdir: cannot create directory 'old': File exists\n"},
		"rm old":                     {heard: []string{`rm of ["/shed/old"] failed: Is a directory`}, stderr: "rm: cannot remove 'old': Is a directory\n"},
		"echo x > gone/x.md":         {heard: []string{` of ["/shed/gone/x.md"] failed: No such file or directory`}, stderr: "bash: line 1: gone/x.md: No such file or directory\n"},
		// a wrong name is no change that failed, and neither is a read
		"mv none.md old": {stderr: "mv: cannot stat 'none.md': No such file or directory\n"},
		"cat < none.md":  {stderr: "bash: line 1: none.md: No such file or directory\n"},
		"cat old":        {stderr: "cat: old: Is a directory\n"},
	} {
		watch := &testWatch{}
		_, stderr, status := testWatched(t, script, watch)
		if heard := slices.DeleteFunc(watch.heard, func(one string) bool { return !strings.Contains(one, " failed: ") }); !slices.Equal(heard, want.heard) || stderr != want.stderr || status != 1 {
			t.Errorf("%s: exit %d, heard %q, stderr %q", script, status, heard, stderr)
		}
	}
}

// A file that the watch keeps where it is stays there, with its backup not made, and all else that the command moves is moved.
func TestWatchKeepsAFileWhereItIs(t *testing.T) {
	watch := &testWatch{}
	stdout, stderr, status := testWatched(t, "cp a.md held.md; cp a.md old/held.md; mv -b held.md a.md old; ls . old", watch)
	if status != 0 || stderr != "mv: held.md: not moved\n" || stdout != ".:\nheld.md\nold\n\nold:\na.md\nb.md\nheld.md\n" {
		t.Errorf("exit %d, %q\n%s", status, stderr, stdout)
	}
	if heard := strings.Join(watch.heard, "|"); heard != "/shed/held.md may not go to /shed/old/held.md|moved /shed/a.md to /shed/old/a.md" {
		t.Errorf("heard %s", heard)
	}
	if _, stderr, status := testWatched(t, "cp a.md held.md; mv held.md old", &testWatch{}); status != 1 || stderr != "mv: held.md: not moved\n" {
		t.Errorf("alone: exit %d, %q", status, stderr)
	}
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
		// each place as it was when it was replaced, and none of a sed that saves nothing
		"sed -i 's/lad/lat/; s/a/o/2g' a.md; sed s/a/b/ a.md": {"replaced /shed/a.md:1 a l[a]mp", "replaced /shed/a.md:2 a [lad]der", "replaced /shed/a.md:2 a l[a]tder"},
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

// What sed -i leaves as it was is heard, and which commands of a list didn't run, or that none did.
func TestWatchHearsWhatDidNotHappen(t *testing.T) {
	for script, want := range map[string][]string{
		"sed -i 's/oak/ash/g; s/Elm/yew/I' a.md":             {`unchanged /shed/a.md by "s/oak/ash/g; s/Elm/yew/I" of ["oak" "Elm"]`},
		"sed -i '2s/a lamp/x/; /oak/I,/elm/d' a.md old/b.md": {`unchanged /shed/a.md by "" of ["a lamp" "oak" "elm"]`, `unchanged /shed/old/b.md by "" of ["a lamp" "oak" "elm"]`},
		"sed -i '1d' a.md; sed s/oak/ash/ a.md":              {},
		"mv nowhere.md x.md && mv a.md y.md && ls":           {"5 of 7 ran"},
		"cat nowhere.md && ls\necho on":                      {"6 of 7 ran"},
		"cat a.md && ls; cat a.md | sort":                    {},
		"cat nowhere.md || ls":                               {},
		"if cat nowhere.md; then ls; fi; cat nowhere && ls":  {},
		"cat $(ls nowhere) && ls":                            {},
		"false && ls":                                        {"5 of 6 ran"},
		"f() { cat nowhere.md && ls; }; f":                   {},
		"cat nowhere.md > out && ls":                         {"5 of 6 ran"},
		"[ -f nowhere.md ] && ls":                            {"5 of 6 ran"},
	} {
		watch := &testWatch{heard: []string{}}
		testWatched(t, script, watch)
		if !slices.Equal(watch.heard, want) {
			t.Errorf("%s: heard\n%s", script, strings.Join(watch.heard, "\n"))
		}
	}
	for script, want := range map[string]string{
		"sed -i 's/a/b/ a.md":           `' never closed in line 1 before "s/a/b/ a.md"`,
		"ls \\\n  \"$(cat 'a\nb')":      `" never closed in line 2 before "$(cat 'a"`,
		"ls 'a\nb'; echo \"it's\ntwo\n": `" never closed in line 2 before "it's"`,
	} {
		watch := &testWatch{heard: []string{}}
		if _, err := Run(t.Context(), &Args{Files: NewMemoryFiles(DefaultSettings(), time.Now), Dir: "/", Watch: watch}, script); err != nil {
			t.Fatal(err)
		}
		if !slices.Equal(watch.heard, []string{want}) {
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
		"sed -i 's/lad/x/w out' a.md; cat a.md out", "sed -i s/oak/ash/ a.md", "cat nowhere.md && ls", "echo 'a", "mv -v a.md c.md", "mv a.md nowhere/c.md", "mv old a.md",
	} {
		stdout, stderr, status := testWatched(t, script, nil)
		watchedStdout, watchedStderr, watchedStatus := testWatched(t, script, &testWatch{})
		if stdout != watchedStdout || stderr != watchedStderr || status != watchedStatus {
			t.Errorf("%s: %d %q %q, and watched %d %q %q", script, status, stdout, stderr, watchedStatus, watchedStdout, watchedStderr)
		}
	}
}

// Beside GNU's words, which stay as they are, the caller hears which file of two isn't there, and which mark of sed's s.
func TestWhatIsMissingIsNamed(t *testing.T) {
	for script, want := range map[string]struct {
		said   []string
		stderr string
	}{
		"mv a.md gone/x.md":   {said: []string{"the folder /shed/gone isn't there"}, stderr: "mv: cannot move 'a.md' to 'gone/x.md': No such file or directory\n"},
		"mv a.md gone/":       {said: []string{"the folder /shed/gone isn't there"}, stderr: "mv: cannot move 'a.md' to 'gone/': Not a directory\n"},
		"mv old gone/new/":    {said: []string{"the folder /shed/gone isn't there"}, stderr: "mv: cannot move 'old' to 'gone/new/': No such file or directory\n"},
		"cp a.md gone/x.md":   {said: []string{"the folder /shed/gone isn't there"}, stderr: "cp: cannot create regular file 'gone/x.md': No such file or directory\n"},
		"cp -r old gone/new":  {said: []string{"the folder /shed/gone isn't there"}, stderr: "cp: cannot create directory 'gone/new': No such file or directory\n"},
		"mv none.md old/x.md": {said: []string{}, stderr: "mv: cannot stat 'none.md': No such file or directory\n"},
		"mv a.md old/b.md/x":  {said: []string{}, stderr: "mv: cannot stat 'old/b.md/x': Not a directory\n"},
		"sed -i 's|- a lamp|- ' a.md": {said: []string{"sed: the last | is missing. The form is s|old|new|"},
			stderr: "sed: -e expression #1, char 13: unterminated `s' command\n"},
		"sed 's/lamp' a.md": {said: []string{"sed: the second and the last / are missing. The form is s/old/new/"}, stderr: "sed: -e expression #1, char 6: unterminated `s' command\n"},
		"sed 's/lamp/a\nb/' a.md": {said: []string{`sed: the last / is missing before the line ends. The form is s/old/new/, with \n for a line break`},
			stderr: "sed: -e expression #1, char 8: unterminated `s' command\n"},
		"sed 's' a.md":      {said: []string{"sed: nothing follows the s. The form is s|old|new|"}, stderr: "sed: -e expression #1, char 1: unterminated `s' command\n"},
		"sed 's/[/x/' a.md": {said: []string{`sed: a [ is never closed. For the character itself, write \[`}, stderr: "sed: -e expression #1, char 6: unterminated `s' command\n"},
	} {
		said, errs := []string{}, &bytes.Buffer{}
		status, err := Run(t.Context(), &Args{Files: NewMemoryFiles(DefaultSettings(), time.Now), Dir: "/", Stderr: errs, Say: func(text string) { said = append(said, text) }}, testWatchFiles+script)
		if err != nil || status != 1 || !slices.Equal(said, want.said) || errs.String() != want.stderr {
			t.Errorf("%s: exit %d, %v, said %q, stderr %q", script, status, err, said, errs)
		}
	}
}
