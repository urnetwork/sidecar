package scriptevs

import (
	"cmp"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/bash"
	"github.com/urnetwork/sidecar/timezone"
)

// A run whose network has the repository notes, one file in it, and the commands that a test gives.
type testRun struct {
	t       *testing.T
	notesId sidecar.Id
	// What notes' only file, a.txt, holds, "" for "wick\nlamp\n".
	text     string
	saved    []string
	commands []string
	// The folder that each of them ran from.
	folders []string
	answer  func(words []string, stdin *string) (*sidecar.HarnessScriptAnswer, error)
	git     bool
	last    any
	made    sidecar.HarnessScriptFolders
	watch   *testWatch
	// Hears what replacements left, nil for nobody.
	left      func(left *sidecar.HarnessLeftNumber)
	inNumbers func(text string)
	// What was said beside the output.
	said []string
	// Whether a git notes is a working copy by now, and why it can't be made one, "" where it can.
	copied     bool
	uncopyable string
	// The agent's workspace, nil for none on a disk.
	workspace *sidecar.HarnessScriptWorkspace
	zone      *sidecar.TimeZone
}

func (self *testRun) files(_ context.Context, method string, params any, result any) error {
	give := func(reply any) error {
		encoded, err := json.Marshal(reply)
		if err != nil {
			return err
		}
		return json.Unmarshal(encoded, result)
	}
	text := cmp.Or(self.text, "wick\nlamp\n")
	version := &sidecar.ScriptVersion{Version: 3, PushId: self.notesId, ByteCount: int64(len(text)), TimeMillis: 1}
	switch method {
	case sidecar.DaemonMethodScriptRepos:
		return give(&sidecar.ScriptReposReply{Repos: []*sidecar.ScriptRepo{{RepoId: self.notesId, Name: "notes", Git: self.git}}})
	case sidecar.DaemonMethodScriptList:
		if params.(*sidecar.ScriptPlace).Path != "" {
			return give(&sidecar.ScriptListReply{Refusal: &sidecar.ScriptRefusal{Kind: sidecar.ScriptAbsent}})
		}
		return give(&sidecar.ScriptListReply{Entries: []*sidecar.ScriptEntry{{Name: "a.txt"}}})
	case sidecar.DaemonMethodScriptStat:
		if params.(*sidecar.ScriptStatParams).Path != "a.txt" {
			return give(&sidecar.ScriptStatReply{Refusal: &sidecar.ScriptRefusal{Kind: sidecar.ScriptAbsent}})
		}
		return give(&sidecar.ScriptStatReply{Version: version})
	case sidecar.DaemonMethodScriptRead:
		return give(&sidecar.ScriptReadReply{Version: version, Content: []byte(text)})
	case sidecar.DaemonMethodScriptSave:
		if self.git && !self.copied {
			return give(&sidecar.ScriptSaveReply{Refusal: &sidecar.ScriptRefusal{Kind: sidecar.ScriptUncopied}})
		}
		reply := &sidecar.ScriptSaveReply{}
		for _, change := range params.(*sidecar.ScriptSaveParams).Changes {
			self.saved = append(self.saved, change.Path+"="+string(change.Content))
			reply.Versions = append(reply.Versions, &sidecar.ScriptVersion{Version: 4, PushId: self.notesId, ByteCount: int64(len(change.Content))})
		}
		return give(reply)
	case sidecar.DaemonMethodScriptCopy:
		if self.uncopyable != "" {
			return give(&sidecar.ScriptCopyReply{Refusal: &sidecar.ScriptRefusal{Kind: sidecar.ScriptDenied, Text: self.uncopyable}})
		}
		self.copied = true
		return give(&sidecar.ScriptCopyReply{})
	}
	return fmt.Errorf("no method %s", method)
}

func (self *testRun) run(text string) (*sidecar.HarnessScriptEnd, error) {
	self.t.Helper()
	script := &sidecar.HarnessScript{
		Text: text, Files: self.files, CommandNames: []string{"mail", "find", "git", "rg", "skillhub"}, Temporary: self.last, Folders: self.made, Workspace: self.workspace, Zone: self.zone,
		Now: func() time.Time { return time.UnixMilli(1800000000000) }, Timeout: 10 * time.Second, OutputByteCount: 2000,
		Say: func(text string) { self.said = append(self.said, text) },
		Command: func(ctx context.Context, words []string, stdin *string) (*sidecar.HarnessScriptAnswer, error) {
			self.commands, self.folders = append(self.commands, strings.Join(words, " ")), append(self.folders, sidecar.HarnessScriptFolder(ctx))
			if self.answer == nil {
				return &sidecar.HarnessScriptAnswer{Stdout: "ok\n"}, nil
			}
			return self.answer(words, stdin)
		},
	}
	if self.watch != nil {
		script.Watch = self.watch
	}
	script.Left, script.InNumbers = self.left, self.inNumbers
	end, err := shell{}.RunScript(self.t.Context(), script)
	if end != nil {
		self.last, self.made = end.Temporary, end.Folders
	}
	return end, err
}

// Pipes go through the network's files, Unix's own commands and ur's, by their names or after ur.
func TestShellPipesFilesAndCommands(t *testing.T) {
	run := &testRun{t: t, notesId: sidecar.NewId()}
	given := "none"
	run.answer = func(words []string, stdin *string) (*sidecar.HarnessScriptAnswer, error) {
		if stdin != nil {
			given = *stdin
		}
		return &sidecar.HarnessScriptAnswer{Stdout: "from Ines\nfrom Plum\n"}, nil
	}
	end, err := run.run(`cd /evs/notes; grep -n lamp a.txt; mail list | grep -c from; ur find '*.md' > /tmp/found; wc -l < /tmp/found; find /evs/notes -name '*.txt'`)
	if err != nil || end.Status != 0 || end.Stdout != "2:lamp\n2\n2\n/evs/notes/a.txt\n" {
		t.Errorf("%+v, %v", end, err)
	}
	if got := strings.Join(run.commands, ", "); got != "mail list, find *.md" {
		t.Errorf("commands %s", got)
	}
	if got := strings.Join(run.folders, ", "); got != "/evs/notes, /evs/notes" {
		t.Errorf("the commands ran from %s", got)
	}
	if given != "none" {
		t.Errorf("a command with no pipe was given %q", given)
	}
	if _, err := run.run(`cat /evs/notes/a.txt | mail send`); err != nil || given != "wick\nlamp\n" {
		t.Errorf("a pipe gave %q, %v", given, err)
	}
	if _, err := run.run(`echo new > /evs/notes/b.txt`); err != nil || strings.Join(run.saved, ",") != "b.txt=new\n" {
		t.Errorf("saved %v, %v", run.saved, err)
	}
	// /tmp is the agent's from one script to the next
	if end, err := run.run(`cat /tmp/found`); err != nil || end.Stdout != "from Ines\nfrom Plum\n" {
		t.Errorf("/tmp later: %+v, %v", end, err)
	}
}

// SHL-24. The Harness's scripts are an agent's: a command reads the file that it writes, and a file that is empty is named.
func TestShellReadsAFileBeforeItIsWritten(t *testing.T) {
	run := &testRun{t: t, notesId: sidecar.NewId()}
	end, err := run.run(`sort /evs/notes/a.txt > /evs/notes/a.txt; printf '2\n1\n' > /tmp/n; sort /tmp/n | tee /tmp/n; : > /tmp/none`)
	if err != nil || end.Status != 0 || end.Stdout != "1\n2\n" || strings.Join(run.saved, ",") != "a.txt=lamp\nwick\n" {
		t.Errorf("%+v, %v, saved %q", end, err, run.saved)
	}
	if _, err := run.run(`cat /tmp/none`); err != nil {
		t.Error(err)
	}
	if got := strings.Join(run.said, "\n"); got != "read /evs/notes/a.txt and /tmp/n before writing them\n/tmp/none is empty" {
		t.Errorf("said %s", got)
	}
}

// A script has the network's clocks, unless it says another zone's. It is an evening in Chicago, and the next day in UTC.
func TestShellHasTheNetworksZone(t *testing.T) {
	chicago, err := timezone.Load("America/Chicago")
	if err != nil {
		t.Fatal(err)
	}
	run := &testRun{t: t, notesId: sidecar.NewId(), zone: &sidecar.TimeZone{Location: chicago, Name: "America/Chicago", IsNetworks: true}}
	// 1800000000 is 2027-01-15T08:00:00Z
	const script = "date '+%F %R %Z'; date -u '+%F %R %Z'; TZ=Asia/Tokyo date '+%F %R'; date -d @1799982000 +%F; date -u -d @1799982000 +%F; calc 'today()'"
	if end, err := run.run(script); err != nil || end.Stdout != "2027-01-15 02:00 CST\n2027-01-15 08:00 UTC\n2027-01-15 17:00\n2027-01-14\n2027-01-15\n2027-01-15\n" {
		t.Errorf("%+v, %v", end, err)
	}
	run.zone = nil
	if end, err := run.run("date '+%F %R %Z'"); err != nil || end.Stdout != "2027-01-15 08:00 UTC\n" {
		t.Errorf("without a zone: %+v, %v", end, err)
	}
}

// A loop that sends asks once: the script ends at the first command that waits, with what it printed before (SHL-6).
func TestShellEndsAtACommandThatWaits(t *testing.T) {
	run := &testRun{t: t, notesId: sidecar.NewId()}
	waits := errors.New("it waits for the person")
	run.answer = func([]string, *string) (*sidecar.HarnessScriptAnswer, error) { return nil, waits }
	end, err := run.run(`echo before; for i in 1 2 3 4 5 6 7 8 9 10; do ur mail send $i || true; done; echo after; echo x > /evs/notes/after.txt`)
	if !errors.Is(err, waits) || end == nil || end.Stdout != "before\n" || len(run.commands) != 1 || len(run.saved) != 0 {
		t.Errorf("%+v, %v, commands %v, saved %v", end, err, run.commands, run.saved)
	}
}

// A command of ur's that fails by a fault of ours ends its script alone, in a pipe too. The agent reads that it wasn't the
// script's, and the harness gets the place without a word of the script.
func TestShellOutlivesAPanic(t *testing.T) {
	run := &testRun{t: t, notesId: sidecar.NewId()}
	run.answer = func(words []string, _ *string) (*sidecar.HarnessScriptAnswer, error) { panic("kiln " + words[1]) }
	for _, script := range []string{`echo before; mail send; echo after`, `echo before; mail send | cat; echo after`} {
		end, err := run.run(script)
		if err != nil || end.Status != bash.StatusCrashed || end.Stdout != "before\n" || end.Stderr != "bash: "+(&bash.CrashError{}).Error()+"\n" {
			t.Errorf("%s: %+v, %v", script, end, err)
		}
		if !strings.Contains(end.Crash, "shell_test.go:") || strings.Contains(end.Crash, "kiln") {
			t.Errorf("%s: the report is %q", script, end.Crash)
		}
	}
}

// The first change in a Git repository makes it a working copy and says once what that means, and where none can be made
// nothing is changed. A long output keeps its ends.
func TestShellGitAndLongOutput(t *testing.T) {
	run := &testRun{t: t, notesId: sidecar.NewId(), git: true}
	end, err := run.run(`cat /evs/notes/a.txt; echo x >> /evs/notes/a.txt; echo y > /evs/notes/b.txt`)
	if err != nil || end.Status != 0 || end.Stdout != "wick\nlamp\n" || end.Stderr != "" || strings.Join(run.said, "|") != sidecar.ScriptUnpushedText("/evs/notes") {
		t.Errorf("%+v, %v, said %q", end, err, run.said)
	}
	if got := strings.Join(run.saved, ","); got != "a.txt=wick\nlamp\nx\n,b.txt=y\n" {
		t.Errorf("saved %q", got)
	}
	run = &testRun{t: t, notesId: sidecar.NewId(), git: true, uncopyable: "nothing was changed: no git here"}
	if end, err := run.run(`echo x >> /evs/notes/a.txt`); err != nil || end.Status == 0 || !strings.Contains(end.Stderr, run.uncopyable) || len(run.saved) != 0 {
		t.Errorf("%+v, %v, saved %v", end, err, run.saved)
	}
	end, err = run.run(`echo first; seq 1 5000; echo last; nosuchcommand`)
	if err != nil || !strings.HasPrefix(end.Stdout, "first\n1\n") || !strings.HasSuffix(end.Stdout, "5000\nlast\n") || 2200 < len(end.Stdout) || end.Status != 127 {
		t.Errorf("%d bytes, status %d, %q, %v", len(end.Stdout), end.Status, end.Stderr, err)
	}
}

// rg in a script reads pipes and files as rg does, and ur rg is the network's search.
func TestShellHasRg(t *testing.T) {
	run := &testRun{t: t, notesId: sidecar.NewId()}
	end, err := run.run(`cat /evs/notes/a.txt | rg -n 'la.p'; rg -l wick /evs/notes; ur rg wick`)
	if err != nil || end.Stdout != "2:lamp\n/evs/notes/a.txt\nok\n" || strings.Join(run.commands, ",") != "rg wick" {
		t.Errorf("%+v, %v, commands %v", end, err, run.commands)
	}
}

// Hears what a script's commands look for and move.
type testWatch struct {
	heard []string
}

func (self *testWatch) Search(search *sidecar.HarnessScriptSearch) sidecar.HarnessScriptSearchWatch {
	if search.Names {
		self.heard = append(self.heard, "names aren't heard")
		return nil
	}
	self.heard = append(self.heard, fmt.Sprintf("search %q in %q", search.Patterns, search.Places))
	return self
}
func (self *testWatch) File(name string) { self.heard = append(self.heard, name) }
func (self *testWatch) Line(number int, line []byte) {
	self.heard = append(self.heard, fmt.Sprintf("%d %s", number, line))
}
func (self *testWatch) End(found bool) {
	self.heard = append(self.heard, fmt.Sprintf("found %t", found))
}
func (self *testWatch) MayMove(_ context.Context, from string, to string) bool {
	self.heard = append(self.heard, from+" may go to "+to)
	return true
}
func (self *testWatch) Moved(from string, to string) {
	self.heard = append(self.heard, from+" to "+to)
}
func (self *testWatch) Replaced(name string, number int, line []byte, start int, end int) {
	self.heard = append(self.heard, fmt.Sprintf("%s:%d %s for %s", name, number, line[start:end], line))
}
func (self *testWatch) Unchanged(name string, commands string, _ []string) {
	self.heard = append(self.heard, fmt.Sprintf("%s unchanged by %q", name, commands))
}
func (self *testWatch) Skipped(ranCount int, count int) {
	self.heard = append(self.heard, fmt.Sprintf("%d of %d ran", ranCount, count))
}
func (self *testWatch) Failed(command string, names []string, reason string) {
	self.heard = append(self.heard, fmt.Sprintf("%s of %q failed: %s", command, names, reason))
}
func (self *testWatch) Changing(string)                    {}
func (self *testWatch) Asked(*sidecar.HarnessScriptChange) {}
func (self *testWatch) Kept(string, string)                {}
func (self *testWatch) Changes([]string)                   {}
func (self *testWatch) Empty(names []string) {
	self.heard = append(self.heard, fmt.Sprintf("%q are empty", names))
}
func (self *testWatch) Unclosed(mark string, line int, text string) {
	self.heard = append(self.heard, fmt.Sprintf("%s unclosed on line %d before %q", mark, line, text))
}

// The Harness hears a script's searches and moves by the names that the network's files have.
func TestShellIsHeard(t *testing.T) {
	watch := &testWatch{}
	run := &testRun{t: t, watch: watch}
	if _, err := run.run("cd /evs/notes; grep -r torch .; find . -name torch; mv a.txt b.txt; mv b.txt /tmp/c.txt"); err != nil {
		t.Fatal(err)
	}
	want := []string{`search ["torch"] in ["/evs/notes"]`, "/evs/notes/a.txt", "1 wick", "2 lamp", "found false", "names aren't heard", "/evs/notes/a.txt may go to /evs/notes/b.txt", "/evs/notes/a.txt to /evs/notes/b.txt"}
	if len(watch.heard) < len(want) || strings.Join(watch.heard[:len(want)], "\n") != strings.Join(want, "\n") {
		t.Errorf("heard\n%s", strings.Join(watch.heard, "\n"))
	}
}

// The Harness hears what a script replaced, and what didn't happen: a sed that fitted no line, the commands after one that
// failed and a quotation mark that is never closed.
func TestShellTellsWhatDidntHappen(t *testing.T) {
	for script, want := range map[string]string{
		"sed -i s/lamp/oar/ /evs/notes/a.txt":                       "/evs/notes/a.txt:2 lamp for lamp",
		"cd /evs/notes; sed -i s/torch/oar/ a.txt":                  `/evs/notes/a.txt unchanged by "s/torch/oar/"`,
		"echo one && mv /evs/notes/none /tmp/x && echo two":         "2 of 3 ran",
		"echo 'one\nmv /evs/notes/a.txt /evs/notes/b.txt; echo two": `' unclosed on line 1 before "one"`,
	} {
		watch := &testWatch{}
		run := &testRun{t: t, notesId: sidecar.NewId(), watch: watch}
		if _, err := run.run(script); err != nil {
			t.Errorf("%s: %v", script, err)
		}
		if got := strings.Join(watch.heard, "\n"); got != want {
			t.Errorf("%s: heard\n%s\nwant\n%s", script, got, want)
		}
	}
}

// A script of an agent replaces whole numbers in its own commands, and tells the Harness of each place that it left.
func TestShellTellsOfTheNumbersItLeft(t *testing.T) {
	watch, left := &testWatch{}, []string{}
	run := &testRun{t: t, notesId: sidecar.NewId(), text: "oar 41\noar 4\n", watch: watch, left: func(one *sidecar.HarnessLeftNumber) {
		left = append(left, fmt.Sprintf("%s:%d %q %q at %d, %q: %s", one.Name, one.Number, one.Line, one.Text, one.Start, one.Instead, one.Command))
	}}
	_, err := run.run("cd /evs/notes; sed -i 's/oar 4/net 9/' a.txt; echo \"sed -i 's/oar 4/net 9/' a.txt\" > /tmp/p; bash /tmp/p")
	if want := `/evs/notes/a.txt:1 "oar 41" "oar 4" at 0, "net 91": sed -i 's/oar [4]/net 9/'`; err != nil || strings.Join(left, "\n") != want {
		t.Errorf("left\n%s\nwant\n%s, %v", strings.Join(left, "\n"), want, err)
	}
	run.inNumbers = func(text string) { left = append(left, text) }
	left = nil
	if _, err := run.run("printf 'oar 41\\noar 4\\n' > /tmp/a; grep 'oar 4' /tmp/a"); err != nil || strings.Join(left, "\n") != "1 of the 2 lines has the number only as part of a longer one. Without them: grep -w 'oar 4' /tmp/a" {
		t.Errorf("a search: %q, %v", left, err)
	}
	if want := []string{"a.txt=oar 41\nnet 9\n", "a.txt=net 91\nnet 9\n"}; !slices.Equal(run.saved, want) {
		t.Errorf("saved %q", run.saved)
	}
}

// A command's error names the command once, whether its own words do or not.
func TestShellNamesACommandOnce(t *testing.T) {
	run := &testRun{t: t, notesId: sidecar.NewId()}
	for said, want := range map[string]string{
		"mail: it isn't ready":    "ur mail: it isn't ready\n",
		"it isn't ready":          "ur mail: it isn't ready\n",
		"ur mail: it isn't ready": "ur mail: it isn't ready\n",
		"ur mail takes a folder":  "ur mail takes a folder\n",
	} {
		run.answer = func([]string, *string) (*sidecar.HarnessScriptAnswer, error) {
			return &sidecar.HarnessScriptAnswer{Stderr: said, Status: 1}, nil
		}
		if end, err := run.run("ur mail list"); err != nil || end.Stderr != want || end.Status != 1 {
			t.Errorf("%q: %+v, %v", said, end, err)
		}
	}
}

// A folder that one call makes is there for the next one of the run, and for no other run.
func TestShellKeepsAMadeFolderForTheRun(t *testing.T) {
	run := &testRun{t: t, notesId: sidecar.NewId()}
	if end, err := run.run(`mkdir /evs/notes/garden_new`); err != nil || end.Status != 0 || end.Stderr != "" {
		t.Fatalf("mkdir: %+v, %v", end, err)
	}
	other := &testRun{t: t, notesId: run.notesId}
	if end, err := other.run(`ls /evs/notes/garden_new`); err != nil || end.Status == 0 {
		t.Errorf("another run: %+v, %v", end, err)
	}
	if end, err := run.run(`mv /evs/notes/a.txt /evs/notes/garden_new/plan.md`); err != nil || end.Status != 0 || !strings.Contains(strings.Join(run.saved, ","), "garden_new/plan.md=wick\nlamp\n") {
		t.Errorf("mv into it: %+v, %v, saved %q", end, err, run.saved)
	}
	if end, err := run.run(`mv /evs/notes/a.txt /evs/notes/shed/b.txt; sed -i 's|wick|' /evs/notes/a.txt`); err != nil || end.Status != 1 {
		t.Errorf("mv into none: %+v, %v", end, err)
	}
	if want := []string{"the folder /evs/notes/garden_new is empty: it is there for this session, and stays once a file is in it", "the folder /evs/notes/shed isn't there", "sed: the last | is missing. The form is s|old|new|"}; !slices.Equal(run.said, want) {
		t.Errorf("said %q", run.said)
	}
}
