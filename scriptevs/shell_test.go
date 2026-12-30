package scriptevs

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/timezone"
)

// A run whose network has the repository notes, one file in it, and the commands that a test gives.
type testRun struct {
	t        *testing.T
	notesId  sidecar.Id
	saved    []string
	commands []string
	// The folder that each of them ran from.
	folders []string
	answer  func(words []string, stdin *string) (*sidecar.HarnessScriptAnswer, error)
	git     bool
	last    any
	watch   *testWatch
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
	const text = "wick\nlamp\n"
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
		if self.git {
			return give(&sidecar.ScriptSaveReply{Refusal: &sidecar.ScriptRefusal{Kind: sidecar.ScriptUncopied}})
		}
		reply := &sidecar.ScriptSaveReply{}
		for _, change := range params.(*sidecar.ScriptSaveParams).Changes {
			self.saved = append(self.saved, change.Path+"="+string(change.Content))
			reply.Versions = append(reply.Versions, &sidecar.ScriptVersion{Version: 4, PushId: self.notesId, ByteCount: int64(len(change.Content))})
		}
		return give(reply)
	}
	return fmt.Errorf("no method %s", method)
}

func (self *testRun) run(text string) (*sidecar.HarnessScriptEnd, error) {
	self.t.Helper()
	script := &sidecar.HarnessScript{
		Text: text, Files: self.files, CommandNames: []string{"mail", "find", "git", "rg", "skillhub"}, Temporary: self.last, Workspace: self.workspace, Zone: self.zone,
		Now: func() time.Time { return time.UnixMilli(1800000000000) }, Timeout: 10 * time.Second, OutputByteCount: 2000,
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
	end, err := shell{}.RunScript(self.t.Context(), script)
	if end != nil {
		self.last = end.Temporary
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

// A Git repository is read, and a change there says where to make it. A long output keeps its ends.
func TestShellGitAndLongOutput(t *testing.T) {
	run := &testRun{t: t, notesId: sidecar.NewId(), git: true}
	end, err := run.run(`cat /evs/notes/a.txt; echo x >> /evs/notes/a.txt`)
	if err != nil || end.Status == 0 || end.Stdout != "wick\nlamp\n" || !strings.Contains(end.Stderr, "change it in your workspace") {
		t.Errorf("%+v, %v", end, err)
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
func (self *testWatch) Moved(from string, to string) {
	self.heard = append(self.heard, from+" to "+to)
}
func (self *testWatch) Replaced(name string, number int, line []byte, start int, end int) {
	self.heard = append(self.heard, fmt.Sprintf("%s:%d %s for %s", name, number, line[start:end], line))
}
func (self *testWatch) Unchanged(name string, commands string) {
	self.heard = append(self.heard, fmt.Sprintf("%s unchanged by %q", name, commands))
}
func (self *testWatch) Skipped(ranCount int, count int) {
	self.heard = append(self.heard, fmt.Sprintf("%d of %d ran", ranCount, count))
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
	want := []string{`search ["torch"] in ["/evs/notes"]`, "/evs/notes/a.txt", "1 wick", "2 lamp", "found false", "names aren't heard", "/evs/notes/a.txt to /evs/notes/b.txt"}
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
