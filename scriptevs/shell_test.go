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
	"github.com/urnetwork/sidecar/bash"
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
	// Whether a git notes is a working copy by now, and why it can't be made one, "" where it can.
	copied     bool
	uncopyable string
	// The agent's workspace, nil for none on a disk.
	workspace *sidecar.HarnessScriptWorkspace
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
	end, err := shell{}.RunScript(self.t.Context(), &sidecar.HarnessScript{
		Text: text, Files: self.files, CommandNames: []string{"mail", "find", "git", "rg", "skillhub"}, Temporary: self.last, Workspace: self.workspace,
		Now: func() time.Time { return time.UnixMilli(1800000000000) }, Timeout: 10 * time.Second, OutputByteCount: 2000,
		Command: func(ctx context.Context, words []string, stdin *string) (*sidecar.HarnessScriptAnswer, error) {
			self.commands, self.folders = append(self.commands, strings.Join(words, " ")), append(self.folders, sidecar.HarnessScriptFolder(ctx))
			if self.answer == nil {
				return &sidecar.HarnessScriptAnswer{Stdout: "ok\n"}, nil
			}
			return self.answer(words, stdin)
		},
	})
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
	if err != nil || end.Status != 0 || end.Stdout != "wick\nlamp\n" || end.Stderr != "[sidecar] "+sidecar.ScriptUnpushedText("/evs/notes")+"\n" {
		t.Errorf("%+v, %v", end, err)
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
