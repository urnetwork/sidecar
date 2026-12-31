package scriptevs

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"io"
	"path"
	"strings"
	"time"

	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/bash"
	"github.com/urnetwork/sidecar/calc"
	"github.com/urnetwork/sidecar/urbash"
)

func init() {
	sidecar.RegisterHarnessShell(shell{})
}

// The Harness's shell (sidecar's harness_shell.go): each script by itself, but for its agent's /tmp, which is the agent's
// workspace (workspace.go), or in memory where that is on no disk.
type shell struct{}

// Unix names that a command of ur has too. In a script they are Unix's, and ur's come with ur before them.
var unixNames = []string{"find", "grep", "ls", "open", "rg"}

func (shell) RunScript(ctx context.Context, script *sidecar.HarnessScript) (*sidecar.HarnessScriptEnd, error) {
	settings := bash.DefaultSettings()
	settings.RunTimeout = script.Timeout
	temporary, ok := script.Temporary.(bash.Files)
	if !ok && script.Workspace == nil {
		temporary = bash.NewMemoryFiles(settings, script.Now)
	}
	// what the agent keeps from one script to the next: the workspace stays by itself
	kept := script.Temporary
	if script.Workspace == nil {
		kept = temporary
	} else {
		files, err := openWorkspaceFiles(script.Workspace)
		if err != nil {
			return nil, err
		}
		defer files.Close()
		temporary = files
	}
	folders, ok := script.Folders.(*urbash.MadeFolders)
	if !ok {
		folders = &urbash.MadeFolders{}
	}
	stdout, stderr := &ends{most: script.OutputByteCount}, &ends{most: script.OutputByteCount}
	ctx, cancel := context.WithCancelCause(ctx)
	defer cancel(nil)
	// what a command answers with an error ends the script, wherever in it the command stands
	run := func(ctx context.Context, call *bash.Call, words []string) int {
		if len(words) == 0 {
			words = []string{"help"}
		}
		stdin, err := commandInput(call)
		if err != nil {
			return call.Fail("%s", err)
		}
		answer, err := script.Command(sidecar.WithHarnessScriptFolder(ctx, call.Dir), words, stdin)
		if err != nil {
			cancel(err)
			return 1
		}
		_, _ = io.WriteString(call.Stdout, answer.Stdout)
		if answer.Stderr != "" {
			said := strings.TrimSuffix(answer.Stderr, "\n")
			if name := "ur " + words[0]; !strings.HasPrefix(said, name+": ") && !strings.HasPrefix(said, name+" ") {
				// an error that has the command's name already
				said = name + ": " + strings.TrimPrefix(said, words[0]+": ")
			}
			fmt.Fprintln(call.Stderr, said)
		}
		return answer.Status
	}
	commands := map[string]bash.Command{"ur": func(ctx context.Context, call *bash.Call) int { return run(ctx, call, call.Args) }}
	for _, name := range script.CommandNames {
		if !contains(unixNames, name) {
			commands[name] = func(ctx context.Context, call *bash.Call) int {
				return run(ctx, call, append([]string{name}, call.Args...))
			}
		}
	}
	var watch bash.Watch
	if script.Watch != nil {
		watch = scriptWatch{watch: script.Watch, say: script.Say}
	}
	var interfaces func(ctx context.Context) ([]*bash.Interface, error)
	if script.Tunnel != nil {
		interfaces = func(ctx context.Context) ([]*bash.Interface, error) {
			view, err := script.Tunnel(ctx)
			if err != nil {
				return nil, err
			}
			return Interfaces(view, nil), nil
		}
	}
	say := func(text string) {
		if script.Say != nil {
			script.Say(text)
		}
	}
	ownZone := func() (*time.Location, string) { return time.UTC, "" }
	if script.Zone != nil {
		ownZone = func() (*time.Location, string) { return script.Zone.Location, script.Zone.Text() }
	}
	var opened func(place *urbash.Place, isOpen bool)
	if script.Opened != nil {
		opened = func(place *urbash.Place, isOpen bool) {
			if repoId, err := sidecar.ParseId(place.Repo.Id); err == nil {
				script.Opened(sidecar.EvsPlace{RepoId: repoId, Ref: place.Ref, Path: place.Path}, isOpen)
			}
		}
	}
	status, err := urbash.Run(ctx, &urbash.Args{
		Watch: watch, Say: script.Say, Opened: opened, ReadsFirst: say, Left: LeftNumbers(script.Left), InNumbers: InNumbers(script.InNumbers), Folders: folders,
		Printed: printedTables(script.Table),
		Evs: &Evs{
			Call: script.Files,
			Copy: func(ctx context.Context, repoId sidecar.Id) error {
				reply := &sidecar.ScriptCopyReply{}
				if err := script.Files(ctx, sidecar.DaemonMethodScriptCopy, &sidecar.ScriptCopyParams{RepoId: repoId, Git: true}, reply); err != nil {
					return err
				}
				return ErrorOf(reply.Refusal)
			},
			Say: say,
			Ask: func(_ context.Context, count int) error {
				return fmt.Errorf("this would replace or remove %d files, which is more than a script does without its person. Ask them first, or do it in smaller steps", count)
			},
		},
		Temporary: temporary, Commands: commands, Interfaces: interfaces, HasUndo: true, HasHeader: sidecar.ToolTableHasHeader, Now: script.Now, OwnZone: ownZone, BashSettings: settings, Stdout: stdout, Stderr: stderr,
	}, script.Text)
	end := &sidecar.HarnessScriptEnd{Temporary: kept, Folders: folders, TimedOut: errors.Is(err, bash.ErrTimeout)}
	if crash := (*bash.CrashError)(nil); errors.As(err, &crash) {
		end.Crash = crash.Report
	}
	end.Status = status
	if cause := context.Cause(ctx); cause != nil {
		err = cause
	} else if err != nil {
		// a limit is the script's own business, and said to it
		fmt.Fprintf(stderr, "bash: %s\n", err)
		err = nil
	}
	end.Stdout, end.Stderr = stdout.String(), stderr.String()
	return end, err
}

// Tells left of the places that the replacements of a script left, nil for nobody, which has the real commands.
func LeftNumbers(left func(left *sidecar.HarnessLeftNumber)) func(place *bash.LeftNumber) {
	if left == nil {
		return nil
	}
	return func(place *bash.LeftNumber) {
		left(&sidecar.HarnessLeftNumber{Name: place.Name, Number: place.Number, Line: string(place.Line), Text: string(place.Line[place.Start:place.End]), Start: place.Start,
			Instead: string(place.Instead), Command: place.Command})
	}
}

// Tells hear of the tables that ur calc wrote, nil for nobody.
func printedTables(hear func(table *sidecar.HarnessScriptTable)) func(table *calc.Printed) {
	if hear == nil {
		return nil
	}
	return func(table *calc.Printed) {
		hear(&sidecar.HarnessScriptTable{Words: table.Words, Files: table.Files, IsPiped: table.IsPiped, Text: table.Text})
	}
}

// Tells say of the searches of a script that found a number also inside longer ones, nil for nobody.
func InNumbers(say func(text string)) func(lines *bash.NumberLines) {
	if say == nil {
		return nil
	}
	return func(lines *bash.NumberLines) {
		if text := sidecar.HarnessNumberLinesText(lines.Count, lines.LineCount, lines.Command); text != "" {
			say(text)
		}
	}
}

// Has the changes of what an agent wrote looked at before they are saved, and say told what is odd in them
// (harness_odd_change.go). script answers the text that runs.
func (self *Evs) LookForOdd(script func() string, say func(text string)) {
	repoOf := func(ctx context.Context, repoId sidecar.Id) *urbash.Repo {
		repos, _ := self.Repos(ctx)
		for _, repo := range repos {
			if repo.Id == repoId.String() {
				return repo
			}
		}
		return &urbash.Repo{Id: repoId.String()}
	}
	odd := sidecar.ScriptOddLook{
		Name: func(ctx context.Context, repoId sidecar.Id, change *sidecar.ScriptChange) string {
			return path.Join("/evs", cmp.Or(strings.ReplaceAll(repoOf(ctx, repoId).Name, "/", "-"), repoId.String()), change.Path)
		},
		Read: func(ctx context.Context, repoId sidecar.Id, change *sidecar.ScriptChange) (string, bool) {
			before := &strings.Builder{}
			version, err := self.Read(ctx, &urbash.Place{Repo: repoOf(ctx, repoId), Path: change.Path}, before)
			return before.String(), err == nil && version.Number == change.BaseVersion
		},
	}
	self.Look = func(ctx context.Context, params *sidecar.ScriptSaveParams) *sidecar.ScriptRefusal {
		look := odd
		look.Script = script()
		refusal, text := look.Of(ctx, params)
		if text != "" {
			say(text)
		}
		return refusal
	}
}

// Tells the Harness what a script's commands look for and move.
type scriptWatch struct {
	watch sidecar.HarnessScriptWatch
	say   func(text string)
}

func (self scriptWatch) Hint(text string) {
	if self.say != nil {
		self.say(text)
	}
}

func (self scriptWatch) Search(search *bash.Search) bash.SearchWatch {
	heard := self.watch.Search(&sidecar.HarnessScriptSearch{Patterns: search.Patterns, Fixed: search.Fixed, Names: search.Names, PlainBars: search.PlainBars, Places: search.Places})
	if heard == nil {
		return nil
	}
	return heard
}

func (self scriptWatch) MayMove(ctx context.Context, from string, to string) bool {
	return self.watch.MayMove(ctx, from, to)
}

func (self scriptWatch) Moved(from string, to string) { self.watch.Moved(from, to) }

func (self scriptWatch) Replaced(name string, number int, line []byte, start int, end int) {
	self.watch.Replaced(name, number, line, start, end)
}

func (self scriptWatch) Unchanged(name string, commands string, patterns []string) {
	self.watch.Unchanged(name, commands, patterns)
}

func (self scriptWatch) Skipped(ranCount int, count int) { self.watch.Skipped(ranCount, count) }

func (self scriptWatch) Unclosed(mark string, line int, text string) {
	self.watch.Unclosed(mark, line, text)
}

func (self scriptWatch) Failed(command string, names []string, reason string) {
	self.watch.Failed(command, names, reason)
}

func (self scriptWatch) Changing(command string) { self.watch.Changing(command) }

func (self scriptWatch) Asked(change *bash.Change) {
	heard := &sidecar.HarnessScriptChange{Kind: string(change.Kind), Name: change.Name, To: change.To, Mode: change.Mode, Err: change.Err}
	if change.Stood != nil {
		heard.IsFolder, heard.OldMode = change.Stood.IsDir(), change.Stood.Mode()
	}
	self.watch.Asked(heard)
}

func (self scriptWatch) Kept(name string, reason string) { self.watch.Kept(name, reason) }

func (self scriptWatch) Changes(commands []string) { self.watch.Changes(commands) }

func (self scriptWatch) Empty(names []string) { self.watch.Empty(names) }

func contains(names []string, name string) bool {
	for _, one := range names {
		if one == name {
			return true
		}
	}
	return false
}

// What a pipe or a redirection gives a command, nil for nothing: a script here has no standard input of its own, and one that
// is empty is as good as none.
func commandInput(call *bash.Call) (*string, error) {
	content, err := io.ReadAll(io.LimitReader(call.Stdin, commandInputByteCount+1))
	if err != nil {
		return nil, err
	}
	if commandInputByteCount < len(content) {
		return nil, errors.New("too much on standard input")
	}
	if len(content) == 0 {
		return nil, nil
	}
	text := string(content)
	return &text, nil
}

// More than any tool's argument takes.
const commandInputByteCount = 4 * 1024 * 1024

// Keeps the first and the last half of what is written to it.
type ends struct {
	most    int
	first   []byte
	last    []byte
	skipped int
}

func (self *ends) Write(data []byte) (int, error) {
	count := len(data)
	if room := self.most/2 - len(self.first); 0 < room {
		taken := min(room, len(data))
		self.first, data = append(self.first, data[:taken]...), data[taken:]
	}
	self.last = append(self.last, data...)
	if past := len(self.last) - self.most/2; 0 < past {
		self.last, self.skipped = append([]byte{}, self.last[past:]...), self.skipped+past
	}
	return count, nil
}

func (self *ends) String() string {
	if self.skipped == 0 {
		return strings.ToValidUTF8(string(self.first)+string(self.last), "�")
	}
	return strings.ToValidUTF8(fmt.Sprintf("%s\n[%d bytes left out]\n%s", self.first, self.skipped, self.last), "�")
}
