package urbash

import (
	"context"
	"errors"
	"os"
	"slices"
	"testing"
	"time"
)

// A script moved a file that it was still writing to, and what it wrote from then on was nowhere: no command failed and
// nothing was said. On a disk it goes on in the file under its new name.
func TestWhatIsWrittenToAFileGoesAlongWithIt(t *testing.T) {
	const removed, replaced = " was removed while the script still wrote to it: what it wrote after that is lost\n", " was replaced by another file while the script still wrote to it: what it wrote after that is lost\n"
	for _, one := range []struct {
		script string
		stdout string
		files  map[string]string
		// A write that no disk keeps, since its file is gone, is told.
		stderr string
	}{
		{script: "{ echo 1; mv log old; echo 2; } > log; cat old; ls", stdout: "1\n2\n2026\nold\ntodo.md\n", files: map[string]string{"old": "1\n2\n", "log": "(none)"}},
		{script: "{ echo 1; mv todo.md old; echo 2; } >> todo.md; cat old", stdout: "oil the lamps\nfix the gate\n1\n2\n", files: map[string]string{"old": "oil the lamps\nfix the gate\n1\n2\n", "todo.md": "(none)"}},
		{script: "{ echo 1; mv 2026 old; echo 2; } >> 2026/may.md; cat old/*.md", stdout: "Plum Ltd again\nPlum Ltd\n1\n2\n", files: map[string]string{"old/may.md": "Plum Ltd\n1\n2\n", "2026/may.md": "(none)"}},
		{script: "{ echo 1; mv log a; mv a b; echo 2; } > log; cat b", stdout: "1\n2\n", files: map[string]string{"b": "1\n2\n", "a": "(none)", "log": "(none)"}},
		// over another file, and another one under the old name
		{script: "{ echo 1; mv log todo.md; echo 2; } > log; cat todo.md", stdout: "1\n2\n", files: map[string]string{"todo.md": "1\n2\n", "log": "(none)"}},
		{script: "{ echo 1; mv log old; echo new > log; echo 2; } > log; cat old log", stdout: "1\n2\nnew\n", files: map[string]string{"old": "1\n2\n", "log": "new\n"}},
		// another took its place, and it was removed
		{script: "{ echo 1; mv todo.md log; echo 2; } > log; cat log", stdout: "oil the lamps\nfix the gate\n", files: map[string]string{"log": "oil the lamps\nfix the gate\n", "todo.md": "(none)"}, stderr: "bash: /evs/notes/log" + replaced},
		{script: "{ echo 1; mv todo.md log; } > log; cat log", stdout: "oil the lamps\nfix the gate\n", files: map[string]string{"log": "oil the lamps\nfix the gate\n"}},
		{script: "{ echo 1; rm log; echo 2; echo 3; } > log; ls", stdout: "2026\ntodo.md\n", files: map[string]string{"log": "(none)"}, stderr: "bash: /evs/notes/log" + removed},
		{script: "{ echo 1; rm todo.md; echo 2; } >> todo.md; ls", stdout: "2026\n", files: map[string]string{"todo.md": "(none)"}, stderr: "bash: /evs/notes/todo.md" + removed},
		{script: "{ echo 1; rm log; } > log; ls", stdout: "2026\ntodo.md\n", files: map[string]string{"log": "(none)"}},
		{script: "{ echo 1; rm log; echo new > log; echo 2; } > log; cat log", stdout: "new\n", files: map[string]string{"log": "new\n"}, stderr: "bash: /evs/notes/log" + removed},
		{script: "{ echo 1; mv log old; rm old; echo 2; } > log; ls", stdout: "2026\ntodo.md\n", files: map[string]string{"old": "(none)", "log": "(none)"}, stderr: "bash: /evs/notes/log" + removed},
		{script: "buffer; { echo 1; rm log; echo 2; } > log; sync; ls", stdout: "2026\ntodo.md\n", files: map[string]string{"log": "(none)"}, stderr: "bash: /evs/notes/log" + removed},
		{script: "buffer; { echo 1; mv log old; echo 2; } > log; echo 3 >> old; sync; cat old", stdout: "1\n2\n3\n", files: map[string]string{"old": "1\n2\n3\n", "log": "(none)"}},
		{script: "buffer; echo 1 > log; mv log old; echo 2 >> old; mv old log; sync; cat log", stdout: "1\n2\n", files: map[string]string{"old": "(none)", "log": "1\n2\n"}},
	} {
		evs := newFakeEvs()
		got := runOver(t, evs, one.script)
		if got.err != nil || got.stdout != one.stdout || got.stderr != one.stderr || got.status != 0 {
			t.Errorf("%s\n got %q\nwant %q\nsaid %q\nwant %q\nstatus %d, %v", one.script, got.stdout, one.stdout, got.stderr, one.stderr, got.status, got.err)
		}
		for name, want := range one.files {
			if text := evs.text(notesId, name); text != want {
				t.Errorf("%s\nleft %s as %q, want %q", one.script, name, text, want)
			}
		}
	}
}

// A line that a command added to a file, just as another one's move to that name was being saved, took the place of all that
// was moved there. The line is added at that very moment here, and saved after the move and before it.
func TestALineAddedWhileAMoveIsSavedKeepsWhatWasMoved(t *testing.T) {
	for _, isBuffered := range []bool{false, true} {
		for _, isSavedFirst := range []bool{false, true} {
			log := newBufferedLog(t)
			log.evs.put(notesId, "new", "moved\n")
			if !isBuffered {
				log.files.Drop()
			}
			var line *writtenFile
			if isSavedFirst {
				log.evs.onConfirm = func() { log.end(log.begin(log.files, "1\n")) }
			} else {
				log.evs.onSave = func() { line = log.begin(log.files, "1\n") }
			}
			errs := []error{log.files.Rename(t.Context(), "/notes/new", "/notes/log")}
			if isBuffered {
				errs = append(errs, log.files.Sync(t.Context()))
			}
			if line != nil {
				errs = append(errs, line.Close())
			}
			if slices.ContainsFunc(errs, func(err error) bool { return err != nil }) {
				t.Errorf("buffered %t, saved first %t: %v", isBuffered, isSavedFirst, errs)
			}
			if got, old := log.evs.text(notesId, "log"), log.evs.text(notesId, "new"); got != "moved\n1\n" || old != "(none)" {
				t.Errorf("buffered %t, saved first %t: the file holds %q, and the old name %q", isBuffered, isSavedFirst, got, old)
			}
			if count := len(log.files.openFiles); count != 0 {
				t.Errorf("buffered %t, saved first %t: %d files are still open", isBuffered, isSavedFirst, count)
			}
		}
	}
	// a move that fails leaves whoever writes where they are
	log := newBufferedLog(t)
	log.files.Drop()
	first := log.begin(log.files, "1\n")
	if err := log.files.Rename(t.Context(), "/notes/log", "/notes/2026"); err == nil {
		t.Error("a file took the place of a folder")
	}
	log.end(first)
	if got := log.evs.text(notesId, "log"); got != "0\n1\n" {
		t.Errorf("after a move that failed the file holds %q", got)
	}
}

// A network that refuses saves: what the next saves meet, one each, nil to save. The questions to the person have theirs.
type refusingEvs struct {
	*fakeEvs
	saves    []func() error
	confirms []func() error
}

// Takes the next of them out, nil for none.
func (self *refusingEvs) next(steps *[]func() error) func() error {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	if len(*steps) == 0 {
		return nil
	}
	step := (*steps)[0]
	*steps = (*steps)[1:]
	return step
}

func (self *refusingEvs) Save(ctx context.Context, repo *Repo, changes []*Change) ([]*Version, error) {
	if step := self.next(&self.saves); step != nil {
		if err := step(); err != nil {
			return nil, err
		}
	}
	return self.fakeEvs.Save(ctx, repo, changes)
}

func (self *refusingEvs) Confirm(ctx context.Context, count int) error {
	if step := self.next(&self.confirms); step != nil {
		if err := step(); err != nil {
			return err
		}
	}
	return self.fakeEvs.Confirm(ctx, count)
}

var errNoNetwork = errors.New("the network can't be reached")

func refuse() error { return errNoNetwork }

// A move that failed had taken the open file along: what a command wrote after that came to stand under the new name, with
// only its old text under the old one, and nobody said so. On a disk a move that fails leaves everybody where they are. The
// first save of each script is refused here.
func TestAMoveThatFailedLeavesWhoWritesWhereTheyAre(t *testing.T) {
	const todo, unsaved = "oil the lamps\nfix the gate\n", ": the network can't be reached"
	for _, one := range []struct {
		script string
		stdout string
		stderr string
		files  map[string]string
	}{
		{script: "{ echo 1; mv log old; echo 2; } > log; cat log; ls",
			stdout: "1\n2\n2026\nlog\ntodo.md\n", stderr: "mv: /evs/notes/old" + unsaved + "\n", files: map[string]string{"log": "1\n2\n", "old": "(none)"}},
		{script: "{ echo 1; mv todo.md old; echo 2; } >> todo.md; cat todo.md",
			stdout: todo + "1\n2\n", stderr: "mv: /evs/notes" + unsaved + " (none of its 2 changes)\n", files: map[string]string{"todo.md": todo + "1\n2\n", "old": "(none)"}},
		// two commands write to it, and the second move goes through
		{script: "{ { echo 1; mv log old; echo 2; } >> log; echo 3; mv log old; echo 4; } >> log; cat old",
			stdout: "1\n2\n3\n4\n", stderr: "mv: /evs/notes/old" + unsaved + "\n", files: map[string]string{"old": "1\n2\n3\n4\n", "log": "(none)"}},
		// over a file that is open too
		{script: "{ { echo 1; mv log todo.md; echo 2; } > log; echo 3; } >> todo.md; cat log todo.md",
			stdout: "1\n2\n" + todo + "3\n", stderr: "mv: /evs/notes/todo.md" + unsaved + "\n", files: map[string]string{"log": "1\n2\n", "todo.md": todo + "3\n"}},
		// a folder, which isn't there under its new name either
		{script: "{ echo 1; mv 2026 old; echo 2; } >> 2026/may.md; ls; ls 2026",
			stdout: "2026\ntodo.md\njune.md\nmay.md\n", stderr: "mv: /evs/notes" + unsaved + " (none of its 5 changes)\n", files: map[string]string{"2026/may.md": "Plum Ltd\n1\n2\n", "old/may.md": "(none)", "old/june.md": "(none)"}},
		// a removal
		{script: "{ echo 1; rm todo.md; echo 2; } >> todo.md; cat todo.md",
			stdout: todo + "1\n2\n", stderr: "rm: /evs/notes/todo.md" + unsaved + "\n", files: map[string]string{"todo.md": todo + "1\n2\n"}},
		// in a buffer, whose sync fails
		{script: "buffer; { echo 1; mv log old; echo 2; sync; echo 3; } > log; cat log; ls",
			stdout: "1\n2\n3\n2026\nlog\ntodo.md\n", stderr: "sync: /evs/notes/old" + unsaved + "\n", files: map[string]string{"log": "1\n2\n3\n", "old": "(none)"}},
		{script: "buffer; { echo 1; mv todo.md a; mv a b; sync; } >> todo.md; cat todo.md; ls",
			stdout: todo + "1\n2026\ntodo.md\n", stderr: "sync: /evs/notes" + unsaved + " (none of its 2 changes)\n", files: map[string]string{"todo.md": todo + "1\n", "a": "(none)", "b": "(none)"}},
		{script: "buffer; { echo 1; mv 2026 old; sync; echo 2; } >> 2026/may.md; ls; cat 2026/may.md",
			stdout: "2026\ntodo.md\nPlum Ltd\n1\n2\n", stderr: "sync: /evs/notes" + unsaved + " (none of its 5 changes)\n", files: map[string]string{"2026/may.md": "Plum Ltd\n1\n2\n", "old/may.md": "(none)"}},
		{script: "buffer; { echo 1; rm todo.md; echo 2; sync; echo 3; } >> todo.md; cat todo.md",
			stdout: todo + "1\n2\n3\n", stderr: "sync: /evs/notes/todo.md" + unsaved + "\n", files: map[string]string{"todo.md": todo + "1\n2\n3\n"}},
		// what a buffer held is refused as a whole, and no part of it is saved later
		{script: "buffer; { echo 1; mv log old; } > log; echo 2 >> todo.md; sync; cat todo.md; ls",
			stdout: todo + "2026\ntodo.md\n", stderr: "sync: /evs/notes" + unsaved + " (none of its 2 changes)\n", files: map[string]string{"log": "(none)", "old": "(none)", "todo.md": todo}},
	} {
		evs := &refusingEvs{fakeEvs: newFakeEvs(), saves: []func() error{refuse}}
		got := runOver(t, evs, one.script)
		if got.err != nil || got.stdout != one.stdout || got.status != 0 {
			t.Errorf("%s\n got %q\nwant %q\nstatus %d, %v", one.script, got.stdout, one.stdout, got.status, got.err)
		}
		if got.stderr != one.stderr {
			t.Errorf("%s\nsaid %q\nwant %q", one.script, got.stderr, one.stderr)
		}
		for name, want := range one.files {
			if text := evs.text(notesId, name); text != want {
				t.Errorf("%s\nleft %s as %q, want %q", one.script, name, text, want)
			}
		}
	}
}

// A file notes/log with one line, on a network that refuses. Every save that takes a file's place or name asks the person,
// which is the moment before it.
type refusedMove struct {
	t     *testing.T
	ctx   context.Context
	evs   *refusingEvs
	files *EvsFiles
	// Ends the script, as it is ended once the person has said no. Nil to go on.
	stop func()
}

func newRefusedMove(t *testing.T) *refusedMove {
	settings := DefaultSettings()
	settings.ReplaceCount = 0
	made := &refusedMove{t: t, ctx: t.Context(), evs: &refusingEvs{fakeEvs: newFakeEvs()}}
	made.evs.put(notesId, "log", "0\n")
	made.files = NewEvsFiles(made.evs, settings, time.Now, func(context.Context, error) {
		if made.stop != nil {
			made.stop()
		}
	})
	return made
}

func (self *refusedMove) move(from string, to string) error {
	return self.files.Rename(self.ctx, "/notes/"+from, "/notes/"+to)
}

// Opens the file as >> does.
func (self *refusedMove) begin() *writtenFile {
	self.t.Helper()
	file, err := self.files.Open(self.ctx, "/notes/log", os.O_WRONLY|os.O_APPEND)
	if err != nil {
		self.t.Fatal(err)
	}
	return file.(*writtenFile)
}

func (self *refusedMove) write(file *writtenFile, line string) {
	self.t.Helper()
	if _, err := file.Write([]byte(line)); err != nil {
		self.t.Error(err)
	}
}

// Closes the file in two steps: what is to be saved is seen now, and handed over once the answer is called.
func (self *refusedMove) end(file *writtenFile) (handOver func()) {
	repo, change := file.opened.place.Repo, file.opened.change()
	return func() {
		self.t.Helper()
		if err := self.files.change(self.ctx, repo, nil, change); err != nil {
			self.t.Error(err)
		}
	}
}

// Somebody else made the file that a move was to make, the network is gone, or the person says no: whatever refuses the
// save, the writer stands where they stood. And the text of a command that closed the file while the move was on its way is
// saved under the old name. Each order is made here step by step.
func TestAMoveThatIsRefusedOnItsWayLosesNothing(t *testing.T) {
	for _, one := range []struct {
		name  string
		play  func(made *refusedMove) error
		files map[string]string
	}{
		{name: "somebody else made the new name", files: map[string]string{"log": "0\n1\n2\n", "old": "theirs\n"}, play: func(made *refusedMove) error {
			made.evs.saves = []func() error{func() error {
				made.evs.put(notesId, "old", "theirs\n")
				return nil
			}}
			line := made.begin()
			made.write(line, "1\n")
			err := made.move("log", "old")
			made.write(line, "2\n")
			made.end(line)()
			return err
		}},
		{name: "the person says no", files: map[string]string{"log": "0\n1\n2\n", "old": "(none)"}, play: func(made *refusedMove) error {
			made.evs.confirms = []func() error{refuse}
			line := made.begin()
			made.write(line, "1\n")
			err := made.move("log", "old")
			made.write(line, "2\n")
			made.end(line)()
			return err
		}},
		{name: "written to while the save is on its way", files: map[string]string{"log": "0\n1\n2\n", "old": "(none)"}, play: func(made *refusedMove) error {
			line := made.begin()
			made.write(line, "1\n")
			made.evs.saves = []func() error{func() error {
				made.write(line, "2\n")
				return errNoNetwork
			}}
			err := made.move("log", "old")
			made.end(line)()
			return err
		}},
		{name: "closed before the move, and handed over while it is on its way", files: map[string]string{"log": "0\n1\n", "old": "(none)"}, play: func(made *refusedMove) error {
			line := made.begin()
			made.write(line, "1\n")
			handOver := made.end(line)
			made.evs.confirms = []func() error{func() error {
				handOver()
				return nil
			}}
			made.evs.saves = []func() error{refuse}
			return made.move("log", "old")
		}},
		{name: "closed while the move is on its way, and handed over after it", files: map[string]string{"log": "0\n1\n", "old": "(none)"}, play: func(made *refusedMove) error {
			line := made.begin()
			made.write(line, "1\n")
			var handOver func()
			made.evs.saves = []func() error{func() error {
				handOver = made.end(line)
				return errNoNetwork
			}}
			err := made.move("log", "old")
			handOver()
			return err
		}},
		{name: "closed while its removal is on its way", files: map[string]string{"log": "0\n1\n"}, play: func(made *refusedMove) error {
			line := made.begin()
			made.write(line, "1\n")
			made.evs.saves = []func() error{func() error {
				if err := line.Close(); err != nil {
					t.Error(err)
				}
				return errNoNetwork
			}}
			return made.files.Remove(t.Context(), "/notes/log")
		}},
		// the first move is saved after the second one has begun, and then the person says no to that and the script ends
		{name: "moved on by a second command", files: map[string]string{"log": "(none)", "old": "0\n", "third": "3\n"}, play: func(made *refusedMove) error {
			made.evs.put(notesId, "third", "3\n")
			made.ctx, made.stop = context.WithCancel(made.ctx)
			isAsked, isFirstSaved, second := make(chan struct{}), make(chan struct{}), make(chan error, 1)
			made.evs.confirms = []func() error{func() error {
				go func() { second <- made.move("old", "third") }()
				<-isAsked
				return nil
			}, func() error {
				close(isAsked)
				<-isFirstSaved
				return errNoNetwork
			}}
			if err := made.move("log", "old"); err != nil {
				t.Error(err)
			}
			close(isFirstSaved)
			return <-second
		}},
	} {
		made := newRefusedMove(t)
		if err := one.play(made); !errors.Is(err, errNoNetwork) && !errors.Is(err, ErrChanged) {
			t.Errorf("%s: the move answered %v", one.name, err)
		}
		for name, want := range one.files {
			if got := made.evs.text(notesId, name); got != want {
				t.Errorf("%s: %s holds %q, want %q", one.name, name, got, want)
			}
		}
		if texts := made.files.takeLostTexts(); len(texts) != 0 {
			t.Errorf("%s: said %q", one.name, texts)
		}
		if count := len(made.files.openFiles); count != 0 {
			t.Errorf("%s: %d files are still open", one.name, count)
		}
	}
}
