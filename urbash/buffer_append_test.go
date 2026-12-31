package urbash

import (
	"context"
	"errors"
	"os"
	"testing"
	"time"
)

// A network where something happens just as sync asks the person, before it saves anything, and as its save is on the way.
// Each happens once.
type busyEvs struct {
	*fakeEvs
	onConfirm func()
	onSave    func()
}

func (self *busyEvs) Confirm(ctx context.Context, count int) error {
	if on := self.onConfirm; on != nil {
		self.onConfirm = nil
		on()
	}
	return self.fakeEvs.Confirm(ctx, count)
}

func (self *busyEvs) Save(ctx context.Context, repo *Repo, changes []*Change) ([]*Version, error) {
	if on := self.onSave; on != nil {
		self.onSave = nil
		on()
	}
	return self.fakeEvs.Save(ctx, repo, changes)
}

// A buffer with one file, notes/log, that was there with a line of its own.
type bufferedLog struct {
	t     *testing.T
	evs   *busyEvs
	files *EvsFiles
}

func newBufferedLog(t *testing.T) *bufferedLog {
	t.Helper()
	settings := DefaultSettings()
	// so that every sync asks, which is the moment before its save
	settings.ReplaceCount = 0
	made := &bufferedLog{t: t, evs: &busyEvs{fakeEvs: newFakeEvs()}}
	made.evs.put(notesId, "log", "0\n")
	made.files = NewEvsFiles(made.evs, settings, time.Now, func(_ context.Context, err error) { t.Errorf("the script was stopped: %v", err) })
	if err := made.files.Buffer(); err != nil {
		t.Fatal(err)
	}
	return made
}

// Opens the file as >> does, and writes a line.
func (self *bufferedLog) begin(files *EvsFiles, line string) *writtenFile {
	self.t.Helper()
	file, err := files.Open(self.t.Context(), "/notes/log", os.O_WRONLY|os.O_CREATE|os.O_APPEND)
	if err != nil {
		self.t.Fatal(err)
	}
	if _, err := file.Write([]byte(line)); err != nil {
		self.t.Fatal(err)
	}
	return file.(*writtenFile)
}

func (self *bufferedLog) end(file *writtenFile) {
	self.t.Helper()
	if err := file.Close(); err != nil {
		self.t.Error(err)
	}
}

// What a command has seen of the file as it closes it, and has yet to hand to the buffer.
func (self *bufferedLog) seen(file *writtenFile) *Change {
	opened := file.opened
	return &Change{Path: opened.place.Path, Content: []byte(string(opened.content)), Base: opened.base, saveCount: opened.saveCount, opened: opened}
}

// Two commands of a script added a line to one file at the same time, between buffer and sync, and one of the lines was
// gone: what the first of them had seen of the file came into the buffer after the second one's, and the next command went
// on from there. And a line that was added while sync was saving went over all that sync had saved. Each order is made here
// step by step.
func TestALineAddedBesideAnotherStaysInABuffer(t *testing.T) {
	sync := func(log *bufferedLog) {
		if err := log.files.Sync(t.Context()); err != nil {
			t.Error(err)
		}
	}
	for _, one := range []struct {
		name string
		run  func(log *bufferedLog)
		want string
	}{
		{name: "the first one's comes in last", want: "0\n1\n2\n3\n", run: func(log *bufferedLog) {
			first := log.begin(log.files, "1\n")
			late := log.seen(first)
			log.end(log.begin(log.files, "2\n"))
			if err := log.files.change(t.Context(), first.opened.place.Repo, nil, late); err != nil {
				t.Error(err)
			}
			log.end(log.begin(log.files, "3\n"))
			sync(log)
		}},
		{name: "a command's own come in as it ends", want: "0\n1\n2\n3\n", run: func(log *bufferedLog) {
			command := &EvsFiles{evsState: log.files.evsState, command: newPending()}
			log.end(log.begin(command, "1\n"))
			log.end(log.begin(log.files, "2\n"))
			if err := command.settle(t.Context(), command.command); err != nil {
				t.Error(err)
			}
			log.end(log.begin(log.files, "3\n"))
			sync(log)
		}},
		{name: "it was removed before the first one's came in", want: "(none)", run: func(log *bufferedLog) {
			first := log.begin(log.files, "1\n")
			late := log.seen(first)
			if err := log.files.Remove(t.Context(), "/notes/log"); err != nil {
				t.Error(err)
			}
			if err := log.files.change(t.Context(), first.opened.place.Repo, nil, late); err != nil {
				t.Error(err)
			}
			sync(log)
		}},
		{name: "opened while sync saves, and closed after it", want: "0\n1\n2\n", run: func(log *bufferedLog) {
			log.end(log.begin(log.files, "1\n"))
			var second *writtenFile
			log.evs.onSave = func() { second = log.begin(log.files, "2\n") }
			sync(log)
			log.end(second)
		}},
		{name: "added and saved while sync asks", want: "0\n1\n2\n", run: func(log *bufferedLog) {
			log.end(log.begin(log.files, "1\n"))
			log.evs.onConfirm = func() { log.end(log.begin(log.files, "2\n")) }
			sync(log)
		}},
		{name: "after a buffer that was dropped", want: "0\n2\n", run: func(log *bufferedLog) {
			log.end(log.begin(log.files, "1\n"))
			if count := log.files.Drop(); count != 1 {
				t.Errorf("%d changes were dropped", count)
			}
			log.end(log.begin(log.files, "2\n"))
		}},
	} {
		log := newBufferedLog(t)
		one.run(log)
		if got := log.evs.text(notesId, "log"); got != one.want {
			t.Errorf("%s: the file holds %q, want %q", one.name, got, one.want)
		}
		if count := len(log.files.openFiles); count != 0 {
			t.Errorf("%s: %d files are still open", one.name, count)
		}
	}
}

// What another agent or the person saves around a sync is never written over by a line of the script: the script hears that
// its own wasn't saved.
func TestALineAddedAroundASyncLeavesWhatOthersSaved(t *testing.T) {
	for _, one := range []struct {
		name string
		run  func(log *bufferedLog) error
	}{
		{name: "saved before sync saves", run: func(log *bufferedLog) error {
			log.end(log.begin(log.files, "1\n"))
			log.evs.onConfirm = func() { log.evs.put(notesId, "log", "theirs\n") }
			return log.files.Sync(t.Context())
		}},
		{name: "saved as sync's save is on the way", run: func(log *bufferedLog) error {
			log.end(log.begin(log.files, "1\n"))
			log.evs.onSave = func() { log.evs.put(notesId, "log", "theirs\n") }
			return log.files.Sync(t.Context())
		}},
		{name: "saved after sync, before a line that was begun during it", run: func(log *bufferedLog) error {
			log.end(log.begin(log.files, "1\n"))
			var second *writtenFile
			log.evs.onSave = func() { second = log.begin(log.files, "2\n") }
			if err := log.files.Sync(t.Context()); err != nil {
				t.Error(err)
			}
			log.evs.put(notesId, "log", "theirs\n")
			return second.Close()
		}},
	} {
		log := newBufferedLog(t)
		if err := one.run(log); !errors.Is(err, ErrChanged) {
			t.Errorf("%s: the script hears %v", one.name, err)
		}
		if got := log.evs.text(notesId, "log"); got != "theirs\n" {
			t.Errorf("%s: the file holds %q", one.name, got)
		}
	}
}
