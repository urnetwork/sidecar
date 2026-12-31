package urbash

import (
	"slices"
	"testing"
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
