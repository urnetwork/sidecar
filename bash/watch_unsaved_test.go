package bash

import (
	"bytes"
	"context"
	"io"
	"io/fs"
	"os"
	"slices"
	"strings"
	"testing"
	"time"
)

// Files of which one takes no change: a command that changed it hears so as its files are saved.
type testUnsavedFiles struct {
	Files
	name, text string
}

func (self *testUnsavedFiles) ForCommand() (Files, func(ctx context.Context) error) {
	return self.Files, func(ctx context.Context) error {
		file, err := self.Files.Open(ctx, self.name, os.O_RDONLY)
		if err != nil {
			return nil
		}
		held, err := io.ReadAll(file)
		if file.Close(); err != nil || string(held) == self.text {
			return err
		}
		if file, err = self.Files.Open(ctx, self.name, os.O_WRONLY|os.O_TRUNC); err != nil {
			return err
		}
		_, _ = io.WriteString(file, self.text)
		_ = file.Close()
		return &fs.PathError{Op: "save", Path: self.name, Err: fs.ErrPermission}
	}
}

// A change that is refused as its command's files are saved is one that failed, whichever command made it. It was heard of by
// none, so the look at a run's end named the one file in which there had been nothing to change.
func TestWatchHearsAFileThatWasNotSaved(t *testing.T) {
	for script, want := range map[string]string{
		"sed -i 's/oak/ash/' /shed/a.md /shed/b.md": `sed of ["/shed/a.md"] failed: Permission denied`,
		"echo elm | tee -a /shed/a.md >/dev/null":   `tee of ["/shed/a.md"] failed: Permission denied`,
		"cp /shed/b.md /shed/a.md":                  `cp of ["/shed/a.md"] failed: Permission denied`,
		"cd /shed; sort -r a.md b.md -o a.md":       `sort of ["/shed/a.md"] failed: Permission denied`,
		"cat /shed/a.md":                            "",
		"sed -i 's/pine/fir/' /shed/a.md":           "",
	} {
		now := func() time.Time { return time.Unix(1700000000, 0) }
		files := &testUnsavedFiles{Files: NewMemoryFiles(DefaultSettings(), now), name: "/shed/a.md", text: "oak\n"}
		watch, out, errs := &testWatch{}, &bytes.Buffer{}, &bytes.Buffer{}
		status, err := Run(t.Context(), &Args{Files: files, Dir: "/", Stdout: out, Stderr: errs, Now: now, Watch: watch}, "mkdir /shed; printf 'oak\\n' > /shed/a.md; printf 'elm\\n' > /shed/b.md; "+script)
		if err != nil {
			t.Fatal(err)
		}
		heard := slices.DeleteFunc(watch.heard, func(one string) bool { return !strings.Contains(one, " failed: ") })
		if strings.Join(heard, "\n") != want || (status != 0) != (want != "") || strings.Contains(errs.String(), "/shed/a.md: Permission denied\n") != (want != "") {
			t.Errorf("%s: exit %d, heard %q, stderr %q", script, status, heard, errs.String())
		}
	}
}
