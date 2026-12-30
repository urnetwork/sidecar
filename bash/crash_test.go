package bash

import (
	"context"
	"errors"
	"io"
	"io/fs"
	"os"
	"strings"
	"testing"
	"time"
)

// Files with one folder, /bad, where each way in panics.
type crashingFiles struct {
	*MemoryFiles
}

type crashingFile struct {
	File
}

func (*crashingFile) Read([]byte) (int, error) { panic("read of kiln") }

func (*crashingFile) Write([]byte) (int, error) { panic("write of kiln") }

func (self *crashingFiles) Open(ctx context.Context, name string, flag int) (File, error) {
	switch {
	case strings.HasPrefix(name, "/bad/open"):
		panic("open of " + name)
	case strings.HasPrefix(name, "/bad/"):
		return &crashingFile{}, nil
	}
	return self.MemoryFiles.Open(ctx, name, flag)
}

func (self *crashingFiles) Stat(ctx context.Context, name string) (fs.FileInfo, error) {
	switch {
	case strings.HasPrefix(name, "/bad/stat"):
		panic("stat of " + name)
	case strings.HasPrefix(name, "/bad/"):
		return self.MemoryFiles.Stat(ctx, "/a")
	}
	return self.MemoryFiles.Stat(ctx, name)
}

func (self *crashingFiles) ReadDir(ctx context.Context, name string) ([]fs.DirEntry, error) {
	if name == "/bad" {
		panic("list of " + name)
	}
	return self.MemoryFiles.ReadDir(ctx, name)
}

// A fault in a command, or in the files, ends its script alone, wherever in the script it stands: in a pipe and in the
// background too, whose goroutines no caller can answer for. Nothing after it runs, and the report names the place and
// nothing of the script.
func TestAPanicEndsItsScriptAlone(t *testing.T) {
	boom := func(_ context.Context, call *Call) int {
		_, _ = io.Copy(io.Discard, call.Stdin)
		panic("kiln: " + strings.Join(call.Args, " "))
	}
	for _, script := range []string{
		"boom", "boom | cat", "echo one | boom", "echo one | boom | cat", "echo one | cat | boom", "(boom)", "{ boom; } 2> /dev/null", "x=$(boom)", "echo $(boom)", "boom & wait",
		"cat <(boom)", "echo one > >(boom); wait", "bash -c boom", "echo one | xargs boom", "f() { boom; }; f", "trap boom EXIT; exit 0", "! boom", "if boom; then :; fi", "boom << end\none\nend",
		"boom || true", "cat /bad/open", "cat < /bad/open", "cat /bad/read", "cat < /bad/read", "cat /bad/read | cat", "read x < /bad/read", "echo one > /bad/write", "echo one | cat > /bad/write",
		"cp /a /bad/write", "[ -e /bad/stat ]", "[[ -f /bad/stat ]]", "cd /bad/stat", "echo /bad/*", "ls /bad", "tar -czf - /a > /bad/write", "tar -tzf /bad/read", "tar -xzf - < /bad/read",
		"gzip -c /a > /bad/write", "sort /bad/read", "find /bad", ". /bad/read", "bash /bad/read",
	} {
		files := &crashingFiles{NewMemoryFiles(DefaultSettings(), time.Now)}
		if file, err := files.Open(t.Context(), "/a", os.O_CREATE|os.O_WRONLY); err != nil {
			t.Fatal(err)
		} else if _, err := file.Write([]byte("one\n")); err != nil || file.Close() != nil {
			t.Fatal(err)
		}
		if err := files.Mkdir(t.Context(), "/bad"); err != nil {
			t.Fatal(err)
		}
		stdout, stderr := &strings.Builder{}, &strings.Builder{}
		status, err := Run(t.Context(), &Args{Files: files, Commands: map[string]Command{"boom": boom}, Stdout: stdout, Stderr: stderr}, script+"\necho after")
		crash := (*CrashError)(nil)
		if !errors.As(err, &crash) || status != StatusCrashed {
			t.Errorf("%s: ended with %d and %v, and said %q %q", script, status, err, stdout, stderr)
			continue
		}
		if strings.Contains(stdout.String(), "after") {
			t.Errorf("%s: went on: %q", script, stdout)
		}
		if !strings.Contains(crash.Report, "crash_test.go:") || strings.Contains(crash.Report, "kiln") || strings.Contains(crash.Report, "/bad") {
			t.Errorf("%s: the report is %s", script, crash.Report)
		}
	}
}

// Where the interpreter itself writes, what panics is in none of our hooks.
type crashingWriter struct{}

func (crashingWriter) Write([]byte) (int, error) { panic("words of kiln") }

// A fault in the interpreter's own code ends its script alone as well, in the goroutines that it starts for a pipe, a
// background job and <( ) too. Those ended the whole process.
func TestAPanicOfTheInterpretersEndsItsScriptAlone(t *testing.T) {
	for _, script := range []string{
		"echo ${none?gone}", "echo ${none?gone} | cat", "echo one | { echo ${none?gone}; } | cat", "echo ${none?gone} & wait", "cat <(echo ${none?gone})",
		"echo one > >(cat > /dev/null; echo ${none?gone}); wait", "x=$(echo ${none?gone} | cat)", "bash -c 'echo ${none?gone} | cat'",
	} {
		status, err := Run(t.Context(), &Args{Files: NewMemoryFiles(DefaultSettings(), time.Now), Stderr: crashingWriter{}}, script)
		if crash := (*CrashError)(nil); !errors.As(err, &crash) || status != StatusCrashed {
			t.Errorf("%s: ended with %d and %v", script, status, err)
		} else if !strings.Contains(crash.Report, "crash_test.go:") || strings.Contains(crash.Report, "kiln") {
			t.Errorf("%s: the report is %s", script, crash.Report)
		}
	}
}
