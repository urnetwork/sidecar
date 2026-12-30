package interp

import (
	"context"
	"errors"
	"io"
	"strings"
	"testing"
	"time"

	"github.com/urnetwork/sidecar/sh/expand"
	"mvdan.cc/sh/v3/syntax"
)

// What the interpreter itself says goes here, in the goroutine that says it, with nothing of a caller's around it.
type panickingWriter struct{}

func (panickingWriter) Write([]byte) (int, error) { panic("no lamp") }

// In a goroutine of the interpreter's own, a panic ended the whole program. Now the handler has it, the script ends with
// the handler's error, and whoever reads the other end of the pipe or waits for the job goes on.
func TestAPanicInAnOwnGoroutineEndsTheScriptAlone(t *testing.T) {
	for _, script := range []string{
		"echo ${lamp?gone} | while read -r x; do :; done",
		"echo one | { echo ${lamp?gone}; echo two; } | while read -r x; do :; done",
		"{ echo one; (echo ${lamp?gone}); } | while read -r x; do :; done",
		"echo ${lamp?gone} & wait",
		"{ echo ${lamp?gone} | while read -r x; do :; done; } & wait",
		"while read -r x; do :; done < <(echo ${lamp?gone})",
		"while read -r x; do :; done < <(echo one; echo ${lamp?gone} | while read -r y; do :; done)",
		"echo one > >(read -r x; echo ${lamp?gone}); wait",
	} {
		file, err := syntax.NewParser().Parse(strings.NewReader(script), "")
		if err != nil {
			t.Fatal(err)
		}
		runner, err := New(Env(expand.ListEnviron("PATH=/none", "HOME=/", "TMPDIR="+t.TempDir())), StdIO(nil, io.Discard, panickingWriter{}))
		if err != nil {
			t.Fatal(err)
		}
		fault, values := errors.New("a fault"), make(chan any, 8)
		ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
		_ = runner.Run(WithPanicHandler(ctx, func(value any) error {
			values <- value
			return fault
		}), file)
		runner.WaitBackground()
		select {
		case value := <-values:
			if value != "no lamp" {
				t.Errorf("%s: panicked with %v", script, value)
			}
		case <-ctx.Done():
			t.Errorf("%s: %v", script, ctx.Err())
		}
		if ctx.Err() != nil {
			t.Errorf("%s: went on until its time was over", script)
		}
		cancel()
	}
}

// The last part of a pipe runs with the script, whose error is the handler's.
func TestAPanicInAPipeIsTheScriptsError(t *testing.T) {
	file, err := syntax.NewParser().Parse(strings.NewReader("echo ${lamp?gone} | while read -r x; do :; done; echo after"), "")
	if err != nil {
		t.Fatal(err)
	}
	out := &strings.Builder{}
	runner, err := New(Env(expand.ListEnviron("PATH=/none", "HOME=/")), StdIO(nil, out, panickingWriter{}))
	if err != nil {
		t.Fatal(err)
	}
	fault := errors.New("a fault")
	if err := runner.Run(WithPanicHandler(t.Context(), func(any) error { return fault }), file); !errors.Is(err, fault) || out.Len() != 0 {
		t.Errorf("ended with %v and %q", err, out)
	}
}
