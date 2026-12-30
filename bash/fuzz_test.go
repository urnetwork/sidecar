package bash

import (
	"errors"
	"flag"
	"math/rand/v2"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"sync"
	"testing"
	"time"
)

// The scripts of the cases that our commands are held to, which random ones start from.
var fuzzScripts = sync.OnceValues(func() ([]string, error) {
	names, err := filepath.Glob("testdata/compat/*.txt")
	if err != nil {
		return nil, err
	}
	scripts := []string{}
	for _, name := range names {
		data, err := os.ReadFile(name)
		if err != nil {
			return nil, err
		}
		// a line of a script that goes on begins with a tab
		text := strings.ReplaceAll(string(data), "\n\t", "\v")
		for line := range strings.SplitSeq(text, "\n") {
			if kind, script, ok := strings.Cut(line, ": "); ok && !strings.ContainsAny(kind, " #") {
				scripts = append(scripts, strings.ReplaceAll(script, "\v", "\n"))
			}
		}
	}
	return scripts, nil
})

var fuzzWord = regexp.MustCompile(`[A-Za-z0-9_./-]+|[ \t]+|\n|.`)

// Runs a script within small limits. Whatever it is, it ends by itself, and by no fault of ours or of the interpreter's.
func fuzzRun(t *testing.T, script string) {
	settings := DefaultSettings()
	settings.RunTimeout = 500 * time.Millisecond
	settings.OutputByteCount, settings.HoldByteCount, settings.MemoryFileByteCount = 1<<18, 1<<20, 1<<20
	settings.DigitCount, settings.LineCount, settings.PatternTryCount = 1<<12, 1<<16, 1<<20
	files := NewMemoryFiles(settings, func() time.Time { return time.Unix(1700000000, 0) })
	for name, text := range map[string]string{"/a.txt": "lamp\nwick 3\njar,7\n", "/b.csv": "name,count\nkiln,2\n", "/c": "\x00\xff\n"} {
		file, err := files.Open(t.Context(), name, os.O_CREATE|os.O_WRONLY)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := file.Write([]byte(text)); err != nil || file.Close() != nil {
			t.Fatal(err)
		}
	}
	stdout, stderr := &strings.Builder{}, &strings.Builder{}
	begun := time.Now()
	_, err := Run(t.Context(), &Args{Settings: settings, Files: files, Stdout: stdout, Stderr: stderr}, script)
	if crash := (*CrashError)(nil); errors.As(err, &crash) {
		t.Fatalf("%q\n%s", script, crash.Report)
	}
	if took := time.Since(begun); 20*time.Second < took {
		t.Fatalf("%q ran for %s", script, took)
	}
}

// Random letters: go test -run '^$' -fuzz '^FuzzScript$' -fuzztime 10m ./bash. A fault of ours fails it with its place. One of
// the interpreter's own in a pipe ends the program that tests, and go names the script.
func FuzzScript(f *testing.F) {
	scripts, err := fuzzScripts()
	if err != nil {
		f.Fatal(err)
	}
	// what these tests found
	for _, script := range []string{`awk '%'`, `awk -v IGNORECASE=1 '=='`, "f()()a", "()a | cat", "[[ -t a ]]",
		`x=1; echo ${x@a$x} | cat`, `x="0000";${0@Q}${0@a}${0@a}${0@a}"${0@a}"${0@a$${}`} {
		f.Add(script)
	}
	isFuzzing := flag.Lookup("test.fuzz").Value.String() != ""
	for i, script := range scripts {
		// the cases have a test of their own that runs them all
		if isFuzzing || i%64 == 0 {
			f.Add(script)
		}
	}
	f.Fuzz(func(t *testing.T, script string) { fuzzRun(t, script) })
}

// Scripts put together from the words of others, which stay closer to what a shell reads than random letters do.
func FuzzSplicedScript(f *testing.F) {
	scripts, err := fuzzScripts()
	if err != nil {
		f.Fatal(err)
	}
	for i := range 64 {
		f.Add(uint64(i))
	}
	f.Fuzz(func(t *testing.T, seed uint64) {
		random := rand.New(rand.NewPCG(seed, 7))
		words := func() []string { return fuzzWord.FindAllString(scripts[random.IntN(len(scripts))], -1) }
		script := words()
		for range 1 + random.IntN(6) {
			other := words()
			if len(script) == 0 || len(other) == 0 {
				break
			}
			from, at := random.IntN(len(other)), random.IntN(len(script))
			part := other[from:min(len(other), from+1+random.IntN(12))]
			end := min(len(script), at+random.IntN(6))
			script = append(append(append([]string{}, script[:at]...), part...), script[end:]...)
		}
		fuzzRun(t, strings.Join(script, ""))
	})
}
