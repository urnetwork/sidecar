package bash

import (
	"bytes"
	"context"
	"encoding/json"
	"os"
	"strings"
	"testing"
	"time"
)

// A script of testdata/corpus.txt with what bash and GNU's commands answered, as tools/bashcorpus records it.
type corpusEntry struct {
	Script string `json:"script"`
	Stdout string `json:"stdout"`
	Stderr string `json:"stderr"`
	Status int    `json:"status"`
}

// Files in memory with a home at /tmp/w, holding what testdata/files.sh makes.
func corpusFiles(t *testing.T) Files {
	t.Helper()
	files := NewMemoryFiles(DefaultSettings(), time.Now)
	setup, err := os.ReadFile("testdata/files.sh")
	if err != nil {
		t.Fatal(err)
	}
	for _, folder := range []string{"/tmp", "/tmp/w"} {
		if err := files.Mkdir(t.Context(), folder); err != nil {
			t.Fatal(err)
		}
	}
	if stdout, stderr, status := corpusRun(t, files, string(setup)); status != 0 || stdout != "" || stderr != "" {
		t.Fatalf("the files: status %d, %q, %q", status, stdout, stderr)
	}
	return files
}

func corpusRun(t *testing.T, files Files, script string) (stdout string, stderr string, status int) {
	t.Helper()
	out, errs := &bytes.Buffer{}, &bytes.Buffer{}
	ctx, cancel := context.WithTimeout(t.Context(), 20*time.Second)
	defer cancel()
	status, err := Run(ctx, &Args{Files: files, Dir: "/tmp/w", Env: map[string]string{"HOME": "/tmp/w", "PATH": "/usr/bin:/bin", "LC_ALL": "C", "TZ": "UTC"},
		Zone: time.UTC, Stdout: out, Stderr: errs}, script)
	if err != nil {
		t.Errorf("%s\n%v", script, err)
	}
	return out.String(), errs.String(), status
}

// Every script of the corpus answers as bash and GNU's commands do: the same output and status. What is said on
// standard error is compared by its first line, without the hint to a --help that isn't there.
func TestCorpusAnswersAsBashDoes(t *testing.T) {
	encoded, err := os.ReadFile("testdata/corpus.json")
	if err != nil {
		t.Fatal(err)
	}
	entries := []*corpusEntry{}
	if err := json.Unmarshal(encoded, &entries); err != nil {
		t.Fatal(err)
	}
	for _, entry := range entries {
		stdout, stderr, status := corpusRun(t, corpusFiles(t), entry.Script)
		if stdout != entry.Stdout || status != entry.Status {
			t.Errorf("%s\nstatus %d, bash %d\n%s", entry.Script, status, entry.Status, lineDifference(stdout, entry.Stdout))
		}
		first := func(text string) string {
			line, _, _ := strings.Cut(text, "\n")
			return line
		}
		if first(stderr) != first(entry.Stderr) {
			t.Errorf("%s\nsaid %q\nbash %q", entry.Script, first(stderr), first(entry.Stderr))
		}
	}
}

// The first lines that differ.
func lineDifference(got string, want string) string {
	x, y := strings.SplitAfter(got, "\n"), strings.SplitAfter(want, "\n")
	for at := range max(len(x), len(y)) {
		one, two := "", ""
		if at < len(x) {
			one = x[at]
		}
		if at < len(y) {
			two = y[at]
		}
		if one != two {
			return "line " + strings.TrimSpace(strings.Join([]string{string(rune('0' + (at+1)/10%10)), string(rune('0' + (at+1)%10))}, "")) + "\n got " + quoteLine(one) + "\nbash " + quoteLine(two)
		}
	}
	return "the same"
}

func quoteLine(line string) string {
	encoded, _ := json.Marshal(line)
	return string(encoded)
}

// What the interpreter lacks is refused before a script's first command runs, and is named.
func TestRefusesWhatItCannotRunBeforeItBegins(t *testing.T) {
	for _, one := range []struct {
		script string
		says   string
	}{
		{script: "touch begun\nfalse | true\necho ${PIPESTATUS[0]}", says: "bash: line 3: PIPESTATUS isn't supported"},
		{script: "touch begun; exec 3> three", says: "bash: line 1: a script has only the streams 0, 1 and 2 here, not 3"},
		{script: "touch begun; declare -i n=1", says: "bash: line 1: declare -i isn't supported"},
		{script: "touch begun; coproc cat", says: "bash: line 1: coproc isn't supported"},
		{script: "touch begun; declare -A m; [[ -v m[a] ]]", says: "bash: line 1: -v with an array's element isn't supported"},
		{script: "touch begun; if", says: "bash: line 1: syntax error: "},
	} {
		files := corpusFiles(t)
		_, stderr, status := corpusRun(t, files, one.script)
		if status != StatusUsage || !strings.HasPrefix(stderr, one.says) {
			t.Errorf("%s\nstatus %d, said %q", one.script, status, stderr)
		}
		if _, err := files.Stat(t.Context(), "/tmp/w/begun"); err == nil {
			t.Errorf("%s\nran its first command", one.script)
		}
	}
}
