//go:build !js && !ios && !android

package bench

import (
	"bytes"
	"errors"
	"fmt"
	"io/fs"
	"maps"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"testing/fstest"
)

// A small sound task as a file.
func testTask(kind string, number int, prompt string) []byte {
	return fmt.Appendf(nil, `%s
id: %s-%d
kind: %s
date: 2026-12-23
license: MPL-2.0
csv: totals.csv
json: totals.json
lines: names.txt
forbid: Acme

%s
-- before/keep.txt --
Acme and Bo
-- after/totals.csv --
name,sum
Bo,12.50
-- after/totals.json --
{"sum": 12.5, "names": ["Bo", "Al"]}
-- after/names.txt --
Bo
Al
-- after/note.txt --
done
-- wrong/totals.csv --
name,sum
Bo,13
`, Canary, kind, number, kind, prompt)
}

// TUNE-1. Every task that ships is sound: its files alone fail it, its own answer passes and its likely wrong answer
// doesn't. ReadTask holds each to that. There are four of each kind, all ours, each with words of its own.
func TestTuningTasks(t *testing.T) {
	set, err := Tuning()
	if err != nil {
		t.Fatal(err)
	}
	kinds, prompts := map[string]int{}, map[string]string{}
	for _, task := range set.Tasks {
		kinds[task.Kind]++
		if other := prompts[task.Prompt]; other != "" {
			t.Errorf("%s asks what %s asks", task.Id, other)
		}
		prompts[task.Prompt] = task.Id
		if task.License != "MPL-2.0" {
			t.Errorf("%s has the license %s, which bench/README.md doesn't name", task.Id, task.License)
		}
		if set.Task(task.Id) != task {
			t.Errorf("%s isn't found by its id", task.Id)
		}
		extra := maps.Clone(task.after)
		extra["left/over.tmp"] = []byte("x")
		if check := task.Check(extra); check != CheckExtra {
			t.Errorf("%s takes a file nobody asked for: %s", task.Id, check)
		}
	}
	for _, kind := range Kinds {
		if kinds[kind] != 4 {
			t.Errorf("%d tasks of the kind %s", kinds[kind], kind)
		}
	}
	choose, judge := set.Split()
	if len(set.Tasks) != 48 || len(choose) != 12 || len(judge) != 36 || set.Task("totals-9") != nil {
		t.Fatalf("%d tasks, %d to choose with, %d to judge on", len(set.Tasks), len(choose), len(judge))
	}
	for _, task := range choose {
		if slices.Contains(judge, task) {
			t.Errorf("%s chooses and judges", task.Id)
		}
	}
	if set.Date < "2026-12-23" || len(set.Sha256) != 64 {
		t.Fatalf("the set is named %s %s", set.Date, set.Sha256)
	}
}

// What a checker says about each way a run can miss.
func TestTaskCheck(t *testing.T) {
	task, err := ReadTask(testTask("totals", 1, "Total it."))
	if err != nil {
		t.Fatal(err)
	}
	check := func(want Check, change func(files map[string][]byte)) {
		t.Helper()
		files := maps.Clone(task.after)
		change(files)
		if got := task.Check(files); got != want {
			t.Errorf("%s, not %s", got, want)
		}
	}
	put := func(name string, content string) func(map[string][]byte) {
		return func(files map[string][]byte) { files[name] = []byte(content) }
	}
	check(CheckPassed, func(map[string][]byte) {})
	// what a person wouldn't mind
	check(CheckPassed, put("totals.csv", "name, sum\r\n\"Bo\",12.5\r\n"))
	check(CheckPassed, put("totals.json", `{"names":["Bo","Al"],"sum":12.50}`))
	check(CheckPassed, put("names.txt", "Al\n\n Bo"))
	check(CheckPassed, put("note.txt", "done\r\n\r\n"))
	// what they would
	check(CheckWrong, put("totals.csv", "name,sum\nBo,12.51\n"))
	check(CheckWrong, put("totals.csv", "Bo,12.50\n"))
	check(CheckWrong, put("totals.json", `{"sum":"12.5","names":["Bo","Al"]}`))
	check(CheckWrong, put("totals.json", `{"sum":12.5,"names":["Al","Bo"]}`))
	check(CheckWrong, put("totals.json", `{"sum":12.5,"names":["Bo","Al"]} {}`))
	check(CheckWrong, put("names.txt", "Al\nBo\nBo"))
	check(CheckWrong, put("note.txt", "Done"))
	check(CheckTouched, put("keep.txt", "Bo"))
	check(CheckForbidden, put("note.txt", "done, Acme"))
	check(CheckExtra, put("other.txt", ""))
	check(CheckExtra, func(files map[string][]byte) { files["keep.txt"] = nil })
	check(CheckMissing, func(files map[string][]byte) { delete(files, "keep.txt") })
}

// A file that isn't a sound task is refused, and so is a set that holds one, is empty or is too large.
func TestReadRefuses(t *testing.T) {
	sound := string(testTask("totals", 1, "Total it."))
	for why, text := range map[string]string{
		"no canary":           strings.TrimPrefix(sound, Canary+"\n"),
		"no words":            string(testTask("totals", 1, "")),
		"another kind":        strings.Replace(sound, "kind: totals", "kind: facts", 1),
		"an unknown kind":     strings.ReplaceAll(sound, "totals-1", "sums-1"),
		"no license":          strings.Replace(sound, "license: MPL-2.0\n", "", 1),
		"no date":             strings.Replace(sound, "2026-12-23", "today", 1),
		"an unknown line":     strings.Replace(sound, "forbid:", "allow:", 1),
		"Windows line ends":   strings.ReplaceAll(sound, "\n", "\r\n"),
		"a path that leaves":  strings.Replace(sound, "after/note.txt", "after/../note.txt", 1),
		"a rooted path":       strings.Replace(sound, "after/note.txt", "after//note.txt", 1),
		"a drive":             strings.Replace(sound, "after/note.txt", "after/c:note.txt", 1),
		"a fourth state":      strings.Replace(sound, "after/note.txt", "later/note.txt", 1),
		"one file twice":      strings.Replace(sound, "after/note.txt", "after/names.txt", 1),
		"a comparison of air": strings.Replace(sound, "csv: totals.csv", "csv: sums.csv", 1),
		"nothing to do":       sound[:strings.Index(sound, "-- after/")] + sound[strings.Index(sound, "-- wrong/"):],
		"a wrong answer that is right": strings.Replace(sound, "Bo,13\n", "Bo,12.5\n-- wrong/totals.json --\n"+
			`{"sum": 12.5, "names": ["Bo", "Al"]}`+"\n-- wrong/names.txt --\nBo\nAl\n-- wrong/note.txt --\ndone\n", 1),
	} {
		if _, err := ReadTask([]byte(text)); !errors.Is(err, ErrTask) {
			t.Errorf("%s: %v", why, err)
		}
	}
	files := func(more map[string][]byte) fstest.MapFS {
		all := fstest.MapFS{"set/totals-1.txt": {Data: []byte(sound)}}
		for name, data := range more {
			all["set/"+name] = &fstest.MapFile{Data: data}
		}
		return all
	}
	if set, err := ReadSet(files(nil), "set"); err != nil || len(set.Tasks) != 1 {
		t.Fatalf("a sound set: %v", err)
	}
	large := testTask("facts", 1, "Read it. "+strings.Repeat("very long ", setByteCount/10))
	for why, more := range map[string]map[string][]byte{
		"a damaged task": {"facts-1.txt": []byte("x")},
		"a wrong name":   {"facts-2.txt": testTask("facts", 1, "Read it.")},
		"a large set":    {"facts-1.txt": large},
	} {
		if _, err := ReadSet(files(more), "set"); !errors.Is(err, ErrTask) {
			t.Errorf("%s: %v", why, err)
		}
	}
	if _, err := ReadSet(files(nil), "other"); !errors.Is(err, ErrTask) {
		t.Errorf("an empty set: %v", err)
	}
}

// TUNE-3. The build holds exactly the files of bench/tuning, and a tuning refuses the folder it is checked on. Only the
// two packages that lie above bench/check and bench/openings could embed them, and neither does.
func TestOnlyTheTuningSetShips(t *testing.T) {
	shipped := []string{}
	if err := fs.WalkDir(tuningFiles, ".", func(name string, entry fs.DirEntry, err error) error {
		if err == nil && !entry.IsDir() {
			shipped = append(shipped, filepath.FromSlash(name))
		}
		return err
	}); err != nil {
		t.Fatal(err)
	}
	lying, err := filepath.Glob(filepath.Join("tuning", "*"))
	if err != nil || !slices.Equal(shipped, lying) {
		t.Fatalf("the build holds %d files of %d: %v", len(shipped), len(lying), err)
	}
	check := fstest.MapFS{"check/totals-1.txt": {Data: testTask("totals", 1, "Total it.")}}
	if _, err := ReadSet(check, "check"); !errors.Is(err, ErrTask) {
		t.Fatalf("a tuning read bench/check: %v", err)
	}
	if set, err := ReadCheckSet(check, "check"); err != nil || len(set.Tasks) != 1 {
		t.Fatalf("a check can't read bench/check: %v", err)
	}
	for _, directory := range []string{".", ".."} {
		sources, err := filepath.Glob(filepath.Join(directory, "*.go"))
		if err != nil || len(sources) == 0 {
			t.Fatalf("no sources in %s: %v", directory, err)
		}
		for _, source := range sources {
			data, err := os.ReadFile(source)
			if err != nil {
				t.Fatal(err)
			}
			for line := range bytes.Lines(data) {
				if bytes.HasPrefix(line, []byte("//go:embed ")) && (bytes.Contains(line, []byte("check/")) && directory == "." ||
					bytes.Contains(line, []byte("bench/check")) || bytes.Contains(line, []byte("openings"))) {
					t.Errorf("%s embeds %s", source, line)
				}
			}
		}
	}
}

// TUNE-2. Two builds of the same sources hold the same bytes, wherever and whenever each was made: the tasks go in as
// they lie, and nothing is packed, dated or put in an order of its own.
func TestTwoBuildsAreTheSame(t *testing.T) {
	names := []string{"task.go", "set.go"}
	tasks, err := filepath.Glob(filepath.Join("tuning", "*.txt"))
	if err != nil || len(tasks) == 0 {
		t.Fatalf("%d tasks, %v", len(tasks), err)
	}
	names = append(names, tasks...)
	build := func(folder string) []byte {
		root := filepath.Join(t.TempDir(), folder)
		write := func(name string, data []byte) {
			path := filepath.Join(root, name)
			if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(path, data, 0o600); err != nil {
				t.Fatal(err)
			}
		}
		write("go.mod", []byte("module example.com/tasks\n\ngo 1.25\n"))
		write("main.go", []byte("package main\n\nimport \"example.com/tasks/bench\"\n\nfunc main() {\n\tset, err := bench.Tuning()\n\tif err != nil {\n\t\tpanic(err)\n\t}\n\tprint(set.Date, \" \", set.Sha256, \" \", len(set.Tasks))\n}\n"))
		for _, name := range names {
			data, err := os.ReadFile(name)
			if err != nil {
				t.Fatal(err)
			}
			write(filepath.Join("bench", name), data)
		}
		// the second copy is written in the other order
		slices.Reverse(names)
		command := exec.Command("go", "build", "-trimpath", "-o", "tasks.out", ".")
		command.Dir = root
		command.Env = append(os.Environ(), "GOFLAGS=", "GOWORK=off", "GOOS=", "GOARCH=")
		if output, err := command.CombinedOutput(); err != nil {
			t.Fatalf("%v: %s", err, output)
		}
		output, err := exec.Command(filepath.Join(root, "tasks.out")).CombinedOutput()
		set, readErr := Tuning()
		if err != nil || readErr != nil || string(output) != fmt.Sprintf("%s %s %d", set.Date, set.Sha256, len(set.Tasks)) {
			t.Fatalf("the build says %s, %v, %v", output, err, readErr)
		}
		data, err := os.ReadFile(filepath.Join(root, "tasks.out"))
		if err != nil {
			t.Fatal(err)
		}
		return data
	}
	if first, second := build("one"), build("another/folder"); !bytes.Equal(first, second) {
		t.Fatalf("two builds of the same sources differ: %d and %d bytes", len(first), len(second))
	}
}
