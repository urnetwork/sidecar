//go:build !wasip1

package ur

import (
	"bufio"
	"encoding/csv"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"slices"
	"strconv"
	"strings"
	"sync"
	"testing"

	"github.com/urnetwork/sidecar/protocol/wire"
)

var (
	_ io.ReadWriteSeeker = (*File)(nil)
	_ fs.File            = (*File)(nil)
)

// An app that keeps files, each by the text that a program named it with.
type testFiles struct {
	stateLock    sync.Mutex
	pathContent  map[string]string
	pathVersions map[string]int
	// each call with its args, the newest last
	asked []string
	// what a call is refused with, by its name
	refused map[string]wire.Code
}

func newTestFiles(t *testing.T) *testFiles {
	files := &testFiles{pathContent: map[string]string{}, pathVersions: map[string]int{}, refused: map[string]wire.Code{}}
	testApp(t, func(app *wire.Pipe, call *testCall) { files.answer(t, call) })
	return files
}

func (self *testFiles) put(path string, content string) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.pathContent[path] = content
	self.pathVersions[path] += 1
}

func (self *testFiles) content(path string) string {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	return self.pathContent[path]
}

// The calls since it was last asked.
func (self *testFiles) calls() []string {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	asked := self.asked
	self.asked = nil
	return asked
}

func (self *testFiles) answer(t *testing.T, call *testCall) {
	content, err := io.ReadAll(call.stream)
	if err != nil {
		t.Error(err)
	}
	args := &wire.EvsRequest{}
	if err := json.Unmarshal([]byte(call.args), args); err != nil {
		t.Error(err)
	}
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.asked = append(self.asked, strings.TrimPrefix(call.name, "ur.evs ")+" "+call.args)
	if code := self.refused[strings.TrimPrefix(call.name, "ur.evs ")]; code != 0 {
		call.refuse(&wire.AnswerHead{Code: code})
		return
	}
	// one place, whichever way it is written
	path := args.Path
	if inside, ok := strings.CutPrefix(path, "ur://"); ok {
		path = "/evs/" + inside
	}
	held, isThere := self.pathContent[path]
	version := ""
	if isThere {
		version = strconv.Itoa(self.pathVersions[path])
	}
	switch call.name {
	case "ur.evs read":
		if !isThere && !args.ToWrite {
			call.refuse(&wire.AnswerHead{Code: wire.CodeNotFound})
			return
		}
		if args.NoContent {
			held = ""
		}
		call.done(t, &wire.EvsVersionResult{Version: version, Path: path}, held)
	case "ur.evs write":
		if args.Version != version {
			call.refuse(&wire.AnswerHead{Code: wire.CodeConflict})
			return
		}
		self.pathContent[path] = string(content)
		self.pathVersions[path] += 1
		call.done(t, &wire.EvsVersionResult{Version: strconv.Itoa(self.pathVersions[path]), Path: path}, "")
	default:
		t.Errorf("it called %s", call.name)
	}
}

// Each mode does what it says to a file that is there and to one that isn't, and only what changed is written.
func TestOpenHasEachMode(t *testing.T) {
	const path = "/evs/family/visits.md"
	for _, c := range []struct {
		mode string
		// what it reads at first of a file that holds "one two", and what the file holds after "+++" was written, "" for
		// a mode that refuses it
		reads    string
		noReads  bool
		after    string
		noWrites bool
		// of a file that isn't there
		made       string
		notThere   error
		isThereErr error
	}{
		{mode: "", reads: "one two", noWrites: true, notThere: fs.ErrNotExist},
		{mode: "r", reads: "one two", noWrites: true, notThere: fs.ErrNotExist},
		{mode: "rb", reads: "one two", noWrites: true, notThere: fs.ErrNotExist},
		{mode: "r+", reads: "one two", after: "+++ two", notThere: fs.ErrNotExist},
		{mode: "rb+", reads: "one two", after: "+++ two", notThere: fs.ErrNotExist},
		{mode: "w", noReads: true, after: "+++", made: "+++"},
		{mode: "wb", noReads: true, after: "+++", made: "+++"},
		{mode: "wt", noReads: true, after: "+++", made: "+++"},
		{mode: "w+", after: "+++", made: "+++"},
		{mode: "a", noReads: true, after: "one two+++", made: "+++"},
		{mode: "a+b", reads: "one two", after: "one two+++", made: "+++"},
		{mode: "x", noReads: true, isThereErr: fs.ErrExist, made: "+++"},
		{mode: "x+", isThereErr: fs.ErrExist, made: "+++"},
	} {
		files := newTestFiles(t)
		files.put(path, "one two")
		file, err := Open(path, c.mode)
		if !errors.Is(err, c.isThereErr) {
			t.Errorf("%q of a file that is there: %v", c.mode, err)
			continue
		}
		if err == nil {
			content, err := io.ReadAll(file)
			if string(content) != c.reads || errors.Is(err, ErrInvalid) != c.noReads {
				t.Errorf("%q reads %q, %v", c.mode, content, err)
			}
			if _, err := file.Seek(0, io.SeekStart); err != nil {
				t.Errorf("%q: %v", c.mode, err)
			}
			if count, err := io.WriteString(file, "+++"); errors.Is(err, ErrInvalid) != c.noWrites || err == nil && count != 3 {
				t.Errorf("%q writes %d, %v", c.mode, count, err)
			}
			if held := files.content(path); held != "one two" {
				t.Errorf("%q wrote %q before Close", c.mode, held)
			}
			if err := file.Close(); err != nil {
				t.Errorf("%q: %v", c.mode, err)
			}
			want, version := c.after, Version("2")
			if c.noWrites {
				want, version = "one two", "1"
			}
			if held := files.content(path); held != want || file.Version() != version {
				t.Errorf("%q leaves %q at %s, not %q at %s", c.mode, held, file.Version(), want, version)
			}
		}
		const other = "/evs/family/new.md"
		if file, err = Open(other, c.mode); !errors.Is(err, c.notThere) {
			t.Errorf("%q of a file that isn't there: %v", c.mode, err)
		} else if err == nil {
			if version := file.Version(); version != "" {
				t.Errorf("%q: a file that isn't there is at %s", c.mode, version)
			}
			io.WriteString(file, "+++")
			if err := file.Close(); err != nil || files.content(other) != c.made || file.Version() != "1" {
				t.Errorf("%q makes %q at %s, %v", c.mode, files.content(other), file.Version(), err)
			}
		}
	}
	files := newTestFiles(t)
	for _, mode := range []string{"rw", "W", "read", "r++", "+"} {
		if _, err := Open(path, mode); !errors.Is(err, ErrInvalid) || !strings.Contains(err.Error(), strconv.Quote(mode)+` is no mode: "r" reads`) {
			t.Errorf("%q: %v", mode, err)
		}
	}
	if _, err := Open(path, "r", "w"); !errors.Is(err, ErrInvalid) {
		t.Errorf("two modes: %v", err)
	}
	if asked := files.calls(); len(asked) != 0 {
		t.Errorf("a mode that isn't one asked the app %q", asked)
	}
}

// What the app is asked: one read and one write, on the version that was read, and for the place that was opened.
func TestAnOpenFileIsOneReadAndOneWrite(t *testing.T) {
	files := newTestFiles(t)
	files.put("/evs/family/visits.md", "may\n")
	file, err := Open("ur://family/visits.md", "a")
	if err != nil {
		t.Fatal(err)
	}
	for month := range 3 {
		fmt.Fprintf(file, "month %d\n", month)
	}
	if name := file.Name(); name != "/evs/family/visits.md" {
		t.Errorf("it is called %s", name)
	}
	if info, err := file.Stat(); err != nil || info.Name() != "visits.md" || info.Size() != 28 || info.IsDir() {
		t.Errorf("%+v, %v", info, err)
	}
	if err := file.Close(); err != nil {
		t.Fatal(err)
	}
	if asked, want := files.calls(), []string{`read {"path":"ur://family/visits.md","toWrite":true}`, `write {"path":"/evs/family/visits.md","version":"1"}`}; !slices.Equal(asked, want) {
		t.Errorf("the app was asked %q", asked)
	}
	if held := files.content("/evs/family/visits.md"); held != "may\nmonth 0\nmonth 1\nmonth 2\n" {
		t.Errorf("it holds %q", held)
	}

	// a file that is written anew needs none of what it held, and one that nothing was written to isn't written
	if file, err = Open("notes/a.txt", "w"); err != nil {
		t.Fatal(err)
	}
	if err := file.Close(); err != nil || file.Name() != "notes/a.txt" {
		t.Errorf("%s: %v", file.Name(), err)
	}
	if file, err = Open("notes/a.txt", "r+"); err != nil {
		t.Fatal(err)
	}
	if err := file.Close(); err != nil {
		t.Error(err)
	}
	if asked, want := files.calls(), []string{`read {"path":"notes/a.txt","toWrite":true,"noContent":true}`, `write {"path":"notes/a.txt"}`, `read {"path":"notes/a.txt","toWrite":true}`}; !slices.Equal(asked, want) {
		t.Errorf("the app was asked %q", asked)
	}

	// in a folder it stays one of that folder, whose permission it goes by
	files.put("may.txt", "tea")
	if file, err = OpenFolder("notes/2026").Open(t.Context(), "may.txt", "r+"); err != nil {
		t.Fatal(err)
	}
	io.WriteString(file, "T")
	if err := file.Close(); err != nil {
		t.Error(err)
	}
	if asked, want := files.calls(), []string{`read {"folder":"notes/2026","path":"may.txt","toWrite":true}`, `write {"folder":"notes/2026","path":"may.txt","version":"1"}`}; !slices.Equal(asked, want) {
		t.Errorf("the app was asked %q", asked)
	}
}

// Where somebody wrote the file in the meantime, Close says so and what they wrote stays. A file that is never closed is
// never written, and one that is closed is over.
func TestAnOpenFileConflictsAtClose(t *testing.T) {
	const path = "/evs/family/visits.md"
	files := newTestFiles(t)
	files.put(path, "one")
	file, err := Open(path, "w")
	if err != nil {
		t.Fatal(err)
	}
	io.WriteString(file, "mine")
	files.put(path, "theirs")
	if err := file.Close(); !errors.Is(err, ErrConflict) || files.content(path) != "theirs" {
		t.Errorf("%q, %v", files.content(path), err)
	}
	if err := file.Close(); !errors.Is(err, fs.ErrClosed) {
		t.Errorf("closing it again: %v", err)
	}
	if _, err := file.Write([]byte("x")); !errors.Is(err, fs.ErrClosed) {
		t.Errorf("writing after the end: %v", err)
	}
	if _, err := file.Read(make([]byte, 1)); !errors.Is(err, fs.ErrClosed) {
		t.Errorf("reading after the end: %v", err)
	}
	if _, err := file.Seek(0, io.SeekStart); !errors.Is(err, fs.ErrClosed) {
		t.Errorf("a seek after the end: %v", err)
	}
	if _, err := file.Stat(); !errors.Is(err, fs.ErrClosed) {
		t.Errorf("a stat after the end: %v", err)
	}

	// one that somebody made in the meantime
	if file, err = Open("/evs/family/new.md", "x"); err != nil {
		t.Fatal(err)
	}
	files.put("/evs/family/new.md", "theirs")
	if err := file.Close(); !errors.Is(err, ErrConflict) {
		t.Errorf("one that was made since: %v", err)
	}

	files.calls()
	if file, err = Open(path, "a"); err != nil {
		t.Fatal(err)
	}
	io.WriteString(file, "half of it")
	if asked := files.calls(); len(asked) != 1 {
		t.Errorf("a file that was given up made the calls %q", asked)
	}

	// the person says no to writing where the file is opened, not once the work is done
	files.refused["read"] = wire.CodeRefused
	if _, err := Open(path, "w"); !errors.Is(err, ErrRefused) {
		t.Errorf("%v", err)
	}
}

// What the standard library does with a file works on this one.
func TestAnOpenFileWorksWithTheLibrary(t *testing.T) {
	files := newTestFiles(t)
	files.put("visits.csv", "ada,3\nbo,4\n")
	in, err := Open("visits.csv")
	if err != nil {
		t.Fatal(err)
	}
	rows, err := csv.NewReader(in).ReadAll()
	if err != nil || len(rows) != 2 || rows[1][0] != "bo" {
		t.Errorf("%q, %v", rows, err)
	}
	if _, err := in.Seek(-5, io.SeekEnd); err != nil {
		t.Error(err)
	}
	if line, err := bufio.NewReader(in).ReadString('\n'); line != "bo,4\n" || err != nil {
		t.Errorf("the last line is %q, %v", line, err)
	}
	if _, err := in.Seek(-1, io.SeekStart); !errors.Is(err, ErrInvalid) {
		t.Errorf("a seek to before the start: %v", err)
	}
	out, err := Open("visits.json", "w+")
	if err != nil {
		t.Fatal(err)
	}
	if err := json.NewEncoder(out).Encode(rows); err != nil {
		t.Error(err)
	}
	// past the end, which leaves zeros in between as in any file
	if at, err := out.Seek(2, io.SeekCurrent); at != 27 || err != nil {
		t.Errorf("%d, %v", at, err)
	}
	io.WriteString(out, "!")
	if _, err := out.Seek(0, io.SeekStart); err != nil {
		t.Error(err)
	}
	if copied, err := io.Copy(io.Discard, out); copied != 28 || err != nil {
		t.Errorf("%d, %v", copied, err)
	}
	if err := out.Close(); err != nil || files.content("visits.json") != "[[\"ada\",\"3\"],[\"bo\",\"4\"]]\n\x00\x00!" {
		t.Errorf("%q, %v", files.content("visits.json"), err)
	}
}
