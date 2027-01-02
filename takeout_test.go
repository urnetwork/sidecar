//go:build !js && !sidecar_http && !ios_extension

package sidecar

import (
	"archive/zip"
	"bytes"
	"context"
	"encoding/csv"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"maps"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"testing"
	"time"
)

// A section over things that a test holds, by their keys within the section.
type testTakeoutSection struct {
	kind   TakeoutPartKind
	things map[string]*testTakeoutThing
	// called before each is written
	onWrite func(key string)
	// how often each was written
	written map[string]int
	// what a walk ends with, once for each, and what it says before its first thing
	walkErrs []error
	fails    func() error
	left     map[TakeoutLeftKind]int64
}

type testTakeoutThing struct {
	content string
	version int
	erased  int
	err     error
	table   bool
}

func newTestTakeoutSection(kind TakeoutPartKind, contents map[string]string) *testTakeoutSection {
	section := &testTakeoutSection{kind: kind, things: map[string]*testTakeoutThing{}, written: map[string]int{}}
	for key, content := range contents {
		section.things[key] = &testTakeoutThing{content: content}
	}
	return section
}

func (self *testTakeoutSection) partKind() TakeoutPartKind {
	return self.kind
}

func (self *testTakeoutSection) walk(ctx context.Context, walk takeoutWalk) error {
	if self.fails != nil {
		if err := self.fails(); err != nil {
			return err
		}
	}
	if err := walk.visit(takeoutPartReadme(self.kind)); err != nil {
		return err
	}
	for kind, count := range self.left {
		walk.leave(kind, count)
	}
	keys := slices.Collect(maps.Keys(self.things))
	slices.SortFunc(keys, func(a string, b string) int { return strings.Compare(takeoutPathKey(a), takeoutPathKey(b)) })
	for _, key := range keys {
		thing := self.things[key]
		if thing == nil {
			continue
		}
		if err := walk.visit(&takeoutItem{
			key: takeoutKey(self.kind, takeoutPathKey(key)), name: takeoutPartFolder(self.kind) + "/" + key, stamp: fmt.Sprint(thing.version), erased: fmt.Sprint(thing.erased), table: thing.table,
			byteCount: int64(len(thing.content)), time: time.Date(2026, 3, 4, 5, 6, 8, 0, time.UTC),
			write: func(ctx context.Context, out io.Writer) error {
				if self.onWrite != nil {
					self.onWrite(key)
				}
				thing := self.things[key]
				if thing == nil {
					return ErrEvsPathAbsent
				}
				if thing.err != nil {
					return thing.err
				}
				self.written[key] += 1
				_, err := io.WriteString(out, thing.content)
				return err
			},
		}); err != nil {
			return err
		}
	}
	if 0 < len(self.walkErrs) {
		err := self.walkErrs[0]
		self.walkErrs = self.walkErrs[1:]
		return err
	}
	return nil
}

// A takeout over sections, with a store of its own that outlives it.
type testTakeoutWorld struct {
	t        *testing.T
	store    SidecarStore
	memberId Id
	sections []*testTakeoutSection
	notes    int
	noteErr  error
	readOnly bool
}

// A store as the daemon gives its takeout, of a file class of its own.
func newTestTakeoutStore(t *testing.T) SidecarStore {
	t.Helper()
	store, err := newTestPagePresenceStore(t).Directory(takeoutStoreName, takeoutStoreName)
	if err != nil {
		t.Fatal(err)
	}
	return store
}

func newTestTakeoutWorld(t *testing.T, sections ...*testTakeoutSection) *testTakeoutWorld {
	return &testTakeoutWorld{t: t, store: newTestTakeoutStore(t), memberId: NewId(), sections: sections}
}

// A takeout as a process that has just started has it.
func (self *testTakeoutWorld) takeout() *Takeout {
	takeout := newTakeout(&Sidecar{clock: RealClock{}, log: NewNoopLogger()})
	takeout.settings = &takeoutSettings{firstWait: time.Millisecond, mostWait: time.Millisecond, waitLimit: time.Second, tryCount: 2, tellInterval: 0, stillLimit: sidecarTestTimeout}
	takeout.openStore = func() (SidecarStore, error) { return self.store, nil }
	takeout.networkName = func() string { return "home net" }
	takeout.member = func() (Id, bool) { return self.memberId, true }
	takeout.readOnly = func() bool { return self.readOnly }
	takeout.note = func(context.Context) error {
		if self.noteErr == nil {
			self.notes += 1
		}
		return self.noteErr
	}
	takeout.sections = func(ctx context.Context, logins bool) ([]takeoutSection, error) {
		sections := []takeoutSection{}
		for _, section := range self.sections {
			if section.kind != TakeoutPartLogins || logins {
				sections = append(sections, section)
			}
		}
		return sections, nil
	}
	self.t.Cleanup(takeout.close)
	return takeout
}

func testTakeoutPlace(t *testing.T, takeout *Takeout, dir string) *TakeoutPlace {
	t.Helper()
	place, err := takeout.DirPlace(dir)
	if err != nil {
		t.Fatal(err)
	}
	place.FreeByteCount = nil
	return place
}

// The files below dir, by their paths.
func testTakeoutFiles(t *testing.T, dir string) map[string]string {
	t.Helper()
	files := map[string]string{}
	if err := filepath.WalkDir(dir, func(path string, entry fs.DirEntry, err error) error {
		if err != nil || entry.IsDir() {
			return err
		}
		content, err := os.ReadFile(path)
		if err != nil {
			return err
		}
		name, err := filepath.Rel(dir, path)
		files[filepath.ToSlash(name)] = string(content)
		return err
	}); err != nil {
		t.Fatal(err)
	}
	return files
}

func testTakeoutStanding(t *testing.T, takeout *Takeout) *TakeoutStanding {
	t.Helper()
	standing, err := takeout.Standing(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	return standing
}

// Begins a copy and waits for its end, which has to be whole.
func testTakeoutWhole(t *testing.T, takeout *Takeout, place *TakeoutPlace) *TakeoutFinished {
	t.Helper()
	if err := takeout.Begin(context.Background(), &TakeoutArgs{Place: place, Consent: TakeoutConsentUnlock}); err != nil {
		t.Fatal(err)
	}
	if err := takeout.Wait(context.Background()); err != nil {
		t.Fatal(err)
	}
	standing := testTakeoutStanding(t, takeout)
	if standing.State != TakeoutDone || standing.Finished == nil || standing.Problem != TakeoutProblemNone {
		t.Fatalf("it stands at %+v", standing)
	}
	return standing.Finished
}

func TestTakeoutCopiesIntoAFolder(t *testing.T) {
	files := newTestTakeoutSection(TakeoutPartFiles, map[string]string{"Home/a.txt": "a", "Home/b/c.txt": "c", "Home/b.txt": "b", "Home/empty": ""})
	files.left = map[TakeoutLeftKind]int64{TakeoutLeftOldVersions: 7}
	mail := newTestTakeoutSection(TakeoutPartMail, map[string]string{"me@x/Inbox/1.eml": "Subject: hi\r\n\r\nhello"})
	world := newTestTakeoutWorld(t, files, mail)
	takeout := world.takeout()
	dir := t.TempDir()
	finished := testTakeoutWhole(t, takeout, testTakeoutPlace(t, takeout, dir))
	if filepath.Dir(finished.Path) != dir || !strings.HasPrefix(filepath.Base(finished.Path), "ur-takeout-home-net-") {
		t.Errorf("it is at %s", finished.Path)
	}
	copied := testTakeoutFiles(t, finished.Path)
	for name, content := range map[string]string{
		"Files/Home/a.txt": "a", "Files/Home/b/c.txt": "c", "Files/Home/b.txt": "b", "Files/Home/empty": "", "Mail/me@x/Inbox/1.eml": "Subject: hi\r\n\r\nhello",
	} {
		if held, ok := copied[name]; !ok || held != content {
			t.Errorf("%s has %q", name, held)
		}
	}
	if _, ok := copied[takeoutUnfinishedName]; ok {
		t.Error("a whole copy says that it isn't finished")
	}
	if readme := copied[takeoutReadmeName]; !strings.Contains(readme, "Files: 4,") || !strings.Contains(readme, "Mail: 1,") || !strings.Contains(readme, "about 7") {
		t.Errorf("the README says\n%s", readme)
	}
	rows, err := csv.NewReader(strings.NewReader(copied[takeoutIndexName])).ReadAll()
	if err != nil || len(rows) != 1+4+1+2 {
		t.Errorf("the index has %d lines: %v", len(rows), err)
	}
	// a file has its time in Sidecar, and is this user's alone
	info, err := os.Stat(filepath.Join(finished.Path, "Files", "Home", "a.txt"))
	if err != nil {
		t.Fatal(err)
	}
	if !info.ModTime().Equal(time.Date(2026, 3, 4, 5, 6, 8, 0, time.UTC)) || filepath.Separator == '/' && info.Mode().Perm() != 0o600 {
		t.Errorf("its time is %v and its mode %v", info.ModTime(), info.Mode())
	}
	if world.notes != 1 {
		t.Errorf("noted %d times", world.notes)
	}
	journal, err := newTakeoutJournal(world.store)
	if err != nil {
		t.Fatal(err)
	}
	if runs, _, err := journal.runs(); err != nil || len(runs) != 0 {
		t.Errorf("the journal still has %v: %v", runs, err)
	}
	// another one the same day gets a folder of its own
	if again := testTakeoutWhole(t, takeout, testTakeoutPlace(t, takeout, dir)); again.Path != finished.Path+"-2" {
		t.Errorf("the second is at %s", again.Path)
	}
}

// A copy stopped in its middle is gone on with by another process: what stands isn't copied again, what was removed
// meanwhile goes, and what changed is copied anew.
func TestTakeoutGoesOnAfterAStop(t *testing.T) {
	contents := map[string]string{}
	for index := range 3 * takeoutBatchCount {
		contents[fmt.Sprintf("f/%04d", index)] = strings.Repeat("x", index%50)
	}
	files := newTestTakeoutSection(TakeoutPartFiles, contents)
	world := newTestTakeoutWorld(t, files)
	first := world.takeout()
	dir := t.TempDir()
	stopAt := fmt.Sprintf("f/%04d", 2*takeoutBatchCount+10)
	files.onWrite = func(key string) {
		if key == stopAt {
			first.Cancel()
		}
	}
	if err := first.Begin(context.Background(), &TakeoutArgs{Place: testTakeoutPlace(t, first, dir), Consent: TakeoutConsentUnlock}); err != nil {
		t.Fatal(err)
	}
	if err := first.Wait(context.Background()); !errors.Is(err, context.Canceled) {
		t.Fatalf("it ended with %v", err)
	}
	standing := testTakeoutStanding(t, first)
	if standing.State != TakeoutStopped || standing.Problem != TakeoutProblemNone || standing.Copy.DoneCount < 2*takeoutBatchCount {
		t.Fatalf("it stands at %+v, %+v", standing, standing.Copy)
	}
	folder := filepath.Join(dir, standing.Copy.FolderName)
	if text, err := os.ReadFile(filepath.Join(folder, takeoutUnfinishedName)); err != nil || !bytes.Contains(text, []byte(standing.Copy.CopyId.String())) {
		t.Errorf("the stopped copy says %q: %v", text, err)
	}
	first.close()

	files.onWrite = nil
	delete(files.things, "f/0001")
	files.things["f/0002"] = &testTakeoutThing{content: "changed", version: 1}
	files.things["f/0003"].erased = 1
	second := world.takeout()
	if err := second.GoOn(context.Background(), &TakeoutArgs{Place: testTakeoutPlace(t, second, dir), Consent: TakeoutConsentWord}); err != nil {
		t.Fatal(err)
	}
	if err := second.Wait(context.Background()); err != nil {
		t.Fatal(err)
	}
	copied := testTakeoutFiles(t, folder)
	if _, ok := copied["Files/f/0001"]; ok {
		t.Error("what was removed is still in the copy")
	}
	if copied["Files/f/0002"] != "changed" || files.written["f/0003"] != 2 || files.written["f/0010"] != 1 {
		t.Errorf("0002 has %q, 0003 was written %d times and 0010 %d times", copied["Files/f/0002"], files.written["f/0003"], files.written["f/0010"])
	}
	for key, thing := range files.things {
		if copied["Files/"+key] != thing.content {
			t.Fatalf("%s has %q", key, copied["Files/"+key])
		}
	}
	if world.notes != 1 {
		t.Errorf("noted %d times", world.notes)
	}
}

// What is erased while the copy is made isn't in it, in a folder and in ZIP files, where the whole file is made again.
func TestTakeoutHasNothingErasedMeanwhile(t *testing.T) {
	for _, archiveByteCount := range []int64{0, 1 << 20} {
		size := fmt.Sprint(archiveByteCount)
		files := newTestTakeoutSection(TakeoutPartFiles, map[string]string{"a": "first", "b": "the erased secret", "c": "third", "d": "fourth"})
		world := newTestTakeoutWorld(t, files)
		takeout := world.takeout()
		files.onWrite = func(key string) {
			if key == "d" {
				delete(files.things, "b")
			}
		}
		place := testTakeoutPlace(t, takeout, t.TempDir())
		place.ArchiveByteCount = archiveByteCount
		copied := testTakeoutUnzipped(t, testTakeoutFiles(t, testTakeoutWhole(t, takeout, place).Path))
		if _, ok := copied["Files/b"]; ok || copied["Files/a"] != "first" || copied["Files/d"] != "fourth" {
			t.Errorf("%s: the copy has %v", size, slices.Sorted(maps.Keys(copied)))
		}
		for name, content := range copied {
			if strings.Contains(content, "the erased secret") {
				t.Errorf("%s: %s has what was erased", size, name)
			}
		}
	}
}

// The files in the ZIP files of a copy, beside its loose ones.
func testTakeoutUnzipped(t *testing.T, copied map[string]string) map[string]string {
	t.Helper()
	files := map[string]string{}
	for name, content := range copied {
		if !strings.HasSuffix(name, ".zip") {
			files[name] = content
			continue
		}
		archive, err := zip.NewReader(strings.NewReader(content), int64(len(content)))
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		for _, entry := range archive.File {
			reader, err := entry.Open()
			if err != nil {
				t.Fatal(err)
			}
			text, err := io.ReadAll(reader)
			reader.Close()
			if err != nil {
				t.Fatal(err)
			}
			if _, ok := files[entry.Name]; ok {
				t.Errorf("%s is there twice", entry.Name)
			}
			files[entry.Name] = string(text)
		}
	}
	return files
}

// ZIP files stay about their size, a thing that is larger has one of its own, and a stop in the middle leaves the whole
// ones alone.
func TestTakeoutArchivesGoOn(t *testing.T) {
	contents := map[string]string{"large": strings.Repeat("0123456789abcdef", takeoutAloneByteCount/16+1)}
	for index := range 40 {
		contents[fmt.Sprintf("f%02d", index)] = strings.Repeat(fmt.Sprintf("%02d", index), 8*1024)
	}
	files := newTestTakeoutSection(TakeoutPartFiles, contents)
	world := newTestTakeoutWorld(t, files)
	first := world.takeout()
	dir := t.TempDir()
	files.onWrite = func(key string) {
		if key == "f30" {
			first.Cancel()
		}
	}
	place := testTakeoutPlace(t, first, dir)
	place.ArchiveByteCount = 100 * 1024
	if err := first.Begin(context.Background(), &TakeoutArgs{Place: place, Consent: TakeoutConsentUnlock}); err != nil {
		t.Fatal(err)
	}
	if err := first.Wait(context.Background()); !errors.Is(err, context.Canceled) {
		t.Fatalf("it ended with %v", err)
	}
	first.close()
	files.onWrite = nil
	second := world.takeout()
	place = testTakeoutPlace(t, second, dir)
	place.ArchiveByteCount = 100 * 1024
	if err := second.GoOn(context.Background(), &TakeoutArgs{Place: place, Consent: TakeoutConsentUnlock}); err != nil {
		t.Fatal(err)
	}
	if err := second.Wait(context.Background()); err != nil {
		t.Fatal(err)
	}
	if files.written["f05"] != 1 {
		t.Errorf("a thing of a whole archive was written %d times", files.written["f05"])
	}
	copied := testTakeoutUnzipped(t, testTakeoutFiles(t, testTakeoutStanding(t, second).Finished.Path))
	for key, content := range contents {
		if copied["Files/"+key] != content {
			t.Errorf("%s has %d bytes of %d", key, len(copied["Files/"+key]), len(content))
		}
	}
	if _, ok := copied[takeoutReadmeName]; !ok {
		t.Error("no README.txt beside the archives")
	}
}

// One thing that can't be read, and one part that can't, are said, and the rest is copied.
func TestTakeoutSaysWhatItCouldNotRead(t *testing.T) {
	files := newTestTakeoutSection(TakeoutPartFiles, map[string]string{"a": "a", "b": "b"})
	files.things["b"].err = errors.New("a seal that doesn't open")
	mail := newTestTakeoutSection(TakeoutPartMail, map[string]string{"1.eml": "one"})
	for range 100 {
		mail.walkErrs = append(mail.walkErrs, errors.New("a mailbox that doesn't open"))
	}
	world := newTestTakeoutWorld(t, files, mail)
	takeout := world.takeout()
	finished := testTakeoutWhole(t, takeout, testTakeoutPlace(t, takeout, t.TempDir()))
	copied := testTakeoutFiles(t, finished.Path)
	if _, ok := copied["Files/b"]; ok || copied["Files/a"] != "a" || finished.UnreadCount != 1 {
		t.Errorf("%d unread, and the copy has %v", finished.UnreadCount, slices.Sorted(maps.Keys(copied)))
	}
	if len(finished.Missing) != 1 || finished.MissingCount != 1 || *finished.Missing[0] != (TakeoutMissing{PartKind: TakeoutPartMail}) {
		t.Errorf("%d missing: %+v", finished.MissingCount, finished.Missing)
	}
	for name, says := range map[string][]string{
		takeoutReadmeName: {"a seal that doesn't open", "THIS COPY ISN'T COMPLETE", "    Mail\r\n"}, takeoutIndexName: {"a seal that doesn't open", "a mailbox that doesn't open"},
	} {
		for _, said := range says {
			if !strings.Contains(copied[name], said) {
				t.Errorf("%s doesn't say %q\n%s", name, said, copied[name])
			}
		}
	}
}

// A part that can't be read any more is neither whole nor gone: what was copied of it stays, and the copy says how much of
// it isn't there.
func TestTakeoutKeepsWhatItCannotTell(t *testing.T) {
	for _, archiveByteCount := range []int64{0, 8} {
		size := fmt.Sprint(archiveByteCount)
		files := newTestTakeoutSection(TakeoutPartFiles, map[string]string{"a": "a", "b": "b"})
		mail := newTestTakeoutSection(TakeoutPartMail, map[string]string{"1.eml": "the first", "2.eml": "the second", "3.eml": "the third"})
		world := newTestTakeoutWorld(t, files, mail)
		takeout := world.takeout()
		place := testTakeoutPlace(t, takeout, t.TempDir())
		place.ArchiveByteCount = archiveByteCount
		mail.onWrite = func(key string) {
			if key == "3.eml" {
				takeout.Cancel()
			}
		}
		if err := takeout.Begin(context.Background(), &TakeoutArgs{Place: place, Consent: TakeoutConsentUnlock}); err != nil {
			t.Fatal(size+":", err)
		}
		if err := takeout.Wait(context.Background()); !errors.Is(err, context.Canceled) {
			t.Fatalf("%s: it ended with %v", size, err)
		}
		delete(files.things, "b")
		mail.fails = func() error { return errors.New("a mailbox that doesn't open") }
		if err := takeout.GoOn(context.Background(), &TakeoutArgs{Place: place, Consent: TakeoutConsentUnlock}); err != nil {
			t.Fatal(size+":", err)
		}
		if err := takeout.Wait(context.Background()); err != nil {
			t.Fatal(size+":", err)
		}
		finished := testTakeoutStanding(t, takeout).Finished
		copied := testTakeoutUnzipped(t, testTakeoutFiles(t, finished.Path))
		if _, ok := copied["Files/b"]; ok || copied["Files/a"] != "a" || copied["Mail/1.eml"] != "the first" || copied["Mail/2.eml"] != "the second" {
			t.Errorf("%s: the copy has %v", size, slices.Sorted(maps.Keys(copied)))
		}
		if len(finished.Missing) != 1 || finished.Missing[0].PartKind != TakeoutPartMail || finished.Missing[0].Name != "" || finished.Missing[0].Count != 1 {
			t.Errorf("%s: missing are %+v", size, finished.Missing)
		}
	}
}

// A component that closes with the process isn't one without anything: a copy that is at its last sweep waits for it, and
// stops where that is the end.
func TestTakeoutIsNotDoneWithoutAPartThatCloses(t *testing.T) {
	for _, err := range []error{fmt.Errorf("%w: session: %w", ErrComputeComponentUnavailable, ErrSidecarClosed), ErrSidecarStoreLocked} {
		walk := newTestTakeoutWalk()
		if ended := takeoutNoComponent(walk, TakeoutPartSessions, err); !takeoutAway(ended) || len(walk.unreads) != 0 {
			t.Errorf("%v: %v, %d said", err, ended, len(walk.unreads))
		}
	}
	walk := newTestTakeoutWalk()
	if err := takeoutNoComponent(walk, TakeoutPartSessions, ErrComputeComponentUnavailable); err != nil || len(walk.unreads) != 1 || !walk.unreads[0].many {
		t.Errorf("a build without one: %v, %d said", err, len(walk.unreads))
	}

	files := newTestTakeoutSection(TakeoutPartFiles, map[string]string{"a": "a"})
	sessions := newTestTakeoutSection(TakeoutPartSessions, map[string]string{"1.md": "what was said"})
	world := newTestTakeoutWorld(t, files, sessions)
	takeout := world.takeout()
	takeout.settings.waitLimit = sidecarTestTimeout
	place := testTakeoutPlace(t, takeout, t.TempDir())
	closed := false
	sessions.fails = func() error {
		if !closed && sessions.written["1.md"] == 0 {
			return nil
		}
		// the last sweep: the process ends
		if closed {
			takeout.Cancel()
		}
		closed = true
		return errTakeoutAway
	}
	if err := takeout.Begin(context.Background(), &TakeoutArgs{Place: place, Consent: TakeoutConsentUnlock}); err != nil {
		t.Fatal(err)
	}
	if err := takeout.Wait(context.Background()); !errors.Is(err, context.Canceled) {
		t.Fatalf("it ended with %v", err)
	}
	standing := testTakeoutStanding(t, takeout)
	if copied := testTakeoutFiles(t, filepath.Join(place.Path, standing.Copy.FolderName)); standing.State != TakeoutStopped || copied["Sessions/1.md"] != "what was said" {
		t.Errorf("it stands at %+v with %v", standing, slices.Sorted(maps.Keys(copied)))
	}
}

// Where people go on working the copy ends all the same, with what changes at the last moment as it was copied. What is
// erased in the last pass isn't in it.
func TestTakeoutSettles(t *testing.T) {
	for _, archiveByteCount := range []int64{0, 1 << 20} {
		size := fmt.Sprint(archiveByteCount)
		func() {
			files := newTestTakeoutSection(TakeoutPartFiles, map[string]string{"a secret": "the erased secret", "busy": "busy", "still": "still"})
			world := newTestTakeoutWorld(t, files)
			takeout := world.takeout()
			files.onWrite = func(key string) {
				if key != "busy" {
					return
				}
				files.things[key].version += 1
				if files.written[key] == takeoutRoundCount-1 {
					delete(files.things, "a secret")
				}
			}
			place := testTakeoutPlace(t, takeout, t.TempDir())
			place.ArchiveByteCount = archiveByteCount
			copied := testTakeoutUnzipped(t, testTakeoutFiles(t, testTakeoutWhole(t, takeout, place).Path))
			if _, ok := copied["Files/a secret"]; ok || copied["Files/busy"] != "busy" || copied["Files/still"] != "still" {
				t.Errorf("%s: the copy has %v", size, slices.Sorted(maps.Keys(copied)))
			}
			if count := files.written["busy"]; takeoutMostRoundCount < count {
				t.Errorf("%s: what changes all the time was copied %d times", size, count)
			}
		}()
	}
}

// A table of many things is in the copy as it is at the end, however busy the network is: a login that is deleted while the
// last round still copies something else is not in it. Nor is what goes just before the last pass.
func TestTakeoutSettlesWithNoOldTable(t *testing.T) {
	for _, archiveByteCount := range []int64{0, 1 << 20} {
		size := fmt.Sprint(archiveByteCount)
		files := newTestTakeoutSection(TakeoutPartFiles, map[string]string{"busy": "busy", "letter": "letter", "zz": "zz"})
		files.things["list"] = &testTakeoutThing{content: "kept\na secret\n", table: true}
		files.things["roll"] = &testTakeoutThing{content: "kept\nanother secret\n", table: true}
		world := newTestTakeoutWorld(t, files)
		takeout := world.takeout()
		files.onWrite = func(key string) {
			switch key {
			case "busy":
				files.things["busy"].version += 1
				files.things["list"].version += 1
			case "zz":
				// the round wrote the list already
				files.things["zz"].version += 1
				if files.written["zz"] == takeoutRoundCount-1 {
					files.things["list"] = &testTakeoutThing{content: "kept\n", version: 100, table: true}
					files.things["new"] = &testTakeoutThing{content: "new"}
				}
			}
		}
		walkCount := 0
		files.fails = func() error {
			if files.written["zz"] == takeoutRoundCount {
				// the sweep that settles, and then the last pass
				if walkCount += 1; walkCount == 2 {
					files.things["roll"] = &testTakeoutThing{content: "kept\n", version: 100, table: true}
					delete(files.things, "letter")
				}
			}
			return nil
		}
		place := testTakeoutPlace(t, takeout, t.TempDir())
		place.ArchiveByteCount = archiveByteCount
		finished := testTakeoutWhole(t, takeout, place)
		copied := testTakeoutUnzipped(t, testTakeoutFiles(t, finished.Path))
		if copied["Files/list"] != "kept\n" || copied["Files/roll"] != "kept\n" || copied["Files/busy"] != "busy" || copied["Files/zz"] != "zz" {
			t.Errorf("%s: the list is %q, the roll %q, and the copy has %v", size, copied["Files/list"], copied["Files/roll"], slices.Sorted(maps.Keys(copied)))
		}
		if _, ok := copied["Files/letter"]; ok || walkCount < 2 {
			t.Errorf("%s: the letter is in the copy: %t, after %d more walks", size, ok, walkCount)
		}
		if files.written["zz"] != takeoutRoundCount {
			t.Errorf("%s: zz was copied %d times", size, files.written["zz"])
		}
	}
}

// What can't be read is said once, however often the walk of its part begins anew.
func TestTakeoutSaysWhatIsUnreadOnce(t *testing.T) {
	walk := &takeoutWalking{}
	for range 3 {
		walk.unread("1/a", "a", errors.New("a seal that doesn't open"))
		walk.missing("1/b/", "b", 2, errors.New("a folder that doesn't open"))
		walk.unknown("1/b/")
	}
	if len(walk.unreads) != 3 {
		t.Errorf("it says %d things", len(walk.unreads))
	}
}

// The process ends after the last file was written and before this device knows it: the copy goes on and is whole.
func TestTakeoutEndsAfterItsLastFile(t *testing.T) {
	files := newTestTakeoutSection(TakeoutPartFiles, map[string]string{"a": "a"})
	world := newTestTakeoutWorld(t, files)
	first := world.takeout()
	dir := t.TempDir()
	finished := testTakeoutWhole(t, first, testTakeoutPlace(t, first, dir))
	if err := first.change(func(state *takeoutState) {
		*state = takeoutState{Copy: &TakeoutCopy{CopyId: finished.CopyId, PlaceId: dir, FolderName: filepath.Base(finished.Path)}, MemberId: world.memberId, Path: dir}
	}); err != nil {
		t.Fatal(err)
	}
	first.close()
	second := world.takeout()
	if err := second.GoOn(context.Background(), &TakeoutArgs{Place: testTakeoutPlace(t, second, dir), Consent: TakeoutConsentUnlock}); err != nil {
		t.Fatal(err)
	}
	if err := second.Wait(context.Background()); err != nil {
		t.Fatalf("it doesn't go on: %v", err)
	}
	copied := testTakeoutFiles(t, testTakeoutStanding(t, second).Finished.Path)
	if _, ok := copied[takeoutUnfinishedName]; ok || copied["Files/a"] != "a" {
		t.Errorf("the copy has %v", slices.Sorted(maps.Keys(copied)))
	}
}

// Letting go of a stopped copy and going on with it can't both happen.
func TestTakeoutClearsAlone(t *testing.T) {
	files := newTestTakeoutSection(TakeoutPartFiles, map[string]string{"a": "a"})
	world := newTestTakeoutWorld(t, files)
	takeout := world.takeout()
	place := testTakeoutPlace(t, takeout, t.TempDir())
	files.onWrite = func(string) { takeout.Cancel() }
	if err := takeout.Begin(context.Background(), &TakeoutArgs{Place: place, Consent: TakeoutConsentUnlock}); err != nil {
		t.Fatal(err)
	}
	takeout.Wait(context.Background())
	files.onWrite = nil
	release, ok := takeout.alone()
	if !ok {
		t.Fatal("a stopped copy still runs")
	}
	if err := takeout.GoOn(context.Background(), &TakeoutArgs{Place: place, Consent: TakeoutConsentUnlock}); TakeoutProblemOf(err) != TakeoutProblemBusy {
		t.Errorf("it goes on while it is let go of: %v", err)
	}
	release()
	if err := takeout.ClearStopped(context.Background()); err != nil {
		t.Fatal(err)
	}
	if err := takeout.GoOn(context.Background(), &TakeoutArgs{Place: place, Consent: TakeoutConsentUnlock}); TakeoutProblemOf(err) != TakeoutProblemUnavailable {
		t.Errorf("it goes on after it was let go of: %v", err)
	}
	if standing := testTakeoutStanding(t, takeout); standing.Copy != nil {
		t.Errorf("it stands at %+v", standing)
	}
}

// A write that hangs, as to a network drive that is gone, holds no lock up, and says nothing in the store of the network
// that is open afterwards.
func TestTakeoutLocksPastAWriteThatHangs(t *testing.T) {
	files := newTestTakeoutSection(TakeoutPartFiles, map[string]string{"a": "a"})
	world := newTestTakeoutWorld(t, files)
	takeout := world.takeout()
	takeout.settings.stillLimit = 10 * time.Millisecond
	hangs, writes := make(chan struct{}), make(chan struct{})
	files.onWrite = func(string) {
		close(writes)
		<-hangs
	}
	if err := takeout.Begin(context.Background(), &TakeoutArgs{Place: testTakeoutPlace(t, takeout, t.TempDir()), Consent: TakeoutConsentUnlock}); err != nil {
		t.Fatal(err)
	}
	<-writes
	takeout.stateLock.Lock()
	done := takeout.running.done
	takeout.stateLock.Unlock()
	takeout.locked()
	world.store = newTestTakeoutStore(t)
	if _, err := takeout.Standing(context.Background()); TakeoutProblemOf(err) != TakeoutProblemLocked {
		t.Errorf("the other network's copy is read while the first one's still writes: %v", err)
	}
	close(hangs)
	<-done
	if kept, err := world.store.List(""); err != nil || len(kept) != 0 {
		t.Errorf("the other network's store has %d files: %v", len(kept), err)
	}
	if standing := testTakeoutStanding(t, takeout); standing.State != TakeoutIdle || standing.Copy != nil {
		t.Errorf("it stands at %+v", standing)
	}
}

// Files that were handed out, as a browser's downloads, can't be taken back. What changed since goes into another one, and
// the copy says so.
func TestTakeoutGoesOnBesideFilesThatWereHandedOut(t *testing.T) {
	files := newTestTakeoutSection(TakeoutPartFiles, map[string]string{"a": "the first", "b": "the second", "c": "the third"})
	world := newTestTakeoutWorld(t, files)
	takeout := world.takeout()
	place := testTakeoutPlace(t, takeout, t.TempDir())
	place.Folder, place.ArchiveByteCount = struct{ StorageFolder }{StorageFolder: place.Folder}, 8
	files.onWrite = func(key string) {
		if key == "c" {
			takeout.Cancel()
		}
	}
	if err := takeout.Begin(context.Background(), &TakeoutArgs{Place: place, Consent: TakeoutConsentUnlock}); err != nil {
		t.Fatal(err)
	}
	if err := takeout.Wait(context.Background()); !errors.Is(err, context.Canceled) {
		t.Fatalf("it ended with %v", err)
	}
	files.onWrite = nil
	files.things["a"] = &testTakeoutThing{content: "the first, changed", version: 1}
	if err := takeout.GoOn(context.Background(), &TakeoutArgs{Place: place, Consent: TakeoutConsentUnlock}); err != nil {
		t.Fatal(err)
	}
	if err := takeout.Wait(context.Background()); err != nil {
		t.Fatalf("it doesn't go on: %v", err)
	}
	finished := testTakeoutStanding(t, takeout).Finished
	copied := testTakeoutFiles(t, finished.Path)
	rows, err := csv.NewReader(strings.NewReader(copied[takeoutIndexName])).ReadAll()
	if err != nil {
		t.Fatal(err)
	}
	for _, row := range rows {
		if row[1] != "Files/a" {
			continue
		}
		if archive := testTakeoutUnzipped(t, map[string]string{row[5]: copied[row[5]]}); archive["Files/a"] != "the first, changed" {
			t.Errorf("%s has %q", row[5], archive["Files/a"])
		}
	}
	if files.written["b"] != 1 || !strings.Contains(copied[takeoutReadmeName], "after their ZIP file was saved") {
		t.Errorf("b was written %d times, and the README says\n%s", files.written["b"], copied[takeoutReadmeName])
	}
}

// Who may begin and go on: a typed word gives no logins, also not to a copy that began with them, and a copy is its own
// member's.
func TestTakeoutConsent(t *testing.T) {
	files := newTestTakeoutSection(TakeoutPartFiles, map[string]string{"a": "a"})
	logins := newTestTakeoutSection(TakeoutPartLogins, map[string]string{"logins.csv": "a password"})
	world := newTestTakeoutWorld(t, files, logins)
	takeout := world.takeout()
	dir := t.TempDir()
	place := testTakeoutPlace(t, takeout, dir)
	for _, args := range []*TakeoutArgs{
		{Place: place}, {Place: place, Consent: "yes"}, {Place: place, Consent: TakeoutConsentWord, Logins: true},
	} {
		if err := takeout.Begin(context.Background(), args); TakeoutProblemOf(err) != TakeoutProblemUnlock {
			t.Errorf("%q with logins %t: %v", args.Consent, args.Logins, err)
		}
	}
	if len(testTakeoutFiles(t, dir)) != 0 {
		t.Fatal("a refused copy wrote something")
	}
	files.onWrite = func(string) { takeout.Cancel() }
	if err := takeout.Begin(context.Background(), &TakeoutArgs{Place: place, Consent: TakeoutConsentUnlock, Logins: true}); err != nil {
		t.Fatal(err)
	}
	takeout.Wait(context.Background())
	files.onWrite = nil
	if err := takeout.GoOn(context.Background(), &TakeoutArgs{Place: place, Consent: TakeoutConsentWord}); TakeoutProblemOf(err) != TakeoutProblemUnlock {
		t.Errorf("a word goes on with a copy that has logins: %v", err)
	}
	memberId := world.memberId
	world.memberId = NewId()
	if err := takeout.GoOn(context.Background(), &TakeoutArgs{Place: place, Consent: TakeoutConsentUnlock}); TakeoutProblemOf(err) != TakeoutProblemUnavailable {
		t.Errorf("another member goes on with it: %v", err)
	}
	world.memberId = memberId
	if err := takeout.Begin(context.Background(), &TakeoutArgs{Place: place, Consent: TakeoutConsentUnlock}); TakeoutProblemOf(err) != TakeoutProblemBusy {
		t.Errorf("a second copy begins over the first: %v", err)
	}
	other := testTakeoutPlace(t, takeout, t.TempDir())
	if err := takeout.GoOn(context.Background(), &TakeoutArgs{Place: other, Consent: TakeoutConsentUnlock}); err != nil {
		t.Fatal(err)
	}
	if err := takeout.Wait(context.Background()); TakeoutProblemOf(err) != TakeoutProblemFolderOther {
		t.Errorf("it goes on in another folder: %v", err)
	}
	if standing := testTakeoutStanding(t, takeout); standing.State != TakeoutStopped || standing.Problem != TakeoutProblemFolderOther {
		t.Errorf("it stands at %+v", standing)
	}
}

// A network that is only read, whose record takes no entry now, is copied all the same, and the note is tried again.
func TestTakeoutNotesLater(t *testing.T) {
	files := newTestTakeoutSection(TakeoutPartFiles, map[string]string{"a": "a"})
	world := newTestTakeoutWorld(t, files)
	world.readOnly, world.noteErr = true, errors.New("no log takes it")
	takeout := world.takeout()
	place := testTakeoutPlace(t, takeout, t.TempDir())
	files.onWrite = func(string) { takeout.Cancel() }
	if err := takeout.Begin(context.Background(), &TakeoutArgs{Place: place, Consent: TakeoutConsentUnlock}); err != nil {
		t.Fatal(err)
	}
	takeout.Wait(context.Background())
	files.onWrite, world.noteErr = nil, nil
	if err := takeout.GoOn(context.Background(), &TakeoutArgs{Place: place, Consent: TakeoutConsentUnlock}); err != nil {
		t.Fatal(err)
	}
	if err := takeout.Wait(context.Background()); err != nil {
		t.Fatal(err)
	}
	if standing := testTakeoutStanding(t, takeout); standing.State != TakeoutDone || !standing.ReadOnly || world.notes != 1 {
		t.Errorf("%d notes, and it stands at %+v", world.notes, standing)
	}
}

func TestTakeoutNoRoom(t *testing.T) {
	files := newTestTakeoutSection(TakeoutPartFiles, map[string]string{"a": strings.Repeat("a", 100_000)})
	world := newTestTakeoutWorld(t, files)
	takeout := world.takeout()
	place := testTakeoutPlace(t, takeout, t.TempDir())
	place.FreeByteCount = func() int64 { return 50_000 }
	room, err := takeout.Room(context.Background(), place, false)
	if err != nil || room.Fits() || room.NeedByteCount < 100_000 {
		t.Fatalf("the room is %+v: %v", room, err)
	}
	if err := takeout.Begin(context.Background(), &TakeoutArgs{Place: place, Consent: TakeoutConsentUnlock}); err != nil {
		t.Fatal(err)
	}
	if err := takeout.Wait(context.Background()); TakeoutProblemOf(err) != TakeoutProblemNoRoom {
		t.Errorf("it ended with %v", err)
	}
	if files.written["a"] != 0 {
		t.Error("it was written into a place without room")
	}
}

// A disk as the takeout sees one, and what takes it out while files on it are open, leaving the folder that it was mounted
// at where that stays. On Windows, where a folder with an open file in it is not renamed, the disk has a drive letter,
// which another and empty disk has afterwards where the mount point stays.
func newTestTakeoutDisk(t *testing.T) (string, func(mountPointStays bool) error) {
	t.Helper()
	base := t.TempDir()
	disk, other := filepath.Join(base, "disk"), filepath.Join(base, "other")
	if err := os.Mkdir(disk, 0o700); err != nil {
		t.Fatal(err)
	}
	if runtime.GOOS != "windows" {
		return disk, func(mountPointStays bool) error {
			if err := os.Rename(disk, filepath.Join(base, "taken out")); err != nil || !mountPointStays {
				return err
			}
			return os.Mkdir(disk, 0o700)
		}
	}
	if err := os.Mkdir(other, 0o700); err != nil {
		t.Fatal(err)
	}
	for letter := 'Z'; 'D' <= letter; letter-- {
		drive := string(letter) + ":"
		if _, err := os.Stat(drive + `\`); err == nil || exec.Command("subst", drive, disk).Run() != nil {
			continue
		}
		t.Cleanup(func() { exec.Command("subst", drive, "/D").Run() })
		return drive + `\`, func(mountPointStays bool) error {
			if err := exec.Command("subst", drive, "/D").Run(); err != nil || !mountPointStays {
				return err
			}
			return exec.Command("subst", drive, other).Run()
		}
	}
	t.Fatal("no drive letter is free")
	return "", nil
}

// A disk that is taken out leaves the folder it was mounted at, on the computer's own disk: nothing is written there.
func TestTakeoutStopsWhereThePlaceIsGone(t *testing.T) {
	for _, mountPointStays := range []bool{false, true} {
		stays := fmt.Sprintf("the mount point stays: %t", mountPointStays)
		func() {
			files := newTestTakeoutSection(TakeoutPartFiles, map[string]string{"a": "a", "b": "b", "c": "c"})
			world := newTestTakeoutWorld(t, files)
			takeout := world.takeout()
			dir, takeOut := newTestTakeoutDisk(t)
			files.onWrite = func(key string) {
				if key != "a" {
					return
				}
				files.onWrite = nil
				if err := takeOut(mountPointStays); err != nil {
					t.Error(stays+":", err)
				}
			}
			if err := takeout.Begin(context.Background(), &TakeoutArgs{Place: testTakeoutPlace(t, takeout, dir), Consent: TakeoutConsentUnlock}); err != nil {
				t.Fatal(stays+":", err)
			}
			if err := takeout.Wait(context.Background()); TakeoutProblemOf(err) != TakeoutProblemFolderGone {
				t.Errorf("%s: it ended with %v", stays, err)
			}
			if mountPointStays {
				if left := testTakeoutFiles(t, dir); len(left) != 0 {
					t.Errorf("%s: the empty mount point has %v", stays, slices.Sorted(maps.Keys(left)))
				}
			} else if _, err := os.Stat(dir); !errors.Is(err, fs.ErrNotExist) {
				t.Errorf("%s: the place was made again: %v", stays, err)
			}
		}()
	}
}

// The place is the folder that was picked: another one that stands at its path before the first file, as on a disk put in
// since, takes nothing.
func TestTakeoutPlaceIsTheFolderPicked(t *testing.T) {
	world := newTestTakeoutWorld(t, newTestTakeoutSection(TakeoutPartFiles, map[string]string{"a": "a"}))
	takeout := world.takeout()
	dir := filepath.Join(t.TempDir(), "disk")
	if err := os.Mkdir(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	place := testTakeoutPlace(t, takeout, dir)
	if err := errors.Join(os.Rename(dir, dir+" taken out"), os.Mkdir(dir, 0o700)); err != nil {
		t.Fatal(err)
	}
	err := takeout.Begin(context.Background(), &TakeoutArgs{Place: place, Consent: TakeoutConsentUnlock})
	if err == nil {
		err = takeout.Wait(context.Background())
	}
	if TakeoutProblemOf(err) != TakeoutProblemFolderGone {
		t.Errorf("it ended with %v", err)
	}
	if left := testTakeoutFiles(t, dir); len(left) != 0 {
		t.Errorf("the other folder has %v", slices.Sorted(maps.Keys(left)))
	}
}

// A section that breaks its order would have a thing pass for copied.
func TestTakeoutRefusesAnotherOrder(t *testing.T) {
	world := newTestTakeoutWorld(t, newTestTakeoutSection(TakeoutPartMail, map[string]string{"a": "a"}), newTestTakeoutSection(TakeoutPartFiles, map[string]string{"a": "a"}))
	takeout := world.takeout()
	if err := takeout.Begin(context.Background(), &TakeoutArgs{Place: testTakeoutPlace(t, takeout, t.TempDir()), Consent: TakeoutConsentUnlock}); err != nil {
		t.Fatal(err)
	}
	if err := takeout.Wait(context.Background()); !errors.Is(err, errTakeoutOrder) {
		t.Errorf("it ended with %v", err)
	}
}

func TestTakeoutNames(t *testing.T) {
	names := newTakeoutNames()
	seen := map[string]string{}
	for _, path := range []string{
		"a/b", "a/B", "../up", "a/..", "a/./b", "con", "NUL.txt", "a:b", "a?b", "a\\b", "end.", "end ", "end", " end", "x\x00y", "x\xffy",
		strings.Repeat("ü", 200) + ".txt", strings.Repeat("ü", 201) + ".txt", "",
	} {
		name := names.path(path)
		if name != names.path(path) {
			t.Errorf("%q has two names", path)
		}
		if other, ok := seen[strings.ToLower(name)]; ok {
			t.Errorf("%q and %q are both %q", path, other, name)
		}
		seen[strings.ToLower(name)] = path
		if !filepath.IsLocal(name) || strings.ContainsAny(name, "\x00\\:?") {
			t.Errorf("%q is %q", path, name)
		}
		for part := range strings.SplitSeq(name, "/") {
			if part == "" || part == "." || part == ".." || takeoutNamePartByteCount < len(part) || strings.TrimRight(part, ". ") != part {
				t.Errorf("%q has the part %q", path, part)
			}
		}
	}
	if name := names.path("plain/name.txt"); name != "plain/name.txt" {
		t.Errorf("a plain name became %q", name)
	}
}
