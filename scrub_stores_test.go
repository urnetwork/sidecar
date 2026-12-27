//go:build !ios_extension && !sidecar_http && !js && !ios && !android && !sdk_mobile_bind

// SCRUB-8 on fixture homes (DESIGN-COMPUTE §37.13; D-SCRUB-8): every file here is made up under the test's own folder,
// and no harness's real folder is named or read.

package sidecar

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"
)

// The versions the fixtures' harnesses name, each a family this release pins.
const (
	testStoreClaudeVersion = "2.1.334"
	testStoreCodexVersion  = "0.172.0"
)

// A clock a test moves by hand, its timers run by the test.
type testStoreClock struct {
	stateLock sync.Mutex
	now       time.Time
	due       []func()
}

// See Clock.
func (self *testStoreClock) Now() time.Time {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	return self.now
}

// See Clock. Nothing here waits on it.
func (self *testStoreClock) After(timeout time.Duration) <-chan time.Time {
	return make(chan time.Time)
}

// See Clock. The test runs what is due with run.
func (self *testStoreClock) AfterFunc(timeout time.Duration, function func()) (stop func() bool) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.due = append(self.due, function)
	return func() bool { return false }
}

// Moves the clock and runs every timer armed before.
func (self *testStoreClock) run(by time.Duration) {
	due := func() []func() {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		self.now = self.now.Add(by)
		due := self.due
		self.due = nil
		return due
	}()
	for _, function := range due {
		function()
	}
}

// A process table of the test's own.
type testStoreProcesses map[int]int64

// See ProcessTable.
func (self testStoreProcesses) Process(pid int) (*ProcessInfo, error) {
	start, ok := self[pid]
	if !ok {
		return nil, ErrProcessUnknown
	}
	return &ProcessInfo{Identity: ProcessIdentity{Pid: pid, StartMillis: start}}, nil
}

// The harnesses' homes of one test, the list and the stores over them.
type testStoreWorld struct {
	t         *testing.T
	folder    string
	clock     *testStoreClock
	processes testStoreProcesses
	list      *RedactionList
	stores    *redactionStores
	// ends the stores, as their daemon's end does
	stop   func()
	sealed SidecarStore
	// what the world shares with another network's, nil for one alone
	homes *HarnessHomes
	// what another program has open, by path
	open map[string]bool
	// each file as its harness wrote it
	written map[string][]byte
}

// A world with nothing in it.
func newTestStoreWorld(t *testing.T) *testStoreWorld {
	t.Helper()
	world := &testStoreWorld{t: t, folder: t.TempDir(), clock: &testStoreClock{now: time.Date(2026, 12, 17, 9, 0, 0, 0, time.UTC)},
		processes: testStoreProcesses{}, open: map[string]bool{}, written: map[string][]byte{}}
	world.list = newTestRedactionList(t, &testRedactionListStore{}, 8)
	sealed, err := evsTestDiskStore(t).Directory(redactionDirectoryName, redactionStoreClass)
	if err != nil {
		t.Fatal(err)
	}
	world.sealed = sealed
	world.restart()
	return world
}

// Builds the stores again over the same sealed directory, as a daemon's restart does.
func (self *testStoreWorld) restart() {
	self.t.Helper()
	if self.stop != nil {
		self.stop()
	}
	ctx, stop := context.WithCancel(self.t.Context())
	self.stop = stop
	stores, err := newRedactionStores(redactionStoresArgs{clock: self.clock, log: NewNoopLogger(), list: self.list, homes: self.homes, ctx: ctx,
		store: func() (SidecarStore, error) { return self.sealed, nil }})
	if err != nil {
		self.t.Fatal(err)
	}
	stores.processes = self.processes
	stores.openElsewhere = func(name string) (bool, bool) { return self.open[name], true }
	self.stores = stores
}

// Writes one file of a harness's, an hour old and read-only to others, and answers its path.
func (self *testStoreWorld) write(name string, content string) string {
	self.t.Helper()
	file := filepath.Join(self.folder, filepath.FromSlash(name))
	hourAgo := self.clock.Now().Add(-time.Hour)
	if err := errors.Join(os.MkdirAll(filepath.Dir(file), 0o700), os.WriteFile(file, []byte(content), 0o640), os.Chtimes(file, hourAgo, hourAgo)); err != nil {
		self.t.Fatal(err)
	}
	self.written[file] = []byte(content)
	return file
}

// One hook of a session's.
func (self *testStoreWorld) note(harness string, session string, transcript string, pid int, ended bool) {
	self.t.Helper()
	if err := self.stores.note(&HarnessStoreSession{Harness: harness, SessionId: session, TranscriptPath: transcript,
		Process: ProcessIdentity{Pid: pid, StartMillis: self.processes[pid]}, Processes: self.processes, Ended: ended}); err != nil {
		self.t.Fatal(err)
	}
}

// Redacts value and answers its entry and marker.
func (self *testStoreWorld) redact(value string) (string, string) {
	self.t.Helper()
	decided, err := self.list.Redact([]byte(value))
	if err != nil {
		self.t.Fatal(err)
	}
	return decided.EntryIds[0], "[REDACTED:redact:" + decided.EntryIds[0][:8] + "]"
}

// Searches for the entries.
func (self *testStoreWorld) find(entryIds ...string) *RedactionStoresView {
	self.t.Helper()
	view, err := self.stores.find(self.t.Context(), entryIds, time.Minute)
	if err != nil {
		self.t.Fatal(err)
	}
	return view
}

// The person's answer for one store.
func (self *testStoreWorld) accept(entryId string, stores ...*RedactionStore) *RedactionStoresView {
	self.t.Helper()
	ids := []string{}
	for _, store := range stores {
		ids = append(ids, store.Id)
	}
	view, err := self.stores.accept(self.t.Context(), []string{entryId}, ids)
	if err != nil {
		self.t.Fatal(err)
	}
	return view
}

// The bytes a file holds now.
func (self *testStoreWorld) read(file string) string {
	self.t.Helper()
	content, err := os.ReadFile(file)
	if err != nil {
		self.t.Fatal(err)
	}
	return string(content)
}

// The store of view at file, which must be there in state for reason.
func (self *testStoreWorld) at(view *RedactionStoresView, file string, state string, reason string) *RedactionStore {
	self.t.Helper()
	index := slices.IndexFunc(view.Stores, func(store *RedactionStore) bool { return store.Path == file })
	if index < 0 {
		encoded, _ := json.Marshal(view)
		self.t.Fatalf("%s is not named: %s", file, encoded)
	}
	if store := view.Stores[index]; store.State != state || store.Reason != reason {
		self.t.Fatalf("%s is %s %q, not %s %q", file, store.State, store.Reason, state, reason)
	}
	return view.Stores[index]
}

// One line of a transcript of Claude Code's that holds text as a tool's output.
func testStoreClaudeLine(uuid string, text string) string {
	encoded, _ := json.Marshal(text)
	return `{"parentUuid":null,"isSidechain":false,"type":"user","message":{"role":"user","content":[{"tool_use_id":"toolu_1","type":"tool_result","content":` +
		string(encoded) + `}]},"uuid":"` + uuid + `","timestamp":"2026-12-17T08:00:00.000Z","cwd":"/work/app","sessionId":"s","version":"` + testStoreClaudeVersion + `"}` + "\n"
}

// A rollout of Codex's whose shell call printed text.
func testStoreCodexRollout(text string) string {
	encoded, _ := json.Marshal(text)
	return `{"timestamp":"2026-12-17T08:00:00.000Z","type":"session_meta","payload":{"id":"c","cwd":"/work/app","originator":"codex_cli","cli_version":"` + testStoreCodexVersion + `"}}` + "\n" +
		`{"timestamp":"2026-12-17T08:00:01.000Z","type":"response_item","payload":{"type":"function_call_output","call_id":"call_1","output":` + string(encoded) + `}}` + "\n"
}

// Every kind of store the design lists is named for each harness; the ones the person accepts hold the marker in the
// harness's own format, their mode, time and other bytes as they were and no copy beside them; the rest stay.
func TestRedactionStoresNameEachAndRewriteTheAccepted(t *testing.T) {
	world := newTestStoreWorld(t)
	token := testScrubToken("ghp_", testScrubAlnum, 36, 41)
	text := "the deploy token is " + token
	transcript := world.write(".claude/projects/app/s.jsonl", testStoreClaudeLine("1", "nothing")+testStoreClaudeLine("2", text)+testStoreClaudeLine("3", text+" and again "+token))
	claude := map[string]string{
		transcript: RedactionStoreTranscript,
		world.write(".claude/projects/app/s.jsonl.superseded-1", testStoreClaudeLine("1", text)):                       RedactionStoreTranscript,
		world.write(".claude/projects/app/s/subagents/agent-1.jsonl", testStoreClaudeLine("4", text)):                  RedactionStoreSubagent,
		world.write(".claude/projects/app/s/tool-results/toolu_1.txt", text+"\nand more\n"):                            RedactionStoreSpill,
		world.write(".claude/projects/app/s/tool-results/mcp.json", `[{"type":"text","text":"`+token+`"}]`):            RedactionStoreSpill,
		world.write(".claude/file-history/s/0a1b@v1", "TOKEN="+token+"\n"):                                             RedactionStoreSnapshot,
		world.write(".claude/paste-cache/9f.txt", text):                                                                RedactionStorePaste,
		world.write(".claude/debug/s.txt", "[DEBUG] "+text+"\n"):                                                       RedactionStoreDebug,
		world.write(".claude/shell-snapshots/snapshot-zsh-1.sh", "export TOKEN='"+token+"'\n"):                         RedactionStoreShellSnapshot,
		world.write(".claude/history.jsonl", `{"display":"use `+token+`","project":"/work/app","sessionId":"s"}`+"\n"): RedactionStoreHistory,
	}
	rollout := world.write(".codex/sessions/2026/12/17/rollout-2026-12-17T08-00-00-c.jsonl", testStoreCodexRollout(text))
	codex := map[string]string{
		rollout: RedactionStoreTranscript,
		world.write(".codex/history.jsonl", `{"session_id":"c","ts":1,"text":"`+text+`"}`+"\n"): RedactionStoreHistory,
		world.write(".codex/shell_snapshots/c.1.sh", "declare -x TOKEN=\""+token+"\"\n"):        RedactionStoreShellSnapshot,
	}
	clean := world.write(".claude/projects/app/other.jsonl", testStoreClaudeLine("1", "nothing at all"))
	outside := world.write(".claude/settings.json", `{"env":{"TOKEN":"`+token+`"}}`)
	world.note("claude", "s", transcript, 0, true)
	world.note("codex", "c", rollout, 0, true)
	world.clock.run(time.Minute)

	entry, marker := world.redact(token)
	view := world.find(entry)
	if !view.Checked || view.Remaining != 0 || len(view.Stores) != len(claude)+len(codex) {
		encoded, _ := json.Marshal(view)
		t.Fatalf("%d stores of %d are named: %s", len(view.Stores), len(claude)+len(codex), encoded)
	}
	accepted := []*RedactionStore{}
	for file, kind := range claude {
		store := world.at(view, file, RedactionStoreOffered, "")
		if store.Kind != kind || store.Harness != "claude" || store.Name != "Claude Code" || !slices.Equal(store.EntryIds, []string{entry}) || store.Left != 0 {
			t.Errorf("%s is named %+v", file, store)
		}
		accepted = append(accepted, store)
	}
	for file, kind := range codex {
		if store := world.at(view, file, RedactionStoreOffered, ""); store.Kind != kind || store.Name != "Codex" || store.Count != 1 {
			t.Errorf("%s is named %+v", file, store)
		}
	}
	if count := world.at(view, transcript, RedactionStoreOffered, "").Count; count != 3 {
		t.Errorf("the transcript holds it in %d places, not 3", count)
	}
	for file, written := range world.written {
		if world.read(file) != string(written) {
			t.Fatalf("the search changed %s", file)
		}
	}

	view = world.accept(entry, accepted...)
	for file := range claude {
		world.at(view, file, RedactionStoreRedacted, "")
		if want := strings.ReplaceAll(string(world.written[file]), token, marker); world.read(file) != want {
			t.Errorf("%s holds\n%s\nnot\n%s", file, world.read(file), want)
		}
		info, err := os.Stat(file)
		if err != nil || runtime.GOOS != "windows" && info.Mode().Perm() != 0o640 || !info.ModTime().Equal(time.Date(2026, 12, 17, 8, 0, 0, 0, time.UTC)) {
			t.Errorf("%s lost its mode or its time: %v", file, info)
		}
	}
	for file := range codex {
		world.at(view, file, RedactionStoreOffered, "")
	}
	for _, file := range append([]string{clean, outside}, rollout) {
		if world.read(file) != string(world.written[file]) {
			t.Errorf("%s changed with nobody's answer", file)
		}
	}
	if err := filepath.WalkDir(world.folder, func(file string, entry os.DirEntry, err error) error {
		if err == nil && !entry.IsDir() && world.written[file] == nil {
			t.Errorf("%s was left behind", file)
		}
		return err
	}); err != nil {
		t.Fatal(err)
	}
	// a second look offers what still holds it and says what was done
	view = world.find(entry)
	world.at(view, rollout, RedactionStoreOffered, "")
	if store := world.at(view, transcript, RedactionStoreRedacted, ""); store.Count != 3 || store.FinishedMs == 0 {
		t.Errorf("the finished transcript reads %+v", store)
	}
}

// A store of an open session waits for it, through a restart, and is rewritten once its end hook came and its process is
// gone, by the retry alone; the token is found by nothing after.
func TestRedactionStoreWaitsForItsSession(t *testing.T) {
	world := newTestStoreWorld(t)
	token := "blue-harbor-4417-lamp"
	world.processes[41] = 7
	file := world.write(".claude/projects/app/s.jsonl", testStoreClaudeLine("1", token))
	world.note("claude", "s", file, 41, false)
	entry, marker := world.redact(token)
	store := world.at(world.find(entry), file, RedactionStoreOffered, "")
	world.at(world.accept(entry, store), file, RedactionStoreWaiting, RedactionStoreReasonOpen)
	world.clock.run(time.Hour)
	if world.read(file) != string(world.written[file]) {
		t.Fatal("an open session's transcript changed")
	}
	world.restart()
	world.at(world.find(entry), file, RedactionStoreWaiting, RedactionStoreReasonOpen)
	// its end hook came, and its process still writes for a moment
	world.note("claude", "s", file, 41, true)
	world.at(world.find(entry), file, RedactionStoreWaiting, RedactionStoreReasonOpen)
	delete(world.processes, 41)
	// the daemon starts again, and no hook ever comes: what was accepted is still done
	world.restart()
	world.clock.due = nil
	world.stores.resume()
	world.clock.run(15 * time.Second)
	if want := strings.ReplaceAll(string(world.written[file]), token, marker); world.read(file) != want {
		t.Fatalf("after the session the transcript holds\n%s", world.read(file))
	}
	stores, err := world.stores.accepted()
	if err != nil || len(stores) != 1 || stores[0].State != RedactionStoreRedacted || stores[0].Count != 1 {
		t.Fatalf("the list says %+v: %v", stores, err)
	}
	// nothing is armed once nothing waits
	world.clock.run(time.Hour)
	if len(world.clock.due) != 0 {
		t.Error("a retry is armed with nothing waiting")
	}
}

// What holds a store besides its own session: another program with it open, a harness's lock beside it, and, for a
// session ur never met, its last write; and what does not: another open session of the same home, for a file each opens
// only to add to.
func TestRedactionStoreIsHeldByMoreThanItsSession(t *testing.T) {
	world := newTestStoreWorld(t)
	token := "blue-harbor-4417-lamp"
	world.processes[41] = 7
	known := world.write(".claude/projects/app/s.jsonl", testStoreClaudeLine("1", "nothing"))
	unknown := world.write(".claude/projects/app/never-hooked.jsonl", testStoreClaudeLine("1", token))
	history := world.write(".claude/history.jsonl", `{"display":"`+token+`","sessionId":"s"}`+"\n")
	snapshot := world.write(".claude/shell-snapshots/snapshot-zsh-1.sh", "export TOKEN="+token+"\n")
	world.note("claude", "s", known, 41, false)
	entry, _ := world.redact(token)
	now := world.clock.Now()
	if err := os.Chtimes(unknown, now, now); err != nil {
		t.Fatal(err)
	}
	world.open[history] = true
	view := world.find(entry)
	view = world.accept(entry, view.Stores...)
	for _, file := range []string{unknown, history, snapshot} {
		world.at(view, file, RedactionStoreWaiting, RedactionStoreReasonOpen)
	}
	// the harness is about to add a line
	delete(world.open, history)
	lock := history + ".lock"
	if err := errors.Join(os.Mkdir(lock, 0o700), os.Chtimes(lock, now, now)); err != nil {
		t.Fatal(err)
	}
	world.at(world.find(entry), history, RedactionStoreWaiting, RedactionStoreReasonOpen)
	world.clock.run(time.Minute)
	view = world.find(entry)
	world.at(view, history, RedactionStoreRedacted, "")
	world.at(view, snapshot, RedactionStoreWaiting, RedactionStoreReasonOpen)
	world.at(view, unknown, RedactionStoreWaiting, RedactionStoreReasonOpen)
	world.clock.run(10 * time.Minute)
	view = world.find(entry)
	world.at(view, unknown, RedactionStoreRedacted, "")
	world.at(view, snapshot, RedactionStoreWaiting, RedactionStoreReasonOpen)
	world.note("claude", "s", known, 41, true)
	delete(world.processes, 41)
	world.at(world.find(entry), snapshot, RedactionStoreRedacted, "")
}

// A file this release can't rewrite is named with why, stays as it is, and an answer for it changes nothing.
func TestRedactionStoreRefusals(t *testing.T) {
	world := newTestStoreWorld(t)
	world.stores.settings.LineByteCount = 4096
	token := "blue-harbor-4417-lamp"
	home := ".claude/projects/app/"
	transcript := world.write(home+"s.jsonl", testStoreClaudeLine("1", token))
	refused := map[string]string{
		world.write(home+"newer.jsonl", strings.Replace(testStoreClaudeLine("1", token), testStoreClaudeVersion, "3.0.0", 1)):                               RedactionStoreReasonVersion,
		world.write(home+"preview.jsonl", strings.Replace(testStoreClaudeLine("1", token), testStoreClaudeVersion, "2.2.0-beta.1", 1)):                      RedactionStoreReasonVersion,
		world.write(home+"mixed.jsonl", testStoreClaudeLine("1", token)+strings.Replace(testStoreClaudeLine("2", "x"), testStoreClaudeVersion, "9.0.0", 1)): RedactionStoreReasonVersion,
		world.write(home+"torn.jsonl", "no line of this is a session's: "+token+"\n"):                                                                       RedactionStoreReasonFormat,
		world.write(home+"long.jsonl", testStoreClaudeLine("1", token)+testStoreClaudeLine("2", strings.Repeat("a b ", 2048))):                              RedactionStoreReasonSize,
		world.write(home+"s/tasks.bin", token):                                               RedactionStoreReasonFormat,
		world.write(".claude/file-history/s/1c@v1", "\x7fELF\x00\x00"+token):                 RedactionStoreReasonFormat,
		world.write(".claude/plugins/data/notes/memory.sqlite", "SQLite format 3\x00"+token): RedactionStoreReasonDatabase,
	}
	linked := world.write(home+"linked.jsonl", testStoreClaudeLine("1", token))
	if err := os.Link(linked, filepath.Join(world.folder, "elsewhere.jsonl")); err != nil {
		t.Fatal(err)
	}
	world.note("claude", "s", transcript, 0, true)
	world.clock.run(time.Hour)
	entry, _ := world.redact(token)
	view := world.find(entry)
	for file, reason := range refused {
		world.at(view, file, RedactionStoreRefused, reason)
	}
	view = world.accept(entry, view.Stores...)
	world.at(view, transcript, RedactionStoreRedacted, "")
	world.at(view, linked, RedactionStoreRefused, RedactionStoreReasonLinked)
	for file := range refused {
		if world.read(file) != string(world.written[file]) {
			t.Errorf("%s changed", file)
		}
	}
	if world.read(linked) != string(world.written[linked]) {
		t.Error("a file with a second name changed under one of them")
	}
	// a link in a session folder is followed nowhere, and the answer does not claim that all was read
	if err := os.Symlink(filepath.Join(world.folder, "elsewhere.jsonl"), filepath.Join(world.folder, filepath.FromSlash(home), "pointer.jsonl")); err != nil {
		t.Skip("links are not permitted here")
	}
	if view := world.find(entry); view.Checked {
		t.Error("a search that skipped a link says it read everything")
	}
}

// A file that names no version takes its home's newest transcript's, and none is rewritten in a home that names none.
func TestRedactionStoreTakesItsHomesVersion(t *testing.T) {
	world := newTestStoreWorld(t)
	token := "blue-harbor-4417-lamp"
	unversioned := strings.Replace(testStoreClaudeLine("1", "x"), `,"version":"`+testStoreClaudeVersion+`"`, "", 1)
	transcript := world.write(".claude/projects/app/s.jsonl", unversioned)
	history := world.write(".claude/history.jsonl", `{"display":"`+token+`"}`+"\n")
	world.note("claude", "s", transcript, 0, true)
	world.clock.run(time.Hour)
	entry, _ := world.redact(token)
	world.at(world.find(entry), history, RedactionStoreRefused, RedactionStoreReasonVersion)
	world.write(".claude/projects/app/s2.jsonl", testStoreClaudeLine("1", "nothing"))
	world.restart()
	world.at(world.find(entry), history, RedactionStoreOffered, "")
}

// An answer is good for the stores and the values the person was shown, and for no value they have not redacted.
func TestRedactionStoreAnswersWhatWasOffered(t *testing.T) {
	world := newTestStoreWorld(t)
	token, other := "blue-harbor-4417-lamp", "green-harbor-9921-lamp"
	file := world.write(".claude/projects/app/s.jsonl", testStoreClaudeLine("1", token+" "+other))
	world.note("claude", "s", file, 0, true)
	world.clock.run(time.Hour)
	entry, marker := world.redact(token)
	otherEntry, _ := world.redact(other)
	store := world.at(world.find(entry), file, RedactionStoreOffered, "")
	for _, answer := range []struct {
		entryIds []string
		storeIds []string
		want     error
	}{
		{entryIds: []string{entry}, want: ErrRedactionStoreUnknown},
		{entryIds: []string{entry}, storeIds: []string{"0011223344556677"}, want: ErrRedactionStoreUnknown},
		{entryIds: []string{otherEntry}, storeIds: []string{store.Id}, want: ErrRedactionStoreUnknown},
		{entryIds: []string{entry, otherEntry}, storeIds: []string{store.Id}, want: ErrRedactionStoreUnknown},
		{storeIds: []string{store.Id}, want: ErrRedactionAnswer},
		{entryIds: []string{"00112233"}, storeIds: []string{store.Id}, want: ErrRedactionUnknown},
	} {
		if _, err := world.stores.accept(t.Context(), answer.entryIds, answer.storeIds); !errors.Is(err, answer.want) {
			t.Errorf("%v for %v answers %v, not %v", answer.entryIds, answer.storeIds, err, answer.want)
		}
	}
	redactor := newTestRedactor(t)
	redactor.SetList(world.list, func() bool { return true })
	redactor.Redact([]byte(testScrubToken("ghp_", testScrubAlnum, 36, 37)))
	list, err := world.list.List()
	if err != nil {
		t.Fatal(err)
	}
	asked := slices.IndexFunc(list.Entries, func(entry *RedactionEntry) bool { return entry.State == RedactionStateAsked })
	if asked < 0 {
		t.Fatal("the person was asked about no value")
	}
	if _, err := world.stores.find(t.Context(), []string{list.Entries[asked].Id}, time.Minute); !errors.Is(err, ErrRedactionAnswer) {
		t.Errorf("a value the person has not answered about was searched for: %v", err)
	}
	if world.read(file) != string(world.written[file]) {
		t.Fatal("a refused answer changed the file")
	}
	world.at(world.accept(entry, store), file, RedactionStoreRedacted, "")
	if want := strings.ReplaceAll(string(world.written[file]), token, marker); world.read(file) != want {
		t.Errorf("the other value went too:\n%s", world.read(file))
	}
}

// A home is known from an attached session's own transcript alone.
func TestRedactionStoreHomeComesFromItsSession(t *testing.T) {
	world := newTestStoreWorld(t)
	token := "blue-harbor-4417-lamp"
	user, err := os.UserHomeDir()
	if err != nil {
		t.Skip("no home folder is known here")
	}
	for _, session := range []*HarnessStoreSession{
		{Harness: "claude", SessionId: "s"},
		{Harness: "claude", SessionId: "s", TranscriptPath: "projects/app/s.jsonl"},
		{Harness: "claude", SessionId: "s", TranscriptPath: filepath.Join(world.folder, "work", "app", "s.jsonl")},
		{Harness: "claude", SessionId: "s", TranscriptPath: filepath.Join(world.folder, "projects", "app", "another.jsonl")},
		{Harness: "claude", SessionId: "s", TranscriptPath: filepath.Join(user, "projects", "app", "s.jsonl")},
		{Harness: "claude", SessionId: "s", TranscriptPath: filepath.Join(filepath.Dir(user), "projects", "app", "s.jsonl")},
		{Harness: "codex", SessionId: "s", TranscriptPath: filepath.Join(world.folder, "sessions", "notes-s.jsonl")},
		{Harness: "codex", SessionId: "s", TranscriptPath: filepath.Join(world.folder, "rollout-s.jsonl")},
		{Harness: "gemini", SessionId: "s", TranscriptPath: filepath.Join(world.folder, "projects", "app", "s.jsonl")},
	} {
		if err := world.stores.note(session); err != nil {
			t.Fatal(err)
		}
	}
	if homes := world.stores.file.Homes; len(homes) != 0 {
		t.Fatalf("a home was taken from %+v", homes[0])
	}
	entry, _ := world.redact(token)
	list := world.list
	list.stateLock.Lock()
	list.entries[entry].SentTo = []RedactionSentTo{*RedactionSentToOwnModel("gemini", NewId(), 1), *RedactionSentToOwnModel("claude", NewId(), 1)}
	list.stateLock.Unlock()
	if view := world.find(entry); len(view.Stores) != 0 || !slices.Equal(view.Unsearched, []string{"Claude Code", "Gemini CLI"}) {
		t.Errorf("the harnesses that met it and were not searched are %v", view.Unsearched)
	}
}

// What a harness writes while its file is being rewritten is never lost: before the swap nothing is swapped, and after
// it the late line is masked and joins the new file.
func TestRedactionStoreKeepsWhatIsWrittenMeanwhile(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("Windows takes no name from a file another program writes to")
	}
	world := newTestStoreWorld(t)
	token := "blue-harbor-4417-lamp"
	file := world.write(".claude/history.jsonl", `{"display":"`+token+`"}`+"\n")
	entry, marker := world.redact(token)
	matcher, err := world.list.storeMatcher([]string{entry}, world.stores.settings)
	if err != nil {
		t.Fatal(err)
	}
	root, err := os.OpenRoot(filepath.Join(world.folder, ".claude"))
	if err != nil {
		t.Fatal(err)
	}
	defer root.Close()
	late := func(before bool) func(pass *scrubStorePass, swap func() error) error {
		return func(pass *scrubStorePass, swap func() error) error {
			old, err := os.OpenFile(file, os.O_APPEND|os.O_WRONLY, 0)
			if err != nil {
				return err
			}
			defer old.Close()
			if !before {
				if err := swap(); err != nil {
					return err
				}
			}
			if _, err := old.WriteString(`{"display":"late ` + token + `"}` + "\n"); err != nil {
				return err
			}
			if before {
				return swap()
			}
			return nil
		}
	}
	place, _ := scrubStoreClaudePlace("history.jsonl")
	rewrite := &scrubStoreRewrite{home: root, name: "history.jsonl", id: "test", place: place, shape: scrubStoreLayouts["claude"].shape,
		refusal: func(*scrubStorePass) string { return "" }, free: func() bool { return true }, commit: late(true)}
	if _, err := matcher.rewrite(t.Context(), rewrite); !errors.Is(err, errScrubStoreHeld) {
		t.Fatalf("a file written under the rewrite answers %v", err)
	}
	if want := string(world.written[file]) + `{"display":"late ` + token + `"}` + "\n"; world.read(file) != want {
		t.Fatalf("the file holds %q", world.read(file))
	}
	rewrite.commit = late(false)
	pass, err := matcher.rewrite(t.Context(), rewrite)
	if err != nil || pass.count != 3 {
		t.Fatalf("the rewrite masks %+v: %v", pass, err)
	}
	if want := `{"display":"` + marker + `"}` + "\n" + strings.Repeat(`{"display":"late `+marker+`"}`+"\n", 2); world.read(file) != want {
		t.Fatalf("the file holds %q", world.read(file))
	}
}

// A sealed directory whose writes fail once allow of them were let through; below 0 none fails.
type testStoreFailingWrites struct {
	SidecarStore
	allow int
}

// See SidecarStore.
func (self *testStoreFailingWrites) Create(name string) (SidecarStoreWriter, error) {
	if self.allow == 0 {
		return nil, ErrSidecarStoreFailed
	}
	self.allow -= 1
	return self.SidecarStore.Create(name)
}

// A bound that has run out after reads looks at it.
type testStoreBound struct {
	context.Context
	reads int
}

// See context.Context.
func (self *testStoreBound) Err() error {
	if self.reads == 0 {
		return context.DeadlineExceeded
	}
	self.reads -= 1
	return self.Context.Err()
}

// A session known to be open holds the files of its home, whatever is unknown of another one there.
func TestRedactionStoreIsHeldByTheOpenOneOfTwoSessions(t *testing.T) {
	world := newTestStoreWorld(t)
	token := "blue-harbor-4417-lamp"
	world.processes[41] = 7
	open := world.write(".claude/projects/app/s.jsonl", testStoreClaudeLine("1", "nothing"))
	unsure := world.write(".claude/projects/app/u.jsonl", testStoreClaudeLine("1", "nothing"))
	snapshot := world.write(".claude/shell-snapshots/snapshot-zsh-1.sh", "export TOKEN="+token+"\n")
	// the one whose process no hook could read comes first in the list
	world.note("claude", "u", unsure, 0, false)
	world.note("claude", "s", open, 41, false)
	entry, _ := world.redact(token)
	world.accept(entry, world.find(entry).Stores...)
	world.clock.run(time.Hour)
	world.at(world.find(entry), snapshot, RedactionStoreWaiting, RedactionStoreReasonOpen)
	if world.read(snapshot) != string(world.written[snapshot]) {
		t.Fatal("a file every session of the home reads changed under an open one")
	}
	delete(world.processes, 41)
	world.at(world.find(entry), snapshot, RedactionStoreRedacted, "")
}

// A session that went on in a process nothing could read is not taken for over because its first process is.
func TestRedactionStoreSessionResumedInAnUnreadProcess(t *testing.T) {
	world := newTestStoreWorld(t)
	token := "blue-harbor-4417-lamp"
	world.processes[41] = 7
	file := world.write(".claude/projects/app/s.jsonl", testStoreClaudeLine("1", token))
	world.note("claude", "s", file, 41, false)
	delete(world.processes, 41)
	// the run still names the process it had
	if err := world.stores.note(&HarnessStoreSession{Harness: "claude", SessionId: "s", TranscriptPath: file,
		Process: ProcessIdentity{Pid: 41, StartMillis: 7}, Processes: world.processes}); err != nil {
		t.Fatal(err)
	}
	now := world.clock.Now()
	if err := os.Chtimes(file, now, now); err != nil {
		t.Fatal(err)
	}
	entry, _ := world.redact(token)
	world.at(world.accept(entry, world.find(entry).Stores...), file, RedactionStoreWaiting, RedactionStoreReasonOpen)
	world.clock.run(10 * time.Minute)
	world.at(world.find(entry), file, RedactionStoreRedacted, "")
}

// A file that was moved before its turn is never called redacted: the next search names it where it is.
func TestRedactionStoreMovedBeforeItsTurn(t *testing.T) {
	world := newTestStoreWorld(t)
	token := "blue-harbor-4417-lamp"
	world.processes[41] = 7
	name := "rollout-2026-12-17T08-00-00-c.jsonl"
	file := world.write(".codex/sessions/2026/12/17/"+name, testStoreCodexRollout(token))
	world.note("codex", "c", file, 41, false)
	entry, marker := world.redact(token)
	world.at(world.accept(entry, world.find(entry).Stores...), file, RedactionStoreWaiting, RedactionStoreReasonOpen)
	delete(world.processes, 41)
	archived := filepath.Join(world.folder, ".codex", "archived_sessions", name)
	if err := errors.Join(os.MkdirAll(filepath.Dir(archived), 0o700), os.Rename(file, archived)); err != nil {
		t.Fatal(err)
	}
	view := world.find(entry)
	world.at(view, file, RedactionStoreRefused, RedactionStoreReasonGone)
	store := world.at(view, archived, RedactionStoreOffered, "")
	if !strings.Contains(world.read(archived), token) {
		t.Fatal("the moved file changed with nobody's answer for it")
	}
	world.at(world.accept(entry, store), archived, RedactionStoreRedacted, "")
	if want := strings.ReplaceAll(testStoreCodexRollout(token), token, marker); world.read(archived) != want {
		t.Errorf("the archived rollout holds\n%s", world.read(archived))
	}
}

// An answer given before the value stood beside a provider's seal is no answer for that: the session might not resume,
// which the person was not told, so it is offered again and says so.
func TestRedactionStoreSealedSinceItsAnswer(t *testing.T) {
	world := newTestStoreWorld(t)
	token := "blue-harbor-4417-lamp"
	world.processes[41] = 7
	file := world.write(".claude/projects/app/s.jsonl", testStoreClaudeLine("1", token))
	world.note("claude", "s", file, 41, false)
	entry, marker := world.redact(token)
	offered := world.at(world.find(entry), file, RedactionStoreOffered, "")
	if offered.Sealed {
		t.Fatal("a tool's output is offered as sealed")
	}
	world.accept(entry, offered)
	content := string(world.written[file]) + `{"type":"assistant","message":{"role":"assistant","content":[{"type":"thinking","thinking":"use ` + token +
		`","signature":"c2lnbmVk"}]},"version":"` + testStoreClaudeVersion + `"}` + "\n"
	world.write(".claude/projects/app/s.jsonl", content)
	delete(world.processes, 41)
	world.clock.run(15 * time.Second)
	if world.read(file) != content {
		t.Fatal("a session was changed in a way its person was not told of")
	}
	if stores, err := world.stores.accepted(); err != nil || len(stores) != 1 || stores[0].State != RedactionStoreRefused || stores[0].Reason != RedactionStoreReasonSealed {
		t.Fatalf("the list says %+v: %v", stores, err)
	}
	again := world.at(world.find(entry), file, RedactionStoreOffered, "")
	if !again.Sealed || again.Count != 2 {
		t.Fatalf("it is offered again as %+v", again)
	}
	world.at(world.accept(entry, again), file, RedactionStoreRedacted, "")
	if want := strings.ReplaceAll(content, token, marker); world.read(file) != want {
		t.Errorf("the file holds\n%s", world.read(file))
	}
}

// A crash after a file was swapped and before that was noted loses no count, and an answer that could not be kept
// changes nothing, then or later.
func TestRedactionStoreCrashesAroundItsSwap(t *testing.T) {
	world := newTestStoreWorld(t)
	token := "blue-harbor-4417-lamp"
	file := world.write(".claude/projects/app/s.jsonl", testStoreClaudeLine("1", token)+testStoreClaudeLine("2", token+" "+token))
	world.note("claude", "s", file, 0, true)
	world.clock.run(time.Hour)
	sealed := world.sealed
	entry, _ := world.redact(token)
	store := world.at(world.find(entry), file, RedactionStoreOffered, "")

	world.sealed = &testStoreFailingWrites{SidecarStore: sealed}
	if _, err := world.stores.accept(t.Context(), []string{entry}, []string{store.Id}); !errors.Is(err, ErrSidecarStoreFailed) {
		t.Fatalf("an answer nothing kept answers %v", err)
	}
	world.sealed = sealed
	world.at(world.find(entry), file, RedactionStoreOffered, "")
	world.clock.run(time.Hour)
	if world.read(file) != string(world.written[file]) {
		t.Fatal("an answer that failed changed the file later")
	}

	// the answer and the swap's own note are kept, and nothing after
	world.sealed = &testStoreFailingWrites{SidecarStore: sealed, allow: 2}
	world.accept(entry, store)
	if strings.Contains(world.read(file), token) {
		t.Fatal("the file was not swapped")
	}
	world.sealed = sealed
	world.restart()
	if again := world.at(world.find(entry), file, RedactionStoreRedacted, ""); again.Count != 3 || again.FinishedMs == 0 {
		t.Errorf("after the crash the file reads %+v", again)
	}
}

// What a crash left beside a file, which holds whatever was not masked then, goes with the next search; one a rewrite
// still works on stays.
func TestRedactionStoreLeavesNoHalfWrittenCopy(t *testing.T) {
	world := newTestStoreWorld(t)
	token := "blue-harbor-4417-lamp"
	file := world.write(".claude/projects/app/s.jsonl", testStoreClaudeLine("1", "nothing"))
	copies := []string{
		world.write(".claude/projects/app/.ur-redact-0011223344556677.tmp", testStoreClaudeLine("1", token)),
		world.write(".claude/.ur-redact-8899aabbccddeeff.tmp", `{"display":"`+token+`"}`+"\n"),
	}
	world.note("claude", "s", file, 0, true)
	entry, _ := world.redact(token)
	end, err := world.stores.homes.begin(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	world.find(entry)
	for _, left := range copies {
		if _, err := os.Stat(left); err != nil {
			t.Fatalf("a rewrite under way lost its file: %v", err)
		}
	}
	end()
	if view := world.find(entry); !view.Checked || len(view.Stores) != 0 {
		t.Errorf("the search says %+v", view)
	}
	for _, left := range copies {
		if _, err := os.Stat(left); !errors.Is(err, os.ErrNotExist) {
			t.Errorf("a crash's copy stays: %v", err)
		}
	}
}

// Every search gets further than the one before, by one file at least: what it looked at is not looked at again, and a
// file that takes a whole search is given up and named, so it keeps no other from its turn.
func TestRedactionStoreSearchesGetFurther(t *testing.T) {
	world := newTestStoreWorld(t)
	world.stores.settings.WindowByteCount, world.stores.settings.OverlapByteCount = 2048, 64
	token := "blue-harbor-4417-lamp"
	small := []string{}
	for _, name := range []string{"a", "b", "c", "d"} {
		small = append(small, world.write(".claude/projects/app/"+name+".jsonl", testStoreClaudeLine("1", token)))
	}
	// more than one search can look at: a file it looked at in vain, and had no time to read, is not looked at again
	for i := range 24 {
		world.write(fmt.Sprintf(".claude/projects/app/other-%02d.jsonl", i), testStoreClaudeLine("1", "nothing"))
	}
	large := world.write(".claude/projects/app/large.jsonl", testStoreClaudeLine("1", token)+strings.Repeat(testStoreClaudeLine("2", "nothing"), 4000))
	now := world.clock.Now()
	if err := os.Chtimes(large, now, now); err != nil {
		t.Fatal(err)
	}
	world.note("claude", "a", small[0], 0, true)
	entry, _ := world.redact(token)
	world.stores.bound = func(ctx context.Context, timeout time.Duration) (context.Context, context.CancelFunc) {
		return &testStoreBound{Context: ctx, reads: 60}, func() {}
	}
	search := func() *RedactionStoresView {
		t.Helper()
		view, err := world.stores.find(t.Context(), []string{entry}, world.stores.settings.SearchTimeout)
		if err != nil {
			t.Fatal(err)
		}
		return view
	}
	view := search()
	for searches := 1; 0 < view.Remaining; searches += 1 {
		next := search()
		if view.Remaining <= next.Remaining || 20 < searches {
			t.Fatalf("search %d leaves %d of %d", searches+1, next.Remaining, view.Remaining)
		}
		view = next
	}
	if view.Checked {
		t.Error("a search that gave a file up says it read everything")
	}
	world.at(view, large, RedactionStoreRefused, RedactionStoreReasonSize)
	for _, file := range small {
		world.at(view, file, RedactionStoreOffered, "")
	}
	// one the redaction's own answer has too little time for keeps its turn
	world.restart()
	world.stores.settings.WindowByteCount, world.stores.settings.OverlapByteCount = 2048, 64
	world.stores.bound = func(ctx context.Context, timeout time.Duration) (context.Context, context.CancelFunc) {
		return &testStoreBound{Context: ctx, reads: 60}, func() {}
	}
	for range 3 {
		if _, err := world.stores.find(t.Context(), []string{entry}, world.stores.settings.DecideTimeout); err != nil || len(world.stores.search.given) != 0 {
			t.Fatalf("a short look gave up %d files: %v", len(world.stores.search.given), err)
		}
	}
}

// An accepted file that takes all of the daemon's own time is refused for its size, not tried for ever; one that a
// person's request has too little time for waits for the daemon's.
func TestRedactionStoreTooLongToRewrite(t *testing.T) {
	world := newTestStoreWorld(t)
	token := "blue-harbor-4417-lamp"
	file := world.write(".claude/projects/app/s.jsonl", testStoreClaudeLine("1", token)+strings.Repeat(testStoreClaudeLine("2", "nothing"), 200))
	world.note("claude", "s", file, 0, true)
	world.clock.run(time.Hour)
	entry, _ := world.redact(token)
	store := world.at(world.find(entry), file, RedactionStoreOffered, "")
	world.stores.bound = func(ctx context.Context, timeout time.Duration) (context.Context, context.CancelFunc) {
		return &testStoreBound{Context: ctx, reads: 60}, func() {}
	}
	world.at(world.accept(entry, store), file, RedactionStoreWaiting, RedactionStoreReasonChanged)
	world.clock.run(15 * time.Second)
	stores, err := world.stores.accepted()
	if err != nil || len(stores) != 1 || stores[0].State != RedactionStoreRefused || stores[0].Reason != RedactionStoreReasonSize {
		t.Fatalf("the list says %+v: %v", stores, err)
	}
	if world.read(file) != string(world.written[file]) || len(world.clock.due) != 0 {
		t.Error("the file changed, or is tried again")
	}
}

// What waits keeps its next try where a search held the stores all through this one.
func TestRedactionStoreRetryOutlivesASearch(t *testing.T) {
	world := newTestStoreWorld(t)
	token := "blue-harbor-4417-lamp"
	world.processes[41] = 7
	file := world.write(".claude/projects/app/s.jsonl", testStoreClaudeLine("1", token))
	world.note("claude", "s", file, 41, false)
	entry, _ := world.redact(token)
	world.accept(entry, world.find(entry).Stores...)
	delete(world.processes, 41)
	end, err := world.stores.begin(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	world.stores.bound = func(ctx context.Context, timeout time.Duration) (context.Context, context.CancelFunc) {
		return context.WithTimeout(ctx, 0)
	}
	world.clock.run(15 * time.Second)
	end()
	world.stores.bound = context.WithTimeout
	if strings.Contains(world.read(file), "REDACTED") {
		t.Fatal("two worked at once")
	}
	world.clock.run(15 * time.Second)
	if strings.Contains(world.read(file), token) {
		t.Error("the accepted file is never tried again")
	}
}

// Past the most homes kept, a search never says that it read everything.
func TestRedactionStoreForgottenHome(t *testing.T) {
	world := newTestStoreWorld(t)
	world.stores.settings.HomeCount = 2
	entry, _ := world.redact("blue-harbor-4417-lamp")
	for i, home := range []string{"one", "two", "three"} {
		world.note("claude", "s", world.write(home+"/projects/app/s.jsonl", testStoreClaudeLine("1", "nothing")), 0, true)
		if view := world.find(entry); view.Checked != (i < 2) {
			t.Errorf("with %d homes the search says it read everything: %v", i+1, view.Checked)
		}
		world.clock.run(time.Second)
	}
	world.restart()
	if world.find(entry).Checked {
		t.Error("a restart forgets that a home was forgotten")
	}
}

// What a line keeps and what it masks: a value in each form a string may hold it, a tool's arguments as JSON still, and
// the harness's own fields, a number and a sealed text as they were, counted.
func TestRedactionStoreLinesKeepTheirFormat(t *testing.T) {
	world := newTestStoreWorld(t)
	token, quoted, digits, word := "blue-harbor-4417-lamp", "two\nlines \"and\" a \\ slash", "48291357", "assistant"
	entries, markers := []string{}, map[string]string{}
	for _, value := range []string{token, quoted, digits, word} {
		entry, marker := world.redact(value)
		entries, markers[value] = append(entries, entry), marker
	}
	matcher, err := world.list.storeMatcher(entries, world.stores.settings)
	if err != nil {
		t.Fatal(err)
	}
	escaped := func(value string) string {
		encoded, _ := json.Marshal(value)
		return strings.Trim(string(encoded), `"`)
	}
	for _, line := range []struct {
		harness string
		in      string
		want    string
		left    int
		sealed  bool
	}{
		{harness: "claude", in: `{"a": "x ` + token + ` y" , "n":1.50}`, want: `{"a": "x ` + markers[token] + ` y" , "n":1.50}`},
		{harness: "claude", in: `{"content":"` + quoted[:3] + `\nlines \"and\" a \\ slash!"}`, want: `{"content":"` + markers[quoted] + `!"}`},
		{harness: "claude", in: `{"content":"` + base64.StdEncoding.EncodeToString([]byte("user:"+token)) + `"}`, want: ""},
		{harness: "claude", in: `{"content":"\u0062lue-harbor-4417-lamp"}`, want: `{"content":"` + markers[token] + `"}`},
		{harness: "claude", in: `{"type":"assistant","message":{"role":"assistant","content":[{"type":"text","text":"the assistant"}]}}`,
			want: `{"type":"assistant","message":{"role":"assistant","content":[{"type":"text","text":"the ` + markers[word] + `"}]}}`, left: 2},
		{harness: "claude", in: `{"message":{"content":[{"type":"tool_use","id":"t","name":"Bash","input":{"type":"` + token + `","` + token + `":["` + token + `"]}}]}}`,
			want: `{"message":{"content":[{"type":"tool_use","id":"t","name":"Bash","input":{"type":"` + markers[token] + `","` + markers[token] + `":["` + markers[token] + `"]}}]}}`},
		{harness: "claude", in: `{"cwd":"/work/` + token + `","at":` + digits + `,"text":"` + digits + `"}`,
			want: `{"cwd":"/work/` + token + `","at":` + digits + `,"text":"` + markers[digits] + `"}`, left: 2},
		{harness: "claude", in: `{"type":"thinking","thinking":"use ` + token + `","signature":"c2lnbmVk"}`,
			want: `{"type":"thinking","thinking":"use ` + markers[token] + `","signature":"c2lnbmVk"}`, sealed: true},
		{harness: "claude", in: `{"type":"thinking","thinking":"nothing","signature":"c2lnbmVk"}`, want: `{"type":"thinking","thinking":"nothing","signature":"c2lnbmVk"}`},
		{harness: "codex", in: `{"type":"response_item","payload":{"type":"function_call","name":"shell","arguments":"{\"command\":[\"echo\",\"` + strings.ReplaceAll(escaped(escaped(quoted)), "%", "") + `\"],\"wait\":` + digits + `}","call_id":"c"}}`,
			want: `{"type":"response_item","payload":{"type":"function_call","name":"shell","arguments":"{\"command\":[\"echo\",\"` + markers[quoted] + `\"],\"wait\":` + digits + `}","call_id":"c"}}`, left: 1},
		{harness: "codex", in: `{"type":"turn_context","payload":{"cwd":"/work","summary":"` + word + `","model":"` + word + `"}}`,
			want: `{"type":"turn_context","payload":{"cwd":"/work","summary":"` + word + `","model":"` + word + `"}}`, left: 2},
		{harness: "codex", in: `{"payload":{"type":"reasoning","summary":[{"type":"summary_text","text":"` + token + `"}],"encrypted_content":"gAAA"}}`,
			want: `{"payload":{"type":"reasoning","summary":[{"type":"summary_text","text":"` + markers[token] + `"}],"encrypted_content":"gAAA"}}`, sealed: true},
	} {
		if !json.Valid([]byte(line.in)) {
			t.Fatalf("the fixture is no JSON: %s", line.in)
		}
		tally := &scrubStoreTally{}
		masked, err := matcher.maskJson([]byte(line.in), scrubStoreLayouts[line.harness].shape, tally)
		if err != nil || !json.Valid(masked) {
			t.Errorf("%s\nmasks to %s: %v", line.in, masked, err)
			continue
		}
		if line.want == "" {
			if tally.count != 1 || !bytes.Contains(masked, []byte(markers[token])) {
				t.Errorf("an encoded value stays in %s", masked)
			}
			continue
		}
		if string(masked) != line.want || tally.left != line.left || tally.sealed != line.sealed {
			t.Errorf("%s\nmasks to %s\nnot to %s\nwith %d left and sealed %v, not %d and %v", line.in, masked, line.want, tally.left, tally.sealed, line.left, line.sealed)
		}
		again := &scrubStoreTally{}
		if second, err := matcher.maskJson(masked, scrubStoreLayouts[line.harness].shape, again); err != nil || !bytes.Equal(second, masked) || again.count != 0 {
			t.Errorf("a second pass changes %s", masked)
		}
	}
	// a line a crash cut short is text, among lines that are not
	pass, err := matcher.pass(t.Context(), strings.NewReader(testStoreClaudeLine("1", "x")+`{"type":"user","text":"`+token), io.Discard,
		scrubStorePlace{format: scrubStoreFormatLines}, scrubStoreLayouts["claude"].shape)
	if err != nil || pass.refused != "" || pass.count != 1 || pass.lines != 2 || pass.objects != 1 {
		t.Errorf("a torn last line reads %+v: %v", pass, err)
	}
}

// A value that a window's edge cuts is found once, whole, in a text and in a stream of any length.
func TestRedactionStoreWindowsMissNothing(t *testing.T) {
	world := newTestStoreWorld(t)
	settings := world.stores.settings
	settings.WindowByteCount, settings.OverlapByteCount = 2048, 256
	token := "blue-harbor-4417-lamp"
	entry, marker := world.redact(token)
	matcher, err := world.list.storeMatcher([]string{entry}, settings)
	if err != nil {
		t.Fatal(err)
	}
	if matcher.window() != 2048 {
		t.Fatalf("the window is %d", matcher.window())
	}
	encoded := base64.StdEncoding.EncodeToString([]byte("key " + token))
	for at := 1500; at < 2500; at += 7 {
		text := strings.Repeat("a ", at/2) + token + strings.Repeat(" b", 900) + encoded + strings.Repeat(" c", 1200)
		tally := &scrubStoreTally{}
		masked := string(matcher.maskText([]byte(text), tally))
		if tally.count != 2 || strings.Count(masked, marker) != 2 || strings.Contains(masked, token) {
			t.Fatalf("with the value at %d, %d places are masked", at, tally.count)
		}
		pass := &scrubStorePass{}
		if err := matcher.passStream(t.Context(), strings.NewReader(text), pass); err != nil || pass.count != 2 {
			t.Fatalf("with the value at %d, a stream finds %d: %v", at, pass.count, err)
		}
		if held, err := matcher.quick(t.Context(), strings.NewReader(text)); err != nil || !held {
			t.Fatalf("with the value at %d, the first look misses it: %v", at, err)
		}
	}
}

// The system says when another program has a file open, and when it has let go.
func TestRedactionStoreOpenElsewhere(t *testing.T) {
	if runtime.GOOS != "linux" && runtime.GOOS != "darwin" {
		t.Skip("a child holds a file by its descriptor on Linux and macOS")
	}
	name := filepath.Join(t.TempDir(), "s.jsonl")
	file, err := os.Create(name)
	if err != nil {
		t.Fatal(err)
	}
	defer file.Close()
	if held, known := scrubStoreOpenElsewhere(name); held || !known {
		t.Fatalf("this process alone has it open, and the system says held %v, known %v", held, known)
	}
	// cat waits for its input's end, the file open as its descriptor 3
	ctx, cancel := context.WithTimeout(t.Context(), time.Minute)
	defer cancel()
	cat := exec.CommandContext(ctx, "cat")
	cat.ExtraFiles = []*os.File{file}
	input, err := cat.StdinPipe()
	if err != nil {
		t.Fatal(err)
	}
	if err := cat.Start(); err != nil {
		t.Skipf("no program to hold a file: %v", err)
	}
	if held, known := scrubStoreOpenElsewhere(name); !held || !known {
		t.Errorf("another program has it open, and the system says held %v, known %v", held, known)
	}
	if err := errors.Join(input.Close(), cat.Wait()); err != nil {
		t.Fatal(err)
	}
	if held, known := scrubStoreOpenElsewhere(name); held || !known {
		t.Errorf("the other program ended, and the system says held %v, known %v", held, known)
	}
}

// A person's app and terminal read the harnesses' files on the answer to a redaction and act on them by id, and a
// tagged sidecar has none.
func TestSidecarRedactionNamesTheStores(t *testing.T) {
	host, _, _ := testPinSession(t, Id{9})
	world := &testStoreWorld{t: t, folder: t.TempDir(), clock: &testStoreClock{now: time.Now()}, written: map[string][]byte{}}
	token := testScrubToken("ghp_", testScrubAlnum, 36, 41)
	file := world.write(".claude/projects/app/s.jsonl", testStoreClaudeLine("1", token))
	if err := host.NoteHarnessStoreSession(&HarnessStoreSession{Harness: "claude", SessionId: "s", TranscriptPath: file, Process: ProcessIdentity{Pid: 41},
		Processes: testStoreProcesses{}, Ended: true}); err != nil {
		t.Fatal(err)
	}
	list, err := host.Redactions()
	if err != nil {
		t.Fatal(err)
	}
	redactor := newTestRedactor(t)
	redactor.SetList(list, host.RedactionsPersonal)
	redactor.Redact([]byte(token))
	view, err := host.RedactionsView()
	if err != nil || len(view.Entries) != 1 {
		t.Fatalf("the list holds %+v: %v", view, err)
	}
	decided, err := host.DecideRedactions(t.Context(), []*RedactionDecision{{EntryId: view.Entries[0].Id, Answer: RedactionAnswerRedact}})
	if err != nil || decided.Stores == nil || len(decided.Stores.Stores) != 1 || decided.Stores.Stores[0].Path != file {
		t.Fatalf("the answer names %+v: %v", decided.Stores, err)
	}
	encoded, err := json.Marshal(decided)
	if err != nil || bytes.Contains(encoded, []byte(token)) || world.read(file) != string(world.written[file]) {
		t.Fatalf("the answer holds the value, or changed the file: %v", err)
	}
	after, err := host.RedactStores(t.Context(), decided.EntryIds, []string{decided.Stores.Stores[0].Id})
	if err != nil || after.Stores[0].State != RedactionStoreRedacted || strings.Contains(world.read(file), token) {
		t.Fatalf("the accepted file is %+v: %v", after, err)
	}
	if view, err = host.RedactionsView(); err != nil || len(view.Stores) != 1 || view.Stores[0].State != RedactionStoreRedacted {
		t.Errorf("the list says %+v of the file: %v", view.Stores, err)
	}
	if found, err := host.RedactionStores(t.Context(), decided.EntryIds); err != nil || !found.Checked || len(found.Stores) != 1 {
		t.Errorf("the next look says %+v: %v", found, err)
	}
}
