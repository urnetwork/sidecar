//go:build !ios_extension && !sidecar_http && !js

package sidecar

// A phone's given folders: who changes the list, what an agent does there by itself, and what it asks the person for.

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"slices"
	"strings"
	"testing"

	"github.com/urnetwork/connect"
	"github.com/urnetwork/sidecar/protocol/bridge"
)

func testGivenFolderHash(text string) string {
	sum := sha256.Sum256([]byte(text))
	return hex.EncodeToString(sum[:])
}

func testGivenFolderAction(t *testing.T, deletes bool) *StoredCanonicalAction {
	t.Helper()
	change := &GivenFolderChange{FolderId: Id{7}, Folder: "Taxes", Place: "iCloud Drive", Path: "2026/summary.txt", OldByteCount: 3, OldSha256: testGivenFolderHash("old")}
	if change.Deletes = deletes; !deletes {
		change.NewByteCount, change.NewSha256 = 4, testGivenFolderHash("new!")
	}
	stored, err := NewGivenFolderChangeAction(change)
	if err != nil {
		t.Fatal(err)
	}
	return stored
}

// A phone with one folder, whose files are held by path.
type testGivenFolderPhone struct {
	files map[string]string
	err   error
	// what a check says of the folder
	now GivenFolderCheck
	// the next write fails after it was made, or before
	failAfter, failBefore bool
	dropped               []string
}

func (self *testGivenFolderPhone) Drop(bookmark []byte) {
	self.dropped = append(self.dropped, string(bookmark))
}

func (self *testGivenFolderPhone) Check(ctx context.Context, bookmark []byte) (*GivenFolderCheck, error) {
	if self.err != nil {
		return nil, self.err
	}
	return &self.now, nil
}

func (self *testGivenFolderPhone) List(ctx context.Context, bookmark []byte, directory string) ([]*GivenFolderEntry, error) {
	entries := []*GivenFolderEntry{}
	for name, text := range self.files {
		entries = append(entries, &GivenFolderEntry{Name: name, ByteCount: int64(len(text))})
	}
	slices.SortFunc(entries, func(a *GivenFolderEntry, b *GivenFolderEntry) int { return strings.Compare(a.Name, b.Name) })
	return entries, self.err
}

func (self *testGivenFolderPhone) Open(ctx context.Context, bookmark []byte, name string) (io.ReadCloser, error) {
	text, ok := self.files[name]
	switch {
	case self.err != nil:
		return nil, self.err
	case !ok:
		return nil, ErrGivenFolderFileNone
	}
	return io.NopCloser(strings.NewReader(text)), nil
}

func (self *testGivenFolderPhone) Write(ctx context.Context, bookmark []byte, name string, data []byte, replaces bool) error {
	if _, ok := self.files[name]; ok && !replaces {
		return ErrGivenFolderFileExists
	}
	if self.failBefore {
		return ErrGivenFolderFailed
	}
	self.files[name] = string(data)
	if self.failAfter {
		return ErrGivenFolderFailed
	}
	return nil
}

func (self *testGivenFolderPhone) Remove(ctx context.Context, bookmark []byte, name string) error {
	delete(self.files, name)
	return nil
}

// The gate: it counts what the person is asked, answers as says, and runs the effect, whose outcome it keeps as the real
// one does.
type testGivenFolderGate struct {
	t     *testing.T
	says  bool
	asked []*GivenFolderChange
	ended map[string]*SidecarOutcome
	// before the effect runs, nil for nothing
	between func()
}

func (self *testGivenFolderGate) Authorize(ctx context.Context, action *SidecarAction, decision *bridge.Signed) error {
	if before := self.ended[string(action.Canonical)]; before != nil {
		action.Outcome = before
		return nil
	}
	stored, err := ParseStoredCanonicalAction(action.Canonical)
	if err != nil {
		return err
	}
	change, err := parseGivenFolderChange(stored.Action.GetDeviceAction())
	if err != nil {
		return err
	}
	self.asked = append(self.asked, change)
	if !self.says {
		return ErrApprovalDenied
	}
	if self.between != nil {
		self.between()
	}
	ref, err := action.Effect.Run(ctx, []byte("key"))
	action.Outcome = approvalOutcomeOfRun(ref, err, false)
	self.ended[string(action.Canonical)] = &SidecarOutcome{State: action.Outcome.State}
	return nil
}

type testGivenFolderWorld struct {
	t       *testing.T
	sidecar *Sidecar
	phone   *testGivenFolderPhone
	gate    *testGivenFolderGate
	agent   *harnessAgent
	folder  *GivenFolder
}

func newTestGivenFolderWorld(t *testing.T) *testGivenFolderWorld {
	t.Helper()
	world := &testGivenFolderWorld{t: t, sidecar: newTestSidecar(t), phone: &testGivenFolderPhone{files: map[string]string{}},
		gate: &testGivenFolderGate{t: t, says: true, ended: map[string]*SidecarOutcome{}}}
	// the list is kept in the device's own store, which opens once the device is in a network
	instance, _, _ := newTestRunStoreOn(t, NewSidecarMemoryBackend())
	world.sidecar.instance, world.sidecar.networkId = instance, &testNetworkId
	t.Cleanup(world.sidecar.SetGivenFolderAccess(world.phone))
	var err error
	if world.folder, err = world.sidecar.GiveFolder(Id{}, "Taxes", "iCloud Drive", []byte("bookmark")); err != nil {
		t.Fatal(err)
	}
	harness := newHarnessTestWorld(t, nil, nil, &HarnessArgs{Gate: world.gate})
	world.agent = harness.agent(t, nil).(*harnessAgent)
	return world
}

// Runs one tool as an agent's call.
func (self *testGivenFolderWorld) call(name string, args map[string]any) (string, error) {
	self.t.Helper()
	spec := harnessToolSpecs[name]
	built, err := spec.New(self.agent.harness)
	if err != nil {
		self.t.Fatal(err)
	}
	built.(*harnessFolderTool).sidecar = self.sidecar
	data, err := json.Marshal(args)
	if err != nil {
		self.t.Fatal(err)
	}
	call := self.agent.newLoopCall(self.agent.run, &HarnessPiToolCall{Id: NewId().String(), Name: name, Arguments: data})
	result, err := harnessRunToolCall(self.t.Context(), call, spec, built, data, nil)
	if err != nil {
		return "", err
	}
	return result.result.Text, nil
}

func (self *testGivenFolderWorld) write(name string, text string) error {
	self.t.Helper()
	_, err := self.call(HarnessToolFolderWrite, map[string]any{"folder": "taxes", "path": name, "content": text})
	return err
}

// The list is this device's own: the person's acts change it, a folder that is chosen again keeps its right to write, and
// two folders never have one name.
func TestGivenFoldersAreThePersons(t *testing.T) {
	world := newTestGivenFolderWorld(t)
	connect.AssertEqual(t, world.folder.CanWrite, false)
	connect.AssertEqual(t, world.sidecar.SetGivenFolderCanWrite(world.folder.Id, true), nil)
	second, err := world.sidecar.GiveFolder(Id{}, " taxes\u202e ", "", []byte("other"))
	connect.AssertEqual(t, err, nil)
	connect.AssertEqual(t, second.Name, "taxes 2")
	again, err := world.sidecar.GiveFolder(world.folder.Id, "Taxes", "", []byte("moved"))
	connect.AssertEqual(t, err, nil)
	connect.AssertEqual(t, []any{again.Id, again.CanWrite}, []any{world.folder.Id, true})
	once, err := world.sidecar.GiveFolder(Id{}, "Taxes", "", []byte("moved"))
	connect.AssertEqual(t, err, nil)
	connect.AssertEqual(t, once.Id, world.folder.Id)
	folders, err := world.sidecar.GivenFolders()
	connect.AssertEqual(t, err, nil)
	connect.AssertEqual(t, len(folders), 2)
	connect.AssertEqual(t, bytes.Equal(folders[0].Bookmark, []byte("moved")), true)
	// the person renamed it, and the phone wants another bookmark
	world.phone.now = GivenFolderCheck{Bookmark: []byte("renewed"), Name: "Taxes 2026"}
	connect.AssertEqual(t, world.sidecar.CheckGivenFolder(t.Context(), folders[0]), nil)
	folders, err = world.sidecar.GivenFolders()
	connect.AssertEqual(t, err, nil)
	connect.AssertEqual(t, []string{folders[1].Name, string(folders[1].Bookmark)}, []string{"Taxes 2026", "renewed"})
	connect.AssertEqual(t, world.sidecar.TakeGivenFolder(world.folder.Id), nil)
	// the phone's right goes with the folder
	connect.AssertEqual(t, world.phone.dropped, []string{"bookmark", "renewed"})
	if _, err := world.call(HarnessToolFolderList, map[string]any{"folder": "Taxes"}); !errors.Is(err, ErrGivenFolderUnknown) {
		t.Errorf("a folder the person took back: %v", err)
	}
}

// What is read there marks the run before the model sees it, and reaches the workspace only as a copy.
func TestGivenFolderReadMarksTheRun(t *testing.T) {
	world := newTestGivenFolderWorld(t)
	world.phone.files["a.txt"] = "from somebody"
	text, err := world.call(HarnessToolFolderRead, map[string]any{"folder": "Taxes", "path": "./a.txt"})
	connect.AssertEqual(t, err, nil)
	connect.AssertEqual(t, strings.Contains(text, "from somebody") && strings.Contains(text, HarnessUntrustedBegin), true)
	connect.AssertEqual(t, world.agent.run.Tainted(), true)
	marks, err := world.agent.run.Marks()
	connect.AssertEqual(t, err, nil)
	connect.AssertEqual(t, marks&HarnessMarkPrivate != 0, true)
	for _, name := range []string{"../a.txt", "/a.txt", "b/../../a.txt", "", "a\u202e.txt"} {
		if _, err := world.call(HarnessToolFolderRead, map[string]any{"folder": "Taxes", "path": name}); !errors.Is(err, ErrGivenFolderPath) {
			t.Errorf("%q: %v", name, err)
		}
	}
	if err := world.write("b.txt", "text"); !errors.Is(err, ErrGivenFolderReadOnly) {
		t.Errorf("a write where agents may only read: %v", err)
	}
}

// An agent makes a file and changes its own without a question. Each change of any other file is asked for, once for one
// change, and a file that somebody changed meanwhile is left alone.
func TestGivenFolderChangesAskThePerson(t *testing.T) {
	world := newTestGivenFolderWorld(t)
	connect.AssertEqual(t, world.sidecar.SetGivenFolderCanWrite(world.folder.Id, true), nil)
	world.phone.files["theirs.txt"] = "old"
	connect.AssertEqual(t, world.write("own.txt", "one"), nil)
	connect.AssertEqual(t, world.write("own.txt", "two"), nil)
	connect.AssertEqual(t, len(world.gate.asked), 0)
	world.phone.files["own.txt"] = "the person's"
	connect.AssertEqual(t, world.write("own.txt", "three"), nil)
	connect.AssertEqual(t, len(world.gate.asked), 1)

	connect.AssertEqual(t, world.write("theirs.txt", "new"), nil)
	connect.AssertEqual(t, world.phone.files["theirs.txt"], "new")
	// the same change once more is a new question
	world.phone.files["theirs.txt"] = "old"
	connect.AssertEqual(t, world.write("theirs.txt", "new"), nil)
	connect.AssertEqual(t, world.phone.files["theirs.txt"], "new")
	connect.AssertEqual(t, len(world.gate.asked), 3)
	connect.AssertEqual(t, world.gate.asked[2].Attempt, 1)

	world.gate.says = false
	if _, err := world.call(HarnessToolFolderDelete, map[string]any{"folder": "Taxes", "path": "theirs.txt"}); !errors.Is(err, ErrApprovalDenied) {
		t.Errorf("a refused deletion: %v", err)
	}
	world.gate.says, world.gate.between = true, func() { world.phone.files["theirs.txt"] = "changed meanwhile" }
	if err := world.write("theirs.txt", "newer"); !errors.Is(err, ErrGivenFolderChanged) {
		t.Errorf("a file that changed since the question: %v", err)
	}
	connect.AssertEqual(t, world.phone.files["theirs.txt"], "changed meanwhile")
	world.gate.between = nil
	_, err := world.call(HarnessToolFolderDelete, map[string]any{"folder": "Taxes", "path": "theirs.txt"})
	connect.AssertEqual(t, err, nil)
	connect.AssertEqual(t, world.phone.files["theirs.txt"], "")
}

// Each change of a folder is told as every other change is. That a file of the person's was there, or held the same, isn't: this
// run never looked.
func TestGivenFolderChangesAreTold(t *testing.T) {
	world := newTestGivenFolderWorld(t)
	connect.AssertEqual(t, world.sidecar.SetGivenFolderCanWrite(world.folder.Id, true), nil)
	world.phone.files["theirs.txt"] = "one\n"
	for _, one := range []struct{ name, content, want string }{
		{"own.txt", "one\n", "[sidecar] saved own.txt in Taxes, 1 line"},
		{"own.txt", "one\ntwo\n", "[sidecar] changed own.txt in Taxes, 2 lines now"},
		{"own.txt", "one\ntwo\n", "[sidecar] Nothing was changed: own.txt in Taxes held that already"},
		{"theirs.txt", "one\n", "[sidecar] saved theirs.txt in Taxes, 1 line"},
		{"theirs.txt", "two\n", "[sidecar] saved theirs.txt in Taxes, 1 line"},
	} {
		if text, err := world.call(HarnessToolFolderWrite, map[string]any{"folder": "Taxes", "path": one.name, "content": one.content}); err != nil || text != one.want {
			t.Errorf("%s of %q: %q, %v", one.name, one.content, text, err)
		}
	}
	if text, err := world.call(HarnessToolFolderDelete, map[string]any{"folder": "Taxes", "path": "own.txt"}); err != nil || text != "[sidecar] deleted own.txt in Taxes" {
		t.Errorf("a deletion: %q, %v", text, err)
	}
}

// A write that the phone calls failed is judged by the file, and so is one that the app was killed in.
func TestGivenFolderChangeIsSettledByTheFile(t *testing.T) {
	world := newTestGivenFolderWorld(t)
	connect.AssertEqual(t, world.sidecar.SetGivenFolderCanWrite(world.folder.Id, true), nil)
	change := &GivenFolderChange{FolderId: world.folder.Id, Folder: "Taxes", Path: "a.txt", OldByteCount: 3, OldSha256: testGivenFolderHash("old"),
		NewByteCount: 3, NewSha256: testGivenFolderHash("new")}
	stored, err := NewGivenFolderChangeAction(change)
	connect.AssertEqual(t, err, nil)
	run := func() error {
		_, err := (&givenFolderChangeEffect{sidecar: world.sidecar, change: change, data: []byte("new")}).Run(t.Context(), nil)
		return err
	}
	for _, each := range []struct {
		file          string
		before, after bool
		notDone       bool
		want          ApprovalOutcomeState
	}{
		{file: "old", after: true, want: ApprovalOutcomeDone},
		{file: "old", before: true, notDone: true, want: ApprovalOutcomeNotDone},
		{file: "new", want: ApprovalOutcomeDone},
		{file: "else", notDone: true, want: ApprovalOutcomeUncertain},
	} {
		world.phone.files["a.txt"], world.phone.failBefore, world.phone.failAfter = each.file, each.before, each.after
		if err := run(); errors.Is(err, ErrSidecarEffectNotDone) != each.notDone || err != nil && !each.notDone {
			t.Errorf("%+v: %v", each, err)
		}
		outcome, err := world.sidecar.givenFolderChangeLookup(t.Context(), stored.Bytes, nil)
		if err != nil || outcome.State != each.want {
			t.Errorf("%+v is settled as %+v, %v", each, outcome, err)
		}
	}
	connect.AssertEqual(t, world.sidecar.TakeGivenFolder(world.folder.Id), nil)
	if err := run(); !errors.Is(err, ErrSidecarEffectNotDone) {
		t.Errorf("a change in a folder that the person took back: %v", err)
	}
}

// A card whose words don't follow from its body is refused, and so is a body that names no such change.
func TestGivenFolderChangeReadsBack(t *testing.T) {
	for _, deletes := range []bool{false, true} {
		device := testGivenFolderAction(t, deletes).Action.GetDeviceAction()
		change, err := parseGivenFolderChange(device)
		connect.AssertEqual(t, err, nil)
		connect.AssertEqual(t, change.Deletes, deletes)
		device.Lines[1] = "File harmless.txt"
		if _, err := parseGivenFolderChange(device); !errors.Is(err, ErrCanonicalActionInvalid) {
			t.Errorf("a card with other words: %v", err)
		}
		for _, name := range []string{"", ".", "..", "../a", "/a", "a//b", "a/./b", "a\\b", "a\nb", strings.Repeat("a", 2000)} {
			other := *change
			other.Path = name
			if _, err := NewGivenFolderChangeAction(&other); !errors.Is(err, ErrCanonicalActionInvalid) {
				t.Errorf("%q: %v", name, err)
			}
		}
	}
}
