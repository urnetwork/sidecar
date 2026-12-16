//go:build !js && !ios_extension && !sidecar_http

package sidecar

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"io"
	"math/rand/v2"
	"os"
	"path/filepath"
	"reflect"
	"runtime"
	"slices"
	"strings"
	"testing"
)

var errTestAgentxStageIo = errors.New("synthetic stage I/O failure")

// Observes staged files written through the real native sealed store.
type testAgentxStageBackend struct {
	*osStoreBackend
	stageRenames int
	afterRename  func(string) error
	beforeRemove func(string) error
}

func (self *testAgentxStageBackend) CreateTemp() (SidecarStoreBackendFile, error) {
	file, err := self.osStoreBackend.CreateTemp()
	if err != nil {
		return nil, err
	}
	return &testAgentxStageFile{SidecarStoreBackendFile: file, stage: self}, nil
}

func (self *testAgentxStageBackend) Remove(name string) error {
	if isTestAgentxStagePath(name) && self.beforeRemove != nil {
		if err := self.beforeRemove(name); err != nil {
			return err
		}
	}
	return self.osStoreBackend.Remove(name)
}

type testAgentxStageFile struct {
	SidecarStoreBackendFile
	stage *testAgentxStageBackend
}

func (self *testAgentxStageFile) Rename(name string) error {
	if err := self.SidecarStoreBackendFile.Rename(name); err != nil {
		return err
	}
	if isTestAgentxStagePath(name) {
		self.stage.stageRenames += 1
		if self.stage.afterRename != nil {
			return self.stage.afterRename(name)
		}
	}
	return nil
}

func isTestAgentxStagePath(name string) bool {
	return strings.Contains(name, "/"+networkScratchName+"/"+agentxStagingDirectory+"/")
}

func testAgentxStageStore(t *testing.T) (*testAgentxStageBackend, SidecarStore) {
	t.Helper()
	backend, err := NewSidecarOsBackend(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	observed := &testAgentxStageBackend{osStoreBackend: backend.(*osStoreBackend)}
	instance, _ := scratchTestEnrolledInstance(t, observed, newFakeKeyStore())
	return observed, instance.Store(&testNetworkId)
}

func testNewAgentxStage(t *testing.T, store SidecarStore, memoryByteCount int64) *agentxStaging {
	t.Helper()
	settings := DefaultProgramSettings()
	settings.ArchiveMemoryMaxByteCount = memoryByteCount
	stage, err := newAgentxStaging(store, settings)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := stage.Close(); err != nil {
			t.Error(err)
		}
	})
	return stage
}

func testRequireAgentxStageCleaned(t *testing.T, backend *testAgentxStageBackend, stage *agentxStaging) {
	t.Helper()
	entries, err := stage.store.List("")
	if err != nil || len(entries) != 0 || stage.store.touched || len(stage.payloads) != 0 {
		t.Fatalf("archive staging retained ownership or files: %d, %v", len(entries), err)
	}
	directory := filepath.Join(backend.directory, networkTreeName, testNetworkId.String(), networkScratchName, agentxStagingDirectory, stage.name)
	if _, err := os.Stat(directory); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("owned scratch directory remains: %v", err)
	}
}

// A pseudorandom fixture exercises the compressed working set as well as the expanded one.
func testAgentxSpillText(size int) string {
	data := make([]byte, size)
	random := rand.NewChaCha8([32]byte{17})
	random.Read(data)
	return base64.StdEncoding.EncodeToString(data)
}

func TestAgentxBoundedEntriesSpillAndRoundTrip(t *testing.T) {
	backend, store := testAgentxStageStore(t)
	text := testAgentxSpillText(112 * 1024)
	canary := "synthetic instruction spill fixture"
	backend.afterRename = func(name string) error {
		path := filepath.Join(backend.directory, filepath.FromSlash(name))
		data, err := os.ReadFile(path)
		if err != nil || len(data) == 0 || bytes.Contains(data, []byte(canary)) {
			t.Errorf("scratch file did not contain sealed bytes: %v", err)
		}
		if runtime.GOOS != "windows" {
			for path, expected := range map[string]os.FileMode{path: 0o600, filepath.Dir(filepath.Dir(path)): 0o700} {
				info, err := os.Stat(path)
				if err != nil || info.Mode().Perm() != expected {
					t.Errorf("scratch permissions differ from %o: %v", expected, err)
				}
			}
		}
		return nil
	}
	program := testProgramDefinition()
	program.Agents[0].Spec.Instructions = canary + "\n" + text
	program.Agents[1].Spec.Model = text
	session := BlobOf([]byte("{\"type\":\"session\"}\n"))
	attachment := []byte("synthetic attachment")
	blob := BlobOf(attachment)
	defer session.Close()
	defer blob.Close()
	prepared := &agentxPreparedMembers{
		schedule: &agentxPreparedSchedule{Trigger: "daily", Runner: "desktop"},
		sessions: []agentxPreparedSession{{agent: program.Entry, body: session}},
		files:    []agentxPreparedFile{{digest: sha256.Sum256(attachment), body: blob}},
	}
	created := testAgentxWrittenTime()
	want, err := encodeAgentxPreparedDefinition(program, created, prepared, nil)
	if err != nil {
		t.Fatal(err)
	}
	var output bytes.Buffer
	writer := testNewAgentxStage(t, store, 4*1024)
	if err := writer.write(t.Context(), &output, program, created, prepared, nil); err != nil {
		t.Fatal(err)
	}
	if backend.stageRenames == 0 || !bytes.Equal(output.Bytes(), want) {
		t.Fatal("bounded export must spill and preserve the ordinary writer's bytes")
	}
	testRequireAgentxStageCleaned(t, backend, writer)
	beforeRead := backend.stageRenames
	reader := testNewAgentxStage(t, store, 4*1024)
	got, err := reader.read(t.Context(), &output, nil)
	if err != nil {
		t.Fatal(err)
	}
	baseline, err := readAgentxArchive(bytes.NewReader(want), nil)
	if err != nil || !reflect.DeepEqual(got, baseline) || backend.stageRenames == beforeRead {
		t.Fatalf("bounded import did not spill and return the ordinary reader's checked result: %v", err)
	}
	testRequireAgentxStageCleaned(t, backend, reader)
}

func TestAgentxBoundedReadSharesRawBudgetAndKeepsHistoryHashOnly(t *testing.T) {
	backend, store := testAgentxStageStore(t)
	members := testAgentxMembers()
	history := strings.Repeat("{}\n", 32*1024)
	members = append(members, testAgentxFile("sessions/entry.jsonl", history))
	raw, _ := testAgentxTar(t, members, nil)
	reader := testNewAgentxStage(t, store, 4*1024)
	archive, err := reader.read(t.Context(), bytes.NewReader(testAgentxGzip(t, raw)), nil)
	if err != nil || archive == nil || archive.historyByteCount == nil || *archive.historyByteCount != int64(len(history)) || backend.stageRenames != 0 {
		t.Fatalf("large history should contribute only its checked size and digest: %v", err)
	}
	testRequireAgentxStageCleaned(t, backend, reader)

	// Each retained body fits by itself. The two instruction bodies cannot fit together.
	members[3] = testAgentxFile("agents/entry.md", strings.Repeat("e", 3*1024))
	members[5] = testAgentxFile("agents/helper.md", strings.Repeat("h", 3*1024))
	raw, _ = testAgentxTar(t, members, nil)
	reader = testNewAgentxStage(t, store, 4*1024)
	archive, err = reader.read(t.Context(), bytes.NewReader(testAgentxGzip(t, raw)), nil)
	if err != nil || archive == nil || backend.stageRenames == 0 {
		t.Fatalf("retained raw members must share the operation's staging budget: %v", err)
	}
	testRequireAgentxStageCleaned(t, backend, reader)
}

func TestAgentxBoundedReadKeepsLateRefusalsPrivate(t *testing.T) {
	backend, store := testAgentxStageStore(t)
	members := testAgentxMembers()
	members[3] = testAgentxFile("agents/entry.md", testAgentxSpillText(8*1024))
	raw, _ := testAgentxTar(t, members, nil)
	badTrailer := slices.Clone(testAgentxGzip(t, raw))
	badTrailer[len(badTrailer)-1] ^= 1
	badInventory, _ := testAgentxTar(t, members, func(manifest []byte) []byte {
		return bytes.Replace(manifest, []byte("agents/entry.md"), []byte("agents/other.md"), 1)
	})
	for _, fixture := range []struct {
		name string
		data []byte
	}{
		{name: "gzip footer", data: badTrailer},
		{name: "manifest inventory", data: testAgentxGzip(t, badInventory)},
	} {
		before := backend.stageRenames
		stage := testNewAgentxStage(t, store, 0)
		archive, err := stage.read(t.Context(), bytes.NewReader(fixture.data), nil)
		_, baseline := readAgentxArchive(bytes.NewReader(fixture.data), nil)
		if archive != nil || err == nil || baseline == nil || err.Error() != baseline.Error() || backend.stageRenames == before {
			t.Errorf("%s did not match the ordinary reader's refusal after spilling: %v, want %v", fixture.name, err, baseline)
		}
		testRequireAgentxStageCleaned(t, backend, stage)
	}
}

func TestAgentxBoundedReadRefusesAnUnfinishedStage(t *testing.T) {
	backend, store := testAgentxStageStore(t)
	raw, _ := testAgentxTar(t, testAgentxMembers(), nil)
	archive := testAgentxGzip(t, raw)
	for _, cancelDuringWrite := range []bool{false, true} {
		stage := testNewAgentxStage(t, store, 0)
		ctx, cancel := context.WithCancel(t.Context())
		var expected error = agentxRefusal("archive staging write")
		if cancelDuringWrite {
			expected = context.Canceled
		}
		backend.afterRename = func(name string) error {
			if cancelDuringWrite {
				cancel()
				return nil
			}
			return errTestAgentxStageIo
		}
		got, err := stage.read(ctx, bytes.NewReader(archive), nil)
		cancel()
		if got != nil || !errors.Is(err, expected) || errors.Is(err, errTestAgentxStageIo) {
			t.Errorf("stage failure or cancellation returned a definition or an unexpected error: %v", err)
		}
		testRequireAgentxStageCleaned(t, backend, stage)
	}
}

func TestAgentxBoundedReadRetriesOwnedCleanup(t *testing.T) {
	backend, store := testAgentxStageStore(t)
	raw, _ := testAgentxTar(t, testAgentxMembers(), nil)
	compressed := testAgentxGzip(t, raw)
	first := testNewAgentxStage(t, store, 0)
	backend.beforeRemove = func(name string) error {
		if strings.Contains(name, "/"+first.name+"/") {
			return errTestAgentxStageIo
		}
		return nil
	}
	got, err := first.read(t.Context(), bytes.NewReader(compressed), nil)
	if got != nil || !errors.Is(err, agentxRefusal("archive staging cleanup")) {
		t.Fatalf("failed cleanup returned a definition or unexpected refusal: %v", err)
	}
	second := testNewAgentxStage(t, store, 0)
	got, err = second.read(t.Context(), bytes.NewReader(compressed), nil)
	if got == nil || err != nil {
		t.Fatalf("a separate staging operation depended on the first operation's cleanup: %v", err)
	}
	testRequireAgentxStageCleaned(t, backend, second)
	if entries, err := first.store.List(""); err != nil || len(entries) == 0 {
		t.Fatalf("first operation's retained paths were not isolated: %v", err)
	}
	backend.beforeRemove = nil
	if err := first.Close(); err != nil {
		t.Fatal(err)
	}
	testRequireAgentxStageCleaned(t, backend, first)
}

func TestAgentxBoundedReadCancelsDuringCleanup(t *testing.T) {
	backend, store := testAgentxStageStore(t)
	raw, _ := testAgentxTar(t, testAgentxMembers(), nil)
	stage := testNewAgentxStage(t, store, 0)
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	backend.beforeRemove = func(string) error {
		cancel()
		return nil
	}
	archive, err := stage.read(ctx, bytes.NewReader(testAgentxGzip(t, raw)), nil)
	if archive != nil || !errors.Is(err, context.Canceled) {
		t.Fatalf("cancellation during cleanup must withhold the definition: %v", err)
	}
	testRequireAgentxStageCleaned(t, backend, stage)
}

func TestAgentxBoundedReadRefusesMemoryBackedSpill(t *testing.T) {
	instance, _ := scratchTestEnrolledInstance(t, NewSidecarMemoryBackend(), newFakeKeyStore())
	store := instance.Store(&testNetworkId)
	raw, _ := testAgentxTar(t, testAgentxMembers(), nil)
	compressed := testAgentxGzip(t, raw)
	stage := testNewAgentxStage(t, store, 4*1024)
	archive, err := stage.read(t.Context(), bytes.NewReader(compressed), nil)
	if archive == nil || err != nil || stage.store != nil {
		t.Fatalf("memory-only stage refused an archive within its budget: %v", err)
	}
	stage = testNewAgentxStage(t, store, 0)
	archive, err = stage.read(t.Context(), bytes.NewReader(compressed), nil)
	if archive != nil || !errors.Is(err, agentxRefusal("archive staging write")) || stage.store != nil {
		t.Fatalf("memory-backed spill bypassed the raw staging budget: %v", err)
	}
}

type testAgentxRefusedOutput struct{}

func (testAgentxRefusedOutput) Write([]byte) (int, error) { return 0, errTestAgentxStageIo }

func TestAgentxBoundedWriteKeepsFailuresPrivateAndDisposes(t *testing.T) {
	backend, store := testAgentxStageStore(t)
	program := testProgramDefinition()
	created := testAgentxWrittenTime()
	want, err := encodeAgentxDefinition(program, created, nil)
	if err != nil {
		t.Fatal(err)
	}
	limits := DefaultProgramSettings()
	limits.CompressedMaxByteCount = int64(len(want) - 1)
	var output bytes.Buffer
	stage := testNewAgentxStage(t, store, 0)
	err = stage.write(t.Context(), &output, program, created, nil, limits)
	if output.Len() != 0 || !errors.Is(err, agentxRefusal("compressed archive bytes")) {
		t.Fatalf("a late compressed limit wrote output or returned an unexpected error: %v", err)
	}
	testRequireAgentxStageCleaned(t, backend, stage)

	stage = testNewAgentxStage(t, store, 0)
	err = stage.write(t.Context(), testAgentxRefusedOutput{}, program, created, nil, nil)
	if !errors.Is(err, agentxRefusal("archive staging copy")) || errors.Is(err, errTestAgentxStageIo) {
		t.Fatalf("output error did not return a content-free failure: %v", err)
	}
	testRequireAgentxStageCleaned(t, backend, stage)
	if err := stage.write(t.Context(), io.Discard, program, created, nil, nil); !errors.Is(err, agentxRefusal("archive staging already used")) {
		t.Fatalf("disposed stage allowed reuse: %v", err)
	}
}

// An enrolled Sidecar over the observed native store, holding only what the archive entry reads.
func testAgentxEnrolledHost(t *testing.T, memoryByteCount int64) (*testAgentxStageBackend, *Sidecar) {
	t.Helper()
	backend, store := testAgentxStageStore(t)
	settings := DefaultSidecarSettings()
	settings.Program.ArchiveMemoryMaxByteCount = memoryByteCount
	network := testNetworkId
	host := &Sidecar{
		ctx: t.Context(), instance: store.(*sealedStore).instance, networkId: &network, settings: settings,
		log: NewNoopLogger(),
	}
	return backend, host
}

// Fails if any operation's directory remains in the network's archive staging.
func testRequireAgentxStagingEmpty(t *testing.T, backend *testAgentxStageBackend) {
	t.Helper()
	directory := filepath.Join(backend.directory, networkTreeName, testNetworkId.String(), networkScratchName, agentxStagingDirectory)
	entries, err := os.ReadDir(directory)
	if err != nil && !errors.Is(err, os.ErrNotExist) || len(entries) != 0 {
		t.Fatalf("archive staging kept %d entries: %v", len(entries), err)
	}
}

// Calls at the first write, then passes every write on.
type testAgentxHookedOutput struct {
	output io.Writer
	hook   func()
}

func (self *testAgentxHookedOutput) Write(p []byte) (int, error) {
	if self.hook != nil {
		self.hook()
		self.hook = nil
	}
	return self.output.Write(p)
}

// Calls at the input's first read or at its end, then reads on.
type testAgentxHookedInput struct {
	input   io.Reader
	atStart func()
	atEnd   func()
}

func (self *testAgentxHookedInput) Read(p []byte) (int, error) {
	if self.atStart != nil {
		self.atStart()
		self.atStart = nil
	}
	n, err := self.input.Read(p)
	if err == io.EOF && self.atEnd != nil {
		self.atEnd()
		self.atEnd = nil
	}
	return n, err
}

func TestAgentxEnrolledEntryRefusesWithoutAnOpenNetwork(t *testing.T) {
	_, host := testAgentxEnrolledHost(t, 0)
	raw, _ := testAgentxTar(t, testAgentxMembers(), nil)
	compressed := testAgentxGzip(t, raw)
	program, created := testProgramDefinition(), testAgentxWrittenTime()
	restore := host.MoveNetworkForTest(nil)
	var output bytes.Buffer
	if err := host.writeProgramAgentx(t.Context(), &output, program, created, nil); output.Len() != 0 ||
		!errors.Is(err, agentxRefusal("archive network")) {
		t.Fatalf("an unenrolled device wrote an archive: %v", err)
	}
	if archive, err := host.readProgramAgentx(t.Context(), bytes.NewReader(compressed)); archive != nil ||
		!errors.Is(err, agentxRefusal("archive network")) {
		t.Fatalf("an unenrolled device read an archive: %v", err)
	}
	restore()
	host.instance.Lock()
	if err := host.writeProgramAgentx(t.Context(), &output, program, created, nil); output.Len() != 0 ||
		!errors.Is(err, agentxRefusal("archive network")) {
		t.Fatalf("a locked device wrote an archive: %v", err)
	}
	if archive, err := host.readProgramAgentx(t.Context(), bytes.NewReader(compressed)); archive != nil ||
		!errors.Is(err, agentxRefusal("archive network")) {
		t.Fatalf("a locked device read an archive: %v", err)
	}
}

func TestAgentxEnrolledEntryWithholdsAfterTheNetworkMoves(t *testing.T) {
	backend, host := testAgentxEnrolledHost(t, 0)
	other := NewId()
	program, created := testProgramDefinition(), testAgentxWrittenTime()
	var output bytes.Buffer
	var restore func()
	hooked := &testAgentxHookedOutput{output: &output, hook: func() { restore = host.MoveNetworkForTest(&other) }}
	if err := host.writeProgramAgentx(t.Context(), hooked, program, created, nil); !errors.Is(err, agentxRefusal("archive network changed")) {
		t.Fatalf("an export across a network change did not refuse: %v", err)
	}
	restore()
	testRequireAgentxStagingEmpty(t, backend)

	spills := backend.stageRenames
	input := &testAgentxHookedInput{input: bytes.NewReader(output.Bytes()), atEnd: func() { restore = host.MoveNetworkForTest(nil) }}
	if archive, err := host.readProgramAgentx(t.Context(), input); archive != nil || !errors.Is(err, agentxRefusal("archive network changed")) ||
		backend.stageRenames == spills {
		t.Fatalf("an import across a logout handed on a definition: %v", err)
	}
	restore()
	testRequireAgentxStagingEmpty(t, backend)
	if archive, err := host.readProgramAgentx(t.Context(), bytes.NewReader(output.Bytes())); archive == nil || err != nil {
		t.Fatalf("the same archive did not read once the network held: %v", err)
	}
	testRequireAgentxStagingEmpty(t, backend)
}

func TestAgentxEnrolledEntryEndsWithTheSidecar(t *testing.T) {
	backend, host := testAgentxEnrolledHost(t, 0)
	raw, _ := testAgentxTar(t, testAgentxMembers(), nil)
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	host.ctx = ctx
	input := &testAgentxHookedInput{input: bytes.NewReader(testAgentxGzip(t, raw)), atEnd: cancel}
	if archive, err := host.readProgramAgentx(t.Context(), input); archive != nil || !errors.Is(err, context.Canceled) ||
		backend.stageRenames == 0 {
		t.Fatalf("a closing Sidecar's import handed on a definition: %v", err)
	}
	testRequireAgentxStagingEmpty(t, backend)
	var output bytes.Buffer
	if err := host.writeProgramAgentx(t.Context(), &output, testProgramDefinition(), testAgentxWrittenTime(), nil); output.Len() != 0 ||
		!errors.Is(err, context.Canceled) {
		t.Fatalf("a closed Sidecar's export wrote: %v", err)
	}
	testRequireAgentxStagingEmpty(t, backend)
}

func TestAgentxEnrolledEntryKeepsTheCorpusRulesWhileSpilling(t *testing.T) {
	backend, host := testAgentxEnrolledHost(t, 0)
	entries, err := testAgentxCorpusFiles.ReadDir("testdata/program/agentx")
	if err != nil || len(entries) != len(testAgentxCorpusDigests) {
		t.Fatalf("corpus listing: %d, %v", len(entries), err)
	}
	for _, entry := range entries {
		data := testAgentxCorpusFixture(t, entry.Name())
		want, wantErr := readAgentxArchive(bytes.NewReader(data), nil)
		got, err := host.readProgramAgentx(t.Context(), bytes.NewReader(data))
		switch {
		case wantErr != nil:
			if got != nil || err == nil || !errors.Is(err, errAgentxRefused) || err.Error() != wantErr.Error() {
				t.Errorf("%s: the entry answered %v, the reader %v", entry.Name(), err, wantErr)
			}
		case err != nil || !reflect.DeepEqual(got, want):
			t.Errorf("%s: the entry did not hand on the reader's definition: %v", entry.Name(), err)
		}
		testRequireAgentxStagingEmpty(t, backend)
	}
	if backend.stageRenames == 0 {
		t.Fatal("no corpus member spilled through the entry")
	}
}
