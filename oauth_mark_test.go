//go:build !ios_extension && !sidecar_http

// The limited_use mark (DESIGN-COMPUTE §25.10; CONN-M13-07): a limited_use definition's read marks its run
// write-ahead, kept across a restart and every rewrite, a missing run file reading marked; an any definition's marks
// nothing; the synthetic service read R2-04's acceptance drives, after which no call of the run, nor one of the gateway
// binding its harness process's runs, reaches a model the rule refuses, after a restart too; and the provenance bit a
// marked run's push carries, read back by a reader, sealed by an effect, refused on a git-mode effect, and ignored by
// format 1's classifier and by a reader that predates the field.

package sidecar

import (
	"bytes"
	"context"
	"errors"
	"io"
	"slices"
	"strings"
	"testing"

	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/reflect/protodesc"
	"google.golang.org/protobuf/types/descriptorpb"
	"google.golang.org/protobuf/types/dynamicpb"

	"github.com/urnetwork/sidecar/protocol"
)

// A limited_use definition's read marks its run before it returns: the mark is in memory as the fsync runs, so a
// racing reader reads it, and on disk when it returns; a restart, a rewrite and a taint keep it; a failed fsync fails
// the read while the run still reads marked; and a run whose file is missing reads marked.
func TestLimitedUseMarkWriteAheadAndKept(t *testing.T) {
	backend := newGateBackend()
	instance, runs, clock := newTestRunStoreOn(t, backend)
	runId := createTestRun(t, runs)
	google := testConnectionDefinition(t, "google")
	ctx := context.Background()
	if RunMarksLimitedUse(runs.Marks(runId)) {
		t.Fatal("a fresh run reads marked")
	}

	backend.armSync()
	returned := make(chan error, 1)
	go func() {
		returned <- MarkServiceRead(ctx, runs, runId, google)
	}()
	<-backend.entered
	select {
	case err := <-returned:
		t.Fatalf("the mark returned %v before its fsync", err)
	default:
	}
	if !RunMarksLimitedUse(runs.Marks(runId)) {
		t.Error("a racing reader read the run unmarked while its mark was in flight")
	}
	close(backend.release)
	if err := <-returned; err != nil {
		t.Fatal(err)
	}
	reopened := reopenTestRunStore(t, instance, clock)
	if marks, err := reopened.Marks(runId); err != nil || !slices.Equal(marks, []string{RunMarkLimitedUse}) {
		t.Fatalf("after a restart: %v %v", marks, err)
	}
	if err := reopened.AddGap(ctx, runId, "missed_event"); err != nil {
		t.Fatal(err)
	}
	if err := reopened.Taint(ctx, runId, RunTaintUntrustedData); err != nil {
		t.Fatal(err)
	}
	if file, err := reopenTestRunStore(t, instance, clock).Get(runId); err != nil || !slices.Contains(file.Marks, RunMarkLimitedUse) {
		t.Fatalf("after a rewrite and a taint: %+v %v", file, err)
	}
	if !RunMarksLimitedUse(reopened.Marks(NewId())) {
		t.Error("a run whose file is missing reads unmarked")
	}

	faulty := &runSyncFaultBackend{SidecarStoreBackend: NewSidecarMemoryBackend()}
	_, faultyRuns, _ := newTestRunStoreOn(t, faulty)
	faultyRun := createTestRun(t, faultyRuns)
	faulty.setFailing(true)
	if err := MarkServiceRead(ctx, faultyRuns, faultyRun, google); err == nil {
		t.Fatal("a mark whose fsync failed answered nil")
	}
	if !RunMarksLimitedUse(faultyRuns.Marks(faultyRun)) {
		t.Error("a run whose mark failed to write reads unmarked")
	}
}

// A read under an any definition (Microsoft's) marks nothing, a limited_use one (Google's) marks, and one whose rule this
// build does not know marks, failing closed; a read with no run or no definition is refused. The mark's name is the one
// INFER's router and the Harness's session entries read.
func TestLimitedUseAnyDefinitionLeavesNoMark(t *testing.T) {
	_, runs, _ := newTestRunStoreOn(t, NewSidecarMemoryBackend())
	ctx := context.Background()
	microsoft := testConnectionDefinition(t, "microsoft")
	google := testConnectionDefinition(t, "google")
	anyRun := createTestRun(t, runs)
	if err := MarkServiceRead(ctx, runs, anyRun, microsoft); err != nil {
		t.Fatal(err)
	}
	if marks, err := runs.Marks(anyRun); err != nil || len(marks) != 0 || RunMarksLimitedUse(marks, err) {
		t.Fatalf("an any definition's read marked %v %v", marks, err)
	}
	newer := *google
	newer.ModelRule = "a_rule_of_a_newer_build"
	unknownRun := createTestRun(t, runs)
	if err := MarkServiceRead(ctx, runs, unknownRun, &newer); err != nil || !RunMarksLimitedUse(runs.Marks(unknownRun)) {
		t.Fatalf("an unknown rule's read: %v", err)
	}
	if err := MarkServiceRead(ctx, runs, Id{}, google); !errors.Is(err, ErrRunUnknown) {
		t.Errorf("a limited_use read bound to no run: %v", err)
	}
	if err := MarkServiceRead(ctx, runs, anyRun, nil); err == nil {
		t.Error("a read with no definition marked nothing and answered nil")
	}
	if !slices.Equal(HarnessMarkLimitedUse.Names(), []string{RunMarkLimitedUse}) || inferMarkLimitedUse != RunMarkLimitedUse {
		t.Error("the mark's name is not the router's and the session entries'")
	}
	if !RunMarksLimitedUse([]string{"a_mark_of_a_newer_build"}, nil) || RunMarksLimitedUse([]string{"private"}, nil) {
		t.Error("an unknown mark reads unmarked, or private reads limited_use")
	}
}

// The router's marks over a run store: a run's as RunStore.Marks answers them, a binding's the union over the runs of
// its handle's harness process, as GW's binder reads them.
type testLimitedUseMarks struct {
	runs         *RunStore
	handleRunIds map[string][]Id
}

// See InferMarkSource.
func (self *testLimitedUseMarks) RunMarks(ctx context.Context, runId Id) ([]string, error) {
	return self.runs.Marks(runId)
}

// See InferMarkSource.
func (self *testLimitedUseMarks) BindingMarks(ctx context.Context, binding *InferBinding) ([]string, error) {
	union := []string{}
	for _, runId := range self.handleRunIds[binding.Handle] {
		marks, err := self.runs.Marks(runId)
		if err != nil {
			return nil, err
		}
		for _, mark := range marks {
			if !slices.Contains(union, mark) {
				union = append(union, mark)
			}
		}
	}
	return union, nil
}

// See InferMarkSource.
func (self *testLimitedUseMarks) RunSession(ctx context.Context, runId Id) (Id, error) {
	return self.runs.Session(runId)
}

// See InferMarkSource.
func (self *testLimitedUseMarks) BindingLimitedSessions(ctx context.Context, binding *InferBinding) ([]Id, error) {
	sessions := []Id{}
	for _, runId := range self.handleRunIds[binding.Handle] {
		if !RunMarksLimitedUse(self.runs.Marks(runId)) {
			continue
		}
		session, err := self.runs.Session(runId)
		if err != nil {
			return nil, err
		}
		sessions = append(sessions, session)
	}
	return sessions, nil
}

// R2-04's acceptance for the mark: one run marked through a synthetic service read; its own calls, and a gateway call
// whose binding names its harness process's runs, reach no model the limited_use line refuses, nothing of them
// dispatched, after a restart too, while a listed model and a clean run's calls go on; a run whose marks do not read is
// refused.
func TestLimitedUseSyntheticServiceRead(t *testing.T) {
	instance, runs, clock := newTestRunStoreOn(t, NewSidecarMemoryBackend())
	marked := createTestRun(t, runs)
	sibling := createTestRun(t, runs)
	clean := createTestRun(t, runs)
	marks := &testLimitedUseMarks{runs: runs, handleRunIds: map[string][]Id{"codex-501": {sibling, marked}, "claude-502": {clean}}}
	world := newTestInferCheckWorld(t, func(world *testInferCheckWorld) {
		world.sources.Marks = marks
		for _, runId := range []Id{marked, sibling, clean} {
			world.asker.attached[runId] = true
		}
		world.asker.answer = func(ask *InferDisclosureAsk) (bool, error) {
			world.acks.acknowledge(ask.DisclosureId, ask.DisclosureVersion)
			return true, nil
		}
	})
	ctx := context.Background()
	if err := MarkServiceRead(ctx, runs, marked, testConnectionDefinition(t, "google")); err != nil {
		t.Fatal(err)
	}
	refusedModel := "engy-glm-5.2-off"
	bound := testInferRunRequest(refusedModel, sibling)
	bound.Binding = &InferBinding{GrantId: NewId(), Handle: "codex-501"}
	for _, request := range []*InferRequest{testInferRunRequest(refusedModel, marked), bound} {
		testInferErrorOf(t, world.infer(t, request), InferErrorServiceModel)
	}
	if world.dispatched() != 0 {
		t.Fatal("a marked call reached a model the rule refuses")
	}
	if err := world.infer(t, testInferRunRequest("engy-deepseek-v4.1-flash-off", marked)); err != nil {
		t.Errorf("a listed model on the marked run: %v", err)
	}
	cleanBound := testInferRunRequest(refusedModel, clean)
	cleanBound.Binding = &InferBinding{GrantId: NewId(), Handle: "claude-502"}
	if err := world.infer(t, cleanBound); err != nil {
		t.Errorf("a clean harness process's call: %v", err)
	}

	// a restarted daemon reads the mark from the run's file
	dispatched := world.dispatched()
	marks.runs = reopenTestRunStore(t, instance, clock)
	testInferErrorOf(t, world.infer(t, testInferRunRequest(refusedModel, marked)), InferErrorServiceModel)
	testInferErrorOf(t, world.infer(t, bound), InferErrorServiceModel)
	missing := testInferErrorOf(t, world.infer(t, testInferRunRequest(refusedModel, NewId())), InferErrorModelRefused)
	if missing.Reason != InferRefusedRuleMarks {
		t.Errorf("a run whose marks do not read: %+v", missing)
	}
	if world.dispatched() != dispatched {
		t.Fatal("a marked call reached a model after the restart")
	}
}

// A marked run's push carries limited_use in its sealed provenance beside the tainted bit and a reader that asks reads
// it back, each version its own push's, §16.6's effect's among them; format 1's classifier reads past it, and so does a
// reader built before the field.
func TestLimitedUseProvenanceBit(t *testing.T) {
	writer := newEvsTestWriter(t)
	writer.server.know("marked.md", "clean.md", "one.md", "CLAUDE.md")
	ctx := context.Background()
	write := func(path string, content string, limitedUse bool) {
		t.Helper()
		if _, err := writer.repo.WritePaths(ctx, &EvsWritePathsArgs{Tainted: true, LimitedUse: limitedUse, Writes: []*EvsPathWrite{
			{Path: path, Content: bytes.NewReader([]byte(content))},
		}}); err != nil {
			t.Fatal(err)
		}
	}
	write("marked.md", "a summary of the person's calendar", true)
	write("clean.md", "a summary of a web page", false)
	if _, err := writer.repo.Write(ctx, &EvsWriteArgs{Path: "one.md", Content: strings.NewReader("one"), Size: 3, LimitedUse: true}); err != nil {
		t.Fatal(err)
	}
	effect := &EvsWriteEffect{Repo: writer.repo, Path: "CLAUDE.md", Content: strings.NewReader("# rules\n"), Tainted: true, LimitedUse: true}
	if _, err := effect.Run(ctx, []byte("effect key")); err != nil {
		t.Fatal(err)
	}
	reader := writer.provenanceReader(t, "limited use reader")
	repo := reader.client.Repo(writer.world.repoId)
	for path, limitedUse := range map[string]bool{"marked.md": true, "clean.md": false, "one.md": true, "CLAUDE.md": true} {
		info, err := repo.ReadHead(ctx, &EvsReadArgs{Path: path, Provenance: true}, io.Discard)
		if err != nil || info.Provenance == nil {
			t.Fatalf("%s: %+v %v", path, info, err)
		}
		if info.Provenance.LimitedUse != limitedUse || info.Provenance.MarksLimitedUse() != limitedUse {
			t.Errorf("%s: provenance %+v, limited_use %t wanted", path, info.Provenance, limitedUse)
		}
	}
	var unknown *EvsPushProvenance
	if unknown.MarksLimitedUse() {
		t.Error("an unknown provenance marks the run")
	}

	// format 1's classifier reads the statement and payload, never the sealed bit
	provenance, err := proto.Marshal(&protocol.EvsProvenance{Tainted: true, LimitedUse: true})
	if err != nil {
		t.Fatal(err)
	}
	payload := &EvsCheckedPayload{SealedMetadata: provenance, Changes: []*EvsCheckedChange{{EntryVersion: evsFormatTestEntry(t, &protocol.EvsEntryVersion{
		Kind: uint32(protocol.EvsEntryKind_EVS_ENTRY_FILE), Chain: []*protocol.EvsLocator{{Kind: 2, Inline: []byte("record")}},
	})}}}
	if EvsPushNeedsFormat2(&EvsStatement{Push: &protocol.EvsPush{}}, payload) {
		t.Fatal("the limited_use bit counted as format 2")
	}

	// a reader built before field 6 reads the provenance past it, the bit an unknown field
	older := &descriptorpb.FileDescriptorProto{
		Name:    proto.String("older/evs_provenance.proto"),
		Package: proto.String("older"),
		Syntax:  proto.String("proto3"),
		MessageType: []*descriptorpb.DescriptorProto{{
			Name: proto.String("EvsProvenance"),
			Field: []*descriptorpb.FieldDescriptorProto{
				{Name: proto.String("agent_id"), Number: proto.Int32(1), Type: descriptorpb.FieldDescriptorProto_TYPE_BYTES.Enum(), Label: descriptorpb.FieldDescriptorProto_LABEL_OPTIONAL.Enum()},
				{Name: proto.String("tainted"), Number: proto.Int32(2), Type: descriptorpb.FieldDescriptorProto_TYPE_BOOL.Enum(), Label: descriptorpb.FieldDescriptorProto_LABEL_OPTIONAL.Enum()},
			},
		}},
	}
	file, err := protodesc.NewFile(older, nil)
	if err != nil {
		t.Fatal(err)
	}
	message := dynamicpb.NewMessage(file.Messages().ByName("EvsProvenance"))
	if err := proto.Unmarshal(provenance, message); err != nil {
		t.Fatalf("an older reader refused the bit: %v", err)
	}
	if !message.Get(file.Messages().ByName("EvsProvenance").Fields().ByName("tainted")).Bool() || len(message.GetUnknown()) == 0 {
		t.Error("an older reader lost the tainted bit, or holds no unknown field for the new one")
	}
}
