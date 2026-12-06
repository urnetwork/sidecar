//go:build !js && !ios && !android && !sdk_mobile_bind && !ios_extension && !sidecar_http

// Standing instructions across vault versions, the control boundary and the
// system messages a new or continued run sends.

package sidecar

import (
	"context"
	"encoding/json"
	"errors"
	"strings"
	"testing"
)

// The limit is UTF-8 bytes, and a second device reads the exact stored text.
func TestHarnessStandingInstructionsVault(t *testing.T) {
	world := newTestMemberConfigWorld(t)
	limit := harnessInstructionsMaxByteCount(world.settings)
	before, err := readHarnessInstructions(t.Context(), world.store, limit)
	if err != nil || before.Text != "" || before.VaultId != world.vaultId || limit != 8192 {
		t.Fatalf("missing instructions: %+v, %v", before, err)
	}
	text := "\t" + strings.Repeat("é", (limit-2)/2) + "\n"
	if err := setHarnessInstructions(t.Context(), world.store, limit, testMemberConfigConfirmed, world.vaultId, "", text); err != nil {
		t.Fatal(err)
	}
	laptop := world.storeOf(t, world.laptop)
	read, err := readHarnessInstructions(t.Context(), laptop, limit)
	if err != nil || read.Text != text {
		t.Fatalf("the second device did not read the exact instructions: %v", err)
	}
	for _, invalid := range []string{text + "!", string([]byte{0xff})} {
		if err := setHarnessInstructions(t.Context(), laptop, limit, testMemberConfigConfirmed, world.vaultId, text, invalid); !errors.Is(err, ErrHarnessInstructionsInvalid) {
			t.Fatalf("invalid text was accepted: %v", err)
		}
	}
	for _, writer := range []struct {
		store *MemberHarnessConfig
		args  *MemberHarnessConfigUpdateArgs
	}{
		{laptop, nil},
		{laptop, &MemberHarnessConfigUpdateArgs{Origin: SidecarActConfirmed, HarnessAncestor: true}},
		{world.storeOf(t, world.readOnly), testMemberConfigConfirmed},
		{world.storeOf(t, world.enclave), testMemberConfigConfirmed},
	} {
		if err := setHarnessInstructions(t.Context(), writer.store, limit, writer.args, world.vaultId, text, "other"); !errors.Is(err, ErrHarnessConfigRefused) {
			t.Fatalf("unauthorized writer: %v", err)
		}
	}
	world.vault.put(world.enclave, []byte(`{"version":1,"instructions":"untrusted writer"}`))
	read, err = readHarnessInstructions(t.Context(), laptop, limit)
	if err != nil || read.Text != text || world.vault.writeCount != 1 {
		t.Fatalf("an unauthorized version replaced the person's text: %v, %d writes", err, world.vault.writeCount)
	}
	if narrow := harnessInstructionsMaxByteCount(&ModelsKeySettings{InstructionsMaxByteCount: 7}); narrow != 7 {
		t.Fatalf("a narrower cap became %d", narrow)
	}
	for _, configured := range []int{-1, 0, limit + 1} {
		if got := harnessInstructionsMaxByteCount(&ModelsKeySettings{InstructionsMaxByteCount: configured}); got != limit {
			t.Fatalf("configuration %d produced cap %d", configured, got)
		}
	}
}

// A concurrent unrelated write can win and survive the retry. A concurrent
// edit of the instructions or a different vault refuses the stale save.
func TestHarnessStandingInstructionsCompareAndSet(t *testing.T) {
	world := newTestMemberConfigWorld(t)
	limit := harnessInstructionsMaxByteCount(world.settings)
	world.vault.put(world.laptop, []byte(`{"version":1,"instructions":"old"}`))
	world.vault.beforeWrite = func() {
		world.vault.put(world.laptop, []byte(`{"version":1,"future":  [1.00, "\ud800"],"instructions":"old"}`))
	}
	if err := setHarnessInstructions(t.Context(), world.store, limit, testMemberConfigConfirmed, world.vaultId, "old", "new"); err != nil {
		t.Fatal(err)
	}
	newest := func() string { return string(world.vault.versions[len(world.vault.versions)-1].data) }
	if want := `{"version":1,"future":  [1.00, "\ud800"],"instructions":"new"}`; newest() != want {
		t.Fatalf("the unrelated key changed: %s", newest())
	}
	world.vault.beforeWrite = func() {
		world.vault.put(world.laptop, []byte(`{"version":1,"instructions":"other device"}`))
	}
	if err := setHarnessInstructions(t.Context(), world.store, limit, testMemberConfigConfirmed, world.vaultId, "new", "stale edit"); !errors.Is(err, ErrHarnessInstructionsChanged) {
		t.Fatalf("a stale editor did not get a conflict: %v", err)
	}
	if err := setHarnessInstructions(t.Context(), world.store, limit, testMemberConfigConfirmed, NewId(), "other device", "wrong vault"); !errors.Is(err, ErrHarnessInstructionsChanged) {
		t.Fatalf("the editor could write to a different vault: %v", err)
	}
	if newest() != `{"version":1,"instructions":"other device"}` || world.vault.writeCount != 1 {
		t.Fatalf("a conflicting edit changed the vault: %s", newest())
	}
	if err := setHarnessInstructions(t.Context(), world.store, limit, testMemberConfigConfirmed, world.vaultId, "other device", ""); err != nil {
		t.Fatal(err)
	}
	if newest() != `{"version":1}` {
		t.Fatalf("clearing instructions left %s", newest())
	}
}

// JSON escapes must decode to Unicode scalars, including when the config
// came from an older device. An unreadable file or key supplies no text.
func TestHarnessStandingInstructionsUnreadable(t *testing.T) {
	world := newTestMemberConfigWorld(t)
	limit := harnessInstructionsMaxByteCount(world.settings)
	for _, key := range []string{`null`, `3`, `"\ud800"`, `"\udc00"`} {
		world.vault.put(world.laptop, []byte(`{"version":1,"instructions":`+key+`}`))
		if read, err := readHarnessInstructions(t.Context(), world.store, limit); read != nil || !errors.Is(err, ErrHarnessInstructionsInvalid) {
			t.Fatalf("invalid instructions %s read as %+v, %v", key, read, err)
		}
		if err := setHarnessInstructions(t.Context(), world.store, limit, testMemberConfigConfirmed, world.vaultId, "", "replacement"); !errors.Is(err, ErrHarnessInstructionsInvalid) {
			t.Fatalf("an edit overwrote malformed instructions: %v", err)
		}
	}
	world.vault.put(world.laptop, []byte(`{"version":1,"instructions":"\ud83d\ude00\ufffd"}`))
	read, err := readHarnessInstructions(t.Context(), world.store, limit)
	if err != nil || read.Text != "😀�" {
		t.Fatalf("valid scalar escapes read as %+v, %v", read, err)
	}
	world.vault.put(world.laptop, []byte(`{"version":2,"instructions":"unknown schema"}`))
	if read, err := readHarnessInstructions(t.Context(), world.store, limit); read != nil || !errors.Is(err, ErrHarnessConfigUnreadable) {
		t.Fatalf("an unreadable config supplied instructions: %+v, %v", read, err)
	}
}

// A native test Harness reads the same versioned member config as the Sidecar.
type testHarnessInstructionsNetwork struct {
	harnessDesignNetwork
	store *MemberHarnessConfig
}

// The instructions as the fixture's vault reads now.
func (self *testHarnessInstructionsNetwork) HarnessInstructions(ctx context.Context) (*HarnessInstructions, error) {
	return readHarnessInstructions(ctx, self.store, harnessInstructionsFormatMaxByteCount)
}

// Edits affect new runs. The existing run keeps its journaled text, and a
// continuation after clearing overrides the inherited section with an empty one.
func TestHarnessStandingInstructionsRunSnapshot(t *testing.T) {
	config := newTestMemberConfigWorld(t)
	config.vault.put(config.laptop, []byte(`{"version":1,"instructions":"First instruction."}`))
	world := newHarnessTestWorld(t, nil, nil, &HarnessArgs{Network: &testHarnessInstructionsNetwork{store: config.store}})
	first := world.agent(t, &HarnessAgentSpec{Instructions: "Agent spec instruction."}).(*harnessAgent)
	config.vault.put(config.laptop, []byte(`{"version":1,"instructions":"Second instruction."}`))
	second := world.agent(t, &HarnessAgentSpec{Instructions: "Agent spec instruction."}).(*harnessAgent)
	world.router.script(harnessTextCall("first reply"), harnessTextCall("second reply"))
	for _, agent := range []*harnessAgent{first, second} {
		harnessPromptIdle(t, agent, "my request")
		if err := agent.WaitForIdle(t.Context()); err != nil {
			t.Fatal(err)
		}
	}
	for i, text := range []string{"First instruction.", "Second instruction."} {
		request := world.router.made()[i]
		_, got := InferCacheSaltCut(request.Messages[0].Text())
		want := strings.Join([]string{world.skill.text, text, "Agent spec instruction."}, "\n\n")
		if got != want || request.Messages[1].Text() != "my request" {
			t.Fatalf("run %d's prompt: %q", i+1, got)
		}
	}
	config.vault.put(config.laptop, []byte(`{"version":1}`))
	continued, err := world.harness.Continue(t.Context(), &HarnessAgentSpec{Model: harnessTestModel}, &HarnessContinuation{
		ParentRunId: first.Run().Id(), ParentNodeId: first.leafNodeId,
	})
	if err != nil {
		t.Fatal(err)
	}
	items := []*SessionRenderItem{}
	for _, agent := range []*harnessAgent{first, continued.(*harnessAgent)} {
		node := world.journal.node(agent.Run().Id(), agent.systemNodeId)
		item, err := node.Entry.Json()
		if err != nil {
			t.Fatal(err)
		}
		items = append(items, &SessionRenderItem{Item: item})
	}
	system, _, err := sessionHarnessSystem(items)
	if err != nil || strings.Contains(system, "First instruction.") {
		t.Fatalf("the production renderer kept a cleared instruction: %q, %v", system, err)
	}
}

// An unavailable member vault does not silently start a new native run.
func TestHarnessStandingInstructionsRunReadFailure(t *testing.T) {
	config := newTestMemberConfigWorld(t)
	config.vault.historyErr = errors.New("vault unavailable")
	world := newHarnessTestWorld(t, nil, nil, &HarnessArgs{Network: &testHarnessInstructionsNetwork{store: config.store}})
	if agent, err := world.harness.NewAgent(t.Context(), &HarnessAgentSpec{Model: harnessTestModel}); agent != nil ||
		!errors.Is(err, config.vault.historyErr) || len(world.skill.registrations) != 0 {
		t.Fatalf("agent=%v, registrations=%d, err=%v", agent, len(world.skill.registrations), err)
	}
}

// A hook, an unknown or harness-bound caller, and an unconfirmed write fail
// before reading or writing the selected Sidecar.
func TestHarnessStandingInstructionsDaemonBoundary(t *testing.T) {
	for _, row := range []struct {
		name      string
		mode      string
		pid       int64
		confirmed bool
		under     bool
		writeOnly bool
	}{
		{name: "hook", mode: DaemonModeHook, pid: 42, confirmed: true},
		{name: "mcp", mode: DaemonModeMcp, pid: 42, confirmed: true},
		{name: "unknown caller", mode: DaemonModeControl, confirmed: true},
		{name: "under harness", mode: DaemonModeControl, pid: 42, confirmed: true, under: true},
		{name: "no confirmation", mode: DaemonModeControl, pid: 42, writeOnly: true},
	} {
		t.Run(row.name, func(t *testing.T) {
			methods := HarnessInstructionsDaemonMethods(func(context.Context, *DaemonCall) bool { return row.under })
			for _, method := range methods {
				if row.writeOnly && !method.Confirm {
					continue
				}
				call := &DaemonCall{Sidecar: &Sidecar{}, Hello: &DaemonHello{Mode: row.mode, PeerPid: row.pid}, Confirmed: row.confirmed}
				if _, err := method.Handler(t.Context(), call); !errors.Is(err, ErrHarnessPersonOnly) {
					t.Fatalf("%s: %v", method.Name, err)
				}
			}
		})
	}
	methods := HarnessInstructionsDaemonMethods(func(context.Context, *DaemonCall) bool { return false })
	for _, method := range methods {
		if method.Name == HarnessDaemonMethodInstructionsSet {
			if !method.Confirm || !method.Network {
				t.Fatal("the write is not a network-bound Confirm method")
			}
			call := &DaemonCall{Sidecar: &Sidecar{}, Hello: &DaemonHello{Mode: DaemonModeControl, PeerPid: 42}, Confirmed: true,
				Params: json.RawMessage(`{"text":"\ud800","before":"","vault":"` + NewId().String() + `"}`)}
			if _, err := method.Handler(t.Context(), call); !errors.Is(err, errHarnessInstructionsDaemonParams) {
				t.Fatalf("a surrogate escaped the wire parser: %v", err)
			}
			return
		}
	}
	t.Fatal("missing instructions write method")
}
