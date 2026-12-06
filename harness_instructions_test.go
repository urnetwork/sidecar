//go:build !js && !ios && !android && !sdk_mobile_bind && !ios_extension && !sidecar_http

// Standing instructions across vault versions, the control boundary and the
// system messages a new or continued run sends.

package sidecar

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"strings"
	"sync/atomic"
	"testing"

	"google.golang.org/protobuf/proto"

	"github.com/urnetwork/sidecar/protocol"
	"github.com/urnetwork/sidecar/protocol/bridge"
)

// Reads through the fake vault and the production instruction decoder.
func readHarnessInstructions(ctx context.Context, store *MemberHarnessConfig, maxByteCount int) (*HarnessInstructions, error) {
	config, err := store.Read(ctx)
	if err != nil {
		return nil, err
	}
	return harnessInstructionsFromConfig(config, maxByteCount)
}

// Applies the production edit to a fake vault store.
func setHarnessInstructions(ctx context.Context, store *MemberHarnessConfig, maxByteCount int, args *MemberHarnessConfigUpdateArgs, vaultId Id, before, text string) error {
	change, err := harnessInstructionsChange(maxByteCount, vaultId, before, text)
	if err != nil {
		return err
	}
	_, err = store.Update(ctx, args, change)
	return err
}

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
	readOnly := world.storeOf(t, world.readOnly)
	if read, err := readHarnessInstructions(t.Context(), readOnly, limit); err != nil || read.Text != text {
		t.Fatalf("a read-only device did not read the exact instructions: %v", err)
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
		{readOnly, testMemberConfigConfirmed},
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

// A real confirmed write and the following read use the admitted replica,
// vault, committed identity and verified authorization pin.
func TestHarnessStandingInstructionsSignedVault(t *testing.T) {
	world, server := newTestSafetyApprovalWriter(t, `{"version":1,"future": [1.00],"instructions":"old"}`)
	reading, err := world.core.HarnessInstructions(t.Context())
	if err != nil || reading.VaultId != world.vault.repoId || reading.Text != "old" {
		t.Fatalf("the admitted read: %+v, %v", reading, err)
	}
	const updated = "New instructions.\r\n"
	if err := world.core.SetHarnessInstructions(t.Context(), testMemberConfigConfirmed, reading.VaultId, reading.Text, updated); err != nil {
		t.Fatal(err)
	}
	if len(server.postedStatements) != 1 {
		t.Fatalf("posted %d pushes", len(server.postedStatements))
	}
	statement, err := ParseEvsStatement(server.postedStatements[0])
	if err != nil {
		t.Fatal(err)
	}
	push := statement.Push
	identity := world.core.Identity()
	if err := statement.Verify(identity.IdentityPublicKey); err != nil ||
		!proto.Equal(push.GetAuth(), world.config.log.Pin()) ||
		!bytes.Equal(push.GetSignerSidecarId(), identity.SidecarId.Bytes()) ||
		!bytes.Equal(push.GetClientId(), identity.ClientId.Bytes()) ||
		!bytes.Equal(push.GetRepoId(), world.vault.repoId.Bytes()) {
		t.Fatalf("the signed push does not match the authorized identity and vault: %v", err)
	}
	current, err := world.core.HarnessInstructions(t.Context())
	if err != nil || current.Text != updated {
		t.Fatalf("updated native instructions: %+v, %v", current, err)
	}
}

// Instruction text obtained during an authority transition is withheld.
func TestHarnessStandingInstructionsReadAuthorityChanges(t *testing.T) {
	world := newTestSafetyApprovalWorld(t, `{"version":1,"instructions":"old owner text"}`)
	var changed atomic.Bool
	world.vault.beforeRead = func(*protocol.EvsReadRequest) {
		if changed.CompareAndSwap(false, true) {
			world.core.InstallAuthority(nil)
		}
	}
	read, err := world.core.HarnessInstructions(t.Context())
	if read != nil || !errors.Is(err, ErrHarnessConfigUnavailable) || !changed.Load() {
		t.Fatalf("the lost authority still published %+v, %v (changed %v)", read, err, changed.Load())
	}
}

// A path conflict may retry only while the authorization pin that admitted the
// edit still owns it. The conflicting version is the only committed change.
func TestHarnessStandingInstructionsCasAuthorityChanges(t *testing.T) {
	world, server := newTestSafetyApprovalWriter(t, `{"version":1,"instructions":"old"}`)
	oldVersion, _ := world.vault.head()
	server.onPush = func(statement *EvsStatement) {
		if len(server.postedStatements) == 1 {
			world.vault.push(&evsTestChange{path: MemberHarnessConfigPath, content: []byte(`{"version":1,"instructions":"old","other":true}`)})
			world.config.admitMemberDevice("new member during instruction edit")
		}
	}
	if err := world.core.SetHarnessInstructions(t.Context(), testMemberConfigConfirmed, world.vault.repoId, "old", "stale"); !errors.Is(err, ErrHarnessConfigUnavailable) {
		t.Fatalf("the edit retried after losing its authorization pin: %v", err)
	}
	if version, _ := world.vault.head(); version != oldVersion+1 || len(server.postedStatements) != 1 {
		t.Fatalf("version %d after %d, %d pushes", version, oldVersion, len(server.postedStatements))
	}
}

// Losing the local identity lifetime after signing stops the first submission
// and stops resubmission after a service-token renewal.
func TestHarnessStandingInstructionsPushLifetimeChanges(t *testing.T) {
	for _, renew := range []bool{false, true} {
		world, server := newTestSafetyApprovalWriter(t, `{"version":1}`)
		client := world.core.MemberReplica().evs
		if renew {
			server.pushRefusals = []*evsTestRefusal{{
				status: http.StatusUnauthorized,
				reply:  &protocol.EvsRefusalReply{Code: protocol.EvsRefusalCode_EVS_REFUSAL_UNAUTHENTICATED},
			}}
		}
		var signed atomic.Bool
		sign := client.args.Sign
		client.args.Sign = func(purpose string, kind bridge.SignedType, body []byte, agentId *Id) (*bridge.Signed, error) {
			answer, err := sign(purpose, kind, body, agentId)
			signed.Store(err == nil)
			return answer, err
		}
		token := client.http.serviceToken
		client.http.serviceToken = func(ctx context.Context, resource string, scopes []string) (string, error) {
			if signed.Load() && (!renew || len(server.postedStatements) == 1) {
				world.core.instance.Lock()
				if err := world.core.instance.Unlock(testPass); err != nil {
					t.Fatal(err)
				}
			}
			return token(ctx, resource, scopes)
		}
		base, _ := world.vault.head()
		err := world.core.SetHarnessInstructions(t.Context(), testMemberConfigConfirmed, world.vault.repoId, "", "one change")
		if !errors.Is(err, ErrHarnessConfigUnavailable) || !signed.Load() {
			t.Fatalf("lost scope when renewing=%v: %v", renew, err)
		}
		if head, _ := world.vault.head(); head != base {
			t.Fatal("a write crossed the end of its lifetime")
		}
		if count := len(server.postedStatements); (!renew && count != 0) || (renew && count != 1) {
			t.Fatalf("unexpected submissions when renewing=%v: %d", renew, count)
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
		methods := HarnessInstructionsDaemonMethods(func(context.Context, *DaemonCall) bool { return row.under })
		for _, method := range methods {
			if row.writeOnly && !method.Confirm {
				continue
			}
			call := &DaemonCall{Sidecar: &Sidecar{}, Hello: &DaemonHello{Mode: row.mode, PeerPid: row.pid}, Confirmed: row.confirmed}
			if _, err := method.Handler(t.Context(), call); !errors.Is(err, ErrHarnessPersonOnly) {
				t.Fatalf("%s, %s: %v", row.name, method.Name, err)
			}
		}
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
