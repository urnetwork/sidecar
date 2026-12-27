//go:build !ios_extension && !sidecar_http && !js && !ios && !android && !sdk_mobile_bind

package sidecar

// A redacted value in `ur harness show` (session_daemon_show.go).

import (
	"encoding/json"
	"strings"
	"testing"

	"github.com/urnetwork/sidecar/protocol"
)

// `ur harness show` prints a run sealed before the redaction with the marker, in the tree and in a rebuilt call.
func TestHarnessShowMasksRedactedValues(t *testing.T) {
	list := newTestRedactionList(t, nil, 65)
	value := testScrubToken("maple/", testScrubAlnum, 14, 66) + `"x`
	if _, err := list.Redact([]byte(value)); err != nil {
		t.Fatal(err)
	}
	item, err := json.Marshal(map[string]any{"role": "user", "content": "use " + value})
	if err != nil {
		t.Fatal(err)
	}
	arguments, err := json.Marshal(map[string]any{"password": value})
	if err != nil {
		t.Fatal(err)
	}
	reply := &HarnessShowReply{
		Nodes: []*HarnessShowNode{{Item: string(item)}, {Item: "not json"}, {}},
		Call:  &HarnessShowCall{Messages: []*HarnessShowMessage{{Text: "use " + value + " today", ToolCalls: []string{"login " + string(arguments)}}}},
	}
	if err := reply.mask(list); err != nil {
		t.Fatal(err)
	}
	encoded, err := json.Marshal(reply)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(encoded), value[:12]) {
		t.Fatalf("the reply holds the value: %s", encoded)
	}
	message := reply.Call.Messages[0]
	for _, text := range []string{reply.Nodes[0].Item, message.Text, message.ToolCalls[0]} {
		if !strings.Contains(text, "[REDACTED:redact:") {
			t.Fatalf("no marker in %q", text)
		}
	}
	if reply.Nodes[1].Item != "" || reply.Nodes[1].Invalid == "" {
		t.Fatalf("an item that cannot be checked reads %+v", reply.Nodes[1])
	}
}

// `ur harness show` asks this device's mailbox whether the mail a call read still stands, so that an erased message is
// shown erased.
func TestHarnessShowAsksWhetherMailStands(t *testing.T) {
	core := testComputeSidecar()
	if args := core.harnessShowRebuildArgs(nil, NewId(), &SessionRunView{}, &SessionReadCall{}); args.Mail != nil {
		t.Fatal("a Sidecar with no mail tools asks for mail")
	}
	core.compute.Store(newSidecarComputeComponents(core, []*sidecarComputeRegistration{
		newSidecarComputeRegistration(harnessMailComponentName, newSidecarHarnessMailTools, nil),
	}))
	tools, err := core.HarnessMailTools()
	if err != nil {
		t.Fatal(err)
	}
	args := core.harnessShowRebuildArgs(nil, NewId(), &SessionRunView{}, &SessionReadCall{})
	if presence, ok := args.Mail.(*HarnessMailPresence); !ok || presence.tools != tools || args.OtherRun == nil {
		t.Fatalf("the rebuild asks %T", args.Mail)
	}
}

// The run is masked on its way out of the daemon: what HarnessShow itself answers of a run in the vault holds the marker
// of a value that the person redacted, never the value.
func TestHarnessShowAnswersARunWithItsRedactedValuesMasked(t *testing.T) {
	host, record, streams := testPinFetch(t, StorageModeHosted)
	world, value := streams.world, testScrubToken("maple/", testScrubAlnum, 14, 66)
	record.writer.identityPublicKey = world.auth.publicKey
	item, err := json.Marshal(map[string]any{"role": "user", "content": "use " + value})
	if err != nil {
		t.Fatal(err)
	}
	itemSha256 := sessionItemSha256(item)
	chainSha256 := sessionChainSha256(nil, itemSha256[:])
	env := testRecordSealEnv(t, world.writerId, world.key, nil)
	seal := func(label string) *RecordSealedEntry {
		t.Helper()
		input := testRecordNoteArgs(world.auth.logId, "")
		input.Kind = RecordKindSessionEntry
		input.Body = &protocol.SessionEntryBody{NodeId: evsTestId(label).Bytes(), Type: uint32(SessionNodeMessage), Item: item,
			ItemSha256: itemSha256[:], ChainSha256: chainSha256[:]}
		entry, err := RecordSeal(env, input)
		if err != nil {
			t.Fatal(err)
		}
		return entry
	}
	streams.notes = []*RecordSealedEntry{seal("first node"), seal("second node")}
	streams.slot.Rows = []*RecordSlotRow{streams.notes[0].SlotRow(0), streams.notes[1].SlotRow(1), streams.notes[0].SlotRow(2)}
	list, err := host.Redactions()
	if err != nil {
		t.Fatal(err)
	}
	for _, redacted := range []bool{false, true} {
		if redacted {
			if _, err := list.Redact([]byte(value)); err != nil {
				t.Fatal(err)
			}
		}
		reply, err := host.HarnessShow(t.Context(), &HarnessShowParams{Run: testRecordNoteArgs(world.auth.logId, "").RunId.String(), Terminal: true})
		if err != nil {
			t.Fatal(err)
		}
		if len(reply.Nodes) != 2 {
			t.Fatalf("the run shows %d nodes", len(reply.Nodes))
		}
		for _, node := range reply.Nodes {
			if strings.Contains(node.Item, value) == redacted || strings.Contains(node.Item, "[REDACTED:redact:") != redacted {
				t.Fatalf("with the value redacted %t the run shows %q (%s %s)", redacted, node.Item, node.State, node.Invalid)
			}
		}
	}
}
