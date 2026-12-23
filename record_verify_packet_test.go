//go:build !js

// The offline verifier on the committed packet vector, testdata/record/packets/approval.json, with nothing but the
// file and both halves of the log key a recipient pins: RECORD.md section 20's packet case, "passes a good packet
// offline and fails on each altered byte class". Each class is one byte changed in the note, its ML-DSA-44
// cosignature, an inclusion path, a header, a salt, a body, a decision or its sshsig field, or either of the note's two
// lines taken away (owner decision 821), and each must fail the step that covers it. Not on the js leg, which reads no
// file.

package sidecar_test

import (
	"bytes"
	"crypto/mldsa"
	"encoding/base64"
	"encoding/json"
	"os"
	"testing"

	"google.golang.org/protobuf/proto"

	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/protocol"
	"github.com/urnetwork/sidecar/protocol/bridge"
)

// The vector's packet and the log key it verifies under, its Ed25519 half and then its ML-DSA-44 half.
func readTestPacketVector(t *testing.T) ([]byte, []string) {
	t.Helper()
	content, err := os.ReadFile("testdata/record/packets/approval.json")
	if err != nil {
		t.Fatal(err)
	}
	vector := struct {
		LogKey      string `json:"log_key"`
		LogMlDsaKey string `json:"log_mldsa_key"`
		Packet      string `json:"packet"`
	}{}
	if err := json.Unmarshal(content, &vector); err != nil {
		t.Fatal(err)
	}
	packet, err := base64.StdEncoding.DecodeString(vector.Packet)
	if err != nil {
		t.Fatal(err)
	}
	return packet, []string{vector.LogKey, vector.LogMlDsaKey}
}

func TestRecordVerifyPacketVectorPasses(t *testing.T) {
	packet, logKeys := readTestPacketVector(t)
	report, err := sidecar.VerifyRecordDisclosurePacket(packet, &sidecar.RecordVerifyArgs{LogKeys: logKeys})
	if err != nil {
		t.Fatal(err)
	}
	if !report.Ok || len(report.Entries) != 4 || len(report.Checkpoints) != 1 {
		t.Fatalf("the vector: %+v", report)
	}
	if report.Checkpoints[0].LogKey != logKeys[0] || report.Checkpoints[0].LogMlDsaKey != logKeys[1] {
		t.Fatalf("the vector's note verified under %q and %q", report.Checkpoints[0].LogKey, report.Checkpoints[0].LogMlDsaKey)
	}
	for _, entry := range report.Entries {
		if !entry.Inclusion || !entry.Header || !entry.Body || !entry.Content || !entry.Approval {
			t.Errorf("a step did not pass for the %s entry: %+v", entry.Kind, entry)
		}
	}
}

// Both log keys sign the same checkpoint body. Either complete pair verifies, but a line from each
// generation cannot become a third key merely because the two generations share an origin.
func TestRecordVerifyPacketRequiresOnePinnedLogKeyPair(t *testing.T) {
	good, pins := readTestPacketVector(t)
	packet := &protocol.DisclosurePacket{}
	if err := proto.Unmarshal(good, packet); err != nil {
		t.Fatal(err)
	}
	original := packet.Checkpoints[0]
	note, err := sidecar.ParseRecordLogNote(original)
	if err != nil {
		t.Fatal(err)
	}
	next, ed, ml := testRecordLogKey(t, "packet successor", note.Origin)
	successor, err := sidecar.SignRecordLogNote(note.Origin, note.Size, note.Root, next, 1762387200)
	if err != nil {
		t.Fatal(err)
	}
	body, oldLines := testRecordLogNoteLines(t, original)
	_, newLines := testRecordLogNoteLines(t, successor)
	all := []string{pins[0], pins[1], ml.String(), ed.String()}
	for _, test := range []struct {
		name string
		note []byte
		keys []string
		want []string
	}{
		{"original", original, all, pins},
		{"successor", successor, all, []string{ed.String(), ml.String()}},
		{"old Ed25519 only", testRecordLogNoteOf(body, oldLines[0], newLines[1]), all, nil},
		{"old ML-DSA-44 only", testRecordLogNoteOf(body, newLines[0], oldLines[1]), all, nil},
		{"incomplete last pair", original, all[:3], nil},
		{"grouped by algorithm", original, []string{pins[0], ed.String(), pins[1], ml.String()}, nil},
	} {
		packet.Checkpoints[0] = test.note
		encoded, err := proto.Marshal(packet)
		if err != nil {
			t.Fatal(err)
		}
		report, err := sidecar.VerifyRecordDisclosurePacket(encoded, &sidecar.RecordVerifyArgs{LogKeys: test.keys})
		if err != nil {
			t.Fatalf("%s: %v", test.name, err)
		}
		checkpoint := report.Checkpoints[0]
		if test.want == nil {
			if report.Ok || len(checkpoint.Failures) == 0 || checkpoint.LogKey != "" || checkpoint.LogMlDsaKey != "" {
				t.Errorf("%s accepted a checkpoint without a pinned pair", test.name)
			}
		} else if !report.Ok || checkpoint.LogKey != test.want[0] || checkpoint.LogMlDsaKey != test.want[1] {
			t.Errorf("%s failed to verify under its own pair: %v", test.name, checkpoint.Failures)
		}
	}
}

// The log's type 0x06 cosignature cannot count again as a witness. A separate witness counts once,
// including when its pin repeats beside the log's own pin or the caller asks for a smaller quorum.
func TestRecordVerifyPacketCountsIndependentWitnesses(t *testing.T) {
	good, pins := readTestPacketVector(t)
	packet := &protocol.DisclosurePacket{}
	if err := proto.Unmarshal(good, packet); err != nil {
		t.Fatal(err)
	}
	note, err := sidecar.ParseRecordLogNote(packet.Checkpoints[0])
	if err != nil {
		t.Fatal(err)
	}
	witness, err := mldsa.NewPrivateKey(mldsa.MLDSA44(), bytes.Repeat([]byte{0x65}, mldsa.PrivateKeySize))
	if err != nil {
		t.Fatal(err)
	}
	key, err := sidecar.NewRecordLogVerifierKey("auditor", sidecar.RecordLogKeyTypeCosignMlDsa44, witness.PublicKey().Bytes())
	if err != nil {
		t.Fatal(err)
	}
	line, err := sidecar.RecordLogCosignMlDsa44(note.Body, key.Name, witness, 1762387260)
	if err != nil {
		t.Fatal(err)
	}
	packet.Checkpoints[0] = append(packet.Checkpoints[0], line...)
	cosigned, err := proto.Marshal(packet)
	if err != nil {
		t.Fatal(err)
	}
	for _, test := range []struct {
		name      string
		packet    []byte
		witnesses []string
		quorum    int
		count     int
		ok        bool
	}{
		{"log alone", good, []string{pins[1]}, 1, 0, false},
		{"auditor", cosigned, []string{key.String()}, 0, 1, true},
		{"both required", cosigned, []string{pins[1], key.String()}, 0, 1, false},
		{"auditor suffices", cosigned, []string{pins[1], key.String()}, 1, 1, true},
		{"repeated auditor", cosigned, []string{key.String(), key.String()}, 2, 1, false},
	} {
		report, err := sidecar.VerifyRecordDisclosurePacket(test.packet, &sidecar.RecordVerifyArgs{
			LogKeys: pins, WitnessKeys: test.witnesses, Quorum: test.quorum,
		})
		if err != nil {
			t.Fatalf("%s: %v", test.name, err)
		}
		checkpoint := report.Checkpoints[0]
		if report.Ok != test.ok || len(checkpoint.Cosigned) != test.count || checkpoint.LogKey != pins[0] || checkpoint.LogMlDsaKey != pins[1] {
			t.Errorf("%s: ok %t, witnesses %d, failures %v", test.name, report.Ok, len(checkpoint.Cosigned), checkpoint.Failures)
		}
		for _, cosigned := range checkpoint.Cosigned {
			if cosigned.Name != key.Name || cosigned.TimeSeconds != 1762387260 {
				t.Errorf("%s counted an unexpected witness: %+v", test.name, cosigned)
			}
		}
	}
}

func TestRecordVerifyPacketFailsOnEachAlteredByteClass(t *testing.T) {
	good, logKeys := readTestPacketVector(t)
	// rewrites the packet's note with its signature lines as change leaves them, each written as c2sp.org/signed-note
	// writes one
	rewriteNote := func(packet *protocol.DisclosurePacket, change func(signatures []*sidecar.RecordLogNoteSignature) []*sidecar.RecordLogNoteSignature) {
		note, err := sidecar.ParseRecordLogNote(packet.Checkpoints[0])
		if err != nil || len(note.Signatures) != 2 {
			t.Fatalf("the vector's note: %v", err)
		}
		rewritten := append(bytes.Clone(note.Body), '\n')
		for _, signature := range change(note.Signatures) {
			line := base64.StdEncoding.EncodeToString(append(bytes.Clone(signature.KeyId[:]), signature.Signature...))
			rewritten = append(rewritten, "— "+signature.Name+" "+line+"\n"...)
		}
		packet.Checkpoints[0] = rewritten
	}
	// the note failed, with neither half of the log key reported
	noteFailed := func(report *sidecar.RecordVerifyReport) bool {
		checkpoint := report.Checkpoints[0]
		return 0 < len(checkpoint.Failures) && checkpoint.LogKey == "" && checkpoint.LogMlDsaKey == ""
	}
	// the entry of kind in packet
	entryOf := func(packet *protocol.DisclosurePacket, kind sidecar.RecordKind) *protocol.DisclosedEntry {
		for _, entry := range packet.GetEntries() {
			opened, err := sidecar.VerifyRecordOpening(&protocol.Opening{Header: entry.GetOpening().GetHeader()})
			if err == nil && opened.Header.Kind() == kind {
				return entry
			}
		}
		t.Fatalf("the vector has no %s entry", kind)
		return nil
	}
	// re-marshals a decision's Signed with its body changed, leaving the signature as it was
	alterDecision := func(entry *protocol.DisclosedEntry, change func(decision *protocol.ApprovalDecision)) {
		signed := &bridge.Signed{}
		if err := proto.Unmarshal(entry.GetOpening().GetBody(), signed); err != nil {
			t.Fatal(err)
		}
		decision := &protocol.ApprovalDecision{}
		if err := proto.Unmarshal(signed.GetBody(), decision); err != nil {
			t.Fatal(err)
		}
		change(decision)
		body, err := proto.Marshal(decision)
		if err != nil {
			t.Fatal(err)
		}
		signed.Body = body
		stored, err := proto.Marshal(signed)
		if err != nil {
			t.Fatal(err)
		}
		entry.Opening.Body = stored
	}
	cases := []struct {
		name   string
		change func(packet *protocol.DisclosurePacket)
		// the step that must fail, by what it leaves false
		failed func(report *sidecar.RecordVerifyReport) bool
	}{
		{name: "note", change: func(packet *protocol.DisclosurePacket) {
			// the size line: the note no longer verifies under the log key
			note := packet.Checkpoints[0]
			for i, b := range note {
				if b == '\n' {
					note[i+1] ^= 1
					break
				}
			}
		}, failed: func(report *sidecar.RecordVerifyReport) bool { return 0 < len(report.Checkpoints[0].Failures) }},
		{name: "the note's ML-DSA-44 cosignature", change: func(packet *protocol.DisclosurePacket) {
			rewriteNote(packet, func(signatures []*sidecar.RecordLogNoteSignature) []*sidecar.RecordLogNoteSignature {
				signatures[1].Signature[len(signatures[1].Signature)-1] ^= 1
				return signatures
			})
		}, failed: noteFailed},
		{name: "the note's ML-DSA-44 cosignature taken away", change: func(packet *protocol.DisclosurePacket) {
			rewriteNote(packet, func(signatures []*sidecar.RecordLogNoteSignature) []*sidecar.RecordLogNoteSignature {
				return signatures[:1]
			})
		}, failed: noteFailed},
		{name: "the note's Ed25519 signature taken away", change: func(packet *protocol.DisclosurePacket) {
			rewriteNote(packet, func(signatures []*sidecar.RecordLogNoteSignature) []*sidecar.RecordLogNoteSignature {
				return signatures[1:]
			})
		}, failed: noteFailed},
		{name: "path", change: func(packet *protocol.DisclosurePacket) {
			entry := entryOf(packet, sidecar.RecordKindApproval)
			if len(entry.InclusionPath) == 0 {
				t.Fatal("the vector's approval entry has no path")
			}
			entry.InclusionPath[0][0] ^= 1
		}, failed: func(report *sidecar.RecordVerifyReport) bool {
			return anyTestEntry(report, func(entry *sidecar.RecordVerifyEntry) bool { return !entry.Inclusion })
		}},
		{name: "leaf index", change: func(packet *protocol.DisclosurePacket) {
			entryOf(packet, sidecar.RecordKindApproval).LeafIndex ^= 1
		}, failed: func(report *sidecar.RecordVerifyReport) bool {
			return anyTestEntry(report, func(entry *sidecar.RecordVerifyEntry) bool { return !entry.Inclusion })
		}},
		{name: "header", change: func(packet *protocol.DisclosurePacket) {
			// the header's time: its signature and its leaf both change
			entry := entryOf(packet, sidecar.RecordKindApproval)
			signed := &bridge.Signed{}
			if err := proto.Unmarshal(entry.GetOpening().GetHeader(), signed); err != nil {
				t.Fatal(err)
			}
			header := &protocol.RecordHeader{}
			if err := proto.Unmarshal(signed.GetBody(), header); err != nil {
				t.Fatal(err)
			}
			header.TimeMillis += 1
			body, err := proto.Marshal(header)
			if err != nil {
				t.Fatal(err)
			}
			signed.Body = body
			stored, err := proto.Marshal(signed)
			if err != nil {
				t.Fatal(err)
			}
			entry.Opening.Header = stored
		}, failed: func(report *sidecar.RecordVerifyReport) bool {
			return anyTestEntry(report, func(entry *sidecar.RecordVerifyEntry) bool { return !entry.Header && !entry.Inclusion })
		}},
		{name: "salt", change: func(packet *protocol.DisclosurePacket) {
			entryOf(packet, sidecar.RecordKindApproval).Opening.Salt[0] ^= 1
		}, failed: func(report *sidecar.RecordVerifyReport) bool {
			return anyTestEntry(report, func(entry *sidecar.RecordVerifyEntry) bool { return !entry.Body })
		}},
		{name: "body", change: func(packet *protocol.DisclosurePacket) {
			body := entryOf(packet, sidecar.RecordKindApproval).Opening.Body
			body[len(body)-1] ^= 1
		}, failed: func(report *sidecar.RecordVerifyReport) bool {
			return anyTestEntry(report, func(entry *sidecar.RecordVerifyEntry) bool { return !entry.Body })
		}},
		{name: "decision", change: func(packet *protocol.DisclosurePacket) {
			alterDecision(entryOf(packet, sidecar.RecordKindApprovalDecision), func(decision *protocol.ApprovalDecision) { decision.Uses += 1 })
		}, failed: func(report *sidecar.RecordVerifyReport) bool {
			return anyTestEntry(report, func(entry *sidecar.RecordVerifyEntry) bool { return !entry.Approval && !entry.Body })
		}},
		{name: "sshsig", change: func(packet *protocol.DisclosurePacket) {
			alterDecision(entryOf(packet, sidecar.RecordKindApprovalDecision), func(decision *protocol.ApprovalDecision) { decision.Sshsig = []byte("a signature added later") })
		}, failed: func(report *sidecar.RecordVerifyReport) bool {
			return anyTestEntry(report, func(entry *sidecar.RecordVerifyEntry) bool { return !entry.Approval && !entry.Body })
		}},
		{name: "a stated key", change: func(packet *protocol.DisclosurePacket) {
			packet.Keys[0].PublicKey[0] ^= 1
		}, failed: func(report *sidecar.RecordVerifyReport) bool {
			return anyTestEntry(report, func(entry *sidecar.RecordVerifyEntry) bool { return !entry.Header })
		}},
		{name: "the packet's log", change: func(packet *protocol.DisclosurePacket) {
			packet.LogId[0] ^= 1
		}, failed: func(report *sidecar.RecordVerifyReport) bool { return 0 < len(report.Failures) }},
	}
	for _, c := range cases {
		packet := &protocol.DisclosurePacket{}
		if err := proto.Unmarshal(good, packet); err != nil {
			t.Fatal(err)
		}
		c.change(packet)
		altered, err := proto.Marshal(packet)
		if err != nil {
			t.Fatal(err)
		}
		report, err := sidecar.VerifyRecordDisclosurePacket(altered, &sidecar.RecordVerifyArgs{LogKeys: logKeys})
		if err != nil {
			t.Errorf("%s: %v", c.name, err)
			continue
		}
		if report.Ok || !c.failed(report) {
			t.Errorf("%s: a packet with it changed: ok %t, %+v", c.name, report.Ok, report)
		}
	}
}

// Whether any entry of the report satisfies check.
func anyTestEntry(report *sidecar.RecordVerifyReport, check func(entry *sidecar.RecordVerifyEntry) bool) bool {
	for _, entry := range report.Entries {
		if check(entry) {
			return true
		}
	}
	return false
}

// A packet names the relay of a mail receipt, whose endpoint proved it, and says of every other reach that no relay is
// known, one that carries a relay on its writer's word alone among them. An export's lines with bodies say the same.
func TestRecordVerifyPacketNamesOnlyAProvenRelay(t *testing.T) {
	world := newTestDiscloseWorld(t)
	const relay = "mx.example 203.0.113.9 -"
	for _, receipt := range []*protocol.ReachReceipt{
		{Kind: uint32(sidecar.RecordReachKindReceive), Relays: []string{relay}},
		{Kind: uint32(sidecar.RecordReachKindReceive)},
		{Kind: uint32(sidecar.RecordReachKindForward)},
		{Kind: uint32(sidecar.RecordReachKindPublish), Relays: []string{relay}},
	} {
		receipt.GrantId, receipt.Peers, receipt.StreamCount = bytes.Repeat([]byte{0x31}, 32), [][]byte{sidecar.NewId().Bytes()}, 1
		testRecordAppend(t, world.adminRecord, &sidecar.RecordDraft{Kind: sidecar.RecordKindReach, Source: sidecar.RecordSourceObserved, NoSession: true,
			GrantId: receipt.GrantId, Body: receipt})
	}
	if err := world.adminRecord.Flush(t.Context()); err != nil {
		t.Fatal(err)
	}
	world.ingest()
	testLogCheckpoint(t, world.testLogWorld, world.adminRecord)
	entryIds := []sidecar.Id{}
	kinds := map[sidecar.Id]sidecar.RecordReachKind{}
	named := map[sidecar.Id]bool{}
	for _, entry := range world.entriesOf(sidecar.RecordKindReach) {
		receipt := &protocol.ReachReceipt{}
		if err := proto.Unmarshal(entry.Body, receipt); err != nil {
			t.Fatal(err)
		}
		entryIds = append(entryIds, entry.EntryId)
		kinds[entry.EntryId] = sidecar.RecordReachKind(receipt.GetKind())
		named[entry.EntryId] = kinds[entry.EntryId] == sidecar.RecordReachKindReceive && len(receipt.GetRelays()) != 0
	}
	if len(entryIds) != 4 {
		t.Fatalf("%d receipts in the log", len(entryIds))
	}
	disclosed, err := world.adminRecord.Disclosure().Disclose(t.Context(), &sidecar.RecordDiscloseArgs{
		LogId: world.teamRecordId, EntryIds: entryIds, Recipient: "client.example", Purpose: "where the work went", Confirmed: true,
	})
	if err != nil {
		t.Fatal(err)
	}
	report := testVerifyPacket(t, disclosed.Packet, &sidecar.RecordVerifyArgs{LogKeys: world.logKeys})
	if !report.Ok || len(report.Entries) != 4 {
		t.Fatalf("the packet: %v", testVerifyFailures(report))
	}
	for _, entry := range report.Entries {
		if entry.NoRelayKnown == named[entry.EntryId] || named[entry.EntryId] != (len(entry.Relays) == 1 && entry.Relays[0] == relay) {
			t.Errorf("a receipt of kind %d says %q, none known %t", kinds[entry.EntryId], entry.Relays, entry.NoRelayKnown)
		}
	}
	lines, _ := testExport(t, world.adminRecord, &sidecar.RecordExportArgs{LogId: world.teamRecordId, Format: sidecar.RecordExportFormatJsonl, Bodies: true, Confirmed: true})
	known := map[bool]int{}
	for _, line := range lines {
		if line["kind"] == "reach" {
			known[line["fields"].(map[string]any)["relays_known"].(bool)] += 1
		}
	}
	if known[true] != 1 || known[false] != 3 {
		t.Errorf("the export's lines know the relays of %v", known)
	}
}
