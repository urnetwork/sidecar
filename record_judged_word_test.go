//go:build !sidecar_http

// What a device says it judged of a removed one's entries (record_judged_word.go), over the world of
// record_unchecked_test.go: who says it, who takes it, what makes it count for nothing, and what a build from before
// the field reads.

package sidecar_test

import (
	"bytes"
	"encoding/hex"
	"os"
	"slices"
	"strings"
	"testing"
	"time"

	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/reflect/protodesc"
	"google.golang.org/protobuf/reflect/protoregistry"
	"google.golang.org/protobuf/types/dynamicpb"

	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/protocol"
)

// Lets device, as it runs, say what it judged of the removed ones, and sends it.
func (self *testRecordPastWorld) giveWords(device *testRecordDevice) {
	self.t.Helper()
	record := device.open()
	for range 2 {
		sidecar.RecordGiveWords(self.t, record)
		if err := record.Flush(self.t.Context()); err != nil {
			self.t.Fatal(err)
		}
	}
}

// The words device has in the vault: each judged head it names.
func (self *testRecordPastWorld) words(device *testRecordDevice) []*protocol.RecordJudgedHead {
	self.t.Helper()
	heads := []*protocol.RecordJudgedHead{}
	for _, entry := range self.synced(self.laptop).Entries(self.vaultId) {
		if entry.Kind() != sidecar.RecordKindMembership || sidecar.Id(entry.Header.Header.GetWriterSidecarId()) != device.sidecarId {
			continue
		}
		body := &protocol.MembershipBody{}
		if err := proto.Unmarshal(entry.Body, body); err != nil {
			self.t.Fatal(err)
		}
		if body.GetEvent() != 2 || !bytes.Equal(body.GetMemberId(), self.memberId[:]) || body.GetAuthPosition() == 0 {
			self.t.Fatalf("a word in %v", body)
		}
		heads = append(heads, body.GetJudgedHeads()...)
	}
	return heads
}

// Appends a word made by hand to device's stream: that it judged the chain of writerId up to seq with leaf.
func (self *testRecordPastWorld) forgeWord(device *testRecordDevice, writerId sidecar.Id, seq uint64, leaf []byte) {
	self.t.Helper()
	record := device.open()
	testRecordAppend(self.t, record, &sidecar.RecordDraft{
		Kind: sidecar.RecordKindMembership, Source: sidecar.RecordSourceObserved, NoSession: true,
		Body: &protocol.MembershipBody{
			Event: 2, MemberId: self.memberId.Bytes(), SidecarId: writerId.Bytes(),
			JudgedHeads: []*protocol.RecordJudgedHead{{WriterSidecarId: writerId.Bytes(), Seq: seq, Leaf: leaf}},
		},
	})
	if err := record.Flush(self.t.Context()); err != nil {
		self.t.Fatal(err)
	}
}

// The alarms that name a word's device, as reason, writer, device.
func testRecordWordAlarms(device *testRecordDevice) [][3]string {
	device.stateLock.Lock()
	defer device.stateLock.Unlock()
	alarms := [][3]string{}
	for _, alarm := range device.alarms {
		if alarm.WordSidecarId != nil {
			alarms = append(alarms, [3]string{string(alarm.Reason), alarm.SidecarId.String(), alarm.WordSidecarId.String()})
		}
	}
	return alarms
}

// The laptop judged what the phone wrote and took in while both stood. Once the phone is removed the laptop says so,
// once, and a new device then judges all of it, for as long as the laptop stands. The new device gives no word on it: it
// judged nothing itself, and its pins do not rest on the laptop's word.
func TestRecordReaderTakesTheWordOfAStandingDevice(t *testing.T) {
	world := newTestRecordPastWorld(t)
	world.write(world.laptop, 1, "laptop")
	world.write(world.phone, 2, "phone")
	world.write(world.helper, 2, "helper")
	world.takeIn(world.phone)
	world.synced(world.laptop)
	world.giveWords(world.laptop)
	if words := world.words(world.laptop); len(words) != 0 {
		t.Fatalf("%d words with no device removed", len(words))
	}
	world.network.Revoke(world.laptop.sidecarId, world.phone.sidecarId, 0)
	world.network.Revoke(world.laptop.sidecarId, world.helper.sidecarId, 0)
	world.giveWords(world.laptop)
	world.giveWords(world.laptop)
	words := world.words(world.laptop)
	writerIds := []sidecar.Id{}
	for _, head := range words {
		writerIds = append(writerIds, sidecar.Id(head.GetWriterSidecarId()))
		if head.GetSeq() != 2 {
			t.Errorf("a word on %d entries", head.GetSeq())
		}
	}
	expected := []sidecar.Id{world.phone.sidecarId, world.helper.sidecarId}
	slices.SortFunc(expected, sidecar.Id.Cmp)
	slices.SortFunc(writerIds, sidecar.Id.Cmp)
	if !slices.Equal(writerIds, expected) {
		t.Fatalf("the laptop's words are on %v, not %v", writerIds, expected)
	}
	world.network.SaveConfig()
	world.network.SaveConfig()

	byLaptop := []string{"laptop 1", sidecar.RecordKindMembership.String()}
	texts := append([]string{"phone 1", "phone 2", "helper 1", "helper 2"}, byLaptop...)
	world.check("a new device", world.start(world.fresh), texts, nil)
	world.check("the new device, started again", world.start(world.fresh), texts, nil)
	world.giveWords(world.fresh)
	if words := world.words(world.fresh); len(words) != 0 {
		t.Fatalf("a device that judged none of it says it did: %v", words)
	}
	if reasons := world.fresh.alarmReasons(); len(reasons) != 0 {
		t.Errorf("the new device raised %v", reasons)
	}

	// the word goes with the laptop, whose own entries the new device judged while it stood
	world.network.Revoke(world.fresh.sidecarId, world.laptop.sidecarId, 0)
	world.network.SaveConfig()
	world.network.SaveConfig()
	counts := []*sidecar.RecordUnshownCount{
		{SidecarId: world.phone.sidecarId, UncheckedCount: 2}, {SidecarId: world.helper.sidecarId, UncheckedCount: 2},
	}
	slices.SortFunc(counts, func(a *sidecar.RecordUnshownCount, b *sidecar.RecordUnshownCount) int {
		return a.SidecarId.Cmp(b.SidecarId)
	})
	world.check("no device left that judged the phone's", world.start(world.fresh), byLaptop,
		testRecordRightTexts(sidecar.RecordEntryRightUnchecked, "phone 1", "phone 2", "helper 1", "helper 2"), counts...)
}

// A word whose leaf is not on the chain makes every word on that chain count for nothing, a true one among them, and the
// alarm names the writer and the device whose word it is, once. A word past the last entry counts for nothing alone.
func TestRecordReaderTakesNoContradictedWord(t *testing.T) {
	for _, forged := range []struct {
		seq    uint64
		leaf   []byte
		reason sidecar.SidecarRecordAlarm
		judged bool
	}{
		{2, bytes.Repeat([]byte{9}, 32), sidecar.SidecarRecordAlarmChainFork, false},
		{7, bytes.Repeat([]byte{9}, 32), sidecar.SidecarRecordAlarmChainGap, true},
	} {
		world := newTestRecordPastWorld(t)
		other := world.device(true)
		other.auth = world.network.Running
		world.network.AdmitDevice(&world.laptop.sidecarId, world.memberId, other.sidecarId, other.key)
		world.write(world.phone, 2, "phone")
		world.synced(world.laptop)
		world.network.Revoke(world.laptop.sidecarId, world.phone.sidecarId, 0)
		world.giveWords(world.laptop)
		world.forgeWord(other, world.phone.sidecarId, forged.seq, forged.leaf)
		world.network.SaveConfig()
		world.network.SaveConfig()
		reader := world.start(world.fresh)
		if err := reader.Sync(t.Context(), world.vaultId); err != nil {
			t.Fatal(err)
		}
		texts := testRecordReadTexts(t, reader.Entries(world.vaultId))
		if judged := slices.Contains(texts, "phone 1") && slices.Contains(texts, "phone 2"); judged != forged.judged {
			t.Errorf("a word on seq %d: the entries read %q", forged.seq, texts)
		}
		if !forged.judged {
			apart := reader.EntriesApart(world.vaultId)
			if len(apart) != 2 || apart[0].Right != sidecar.RecordEntryRightUnchecked || apart[1].Right != sidecar.RecordEntryRightUnchecked {
				t.Errorf("%d entries apart", len(apart))
			}
		}
		want := [][3]string{{string(forged.reason), world.phone.sidecarId.String(), other.sidecarId.String()}}
		if alarms := testRecordWordAlarms(world.fresh); !slices.Equal(alarms, want) {
			t.Errorf("a word on seq %d raised %v, not %v", forged.seq, alarms, want)
		}
	}
}

// A compromise revocation is asked before any word: what it reaches is refused though a device says it judged it, with no
// alarm for the word, and the laptop, which read those entries before, names none of them.
func TestRecordReaderHoldsACompromiseOverAWord(t *testing.T) {
	world := newTestRecordPastWorld(t)
	other := world.device(true)
	other.auth = world.network.Running
	world.network.AdmitDevice(&world.laptop.sidecarId, world.memberId, other.sidecarId, other.key)
	world.write(world.phone, 1, "before")
	since := world.network.SaveConfig()
	world.write(world.phone, 2, "after")
	entries := world.synced(world.laptop).Entries(world.vaultId)
	world.network.Revoke(world.laptop.sidecarId, world.phone.sidecarId, since)
	laptopRecord := world.laptop.open()
	sidecar.RecordGiveWords(t, laptopRecord)
	if err := laptopRecord.Flush(t.Context()); err != nil {
		t.Fatal(err)
	}
	if words := world.words(world.laptop); len(words) != 1 || words[0].GetSeq() != 1 {
		t.Fatalf("the laptop's words are %v", words)
	}
	world.forgeWord(other, world.phone.sidecarId, 3, entries[2].Leaf[:])
	world.network.SaveConfig()
	world.network.SaveConfig()
	reader := world.start(world.fresh)
	texts := testRecordReadTexts(t, reader.Entries(world.vaultId))
	if !slices.Contains(texts, "before 1") || slices.ContainsFunc(texts, func(text string) bool { return strings.HasPrefix(text, "after") }) {
		t.Errorf("the entries read %q", texts)
	}
	if alarms := testRecordWordAlarms(world.fresh); len(alarms) != 0 {
		t.Errorf("a word on refused entries raised %v", alarms)
	}
}

// A device admitted after another was removed says nothing of that one while it is young, whatever it could judge.
func TestRecordDeviceGivesNoWordWhileItIsYoung(t *testing.T) {
	world := newTestRecordPastWorld(t)
	world.write(world.phone, 2, "phone")
	world.network.Revoke(world.laptop.sidecarId, world.phone.sidecarId, 0)
	late := world.device(true)
	late.auth = world.network.Running
	world.network.AdmitDevice(&world.laptop.sidecarId, world.memberId, late.sidecarId, late.key)
	world.clock.AdvanceTo(world.network.Now().Add(13 * 24 * time.Hour))
	world.giveWords(late)
	if words := world.words(late); len(words) != 0 {
		t.Fatalf("a device 13 days old says %v", words)
	}
	world.clock.Advance(2 * 24 * time.Hour)
	world.giveWords(late)
	if words := world.words(late); len(words) != 1 || words[0].GetSeq() != 2 || !bytes.Equal(words[0].GetWriterSidecarId(), world.phone.sidecarId[:]) {
		t.Fatalf("a device 15 days old says %v", words)
	}
}

// A vault that has lived: 20 agents that ended, a replaced phone that wrote and took in some of theirs, a laptop that
// stands and a new phone, read by a device that starts. With the laptop's word nothing is unchecked. Where the laptop
// last read before the phone wrote, what the phone wrote and took in is, and nothing else. RECORD_LONG_VAULT=1 writes
// about 1,000 entries, for the shares; the log names them.
func TestRecordReaderMarksOnlyWhatNoStandingDeviceSaw(t *testing.T) {
	const agentCount = 20
	perAgent := struct{ toLaptop, toPhone, byLaptop, byPhone int }{3, 1, 1, 1}
	if os.Getenv("RECORD_LONG_VAULT") != "" {
		perAgent.toLaptop, perAgent.toPhone, perAgent.byLaptop, perAgent.byPhone = 23, 2, 10, 10
	}
	for _, laptopReads := range []bool{true, false} {
		world := newTestRecordPastWorld(t)
		tagId := world.network.AddTag(world.memberId)
		agents := []*testRecordDevice{}
		for range agentCount {
			agent := world.device(false)
			agent.auth = world.network.Running
			world.network.AdmitAgent(world.laptop.sidecarId, tagId, agent.sidecarId, agent.key)
			agents = append(agents, agent)
			world.write(agent, perAgent.toLaptop, "agent")
			world.takeInFrom(world.laptop, agent)
			world.write(world.laptop, perAgent.byLaptop, "laptop")
		}
		for _, agent := range agents {
			world.write(agent, perAgent.toPhone, "agent by the phone")
			world.takeInFrom(world.phone, agent)
			world.write(world.phone, perAgent.byPhone, "phone")
		}
		if laptopReads {
			world.synced(world.laptop)
		}
		for _, agent := range agents {
			world.network.Revoke(world.laptop.sidecarId, agent.sidecarId, 0)
		}
		world.network.Revoke(world.laptop.sidecarId, world.phone.sidecarId, 0)
		if laptopReads {
			world.giveWords(world.laptop)
		}
		world.network.SaveConfig()
		world.network.SaveConfig()
		if !laptopReads {
			// the laptop starts again after the phone is gone, and keeps no state from before either
			world.laptop.auth = world.network.Started
			world.giveWords(world.laptop)
		}
		reader := world.start(world.fresh)
		judged := len(reader.Entries(world.vaultId))
		vouched, unchecked := 0, 0
		for _, count := range reader.UnshownCounts(world.vaultId) {
			if count.RefusedCount != 0 {
				t.Errorf("%d refused of %s", count.RefusedCount, count.SidecarId)
			}
			vouched, unchecked = vouched+count.VouchedCount, unchecked+count.UncheckedCount
		}
		t.Logf("the laptop read the phone's: %t; of %d entries %d judged, %d vouched, %d unchecked", laptopReads, judged+vouched+unchecked, judged, vouched, unchecked)
		expected := 0
		if !laptopReads {
			expected = agentCount * (perAgent.toPhone + perAgent.byPhone)
		}
		if unchecked != expected || vouched != 0 {
			t.Errorf("%d unchecked and %d vouched, not %d and 0", unchecked, vouched, expected)
		}
	}
}

// The bytes of a removal's entry from before the field, and of one with it. This build reads the first as it was
// written, and a build that does not know the field reads the second as any removal's, keeping what it cannot name.
func TestRecordMembershipBodyReadsAcrossTheWordsField(t *testing.T) {
	before := "0802" + "1210" + strings.Repeat("11", 16) + "1a10" + strings.Repeat("22", 16) + "2809" + "3220" + strings.Repeat("33", 32) + "4801" + "5005"
	field := "5a36" + "0a10" + strings.Repeat("22", 16) + "1007" + "1a20" + strings.Repeat("44", 32)
	decode := func(text string) []byte {
		raw, err := hex.DecodeString(text)
		if err != nil {
			t.Fatal(err)
		}
		return raw
	}
	body := &protocol.MembershipBody{}
	if err := proto.Unmarshal(decode(before), body); err != nil {
		t.Fatal(err)
	}
	if again, err := (proto.MarshalOptions{Deterministic: true}).Marshal(body); err != nil || hex.EncodeToString(again) != before {
		t.Fatalf("a body from before the field is written again as %x, %v", again, err)
	}
	if len(body.GetJudgedHeads()) != 0 || body.GetAuthPosition() != 9 || body.GetReason() != 1 || body.GetSignedType() != 5 {
		t.Fatalf("a body from before the field reads as %v", body)
	}
	if err := proto.Unmarshal(decode(before+field), body); err != nil {
		t.Fatal(err)
	}
	if heads := body.GetJudgedHeads(); len(heads) != 1 || heads[0].GetSeq() != 7 || len(heads[0].GetLeaf()) != 32 {
		t.Fatalf("the field reads as %v", heads)
	}

	file := protodesc.ToFileDescriptorProto(body.ProtoReflect().Descriptor().ParentFile())
	for _, message := range file.MessageType {
		if message.GetName() == "MembershipBody" {
			last := len(message.Field) - 1
			if message.Field[last].GetNumber() != 11 {
				t.Fatal("judged_heads is not the last field")
			}
			message.Field = message.Field[:last]
		}
	}
	older, err := protodesc.NewFile(file, protoregistry.GlobalFiles)
	if err != nil {
		t.Fatal(err)
	}
	message := dynamicpb.NewMessage(older.Messages().ByName("MembershipBody"))
	if err := proto.Unmarshal(decode(before+field), message); err != nil {
		t.Fatalf("a build from before the field refuses it: %v", err)
	}
	if hex.EncodeToString(message.GetUnknown()) != field {
		t.Fatalf("it keeps %x of the field", message.GetUnknown())
	}
	message.SetUnknown(nil)
	if known, err := (proto.MarshalOptions{Deterministic: true}).Marshal(message); err != nil || hex.EncodeToString(known) != before {
		t.Fatalf("it reads the rest as %x, %v", known, err)
	}
}
