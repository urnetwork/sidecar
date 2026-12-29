//go:build !sidecar_http

// A person's "Show them again" (record_show_again.go, record_hidden_answer.go) on sidecartest's fakes: what a removed
// device's unchecked erasure hides comes back on every device by a person's answer alone, and nothing else does.

package sidecar_test

import (
	"bytes"
	"errors"
	"testing"

	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/protocol"
)

// An answer that names eraserId and entryIds, sealed as the hand chain's next entry as the act writes one, but for what
// change does.
func (self *testRecordHandChain) sealShownAgain(eraserId sidecar.Id, change func(args *sidecar.RecordSealArgs), entryIds ...sidecar.Id) *sidecar.RecordSealedEntry {
	self.device.t.Helper()
	body := &protocol.ShownAgainBody{EraserSidecarId: eraserId.Bytes()}
	for _, entryId := range entryIds {
		body.EntryIds = append(body.EntryIds, entryId.Bytes())
	}
	args := &sidecar.RecordSealArgs{
		LogId:         self.device.world.vaultId,
		Kind:          sidecar.RecordKindShownAgain,
		Source:        sidecar.RecordSourceApprover,
		TimeMillis:    self.device.world.clock.Now().UnixMilli(),
		PolicyVersion: self.device.world.auth.Tip().Pin().GetVersion(),
		Body:          body,
	}
	if change != nil {
		change(args)
	}
	sealed, err := sidecar.RecordSeal(self.env, args)
	if err != nil {
		self.device.t.Fatal(err)
	}
	return sealed
}

// What the phone hides on record, by a fresh list of entryIds, nil where it hides none of them.
func (self *testHiddenWorld) hidden(record *sidecar.SidecarRecord, entryIds ...sidecar.Id) *sidecar.RecordHiddenDevice {
	self.t.Helper()
	list, err := record.HiddenTexts(self.t.Context(), nil, entryIds)
	if err != nil {
		self.t.Fatal(err)
	}
	if list.LogId != self.vaultId || 1 < len(list.Devices) {
		self.t.Fatalf("listed %+v", list)
	}
	if len(list.Devices) == 0 {
		return nil
	}
	if list.Devices[0].EraserSidecarId != self.phone.sidecarId {
		self.t.Fatalf("listed for device %s", list.Devices[0].EraserSidecarId)
	}
	return list.Devices[0]
}

// Appends each draft on record and sends them.
func (self *testHiddenWorld) append(record *sidecar.SidecarRecord, drafts ...*sidecar.RecordDraft) []sidecar.Id {
	self.t.Helper()
	entryIds := []sidecar.Id{}
	for _, draft := range drafts {
		entryIds = append(entryIds, testRecordAppend(self.t, record, draft).EntryId)
	}
	if err := record.Flush(self.t.Context()); err != nil {
		self.t.Fatal(err)
	}
	return entryIds
}

// The confirmed act over what the list named.
func (self *testHiddenWorld) showArgs(device *sidecar.RecordHiddenDevice, entryIds ...sidecar.Id) *sidecar.RecordShowAgainArgs {
	return &sidecar.RecordShowAgainArgs{EraserSidecarId: device.EraserSidecarId, EntryIds: entryIds, Review: device.Review, Confirmed: true}
}

// The entry's state on record must be want, its text there exactly where it is live.
func (self *testHiddenWorld) checkState(record *sidecar.SidecarRecord, entryId sidecar.Id, want sidecar.RecordEntryState) {
	self.t.Helper()
	if state, text := self.state(record, entryId); state != want || text != (want == sidecar.RecordEntryLive) {
		self.t.Errorf("the entry reads %s and not %s, its text shown: %t", state, want, text)
	}
}

// The person's answer brings the texts back on the device that gives it, on one that reads later and on one set up
// after, by one entry in the answering device's own stream. No later ERASE of the same device hides them again, no pass
// destroys them, and the person can still erase them for good.
func TestRecordShowAgainBringsTheTextsBack(t *testing.T) {
	ctx := t.Context()
	world := newTestHiddenWorld(t)
	record := world.laptop.open()
	runId := sidecar.NewId()
	entryIds := world.append(record, testRecordNote(nil, "burnt"), testRecordNote(nil, "kept"), testRecordNote(&runId, "of a run"), testRecordNote(nil, "other"))
	burnt, kept, ofRun := entryIds[0], entryIds[1], entryIds[2]
	tablet := world.device(true)
	world.doubt(tablet)
	tabletRecord := tablet.open()
	world.erase(burnt, burnt, kept, ofRun)
	for _, reading := range []*sidecar.SidecarRecord{record, tabletRecord} {
		world.checkState(reading, kept, sidecar.RecordEntryHidden)
	}
	listed := world.hidden(record)
	if listed == nil || !testSameIds(listed.EntryIds, kept, ofRun) || listed.RunCount != 1 || listed.Review == "" {
		t.Fatalf("listed %+v", listed)
	}
	revision, _ := record.Reader().SearchRevisionForTest(world.vaultId)

	shown, err := record.ShowAgain(ctx, world.showArgs(listed))
	if err != nil || shown.Waiting || shown.LogId != world.vaultId || !testSameIds(shown.EntryIds, kept, ofRun) {
		t.Fatalf("the answer: %+v, %v", shown, err)
	}
	for _, reading := range []*sidecar.SidecarRecord{record, tabletRecord} {
		world.checkState(reading, kept, sidecar.RecordEntryLive)
		world.checkState(reading, ofRun, sidecar.RecordEntryLive)
		world.checkState(reading, burnt, sidecar.RecordEntryErased)
	}
	if after, _ := record.Reader().SearchRevisionForTest(world.vaultId); after == revision {
		t.Error("a search over the log goes on with the view from before the answer")
	}
	answers := 0
	for _, item := range world.storedEntries(world.laptop.sidecarId) {
		if sidecar.RecordKind(item.header.GetKind()) == sidecar.RecordKindShownAgain {
			answers += 1
			if sidecar.RecordSource(item.header.GetSource()) != sidecar.RecordSourceApprover || len(item.header.GetAgentId()) != 0 {
				t.Errorf("the answer's header says %+v", item.header)
			}
		}
	}
	if answers != 1 {
		t.Errorf("%d answers in the laptop's stream", answers)
	}
	if listed := world.hidden(record); listed != nil {
		t.Errorf("still listed after the answer: %+v", listed)
	}

	// the same device's next ERASE of the same entry, and a device that reads the ERASEs before the answer
	world.erase(entryIds[3], kept)
	desktop := world.device(true)
	world.doubt(desktop)
	desktopRecord := desktop.open()
	for _, reading := range []*sidecar.SidecarRecord{record, tabletRecord, desktopRecord} {
		world.checkState(reading, kept, sidecar.RecordEntryLive)
	}
	if results, err := record.Eraser().EraseLateCopies(ctx, world.vaultId); err != nil || len(results) != 0 {
		t.Errorf("the late pass went on from %d erasures: %v", len(results), err)
	}
	world.checkState(record, kept, sidecar.RecordEntryLive)

	// the answer ends nothing of what the person may do later
	if result, err := record.Eraser().Erase(ctx, &sidecar.RecordEraseArgs{
		LogId: world.vaultId, EntryIds: []sidecar.Id{kept}, Reason: sidecar.RecordErasureReasonPerson, Confirmed: true,
	}); err != nil || len(result.Erased) != 1 {
		t.Fatalf("the person's erasure: %+v, %v", result, err)
	}
	world.checkState(tabletRecord, kept, sidecar.RecordEntryErased)
}

// Nothing is written without the person's confirmation, for a caller under a harness, for a device that hides nothing,
// or where the person was shown another set. A device that approves nothing has no word, and one that only deposits has none
// and is told nothing of what is hidden.
func TestRecordShowAgainRefusals(t *testing.T) {
	ctx := t.Context()
	world := newTestHiddenWorld(t)
	record := world.laptop.open()
	entryIds := world.append(record, testRecordNote(nil, "burnt"), testRecordNote(nil, "kept"), testRecordNote(nil, "next"),
		testRecordNote(nil, "burnt later"))
	world.erase(entryIds[0], entryIds[1])
	listed := world.hidden(record)
	if listed == nil {
		t.Fatal("nothing is hidden")
	}
	refuse := func(record *sidecar.SidecarRecord, want error, change func(args *sidecar.RecordShowAgainArgs)) {
		t.Helper()
		args := world.showArgs(listed)
		change(args)
		if shown, err := record.ShowAgain(ctx, args); !errors.Is(err, want) {
			t.Errorf("answered %+v, %v and not %v", shown, err, want)
		}
	}
	refuse(record, sidecar.ErrRecordShowAgainUnconfirmed, func(args *sidecar.RecordShowAgainArgs) { args.Confirmed = false })
	refuse(record, sidecar.ErrRecordShowAgainUnconfirmed, func(args *sidecar.RecordShowAgainArgs) { args.HarnessAncestor = true })
	refuse(record, sidecar.ErrRecordShowAgainInvalid, func(args *sidecar.RecordShowAgainArgs) { args.EraserSidecarId = sidecar.Id{} })
	refuse(record, sidecar.ErrRecordShowAgainNothing, func(args *sidecar.RecordShowAgainArgs) { args.EraserSidecarId = world.laptop.sidecarId })
	refuse(record, sidecar.ErrRecordShowAgainNothing, func(args *sidecar.RecordShowAgainArgs) { args.EntryIds = []sidecar.Id{{}} })

	// the phone hid more since the person was shown the list, by an ERASE of a key that still stood
	world.erase(entryIds[3], entryIds[2])
	refuse(record, sidecar.ErrRecordShowAgainChanged, func(args *sidecar.RecordShowAgainArgs) {})

	depositorRecord := world.depositor.open()
	refuse(depositorRecord, sidecar.ErrRecordNotReader, func(args *sidecar.RecordShowAgainArgs) {})
	refuse(depositorRecord, sidecar.ErrRecordShowAgainDevice, func(args *sidecar.RecordShowAgainArgs) { args.LogId = &world.vaultId })
	world.fixture.NotApproving = []sidecar.Id{world.laptop.sidecarId}
	world.publish()
	refuse(record, sidecar.ErrRecordShowAgainDevice, func(args *sidecar.RecordShowAgainArgs) {})
	if list, err := record.HiddenTexts(ctx, nil, nil); err != nil || list.CanShow || len(list.Devices) != 1 {
		t.Errorf("a device whose word doesn't count is offered the act: %+v, %v", list, err)
	}
	if list, err := depositorRecord.HiddenTexts(ctx, nil, nil); !errors.Is(err, sidecar.ErrRecordNotReader) {
		t.Errorf("a device that doesn't read the vault is told what is hidden there: %+v, %v", list, err)
	}
	world.checkState(record, entryIds[1], sidecar.RecordEntryHidden)
	for _, item := range world.storedEntries(world.laptop.sidecarId) {
		if sidecar.RecordKind(item.header.GetKind()) == sidecar.RecordKindShownAgain {
			t.Error("a refused answer was written")
		}
	}
}

// Readers judge the answer for themselves: one that names an agent or an action, one by another source than a person's
// approval, one that came by deposit, one of a device that approves nothing and one of a device removed as lost or
// stolen, the eraser's own among them, bring nothing back.
func TestRecordShowAgainCountsFromAPersonsDeviceAlone(t *testing.T) {
	world := newTestHiddenWorld(t)
	record := world.laptop.open()
	entryIds := world.append(record, testRecordNote(nil, "burnt"), testRecordNote(nil, "kept"))
	burnt, kept := entryIds[0], entryIds[1]
	world.erase(burnt, kept)
	phoneId := world.phone.sidecarId

	tablet := world.device(true)
	tabletHand := tablet.handChain()
	agentId := sidecar.NewId()
	tablet.pushHand([]uint64{1, 2, 3}, []*sidecar.RecordSealedEntry{
		tabletHand.sealShownAgain(phoneId, func(args *sidecar.RecordSealArgs) {
			args.AgentId, args.AgentSource = &agentId, sidecar.RecordAgentSourceAsserted
		}, kept),
		tabletHand.sealShownAgain(phoneId, func(args *sidecar.RecordSealArgs) { args.ActionId = bytes.Repeat([]byte{0x16}, 32) }, kept),
		tabletHand.sealShownAgain(phoneId, func(args *sidecar.RecordSealArgs) { args.Source = sidecar.RecordSourceAgent }, kept),
	}, nil)
	world.checkState(record, kept, sidecar.RecordEntryHidden)

	depositHand := world.depositor.handChain()
	world.depositHand(world.depositor, []*sidecar.RecordSealedEntry{depositHand.sealShownAgain(phoneId, nil, kept)})
	testRecordIngest(t, record, world.testRecordWorld)
	if err := record.Flush(t.Context()); err != nil {
		t.Fatal(err)
	}
	world.checkState(record, kept, sidecar.RecordEntryHidden)

	page := world.device(true)
	world.fixture.NotApproving = []sidecar.Id{page.sidecarId}
	world.publish()
	page.pushHand([]uint64{1}, []*sidecar.RecordSealedEntry{page.handChain().sealShownAgain(phoneId, nil, kept)}, nil)
	world.checkState(record, kept, sidecar.RecordEntryHidden)

	stolen := world.device(true)
	stolen.pushHand([]uint64{1}, []*sidecar.RecordSealedEntry{stolen.handChain().sealShownAgain(phoneId, nil, kept)}, nil)
	world.phone.pushHand([]uint64{1}, []*sidecar.RecordSealedEntry{world.phone.handChain().sealShownAgain(phoneId, nil, kept)}, nil)
	version := world.auth.Tip().Pin().GetVersion()
	world.fixture.CompromisedSince = map[sidecar.Id]uint64{stolen.sidecarId: version + 1, phoneId: version + 1}
	world.publish()
	record = world.laptop.open()
	world.checkState(record, kept, sidecar.RecordEntryHidden)

	// the same entry of a person's device does
	tablet.pushHand([]uint64{4}, []*sidecar.RecordSealedEntry{tabletHand.sealShownAgain(phoneId, nil, kept)}, nil)
	world.checkState(record, kept, sidecar.RecordEntryLive)
}

// An answer undoes no erasure that counts, whoever it names: neither one that stood before it nor one that comes after.
func TestRecordShowAgainUndoesNoErasureThatCounts(t *testing.T) {
	ctx := t.Context()
	world := newTestHiddenWorld(t)
	record := world.laptop.open()
	entryIds := world.append(record, testRecordNote(nil, "burnt"), testRecordNote(nil, "erased"), testRecordNote(nil, "erased later"))
	erase := func(entryId sidecar.Id) {
		t.Helper()
		if result, err := record.Eraser().Erase(ctx, &sidecar.RecordEraseArgs{
			LogId: world.vaultId, EntryIds: []sidecar.Id{entryId}, Reason: sidecar.RecordErasureReasonPerson, Confirmed: true,
		}); err != nil || len(result.Erased) != 1 {
			t.Fatalf("the person's erasure: %+v, %v", result, err)
		}
	}
	erase(entryIds[1])
	world.erase(entryIds[0], entryIds[1:]...)
	tablet := world.device(true)
	world.doubt(tablet)
	hand := tablet.handChain()
	tablet.pushHand([]uint64{1, 2}, []*sidecar.RecordSealedEntry{
		hand.sealShownAgain(world.laptop.sidecarId, nil, entryIds[1:]...), hand.sealShownAgain(world.phone.sidecarId, nil, entryIds[1:]...),
	}, nil)
	desktop := world.device(true)
	world.doubt(desktop)
	desktopRecord := desktop.open()
	for _, reading := range []*sidecar.SidecarRecord{record, desktopRecord} {
		world.checkState(reading, entryIds[1], sidecar.RecordEntryErased)
		world.checkState(reading, entryIds[2], sidecar.RecordEntryLive)
	}
	erase(entryIds[2])
	for _, reading := range []*sidecar.SidecarRecord{record, desktopRecord} {
		world.checkState(reading, entryIds[2], sidecar.RecordEntryErased)
	}
}

// Each device's erasures are answered on their own: a text that two of them hide comes back once both are answered.
func TestRecordShowAgainAnswersOneDevice(t *testing.T) {
	ctx := t.Context()
	world := newTestHiddenWorld(t)
	record := world.laptop.open()
	entryIds := world.append(record, testRecordNote(nil, "burnt"), testRecordNote(nil, "kept"))
	world.erase(entryIds[0], entryIds[1])
	// a second removed device's erasure entry, which hides it as well
	second, _ := world.eraserDevice()
	second.pushHand([]uint64{1}, []*sidecar.RecordSealedEntry{second.handChain().sealErasure(entryIds[1])}, nil)
	world.fixture.CompromisedSince = map[sidecar.Id]uint64{second.sidecarId: world.auth.Tip().Pin().GetVersion() + 1}
	world.publish()
	record = world.laptop.open()
	eraserIds := []sidecar.Id{}
	for range 2 {
		list, err := record.HiddenTexts(ctx, nil, nil)
		if err != nil || len(list.Devices) != 1 {
			t.Fatalf("listed %+v, %v", list, err)
		}
		world.checkState(record, entryIds[1], sidecar.RecordEntryHidden)
		eraserIds = append(eraserIds, list.Devices[0].EraserSidecarId)
		if _, err := record.ShowAgain(ctx, world.showArgs(list.Devices[0])); err != nil {
			t.Fatal(err)
		}
	}
	if !testSameIds(eraserIds, world.phone.sidecarId, second.sidecarId) {
		t.Errorf("answered %v", eraserIds)
	}
	world.checkState(record, entryIds[1], sidecar.RecordEntryLive)
}

// The draft of a run's blob of text, and of a message whose one part it is.
func testHiddenBlobDraft(runId *sidecar.Id, text string) *sidecar.RecordDraft {
	return &sidecar.RecordDraft{
		Kind: sidecar.RecordKindSessionBlob, Source: sidecar.RecordSourceObserved, RunId: runId,
		Body: &protocol.SessionBlobBody{PartSha256: bytes.Repeat([]byte{0x70}, 32), Count: 1, Content: []byte(text)},
	}
}

func testHiddenMessageDraft(runId *sidecar.Id, blobId sidecar.Id, text string) *sidecar.RecordDraft {
	body := testSessionNodeBody(text)
	body.Parts = []*protocol.SessionPart{{
		Pointer: "/text", Sha256: bytes.Repeat([]byte{0x70}, 32), Size: uint64(len(text)), BlobEntryIds: [][]byte{blobId.Bytes()},
	}}
	return &sidecar.RecordDraft{Kind: sidecar.RecordKindSessionEntry, Source: sidecar.RecordSourceObserved, RunId: runId, Body: body}
}

// One hidden message is listed, shown and erased with its parts, which are entries of their own, and with nothing of the
// message beside it. No reader gives out its text before the answer.
func TestRecordHiddenMessageGoesWithItsParts(t *testing.T) {
	ctx := t.Context()
	world := newTestHiddenWorld(t)
	record := world.laptop.open()
	runId := sidecar.NewId()
	messages, blobs := []sidecar.Id{}, []sidecar.Id{}
	for _, text := range []string{"the first", "the second"} {
		blobId := world.append(record, testHiddenBlobDraft(&runId, text))[0]
		blobs, messages = append(blobs, blobId), append(messages, world.append(record, testHiddenMessageDraft(&runId, blobId, text))[0])
	}
	burnt := world.append(record, testRecordNote(nil, "burnt"))[0]
	world.erase(burnt, messages[0], messages[1], blobs[0], blobs[1])
	for index := range messages {
		listed := world.hidden(record, messages[index])
		if listed == nil || !testSameIds(listed.EntryIds, messages[index], blobs[index]) || listed.RunCount != 1 {
			t.Fatalf("one message lists %+v", listed)
		}
		world.checkState(record, messages[index], sidecar.RecordEntryHidden)
	}

	if shown, err := record.ShowAgain(ctx, world.showArgs(world.hidden(record, messages[0]), messages[0])); err != nil || !testSameIds(shown.EntryIds, messages[0], blobs[0]) {
		t.Fatalf("the answer: %+v, %v", shown, err)
	}
	if _, err := record.Reader().FetchBodies(ctx, world.vaultId, nil); err != nil {
		t.Fatal(err)
	}
	for _, entryId := range []sidecar.Id{messages[0], blobs[0]} {
		world.checkState(record, entryId, sidecar.RecordEntryLive)
	}
	for _, entryId := range []sidecar.Id{messages[1], blobs[1]} {
		world.checkState(record, entryId, sidecar.RecordEntryHidden)
	}

	// the other answer, over the thread's row alone
	entryIds, err := record.Eraser().WithSessionBlobs(ctx, world.vaultId, messages[1:])
	if err != nil || !testSameIds(entryIds, messages[1], blobs[1]) {
		t.Fatalf("erasing the message takes %v, %v", entryIds, err)
	}
	if _, err := record.Eraser().Erase(ctx, &sidecar.RecordEraseArgs{
		LogId: world.vaultId, EntryIds: entryIds, Reason: sidecar.RecordErasureReasonPerson, Confirmed: true,
	}); err != nil {
		t.Fatal(err)
	}
	for _, entryId := range entryIds {
		world.checkState(record, entryId, sidecar.RecordEntryErased)
	}
	if listed := world.hidden(record); listed != nil {
		t.Errorf("still listed after both answers: %+v", listed)
	}
}

// In the Team record a log admin's device answers, and a member's device has no word there.
func TestRecordShowAgainInTheTeamRecordIsAnAdmins(t *testing.T) {
	ctx := t.Context()
	world := newTestTeamWorld(t)
	admin, phone := world.teamEraser(), world.teamEraser()
	member := world.memberDevice(true)
	runId := sidecar.NewId()
	world.runs.StartRun(runId)
	memberRecord := member.open()
	entryIds := []sidecar.Id{}
	for _, draft := range testEraseTeamRunDrafts(&runId, "c0ffeequokka") {
		entryIds = append(entryIds, testEraseIndexRefIn(t, testRecordAppendAll(t, memberRecord, draft), world.teamRecordId).EntryId)
	}
	if err := memberRecord.Flush(ctx); err != nil {
		t.Fatal(err)
	}
	record := admin.open()
	testEraseIngest(t, record, world.teamRecordId, true)
	phoneTeam := phone.in(&testRecordWorld{t: t, clock: world.clock, streams: world.streams, auth: world.auth, fixture: world.fixture, vaultId: world.teamRecordId})
	phoneTeam.pushHand([]uint64{1}, []*sidecar.RecordSealedEntry{phoneTeam.handChain().sealErasure(entryIds[1])}, nil)
	world.fixture.CompromisedSince = map[sidecar.Id]uint64{phone.sidecarId: world.auth.Tip().Pin().GetVersion() + 1}
	world.publish()
	record = admin.open()
	list, err := record.HiddenTexts(ctx, &world.teamRecordId, nil)
	if err != nil || !list.CanShow || len(list.Devices) != 1 || !testSameIds(list.Devices[0].EntryIds, entryIds[1]) {
		t.Fatalf("listed %+v, %v", list, err)
	}
	args := &sidecar.RecordShowAgainArgs{LogId: &world.teamRecordId, EraserSidecarId: phone.sidecarId, Review: list.Devices[0].Review, Confirmed: true}
	if _, err := memberRecord.ShowAgain(ctx, args); !errors.Is(err, sidecar.ErrRecordShowAgainDevice) {
		t.Errorf("a member's device answered in the Team record: %v", err)
	}
	if shown, err := record.ShowAgain(ctx, args); err != nil || shown.Waiting {
		t.Fatalf("the admin's answer: %+v, %v", shown, err)
	}
	if entry, ok := record.Reader().Entry(world.teamRecordId, entryIds[1]); !ok || entry.State != sidecar.RecordEntryLive || entry.Body == nil {
		t.Errorf("the entry reads %+v", entry)
	}
}
