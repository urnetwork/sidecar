// §11.8's batches hold one record of at most 1 MiB, a push's payload or a part with its receipts beside the push's
// statement: a push whose payload, or whose part, fills its own bound still commits, since its builder leaves the
// record's room, and a request whose record no batch holds is refused once, 400, with nothing written or paid, where a
// 503 had its sender send the same bytes again without end.

package evsservice

import (
	"bytes"
	"crypto/sha256"
	"fmt"
	"net/http"
	"strconv"
	"testing"
	"time"

	"google.golang.org/protobuf/proto"

	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/protocol"
	"github.com/urnetwork/sidecar/protocol/bridge"
	"github.com/urnetwork/sidecar/sidecartest"
)

// A push whose sealed metadata comes to just under 1 MiB commits, as one part or in parts, whichever its record takes.
func TestPushOfAboutOneMiBCommits(t *testing.T) {
	inOne, inParts := 0, 0
	for _, below := range []int{16 * 1024, 4500, 3000, 1500, 64} {
		fixture := newPushFixture(t, nil)
		token := fixture.token(fixture.check.signerId)
		plan := fixture.plan()
		fixture.create(plan, "near")
		plan.SealedMetadata = bytes.Repeat([]byte{0x5a}, 1024*1024-below)
		built := fixture.built(plan)
		t.Logf("%d bytes below 1 MiB: %d parts", below, len(built.Parts))
		if len(built.Parts) == 0 {
			inOne += 1
			fixture.requireCommitted(fixture.post(token, &protocol.EvsPushRequest{Statement: built.Statement.Bytes, Payload: built.Payload}), 1)
			continue
		}
		inParts += 1
		fixture.requireCommitted(fixture.seal(token, built, fixture.postParts(token, built)), 1)
	}
	if inOne == 0 || inParts < 2 {
		t.Fatalf("CONTROL FAILED: %d pushes as one, %d in parts", inOne, inParts)
	}
}

// A plan of a push in parts whose first part is filled to its room: 16 paths of two components, so the covering
// prefixes take their whole 512 B, each naming a new segment, historyCount more segments no change names, as a git
// push's history is, and sealed metadata past one part; with each segment's receipt.
func (self *pushFixture) fullPartsPlan(historyCount int) (*sidecar.EvsPushPlan, map[string]*protocol.EvsUploadReceipt) {
	self.t.Helper()
	plan := self.plan()
	receipts := map[string]*protocol.EvsUploadReceipt{}
	upload := func(label string) [32]byte {
		segmentId, object, receipt := self.check.upload(label, self.clock.Now().Add(-time.Minute), self.check.signerId)
		plan.NewObjects = append(plan.NewObjects, object)
		receipts[string(segmentId[:])] = receipt
		return segmentId
	}
	for i := range 16 {
		segmentId := upload(fmt.Sprint("content ", i))
		plan.Changes = append(plan.Changes, &sidecar.EvsPlannedChange{
			// a short label: a test's id keeps its first 16 bytes, "token-" among them
			TokenPath:    checkTestPath(fmt.Sprint("dir ", i), "file"),
			EntryVersion: self.check.fileEntry(plan, 1, []*protocol.EvsLocator{checkTestSegmentLocator(segmentId)}),
		})
	}
	for i := range historyCount {
		upload(fmt.Sprint("history ", i))
	}
	plan.SealedMetadata = bytes.Repeat([]byte{0x5a}, 1536*1024)
	return plan, receipts
}

// Posts part index of built with receipts.
func (self *pushFixture) postPartWith(token string, built *sidecar.EvsBuiltPush, index int, receipts []*protocol.EvsUploadReceipt) (int, *protocol.EvsPlace, protocol.EvsRefusalCode) {
	self.t.Helper()
	pushId := sidecar.Id(built.Statement.Push.GetPushId())
	recorder := self.call(token, http.MethodPost, "/push/"+sidecar.EvsKeyId(pushId)+"/"+strconv.Itoa(index+1),
		&protocol.EvsPartRequest{Statement: built.Statement.Bytes, Part: built.Parts[index], Receipts: receipts})
	if recorder.Code != http.StatusOK {
		return recorder.Code, nil, refusalOf(self.t, recorder).GetCode()
	}
	return recorder.Code, self.requirePlace(recorder), 0
}

// A part filled to its room, its record holding the statement and the receipts of 300 new segments too, is appended
// and its push commits.
func TestFullPartCommitsWithItsReceipts(t *testing.T) {
	fixture := newPushFixture(t, nil)
	token := fixture.token(fixture.check.signerId)
	plan, segmentIdReceipts := fixture.fullPartsPlan(284)
	plan.ReceiptByteCounts = map[string]int{}
	receipts := []*protocol.EvsUploadReceipt{}
	for segmentId, receipt := range segmentIdReceipts {
		plan.ReceiptByteCounts[segmentId] = proto.Size(receipt)
		receipts = append(receipts, receipt)
	}
	built := fixture.built(plan)
	if len(built.Parts) != 2 || len(built.Statement.Bytes) < 4000 {
		t.Fatalf("CONTROL FAILED: %d parts under a statement of %d bytes", len(built.Parts), len(built.Statement.Bytes))
	}
	places := []*protocol.EvsPlace{}
	for i := range built.Parts {
		// every change is in the first part, so every receipt is
		held := receipts
		if 0 < i {
			held = nil
		}
		code, place, refusal := fixture.postPartWith(token, built, i, held)
		if code != http.StatusOK {
			t.Fatalf("part %d answered %d (%s)", i+1, code, refusal)
		}
		places = append(places, place)
	}
	fixture.requireCommitted(fixture.seal(token, built, places), 1)
}

// A part whose record no batch holds, a builder having left its receipts no room, answers 400 INVALID, and nothing is
// written.
func TestPartWhoseRecordNoBatchHoldsIsRefusedOnce(t *testing.T) {
	fixture := newPushFixture(t, nil)
	token := fixture.token(fixture.check.signerId)
	plan, segmentIdReceipts := fixture.fullPartsPlan(284)
	built := fixture.built(plan)
	receipts := []*protocol.EvsUploadReceipt{}
	for _, receipt := range segmentIdReceipts {
		receipts = append(receipts, receipt)
	}
	puts := fixture.host.Blobs.RequestCount("meta-1", sidecartest.FaultOpPut)
	code, _, refusal := fixture.postPartWith(token, built, 0, receipts)
	if code != http.StatusBadRequest || refusal != protocol.EvsRefusalCode_EVS_REFUSAL_INVALID {
		t.Fatalf("a part no record holds answered %d (%s), want 400 INVALID", code, refusal)
	}
	if got := fixture.host.Blobs.RequestCount("meta-1", sidecartest.FaultOpPut) - puts; got != 0 {
		t.Errorf("%d PUTs for a refused part", got)
	}
}

// A one-part push within the payload's 1 MiB whose record is past it, as no builder of ours makes one, answers 400
// INVALID, writes nothing and leaves its ref with no head.
func TestPushWhoseRecordNoBatchHoldsIsRefusedOnce(t *testing.T) {
	fixture := newPushFixture(t, nil)
	plan := fixture.plan()
	fixture.create(plan, "past")
	built := fixture.built(plan)
	payload, err := sidecar.ParseEvsPayload(built.Payload)
	if err != nil {
		t.Fatal(err)
	}
	metadata := bytes.Repeat([]byte{0x5a}, 1024*1024-3000)
	payload.SetSection(protocol.EvsPayloadSection_EVS_PAYLOAD_SEALED_METADATA, metadata)
	payloadBytes := payload.Encode()
	if 1024*1024 < len(payloadBytes) {
		t.Fatalf("CONTROL FAILED: a payload of %d bytes", len(payloadBytes))
	}
	push := proto.Clone(built.Statement.Push).(*protocol.EvsPush)
	metadataSha256 := sha256.Sum256(metadata)
	push.SealedMetadataSha256 = metadataSha256[:]
	pushBytes, err := marshalDeterministic(push)
	if err != nil {
		t.Fatal(err)
	}
	signed, err := checkTestSign(fixture.check.signingKey, fixture.check.signerId)("evs-push", bridge.SignedType_SIGNED_EVS_PUSH, pushBytes, nil)
	if err != nil {
		t.Fatal(err)
	}
	statement, err := marshalDeterministic(signed)
	if err != nil {
		t.Fatal(err)
	}
	puts := fixture.host.Blobs.RequestCount("meta-1", sidecartest.FaultOpPut)
	recorder := fixture.post(fixture.token(fixture.check.signerId), &protocol.EvsPushRequest{Statement: statement, Payload: payloadBytes})
	requireRefusal(t, recorder, http.StatusBadRequest, protocol.EvsRefusalCode_EVS_REFUSAL_INVALID)
	if got := fixture.host.Blobs.RequestCount("meta-1", sidecartest.FaultOpPut) - puts; got != 0 || !fixture.head().Absent() {
		t.Errorf("%d PUTs for a refused push, the head absent %t", got, fixture.head().Absent())
	}
}
