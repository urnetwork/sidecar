//go:build !sidecar_http

// The copy a requester files of an answer it was delivered (record_approval_delivered.go), on sidecartest's streams and
// with synthetic members: an admin's answer in the team record takes the request off every device of the member that
// asked, and off the sponsor's where a tagged sidecar did. External, as record_writer_test.go.

package sidecar_test

import (
	"errors"
	"testing"

	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/protocol"
)

// A request of a member's that an admin cancels in the team record, which no device of the member reads: each lists it
// still, and none does once the device that asked files the cancel it was delivered. The team record gets no second one,
// and a later approval of the member's phone brings the card back nowhere.
func TestDeliveredAnswerTakesTheCardFromEveryDevice(t *testing.T) {
	world := newTestTeamWorld(t)
	device, phone, tablet, admin := world.memberDevice(true), world.memberDevice(true), world.memberDevice(true), world.adminDevice()
	adminMemberId := world.fixture.Members[admin.sidecarId]
	record, phoneRecord, tabletRecord := device.open(), phone.open(), tablet.open()
	request := testRecordParsedRequest(t, world.approvalRequest(device, testRecordDnsSet(t, "198.51.100.7").Bytes, "set it", [][]byte{world.memberId.Bytes(), adminMemberId.Bytes()}))
	if _, err := record.Approvals().FileRequest(request); err != nil {
		t.Fatal(err)
	}
	if err := record.Flush(t.Context()); err != nil {
		t.Fatal(err)
	}
	listed := func(name string, want int) {
		t.Helper()
		for i, reader := range []*sidecar.SidecarRecord{record, phoneRecord, tabletRecord} {
			if pending, err := reader.Approvals().Pending(t.Context()); err != nil || len(pending) != want {
				t.Errorf("%s: device %d lists %d requests, want %d: %v", name, i, len(pending), want, err)
			}
		}
	}
	listed("before the answer", 1)
	inTeam := len(world.teamDeposits(device.sidecarId, admin.sidecarId))
	cancel := admin.cancel(request)
	ref, err := record.Approvals().FileDelivered(request, cancel)
	if err != nil || ref == nil || ref.LogId != world.vaultId {
		t.Fatalf("the copy went to %+v: %v", ref, err)
	}
	if err := record.Flush(t.Context()); err != nil {
		t.Fatal(err)
	}
	listed("after the copy", 0)
	if got := len(world.teamDeposits(device.sidecarId, admin.sidecarId)); got != inTeam {
		t.Errorf("the team record took %d entries more", got-inTeam)
	}
	if _, err := phoneRecord.Approvals().FileDecision(t.Context(), world.vaultId, phone.decide(request), nil); err != nil {
		t.Fatal(err)
	}
	if err := phoneRecord.Flush(t.Context()); err != nil {
		t.Fatal(err)
	}
	listed("after the phone's late approval", 0)
}

// A tagged sidecar, which reads no vault, deposits the copy in its sponsor's, whose devices list the request no more.
func TestDeliveredAnswerOfATaggedRequesterReachesItsSponsor(t *testing.T) {
	world := newTestTeamWorld(t)
	sponsor, admin := world.memberDevice(true), world.adminDevice()
	tagged := world.memberDevice(false)
	delete(world.fixture.Members, tagged.sidecarId)
	world.fixture.Sponsors[tagged.sidecarId] = world.memberId
	world.publish()
	record, sponsorRecord := tagged.open(), sponsor.open()
	adminMemberId := world.fixture.Members[admin.sidecarId]
	request := testRecordParsedRequest(t, world.approvalRequest(tagged, testRecordDnsSet(t, "198.51.100.7").Bytes, "set it", [][]byte{world.memberId.Bytes(), adminMemberId.Bytes()}))
	if _, err := record.Approvals().FileRequest(request); err != nil {
		t.Fatal(err)
	}
	settle := func() {
		t.Helper()
		if err := record.Flush(t.Context()); err != nil {
			t.Fatal(err)
		}
		testRecordIngest(t, sponsorRecord, world.testRecordWorld)
		if err := sponsorRecord.Flush(t.Context()); err != nil {
			t.Fatal(err)
		}
	}
	settle()
	if pending, err := sponsorRecord.Approvals().Pending(t.Context()); err != nil || len(pending) != 1 {
		t.Fatalf("the sponsor lists %d requests: %v", len(pending), err)
	}
	if _, err := record.Approvals().FileDelivered(request, admin.cancel(request)); err != nil {
		t.Fatal(err)
	}
	settle()
	if pending, err := sponsorRecord.Approvals().Pending(t.Context()); err != nil || len(pending) != 0 {
		t.Errorf("the sponsor lists %d requests after the admin's cancel: %v", len(pending), err)
	}
}

// No copy is filed of an answer the person's own device gave, which their vault holds, or of one on a request that went to
// the team record alone, which no device of theirs lists; an answer to another request is refused.
func TestDeliveredAnswerIsCopiedWhereItIsMissing(t *testing.T) {
	world := newTestTeamWorld(t)
	device, phone, admin := world.memberDevice(true), world.memberDevice(true), world.adminDevice()
	record := device.open()
	adminMemberId := world.fixture.Members[admin.sidecarId]
	action := testRecordDnsSet(t, "198.51.100.7").Bytes
	both := testRecordParsedRequest(t, world.approvalRequest(device, action, "", [][]byte{world.memberId.Bytes(), adminMemberId.Bytes()}))
	adminAlone := testRecordParsedRequest(t, world.approvalRequest(device, action, "", [][]byte{adminMemberId.Bytes()}))
	cases := []struct {
		name    string
		request *sidecar.StoredApprovalRequest
		answer  []byte
		copied  bool
		refusal error
	}{
		{name: "the admin's approval", request: both, answer: admin.decideOn(both, protocol.ApprovalChannel_APPROVAL_CHANNEL_DEVICE, nil), copied: true},
		{name: "the member's own approval", request: both, answer: phone.decide(both)},
		{name: "the member's own cancel", request: both, answer: phone.cancel(both)},
		{name: "an answer to a request of the admin's alone", request: adminAlone, answer: admin.cancel(adminAlone)},
		{name: "an answer to another request", request: both, answer: admin.cancel(adminAlone), refusal: sidecar.ErrRecordStoredInvalid},
	}
	for _, c := range cases {
		ref, err := record.Approvals().FileDelivered(c.request, c.answer)
		if !errors.Is(err, c.refusal) || (c.refusal == nil && err != nil) || (ref != nil) != c.copied {
			t.Errorf("%s: %+v, %v", c.name, ref, err)
		}
	}
}
