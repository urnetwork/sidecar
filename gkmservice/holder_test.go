package gkmservice

import (
	"bytes"
	"encoding/hex"
	"net/http"
	"testing"
	"time"

	"google.golang.org/protobuf/proto"

	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/protocol"
)

// GET repos/<id>/holder as caller asks it: the status and the answer.
func (self *gkmGroupWorld) holder(caller *gkmTestSidecar, query string) (int, *protocol.GkmHolderReply) {
	self.t.Helper()
	token := self.fixture.token(caller.sidecarId, repoScope(self.repoId, "r"))
	recorder := self.fixture.serve(http.MethodGet, "/gkm/repos/"+sidecar.EvsKeyId(self.repoId)+"/holder"+query, token, nil)
	reply := &protocol.GkmHolderReply{}
	if recorder.Code == http.StatusOK && proto.Unmarshal(recorder.Body.Bytes(), reply) != nil {
		self.t.Fatal("an answer that doesn't parse")
	}
	return recorder.Code, reply
}

// An Owner's own device learns whether another device that stands has the repo's keys, by a delivery or because it drew them,
// and nobody else is told.
func TestGkmHolderNamesAnotherDeviceWithTheKeys(t *testing.T) {
	world := newGkmActiveWorld(t)
	fixture := world.fixture
	reader := world.newReader("sc-reader")
	asker := world.newReader("sc-asker")
	without := "?without=" + sidecar.EvsKeyId(world.admin.sidecarId)
	want := func(at string, caller *gkmTestSidecar, query string, held bool, sidecarId []byte) {
		t.Helper()
		if code, reply := world.holder(caller, query); code != http.StatusOK || (reply.GetHolder() == protocol.GkmHolder_GKM_HOLDER_FOUND) != held || reply.GetHolder() == protocol.GkmHolder_GKM_HOLDER_UNSPECIFIED || !bytes.Equal(reply.GetSidecarId(), sidecarId) {
			t.Errorf("%s: %d, %v", at, code, reply)
		}
	}
	if code, _ := world.holder(asker.gkmTestSidecar, without); code != http.StatusForbidden {
		t.Errorf("a device that is no Owner's own: %d", code)
	}
	for _, sidecarId := range []sidecar.Id{asker.sidecarId, world.admin.sidecarId} {
		fixture.auth.setOwnersDevice(sidecarId)
	}
	// the first generation was drawn by the admin's device and delivered to nobody
	want("its own", world.admin, "", false, nil)
	want("the one who drew it", asker.gkmTestSidecar, "", true, world.admin.sidecarId.Bytes())
	want("without the one who drew it", asker.gkmTestSidecar, without, false, nil)
	want("without that one, its id with dashes", asker.gkmTestSidecar, "?without="+world.admin.sidecarId.String(), false, nil)

	late := world.readerWrap(world.admin, world.key1, reader.sidecarId, reader.xwingPublicKey, sidecar.GkmDeliveryLate, fakeGkmPin(10), fixture.clock.Now())
	if status := world.postWrap(world.adminToken, 1, gkmTestC8(world.key1), late); status != http.StatusCreated {
		t.Fatalf("a late delivery: %d", status)
	}
	want("a delivery", asker.gkmTestSidecar, without, true, reader.sidecarId.Bytes())
	fixture.auth.setOwnersDevice(reader.sidecarId)
	want("the asker's own delivery", reader.gkmTestSidecar, "", true, world.admin.sidecarId.Bytes())
	fixture.auth.update(reader.sidecarId, func(facts *GkmSidecarFacts) { facts.Suspended, facts.Parked = true, true })
	want("a device that may come back", asker.gkmTestSidecar, without, true, reader.sidecarId.Bytes())
	fixture.auth.update(reader.sidecarId, func(facts *GkmSidecarFacts) { facts.Revoked = true })
	want("a removed device", asker.gkmTestSidecar, without, false, nil)

	for _, query := range []string{"?without=1", "?without=", without + "&without=" + sidecar.EvsKeyId(reader.sidecarId), "?without=%zz"} {
		if code, _ := world.holder(asker.gkmTestSidecar, query); code != http.StatusBadRequest {
			t.Errorf("%s: %d", query, code)
		}
	}
}

// A live Delegation and the asking member's recovery key count as well, and a delivery of a claim that was lost doesn't.
func TestGkmHolderCountsWhatIsNoDevice(t *testing.T) {
	world := newGkmActiveWorld(t)
	fixture := world.fixture
	fixture.auth.setOwnersDevice(world.admin.sidecarId)
	want := func(at string, held bool) {
		t.Helper()
		if code, reply := world.holder(world.admin, ""); code != http.StatusOK || (reply.GetHolder() == protocol.GkmHolder_GKM_HOLDER_FOUND) != held || reply.GetHolder() == protocol.GkmHolder_GKM_HOLDER_UNSPECIFIED || len(reply.GetSidecarId()) != 0 {
			t.Errorf("%s: %d, %v", at, code, reply)
		}
	}
	reader, c8 := world.newReader("sc-reader"), gkmTestC8(world.key1)
	fixture.put("meta-2", GkmWrapRecipientPrefix(world.groupId, 1, "00112233aabbccdd", "s:"+sidecar.EvsKeyId(reader.sidecarId))+"0011223344556677", []byte("a wrap"))
	fixture.put("meta-2", GkmWrapRecipientPrefix(world.groupId, 2, c8, "s:"+sidecar.EvsKeyId(reader.sidecarId))+"0011223344556677", []byte("a wrap"))
	want("a lost claim's deliveries", false)

	delegationId := bytes.Repeat([]byte{7}, 32)
	fixture.put("meta-2", GkmWrapRecipientPrefix(world.groupId, 1, c8, "d:"+hex.EncodeToString(delegationId))+"0011223344556677", []byte("a wrap"))
	want("an ended Delegation", false)
	fixture.auth.setDelegationReads(world.repoId, delegationId, true)
	want("a live Delegation", true)
	fixture.auth.setDelegationReads(world.repoId, delegationId, false)
	want("one that ended since", false)

	fixture.put("meta-2", GkmRecoveryWrapKey(testId("somebody else"), world.groupId, 1, c8, "0011223344556677"), []byte("a wrap"))
	want("another person's recovery key", false)
	fixture.put("meta-2", GkmRecoveryWrapKey(world.memberId, world.groupId, 1, c8, "0011223344556677"), []byte("a wrap"))
	want("the recovery key", true)
}

// What can't be told is never answered as none.
func TestGkmHolderSaysWhenItCantTell(t *testing.T) {
	world := newGkmActiveWorld(t)
	fixture := world.fixture
	fixture.auth.setOwnersDevice(world.admin.sidecarId)
	key2, claim2 := world.nextGeneration(world.admin, world.key1, nil)
	if recorder := world.postClaim(world.adminToken, 2, claim2); recorder.Code != http.StatusCreated {
		t.Fatalf("the claim: %d", recorder.Code)
	}
	if code, reply := world.holder(world.admin, ""); code != http.StatusOK || reply.GetHolder() != protocol.GkmHolder_GKM_HOLDER_NONE {
		t.Fatalf("two generations: %d, %v", code, reply)
	}
	maxCount := fixture.engine.settings.HolderGenerationMaxCount
	fixture.engine.settings.HolderGenerationMaxCount = 1
	if code, _ := world.holder(world.admin, ""); code != http.StatusServiceUnavailable {
		t.Errorf("more generations than it looks through: %d", code)
	}
	fixture.engine.settings.HolderGenerationMaxCount = maxCount
	fixture.put("meta-2", GkmWrapRecipientPrefix(world.groupId, 2, gkmTestC8(key2), "x:1")+"0011223344556677", []byte("a wrap"))
	if code, _ := world.holder(world.admin, ""); code == http.StatusOK {
		t.Error("a delivery to a recipient of no known kind was passed over")
	}
}

// The verified state answers it, and without one nothing is said.
func TestAclGkmOwnersDeviceNeedsALoadedState(t *testing.T) {
	var _ GkmOwnersDeviceState = (*AclGkmAuthState)(nil)
	if answer := NewAclGkmAuthState(nil, nil, nil).OwnersOwnDevice(&sidecar.Principal{}, time.Now()); answer != GkmAuthUnknown {
		t.Errorf("answered %d", answer)
	}
}
