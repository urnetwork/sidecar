//go:build !ios_extension && !sidecar_http

// How a flag of the Team's record travels (scrub_flag_deliver.go), with synthetic keys and members: each device is told
// what changed and nothing twice, a notice that did not land goes again, one that grows old is sent anew, and the
// receiver keeps the newest of each device.

package sidecar

import (
	"bytes"
	"context"
	"errors"
	"slices"
	"testing"
	"time"

	"google.golang.org/protobuf/proto"

	"github.com/urnetwork/sidecar/protocol"
	"github.com/urnetwork/sidecar/protocol/bridge"
)

// The notice for recipient of the entries given, as the review writes it.
func testScrubFlagText(t *testing.T, logId Id, recipient Id, entryIds ...Id) []byte {
	t.Helper()
	flags := map[scrubTeamFlag]bool{}
	for _, entryId := range entryIds {
		flags[scrubTeamFlag{entry: entryId, field: "urnetwork.sidecar.CoordinationBody.text", recipient: recipient}] = true
	}
	text, err := scrubFlagNoticeFor(logId, recipient, flags, DefaultScrubSettings())
	if err != nil {
		t.Fatal(err)
	}
	return text
}

func TestScrubFlagDeliveryTellsWhatChanged(t *testing.T) {
	world := newTestDeliverWorld(t)
	clock := world.sidecar.clock.(*identityTestClock)
	settings, logId, admin, first, second := DefaultScrubSettings(), NewId(), NewId(), NewId(), NewId()
	route := newScrubFlagDelivery(world.sidecar, nil)
	route.recipientKeys, route.settings = world.keys, func() *ScrubSettings { return settings }
	untold := false
	sent := func() [][]byte {
		t.Helper()
		texts := [][]byte{}
		for _, post := range world.api.postsSoFar() {
			signed, delivery := &bridge.Signed{}, &protocol.ApprovalDelivery{}
			if err := proto.Unmarshal(post, signed); err != nil {
				t.Fatal(err)
			}
			if signed.GetType() != uint32(bridge.SignedType_SIGNED_APPROVAL_DELIVERY) {
				continue
			}
			if err := proto.Unmarshal(signed.GetBody(), delivery); err != nil {
				t.Fatal(err)
			}
			carried := &configApprovalDelivery{signerId: recordIdOf(signed.GetSignerId()), delivery: delivery}
			keys := []*approvalDeliveryKey{world.keys.own()}
			text, err := openDelivery(scrubFlagDeliveryInfo, carried, world.requesterId, keys)
			if err != nil {
				t.Fatal(err)
			}
			if _, _, err := openApprovalDelivery(carried, world.requesterId, keys); !errors.Is(err, errApprovalDeliveryUnopened) {
				t.Fatalf("a flag opens as an answer to an approval: %v", err)
			}
			texts = append(texts, text)
		}
		return texts
	}
	tell := func(name string, before bool, after bool, count int, entryIds ...Id) {
		t.Helper()
		text := testScrubFlagText(t, logId, admin, entryIds...)
		route.send(logId, map[Id]*scrubFlagTold{world.requesterId: {memberId: admin, text: text}}, func(waits bool) { untold = waits })
		if untold != before {
			t.Fatalf("%s: somebody is still to be told: %t, want %t", name, untold, before)
		}
		if left, err := route.round(t.Context()); left || err != nil {
			t.Fatalf("%s: a round: %t, %v", name, left, err)
		}
		texts := sent()
		if len(texts) != count || untold != after {
			t.Fatalf("%s: %d notices sent, want %d, and somebody still to be told: %t, want %t", name, len(texts), count, untold, after)
		}
		if count != 0 && !after && !bytes.Equal(texts[count-1], text) {
			t.Fatalf("%s: the last notice is %s, want %s", name, texts[count-1], text)
		}
	}
	tell("nothing to say to one who was told nothing", false, false, 0)
	tell("an entry", true, false, 1, first)
	tell("the same again", false, false, 1, first)
	world.api.answersNext("refused")
	tell("another, refused", true, true, 2, first, second)
	if route.wait != world.sidecar.settings.Mcp.ApprovalActivateRetryWait {
		t.Fatalf("a refused notice goes again after %s", route.wait)
	}
	tell("another, again", true, false, 3, first, second)
	if route.wait != 0 {
		t.Fatalf("a round waits though nothing is owed: %s", route.wait)
	}
	tell("back to what it once had", true, false, 4, first)
	clock.advance(settings.TeamFlagRenewTimeout + time.Hour)
	tell("grown old, and still told", false, false, 5, first)
	tell("both are erased", false, false, 6)
	tell("and still are", false, false, 6)
	world.keys.err = errApprovalDeliveryKey
	tell("no key to seal to yet", true, true, 6, second)
	world.keys.err = nil
	tell("a key at last", true, false, 7, second)

	world.authority.stateLock.Lock()
	own := world.authority.sidecars[world.sidecar.currentIdentity().SidecarId]
	own.Row.Capabilities = uint32(bridge.SidecarCapability_SIDECAR_CAPABILITY_READ_ONLY)
	world.authority.stateLock.Unlock()
	tell("a device whose delivery no verifier takes", true, true, 7, first)
}

// One of a person's devices is enough for the person to be told. The other's notice goes on being tried.
func TestScrubFlagDeliveryTellsAPersonOnce(t *testing.T) {
	world := newTestDeliverWorld(t)
	logId, admin, entryId, silent := NewId(), NewId(), NewId(), NewId()
	route := newScrubFlagDelivery(world.sidecar, nil)
	route.settings = DefaultScrubSettings
	keys := &testDeliveryKeysOf{keys: map[Id]*testDeliveryKeys{world.requesterId: world.keys}}
	route.recipientKeys = keys
	text := testScrubFlagText(t, logId, admin, entryId)
	untold := false
	route.send(logId, map[Id]*scrubFlagTold{
		world.requesterId: {memberId: admin, text: text}, silent: {memberId: admin, text: text},
	}, func(waits bool) { untold = waits })
	if !untold {
		t.Fatal("nobody was told and nothing waits")
	}
	if _, err := route.round(t.Context()); err != nil {
		t.Fatal(err)
	}
	if untold || route.wait == 0 {
		t.Fatalf("told on one device of two: still to be told %t, the next round after %s", untold, route.wait)
	}
	keys.keys[silent] = newTestDeliveryKeys(t)
	if _, err := route.round(t.Context()); err != nil || route.wait != 0 {
		t.Fatalf("both devices have it and a round waits %s: %v", route.wait, err)
	}
}

// Each device's own key, or none yet.
type testDeliveryKeysOf struct {
	keys map[Id]*testDeliveryKeys
}

func (self *testDeliveryKeysOf) requesterKey(ctx context.Context, logId Id, requesterId Id) (*GkmReaderKey, error) {
	if keys := self.keys[requesterId]; keys != nil {
		return keys.key, nil
	}
	return nil, errApprovalDeliveryKey
}

// The newest notice of each device stands, an empty one ends it, and so does its age. An answer to an approval, one
// sealed to a key this device does not have and one that does not parse are passed over. A locked keychain loses none.
func TestScrubFlagsReceived(t *testing.T) {
	world := newTestDeliverWorld(t)
	keys, clock, settings := newTestDeliveryKeys(t), &recordTestClock{at: time.UnixMilli(1796428800000)}, DefaultScrubSettings()
	logId, person, own, dana, erin, frank := NewId(), NewId(), NewId(), NewId(), NewId(), NewId()
	first, second := NewId(), NewId()
	source := &testDeliverySource{}
	deliver := func(signerId Id, age time.Duration, info string, sealedTo *testDeliveryKeys, text []byte) {
		t.Helper()
		header := &bridge.StatementHeader{NetworkId: testNetworkId.Bytes(), Nonce: NewId().Bytes()}
		sealed, err := sealDelivery(DefaultAclApprovalDeliverySettings(), info, header, signerId, own, sealedTo.key, text)
		if err != nil {
			t.Fatal(err)
		}
		source.through += 1
		source.deliveries = append(source.deliveries, &configApprovalDelivery{
			n: source.through, timeMs: clock.Now().Add(-age).UnixMilli(), signerId: signerId,
			delivery: &protocol.ApprovalDelivery{Header: header, RequesterSidecarId: own.Bytes(), Sealed: sealed},
		})
	}
	says := func(entryIds ...Id) []byte { return testScrubFlagText(t, logId, person, entryIds...) }
	var keysErr error
	record := &SidecarRecord{writer: &recordWriter{wake: make(chan struct{}, 1)}}
	route := &scrubFlagDelivery{
		sidecar: world.sidecar, record: record, clock: clock, settings: func() *ScrubSettings { return settings },
		source: func() (Id, approvalDeliverySource, func() ([]*approvalDeliveryKey, error)) {
			return own, source, func() ([]*approvalDeliveryKey, error) { return []*approvalDeliveryKey{keys.own()}, keysErr }
		},
		taken: map[uint64]bool{}, signerIdHeld: map[Id]*scrubFlagHeld{},
	}
	received := func() map[Id][]Id {
		t.Helper()
		heard := map[Id][]Id{}
		for _, one := range route.received(t.Context()) {
			for _, entry := range one.notice.Entries {
				heard[one.signerId] = append(heard[one.signerId], entry.EntryId)
			}
		}
		return heard
	}
	deliver(frank, settings.TeamFlagLifeTimeout+time.Hour, scrubFlagDeliveryInfo, keys, says(first))
	deliver(dana, time.Hour, scrubFlagDeliveryInfo, keys, says(first, second))
	deliver(erin, time.Hour, scrubFlagDeliveryInfo, keys, says(second))
	deliver(dana, 0, scrubFlagDeliveryInfo, keys, says(first))
	deliver(dana, 0, approvalDeliveryInfo, keys, says(second))
	deliver(dana, 0, scrubFlagDeliveryInfo, newTestDeliveryKeys(t), says(second))
	keysErr = ErrSidecarStoreLocked
	if heard := received(); len(heard) != 0 {
		t.Fatalf("a locked keychain opened %v", heard)
	}
	keysErr = nil
	clock.advance(world.sidecar.settings.Mcp.ApprovalActivateRetryWait)
	if heard := received(); len(heard) != 2 || !slices.Equal(heard[dana], []Id{first}) || !slices.Equal(heard[erin], []Id{second}) {
		t.Fatalf("heard %v", heard)
	}
	deliver(erin, 0, scrubFlagDeliveryInfo, keys, says())
	deliver(dana, 0, scrubFlagDeliveryInfo, keys, []byte("not a notice"))
	if heard := received(); len(heard) != 1 || !slices.Equal(heard[dana], []Id{first}) {
		t.Fatalf("after one took its flag back: %v", heard)
	}
	clock.advance(settings.TeamFlagLifeTimeout + time.Hour)
	if heard := received(); len(heard) != 0 {
		t.Fatalf("a notice past its life is heard: %v", heard)
	}

	// what waits for an answer to an approval passes a flag over
	approvals := &sidecarApprovalDeliveries{
		sidecarId: own, timeout: 365 * 24 * time.Hour, clock: clock, source: func() approvalDeliverySource { return source },
		keys:    func() ([]*approvalDeliveryKey, error) { return []*approvalDeliveryKey{keys.own()}, nil },
		secrets: func() SidecarSecrets { return newGkmTestSecrets() }, taken: map[uint64]bool{}, approvalIdAnswers: map[Id][]*openedApprovalAnswer{},
	}
	source.deliveries, source.through = source.deliveries[1:4], 4
	if answers, err := approvals.DeliveredAnswers(t.Context(), NewId()); len(answers) != 0 || err != nil {
		t.Fatalf("a flag of the Team's record is an answer that does not open: %d, %v", len(answers), err)
	}
}
