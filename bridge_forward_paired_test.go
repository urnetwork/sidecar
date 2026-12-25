//go:build !js && !ios_extension && !sidecar_http

// The paired devices' answers a sidecar role hands its VPN component on Community (bridge_forward_community.go's paired
// row, bridge_setup_community.go's; HOME-2; §18.6): an answer its own device signed for this pairing routes that device,
// any other routes nothing, a page can take no later answer back, the unpairing's own row ends the route, and a record
// of a build that kept answers in the clear routes nothing after a restart.

package sidecar

import (
	"bytes"
	"context"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strings"
	"testing"
	"time"

	"google.golang.org/protobuf/encoding/protowire"
	"google.golang.org/protobuf/proto"

	"github.com/urnetwork/sidecar/protocol/bridge"
)

// A Community component whose island paired two devices of other islands, its block the network's derived one.
type testForwarderPaired struct {
	*testForwarderCommunity
	t      *testing.T
	laptop testConfigDevice
	tablet testConfigDevice
	// the last compiled rules the sink took
	rules *bridge.BridgeRules
	api   *testForwarderLocalStoreApi
}

// That world with a laptop and a tablet paired to it, its forwarder running and the rules it last handed over kept.
func newTestForwarderPaired(t *testing.T) *testForwarderPaired {
	t.Helper()
	world := newTestForwarderWorld(t)
	world.rotate(world.recipient())
	world.blockFile = world.net.sign(world.net.owner, bridge.SignedType_SIGNED_BRIDGE_BLOCK, &bridge.BridgeBlock{Ipv4Prefix: CommunityBridgeBlock(world.net.networkId)})
	paired := &testForwarderPaired{t: t, laptop: world.net.admitPaired("paired laptop"), tablet: world.net.admitPaired("paired tablet"), api: &testForwarderLocalStoreApi{}}
	world.bind(paired.laptop)
	world.bind(paired.tablet)
	world.publish()
	world.sink.onState = func(state *bridge.BridgeState) error {
		paired.rules = &bridge.BridgeRules{}
		return proto.Unmarshal(state.GetRules(), paired.rules)
	}
	paired.testForwarderCommunity = newTestForwarderCommunity(t, world, paired.api)
	paired.run()
	// the config's own addresses open with the repo key the role hands
	standing := paired.feed.StandingOf(paired.forwarder)
	if _, err := forwardingCommunityHandGkm(context.Background(), world.gkm, world.net.log.State(), func() Id { return world.groupId },
		[][]byte{world.delegationId}, standing.NewestGeneration, paired.feed.Settings().GkmMaxCount, paired.pageByteCount, standing.PageByteCount, paired.send); err != nil {
		t.Fatal(err)
	}
	world.advance(paired.forwarder, world.settings.CompileRetryInterval)
	return paired
}

// The time by.
func (self *testForwarderPaired) nowMs(by time.Duration) int64 {
	return self.world.clock.Now().Add(by).UnixMilli()
}

// A frame of device's answer for this host at its i-th derivation, signed by signer, issued by after now.
func (self *testForwarderPaired) frame(device testConfigDevice, signer testConfigDevice, i int, by time.Duration, routes ...string) []byte {
	self.t.Helper()
	networkId := self.world.net.networkId
	reach := testPairedReach(self.t, networkId, device, self.world.host, self.nowMs(by), testBridgePairedAnswer(self.t, networkId, device.sidecarId, i, routes...))
	return (&ForwarderCommunityPairedFrame{
		SidecarId: device.sidecarId, SignedReach: testPairedSigned(self.t, signer, bridge.SignedType_SIGNED_PAIRED_REACH, reach),
	}).Marshal()
}

// Hands a snapshot, which must be taken.
func (self *testForwarderPaired) hand(frames ...[]byte) {
	self.t.Helper()
	if err := self.send(context.Background(), &ForwarderCommunityPage{Paired: frames}); err != nil {
		self.t.Fatal(err)
	}
}

// Whether the rules in force route device at its i-th derived address.
func (self *testForwarderPaired) routed(device testConfigDevice, i int) bool {
	self.t.Helper()
	if self.rules == nil {
		self.t.Fatal("nothing compiled")
	}
	return testBridgeCompileEntry(self.rules, testBridgePairedHost(testBridgePairedIpv4(self.t, self.world.net.networkId, device.sidecarId, i))) != nil
}

// A VPN component takes no paired device's links, so the forwarding key an answer states reaches no identity of its
// compile, and another one compiles nothing.
func TestForwarderCommunityReadsNoForwardingKey(t *testing.T) {
	paired := newTestForwarderPaired(t)
	networkId := paired.world.net.networkId
	frame := func(label string, by time.Duration) []byte {
		answer := testBridgePairedAnswer(t, networkId, paired.laptop.sidecarId, 0)
		answer.ForwardDelegationId = bytes.Repeat(testConfigId(label).Bytes(), 2)
		answer.ForwardKeySha256 = testSigningKeyHash(testForwardingKey(label).PublicKey())
		reach := testPairedReach(t, networkId, paired.laptop, paired.world.host, paired.nowMs(by), answer)
		return (&ForwarderCommunityPairedFrame{
			SidecarId: paired.laptop.sidecarId, SignedReach: testPairedSigned(t, paired.laptop, bridge.SignedType_SIGNED_PAIRED_REACH, reach),
		}).Marshal()
	}
	paired.hand(frame("first", 0))
	if !paired.routed(paired.laptop, 0) {
		t.Fatal("the answer was not routed")
	}
	first := paired.rules
	paired.hand(frame("second", time.Second))
	if paired.rules != first {
		t.Fatal("another forwarding key compiled again")
	}
}

// The two paired devices' signed answers route each at its address and through its subnet route, and a device the next
// snapshot does not name, or that this island unpaired, is routed no more.
func TestForwarderCommunityRoutesTheAnswerAPairedDeviceSigned(t *testing.T) {
	paired := newTestForwarderPaired(t)
	if paired.routed(paired.laptop, 0) {
		t.Fatal("a paired device was routed before it answered")
	}
	laptop, tablet := paired.frame(paired.laptop, paired.laptop, 0, 0, "192.0.2.0/24"), paired.frame(paired.tablet, paired.tablet, 1, 0)
	pin := paired.forwarder.Status().CompiledPin.GetVersion()
	paired.hand(laptop, tablet)
	if !paired.routed(paired.laptop, 0) || !paired.routed(paired.tablet, 1) || testBridgeCompileEntry(paired.rules, testBridgePrefix(192, 0, 2, 0, 24)) == nil {
		t.Fatalf("the signed answers were not routed: %v", paired.rules)
	}
	if got := paired.forwarder.Status().CompiledPin.GetVersion(); got != pin {
		t.Fatalf("the answers were routed at pin %d, handed at %d", got, pin)
	}
	// the tablet did not answer this run and keeps its last answer; the same set again compiles nothing
	compiles := paired.forwarder.Status().CompileCount
	paired.hand(laptop, (&ForwarderCommunityPairedFrame{SidecarId: paired.tablet.sidecarId}).Marshal())
	if !paired.routed(paired.tablet, 1) || paired.forwarder.Status().CompileCount != compiles {
		t.Fatalf("a device that did not answer lost its answer, or compiled again: %+v", paired.forwarder.Status())
	}
	// the same answers signed anew, as each run of the role's brings them, are kept and compile nothing
	later := paired.frame(paired.laptop, paired.laptop, 0, time.Minute, "192.0.2.0/24")
	paired.hand(later, tablet)
	if _, frames, _, err := paired.feed.pairedSnapshot(); err != nil || len(frames) != 2 || !bytes.Equal(frames[0].Marshal(), later) && !bytes.Equal(frames[1].Marshal(), later) {
		t.Fatalf("the later answer was not kept: %v", err)
	}
	if !paired.routed(paired.laptop, 0) || paired.forwarder.Status().CompileCount != compiles {
		t.Fatalf("the same answer signed anew compiled again: %+v", paired.forwarder.Status())
	}
	// another route in it does
	laptop = paired.frame(paired.laptop, paired.laptop, 0, 2*time.Minute, "198.51.100.0/24")
	paired.hand(laptop, tablet)
	if paired.forwarder.Status().CompileCount != compiles+1 || testBridgeCompileEntry(paired.rules, testBridgePrefix(192, 0, 2, 0, 24)) != nil ||
		testBridgeCompileEntry(paired.rules, testBridgePrefix(198, 51, 100, 0, 24)) == nil {
		t.Fatalf("another route did not compile: %+v", paired.forwarder.Status())
	}
	paired.hand(laptop)
	if !paired.routed(paired.laptop, 0) || paired.routed(paired.tablet, 1) {
		t.Fatal("a device the snapshot does not name is still routed")
	}

	// this island's own revocation reaches the device role at once as a denial, before any compile, and the compile it
	// wants routes the device no more, whatever answer is held
	net := paired.world.net
	compiles = paired.forwarder.Status().CompileCount
	revoked := net.mustPost(net.owner, bridge.SignedType_SIGNED_SIDECAR_REVOKE,
		net.revocation(paired.laptop, bridge.SidecarRevokeReason_SIDECAR_REVOKE_REASON_UNPAIRED)).Pin.GetVersion()
	paired.world.publish()
	from := len(paired.world.events.list())
	paired.run()
	if events := testForwarderCommunityEventsSince(paired.world, from); len(events) != 2 || events[0] != fmt.Sprint("deltas ", revoked) ||
		!strings.HasPrefix(events[1], fmt.Sprintf("state %d of ", revoked)) {
		t.Fatalf("the unpairing's calls: %v", events)
	}
	if status := paired.forwarder.Status(); status.Decision.Pin.GetVersion() != revoked || status.CompileCount != compiles+1 || paired.routed(paired.laptop, 0) {
		t.Fatalf("after the unpairing: %+v", status)
	}
	compiles += 1
	net.consentedMember("joined after the unpairing")
	paired.world.publish()
	paired.run()
	if _, frames, _, err := paired.feed.pairedSnapshot(); err != nil || len(frames) != 1 {
		t.Fatalf("the unpaired device's answer is not held: %d, %v", len(frames), err)
	}
	if paired.forwarder.Status().CompileCount <= compiles || paired.routed(paired.laptop, 0) {
		t.Fatal("an unpaired device is still routed")
	}
	paired.hand(nil)
	if community, frames, data, err := paired.feed.pairedSnapshot(); err != nil || !community || len(frames) != 0 || data != nil {
		t.Fatalf("an empty set kept %d answers: %v", len(frames), err)
	}
}

// No answer but the device's own, for this host and this pairing, routes anything: a page that carries a forged one is
// refused whole and changes nothing kept; one that checks under its own key but not under the key this island admits
// the device by is left out of the compile.
func TestForwarderCommunityRoutesNoForgedPairedAnswer(t *testing.T) {
	paired := newTestForwarderPaired(t)
	world := paired.world
	good := paired.frame(paired.tablet, paired.tablet, 0, 0)
	paired.hand(good)
	unsigned := protowire.AppendTag((&ForwarderCommunityPairedFrame{SidecarId: paired.laptop.sidecarId}).Marshal(), 3, protowire.BytesType)
	unsigned = protowire.AppendString(unsigned, testBridgePairedAnswer(t, world.net.networkId, paired.laptop.sidecarId, 0).Address)
	paired.hand(good, unsigned)
	if paired.routed(paired.laptop, 0) || !paired.routed(paired.tablet, 0) {
		t.Fatal("an answer in the clear was routed")
	}

	forOther := testPairedReach(t, world.net.networkId, paired.laptop, paired.tablet, paired.nowMs(0), testBridgePairedAnswer(t, world.net.networkId, paired.laptop.sidecarId, 0))
	tampered := paired.frame(paired.laptop, paired.laptop, 0, 0)
	tampered[len(tampered)-2100] ^= 1
	for what, frames := range map[string][][]byte{
		"signed for another peer": {good, (&ForwarderCommunityPairedFrame{
			SidecarId: paired.laptop.sidecarId, SignedReach: testPairedSigned(t, paired.laptop, bridge.SignedType_SIGNED_PAIRED_REACH, forOther),
		}).Marshal()},
		"no statement":            {good, (&ForwarderCommunityPairedFrame{SidecarId: paired.laptop.sidecarId, SignedReach: []byte("an answer in the clear")}).Marshal()},
		"changed after its sign":  {good, tampered},
		"a device named twice":    {good, good},
		"a frame naming no one":   {good, nil},
		"more than the set takes": slices.Repeat([][]byte{good}, DefaultForwarderCommunitySettings().PairedMaxCount+1),
	} {
		if err := paired.send(context.Background(), &ForwarderCommunityPage{Paired: frames}); !errors.Is(err, ErrForwarderCommunityRefused) {
			t.Errorf("%s: %v", what, err)
		}
	}
	// a stranger's own key over the laptop's id: it checks as a statement, and not against this island's row
	stranger := world.net.device("a stranger", world.net.ownerMemberId)
	impostor := testConfigDevice{sidecarId: paired.laptop.sidecarId, key: stranger.key}
	paired.hand(good, paired.frame(impostor, impostor, 0, 0))
	if paired.routed(paired.laptop, 0) || !paired.routed(paired.tablet, 0) {
		t.Fatal("another key's answer was routed, or the good one was lost")
	}
}

// Of two answers of one device the later issued stands, so a role cannot hand an old one back; one issued far ahead of
// this device's clock is passed over, and so never outlasts a true one.
func TestForwarderCommunityKeepsThePairedAnswerIssuedLast(t *testing.T) {
	paired := newTestForwarderPaired(t)
	older := paired.frame(paired.laptop, paired.laptop, 0, 0)
	later := paired.frame(paired.laptop, paired.laptop, 1, time.Minute)
	paired.hand(older)
	paired.hand(later)
	if paired.routed(paired.laptop, 0) || !paired.routed(paired.laptop, 1) {
		t.Fatal("the later answer does not stand")
	}
	paired.hand(older)
	if paired.routed(paired.laptop, 0) || !paired.routed(paired.laptop, 1) {
		t.Fatal("an older answer was taken back")
	}
	paired.hand(paired.frame(paired.laptop, paired.laptop, 2, time.Hour))
	if paired.routed(paired.laptop, 2) || !paired.routed(paired.laptop, 1) {
		t.Fatal("an answer issued an hour ahead was taken")
	}
}

// A restart compiles again at the same pin where an older build installed an answer kept in the clear, and routes it no
// more; where the kept answers are the ones compiled, it compiles nothing.
func TestForwarderCommunityRestartHoldsToTheSignedPairedAnswers(t *testing.T) {
	paired := newTestForwarderPaired(t)
	paired.hand(paired.frame(paired.laptop, paired.laptop, 0, 0))
	before := paired.forwarder.Status()
	paired.forwarder.Close()
	restarted := newTestForwarderCommunity(t, paired.world, paired.api)
	if status := restarted.forwarder.Status(); status.CompileCount != 0 || !proto.Equal(status.CompiledPin, before.CompiledPin) {
		t.Fatalf("a restart over the same answers compiled again: %+v", status)
	}
	restarted.forwarder.Close()

	records := restarted.feed.records
	compiled, err := records.compiled()
	if err != nil || compiled == nil {
		t.Fatalf("missing compile: %v", err)
	}
	frame := protowire.AppendTag((&ForwarderCommunityPairedFrame{SidecarId: paired.laptop.sidecarId}).Marshal(), 3, protowire.BytesType)
	frame = protowire.AppendString(frame, testBridgePairedAnswer(t, paired.world.net.networkId, paired.laptop.sidecarId, 0).Address)
	clear := append(binary.AppendUvarint(nil, uint64(len(frame))), frame...)
	if err := records.write(forwarderCommunityPairedName, clear); err != nil {
		t.Fatal(err)
	}
	compiled.CommunityPairedDigest = forwarderCommunityPairedDigest(true, clear)
	data, err := json.Marshal(compiled)
	if err != nil {
		t.Fatal(err)
	}
	if err := records.write(forwarderCompiledName, data); err != nil {
		t.Fatal(err)
	}
	again := newTestForwarderCommunity(t, paired.world, paired.api)
	if status := again.forwarder.Status(); status.CompileCount != 1 || !proto.Equal(status.CompiledPin, before.CompiledPin) || paired.routed(paired.laptop, 0) {
		t.Fatalf("a restart did not withdraw the answer kept in the clear: %+v", status)
	}
}

// The role's part: every paired device in one page, each with the answer it signed, one that did not answer by its id
// alone and the part named incomplete, no socket or token among what goes; none paired clears the set.
func TestForwardingCommunityHandsEachPairedDevicesSignedAnswer(t *testing.T) {
	settings := DefaultForwardingCommunityHandSettings()
	settings.PairedMaxCount = 3
	peers := make([]PairedPeer, 4)
	for i := range peers {
		peers[i].SidecarId = Id{byte(i + 1)}
	}
	reach := func(ctx context.Context, peerId Id) (*PairReach, error) {
		if _, bounded := ctx.Deadline(); !bounded {
			t.Error("an ask with no bound")
		}
		if peerId == peers[1].SidecarId {
			return nil, ErrIslandPairingOffline
		}
		return &PairReach{Address: "10.64.0.9", Sockets: []*PairReachSocket{{Name: "app/secret", TokenPaths: [][]byte{[]byte("a token path")}}}, Signed: []byte{0xa0, peerId[0]}}, nil
	}
	var pages []*ForwarderCommunityPage
	answered := 0
	send := func(ctx context.Context, page *ForwarderCommunityPage, count int) error {
		pages, answered = append(pages, page), answered+count
		return nil
	}
	if err := forwardingCommunityHandPaired(t.Context(), peers[:1], settings, 1024*1024, reach, send); err != nil || len(pages) != 1 || answered != 1 {
		t.Fatalf("one device: %d pages, %d answers, %v", len(pages), answered, err)
	}
	pages, answered = nil, 0
	if err := forwardingCommunityHandPaired(t.Context(), peers, settings, 1024*1024, reach, send); err == nil || len(pages) != 1 || answered != 2 {
		t.Fatalf("a silent device and one past the bound: %d pages, %d answers, %v", len(pages), answered, err)
	}
	if len(pages[0].Paired) != 3 {
		t.Fatalf("%d frames", len(pages[0].Paired))
	}
	for i, data := range pages[0].Paired {
		frame, err := ParseForwarderCommunityPairedFrame(data)
		want := []byte{0xa0, byte(i + 1)}
		if i == 1 {
			want = nil
		}
		if err != nil || frame.SidecarId != peers[i].SidecarId || !slices.Equal(frame.SignedReach, want) {
			t.Fatalf("frame %d: %+v, %v", i, frame, err)
		}
	}
	pages = nil
	if err := forwardingCommunityHandPaired(t.Context(), nil, settings, 1024*1024, reach, send); err != nil || len(pages) != 1 || len(pages[0].Paired) != 1 || len(pages[0].Paired[0]) != 0 {
		t.Fatalf("none paired: %+v, %v", pages, err)
	}
}
