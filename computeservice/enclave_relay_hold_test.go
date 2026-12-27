package computeservice

import (
	"bytes"
	"encoding/hex"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"google.golang.org/protobuf/proto"

	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/protocol"
	"github.com/urnetwork/sidecar/sidecartest"
)

// A room the broker made and waits to hear from, with its sponsor's and its own way of asking.
type testEnclaveSlowRoom struct {
	fixture   *computeFixture
	broker    *EnclaveBroker
	store     *testEnclaveLifecycleStore
	clock     *sidecartest.FakeClock
	ref       EnclaveIncarnation
	bootstrap []byte
	path      string
}

// Has a room created whose token the relay holds.
func newTestEnclaveSlowRoom(t *testing.T) *testEnclaveSlowRoom {
	t.Helper()
	rooms, store, _, _, clock, launch := newTestEnclaveLifecycle(t)
	authority := &testEnclaveBrokerAuthority{permitted: true}
	broker, err := NewEnclaveBroker(rooms, authority)
	if err != nil {
		t.Fatal(err)
	}
	f := testEnclaveBrokerFixture(t, broker)
	authority.caller, authority.network = f.sidecarId, f.networkId
	ref := EnclaveIncarnation{NetworkId: f.networkId, EnclaveId: launch.Spec.EnclaveId, Incarnation: 1}
	launch.Spec = testEnclaveLaunchSpec(t, ref, f.sidecarId, launch.Role, rooms.settings.Enclave.Formats)
	launch.NetworkId, launch.SidecarId = f.networkId, f.sidecarId
	testPrepareEnclaveApproval(t, launch)
	if _, err := rooms.Create(t.Context(), launch); err != nil {
		t.Fatal(err)
	}
	if !broker.relay.begin(clock, ref, []byte(testEnclaveSlowRoomToken), launch.Spec.Bootstrap) {
		t.Fatal("the relay took no room")
	}
	return &testEnclaveSlowRoom{fixture: f, broker: broker, store: store, clock: clock, ref: ref, bootstrap: launch.Spec.Bootstrap,
		path: "/v1/enclaves/" + sidecar.EvsKeyId(ref.EnclaveId)}
}

// The token the room polls with.
const testEnclaveSlowRoomToken = "synthetic-vm-token"

// Makes a request the broker holds, back once it holds it.
func (self *testEnclaveSlowRoom) held(t *testing.T, serve func() *httptest.ResponseRecorder) <-chan *httptest.ResponseRecorder {
	t.Helper()
	timers, answered := len(self.clock.PendingTimers()), make(chan *httptest.ResponseRecorder, 1)
	go func() { answered <- serve() }()
	if err := self.clock.AwaitTimers(t.Context(), timers+1); err != nil {
		t.Fatal(err)
	}
	return answered
}

// The sponsor's ask for the room's evidence of nonce.
func (self *testEnclaveSlowRoom) ask(nonce []byte) *httptest.ResponseRecorder {
	return self.fixture.serve(http.MethodGet, self.path+"/evidence?nonce="+hex.EncodeToString(nonce), self.fixture.token(), "", nil)
}

// The room's own post, and what the broker had for it.
func (self *testEnclaveSlowRoom) post(t *testing.T, post *protocol.EnclaveVmEvidencePost) *httptest.ResponseRecorder {
	t.Helper()
	return self.fixture.serve(http.MethodPost, self.path+"/evidence", testEnclaveSlowRoomToken, testEnclaveRouteBytes(t, post), nil)
}

// What a poll of the room's carried.
func (self *testEnclaveSlowRoom) polled(t *testing.T, response *httptest.ResponseRecorder) *protocol.EnclaveVmEvidencePoll {
	t.Helper()
	poll := &protocol.EnclaveVmEvidencePoll{}
	if response.Code != http.StatusOK || proto.Unmarshal(response.Body.Bytes(), poll) != nil {
		t.Fatalf("the room's poll answered %d (%s)", response.Code, computeRefusalCodeOf(response))
	}
	return poll
}

// A room that boots for longer than one answer may take is asked for the same nonce again: each ask ends empty before the
// broker's server or a load balancer cuts it, the answer goes to the ask that waits for it, once, and the room's own poll
// for its bundle ends empty the same way and is made again (ATTACH-16).
func TestEnclaveRelayAsksAgainWhileTheRoomBoots(t *testing.T) {
	room := newTestEnclaveSlowRoom(t)
	hold := room.broker.rooms.settings.Enclave.EvidencePollTimeout
	nonce := bytes.Repeat([]byte{0x5c}, room.broker.rooms.settings.Enclave.Formats.NonceByteCount)
	for range 3 {
		asked := room.held(t, func() *httptest.ResponseRecorder { return room.ask(nonce) })
		room.clock.Advance(hold)
		if response := <-asked; response.Code != http.StatusOK || response.Header().Get("Content-Type") != computeContentTypeProtobuf || response.Body.Len() != 0 {
			t.Fatalf("an ask before the room booted answered %d, %d bytes", response.Code, response.Body.Len())
		}
	}
	requireComputeRefusal(t, room.ask(bytes.Repeat([]byte{0x5d}, len(nonce))), http.StatusForbidden, ComputeRefusalScope)

	if poll := room.polled(t, room.post(t, &protocol.EnclaveVmEvidencePost{})); !bytes.Equal(poll.GetBootstrap(), room.bootstrap) {
		t.Fatal("the room's first poll carried no bootstrap")
	}
	if poll := room.polled(t, room.post(t, &protocol.EnclaveVmEvidencePost{})); !bytes.Equal(poll.GetNonce(), nonce) {
		t.Fatal("the room's second poll carried another nonce")
	}
	asked := room.held(t, func() *httptest.ResponseRecorder { return room.ask(nonce) })
	answer := []byte("synthetic opaque evidence")
	bundle := room.held(t, func() *httptest.ResponseRecorder {
		return room.post(t, &protocol.EnclaveVmEvidencePost{Nonce: nonce, Answer: answer})
	})
	if response := <-asked; response.Code != http.StatusOK || !bytes.Equal(response.Body.Bytes(), answer) {
		t.Fatalf("the ask that waited answered %d, %q", response.Code, response.Body.Bytes())
	}
	requireComputeRefusal(t, room.ask(nonce), http.StatusForbidden, ComputeRefusalScope)

	room.clock.Advance(hold)
	if response := <-bundle; response.Code != http.StatusNoContent {
		t.Fatalf("the room's poll for its bundle answered %d", response.Code)
	}
	bundle = room.held(t, func() *httptest.ResponseRecorder { return room.post(t, &protocol.EnclaveVmEvidencePost{}) })
	sealed := []byte("synthetic opaque bundle")
	if put := room.fixture.serve(http.MethodPost, room.path+"/provision", room.fixture.token(), testEnclaveRouteBytes(t, &protocol.EnclaveProvisionRequest{
		Incarnation: room.ref.Incarnation, BootstrapSha256: room.store.record.BootstrapSha256[:], SealedBundle: sealed,
	}), nil); put.Code != http.StatusOK {
		t.Fatalf("the bundle was answered %d (%s)", put.Code, computeRefusalCodeOf(put))
	}
	if poll := room.polled(t, <-bundle); !bytes.Equal(poll.GetSealedBundle(), sealed) {
		t.Fatal("the room's next poll carried no bundle")
	}
}

// However often its sponsor asks, a room has AttestingTimeout from the first ask to answer, and then it failed.
func TestEnclaveRelayEndsARoomThatNeverAnswers(t *testing.T) {
	room := newTestEnclaveSlowRoom(t)
	settings := room.broker.rooms.settings.Enclave
	settings.AttestingTimeout = 2*settings.EvidencePollTimeout + 10*time.Second
	nonce := bytes.Repeat([]byte{0x5c}, settings.Formats.NonceByteCount)
	for range 2 {
		asked := room.held(t, func() *httptest.ResponseRecorder { return room.ask(nonce) })
		room.clock.Advance(settings.EvidencePollTimeout)
		if response := <-asked; response.Code != http.StatusOK || response.Body.Len() != 0 {
			t.Fatalf("an ask within the room's time answered %d, %d bytes", response.Code, response.Body.Len())
		}
	}
	asked := room.held(t, func() *httptest.ResponseRecorder { return room.ask(nonce) })
	room.clock.Advance(10 * time.Second)
	requireComputeRefusal(t, <-asked, http.StatusServiceUnavailable, ComputeRefusalUnavailable)
	if room.store.record.State != enclaveFailed {
		t.Errorf("the room that never answered is %v", room.store.record.State)
	}
}
