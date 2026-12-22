package computeservice

import (
	"bytes"
	"encoding/hex"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"google.golang.org/protobuf/proto"

	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/protocol"
)

// A room's evidence, which its sponsor waits for while the room boots, and the poll a room waits on for its bundle both
// arrive after the broker's server would have cut any other answer off, at 30 s from its request (ATTACH-16).
func TestEnclaveRelayOutlivesTheServerWriteTimeout(t *testing.T) {
	rooms, store, _, _, clock, _ := newTestEnclaveLifecycle(t)
	authority := &testEnclaveBrokerAuthority{permitted: true}
	broker, err := NewEnclaveBroker(rooms, authority)
	if err != nil {
		t.Fatal(err)
	}
	f := testEnclaveBrokerFixture(t, broker)
	authority.caller, authority.network = f.sidecarId, f.networkId
	ref := EnclaveIncarnation{NetworkId: f.networkId, EnclaveId: sidecar.NewEnclaveId(), Incarnation: 1}
	role := protocol.EnclaveRole_ENCLAVE_ROLE_AGENTS
	spec := testEnclaveLaunchSpec(t, ref, f.sidecarId, role, rooms.settings.Enclave.Formats)
	store.record = &EnclaveRecord{Ref: ref, SponsorSidecarId: f.sidecarId, ShapeId: "cpu-2", Role: role, Provider: ComputeProviderIdCathedral,
		PricePerHourNanoUsd: 24_000_000, Egress: sidecar.EnclaveEgressAuto, State: enclaveAttesting, VmId: "synthetic-room",
		BootstrapSha256: sidecar.EnclaveBootstrapSha256(spec.Bootstrap)}
	store.records = map[EnclaveIncarnation]*EnclaveRecord{ref: store.record}
	store.events = map[EnclaveIncarnation][]enclaveRunWindowState{}
	const vmToken = "synthetic-vm-token"
	if !broker.relay.begin(clock, ref, []byte(vmToken), spec.Bootstrap) {
		t.Fatal("the relay took no room")
	}

	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	deadlineListener := &computeDeadlineListener{Listener: listener, conns: make(chan *computeDeadlineConn, 2)}
	server := httptest.NewUnstartedServer(f.engine.Handler())
	server.Listener = deadlineListener
	server.Config.ReadTimeout = 15 * time.Second
	server.Config.WriteTimeout = 30 * time.Second
	server.Start()
	t.Cleanup(server.Close)
	path := "/v1/enclaves/" + sidecar.EvsKeyId(ref.EnclaveId) + "/evidence"
	type held struct {
		status int
		body   []byte
		err    error
	}
	// one request on a connection of its own, whose answer is held
	ask := func(method string, query string, bearer string, body string) <-chan *held {
		answered := make(chan *held, 1)
		go func() {
			request, err := http.NewRequestWithContext(f.ctx, method, server.URL+path+query, bytes.NewReader([]byte(body)))
			if err != nil {
				answered <- &held{err: err}
				return
			}
			request.Header.Set("Authorization", "Bearer "+bearer)
			request.Close = true
			response, err := server.Client().Do(request)
			if err != nil {
				answered <- &held{err: err}
				return
			}
			defer response.Body.Close()
			read, err := io.ReadAll(response.Body)
			answered <- &held{status: response.StatusCode, body: read, err: err}
		}()
		return answered
	}
	// moves every bound the server still holds for the answer into the past
	expire := func(what string) {
		if expired := (<-deadlineListener.conns).expire(); 0 < len(expired) {
			t.Errorf("%s was left under the server's %v bounds", what, expired)
		}
	}

	poll := &protocol.EnclaveVmEvidencePoll{}
	if first := f.serve(http.MethodPost, path, vmToken, "", nil); proto.Unmarshal(first.Body.Bytes(), poll) != nil || !bytes.Equal(poll.GetBootstrap(), spec.Bootstrap) {
		t.Fatalf("the room's first poll answered %d", first.Code)
	}
	nonce := bytes.Repeat([]byte{0x5c}, rooms.settings.Enclave.Formats.NonceByteCount)
	evidence := ask(http.MethodGet, "?nonce="+hex.EncodeToString(nonce), f.token(), "")
	// the nonce reaches the room once the sponsor's request waits
	if next := f.serve(http.MethodPost, path, vmToken, "", nil); proto.Unmarshal(next.Body.Bytes(), poll) != nil || !bytes.Equal(poll.GetNonce(), nonce) {
		t.Fatalf("the room's second poll answered %d", next.Code)
	}
	expire("the sponsor's evidence")
	answer := []byte("synthetic opaque evidence")
	bundle := ask(http.MethodPost, "", vmToken, testEnclaveRouteBytes(t, &protocol.EnclaveVmEvidencePost{Nonce: nonce, Answer: answer}))
	if read := <-evidence; read.err != nil || read.status != http.StatusOK || !bytes.Equal(read.body, answer) {
		t.Fatalf("the evidence after the bound: %d, %q, %v", read.status, read.body, read.err)
	}
	// the evidence reached its sponsor by the room's next poll, which now waits
	expire("the room's poll")
	sealed := []byte("synthetic opaque bundle")
	if put := f.serve(http.MethodPost, "/v1/enclaves/"+sidecar.EvsKeyId(ref.EnclaveId)+"/provision", f.token(), testEnclaveRouteBytes(t, &protocol.EnclaveProvisionRequest{
		Incarnation: ref.Incarnation, BootstrapSha256: spec.BootstrapSha256, SealedBundle: sealed,
	}), nil); put.Code != http.StatusOK {
		t.Fatalf("the bundle was answered %d (%s)", put.Code, computeRefusalCodeOf(put))
	}
	if read := <-bundle; read.err != nil || read.status != http.StatusOK || proto.Unmarshal(read.body, poll) != nil || !bytes.Equal(poll.GetSealedBundle(), sealed) {
		t.Fatalf("the poll after the bound: %d, %v", read.status, read.err)
	}
}
