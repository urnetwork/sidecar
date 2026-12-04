//go:build !ios_extension && !sidecar_http && !js

package sidecar

import (
	"bytes"
	"context"
	"crypto/sha256"
	"errors"
	"sync/atomic"
	"testing"

	"google.golang.org/protobuf/proto"

	"github.com/urnetwork/sidecar/protocol"
	"github.com/urnetwork/sidecar/protocol/bridge"
)

// TestEnclaveEvidenceRpc exercises the EVIDENCE types through two verified peer dispatchers.
func TestEnclaveEvidenceRpc(t *testing.T) {
	pair, _, callerIdentity, enclaveIdentity := newTestAdmissionPair(t)
	caller := pair.add(callerIdentity, nil)
	enclave := pair.add(enclaveIdentity, nil)
	bootstrapBytes, _ := testEnclaveBootstrap(t)
	keys, _ := testEnclaveKeys(t)
	statement := &bridge.Signed{Body: []byte("controlled setup statement")}
	quotes := atomic.Int64{}
	allowed := atomic.Bool{}
	allowed.Store(true)
	server, err := NewEnclaveEvidenceServer(&EnclaveEvidenceServerArgs{
		Bootstrap: bootstrapBytes,
		Authorize: func(peerId Id) bool { return allowed.Load() && peerId == callerIdentity.sidecarId },
		Quote: func(ctx context.Context, nonce []byte) (*protocol.EnclaveEvidenceAnswer, error) {
			quotes.Add(1)
			fresh := sha256.Sum256(nonce)
			return &protocol.EnclaveEvidenceAnswer{Evidence: fresh[:], Keys: keys, SetupStatement: statement}, nil
		},
		Readiness: func() EnclaveReadiness {
			return EnclaveReadiness{HarnessServing: true, CardsTakenOver: true, MailReceiverUp: true, SearchUp: true}
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	defer server.Close()
	if err := server.Attach(&SidecarEnv{Ctx: t.Context(), Subprotocol: enclave.subprotocol}); err != nil {
		t.Fatal(err)
	}
	call := func(nonce []byte) ([]byte, error) {
		t.Helper()
		body, err := proto.Marshal(&protocol.EnclaveEvidenceRequest{Nonce: nonce})
		if err != nil {
			t.Fatal(err)
		}
		return caller.subprotocol.Call(t.Context(), Id(enclave.clientId), protocol.MessageType_EVIDENCE, body, nil)
	}
	for _, n := range []byte{1, 2} {
		nonce := bytes.Repeat([]byte{n}, DefaultEnclaveFormatSettings().NonceByteCount)
		answer, err := call(nonce)
		if err != nil {
			t.Fatal(err)
		}
		result := &protocol.EnclaveEvidenceResult{}
		if err := proto.Unmarshal(answer, result); err != nil {
			t.Fatal(err)
		}
		quote := sha256.Sum256(nonce)
		if !bytes.Equal(result.GetBootstrap(), bootstrapBytes) || !bytes.Equal(result.GetAnswer().GetEvidence(), quote[:]) ||
			!proto.Equal(result.GetAnswer().GetSetupStatement(), statement) || !proto.Equal(result.GetAnswer().GetKeys(), keys) ||
			!result.GetHarnessServing() || !result.GetCardsTakenOver() || result.GetMailReceiverUp() || result.GetSearchUp() {
			t.Fatal("the RPC did not return the nonce's evidence with the boot, bound keys and agents' health")
		}
	}
	code := func(err error, want protocol.ErrorCode) {
		t.Helper()
		var refusal *SubprotocolError
		if !errors.As(err, &refusal) || refusal.Code != want {
			t.Fatalf("RPC error = %v, want %s", err, want)
		}
	}
	_, err = call([]byte{1})
	code(err, protocol.ErrorCode_ERR_INVALID_ARGUMENT)
	allowed.Store(false)
	_, err = call(bytes.Repeat([]byte{3}, DefaultEnclaveFormatSettings().NonceByteCount))
	code(err, protocol.ErrorCode_ERR_PERMISSION_DENIED)
	server.Close()
	_, err = call(bytes.Repeat([]byte{4}, DefaultEnclaveFormatSettings().NonceByteCount))
	code(err, protocol.ErrorCode_ERR_UNAVAILABLE)
	if count := quotes.Load(); count != 2 {
		t.Fatalf("the quote interface received %d calls, want 2", count)
	}
}
