//go:build !ios_extension && !sidecar_http

package sidecar

import (
	"bytes"
	"context"
	"errors"
	"io"
	"net/http"
	"testing"

	"google.golang.org/protobuf/proto"

	"github.com/urnetwork/sidecar/protocol"
	"github.com/urnetwork/sidecar/protocol/bridge"
)

// Only the explicitly selected as-offered room path accepts a key-only
// response. The general verifier and post-join identity stay separate.
func TestEnclaveRoomBootIdentity(t *testing.T) {
	keys, _ := testEnclaveKeys(t)
	full := bridge.TestSigningKey("enclave-room-test-public").PublicKey()
	hash := bridge.SigningKeyHash(full)
	keys.IdentityPublicKey = hash[:]
	expected := &protocol.EnclaveEvidenceAnswer{Keys: keys, IdentityPublicKey: full}
	nonce := bytes.Repeat([]byte{0x55}, 32)
	for _, change := range []string{"", "missing", "substitution", "malformed", "quote", "mixed", "extra", "duplicate", "hash"} {
		answer := proto.Clone(expected).(*protocol.EnclaveEvidenceAnswer)
		switch change {
		case "missing":
			answer.IdentityPublicKey = nil
		case "substitution":
			answer.IdentityPublicKey[1] ^= 1
		case "malformed":
			answer.IdentityPublicKey = answer.IdentityPublicKey[1:]
		case "quote":
			answer.Evidence = []byte{1}
		case "mixed":
			answer.CertificateTable = []byte{2}
		case "hash":
			answer.Keys.IdentityPublicKey[0] ^= 1
		}
		body, err := proto.MarshalOptions{Deterministic: true}.Marshal(answer)
		if err != nil {
			t.Fatal(err)
		}
		switch change {
		case "extra":
			body = append(body, 0x40, 0x01)
		case "duplicate":
			body = append(body, body...)
		}
		client := newTestEnclaveClient(t, testEnclaveClientBrokerUrl, &testComputeCredentials{tokens: []string{"synthetic-room-token"}}, func(r *http.Request) (*http.Response, error) {
			return testEnclaveClientReply(http.StatusOK, computeServiceProtobufContentType, body), nil
		})
		result, err := client.roomKeys(t.Context(), testEnclaveClientId, nonce)
		if change != "" {
			if result != nil || !errors.Is(err, ErrEnclaveEvidenceInvalid) {
				t.Fatalf("accepted %s boot response: %v", change, err)
			}
			continue
		}
		if err != nil || !proto.Equal(result, expected) {
			t.Fatalf("room public identity refused: %v", err)
		}
		if CheckEnclaveEvidenceAnswer(result, client.formats) == nil || enclaveRoomAnswer(result, false) {
			t.Fatal("boot answer accepted for an attested or peer exchange")
		}
		result.IdentityPublicKey = nil
		if !enclaveRoomAnswer(result, false) {
			t.Fatal("key-only health refused")
		}
	}
}

// Ensure the complete device request reaches the exact route, with
// one opaque bundle or a role-specific health report, never both.
func TestEnclaveProvisionDeviceRoutes(t *testing.T) {
	view := testEnclaveClientView()
	view.EnclaveId = testEnclaveClientId.Bytes()
	view.Incarnation = 2
	view.BootstrapSha256 = bytes.Repeat([]byte{0x43}, 32)
	sealed := []byte("synthetic ciphertext")
	count := 0
	client := newTestEnclaveClient(t, testEnclaveClientBrokerUrl, &testComputeCredentials{tokens: []string{"synthetic-room-token"}}, func(r *http.Request) (*http.Response, error) {
		count++
		path := "/v1/enclaves/" + EvsKeyId(testEnclaveClientId)
		if r.Header.Get("Authorization") != "Bearer synthetic-room-token" || r.Header.Get("DPoP") == "" {
			t.Fatal("missing authenticated device transport")
		}
		switch count {
		case 1, 2:
			raw, err := io.ReadAll(r.Body)
			var request protocol.EnclaveProvisionRequest
			if err != nil || !enclaveReadCanonical(raw, &request) || r.Method != http.MethodPost || r.URL.RequestURI() != path+"/provision" ||
				request.Incarnation != view.Incarnation || !bytes.Equal(request.BootstrapSha256, view.BootstrapSha256) {
				t.Fatal("changed provision binding")
			}
			if count == 1 && (!bytes.Equal(request.SealedBundle, sealed) || request.Ready != nil) || count == 2 && (len(request.SealedBundle) != 0 || !request.Ready.GetSearchUp() || !request.Ready.GetMailReceiverUp()) {
				t.Fatal("missing or combined step")
			}
		case 3:
			if r.Method != http.MethodPost || r.URL.RequestURI() != path+"/stop?incarnation=2" || r.Body != nil {
				t.Fatal("stop leaked additional information")
			}
		case 4:
			if r.Method != http.MethodDelete || r.URL.RequestURI() != path+"?incarnation=2" || r.Body != nil {
				t.Fatal("remove leaked additional information")
			}
		case 5:
			if r.Method != http.MethodGet || r.URL.RequestURI() != path || r.Header.Get("Idempotency-Key") != enclaveWireKey(view.BootstrapSha256) {
				t.Fatal("effect lookup changed key")
			}
		default:
			t.Fatal("unexpected mutation or retry")
		}
		body, err := proto.MarshalOptions{Deterministic: true}.Marshal(view)
		if err != nil {
			t.Fatal(err)
		}
		return testEnclaveClientReply(http.StatusOK, computeServiceProtobufContentType, body), nil
	})
	post := &protocol.EnclaveProvisionRequest{Incarnation: 2, BootstrapSha256: view.BootstrapSha256, SealedBundle: sealed}
	if _, err := client.provision(t.Context(), testEnclaveClientId, post); err != nil {
		t.Fatal(err)
	}
	post.Ready = &protocol.EnclaveReadyReport{Role: protocol.EnclaveRole_ENCLAVE_ROLE_INDEXER, MailReceiverUp: true, SearchUp: true}
	if _, err := client.provision(t.Context(), testEnclaveClientId, post); !errors.Is(err, ErrComputeServiceRequest) {
		t.Fatal("combined request reached wire")
	}
	post.SealedBundle = nil
	if _, err := client.provision(t.Context(), testEnclaveClientId, post); err != nil {
		t.Fatal(err)
	}
	for _, remove := range []bool{false, true} {
		if _, err := client.endRoom(t.Context(), testEnclaveClientId, 2, remove); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := client.effectView(t.Context(), testEnclaveClientId, view.BootstrapSha256); err != nil {
		t.Fatal(err)
	}
	if count != 5 {
		t.Fatal("missing route")
	}
}

// New attempts require a different B. A tool cannot present a personal
// effect or bypass the approval context.
func TestEnclaveStartAuthorities(t *testing.T) {
	b := []byte("synthetic bootstrap")
	key, err := EnclaveStartEffectKey(EnclaveStartPerson, b)
	if err != nil {
		t.Fatal(err)
	}
	for _, mode := range []uint32{EnclaveStartApproved, EnclaveStartKeeper, EnclaveStartPerson, 3} {
		changed := bytes.Clone(b)
		if mode == EnclaveStartPerson {
			changed[0] ^= 1
		}
		other, err := EnclaveStartEffectKey(mode, changed)
		if other == key || (err == nil) != (mode == EnclaveStartKeeper || mode == EnclaveStartPerson) {
			t.Fatalf("accepted interchangeable mode %d", mode)
		}
	}
	var p EnclaveProvisioner
	if _, err := p.Run(context.Background(), EnclaveLaunchReview{}, nil, key[:]); !errors.Is(err, ErrSidecarEffectNotDone) {
		t.Fatal("grantless provisioning")
	}
}

// A synthetic native startup has no approved host until one is supplied.
// A rejected installer cannot leave a partially registered action.
func TestEnclaveProvisionHostRequiresCurrentBindings(t *testing.T) {
	client := newEnclaveClient(&enclaveClientArgs{})
	if client.provisionHost(nil) != nil || client.launch != nil {
		t.Fatal("unconfigured client exposed a launcher")
	}
	calls := 0
	client.settings.Provision = func(*Sidecar) (EnclaveProvisionSource, *EnclaveLifecycle, error) {
		calls++
		return nil, nil, ErrEnclaveShapeUnoffered
	}
	if err := client.provisionHost(nil); !errors.Is(err, ErrEnclaveShapeUnoffered) || client.launch != nil || client.unregister != nil {
		t.Fatal("rejected provisioner was installed")
	}
	client.close()
	if err := client.provisionHost(nil); !errors.Is(err, ErrEnclaveNoProvider) || calls != 1 {
		t.Fatal("closed client retried provisioning")
	}
}

// An ordinary evidence server may never silently become an as-offered
// room. Only a selected guest quoter may return key-only health.
func TestEnclaveRoomHealthUsesAuthenticatedPeer(t *testing.T) {
	pair, _, source, target := newTestAdmissionPair(t)
	caller := pair.add(source, nil)
	enclave := pair.add(target, nil)
	bootstrap, _ := testEnclaveBootstrap(t)
	keys, _ := testEnclaveKeys(t)
	server, err := NewEnclaveEvidenceServer(&EnclaveEvidenceServerArgs{Bootstrap: bootstrap, room: true,
		Authorize: func(id Id) bool { return id == source.sidecarId },
		Quote: func(context.Context, []byte) (*protocol.EnclaveEvidenceAnswer, error) {
			return &protocol.EnclaveEvidenceAnswer{Keys: keys}, nil
		},
		Readiness: func() EnclaveReadiness {
			return EnclaveReadiness{HarnessServing: true, CardsTakenOver: true, MailReceiverUp: true, SearchUp: true}
		}})
	if err != nil {
		t.Fatal(err)
	}
	defer server.Close()
	if err := server.Attach(&SidecarEnv{Ctx: t.Context(), Subprotocol: enclave.subprotocol}); err != nil {
		t.Fatal(err)
	}
	body, err := proto.Marshal(&protocol.EnclaveEvidenceRequest{Nonce: bytes.Repeat([]byte{1}, DefaultEnclaveFormatSettings().NonceByteCount)})
	if err != nil {
		t.Fatal(err)
	}
	answer, err := caller.subprotocol.Call(t.Context(), Id(enclave.clientId), protocol.MessageType_EVIDENCE, body, nil)
	if err != nil {
		t.Fatal(err)
	}
	result := &protocol.EnclaveEvidenceResult{}
	if !enclaveReadCanonical(answer, result) || !bytes.Equal(result.Bootstrap, bootstrap) || !proto.Equal(result.Answer.GetKeys(), keys) ||
		!enclaveRoomAnswer(result.Answer, false) || !result.HarnessServing || !result.CardsTakenOver || result.MailReceiverUp || result.SearchUp {
		t.Fatal("cross-role or unverifiable key-only response")
	}
	if _, err := CheckEnclaveEvidenceResult(result, DefaultEnclaveFormatSettings()); err == nil {
		t.Fatal("as-offered health passed as a TEE result")
	}
}
