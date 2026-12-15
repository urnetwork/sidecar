//go:build !ios_extension && !sidecar_http && !js

// The guest's ENCLAVE_SETTINGS (STORAGE-814's T71, QD-1543) on a synthetic cloud B and a P the test draws: the handler
// alone for each refusal, and once over two verified peer dispatchers for the maker's call as it travels.

package sidecar

import (
	"bytes"
	"context"
	"crypto/hpke"
	cryptorand "crypto/rand"
	"crypto/sha256"
	"errors"
	"sync"
	"testing"

	"google.golang.org/protobuf/encoding/protowire"
	"google.golang.org/protobuf/proto"

	"github.com/urnetwork/sidecar/protocol"
)

// A cloud incarnation: B of gcp made by a maker device, P's seed and public key, and the sidecar it enrolled as.
type testEnclaveGuestCloud struct {
	bootstrap             []byte
	binding               *EnclaveBundleBinding
	seed                  []byte
	provisioningPublicKey []byte
	sidecarId             Id
}

func newTestEnclaveGuestCloud(t *testing.T, makerId Id, sidecarId Id) *testEnclaveGuestCloud {
	t.Helper()
	args := testEnclaveBootstrapVectorFields()[0].args(t)
	args.SidecarId, args.BrokerUrl, args.Cloud = makerId, "", EnclaveProviderGcp
	formats := DefaultEnclaveFormatSettings()
	bootstrap, err := NewEnclaveBootstrap(args, formats)
	if err != nil {
		t.Fatal(err)
	}
	parsed, err := ParseEnclaveBootstrap(bootstrap, formats)
	if err != nil {
		t.Fatal(err)
	}
	binding, err := NewEnclaveBundleBinding(parsed, bootstrap)
	if err != nil {
		t.Fatal(err)
	}
	seed := make([]byte, 32)
	cryptorand.Read(seed)
	provisioningKey, err := hpke.MLKEM768X25519().NewPrivateKey(seed)
	if err != nil {
		t.Fatal(err)
	}
	return &testEnclaveGuestCloud{
		bootstrap: bootstrap, binding: binding, seed: seed, provisioningPublicKey: provisioningKey.PublicKey().Bytes(),
		sidecarId: sidecarId,
	}
}

// A settings bundle for the incarnation sealed to publicKey, P's where nil, edited first where edit is set.
func (self *testEnclaveGuestCloud) seal(t *testing.T, publicKey []byte, edit func(bundle *protocol.EnclaveProvisionBundle)) []byte {
	t.Helper()
	if publicKey == nil {
		publicKey = self.provisioningPublicKey
	}
	bundle := &protocol.EnclaveProvisionBundle{
		GenesisSha256: bytes.Repeat([]byte{0x5a}, sha256.Size), SidecarId: self.sidecarId.Bytes(),
		EnclaveSettings: []byte(`{"version":1}`),
	}
	if edit != nil {
		edit(bundle)
	}
	sealed, err := SealEnclaveProvisionBundle(publicKey, bundle, self.binding, DefaultEnclaveFormatSettings())
	if err != nil {
		t.Fatal(err)
	}
	return sealed
}

// The incarnation's server over its own copy of P's seed.
func (self *testEnclaveGuestCloud) server(t *testing.T, take func(ctx context.Context, bundle *protocol.EnclaveProvisionBundle) error) *EnclaveSettingsServer {
	t.Helper()
	open, err := NewEnclaveSettingsOpener(bytes.Clone(self.seed), self.bootstrap, nil)
	if err != nil {
		t.Fatal(err)
	}
	server, err := NewEnclaveSettingsServer(&EnclaveSettingsServerArgs{
		Bootstrap: self.bootstrap, SidecarId: self.sidecarId, Open: open, Take: take,
	})
	if err != nil {
		t.Fatal(err)
	}
	return server
}

// An ENCLAVE_SETTINGS body carrying sealed.
func testEnclaveSettingsRequest(t *testing.T, sealed []byte) []byte {
	t.Helper()
	body, err := proto.Marshal(&protocol.EnclaveSettingsRequest{SealedBundle: sealed})
	if err != nil {
		t.Fatal(err)
	}
	return body
}

// The takes a server's daemon saw, failing the first fail of them.
type testEnclaveSettingsTakes struct {
	stateLock sync.Mutex
	fail      int
	bundles   []*protocol.EnclaveProvisionBundle
}

// See EnclaveSettingsServerArgs.Take.
func (self *testEnclaveSettingsTakes) take(ctx context.Context, bundle *protocol.EnclaveProvisionBundle) error {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.bundles = append(self.bundles, proto.Clone(bundle).(*protocol.EnclaveProvisionBundle))
	if len(self.bundles) <= self.fail {
		return errTestEnclaveSettingsNotReady
	}
	return nil
}

// The bundles taken so far.
func (self *testEnclaveSettingsTakes) seen() []*protocol.EnclaveProvisionBundle {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	return append([]*protocol.EnclaveProvisionBundle{}, self.bundles...)
}

var errTestEnclaveSettingsNotReady = errors.New("the daemon is not ready")

// The code a refusal answered.
func testEnclaveSettingsCode(t *testing.T, name string, err error, want protocol.ErrorCode) {
	t.Helper()
	var refusal *SubprotocolError
	if !errors.As(err, &refusal) || refusal.Code != want {
		t.Errorf("%s: %v, want %s", name, err, want)
	}
}

// Only the device B names as its maker, admitted, is heard, with one sealed bundle in its form. A bundle that does not
// open, sealed to another key or carrying an auth key, leaves P for the right one. The daemon takes the one bundle until
// it succeeds once; the same bytes then answer the same, and any other bytes are refused, P gone.
func TestEnclaveGuestCloudSettingsTakenOnce(t *testing.T) {
	makerId := testConfigId("cloud guest maker")
	guest := newTestEnclaveGuestCloud(t, makerId, testConfigId("cloud guest incarnation"))
	takes := &testEnclaveSettingsTakes{fail: 1}
	server := guest.server(t, takes.take)
	maker := &SubprotocolPeerIdentity{SidecarId: makerId, Admission: &AclSidecar{}}
	send := func(peer *SubprotocolPeerIdentity, body []byte) ([]byte, error) {
		return server.handle(context.Background(), &SubprotocolRequest{
			Peer: peer, MessageType: protocol.MessageType_ENCLAVE_SETTINGS, Body: body,
		})
	}
	sealed := guest.seal(t, nil, nil)

	// who asks
	for _, peer := range []struct {
		name string
		peer *SubprotocolPeerIdentity
	}{
		{name: "no peer"},
		{name: "the maker unadmitted", peer: &SubprotocolPeerIdentity{SidecarId: makerId}},
		{name: "another admitted device", peer: &SubprotocolPeerIdentity{SidecarId: testConfigId("cloud guest other"), Admission: &AclSidecar{}}},
	} {
		_, err := send(peer.peer, testEnclaveSettingsRequest(t, sealed))
		testEnclaveSettingsCode(t, peer.name, err, protocol.ErrorCode_ERR_PERMISSION_DENIED)
	}
	// bodies out of form
	unknown := protowire.AppendVarint(protowire.AppendTag(testEnclaveSettingsRequest(t, sealed), 9, protowire.VarintType), 1)
	for _, body := range []struct {
		name string
		body []byte
	}{
		{name: "no sealed bundle", body: testEnclaveSettingsRequest(t, nil)},
		{name: "an unknown field", body: unknown},
		{name: "past the bound", body: testEnclaveSettingsRequest(t, make([]byte, DefaultEnclaveFormatSettings().BundleMaxByteCount+1))},
		{name: "not a message", body: []byte{0xff}},
	} {
		_, err := send(maker, body.body)
		testEnclaveSettingsCode(t, body.name, err, protocol.ErrorCode_ERR_INVALID_ARGUMENT)
	}
	// bundles that do not open, P kept
	otherKey, err := hpke.MLKEM768X25519().GenerateKey()
	if err != nil {
		t.Fatal(err)
	}
	_, err = send(maker, testEnclaveSettingsRequest(t, guest.seal(t, otherKey.PublicKey().Bytes(), nil)))
	testEnclaveSettingsCode(t, "another key's", err, protocol.ErrorCode_ERR_INVALID_ARGUMENT)
	_, err = send(maker, testEnclaveSettingsRequest(t, guest.seal(t, nil, func(bundle *protocol.EnclaveProvisionBundle) {
		bundle.AuthKey = "an auth key the overlay never carries"
	})))
	testEnclaveSettingsCode(t, "an auth key", err, protocol.ErrorCode_ERR_INVALID_ARGUMENT)
	if seen := takes.seen(); len(seen) != 0 || server.Taken() {
		t.Fatalf("%d takes before a bundle opened", len(seen))
	}

	// the daemon not ready at first, then the same bytes taken
	if _, err := send(maker, testEnclaveSettingsRequest(t, sealed)); !errors.Is(err, errTestEnclaveSettingsNotReady) || server.Taken() {
		t.Fatalf("a failed take: %v", err)
	}
	answer, err := send(maker, testEnclaveSettingsRequest(t, sealed))
	if err != nil {
		t.Fatal(err)
	}
	result := &protocol.EnclaveSettingsResult{}
	if err := proto.Unmarshal(answer, result); err != nil {
		t.Fatal(err)
	}
	sealedSha256 := sha256.Sum256(sealed)
	if !bytes.Equal(result.GetSealedBundleSha256(), sealedSha256[:]) || !server.Taken() {
		t.Fatalf("the answer %v", result)
	}
	seen := takes.seen()
	if len(seen) != 2 || !proto.Equal(seen[0], seen[1]) || seen[1].GetAuthKey() != "" ||
		string(seen[1].GetEnclaveSettings()) != `{"version":1}` || !bytes.Equal(seen[1].GetSidecarId(), guest.sidecarId.Bytes()) {
		t.Fatalf("the takes %v", seen)
	}
	// the same bytes again: the same answer, nothing taken anew
	again, err := send(maker, testEnclaveSettingsRequest(t, sealed))
	if err != nil || !bytes.Equal(again, answer) || len(takes.seen()) != 2 {
		t.Fatalf("a retry: %v", err)
	}
	// another bundle, even one sealed to P
	_, err = send(maker, testEnclaveSettingsRequest(t, guest.seal(t, nil, nil)))
	testEnclaveSettingsCode(t, "a second bundle", err, protocol.ErrorCode_ERR_FAILED_PRECONDITION)

	server.Close()
	_, err = send(maker, testEnclaveSettingsRequest(t, sealed))
	testEnclaveSettingsCode(t, "closed", err, protocol.ErrorCode_ERR_UNAVAILABLE)
}

// A bundle that opens but names another sidecar is refused, and since opening it erased P, no bundle opens after it:
// the incarnation takes no settings and the device deletes it. A B of a broker serves no ENCLAVE_SETTINGS at all.
func TestEnclaveGuestCloudSettingsNameItsSidecar(t *testing.T) {
	makerId := testConfigId("cloud guest maker")
	guest := newTestEnclaveGuestCloud(t, makerId, testConfigId("cloud guest incarnation"))
	takes := &testEnclaveSettingsTakes{}
	server := guest.server(t, takes.take)
	maker := &SubprotocolPeerIdentity{SidecarId: makerId, Admission: &AclSidecar{}}
	send := func(sealed []byte) error {
		_, err := server.handle(context.Background(), &SubprotocolRequest{
			Peer: maker, MessageType: protocol.MessageType_ENCLAVE_SETTINGS, Body: testEnclaveSettingsRequest(t, sealed),
		})
		return err
	}
	testEnclaveSettingsCode(t, "another sidecar", send(guest.seal(t, nil, func(bundle *protocol.EnclaveProvisionBundle) {
		bundle.SidecarId = testConfigId("cloud guest someone else").Bytes()
	})), protocol.ErrorCode_ERR_INVALID_ARGUMENT)
	testEnclaveSettingsCode(t, "after P is gone", send(guest.seal(t, nil, nil)), protocol.ErrorCode_ERR_INVALID_ARGUMENT)
	if seen := takes.seen(); len(seen) != 0 || server.Taken() {
		t.Fatalf("%d takes", len(seen))
	}

	broker, _ := testEnclaveBootstrap(t)
	open, err := NewEnclaveSettingsOpener(bytes.Clone(guest.seed), guest.bootstrap, nil)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := NewEnclaveSettingsServer(&EnclaveSettingsServerArgs{
		Bootstrap: broker, SidecarId: guest.sidecarId, Open: open, Take: takes.take,
	}); !errors.Is(err, ErrEnclaveSettingsServerInvalid) {
		t.Fatalf("a broker's B: %v", err)
	}
}

// The maker's ENCLAVE_SETTINGS as it travels: a call from one verified peer dispatcher to the incarnation's, answered
// with SHA-256 of the bytes sent, the bundle taken once, a retry answered the same; the maker, which serves no
// ENCLAVE_SETTINGS, answers the incarnation's call with an error.
func TestEnclaveGuestCloudSettingsOverTheOverlay(t *testing.T) {
	pair, _, makerIdentity, incarnationIdentity := newTestAdmissionPair(t)
	maker := pair.add(makerIdentity, nil)
	incarnation := pair.add(incarnationIdentity, nil)
	guest := newTestEnclaveGuestCloud(t, makerIdentity.sidecarId, incarnationIdentity.sidecarId)
	takes := &testEnclaveSettingsTakes{}
	server := guest.server(t, takes.take)
	defer server.Close()
	if err := server.Attach(&SidecarEnv{Ctx: t.Context(), Subprotocol: incarnation.subprotocol}); err != nil {
		t.Fatal(err)
	}
	sealed := guest.seal(t, nil, nil)
	for range 2 {
		answer, err := maker.subprotocol.Call(t.Context(), Id(incarnation.clientId), protocol.MessageType_ENCLAVE_SETTINGS,
			testEnclaveSettingsRequest(t, sealed), nil)
		if err != nil {
			t.Fatal(err)
		}
		result := &protocol.EnclaveSettingsResult{}
		if err := proto.Unmarshal(answer, result); err != nil {
			t.Fatal(err)
		}
		sealedSha256 := sha256.Sum256(sealed)
		if !bytes.Equal(result.GetSealedBundleSha256(), sealedSha256[:]) {
			t.Fatalf("the answer %v", result)
		}
	}
	if seen := takes.seen(); len(seen) != 1 || !server.Taken() {
		t.Fatalf("%d takes", len(seen))
	}
	// the incarnation's own dispatcher calling the maker: no ENCLAVE_SETTINGS handler there
	_, err := incarnation.subprotocol.Call(t.Context(), Id(maker.clientId), protocol.MessageType_ENCLAVE_SETTINGS,
		testEnclaveSettingsRequest(t, sealed), nil)
	if err == nil {
		t.Fatal("the maker answered ENCLAVE_SETTINGS")
	}
}
