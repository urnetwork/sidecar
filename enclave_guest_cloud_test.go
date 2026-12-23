//go:build !ios_extension && !sidecar_http && !js

// The guest's ENCLAVE_SETTINGS (STORAGE-814's T71, QD-1543) on a synthetic cloud B and a P the test draws: the handler
// alone for each refusal, and once over two verified peer dispatchers for the maker's call as it travels. Then the
// cloud boot: the metadata on a test transport (QD-1840), the invite's form, and the boot whole on fakes.

package sidecar

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/hpke"
	cryptorand "crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"io"
	"net/http"
	"strings"
	"sync"
	"testing"

	"github.com/google/go-tpm/tpm2"
	"google.golang.org/protobuf/encoding/protowire"
	"google.golang.org/protobuf/proto"

	"github.com/urnetwork/sidecar/protocol"
	"github.com/urnetwork/sidecar/protocol/bridge"
	"github.com/urnetwork/sidecar/sidecartest/shieldedvtpm"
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

// A VM's metadata service on a test transport: each answer by method and url, and every request it saw.
type testEnclaveCloudMetadata struct {
	stateLock sync.Mutex
	answers   map[string]*testEnclaveCloudMetadataAnswer
	requests  []*http.Request
}

// One answer of the metadata service.
type testEnclaveCloudMetadataAnswer struct {
	status int
	header http.Header
	body   string
}

// See http.RoundTripper: an answer not scripted is a 404.
func (self *testEnclaveCloudMetadata) RoundTrip(request *http.Request) (*http.Response, error) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.requests = append(self.requests, request)
	answer, ok := self.answers[request.Method+" "+request.URL.String()]
	if !ok {
		answer = &testEnclaveCloudMetadataAnswer{status: http.StatusNotFound}
	}
	header := answer.header.Clone()
	if header == nil {
		header = http.Header{}
	}
	return &http.Response{
		StatusCode: answer.status, Header: header, Body: io.NopCloser(strings.NewReader(answer.body)),
		ContentLength: int64(len(answer.body)), Request: request,
	}, nil
}

// The requests seen, as method and url.
func (self *testEnclaveCloudMetadata) seen() []string {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	seen := []string{}
	for _, request := range self.requests {
		seen = append(seen, request.Method+" "+request.URL.String())
	}
	return seen
}

// Google Cloud's attributes holding values by name, each answered with the flavor header.
func testEnclaveCloudGcpMetadata(values map[string]string) *testEnclaveCloudMetadata {
	metadata := &testEnclaveCloudMetadata{answers: map[string]*testEnclaveCloudMetadataAnswer{}}
	for name, value := range values {
		metadata.answers[http.MethodGet+" "+enclaveCloudGcpAttributesUrl+name] = &testEnclaveCloudMetadataAnswer{
			status: http.StatusOK, header: http.Header{enclaveCloudGcpFlavorHeader: {enclaveCloudGcpFlavor}}, body: value,
		}
	}
	return metadata
}

// AWS's IMDSv2 with a session token and userData.
func testEnclaveCloudAwsMetadata(userData string) *testEnclaveCloudMetadata {
	return &testEnclaveCloudMetadata{answers: map[string]*testEnclaveCloudMetadataAnswer{
		http.MethodPut + " " + enclaveCloudImdsTokenUrl:    {status: http.StatusOK, body: "imds-token-synthetic"},
		http.MethodGet + " " + enclaveCloudImdsUserDataUrl: {status: http.StatusOK, body: userData},
	}}
}

// The three launch values as AWS's user data lines.
func testEnclaveCloudUserData(values map[string]string) string {
	return EnclaveCloudMetadataBootstrap + "=" + values[EnclaveCloudMetadataBootstrap] + "\n" +
		EnclaveCloudMetadataNonce + "=" + values[EnclaveCloudMetadataNonce] + "\n" +
		EnclaveCloudMetadataInvite + "=" + values[EnclaveCloudMetadataInvite] + "\n"
}

// An invite in cloud_invite.go's form anchored to genesis at head 7, the bundle edited first where edit is set.
func testEnclaveCloudInvite(t *testing.T, genesis []byte, edit func(bundle *protocol.AuthKeyBundle)) string {
	t.Helper()
	head := sha256.Sum256([]byte("synthetic cloud head"))
	bundle := &protocol.AuthKeyBundle{Version: authKeyBundleVersion, GenesisSha256: genesis, Head: &bridge.AuthPin{Version: 7, Chain: head[:]}}
	if edit != nil {
		edit(bundle)
	}
	encoded, err := proto.MarshalOptions{Deterministic: true}.Marshal(bundle)
	if err != nil {
		t.Fatal(err)
	}
	return testAuthKeyBearer() + authKeyBundleSeparator + base64.RawURLEncoding.EncodeToString(encoded)
}

// A cloud's B made by maker, the agents' role under the vectors' image.
func testEnclaveCloudBootstrap(t *testing.T, cloud string, makerId Id) []byte {
	t.Helper()
	args := testEnclaveBootstrapVectorFields()[0].args(t)
	args.SidecarId, args.BrokerUrl, args.Cloud = makerId, "", cloud
	bootstrap, err := NewEnclaveBootstrap(args, DefaultEnclaveFormatSettings())
	if err != nil {
		t.Fatal(err)
	}
	return bootstrap
}

// The launch values for B, a fresh nonce and an invite to genesis.
func testEnclaveCloudLaunchValues(t *testing.T, bootstrap []byte, genesis []byte) (map[string]string, []byte) {
	t.Helper()
	nonce := make([]byte, DefaultEnclaveFormatSettings().NonceByteCount)
	cryptorand.Read(nonce)
	return map[string]string{
		EnclaveCloudMetadataBootstrap: base64.RawURLEncoding.EncodeToString(bootstrap),
		EnclaveCloudMetadataNonce:     base64.RawURLEncoding.EncodeToString(nonce),
		EnclaveCloudMetadataInvite:    testEnclaveCloudInvite(t, genesis, nil),
	}, nonce
}

// Google Cloud's three attributes read with the flavor asked and answered, and nothing else of the metadata; each
// value refused out of its form, and an answer without the flavor or past its bound.
func TestEnclaveGuestCloudMetadataGcp(t *testing.T) {
	genesis := sha256.Sum256([]byte("synthetic genesis"))
	bootstrap := testEnclaveCloudBootstrap(t, EnclaveProviderGcp, testConfigId("cloud metadata maker"))
	values, nonce := testEnclaveCloudLaunchValues(t, bootstrap, genesis[:])
	read := func(metadata *testEnclaveCloudMetadata) (*EnclaveCloudLaunch, error) {
		reader := &EnclaveCloudMetadata{Cloud: EnclaveProviderGcp, Client: &http.Client{Transport: metadata}}
		return reader.ReadCloudLaunch(context.Background())
	}
	metadata := testEnclaveCloudGcpMetadata(values)
	launch, err := read(metadata)
	if err != nil {
		t.Fatal(err)
	}
	if launch.Cloud != EnclaveProviderGcp || !bytes.Equal(launch.Bootstrap, bootstrap) || !bytes.Equal(launch.Nonce, nonce) ||
		launch.Invite != values[EnclaveCloudMetadataInvite] {
		t.Errorf("the launch read: %v %x", launch.Cloud, launch.Nonce)
	}
	want := []string{
		"GET " + enclaveCloudGcpAttributesUrl + EnclaveCloudMetadataBootstrap,
		"GET " + enclaveCloudGcpAttributesUrl + EnclaveCloudMetadataNonce,
		"GET " + enclaveCloudGcpAttributesUrl + EnclaveCloudMetadataInvite,
	}
	if seen := metadata.seen(); strings.Join(seen, "\n") != strings.Join(want, "\n") {
		t.Errorf("the metadata read: %q", seen)
	}
	for _, request := range metadata.requests {
		if request.Header.Get(enclaveCloudGcpFlavorHeader) != enclaveCloudGcpFlavor {
			t.Errorf("%s asked without the flavor", request.URL)
		}
	}

	edited := func(name string, value string) map[string]string {
		copied := map[string]string{}
		for each, value := range values {
			copied[each] = value
		}
		copied[name] = value
		return copied
	}
	for _, refused := range []struct {
		name     string
		metadata *testEnclaveCloudMetadata
	}{
		{name: "no invite", metadata: testEnclaveCloudGcpMetadata(map[string]string{
			EnclaveCloudMetadataBootstrap: values[EnclaveCloudMetadataBootstrap], EnclaveCloudMetadataNonce: values[EnclaveCloudMetadataNonce],
		})},
		{name: "B padded", metadata: testEnclaveCloudGcpMetadata(edited(EnclaveCloudMetadataBootstrap, base64.URLEncoding.EncodeToString(bootstrap)))},
		{name: "B in standard base64", metadata: testEnclaveCloudGcpMetadata(edited(EnclaveCloudMetadataBootstrap, strings.ReplaceAll(strings.ReplaceAll(values[EnclaveCloudMetadataBootstrap], "-", "+"), "_", "/")+"+"))},
		{name: "a short nonce", metadata: testEnclaveCloudGcpMetadata(edited(EnclaveCloudMetadataNonce, base64.RawURLEncoding.EncodeToString(nonce[:16])))},
		{name: "a zero nonce", metadata: testEnclaveCloudGcpMetadata(edited(EnclaveCloudMetadataNonce, base64.RawURLEncoding.EncodeToString(make([]byte, len(nonce)))))},
		{name: "an invite with a space", metadata: testEnclaveCloudGcpMetadata(edited(EnclaveCloudMetadataInvite, "ur-authkey- x"))},
		{name: "an invite past its bound", metadata: testEnclaveCloudGcpMetadata(edited(EnclaveCloudMetadataInvite, strings.Repeat("a", 2*1024+1)))},
	} {
		if _, err := read(refused.metadata); !errors.Is(err, ErrEnclaveBootRefused) {
			t.Errorf("%s: %v", refused.name, err)
		}
	}
	unflavored := testEnclaveCloudGcpMetadata(values)
	unflavored.answers["GET "+enclaveCloudGcpAttributesUrl+EnclaveCloudMetadataNonce].header = nil
	if _, err := read(unflavored); !errors.Is(err, ErrEnclaveBootRefused) {
		t.Errorf("an answer naming no flavor: %v", err)
	}
	redirected := testEnclaveCloudGcpMetadata(values)
	redirected.answers["GET "+enclaveCloudGcpAttributesUrl+EnclaveCloudMetadataBootstrap] = &testEnclaveCloudMetadataAnswer{
		status: http.StatusFound, header: http.Header{"Location": {"http://elsewhere.example/"}, enclaveCloudGcpFlavorHeader: {enclaveCloudGcpFlavor}},
	}
	if _, err := read(redirected); !errors.Is(err, ErrEnclaveBootRefused) || len(redirected.seen()) != 1 {
		t.Errorf("a redirect: %v, %q", err, redirected.seen())
	}
	if _, err := (&EnclaveCloudMetadata{Cloud: "azure", Client: &http.Client{Transport: metadata}}).ReadCloudLaunch(context.Background()); !errors.Is(err, ErrEnclaveBootRefused) {
		t.Errorf("an unknown cloud: %v", err)
	}
}

// AWS's user data through an IMDSv2 session token: exactly the three lines, a key missing, repeated or unknown
// refusing the whole (QD-1840).
func TestEnclaveGuestCloudMetadataAwsUserData(t *testing.T) {
	genesis := sha256.Sum256([]byte("synthetic genesis"))
	bootstrap := testEnclaveCloudBootstrap(t, EnclaveProviderAws, testConfigId("cloud metadata maker"))
	values, nonce := testEnclaveCloudLaunchValues(t, bootstrap, genesis[:])
	read := func(metadata *testEnclaveCloudMetadata) (*EnclaveCloudLaunch, error) {
		reader := &EnclaveCloudMetadata{Cloud: EnclaveProviderAws, Client: &http.Client{Transport: metadata}}
		return reader.ReadCloudLaunch(context.Background())
	}
	metadata := testEnclaveCloudAwsMetadata(testEnclaveCloudUserData(values))
	launch, err := read(metadata)
	if err != nil {
		t.Fatal(err)
	}
	if launch.Cloud != EnclaveProviderAws || !bytes.Equal(launch.Bootstrap, bootstrap) || !bytes.Equal(launch.Nonce, nonce) ||
		launch.Invite != values[EnclaveCloudMetadataInvite] {
		t.Errorf("the launch read: %v", launch.Cloud)
	}
	if seen := metadata.seen(); len(seen) != 2 || seen[0] != "PUT "+enclaveCloudImdsTokenUrl || seen[1] != "GET "+enclaveCloudImdsUserDataUrl {
		t.Errorf("the metadata read: %q", seen)
	}
	if metadata.requests[0].Header.Get(enclaveCloudImdsTtlHeader) != "60" ||
		metadata.requests[1].Header.Get(enclaveCloudImdsTokenHeader) != "imds-token-synthetic" {
		t.Errorf("the IMDSv2 headers")
	}

	lines := testEnclaveCloudUserData(values)
	for _, refused := range []struct {
		name     string
		userData string
	}{
		{name: "no newline at the end", userData: strings.TrimSuffix(lines, "\n")},
		{name: "a key missing", userData: strings.Join(strings.SplitAfter(lines, "\n")[:2], "")},
		{name: "a key repeated", userData: lines + EnclaveCloudMetadataNonce + "=" + values[EnclaveCloudMetadataNonce] + "\n"},
		{name: "an unknown key", userData: lines + "ur-other=1\n"},
		{name: "a line without =", userData: lines + "ur-other\n"},
		{name: "an empty line", userData: lines + "\n"},
		{name: "a carriage return", userData: strings.ReplaceAll(lines, "\n", "\r\n")},
		{name: "an empty value", userData: EnclaveCloudMetadataBootstrap + "=\n" + strings.Join(strings.SplitAfter(lines, "\n")[1:], "")},
		{name: "past its bound", userData: lines + strings.Repeat("x", 8*1024)},
	} {
		if _, err := read(testEnclaveCloudAwsMetadata(refused.userData)); !errors.Is(err, ErrEnclaveBootRefused) {
			t.Errorf("%s: %v", refused.name, err)
		}
	}
	tokenless := testEnclaveCloudAwsMetadata(lines)
	tokenless.answers["PUT "+enclaveCloudImdsTokenUrl].body = ""
	if _, err := read(tokenless); !errors.Is(err, ErrEnclaveBootRefused) || len(tokenless.seen()) != 1 {
		t.Errorf("an empty session token: %v", err)
	}
}

// The invite in cloud_invite.go's form alone: a bearer, and a bundle of version, genesis, head and holder in its one
// encoding; a pre-approved key's delegation, an unknown field or another encoding of the same refused.
func TestEnclaveGuestCloudInvite(t *testing.T) {
	genesis := sha256.Sum256([]byte("synthetic genesis"))
	credential, err := parseEnclaveCloudInvite(testEnclaveCloudInvite(t, genesis[:], nil))
	if err != nil {
		t.Fatal(err)
	}
	if credential.AuthKey != testAuthKeyBearer() || !bytes.Equal(credential.Anchor.GenesisSha256, genesis[:]) ||
		credential.Anchor.HeadVersion != 7 || len(credential.Anchor.HeadChain) != sha256.Size || credential.AttestedKeys != nil {
		t.Errorf("the credential: %v", credential)
	}
	holder := testConfigId("cloud invite holder")
	if _, err := parseEnclaveCloudInvite(testEnclaveCloudInvite(t, genesis[:], func(bundle *protocol.AuthKeyBundle) {
		bundle.HolderSidecarId = holder.Bytes()
	})); err != nil {
		t.Errorf("a Community invite naming its holder: %v", err)
	}
	bundleOf := func(text string) string {
		_, bundle, _ := strings.Cut(text, authKeyBundleSeparator)
		return bundle
	}
	valid := testEnclaveCloudInvite(t, genesis[:], nil)
	encoded, err := base64.RawURLEncoding.DecodeString(bundleOf(valid))
	if err != nil {
		t.Fatal(err)
	}
	// the genesis field moved past the head: the same message in another encoding
	message := &protocol.AuthKeyBundle{}
	if err := proto.Unmarshal(encoded, message); err != nil {
		t.Fatal(err)
	}
	headBytes, err := proto.Marshal(message.GetHead())
	if err != nil {
		t.Fatal(err)
	}
	reordered := protowire.AppendVarint(protowire.AppendTag(nil, 1, protowire.VarintType), uint64(authKeyBundleVersion))
	reordered = protowire.AppendBytes(protowire.AppendTag(reordered, 3, protowire.BytesType), headBytes)
	reordered = protowire.AppendBytes(protowire.AppendTag(reordered, 2, protowire.BytesType), genesis[:])
	unknown := protowire.AppendVarint(protowire.AppendTag(bytes.Clone(encoded), 15, protowire.VarintType), 1)
	for _, refused := range []struct {
		name string
		text string
	}{
		{name: "no bundle", text: testAuthKeyBearer()},
		{name: "an empty bundle", text: testAuthKeyBearer() + authKeyBundleSeparator},
		{name: "an API key", text: "urn_synthetic" + authKeyBundleSeparator + bundleOf(valid)},
		{name: "a padded bundle", text: testAuthKeyBearer() + authKeyBundleSeparator + base64.URLEncoding.EncodeToString(encoded)},
		{name: "another encoding", text: testAuthKeyBearer() + authKeyBundleSeparator + base64.RawURLEncoding.EncodeToString(reordered)},
		{name: "an unknown field", text: testAuthKeyBearer() + authKeyBundleSeparator + base64.RawURLEncoding.EncodeToString(unknown)},
		{name: "a delegation", text: testEnclaveCloudInvite(t, genesis[:], func(bundle *protocol.AuthKeyBundle) {
			bundle.DelegationId = bytes.Repeat([]byte{0x41}, authKeyDelegationIdByteCount)
		})},
		{name: "a delegation's seed", text: testEnclaveCloudInvite(t, genesis[:], func(bundle *protocol.AuthKeyBundle) {
			bundle.DelegationSigningSeed = bytes.Repeat([]byte{0x61}, authKeySeedByteCount)
		})},
		{name: "tags", text: testEnclaveCloudInvite(t, genesis[:], func(bundle *protocol.AuthKeyBundle) {
			bundle.TagIds = [][]byte{bytes.Repeat([]byte{0xa1}, authKeyTagIdByteCount)}
		})},
		{name: "another version", text: testEnclaveCloudInvite(t, genesis[:], func(bundle *protocol.AuthKeyBundle) { bundle.Version = 2 })},
		{name: "a short genesis", text: testEnclaveCloudInvite(t, genesis[:16], nil)},
		{name: "head zero", text: testEnclaveCloudInvite(t, genesis[:], func(bundle *protocol.AuthKeyBundle) { bundle.Head.Version = 0 })},
		{name: "no head", text: testEnclaveCloudInvite(t, genesis[:], func(bundle *protocol.AuthKeyBundle) { bundle.Head = nil })},
		{name: "a short holder", text: testEnclaveCloudInvite(t, genesis[:], func(bundle *protocol.AuthKeyBundle) {
			bundle.HolderSidecarId = holder.Bytes()[:15]
		})},
	} {
		if _, err := parseEnclaveCloudInvite(refused.text); !errors.Is(err, ErrEnclaveBootRefused) {
			t.Errorf("%s: %v", refused.name, err)
		} else if strings.Contains(err.Error(), "ur-authkey-") {
			t.Errorf("%s: the error carries the bearer", refused.name)
		}
	}
}

// A cloud guest's world on fakes: the metadata, the console, the enrollment, the settings server's attach, the data
// disk and the join.
type testEnclaveGuestCloudWorld struct {
	makerId        Id
	bootstrap      []byte
	genesis        []byte
	nonce          []byte
	metadata       *testEnclaveCloudMetadata
	firewallSystem *testEnclaveFirewallSystem
	quoter         *testEnclaveGuestQuoter
	vtpm           *shieldedvtpm.Vtpm
	google         *testGceVtpm
	guest          *EnclaveGuestCloud
	served         chan *EnclaveSettingsServer

	stateLock  sync.Mutex
	console    []byte
	credential *SidecarEnrollCredential
	attested   *SidecarAttestedKeys
	mounted    *protocol.EnclaveBootstrap
	joined     *EnclaveGuestJoined
}

func newTestEnclaveGuestCloudWorld(t *testing.T, bootstrap []byte, metadataOf func(values map[string]string) *testEnclaveCloudMetadata, cloud string) *testEnclaveGuestCloudWorld {
	t.Helper()
	genesis := sha256.Sum256([]byte("synthetic genesis"))
	values, nonce := testEnclaveCloudLaunchValues(t, bootstrap, genesis[:])
	google := newTestGceVtpm(t, false)
	vtpm := google.shielded(t)
	world := &testEnclaveGuestCloudWorld{
		bootstrap: bootstrap, genesis: genesis[:], nonce: nonce, metadata: metadataOf(values),
		vtpm: vtpm, google: google,
		firewallSystem: &testEnclaveFirewallSystem{}, quoter: &testEnclaveGuestQuoter{}, served: make(chan *EnclaveSettingsServer, 1),
	}
	guest, err := NewEnclaveGuestCloud(&EnclaveGuestCloudArgs{
		Launch:       &EnclaveCloudMetadata{Cloud: cloud, Client: &http.Client{Transport: world.metadata}},
		Quoter:       world.quoter,
		GcpVtpm:      world.vtpm,
		Firewall:     NewEnclaveHostFirewall(&EnclaveHostFirewallArgs{System: world.firewallSystem}),
		TunInterface: "ur-ur",
		Console: func(framed []byte) error {
			world.stateLock.Lock()
			defer world.stateLock.Unlock()
			world.console = append(world.console, framed...)
			return nil
		},
		Enroll: func(ctx context.Context, credential *SidecarEnrollCredential) error {
			world.stateLock.Lock()
			defer world.stateLock.Unlock()
			copied := *credential
			attested := *credential.AttestedKeys
			attested.IdentitySeed = bytes.Clone(attested.IdentitySeed)
			attested.ClientKeySeed = bytes.Clone(attested.ClientKeySeed)
			attested.ReaderKeySeed = bytes.Clone(attested.ReaderKeySeed)
			world.credential, world.attested = &copied, &attested
			return nil
		},
		Serve: func(ctx context.Context, server *EnclaveSettingsServer) error {
			world.served <- server
			return nil
		},
		MountDataDisk: func(ctx context.Context, bootstrap *protocol.EnclaveBootstrap) error {
			world.stateLock.Lock()
			defer world.stateLock.Unlock()
			world.mounted = bootstrap
			return nil
		},
		Join: func(ctx context.Context, joined *EnclaveGuestJoined) error {
			world.stateLock.Lock()
			defer world.stateLock.Unlock()
			world.joined = joined
			return nil
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	world.guest = guest
	return world
}

// The answer on the console, read as the device reads it.
func (self *testEnclaveGuestCloudWorld) answer(t *testing.T, cloud string) *protocol.EnclaveEvidenceAnswer {
	t.Helper()
	self.stateLock.Lock()
	console := bytes.Clone(self.console)
	self.stateLock.Unlock()
	evidenceSettings, _ := DefaultCloudEnclaveSettings().evidenceSettings(cloud)
	encoded, complete, err := ParseCloudEnclaveEvidenceConsole(console, evidenceSettings)
	if err != nil || !complete {
		t.Fatalf("the console's evidence: %v, complete %v", err, complete)
	}
	answer := &protocol.EnclaveEvidenceAnswer{}
	if err := proto.Unmarshal(encoded, answer); err != nil {
		t.Fatal(err)
	}
	return answer
}

// The maker's settings for the incarnation, sealed to the P the console's evidence bound, edited first where edit is
// set, sent as ENCLAVE_SETTINGS.
func (self *testEnclaveGuestCloudWorld) sendSettings(t *testing.T, server *EnclaveSettingsServer, cloud string, edit func(bundle *protocol.EnclaveProvisionBundle)) ([]byte, error) {
	t.Helper()
	self.stateLock.Lock()
	sidecarId := self.attested.SidecarId
	self.stateLock.Unlock()
	parsed, err := ParseEnclaveBootstrap(self.bootstrap, DefaultEnclaveFormatSettings())
	if err != nil {
		t.Fatal(err)
	}
	binding, err := NewEnclaveBundleBinding(parsed, self.bootstrap)
	if err != nil {
		t.Fatal(err)
	}
	head := sha256.Sum256([]byte("synthetic verified head"))
	bundle := &protocol.EnclaveProvisionBundle{
		GenesisSha256: self.genesis, Head: &bridge.AuthPin{Version: 9, Chain: head[:]}, SidecarId: sidecarId.Bytes(),
		EnclaveSettings: []byte(`{"version":1}`),
	}
	if edit != nil {
		edit(bundle)
	}
	sealed, err := SealEnclaveProvisionBundle(self.answer(t, cloud).GetKeys().GetProvisioningPublicKey(), bundle, binding, DefaultEnclaveFormatSettings())
	if err != nil {
		t.Fatal(err)
	}
	makerId, err := IdFromBytes(parsed.GetSidecarId())
	if err != nil {
		t.Fatal(err)
	}
	return server.handle(context.Background(), &SubprotocolRequest{
		Peer:        &SubprotocolPeerIdentity{SidecarId: makerId, Admission: &AclSidecar{}},
		MessageType: protocol.MessageType_ENCLAVE_SETTINGS,
		Body:        testEnclaveSettingsRequest(t, sealed),
	})
}

// The cloud boot whole on fakes, on each cloud: the table in before the metadata is read; the evidence for the
// metadata's nonce on the console as the device reads it, over ur-enclave-v1's report data on the nonce, SHA-256(B) and
// H; the enrollment with the invite's bearer and anchor, under the guest's own sidecar id, with the keys the evidence
// bound; the settings taken from the maker over the server; the data disk mounted with B; the join.
func TestEnclaveGuestCloudBootsToJoin(t *testing.T) {
	for _, cloud := range []string{EnclaveProviderGcp, EnclaveProviderAws} {
		metadataOf := testEnclaveCloudGcpMetadata
		if cloud == EnclaveProviderAws {
			metadataOf = func(values map[string]string) *testEnclaveCloudMetadata {
				return testEnclaveCloudAwsMetadata(testEnclaveCloudUserData(values))
			}
		}
		bootstrap := testEnclaveCloudBootstrap(t, cloud, testConfigId("cloud guest maker"))
		world := newTestEnclaveGuestCloudWorld(t, bootstrap, metadataOf, cloud)
		booted := make(chan error, 1)
		go func() {
			booted <- world.guest.Boot(context.Background())
		}()
		var server *EnclaveSettingsServer
		select {
		case server = <-world.served:
		case err := <-booted:
			t.Fatalf("%s: the boot ended before its settings server: %v", cloud, err)
		}
		if len(world.firewallSystem.scripts) != 1 || !strings.Contains(world.firewallSystem.scripts[0], "policy drop") {
			t.Errorf("%s: the firewall's install: %d scripts", cloud, len(world.firewallSystem.scripts))
		}
		answer := world.answer(t, cloud)
		keysSha256, err := EnclavePublicKeysSha256(answer.GetKeys())
		if err != nil {
			t.Fatal(err)
		}
		bootstrapSha256 := EnclaveBootstrapSha256(bootstrap)
		want, err := AttestReportDataEnclave(world.nonce, bootstrapSha256[:], keysSha256[:], nil)
		if err != nil {
			t.Fatal(err)
		}
		if asked := world.quoter.asked(); len(asked) != 1 || asked[0] != want || !bytes.HasSuffix(answer.GetEvidence(), want[:]) {
			t.Errorf("%s: the quote's report data is not ur-enclave-v1's over the metadata's nonce, B and H", cloud)
		}
		// a later challenge leaves the vTPM alone
		laterNonce := bytes.Repeat([]byte{0x9a}, len(world.nonce))
		later, err := world.guest.Evidence(context.Background(), laterNonce)
		if err != nil {
			t.Fatal(err)
		}
		if cloud == EnclaveProviderGcp {
			if extends := world.vtpm.Extends(); len(extends) != 1 || extends[0] != (shieldedvtpm.Extend{Pcr: 15, Digest: sha256.Sum256(keysSha256[:])}) {
				t.Fatalf("Google SEV-SNP binding after two quotes: %+v", extends)
			}
			// the console's quote is what the device's own check takes; its certificate names the person's project and VM,
			// so no later answer, which any member may ask for, holds one
			world.google.requireQuote(t, answer.GetVtpmQuote(), world.nonce, keysSha256)
			if later.GetVtpmQuote() != nil {
				t.Fatal("a later challenge was answered with the vTPM's quote")
			}
			if world.vtpm.Loaded() {
				t.Fatal("the attestation key stays loaded in the vTPM")
			}
		} else if world.vtpm.CommandCount() != 0 || answer.GetVtpmQuote() != nil || later.GetVtpmQuote() != nil {
			t.Fatal("AWS touched the Shielded VM's vTPM")
		}
		world.stateLock.Lock()
		credential, attested := world.credential, world.attested
		world.stateLock.Unlock()
		if credential.AuthKey != testAuthKeyBearer() || !bytes.Equal(credential.Anchor.GenesisSha256, world.genesis) ||
			credential.Anchor.HeadVersion != 7 || credential.DeviceSpec != "ur enclave" || attested.SidecarId == (Id{}) {
			t.Errorf("%s: the enrollment's credential", cloud)
		}
		identityKeySha256 := bridge.SigningKeyHash(testIdentityPublicKey(ed25519.NewKeyFromSeed(attested.IdentitySeed)))
		client := ed25519.NewKeyFromSeed(attested.ClientKeySeed).Public().(ed25519.PublicKey)
		if !bytes.Equal(identityKeySha256[:], answer.GetKeys().GetIdentityPublicKey()) || !bytes.Equal(client, answer.GetKeys().GetClientPublicKey()) {
			t.Errorf("%s: the enrollment's keys are not the ones the evidence bound", cloud)
		}

		result, err := world.sendSettings(t, server, cloud, nil)
		if err != nil {
			t.Fatalf("%s: the settings: %v", cloud, err)
		}
		if err := <-booted; err != nil {
			t.Fatalf("%s: %v", cloud, err)
		}
		settingsResult := &protocol.EnclaveSettingsResult{}
		if err := proto.Unmarshal(result, settingsResult); err != nil || len(settingsResult.GetSealedBundleSha256()) != sha256.Size {
			t.Errorf("%s: the settings' result: %v", cloud, err)
		}
		world.stateLock.Lock()
		joined, mounted := world.joined, world.mounted
		world.stateLock.Unlock()
		if mounted == nil || !bytes.Equal(mounted.GetNetworkId(), joined.Bootstrap.GetNetworkId()) {
			t.Errorf("%s: the data disk was not mounted with B", cloud)
		}
		if joined == nil || joined.SidecarId != attested.SidecarId || !bytes.Equal(joined.BootstrapBytes, bootstrap) ||
			!bytes.Equal(joined.SshHostKey.Public().(ed25519.PublicKey), answer.GetKeys().GetSshHostPublicKey()) ||
			string(joined.EnclaveSettings) != `{"version":1}` {
			t.Fatalf("%s: the join: %+v", cloud, joined)
		}
		// EVIDENCE after the join on the same keys, the metadata's nonce never again
		again := bytes.Repeat([]byte{0x6b}, DefaultEnclaveFormatSettings().NonceByteCount)
		if evidence, err := world.guest.Evidence(context.Background(), again); err != nil || !proto.Equal(evidence.GetKeys(), answer.GetKeys()) {
			t.Errorf("%s: EVIDENCE after the join: %v", cloud, err)
		}
		if _, err := world.guest.Evidence(context.Background(), world.nonce); !errors.Is(err, ErrEnclaveGuestNonce) {
			t.Errorf("%s: the metadata's nonce answered again: %v", cloud, err)
		}
		if err := world.guest.Boot(context.Background()); !errors.Is(err, ErrEnclaveBootFailed) {
			t.Errorf("%s: a second boot: %v", cloud, err)
		}
	}
}

// What the cloud boot refuses before it enrolls: a broker's B, another cloud's B, an invite that is a pre-approved key;
// and after: settings anchored to another network, which it never takes, so it ends without joining.
func TestEnclaveGuestCloudRefusesOtherLaunch(t *testing.T) {
	makerId := testConfigId("cloud guest maker")
	brokerBootstrap, _ := testEnclaveGuestBootstrap(t)
	for _, refused := range []struct {
		name      string
		bootstrap []byte
		invite    func(t *testing.T, genesis []byte) string
	}{
		{name: "a broker's B", bootstrap: brokerBootstrap},
		{name: "another cloud's B", bootstrap: testEnclaveCloudBootstrap(t, EnclaveProviderAws, makerId)},
		{name: "a pre-approved key", bootstrap: testEnclaveCloudBootstrap(t, EnclaveProviderGcp, makerId), invite: func(t *testing.T, genesis []byte) string {
			return testEnclaveCloudInvite(t, genesis, func(bundle *protocol.AuthKeyBundle) {
				bundle.DelegationId = bytes.Repeat([]byte{0x41}, authKeyDelegationIdByteCount)
			})
		}},
	} {
		world := newTestEnclaveGuestCloudWorld(t, refused.bootstrap, func(values map[string]string) *testEnclaveCloudMetadata {
			if refused.invite != nil {
				genesis := sha256.Sum256([]byte("synthetic genesis"))
				values[EnclaveCloudMetadataInvite] = refused.invite(t, genesis[:])
			}
			return testEnclaveCloudGcpMetadata(values)
		}, EnclaveProviderGcp)
		if err := world.guest.Boot(context.Background()); !errors.Is(err, ErrEnclaveBootRefused) {
			t.Errorf("%s: %v", refused.name, err)
		}
		world.stateLock.Lock()
		if len(world.console) != 0 || world.credential != nil || len(world.quoter.asked()) != 0 {
			t.Errorf("%s: the guest went on past its launch", refused.name)
		}
		world.stateLock.Unlock()
	}

	world := newTestEnclaveGuestCloudWorld(t, testEnclaveCloudBootstrap(t, EnclaveProviderGcp, makerId), testEnclaveCloudGcpMetadata, EnclaveProviderGcp)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	booted := make(chan error, 1)
	go func() {
		booted <- world.guest.Boot(ctx)
	}()
	server := <-world.served
	other := sha256.Sum256([]byte("another network's genesis"))
	_, err := world.sendSettings(t, server, EnclaveProviderGcp, func(bundle *protocol.EnclaveProvisionBundle) {
		bundle.GenesisSha256 = other[:]
	})
	testEnclaveSettingsCode(t, "settings of another network", err, protocol.ErrorCode_ERR_FAILED_PRECONDITION)
	cancel()
	if err := <-booted; !errors.Is(err, ErrEnclaveBootFailed) {
		t.Errorf("the boot after settings it did not take: %v", err)
	}
	world.stateLock.Lock()
	defer world.stateLock.Unlock()
	if world.joined != nil || world.mounted != nil {
		t.Errorf("the guest joined on settings it did not take")
	}
}

// Nothing reaches the console or enrollment without the extension on Google SEV-SNP. A command with an unknown
// outcome may have run, so even a second boot call must leave the command count at one. The same holds for a vTPM that
// quotes nothing after the extension. TDX needs no vTPM.
func TestEnclaveGuestCloudGcpBindingBeforeEnrollment(t *testing.T) {
	bootstrap := testEnclaveCloudBootstrap(t, EnclaveProviderGcp, testConfigId("binding maker"))
	newWorld := func() *testEnclaveGuestCloudWorld {
		return newTestEnclaveGuestCloudWorld(t, bootstrap, testEnclaveCloudGcpMetadata, EnclaveProviderGcp)
	}
	broken := errors.New("the vTPM connection broke")
	for _, refused := range []struct {
		name    string
		command tpm2.TPMCC
		// the commands sent past which the vTPM answers nothing, and the extensions it took
		commandCount int
		extendCount  int
	}{
		{name: "no vTPM"},
		{name: "the extension breaks", command: tpm2.TPMCCPCRExtend, commandCount: 1},
		{name: "the quote breaks", command: tpm2.TPMCCQuote, extendCount: 1},
	} {
		world := newWorld()
		if refused.command == 0 {
			world.guest.args.GcpVtpm = nil
		}
		world.vtpm.Fail(func(command uint32) error {
			if command == uint32(refused.command) {
				return broken
			}
			return nil
		})
		if err := world.guest.Boot(context.Background()); !errors.Is(err, ErrEnclaveGuestQuote) {
			t.Fatalf("%s: %v", refused.name, err)
		}
		commandCount := world.vtpm.CommandCount()
		if err := world.guest.Boot(context.Background()); !errors.Is(err, ErrEnclaveBootFailed) {
			t.Fatalf("%s: second boot: %v", refused.name, err)
		}
		if refused.commandCount != 0 && commandCount != refused.commandCount || world.vtpm.CommandCount() != commandCount ||
			len(world.vtpm.Extends()) != refused.extendCount || len(world.console) != 0 || world.credential != nil {
			t.Fatalf("%s: commands %d, extensions %d, console %d, enrolled %t", refused.name, world.vtpm.CommandCount(), len(world.vtpm.Extends()),
				len(world.console), world.credential != nil)
		}
	}
	world := newWorld()
	world.guest.guest.args.Quoter = &testEnclaveGuestTableQuoter{provider: "tdx_guest"}
	stop := errors.New("stop at the console")
	world.guest.args.Console = func(framed []byte) error { return stop }
	if err := world.guest.Boot(context.Background()); !errors.Is(err, stop) || world.vtpm.CommandCount() != 0 {
		t.Fatalf("Google TDX: %v, commands %d", err, world.vtpm.CommandCount())
	}
}
