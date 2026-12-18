//go:build !sidecar_http && !sidecar_page && !ios_extension

// The pairing route, POST /evs/v1/store/pair (§7.9's pair and unpair rows; §11.13.1's pair row; STORAGE-814.md section
// 3's codes): it answers POST alone, and only a caller whose stream's Hello proved a key; offer, confirm and cancel
// only while pairing is open on the answering device (STORAGE_PAIR_CLOSED); a client api lists as tagged, Pro, Team and
// a network store are refused with 403 STORAGE_REFUSED, api's silence being a refusal too; the pairing number comes
// from the key the stream proved, never the body; a paired device takes the reach form's answer and hands an
// unpairing; the client's post reads the route's answer, the store's own 403 as STORAGE_REFUSED, and nothing else. The
// engines are real, on the scripted islands of storage_pair_test.go.

package sidecar

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"google.golang.org/protobuf/proto"

	"github.com/urnetwork/connect"
	"github.com/urnetwork/sidecar/protocol/bridge"
)

// Expiry alone cannot make a revoke renewable on a log that has not verified its signed view.
func TestStoragePairRouteExpiryRequiresTheSignedChain(t *testing.T) {
	net := newTestConfigNet(t)
	state := net.log.State()
	at := state.Pin()
	row := &bridge.SidecarRow{AdmittedAt: at.GetVersion(), Capabilities: uint32(bridge.SidecarCapability_SIDECAR_CAPABILITY_PAIRED)}
	if !islandPairingOriginalAdmissionStands(state, row, at) {
		t.Fatal("the original standing admission was not recognized at its verified pin")
	}
	otherChain := bytes.Clone(at.GetChain())
	otherChain[0] ^= 1
	for _, pin := range []*bridge.AuthPin{
		{Version: at.GetVersion(), Chain: otherChain},
		{Version: at.GetVersion() + 1, Chain: at.GetChain()},
	} {
		if islandPairingOriginalAdmissionStands(state, row, pin) {
			t.Fatalf("an unverified signed view at position %d made the revoke renewable", pin.GetVersion())
		}
	}
	row.RevokedAt = at.GetVersion()
	if islandPairingOriginalAdmissionStands(state, row, at) {
		t.Fatal("a revoked admission made the signed work renewable")
	}
}

// The dialed stream keeps the verified peer even if the generation that opened it has since been replaced.
func TestStoragePairRouteUsesTheDialedStreamsHello(t *testing.T) {
	clientId, sidecarId, networkId := NewId(), NewId(), NewId()
	key := bridge.TestSigningKey("pair-route-dialed-peer").PublicKey()
	stream := newSubprotocolSocketStream(&SubprotocolStream{
		peerId:   connect.Id(clientId),
		identity: &SubprotocolPeerIdentity{SidecarId: sidecarId, IdentityPublicKey: key},
	})
	conn := &SocketConn{stream: stream, localAddr: &SocketAddr{NetworkId: connect.Id(networkId)}}
	candidate := &IslandPairingCandidate{SidecarId: sidecarId, networkId: networkId, expectedKeySha256: bridge.SigningKeyHash(key)}
	gotClientId, gotKey, err := islandPairingDialedPeer(conn, candidate)
	if err != nil {
		t.Fatal(err)
	}
	if gotClientId != clientId || !bytes.Equal(gotKey, key) {
		t.Fatal("the pairing did not use the peer verified by its stream")
	}
	candidate.networkId = NewId()
	if _, _, err := islandPairingDialedPeer(conn, candidate); err == nil {
		t.Fatal("the expected peer was accepted on another network")
	}
}

// Unpairing refuses a changed stream key before writing the signed hand-off.
func TestStoragePairRouteRefusesAChangedHandOffKey(t *testing.T) {
	sidecarId := testConfigId("unpair dial peer")
	clientId := testConfigId("unpair dial client")
	stream := newSubprotocolSocketStream(&SubprotocolStream{
		peerId:   connect.Id(clientId),
		identity: &SubprotocolPeerIdentity{SidecarId: sidecarId, IdentityPublicKey: bridge.TestSigningKey("other dial peer").PublicKey()},
	})
	candidate := &IslandPairingCandidate{
		SidecarId: sidecarId, expectedKeySha256: bridge.SigningKeyHash(bridge.TestSigningKey("admitted dial peer").PublicKey()),
	}
	if _, _, err := islandPairingDialedPeer(&SocketConn{stream: stream}, candidate); !errors.Is(err, errIslandPairingPeerKey) {
		t.Fatalf("the stream with a changed peer key: %v", err)
	}
}

// The caller an island's stream to another island's evs/store presents: its network, client, sidecar and the identity
// key its Hello proved.
func (self *islandPairTestIsland) storagePeer() *StoragePeer {
	return &StoragePeer{
		NetworkId: self.world.networkId, ClientId: self.clientId, SidecarId: self.sidecarId, IdentityPublicKey: self.key.PublicKey(),
	}
}

// One request to island's route as peer, nil for a request no peer rides: the status and the body.
func pairRouteTestDo(island *islandPairTestIsland, peer *StoragePeer, method string, body []byte) (int, []byte) {
	request := httptest.NewRequest(method, StorageServiceUrl+StorageStorePairRoute, bytes.NewReader(body))
	if peer != nil {
		request = request.WithContext(WithStoragePeer(request.Context(), peer))
	}
	recorder := httptest.NewRecorder()
	islandPairingHandler(island.engine).ServeHTTP(recorder, request)
	return recorder.Code, recorder.Body.Bytes()
}

// One form posted to island's route as peer: the status and the route's answer.
func pairRouteTestForm(t *testing.T, island *islandPairTestIsland, peer *StoragePeer, form *IslandPairingRequest) (int, *IslandPairingAnswer) {
	t.Helper()
	body, err := json.Marshal(form)
	if err != nil {
		t.Fatal(err)
	}
	status, answerBody := pairRouteTestDo(island, peer, http.MethodPost, body)
	answer := &IslandPairingAnswer{}
	if err := json.Unmarshal(answerBody, answer); err != nil {
		t.Fatalf("the route answered %d %q", status, answerBody)
	}
	return status, answer
}

// A stream to an island's evs/store as the client's post takes one: each request reaches the island's route as peer,
// or is answered by script.
type pairRouteTestTransport struct {
	island *islandPairTestIsland
	peer   *StoragePeer
	// answers in place of the route, where set
	script func(request *http.Request) (*http.Response, error)
	paths  []string
}

func (self *pairRouteTestTransport) RoundTrip(request *http.Request) (*http.Response, error) {
	self.paths = append(self.paths, request.Method+" "+request.URL.Path)
	if self.script != nil {
		return self.script(request)
	}
	recorder := httptest.NewRecorder()
	islandPairingHandler(self.island.engine).ServeHTTP(recorder, request.WithContext(WithStoragePeer(request.Context(), self.peer)))
	return recorder.Result(), nil
}

// A scripted answer of status and body.
func pairRouteTestAnswer(status int, body string) func(request *http.Request) (*http.Response, error) {
	return func(request *http.Request) (*http.Response, error) {
		return &http.Response{StatusCode: status, Body: io.NopCloser(strings.NewReader(body)), Header: http.Header{}, Request: request}, nil
	}
}

// The route answers POST alone, a caller with a proven key alone, and a body that is a form within its bound.
func TestStoragePairRouteTakesAFormFromAPeerWithAKey(t *testing.T) {
	world := newIslandPairTestWorld(t)
	d, e := world.island("d"), world.island("e")
	d.open()
	peer := e.storagePeer()
	offer, _ := json.Marshal(&IslandPairingRequest{Form: IslandPairingFormOffer})
	for _, method := range []string{http.MethodGet, http.MethodPut, http.MethodDelete} {
		request := httptest.NewRequest(method, StorageServiceUrl+StorageStorePairRoute, bytes.NewReader(offer))
		request = request.WithContext(WithStoragePeer(request.Context(), peer))
		recorder := httptest.NewRecorder()
		islandPairingHandler(d.engine).ServeHTTP(recorder, request)
		if recorder.Code != http.StatusMethodNotAllowed || recorder.Header().Get("Allow") != http.MethodPost {
			t.Errorf("%s: %d, Allow %q", method, recorder.Code, recorder.Header().Get("Allow"))
		}
	}
	// no peer, the holder's own in-process client, and a peer no Hello gave a key: refused before the body is read
	inProcess, keyless := e.storagePeer(), e.storagePeer()
	inProcess.InProcess = true
	keyless.IdentityPublicKey = nil
	for name, refused := range map[string]*StoragePeer{"no peer": nil, "in process": inProcess, "no key": keyless} {
		status, answer := pairRouteTestForm(t, d, refused, &IslandPairingRequest{Form: IslandPairingFormOffer})
		if status != http.StatusForbidden || answer.Refusal != IslandPairingRefusalRefused || answer.State != "" {
			t.Errorf("%s: %d %+v", name, status, answer)
		}
	}
	if status, _ := pairRouteTestDo(d, peer, http.MethodPost, []byte(`{"form":`)); status != http.StatusBadRequest {
		t.Errorf("a body that is no form: %d", status)
	}
	large, _ := json.Marshal(&IslandPairingRequest{Form: IslandPairingFormUnpair, Revoke: bytes.Repeat([]byte{1}, storagePairBodyMaxByteCount)})
	if status, _ := pairRouteTestDo(d, peer, http.MethodPost, large); status != http.StatusRequestEntityTooLarge {
		t.Errorf("a body past the bound: %d", status)
	}
	// a form the route does not have is refused, not guessed at
	if status, answer := pairRouteTestForm(t, d, peer, &IslandPairingRequest{Form: "admit"}); status != http.StatusForbidden || answer.Refusal != IslandPairingRefusalRefused {
		t.Errorf("an unknown form: %d %+v", status, answer)
	}
	// none of it began a pairing
	pairings, err := d.engine.list(context.Background())
	if err != nil || len(pairings.Pairings) != 0 {
		t.Fatalf("the refusals left %d pairings: %v", len(pairings.Pairings), err)
	}
	// and the form itself, from a peer with a key, is answered
	if status, answer := pairRouteTestForm(t, d, peer, &IslandPairingRequest{Form: IslandPairingFormOffer}); status != http.StatusOK || answer.Refusal != "" || answer.State != IslandPairingAnswerOffered {
		t.Fatalf("an offer while open: %d %+v", status, answer)
	}
}

// offer, confirm and cancel are answered only while the person has pairing open on the answering device, and the
// window's close ends the answers again.
func TestStoragePairRouteAnswersOnlyWhileOpen(t *testing.T) {
	world := newIslandPairTestWorld(t)
	d, e := world.island("d"), world.island("e")
	peer := e.storagePeer()
	for _, form := range []string{IslandPairingFormOffer, IslandPairingFormConfirm, IslandPairingFormCancel} {
		status, answer := pairRouteTestForm(t, d, peer, &IslandPairingRequest{Form: form, Match: true})
		if status != http.StatusOK || answer.Refusal != IslandPairingRefusalClosed || answer.State != "" {
			t.Errorf("%s while closed: %d %+v", form, status, answer)
		}
	}
	if holds, files, standing := d.counts(); holds != 0 || files != 0 || standing != 0 {
		t.Fatalf("a closed device held %d, filed %d, admits %d", holds, files, standing)
	}
	d.open()
	status, answer := pairRouteTestForm(t, d, peer, &IslandPairingRequest{Form: IslandPairingFormOffer})
	if status != http.StatusOK || answer.State != IslandPairingAnswerOffered {
		t.Fatalf("an offer while open: %d %+v", status, answer)
	}
	// the request names the asking device, and shows no number before this device's person asks for the pairing
	listed := d.pairingOf(e)
	if listed.State != IslandPairingIncoming || listed.Number != "" || listed.PeerId != e.sidecarId || listed.Confirmed || listed.PeerConfirmed {
		t.Fatalf("the offer as listed: %+v", listed)
	}
	// a confirm before this device's person answered admits nothing
	status, answer = pairRouteTestForm(t, d, peer, &IslandPairingRequest{Form: IslandPairingFormConfirm, Match: true})
	if status != http.StatusOK || answer.Refusal != "" || answer.State == IslandPairingAnswerConfirmed {
		t.Fatalf("a confirm ahead of this device's person: %d %+v", status, answer)
	}
	if holds, files, standing := d.counts(); holds != 0 || files != 0 || standing != 0 {
		t.Fatalf("the peer's confirm alone held %d, filed %d, admits %d", holds, files, standing)
	}
	// the window closes on the device's clock
	world.clock.advance(5*time.Minute + time.Second)
	status, answer = pairRouteTestForm(t, d, peer, &IslandPairingRequest{Form: IslandPairingFormOffer})
	if status != http.StatusOK || answer.Refusal != IslandPairingRefusalClosed {
		t.Fatalf("an offer past the window: %d %+v", status, answer)
	}
}

// Pro, Team and a network store answer every form 403 STORAGE_REFUSED, and so does the route for a client api lists as
// tagged or will not speak of.
func TestStoragePairRouteRefusesProANetworkStoreAndATaggedClient(t *testing.T) {
	world := newIslandPairTestWorld(t)
	d, e := world.island("d"), world.island("e")
	d.open()
	peer := e.storagePeer()
	refusedForms := func(why string) {
		t.Helper()
		for _, form := range []string{IslandPairingFormOffer, IslandPairingFormConfirm, IslandPairingFormCancel, IslandPairingFormUnpair, IslandPairingFormReach} {
			status, answer := pairRouteTestForm(t, d, peer, &IslandPairingRequest{Form: form})
			if status != http.StatusForbidden || answer.Refusal != IslandPairingRefusalRefused || answer.State != "" || answer.Reach != nil {
				t.Errorf("%s, %s: %d %+v", why, form, status, answer)
			}
		}
	}
	d.stateLock.Lock()
	d.allowedErr = islandPairingErr(ErrIslandPairingRefused, "pairing is between two Community islands", nil)
	d.stateLock.Unlock()
	refusedForms("Pro")
	d.stateLock.Lock()
	d.allowedErr, d.retired = islandPairingErr(ErrIslandPairingRefused, "a network store retires the pairings", nil), true
	d.stateLock.Unlock()
	refusedForms("a network store")
	d.stateLock.Lock()
	d.allowedErr, d.retired = nil, false
	d.stateLock.Unlock()
	// api's word on the asking client: tagged, and no word at all
	d.stateLock.Lock()
	d.tagged[e.clientId] = true
	d.stateLock.Unlock()
	for _, form := range []string{IslandPairingFormOffer, IslandPairingFormConfirm} {
		if status, answer := pairRouteTestForm(t, d, peer, &IslandPairingRequest{Form: form, Match: true}); status != http.StatusForbidden || answer.Refusal != IslandPairingRefusalRefused {
			t.Errorf("a tagged client's %s: %d %+v", form, status, answer)
		}
	}
	d.stateLock.Lock()
	d.tagged[e.clientId], d.taggedErr = false, errors.New("api did not answer")
	d.stateLock.Unlock()
	if status, answer := pairRouteTestForm(t, d, peer, &IslandPairingRequest{Form: IslandPairingFormOffer}); status != http.StatusForbidden || answer.Refusal != IslandPairingRefusalRefused {
		t.Errorf("an offer api says nothing of: %d %+v", status, answer)
	}
	pairings, err := d.engine.list(context.Background())
	if err != nil || len(pairings.Pairings) != 0 {
		t.Fatalf("the refusals left %d pairings: %v", len(pairings.Pairings), err)
	}
	if holds, files, standing := d.counts(); holds != 0 || files != 0 || standing != 0 {
		t.Fatalf("a refused client held %d, filed %d, admits %d", holds, files, standing)
	}
}

// A paired device takes the reach form's answer and no other device does; the unpair form carries the peer's own
// Signed revocation, which the route verifies under the key its stream proved before it refuses the peer.
func TestStoragePairRouteGivesAPairedDeviceReachAndUnpair(t *testing.T) {
	world := newIslandPairTestWorld(t)
	d, e, u := world.island("d"), world.island("e"), world.island("u")
	islandPairTestPair(t, d, e)
	status, answer := pairRouteTestForm(t, d, e.storagePeer(), &IslandPairingRequest{Form: IslandPairingFormReach})
	if status != http.StatusOK || answer.State != IslandPairingAnswerReach || answer.Reach == nil || answer.Reach.Address == "" || answer.Refusal != "" {
		t.Fatalf("a paired device's reach: %d %+v", status, answer)
	}
	// a device of the network this island is not paired with, and the paired id under another key
	if status, answer := pairRouteTestForm(t, d, u.storagePeer(), &IslandPairingRequest{Form: IslandPairingFormReach}); status != http.StatusForbidden || answer.Reach != nil {
		t.Fatalf("an unpaired device's reach: %d %+v", status, answer)
	}
	posing := e.storagePeer()
	posing.IdentityPublicKey = u.key.PublicKey()
	if status, answer := pairRouteTestForm(t, d, posing, &IslandPairingRequest{Form: IslandPairingFormReach}); status != http.StatusForbidden || answer.Reach != nil {
		t.Fatalf("the paired id under another key: %d %+v", status, answer)
	}
	validRevoke := e.signUnpaired(d.sidecarId)
	withEnvelope := func(signerId, keyId []byte) []byte {
		var signed bridge.Signed
		if err := proto.Unmarshal(validRevoke, &signed); err != nil {
			t.Fatal(err)
		}
		signed.SignerId = signerId
		signed.KeyId = keyId
		encoded, err := proto.Marshal(&signed)
		if err != nil {
			t.Fatal(err)
		}
		return encoded
	}
	for name, revoke := range map[string][]byte{
		"none":               nil,
		"not a statement":    []byte("unpair"),
		"another signer's":   u.signUnpaired(d.sidecarId),
		"no signer id":       withEnvelope(nil, nil),
		"the target's id":    withEnvelope(d.sidecarId.Bytes(), nil),
		"a key id":           withEnvelope(e.sidecarId.Bytes(), make([]byte, bridge.SigningKeyHashSize)),
		"of another device":  e.signUnpaired(u.sidecarId),
		"for another reason": islandPairTestSignRevoke(t, e.key, world.networkId, e.sidecarId, d.sidecarId, bridge.SidecarRevokeReason_SIDECAR_REVOKE_REASON_COMPROMISE),
		"of another network": islandPairTestSignRevoke(t, e.key, NewId(), e.sidecarId, d.sidecarId, bridge.SidecarRevokeReason_SIDECAR_REVOKE_REASON_UNPAIRED),
	} {
		status, answer := pairRouteTestForm(t, d, e.storagePeer(), &IslandPairingRequest{Form: IslandPairingFormUnpair, Revoke: revoke})
		if status != http.StatusForbidden || answer.State == IslandPairingAnswerUnpaired {
			t.Errorf("an unpair form with %s: %d %+v", name, status, answer)
		}
	}
	if d.engine.peerRefused(e.sidecarId) || d.unpairRecord(sidecarUnpairedByPrefix, e) != nil {
		t.Fatal("a refused form recorded an unpairing")
	}
	if status, answer := pairRouteTestForm(t, d, e.storagePeer(), &IslandPairingRequest{Form: IslandPairingFormReach}); status != http.StatusOK || answer.Reach == nil {
		t.Fatalf("reach after the refused forms: %d %+v", status, answer)
	}
	// the peer's own: taken, the peer refused here at once, its reach answered no more
	status, answer = pairRouteTestForm(t, d, e.storagePeer(), &IslandPairingRequest{Form: IslandPairingFormUnpair, Revoke: validRevoke})
	if status != http.StatusOK || answer.State != IslandPairingAnswerUnpaired {
		t.Fatalf("the peer's unpairing: %d %+v", status, answer)
	}
	if !d.engine.peerRefused(e.sidecarId) {
		t.Fatal("the unpaired peer is not refused")
	}
	if status, answer := pairRouteTestForm(t, d, e.storagePeer(), &IslandPairingRequest{Form: IslandPairingFormReach}); status != http.StatusForbidden || answer.Reach != nil {
		t.Fatalf("reach after the unpairing: %d %+v", status, answer)
	}
	// handed again, as a retry whose answer was lost hands it: the same answer
	if status, answer := pairRouteTestForm(t, d, e.storagePeer(), &IslandPairingRequest{Form: IslandPairingFormUnpair, Revoke: validRevoke}); status != http.StatusOK || answer.State != IslandPairingAnswerUnpaired {
		t.Fatalf("the unpairing handed again: %d %+v", status, answer)
	}
}

// The client's post: one POST of the form's JSON to the route, its answer read as the route's; the store's own 403,
// which is not the route's body, reads STORAGE_REFUSED; any other status, an answer that is no JSON and one past the
// bound are errors, never an answer.
func TestStoragePairRoutePostReadsTheRoutesAnswer(t *testing.T) {
	world := newIslandPairTestWorld(t)
	d, e := world.island("d"), world.island("e")
	ctx := context.Background()
	transport := &pairRouteTestTransport{island: d, peer: e.storagePeer()}
	answer, err := postIslandPairingForm(ctx, transport, &IslandPairingRequest{Form: IslandPairingFormOffer})
	if err != nil || answer.Refusal != IslandPairingRefusalClosed {
		t.Fatalf("an offer to a closed device: %+v %v", answer, err)
	}
	d.open()
	answer, err = postIslandPairingForm(ctx, transport, &IslandPairingRequest{Form: IslandPairingFormOffer})
	if err != nil || answer.State != IslandPairingAnswerOffered || answer.Refusal != "" {
		t.Fatalf("an offer to an open device: %+v %v", answer, err)
	}
	if len(transport.paths) != 2 || transport.paths[1] != "POST "+StorageStorePairRoute {
		t.Fatalf("the post went to %v", transport.paths)
	}
	// the route's own refusal rides its 403
	fresh := world.island("fresh")
	freshTransport := &pairRouteTestTransport{island: d, peer: fresh.storagePeer()}
	d.stateLock.Lock()
	d.tagged[fresh.clientId] = true
	d.stateLock.Unlock()
	answer, err = postIslandPairingForm(ctx, freshTransport, &IslandPairingRequest{Form: IslandPairingFormOffer})
	if err != nil || answer.Refusal != IslandPairingRefusalRefused {
		t.Fatalf("a tagged client's offer: %+v %v", answer, err)
	}
	// the store's word on a peer it refuses every route: a 403 that is not the route's
	for _, body := range []string{"storage peer refused\n", "", `{"state":"confirmed"}`, `{"state":"unpaired","refusal":"STORAGE_REFUSED"}`} {
		scripted := &pairRouteTestTransport{script: pairRouteTestAnswer(http.StatusForbidden, body)}
		answer, err = postIslandPairingForm(ctx, scripted, &IslandPairingRequest{Form: IslandPairingFormReach})
		if err != nil || answer.Refusal != IslandPairingRefusalRefused || answer.State != "" || answer.Reach != nil {
			t.Fatalf("the store's 403 %q: %+v %v", body, answer, err)
		}
	}
	for name, script := range map[string]func(request *http.Request) (*http.Response, error){
		"404":            pairRouteTestAnswer(http.StatusNotFound, "404 page not found\n"),
		"503":            pairRouteTestAnswer(http.StatusServiceUnavailable, `{"state":"unpaired"}`),
		"500":            pairRouteTestAnswer(http.StatusInternalServerError, `{"state":"confirmed"}`),
		"not json":       pairRouteTestAnswer(http.StatusOK, "confirmed"),
		"past the bound": pairRouteTestAnswer(http.StatusOK, `{"state":"`+strings.Repeat("a", storagePairBodyMaxByteCount)+`"}`),
		"no stream":      func(request *http.Request) (*http.Response, error) { return nil, errors.New("the stream did not open") },
	} {
		answer, err := postIslandPairingForm(ctx, &pairRouteTestTransport{script: script}, &IslandPairingRequest{Form: IslandPairingFormConfirm, Match: true})
		if err == nil || answer != nil {
			t.Errorf("%s: %+v %v", name, answer, err)
		}
	}
}

// api's answers to GET /sidecar/identity?client_id=, scripted.
type pairRouteTestApi struct {
	reply  string
	status int
	urls   []string
}

func (self *pairRouteTestApi) RoundTrip(request *http.Request) (*http.Response, error) {
	self.urls = append(self.urls, request.Method+" "+request.URL.Path+"?"+request.URL.RawQuery)
	if self.status == 0 {
		return nil, errors.New("api is away")
	}
	return &http.Response{StatusCode: self.status, Body: io.NopCloser(strings.NewReader(self.reply)), Header: http.Header{"Content-Type": {"application/json"}}, Request: request}, nil
}

// The Sidecar's read of api's tagged word fails closed: only an answer that names the client's sidecar and says tagged
// or not is a word; an api that is away, refuses, names no sidecar or leaves the field out is an error, which the
// engine takes as a refusal.
func TestStoragePairRouteTaggedWordFailsClosed(t *testing.T) {
	sidecar, _, _ := newActTestSidecar(t)
	scripted := &pairRouteTestApi{}
	api, err := newSidecarApi(sidecar.settings, scripted, sidecar.clock.Now)
	if err != nil {
		t.Fatal(err)
	}
	api.SetByJwt("a-synthetic-client-token-for-the-pair-tests")
	sidecar.sidecarApi = api
	ctx := context.Background()
	clientId, namedId := NewId(), NewId()
	named, _ := json.Marshal(namedId)
	for _, c := range []struct {
		name   string
		status int
		reply  string
		tagged bool
		ok     bool
	}{
		{name: "untagged", status: http.StatusOK, reply: `{"sidecar_id":` + string(named) + `,"tagged":false}`, tagged: false, ok: true},
		{name: "tagged", status: http.StatusOK, reply: `{"sidecar_id":` + string(named) + `,"tagged":true}`, tagged: true, ok: true},
		{name: "no tagged field", status: http.StatusOK, reply: `{"sidecar_id":` + string(named) + `}`},
		{name: "no sidecar", status: http.StatusOK, reply: `{"tagged":false}`},
		{name: "a null sidecar", status: http.StatusOK, reply: `{"sidecar_id":null,"tagged":false}`},
		{name: "an empty answer", status: http.StatusOK, reply: `{}`},
		{name: "no json", status: http.StatusOK, reply: `untagged`},
		{name: "a refusal", status: http.StatusForbidden, reply: `{"error":{"message":"Not allowed."}}`},
		{name: "away"},
	} {
		scripted.status, scripted.reply = c.status, c.reply
		tagged, err := sidecar.islandPairingTagged(ctx, clientId)
		if (err == nil) != c.ok || tagged != c.tagged {
			t.Errorf("%s: tagged %t, %v", c.name, tagged, err)
		}
	}
	if len(scripted.urls) == 0 || scripted.urls[0] != "GET /sidecar/identity?client_id="+clientId.String() {
		t.Fatalf("api was asked %v", scripted.urls)
	}
	// no client to ask of, and no api to ask
	asked := len(scripted.urls)
	if _, err := sidecar.islandPairingTagged(ctx, Id{}); !errors.Is(err, ErrSidecarApiArgs) || len(scripted.urls) != asked {
		t.Fatalf("a zero client: %v", err)
	}
	sidecar.sidecarApi = nil
	if _, err := sidecar.islandPairingTagged(ctx, clientId); !errors.Is(err, ErrSidecarApiArgs) {
		t.Fatalf("no api: %v", err)
	}
}

// The mount: an island's store takes the route, a network store none, its designation having retired the pairings;
// and a Sidecar with no storage component holds no island to list, so opening pairing there is refused.
func TestStoragePairRouteMountsOnAnIslandAlone(t *testing.T) {
	sidecar, _, _ := newActTestSidecar(t)
	if err := sidecar.mountIslandPairing(nil, false); err != nil {
		t.Fatalf("no service: %v", err)
	}
	if err := sidecar.mountIslandPairing(nil, true); err != nil {
		t.Fatalf("no service, a network store: %v", err)
	}
	if err := sidecar.syncIslandPairingListen(t.Context(), sidecar.islandPairingNetworkId(), false); err != nil {
		t.Fatalf("nothing to drop: %v", err)
	}
	if sidecar.storageComponent() == nil {
		if err := sidecar.syncIslandPairingListen(t.Context(), sidecar.islandPairingNetworkId(), true); err == nil {
			t.Fatal("a device with no island registered one")
		}
	}
}

// A verified stream that outlives the client's active binding cannot use an old pairing to join.
func TestStoragePairRouteJoinRequiresActiveClientBinding(t *testing.T) {
	id, other := NewId(), NewId()
	peer := &StoragePeer{SidecarId: id, IdentityPublicKey: bridge.TestSigningKey("pair-join-client").PublicKey()}
	untagged, tagged := false, true
	active := islandPairingIdentityReply{
		SidecarId: &id, Tagged: &untagged, Status: "active",
		IdentityAlg: configIdentityAlgDouble, IdentityPublicKey: peer.IdentityPublicKey,
	}
	if !active.matchesJoiner(peer) {
		t.Fatal("the active same-key client was refused")
	}
	for _, change := range []func(*islandPairingIdentityReply){
		func(reply *islandPairingIdentityReply) { reply.Tagged = nil },
		func(reply *islandPairingIdentityReply) { reply.Tagged = &tagged },
		func(reply *islandPairingIdentityReply) { reply.Status = "revoked" },
		func(reply *islandPairingIdentityReply) { reply.Status = "" },
		func(reply *islandPairingIdentityReply) { reply.SidecarId = &other },
		func(reply *islandPairingIdentityReply) { reply.IdentityAlg = "" },
		func(reply *islandPairingIdentityReply) { reply.IdentityPublicKey = nil },
		func(reply *islandPairingIdentityReply) {
			reply.IdentityPublicKey = bridge.TestSigningKey("replacement").PublicKey()
		},
	} {
		reply := active
		change(&reply)
		if reply.matchesJoiner(peer) {
			t.Fatal("an unverified or superseded client binding matched")
		}
	}
}
