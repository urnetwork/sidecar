//go:build !sidecar_http && !ios_extension && !js

package sidecar

// A dial to a listener on a paired island.

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"testing"

	"github.com/urnetwork/sidecar/protocol/bridge"
)

// The dialer of a device paired with the listener's island (§9.9's Pairing): it blinds under its own island's K_sock,
// or holds none, so its Find carries the token path the paired device's reach answer gave and no other, and it asks no
// listen grant, which it cannot read.
func TestSocketDialGoesByThePairedDevicesTokenPath(t *testing.T) {
	listener := newTestDialListener("island")
	for _, c := range []struct {
		name string
		ring *SocketKeyRing
	}{
		{name: "another K_sock", ring: newTestSocketRing(t, "another island", "", 0)},
		{name: "no K_sock"},
	} {
		fixture := newTestDialFixture(t, listener)
		fixture.policy.listen = map[Id]bool{}
		fixture.service.answers = [][]*testDialListener{{listener}}
		fixture.dialer.ring = c.ring
		fixture.dialer.listenerSidecarId = &listener.signer.sidecarId
		fixture.dialer.skipListenGrant = true
		token, err := socketPairedToken(&PairReach{Sockets: []*PairReachSocket{{Name: testDialName, TokenPaths: [][]byte{fixture.nameToken}}}}, testDialName)
		if err != nil {
			t.Fatalf("%s: %v", c.name, err)
		}
		fixture.dialer.pairedToken = token
		conn, err := fixture.dial(testDialName)
		if err != nil {
			t.Fatalf("%s: the paired device's listener was not reached: %v", c.name, err)
		}
		conn.Close()
		if finds := fixture.service.findArgs(); len(finds) != 1 || string(finds[0].NameToken) != string(fixture.nameToken) || finds[0].Name != "" {
			t.Errorf("%s: the Find does not carry the reach answer's token path alone", c.name)
		}
	}
}

// A name the reach answer does not list, a listed one with no path, and a path of another length than the name's have no
// listener, all alike.
func TestSocketPairedTokenIsTheReachAnswersAlone(t *testing.T) {
	path := make([]byte, 2*socketTokenByteCount)
	path[0] = 1
	for _, c := range []struct {
		name   string
		reach  *PairReach
		listed bool
	}{
		{name: "nothing listed", reach: &PairReach{}},
		{name: "another name", reach: &PairReach{Sockets: []*PairReachSocket{{Name: "app/other", TokenPaths: [][]byte{path}}}}},
		{name: "no path", reach: &PairReach{Sockets: []*PairReachSocket{nil, {Name: "app/demo"}}}},
		{name: "a short path", reach: &PairReach{Sockets: []*PairReachSocket{{Name: "app/demo", TokenPaths: [][]byte{path[:socketTokenByteCount]}}}}},
		{name: "the name", listed: true, reach: &PairReach{Sockets: []*PairReachSocket{{Name: "app/demo", TokenPaths: [][]byte{path, {9}}}}}},
	} {
		token, err := socketPairedToken(c.reach, "App/Demo")
		if c.listed {
			if err != nil || string(token) != string(path) {
				t.Errorf("%s: %v", c.name, err)
			}
		} else if token != nil || !errors.Is(err, ErrSocketNoListener) {
			t.Errorf("%s: %v", c.name, err)
		}
	}
}

// `ur share get` of a paired island's device goes by the token path that device's reach answer gives: under this
// island's own K_sock the share's name finds nothing there, and the person reads that nobody shares it (WEB-5). One
// that gives no reach has no listener, and no Find is made for it.
func TestSocketShareDialAsksByThePairedDevicesReach(t *testing.T) {
	instance, _, _ := enrolledInstance(t)
	deviceId, peerId := NewId(), NewId()
	device := newTestStorageSidecar(t, instance, deviceId)
	device.setIdentity(nil, &SidecarIdentity{SidecarId: deviceId, NetworkId: testNetworkId})
	device.setStorageLimits(&QuotaLimits{Tier: storageTierCommunity})
	defer device.closeIslandPairings()

	name := "share/" + testSocketShareToken
	path, peerKey := bytes.Repeat([]byte{7}, 2*socketTokenByteCount), []byte("the paired device's identity key")
	away := false
	deps := &device.islandPairings().deps
	deps.admission = func(Id) islandPairingAdmission {
		return islandPairingAdmission{standing: true, identityKeySha256: bridge.SigningKeyHash(peerKey)}
	}
	deps.candidates = func(context.Context) ([]*IslandPairingCandidate, error) {
		return []*IslandPairingCandidate{{SidecarId: peerId, ClientId: NewId()}}, nil
	}
	deps.post = func(ctx context.Context, candidate *IslandPairingCandidate, request *IslandPairingRequest) (*islandPairingPosted, error) {
		if away {
			return nil, errors.New("the stream did not open")
		}
		reach := &PairReach{Sockets: []*PairReachSocket{{Name: name, TokenPaths: [][]byte{path}}}}
		return &islandPairingPosted{answer: &IslandPairingAnswer{State: IslandPairingAnswerReach, Reach: reach}, identityPublicKey: peerKey}, nil
	}

	finds := []*SocketFindArgs{}
	api, _ := newTestSocketsApi(t, &scriptedApiTransport{answer: func(request *http.Request, body []byte) (*http.Response, error) {
		args := &SocketFindArgs{}
		if err := json.Unmarshal(body, args); err != nil {
			return nil, err
		}
		finds = append(finds, args)
		return syntheticResponse(request, http.StatusOK, `{"error":{"code":"no_listener"}}`, nil), nil
	}})
	component := &SocketComponent{
		host: device, networkId: testNetworkId, settings: DefaultSidecarSocketSettings(), clock: newTestSocketClock(), log: NewNoopLogger(),
		registrar:  &socketRegistrar{state: &socketRegistrarState{ring: newTestSocketRing(t, "this island", "", 0)}},
		generation: &socketGeneration{subprotocol: &Subprotocol{}, sidecarApi: api, identity: &SidecarIdentity{SidecarId: deviceId, NetworkId: testNetworkId}},
		labels:     &SocketNetworkLabels{Label: "abcdefghij"}, policy: newTestSocketPolicy(5),
	}
	for _, away = range []bool{false, true} {
		if _, err := component.dialShare(t.Context(), &SocketAddress{Name: name}, peerId); !errors.Is(err, ErrSocketNoListener) {
			t.Fatalf("a paired device that is away %t: %v", away, err)
		}
	}
	if len(finds) != 1 || !bytes.Equal(finds[0].NameToken, path) {
		t.Fatalf("%d Finds, not one by the reach answer's token path", len(finds))
	}
}
