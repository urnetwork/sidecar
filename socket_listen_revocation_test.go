//go:build !sidecar_http && !ios_extension && !js

// A new public listen uses local signed removal evidence. A surviving device
// can still renew its service credential and retry the same registration.

package sidecar

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/http"
	"testing"

	"github.com/urnetwork/sidecar/protocol/bridge"
)

// Checks a peer's signed removal, a 401 followed by normal token renewal, and
// a signed removal of the listener itself through the public Listen method.
func TestSocketListenDeniesVerifiedOwnRemoval(t *testing.T) {
	network := newTestConfigNet(t)
	fixture := newTestListenFixtureIn(t, network.networkId)
	signer := newTestSocketSigner("listener")
	device := testConfigDevice{sidecarId: signer.sidecarId, memberId: network.ownerMemberId, key: signer.privateKey}
	peer := network.device("other phone", network.ownerMemberId)
	network.admitDevice(network.owner, device, 0)
	network.admitDevice(network.owner, peer, 0)
	network.mustPost(network.owner, bridge.SignedType_SIGNED_SIDECAR_REVOKE, &bridge.SidecarRevoke{
		Header: network.header(), SidecarId: peer.sidecarId.Bytes(), Reason: bridge.SidecarRevokeReason_SIDECAR_REVOKE_REASON_LOST,
	})

	config := &ConfigClient{args: &ConfigClientArgs{NetworkId: network.networkId}}
	config.configLog.Store(network.log)
	running := newSidecarBase(nil, DefaultSidecarSettings())
	running.identity = fixture.generation.identity
	running.networkId = &network.networkId
	running.leg = &sidecarConnectLeg{components: []SidecarComponent{fixture.component}}
	running.authorities.authority = config.Authority()
	running.applyTransition(sidecarTransition{to: SidecarStateUnenrolled})
	running.applyTransition(sidecarTransition{to: SidecarStateOffline, generation: 1})

	type registrationAttempt struct {
		id     Id
		bearer string
	}
	attempts := make(chan registrationAttempt, 4)
	posts := 0
	transport := &scriptedApiTransport{answer: func(request *http.Request, body []byte) (*http.Response, error) {
		var args SocketRegistrationsArgs
		if err := json.Unmarshal(body, &args); err != nil {
			return nil, err
		}
		if len(args.Registrations) == 0 {
			return syntheticResponse(request, http.StatusOK, `{"statuses":[]}`, nil), nil
		}
		if len(args.Registrations) != 1 || args.Registrations[0].ListenId == nil {
			return nil, errors.New("the socket probe sent an unexpected registration set")
		}
		posts++
		attempts <- registrationAttempt{
			id: Id(*args.Registrations[0].ListenId), bearer: request.Header.Get("Authorization"),
		}
		if posts == 1 {
			return syntheticResponse(request, http.StatusUnauthorized, "", nil), nil
		}
		answer := fmt.Sprintf(`{"statuses":["ok"],"set_version":%d,"server_time":%d}`, args.SetVersion, fixture.clock.Now().UnixMilli())
		return syntheticResponse(request, http.StatusOK, answer, nil), nil
	}}
	api, exchange := newTestSocketsApi(t, transport)
	registrar := fixture.component.registrar
	registrar.stateLock.Lock()
	registrar.state.random = func() float64 { return 0.5 }
	registrar.stateLock.Unlock()
	registrar.attach(t.Context(), api.SocketRegistrations, signer.publicKey())

	ctx, cancel := context.WithTimeout(t.Context(), testSocketAwaitTimeout)
	defer cancel()
	type listenResult struct {
		listener *SocketListener
		err      error
	}
	results := make(chan listenResult, 1)
	go func() {
		listener, err := running.Listen(ctx, "app/fixture", nil)
		results <- listenResult{listener: listener, err: err}
	}()
	first := testSocketAwait(t, attempts, "the surviving device's first registration")
	retry := fixture.component.settings.RetryInterval
	fixture.clock.awaitArmed(t, retry)
	fixture.clock.advance(retry)
	second := testSocketAwait(t, attempts, "the same registration after token renewal")
	result := testSocketAwait(t, results, "the surviving device's listener")
	if result.err != nil || result.listener == nil {
		t.Fatalf("the surviving device could not listen after an ordinary 401: %v", result.err)
	}
	result.listener.Close()
	if first.id != second.id || first.bearer != "Bearer "+testSocketsToken(1) ||
		second.bearer != "Bearer "+testSocketsToken(2) || len(exchange.exchangeForms()) != 2 {
		t.Fatal("the registrar did not keep the listen and renew the service token after the 401")
	}

	foreign := newTestConfigNetOf(t, "other socket network")
	foreignDevice := device
	foreignDevice.memberId = foreign.ownerMemberId
	foreign.admitDevice(foreign.owner, foreignDevice, 0)
	foreign.mustPost(foreign.owner, bridge.SignedType_SIGNED_SIDECAR_REVOKE, &bridge.SidecarRevoke{
		Header: foreign.header(), SidecarId: foreignDevice.sidecarId.Bytes(), Reason: bridge.SidecarRevokeReason_SIDECAR_REVOKE_REASON_LOST,
	})
	foreignConfig := &ConfigClient{args: &ConfigClientArgs{NetworkId: foreign.networkId}}
	foreignConfig.configLog.Store(foreign.log)
	running.authorities.authority = foreignConfig.Authority()
	foreignControl, err := running.Listen(ctx, "app/network-control", nil)
	if err != nil || foreignControl == nil {
		t.Fatalf("a signed removal by another network stopped this device's listener: %v", err)
	}
	defer foreignControl.Close()
	running.authorities.authority = config.Authority()

	network.mustPost(network.owner, bridge.SignedType_SIGNED_SIDECAR_REVOKE, &bridge.SidecarRevoke{
		Header: network.header(), SidecarId: device.sidecarId.Bytes(), Reason: bridge.SidecarRevokeReason_SIDECAR_REVOKE_REASON_LOST,
	})
	if config.State().SidecarRow(device.sidecarId).GetRevokedAt() == 0 || running.lifecycleState() != SidecarStateOffline {
		t.Fatal("the fixture needs a verified own-row removal while the client still reports offline")
	}
	settleRegistrar := func() {
		t.Helper()
		before := registrar.waitCount.Value()
		registrar.wake()
		for {
			count, changed := registrar.waitCount.Get()
			if before < count {
				return
			}
			select {
			case <-changed:
			case <-ctx.Done():
				t.Fatalf("the registrar did not settle at the parked clock: %v", ctx.Err())
			}
		}
	}
	expectDenied := func() {
		t.Helper()
		settleRegistrar()
		before := transport.requestCount()
		listener, err := running.Listen(ctx, "app/after-removal", nil)
		if listener != nil {
			listener.Close()
			t.Fatal("the removed device opened a new listener")
		}
		var opError *net.OpError
		if !errors.Is(err, ErrSocketDenied) || !errors.As(err, &opError) || opError.Op != "listen" || opError.Net != "ur" {
			t.Fatalf("new listen's verified removal refusal: %v", err)
		}
		settleRegistrar()
		if transport.requestCount() != before {
			t.Fatal("the removed device sent an unexpected registration request")
		}
	}
	expectDenied()

	running.enterRevoked(1, running.currentIdentity().SidecarId)
	running.authorities.authority = nil
	expectDenied()
}
