//go:build !ios_extension && !sidecar_http && !js

package sidecar

import (
	"bytes"
	"context"
	"crypto/sha256"
	"errors"
	"testing"

	"github.com/urnetwork/sidecar/protocol"
	"github.com/urnetwork/sidecar/protocol/bridge"
)

// A sponsor's device takes only the admitted daemon's own word for a clean input, over two verified peers: no word,
// another incarnation's answer, a peer that isn't admitted and a daemon that has gone all leave it unknown.
func TestEnclaveInputReport(t *testing.T) {
	pair, _, callerIdentity, enclaveIdentity := newTestAdmissionPair(t)
	caller, enclave := pair.add(callerIdentity, nil), pair.add(enclaveIdentity, nil)
	bootstrap, _ := testEnclaveBootstrap(t)
	keys, _ := testEnclaveKeys(t)
	formats := DefaultEnclaveFormatSettings()
	tainted := false
	serve := func(tookTainted func() bool) *EnclaveEvidenceServer {
		t.Helper()
		server, err := NewEnclaveEvidenceServer(&EnclaveEvidenceServerArgs{
			Bootstrap: bootstrap, Authorize: func(peerId Id) bool { return peerId == callerIdentity.sidecarId },
			Quote: func(ctx context.Context, nonce []byte) (*protocol.EnclaveEvidenceAnswer, error) {
				evidence := sha256.Sum256(nonce)
				return &protocol.EnclaveEvidenceAnswer{Evidence: evidence[:], Keys: keys, SetupStatement: &bridge.Signed{Body: []byte("a statement")}}, nil
			},
			TookTainted: tookTainted,
		})
		if err != nil {
			t.Fatal(err)
		}
		return server
	}
	var asked byte
	report := func(what string, bootstrap []byte, admitted bool, wantKnown bool, wantTainted bool) {
		t.Helper()
		asked += 1
		known, took := enclaveInputReport(t.Context(), caller.subprotocol, Id(enclave.clientId), bytes.Repeat([]byte{asked}, formats.NonceByteCount), bootstrap,
			func(peer *SubprotocolPeerIdentity) bool {
				return admitted && peer.SidecarId == enclaveIdentity.sidecarId
			})
		if known != wantKnown || took != wantTainted {
			t.Errorf("%s: known %t, tainted %t", what, known, took)
		}
	}
	// the evidence and its Hello, before the first report
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	silent := serve(nil)
	if err := silent.Attach(&SidecarEnv{Ctx: ctx, Subprotocol: enclave.subprotocol}); err != nil {
		t.Fatal(err)
	}
	if err := caller.subprotocol.EnsureHello(t.Context(), Id(enclave.clientId)); err != nil {
		t.Fatal(err)
	}
	report("a daemon that says nothing", bootstrap, true, false, false)
	silent.Close()
	report("a daemon that has gone", bootstrap, true, false, false)

	pair, _, callerIdentity, enclaveIdentity = newTestAdmissionPair(t)
	caller, enclave = pair.add(callerIdentity, nil), pair.add(enclaveIdentity, nil)
	server := serve(func() bool { return tainted })
	defer server.Close()
	if err := server.Attach(&SidecarEnv{Ctx: ctx, Subprotocol: enclave.subprotocol}); err != nil {
		t.Fatal(err)
	}
	if err := caller.subprotocol.EnsureHello(t.Context(), Id(enclave.clientId)); err != nil {
		t.Fatal(err)
	}
	report("a clean input", bootstrap, true, true, false)
	tainted = true
	report("an untrusted input", bootstrap, true, true, true)
	report("another incarnation", append(bytes.Clone(bootstrap), 0), true, false, false)
	report("a peer that isn't admitted", bootstrap, false, false, false)
}

// A choice's word is a mode's, a tag by its id or a device of the network, and nothing else is guessed at.
func TestEnclaveRoomEgressExit(t *testing.T) {
	filer, err := NewBridgeFiler(&BridgeFilerArgs{Sidecar: &Sidecar{}, Config: &enclaveRoomConfig{device: &Sidecar{}}})
	if err != nil {
		t.Fatal(err)
	}
	host := &enclaveRoomHost{filer: filer}
	tagId := NewId()
	for choice, want := range map[string]*EnclaveEgressObservation{
		"auto": {}, "none": {}, "direct": {}, "exits": {},
		"tag:" + tagId.String():               {ExitTagId: tagId},
		"tag:exit":                            nil,
		"tag:":                                nil,
		"a device before its config is known": nil,
	} {
		facts := &EnclaveEgressObservation{Choice: choice}
		err := host.egressExit(t.Context(), facts)
		if want == nil {
			if !errors.Is(err, ErrEnclaveEgressRefused) {
				t.Errorf("%q: %v", choice, err)
			}
			continue
		}
		if err != nil || facts.ExitTagId != want.ExitTagId || facts.ExitSidecarId != (Id{}) {
			t.Errorf("%q: %+v, %v", choice, facts, err)
		}
	}
}
