//go:build sidecar_testhooks

// The egress's link to a compute policy's exit (cmd_fetch_egress.go's dialer row; DESIGN-COMPUTE §22.4's Path row;
// QD-1478), over the device role's compute exits and a host standing in for connect's: OpenExit resolves the selector
// to the exit the rules in force name and builds one link to its client, fetching and verifying its binding against the
// pinned key first, a window client signed for as this sidecar of this network with the exit as target; the window's
// packets leave by that link's client from the sidecar's own client in ProvideMode_Network and its replies come back to
// the window; once the rules no longer resolve the selector to that exit, the link names no exit, takes no packet and
// closes its client. A session of the sidecar's egress under exits, as web fetch, calendars and connected services open
// one, leaves by that link, its exit's own addresses refused, and refuses closed once the exit's route ends. The link's
// build is waited on at device's publish barrier.

package main

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"errors"
	"net/netip"
	"testing"
	"time"

	"google.golang.org/protobuf/proto"

	"github.com/urnetwork/connect"
	connectprotocol "github.com/urnetwork/connect/protocol"

	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/device"
	"github.com/urnetwork/sidecar/protocol/bridge"
	"github.com/urnetwork/sidecar/sidecartest"
)

// The exit's binding as GET /sidecar/identity answers it: its client bound to its client key under its identity key.
func testUrExitBinding(t *testing.T, networkId sidecar.Id, exitId sidecar.Id, clientId sidecar.Id, identityKey ed25519.PrivateKey, clientKey ed25519.PrivateKey) []byte {
	t.Helper()
	body, err := proto.MarshalOptions{Deterministic: true}.Marshal(&bridge.SidecarIdentityBinding{
		NetworkId: networkId.Bytes(), SidecarId: exitId.Bytes(), ClientId: clientId.Bytes(), Generation: 1,
		ClientPublicKey: clientKey.Public().(ed25519.PublicKey), IdentityPublicKey: identityKey.Public().(ed25519.PublicKey),
		IssuedAtMs: 1_800_000_000_000,
	})
	if err != nil {
		t.Fatal(err)
	}
	signed, err := proto.MarshalOptions{Deterministic: true}.Marshal(&bridge.SignedSidecarIdentityBinding{
		Body:              body,
		ClientSignature:   ed25519.Sign(clientKey, bridge.SignedBytes("binding-client", bridge.SignedType_SIGNED_SIDECAR_BINDING, body)),
		IdentitySignature: ed25519.Sign(identityKey, bridge.SignedBytes("binding-identity", bridge.SignedType_SIGNED_SIDECAR_BINDING, body)),
	})
	if err != nil {
		t.Fatal(err)
	}
	return signed
}

func TestUrFetchExitLinkOpensToTheComputeExit(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), urTestTimeout)
	defer cancel()
	published := make(chan struct{}, 8)
	remove, err := sidecartest.InstallTestHooks(nil, func(name string, key string) {
		if name == "bridge_link.publish.after" {
			published <- struct{}{}
		}
	})
	if err != nil {
		t.Fatal(err)
	}
	defer remove()

	networkId, subjectId, sourceClientId := sidecar.NewId(), sidecar.NewId(), sidecar.NewId()
	exitId, exitClientId := sidecar.NewId(), sidecar.NewId()
	subjectKey, exitIdentityKey, exitClientKey := testUrExitKey("exit link subject"), testUrExitKey("exit link exit"), testUrExitKey("exit link exit client")
	selector := "sidecar:" + exitId.String()
	exitLink := &bridge.BridgeRuleLink{
		TargetClientId: exitClientId.Bytes(), TargetSidecarId: exitId.Bytes(),
		TargetIdentityPublicKey: exitIdentityKey.Public().(ed25519.PublicKey), RuleId: bytes.Repeat([]byte{7}, 32), Weight: 1,
	}
	source := &testUrExitLinkSource{
		links:    map[string][]*bridge.BridgeRuleLink{selector: {exitLink}},
		decision: device.PostureDecision{State: device.PostureEnforcingDocument, NetworkId: networkId.Bytes(), SidecarId: subjectId.Bytes()},
	}

	// the bridge's link settings: the sidecar role's signer, here the subject's identity key, and the binding fetch
	delegations := make(chan *bridge.WindowDelegation, 8)
	settings := device.DefaultBridgeSettings()
	settings.LinkSign = func(ctx context.Context, delegation *bridge.WindowDelegation) ([]byte, error) {
		delegations <- proto.Clone(delegation).(*bridge.WindowDelegation)
		return bridge.WindowDelegationSigned(delegation, func(purpose string, signedType bridge.SignedType, body []byte) (*bridge.Signed, error) {
			return &bridge.Signed{Body: body, SignerId: subjectId.Bytes(), Type: uint32(signedType),
				Signature: ed25519.Sign(subjectKey, bridge.SignedBytes(purpose, signedType, body))}, nil
		}, nil)
	}
	fetches := make(chan connect.Id, 8)
	settings.LinkTargetKey = func(ctx context.Context, targetSidecarId connect.Id, targetClientId connect.Id) ([]byte, error) {
		fetches <- targetClientId
		return testUrExitBinding(t, networkId, sidecar.Id(targetSidecarId), sidecar.Id(targetClientId), exitIdentityKey, exitClientKey), nil
	}
	host := newUrBridgeHost(ctx, settings)
	host.setGeneration(&urBridgeGeneration{sourceClientId: connect.Id(sourceClientId)})
	windowKey := testUrExitKey("exit link window client").Public().(ed25519.PublicKey)
	standIn := &testUrExitHost{windowClientId: connect.NewId(), windowKey: windowKey, builds: make(chan *testUrExitBuild, 8)}
	links := &urFetchExitLinks{ctx: ctx, source: source, host: host, settings: settings, log: sidecar.NewNoopLogger(),
		newHost: func(receive connect.ReceivePacketFunction) device.BridgeHost {
			standIn.receive = receive
			return standIn
		}}
	dialer := &urFetchExitDialer{links: links}

	replies := make(chan []byte, 8)
	receive := func(source connect.TransferPath, provideMode connectprotocol.ProvideMode, ipPath *connect.IpPath, packet []byte) {
		replies <- bytes.Clone(packet)
	}
	opened, err := dialer.OpenExit(ctx, selector, receive)
	if err != nil {
		t.Fatal(err)
	}
	defer opened.Close()
	if clientId, _, known, _ := opened.Exit(); !known || clientId != exitClientId {
		t.Fatalf("the link names exit %s, known %t", clientId, known)
	}
	if opened.ProvideMode() != connectprotocol.ProvideMode_Network || opened.Source() != connect.SourceId(connect.Id(sourceClientId)) {
		t.Fatalf("the link's mode %v and source %v", opened.ProvideMode(), opened.Source())
	}
	guard := time.After(urTestTimeout)
	var build *testUrExitBuild
	select {
	case fetched := <-fetches:
		if fetched != connect.Id(exitClientId) {
			t.Fatalf("the binding fetched was another client's: %s", fetched)
		}
	case <-guard:
		t.Fatal("the link fetched no binding")
	}
	select {
	case build = <-standIn.builds:
	case <-guard:
		t.Fatal("the link was never built")
	}
	select {
	case <-published:
	case <-guard:
		t.Fatal("the link's build was never published")
	}
	if build.target != connect.Id(exitClientId) || build.subject != connect.Id(subjectId) || build.shareAliases != nil {
		t.Fatalf("the build's target %s, subject %s, aliases %v", build.target, build.subject, build.shareAliases)
	}
	if build.signErr != nil {
		t.Fatalf("the window client's delegation: %v", build.signErr)
	}
	asked := <-delegations
	if sidecar.Id(asked.GetTargetSidecarId()) != exitId || sidecar.Id(asked.GetSubjectSidecarId()) != subjectId ||
		sidecar.Id(asked.GetNetworkId()) != networkId || !bytes.Equal(asked.GetWindowClientPublicKey(), windowKey) {
		t.Fatalf("the delegation the signer was asked for: %v", asked)
	}
	if _, err := bridge.VerifyWindowDelegation(build.signed, &bridge.WindowDelegationCheck{
		NetworkId: networkId.Bytes(), WindowClientId: standIn.windowClientId.Bytes(), WindowClientPublicKey: windowKey,
		TargetSidecarId: exitId.Bytes(), NowMs: time.Now().UnixMilli(),
		IdentityKey: func(sidecarId []byte) ([]byte, bool) {
			return subjectKey.Public().(ed25519.PublicKey), sidecar.Id(sidecarId) == subjectId
		},
	}); err != nil {
		t.Fatalf("the exit's verify of the window client's delegation: %v", err)
	}

	// the window's packets leave by the link's client, its replies come back to the window
	packet := []byte{0x45, 0, 0, 20}
	if !opened.SendPacket(opened.Source(), opened.ProvideMode(), packet, time.Second) {
		t.Fatal("the link took no packet once built")
	}
	sent := build.client.sentPackets()
	if len(sent) != 1 || sent[0].source != connect.SourceId(connect.Id(sourceClientId)) ||
		sent[0].provideMode != connectprotocol.ProvideMode_Network || !bytes.Equal(sent[0].packet, packet) {
		t.Fatalf("the link's client was sent %+v", sent)
	}
	build.receive(connect.SourceId(connect.Id(exitClientId)), connectprotocol.ProvideMode_Network, nil, []byte{0x45, 1})
	if reply := <-replies; !bytes.Equal(reply, []byte{0x45, 1}) {
		t.Fatalf("the window heard %x", reply)
	}

	// the exit's route ends: the rules resolve the selector to nothing, so the link names no exit and closes
	_, _, _, changed := opened.Exit()
	source.set(selector, nil)
	select {
	case <-changed:
	case <-guard:
		t.Fatal("the link kept its exit with its route ended")
	}
	if clientId, _, known, _ := opened.Exit(); !known || clientId != (sidecar.Id{}) {
		t.Fatalf("with its route ended the link names %s, known %t", clientId, known)
	}
	select {
	case <-build.client.closed:
	case <-guard:
		t.Fatal("the link's client stayed open with its route ended")
	}
	if opened.SendPacket(opened.Source(), opened.ProvideMode(), packet, time.Second) {
		t.Fatal("the link took a packet with its route ended")
	}
}

// The auto links an exits session never takes: each open refused.
type testUrRefusingLinks struct{}

func (testUrRefusingLinks) OpenLink(ctx context.Context, args *sidecar.SidecarEgressLinkArgs, receive connect.ReceivePacketFunction) (sidecar.SidecarEgressLink, error) {
	return nil, errors.New("an exits session opens no auto link")
}

// The network's overlay block and private suffix, known.
type testUrEgressNetwork struct{}

func (testUrEgressNetwork) Prefixes(ctx context.Context) ([]netip.Prefix, error) {
	return []netip.Prefix{netip.MustParsePrefix("100.80.0.0/16")}, nil
}

func (testUrEgressNetwork) PrivateSuffixes(ctx context.Context) ([]string, error) {
	return []string{"net.ur.example"}, nil
}

// The bridge's exit dialer, the exit answering its own addresses as given.
type testUrExitSessionDialer struct {
	*urFetchExitDialer
	exitAddrs []netip.Addr
}

func (self *testUrExitSessionDialer) ExitAddresses(ctx context.Context, link sidecar.SidecarEgressLink) ([]netip.Addr, bool) {
	if clientId, _, known, _ := link.Exit(); !known || clientId == (sidecar.Id{}) {
		return nil, false
	}
	return self.exitAddrs, true
}

// A session of the sidecar's egress under exits, as web fetch, calendars and connected services open one with the
// policy's selector (web search leaves by auto alone, R-SRCH-4), leaves by the bridge's link to the compute exit: its
// window names the exit, its exit's own addresses are refused, and a dial's first segment leaves by the link's client
// from the sidecar's own client in ProvideMode_Network. Once the exit's route ends, the session refuses what it is asked
// next, closed, and a new session finds no exit, egress_unavailable.
func TestUrFetchExitSessionsLeaveByTheComputeExit(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), urTestTimeout)
	defer cancel()
	published := make(chan struct{}, 8)
	remove, err := sidecartest.InstallTestHooks(nil, func(name string, key string) {
		if name == "bridge_link.publish.after" {
			published <- struct{}{}
		}
	})
	if err != nil {
		t.Fatal(err)
	}
	defer remove()

	networkId, subjectId, sourceClientId := sidecar.NewId(), sidecar.NewId(), sidecar.NewId()
	exitId, exitClientId := sidecar.NewId(), sidecar.NewId()
	exitIdentityKey, exitClientKey := testUrExitKey("session exit"), testUrExitKey("session exit client")
	selector := "tag:exit"
	source := &testUrExitLinkSource{
		links: map[string][]*bridge.BridgeRuleLink{selector: {{
			TargetClientId: exitClientId.Bytes(), TargetSidecarId: exitId.Bytes(),
			TargetIdentityPublicKey: exitIdentityKey.Public().(ed25519.PublicKey), RuleId: bytes.Repeat([]byte{9}, 32), Weight: 1,
		}}},
		decision: device.PostureDecision{State: device.PostureEnforcingNoDocument, NetworkId: networkId.Bytes(), SidecarId: subjectId.Bytes()},
	}
	settings := device.DefaultBridgeSettings()
	settings.LinkSign = func(ctx context.Context, delegation *bridge.WindowDelegation) ([]byte, error) {
		return proto.Marshal(delegation)
	}
	settings.LinkTargetKey = func(ctx context.Context, targetSidecarId connect.Id, targetClientId connect.Id) ([]byte, error) {
		return testUrExitBinding(t, networkId, sidecar.Id(targetSidecarId), sidecar.Id(targetClientId), exitIdentityKey, exitClientKey), nil
	}
	host := newUrBridgeHost(ctx, settings)
	host.setGeneration(&urBridgeGeneration{sourceClientId: connect.Id(sourceClientId)})
	standIn := &testUrExitHost{windowClientId: connect.NewId(), windowKey: testUrExitKey("session window client").Public().(ed25519.PublicKey),
		builds: make(chan *testUrExitBuild, 8)}
	links := &urFetchExitLinks{ctx: ctx, source: source, host: host, settings: settings, log: sidecar.NewNoopLogger(),
		newHost: func(receive connect.ReceivePacketFunction) device.BridgeHost {
			standIn.receive = receive
			return standIn
		}}
	exitAddr := netip.MustParseAddr("203.0.113.9")
	dialer := &testUrExitSessionDialer{urFetchExitDialer: &urFetchExitDialer{links: links}, exitAddrs: []netip.Addr{exitAddr}}
	egress, err := sidecar.NewSidecarEgress(&sidecar.SidecarEgressArgs{
		Ctx: ctx, Links: testUrRefusingLinks{}, Network: testUrEgressNetwork{},
		ExitDialer: func() sidecar.SidecarEgressExitDialer { return dialer },
	})
	if err != nil {
		t.Fatal(err)
	}
	defer egress.Close()

	session, err := egress.Session(ctx, &sidecar.SidecarEgressSessionArgs{Egress: sidecar.AclComputeEgressExits, Exit: selector})
	if err != nil {
		t.Fatal(err)
	}
	defer session.Close()
	if clientId, _ := session.Exit(); clientId != exitClientId || session.Mode() != sidecar.AclComputeEgressExits {
		t.Fatalf("the session leaves by %s under %s", clientId, session.Mode())
	}
	if _, err := session.Check().CheckAll([]netip.Addr{exitAddr}); sidecar.SidecarEgressCodeOf(err) != sidecar.SidecarEgressCodeAddressRefused {
		t.Errorf("the exit's own address: %v", err)
	}
	guard := time.After(urTestTimeout)
	var build *testUrExitBuild
	select {
	case build = <-standIn.builds:
	case <-guard:
		t.Fatal("the session's link was never built")
	}
	select {
	case <-published:
	case <-guard:
		t.Fatal("the session's link was never published")
	}

	// a dial's first segment leaves by the link's client
	site := netip.MustParseAddr("192.0.2.80")
	dialCtx, dialCancel := context.WithCancel(ctx)
	dialed := make(chan error, 1)
	go func() {
		connection, err := session.DialPinned(dialCtx, "page.example", 443, []netip.Addr{site})
		if connection != nil {
			connection.Close()
		}
		dialed <- err
	}()
	var syn testUrExitSend
	for syn.packet == nil {
		select {
		case <-build.client.sends:
		case <-guard:
			t.Fatal("no segment of the dial left by the link")
		}
		for _, sent := range build.client.sentPackets() {
			if len(sent.packet) >= 20 && sent.packet[0]>>4 == 4 && sent.packet[9] == 6 && netip.AddrFrom4([4]byte(sent.packet[16:20])) == site {
				syn = sent
			}
		}
	}
	if syn.source != connect.SourceId(connect.Id(sourceClientId)) || syn.provideMode != connectprotocol.ProvideMode_Network {
		t.Fatalf("the dial's segment left from %v in %v", syn.source, syn.provideMode)
	}
	dialCancel()
	<-dialed

	// the exit's route ends: the link closes its client, the session refuses what it is asked next, and a new one
	// finds no exit
	source.set(selector, nil)
	select {
	case <-build.client.closed:
	case <-guard:
		t.Fatal("the link's client stayed open with its route ended")
	}
	if _, err := session.Resolve(ctx, "page.example"); sidecar.SidecarEgressCodeOf(err) != sidecar.SidecarEgressCodeUnreachable {
		t.Errorf("a lookup with the exit's route ended: %v", err)
	}
	if _, err := session.DialPinned(ctx, "page.example", 443, []netip.Addr{site}); sidecar.SidecarEgressCodeOf(err) != sidecar.SidecarEgressCodeUnreachable {
		t.Errorf("a dial with the exit's route ended: %v", err)
	}
	if _, err := egress.Session(ctx, &sidecar.SidecarEgressSessionArgs{Egress: sidecar.AclComputeEgressExits, Exit: selector}); sidecar.SidecarEgressCodeOf(err) != sidecar.SidecarEgressCodeUnavailable {
		t.Errorf("a session with no exit in force: %v", err)
	}
}
