// The clients a host tells of (bridge_refused_client.go): a contract refused because the state binds its sealed client
// to no device names that client and its delegation's device to the callbacks, at each refusal; one whose client the
// state gives another device, whose delegation does not verify, or that passes names none. The refusals of a client a later
// state binds to that device leave the principal_mismatch alarm, and no others do. A link that was refused or got no
// session names its target's device, within a bound, and a device that paired again is dialed at its new client.

package device_test

import (
	"context"
	"crypto/ed25519"
	"slices"
	"testing"
	"testing/synctest"
	"time"

	"google.golang.org/protobuf/proto"

	"github.com/urnetwork/connect"
	"github.com/urnetwork/connect/protocol"

	"github.com/urnetwork/sidecar/device"
	"github.com/urnetwork/sidecar/protocol/bridge"
	"github.com/urnetwork/sidecar/sidecartest"
)

// The laptop's VPN component after the laptop paired again: its contracts are sealed to the laptop's new client, which
// no state of the host binds, under a delegation the laptop's forwarding key signed.
func TestARefusedContractTellsTheClientNoDeviceHas(t *testing.T) {
	test := newForwardStateTest(t)
	type told struct {
		clientId  connect.Id
		sidecarId connect.Id
	}
	heard := []told{}
	remove := test.bridge.AddRefusedClientCallback(func(clientId connect.Id, subjectSidecarId connect.Id) {
		heard = append(heard, told{clientId: clientId, sidecarId: subjectSidecarId})
	})

	networkId := connect.Id(test.log.NetworkId())
	delegation := principalTestDelegation()
	delegation.NetworkId = networkId[:]
	delegation.TargetSidecarId = test.bridge.Decision().SidecarId
	delegation.NotAfterMs = egressTestTimeMs + 24*egressTestHourMs
	signed := forwardTestSigned(t, delegation)
	admits := func(contractSeed byte, sealedSubject connect.Id, delegationBytes []byte) bool {
		contract := principalTestContractOf(contractSeed, delegationBytes)
		return test.bridge.VerifyPrincipalForTest(contract.sourceId, contract.sessionKey, networkId, sealedSubject, contract.delegation) != nil
	}

	if !admits(1, sidecartest.BridgeFixtureClientId(egressTestUntagged), signed) {
		t.Fatal("the laptop's own client was refused")
	}
	if admits(2, sidecartest.BridgeFixtureClientId(egressTestTagged), signed) {
		t.Fatal("another device's client was admitted")
	}
	newClientId := sidecartest.BridgeFixtureClientId(0x7F)
	flipped := slices.Clone(signed)
	flipped[len(flipped)-1] ^= 1
	if admits(3, newClientId, flipped) || admits(4, connect.Id{}, signed) {
		t.Fatal("a delegation that does not verify, or a contract sealed to no client, was admitted")
	}
	if len(heard) != 0 {
		t.Fatalf("told of %v before a client no device has", heard)
	}

	want := told{clientId: newClientId, sidecarId: connect.Id(sidecartest.BridgeFixtureSidecarId(egressTestUntagged))}
	if admits(5, newClientId, signed) || admits(6, newClientId, signed) {
		t.Fatal("a client no device has was admitted")
	}
	if !slices.Equal(heard, []told{want, want}) {
		t.Fatalf("told of %v, want %v at each of two refusals", heard, want)
	}
	remove()
	if admits(7, newClientId, signed); len(heard) != 2 {
		t.Fatalf("a removed callback was told: %v", heard)
	}
}

// The status after a laptop that paired again was refused and then bound: the first refusals, made before the state knew
// its new client, raise no standing principal_mismatch, while the alarm stands for a client no state binds, for one a
// state gives another device than its delegation's, and for refusals past the count the hook keeps apart.
func TestARefusedClientLaterBoundLeavesThePrincipalMismatchAlarm(t *testing.T) {
	const pairedSeed, strangerSeed, siblingSeed, pastSeed = 0x7F, 0x7E, 0x7D, 0x7C
	alarmed := func(test *stateTest) bool {
		return slices.ContainsFunc(test.bridge.Status().Alarms, func(alarm device.BridgeAlarm) bool {
			return alarm.Kind == device.BridgeAlarmPrincipalMismatch
		})
	}
	// opens a contract sealed to the client of seed under the untagged subject's delegation
	admits := func(test *stateTest, seed byte) bool {
		networkId := connect.Id(test.log.NetworkId())
		delegation := principalTestDelegation()
		delegation.NetworkId = networkId[:]
		delegation.TargetSidecarId = test.bridge.Decision().SidecarId
		delegation.NotAfterMs = egressTestTimeMs + 24*egressTestHourMs
		contract := principalTestContractOf(seed, forwardTestSigned(t, delegation))
		return test.bridge.VerifyPrincipalForTest(contract.sourceId, contract.sessionKey, networkId,
			sidecartest.BridgeFixtureClientId(seed), contract.delegation) != nil
	}
	// the next state, each subject's further clients beside its first
	bind := func(test *stateTest, clients map[byte][]byte) {
		fixture := dispositionTestFixture()
		for i, subject := range fixture.Subjects {
			fixture.Subjects[i].Clients = append([]byte{subject.Sidecar}, clients[subject.Sidecar]...)
		}
		state, stateLog := test.log.State(fixture.Bytes(), true)
		state.Identities = stateTestIdentities(fixture)
		forwardTestIdentities(state.Identities, fixture)
		state.DaemonListeners = egressTestListeners
		if err := test.bridge.SetState(state, stateLog); err != nil {
			t.Fatal(err)
		}
	}

	test := newForwardStateTest(t)
	if alarmed(test) {
		t.Fatal("an alarm before any refusal")
	}
	if admits(test, pairedSeed) || admits(test, pairedSeed) || !alarmed(test) {
		t.Fatal("a client no state binds was admitted, or raised no alarm")
	}
	bind(test, map[byte][]byte{egressTestUntagged: {pairedSeed}})
	if !admits(test, pairedSeed) || alarmed(test) {
		t.Error("the client its device paired again as is refused, or its first refusals still alarm")
	}
	if admits(test, siblingSeed) || !alarmed(test) {
		t.Error("another client no state binds was admitted, or raised no alarm")
	}
	bind(test, map[byte][]byte{egressTestUntagged: {pairedSeed}, egressTestTagged: {siblingSeed}})
	if !alarmed(test) || admits(test, siblingSeed) {
		t.Error("the alarm of a client that is another device's than its delegation's left, or the client was admitted")
	}

	// two refused clients, and room for one
	bounded := newStateTestWithSettings(t, dispositionTestFixture(), true, func(settings *device.BridgeSettings) {
		settings.RefusedClientMaxCount = 1
	})
	bind(bounded, nil)
	if admits(bounded, strangerSeed) || admits(bounded, pastSeed) || !alarmed(bounded) {
		t.Fatal("clients no state binds were admitted, or raised no alarm")
	}
	bind(bounded, map[byte][]byte{egressTestUntagged: {strangerSeed, pastSeed}})
	if !admits(bounded, pastSeed) || !alarmed(bounded) {
		t.Error("a client past the count is refused once bound, or its refusal was taken for a known one's")
	}
}

// A link whose contract carries another client key than the target's binding names, as after the target paired again,
// names the target's device to the callbacks before it is reported down, at most once a LinkDownTimeout. A contract that
// passes names nobody, and neither does the link of an app host, whose client key the rules pin themselves.
func TestAFailedDestinationCheckTellsTheLinksDevice(t *testing.T) {
	fixture := routeTestFixture()
	// one entry with a link, so that the bridge's one link is its target's
	fixture.Entries = fixture.Entries[:3]
	test := newRouteTest(t, fixture, nil)
	links := test.bridge.LinksForTest()
	const link = device.BridgeLinkId(1)
	// told and down are both written on the links' goroutine, told first
	told := []connect.Id{}
	downs := make(chan device.BridgeLinkId, 16)
	remove := test.bridge.AddRefusedTargetCallback(func(targetSidecarId connect.Id) {
		told = append(told, targetSidecarId)
	})
	links.AddDownCallback(func(link device.BridgeLinkId) {
		downs <- link
	})
	test.awaitLink(routeTestTcp(routeTestSource, "100.80.1.4", 443))
	if !links.SealForTest(link) {
		t.Fatal("the target's link is not the bridge's first")
	}
	clientId, clientKey := sidecartest.BridgeFixtureClientId(4), linkTestClientKey(4).Public().(ed25519.PublicKey)
	if allowed, _ := links.DestinationAllowedForTest(link, clientId, clientKey); !allowed {
		t.Fatal("the target's own client was refused")
	}
	awaitDown := func(downs <-chan device.BridgeLinkId) {
		t.Helper()
		ctx, cancel := context.WithTimeout(context.Background(), sidecartest.Scaled(time.Minute))
		defer cancel()
		select {
		case <-downs:
		case <-ctx.Done():
			t.Fatal("the link was not reported down")
		}
	}
	refuse := func() {
		t.Helper()
		if allowed, built := links.DestinationAllowedForTest(link, clientId, linkTestClientKey(5).Public().(ed25519.PublicKey)); allowed || !built {
			t.Fatalf("another client key: allowed %t, built %t", allowed, built)
		}
		awaitDown(downs)
	}
	deviceId := connect.Id(sidecartest.BridgeFixtureSidecarId(4))
	refuse()
	refuse()
	if !slices.Equal(told, []connect.Id{deviceId}) {
		t.Fatalf("told of %v after two refusals at once, want %v once", told, deviceId)
	}
	test.clock.Advance(device.DefaultBridgeSettings().LinkDownTimeout)
	refuse()
	if !slices.Equal(told, []connect.Id{deviceId, deviceId}) {
		t.Fatalf("told of %v once the link's down time had passed, want %v twice", told, deviceId)
	}
	remove()
	test.clock.Advance(device.DefaultBridgeSettings().LinkDownTimeout)
	if refuse(); len(told) != 2 {
		t.Fatalf("a removed callback was told: %v", told)
	}

	pinned := newLinkTest(t, nil)
	pinnedTold := 0
	pinned.manager.AddTargetRefusedCallback(func(device.BridgeLinkTarget) {
		pinnedTold += 1
	})
	target := linkTestAppHostTarget(4)
	pinnedLink := pinned.manager.Retain([]device.BridgeLinkTarget{target})[target][0].Link
	pinned.open(pinnedLink)
	if allowed, _ := pinned.manager.DestinationAllowedForTest(pinnedLink, target.ClientId, linkTestClientKey(5).Public().(ed25519.PublicKey)); allowed {
		t.Fatal("a substituted host key was allowed")
	}
	if awaitDown(pinned.downs); pinnedTold != 0 {
		t.Fatal("an app host's link asked for a binding the rules do not read")
	}
}

// A device this host dials paired again. Its first client keeps the key it had, so no destination check fails: the
// first failure of each other kind, on a link that had a session and on one that got none, names the device to the
// callbacks, and once the state names its new client, as the sidecar role's next one does, the next packet is carried
// to that client.
func TestADevicePairedAgainIsDialedAtItsNewClientAfterEachFailure(t *testing.T) {
	const link = device.BridgeLinkId(1)
	const deviceSeed, pairedSeed = byte(4), byte(14)
	settings := device.DefaultBridgeSettings()
	for _, failure := range []struct {
		name string
		// whether the link had a session with the first client
		sealed bool
		fail   func(test *routeTest, links *device.BridgeLinkManager) bool
	}{
		{name: "a refused contract", sealed: true, fail: func(test *routeTest, links *device.BridgeLinkManager) bool {
			return links.RefuseContractForTest(link, protocol.ContractError_NoPermission)
		}},
		{name: "no session in the connect timeout", fail: func(test *routeTest, links *device.BridgeLinkManager) bool {
			test.awaitTimerAt(test.clock.Now().Add(settings.LinkConnectTimeout))
			test.clock.Advance(settings.LinkConnectTimeout)
			return true
		}},
		{name: "a later window client without a session", sealed: true, fail: func(test *routeTest, links *device.BridgeLinkManager) bool {
			return links.EncryptionEventForTest(link, connect.EncryptionEventEstablishFailed)
		}},
	} {
		fixture := routeTestFixture()
		// one entry with a link, so that the bridge's one link is its target's
		fixture.Entries = fixture.Entries[:3]
		test := newRouteTest(t, fixture, func(settings *device.BridgeSettings) {
			// the bindings of both clients, each the device's under its one identity key
			settings.LinkTargetKey = func(ctx context.Context, targetSidecarId connect.Id, targetClientId connect.Id) ([]byte, error) {
				identityKey := sidecartest.BridgeFixtureIdentityKey(deviceSeed)
				return linkTestSignedBinding(t, routeTestNetworkId, targetClientId[1], identityKey, func(body *bridge.SidecarIdentityBinding) {
					body.SidecarId = sidecartest.BridgeFixtureSidecarId(deviceSeed)
					body.IdentityPublicKey = sidecartest.SigningKeyOf(identityKey).PublicKey()
				}), nil
			}
		})
		links := test.bridge.LinksForTest()
		told := make(chan connect.Id, 16)
		test.bridge.AddRefusedTargetCallback(func(targetSidecarId connect.Id) {
			told <- targetSidecarId
		})
		packet := routeTestTcp(routeTestSource, "100.80.1.4", 443)
		if client := test.awaitLink(packet); client.Target != sidecartest.BridgeFixtureClientId(deviceSeed) {
			t.Fatalf("%s: the first link reaches %v", failure.name, client.Target)
		}
		if failure.sealed && !links.EncryptionEventForTest(link, connect.EncryptionEventSealed) {
			t.Fatalf("%s: the target's link is not the bridge's first", failure.name)
		}
		if !failure.fail(test, links) {
			t.Fatalf("%s: the link has no build", failure.name)
		}
		func() {
			ctx, cancel := context.WithTimeout(context.Background(), sidecartest.Scaled(time.Minute))
			defer cancel()
			select {
			case deviceId := <-told:
				if deviceId != connect.Id(sidecartest.BridgeFixtureSidecarId(deviceSeed)) {
					t.Fatalf("%s: told of %v", failure.name, deviceId)
				}
			case <-ctx.Done():
				t.Fatalf("%s: nobody was told of the link's device", failure.name)
			}
		}()

		rules := fixture.Rules()
		pairedClientId := sidecartest.BridgeFixtureClientId(pairedSeed)
		rules.Entries[2].Links[0].TargetClientId = pairedClientId.Bytes()
		ruleBytes, err := proto.MarshalOptions{Deterministic: true}.Marshal(rules)
		if err != nil {
			t.Fatal(err)
		}
		paired := proto.CloneOf(test.bridge.Decision().BridgeState)
		paired.Rules = ruleBytes
		if err := test.bridge.SetState(paired, nil); err != nil {
			t.Fatal(err)
		}
		if client := test.awaitLink(packet); client.Target != pairedClientId {
			t.Fatalf("%s: the packet went to %v after the state named %v", failure.name, client.Target, pairedClientId)
		}
	}
}

// A device that is only away. Its link gets no session, which names it once the connect timeout passed and not before;
// with nothing more to carry, the link names it no more. While packets come it is named again, since it may come back as
// another client, but never more than once a LinkDownTimeout, whether every packet's contract and establishment fails or
// nothing at all is heard.
func TestALinkToADeviceThatIsAwayAsksWithinItsBound(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		settings := device.DefaultBridgeSettings()
		test := newLinkTest(t, func(edited *device.BridgeSettings) {
			// the passes of a bridge outside tests, which see the later packets
			edited.ClockCheckInterval = settings.ClockCheckInterval
		})
		// written on the manager's goroutine, read once that waits
		told := 0
		test.manager.AddTargetRefusedCallback(func(target device.BridgeLinkTarget) {
			if target != linkTestTarget(4) {
				t.Errorf("told of %v", target)
			}
			told += 1
		})
		link := test.link(4)
		test.manager.RouteForTest(link)
		synctest.Wait()
		send := func() {
			t.Helper()
			if _, route := test.manager.RouteForTest(link); route != "client" {
				t.Fatalf("the link routes %s", route)
			}
			synctest.Wait()
		}
		advance := func(timeout time.Duration) {
			test.clock.Advance(timeout)
			synctest.Wait()
		}

		send()
		test.manager.EncryptionEventForTest(link, connect.EncryptionEventEstablishFailed)
		advance(settings.LinkConnectTimeout - time.Nanosecond)
		if told != 0 {
			t.Fatalf("told %d times before the link's time for a session passed", told)
		}
		advance(time.Nanosecond)
		if told != 1 {
			t.Fatalf("told %d times once the connect timeout passed, want once", told)
		}
		for range 4 {
			advance(settings.LinkDownTimeout)
		}
		if told != 1 {
			t.Fatalf("told %d times though the link carried nothing more, want once", told)
		}

		const packetInterval = 5 * time.Second
		const packetCount = 60
		bound := int(packetCount * packetInterval / settings.LinkDownTimeout)
		for _, failing := range []bool{true, false} {
			before := told
			for range packetCount {
				send()
				if failing {
					test.manager.EncryptionEventForTest(link, connect.EncryptionEventEstablishFailed)
					test.manager.RefuseContractForTest(link, protocol.ContractError_NoPermission)
					synctest.Wait()
				}
				advance(packetInterval)
			}
			if count := told - before; count < 2 || bound < count {
				t.Fatalf("told %d times over %d packets, failing %t, want again and at most %d times", count, packetCount, failing, bound)
			}
		}
	})
}

// A device that was removed while its link had a session, and pairs again some time later. The refusal names it, when it
// has no other client yet, and the window client's next try may be minutes away. While packets come it is named again,
// within the same bound as a device that is away, and without one it isn't; a granted contract or a session ends that.
func TestALinkRefusedAfterItsSessionAsksWhilePacketsCome(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		settings := device.DefaultBridgeSettings()
		test := newLinkTest(t, func(edited *device.BridgeSettings) {
			edited.ClockCheckInterval = settings.ClockCheckInterval
		})
		// written on the manager's goroutine, read once that waits
		told := 0
		test.manager.AddTargetRefusedCallback(func(target device.BridgeLinkTarget) {
			if target != linkTestTarget(4) {
				t.Errorf("told of %v", target)
			}
			told += 1
		})
		link := test.link(4)
		test.manager.RouteForTest(link)
		synctest.Wait()
		send := func() {
			t.Helper()
			if _, route := test.manager.RouteForTest(link); route != "client" {
				t.Fatalf("the link routes %s", route)
			}
			synctest.Wait()
		}
		advance := func(timeout time.Duration) {
			test.clock.Advance(timeout)
			synctest.Wait()
		}
		const packetInterval = 5 * time.Second
		const packetCount = 60
		bound := int(packetCount * packetInterval / settings.LinkDownTimeout)
		packets := func() int {
			t.Helper()
			before := told
			for range packetCount {
				send()
				advance(packetInterval)
			}
			return told - before
		}

		send()
		test.manager.EncryptionEventForTest(link, connect.EncryptionEventSealed)
		if count := packets(); count != 0 {
			t.Fatalf("told %d times while the link had its session, want never", count)
		}
		for _, each := range []struct {
			name string
			fail func() bool
			heal func() bool
		}{
			{name: "a refused contract, then a session", fail: func() bool {
				return test.manager.RefuseContractForTest(link, protocol.ContractError_NoPermission)
			}, heal: func() bool { return test.manager.EncryptionEventForTest(link, connect.EncryptionEventSealed) }},
			{name: "a failed session, then a contract", fail: func() bool {
				return test.manager.EncryptionEventForTest(link, connect.EncryptionEventEstablishFailed)
			}, heal: func() bool { return test.manager.GrantContractForTest(link) }},
		} {
			before := told
			if !each.fail() {
				t.Fatalf("%s: the link has no build", each.name)
			}
			synctest.Wait()
			for range 4 {
				advance(settings.LinkDownTimeout)
			}
			if count := told - before; count != 1 {
				t.Fatalf("%s: told %d times though the link carried nothing more, want once", each.name, count)
			}
			if count := packets(); count < 2 || bound < count {
				t.Fatalf("%s: told %d times over %d packets, want again and at most %d times", each.name, count, packetCount, bound)
			}
			if !each.heal() {
				t.Fatalf("%s: the link lost its build", each.name)
			}
			if count := packets(); count != 0 {
				t.Fatalf("%s: told %d times once the link was whole, want never", each.name, count)
			}
		}
	})
}

// A phone's bridge takes no ClockCheckInterval, so no pass comes to see the packets sent to a link that has no session or
// whose latest failed: a packet brings one itself, no more often than the target may be told of again, and without a
// packet the target is told of no more.
func TestAPhonesFailingLinkAsksWhilePacketsCome(t *testing.T) {
	for _, each := range []struct {
		name string
		// whether the link had its session before it failed
		sealed bool
	}{
		{name: "a device that is away"},
		{name: "a refused contract after the session", sealed: true},
	} {
		synctest.Test(t, func(t *testing.T) {
			settings := device.MobileBridgeSettings()
			test := newLinkTest(t, func(edited *device.BridgeSettings) {
				edited.ClockCheckInterval = settings.ClockCheckInterval
			})
			// written on the manager's goroutine, read once that waits
			told := 0
			test.manager.AddTargetRefusedCallback(func(target device.BridgeLinkTarget) {
				if target != linkTestTarget(4) {
					t.Errorf("%s: told of %v", each.name, target)
				}
				told += 1
			})
			link := test.link(4)
			test.manager.RouteForTest(link)
			synctest.Wait()
			send := func() {
				t.Helper()
				if _, route := test.manager.RouteForTest(link); route != "client" {
					t.Fatalf("%s: the link routes %s", each.name, route)
				}
				synctest.Wait()
			}
			advance := func(timeout time.Duration) {
				test.clock.Advance(timeout)
				synctest.Wait()
			}

			send()
			if each.sealed {
				test.manager.EncryptionEventForTest(link, connect.EncryptionEventSealed)
				test.manager.RefuseContractForTest(link, protocol.ContractError_NoPermission)
				synctest.Wait()
			} else {
				advance(settings.LinkConnectTimeout)
			}
			if told != 1 {
				t.Fatalf("%s: told %d times as the link failed, want once", each.name, told)
			}
			for range 4 {
				advance(settings.LinkDownTimeout)
			}
			if told != 1 {
				t.Fatalf("%s: told %d times though the link carried nothing more, want once", each.name, told)
			}

			const packetInterval = 5 * time.Second
			const packetCount = 60
			for range packetCount {
				send()
				advance(packetInterval)
			}
			if count, want := told-1, int(packetCount*packetInterval/settings.LinkDownTimeout); count != want {
				t.Fatalf("%s: told %d times over %d packets, want %d", each.name, count, packetCount, want)
			}

			// a session ends it
			before := told
			test.manager.EncryptionEventForTest(link, connect.EncryptionEventSealed)
			for range packetCount {
				send()
				advance(packetInterval)
			}
			if told != before {
				t.Fatalf("%s: told %d times once the link had its session, want never", each.name, told-before)
			}
		})
	}
}

// On a real window client, the platform's refusal of a contract to the target, as to a client that is gone, names the
// link's target before the link is reported down.
func TestAContractThePlatformRefusesTellsTheLinksTarget(t *testing.T) {
	test, host := newGeneratorTest(t, time.UnixMilli(linkTestTimeMs).Add(7*24*time.Hour))
	// told and down are both written on the links' goroutine, told first
	told := []device.BridgeLinkTarget{}
	test.manager.AddTargetRefusedCallback(func(target device.BridgeLinkTarget) {
		told = append(told, target)
	})
	link, window, err := test.buildWindow(host, 4)
	if err != nil {
		t.Fatal(err)
	}
	target := linkTestTarget(4)
	window.ContractManager().CreateContract(connect.ContractKey{Destination: connect.DestinationId(target.ClientId)}, 0, 0)
	refusal := protocol.ContractError_NoPermission
	resultBytes, err := proto.Marshal(&protocol.CreateContractResult{Error: &refusal})
	if err != nil {
		t.Fatal(err)
	}
	host.inner.control.answer(0, []*protocol.Frame{{MessageType: protocol.MessageType_TransferCreateContractResult, MessageBytes: resultBytes}}, nil)
	if down := test.awaitDown(); down != link || !slices.Equal(told, []device.BridgeLinkTarget{target}) {
		t.Fatalf("link %d down, told of %v, want %d and its target once", down, told, link)
	}
}
