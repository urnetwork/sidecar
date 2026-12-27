//go:build !sidecar_http && !sidecar_page && !js && !ios_extension

// Exercise the one-receiver store probe and its daemon, custody, island and enrollment restrictions.
package sidecar

import (
	"bytes"
	"errors"
	"testing"

	"github.com/urnetwork/sidecar/protocol"
	"github.com/urnetwork/sidecar/protocol/bridge"
)

// An authenticated paired route must not reduce a nonce to a cache key or treat a phone as a daemon.
func TestMailStoreCandidatePairedService(t *testing.T) {
	for _, consented := range []bool{false, true} {
		pair, receiver := newMailRemoteAppsTestPair(t, consented)
		instance, _, _ := enrolledInstance(t)
		daemon := newTestStorageSidecar(t, instance, receiver.device)
		daemon.setStorageLimits(&QuotaLimits{Tier: storageTierCommunity})
		defer daemon.RegisterStorageStatusSource("test-space", func(state *SidecarStorageState) { state.FreeBytes = 16384 })()
		receiver.client.sidecar = daemon
		receiver.client.settings.Profile = MailHostProfileDaemon
		request := &mailStoreCandidateRequest{SidecarId: receiver.device, Nonce: bytes.Repeat([]byte{5}, 16)}
		read := func() (*mailStoreCandidateReply, error) {
			remote, err := pair.paired.client.remoteFor(t.Context())
			if err != nil || remote == nil {
				return nil, ErrMailRemoteRefused
			}
			data, err := mailRemoteJson(request)
			if err != nil {
				return nil, err
			}
			reply, err := remote.send(t.Context(), MailRemoteCallStoreCandidate, data)
			if err != nil {
				return nil, err
			}
			value := &mailStoreCandidateReply{}
			return value, mailRemoteReplyInto(reply, value)
		}
		answer, err := read()
		if !consented {
			if !errors.Is(err, ErrMailVaultNotConsented) {
				t.Fatal("a nonconsented peer saw disk availability", err)
			}
			continue
		}
		if err != nil || !request.matches(answer) || answer.FreeBytes != 16384 {
			t.Fatal("eligible receiver did not answer", err)
		}
		request.Nonce[0]++
		if request.matches(answer) {
			t.Fatal("replayed a prior visit")
		}
		request.SidecarId = NewId()
		if _, err := read(); err == nil {
			t.Fatal("another receiver answered")
		}
		request.SidecarId = receiver.device
		receiver.client.settings.Profile = MailHostProfileAndroid
		if _, err := read(); err == nil {
			t.Fatal("a phone was eligible")
		}
		receiver.client.settings.Profile = MailHostProfileDaemon
		// Local Pro follows Community. Legacy Pro without a storage answer,
		// hosted Pro, Team and an unknown plan all withhold the observation.
		daemon.setStorageLimits(&QuotaLimits{Tier: storageTierPro, Limits: map[string]int64{storageLimitsHostedKey: 0}})
		if answer, err := read(); err != nil || !request.matches(answer) {
			t.Fatal("a local Pro island did not answer", err)
		}
		for _, limits := range []*QuotaLimits{
			{Tier: storageTierPro},
			{Tier: storageTierPro, Limits: map[string]int64{storageLimitsHostedKey: -1}},
			{Tier: storageTierPro, Limits: map[string]int64{storageLimitsHostedKey: 1}},
			{Tier: storageTierTeam, Limits: map[string]int64{storageLimitsHostedKey: 0}},
			{},
		} {
			daemon.setStorageLimits(limits)
			if _, err := read(); err == nil {
				t.Fatal("a hosted or unknown store was eligible")
			}
		}
		daemon.setStorageLimits(&QuotaLimits{Tier: storageTierCommunity})
		pair.link.set(false, true)
		if _, err := read(); err == nil {
			t.Fatal("cached a candidate offline")
		}
		pair.link.set(true, false)
		if _, err := read(); err == nil {
			t.Fatal("answered after unpairing")
		}
	}
}

// The mailbox member's own standing pair asks too, though nobody consents a paired admission (D-ACL-29), and learns only
// the candidate's answer: the calls that ask for consent still refuse it. An unpaired one, a suspended one and another
// member's pair learn nothing.
func TestMailStoreCandidateAnswersTheMembersOwnPair(t *testing.T) {
	receiver := newMailBurnerTestWorld(t)
	instance, _, _ := enrolledInstance(t)
	daemon := newTestStorageSidecar(t, instance, receiver.device)
	daemon.setStorageLimits(&QuotaLimits{Tier: storageTierCommunity})
	defer daemon.RegisterStorageStatusSource("test-space", func(state *SidecarStorageState) { state.FreeBytes = 16384 })()
	receiver.client.sidecar = daemon
	receiver.client.settings.Profile = MailHostProfileDaemon
	fixture := receiver.repos.fixture
	pairOf := func(memberId Id) Id {
		pairId := fixture.device(memberId, receiver.device.Bytes())
		fixture.view.sidecars[pairId].Row.Capabilities = uint32(bridge.SidecarCapability_SIDECAR_CAPABILITY_PAIRED)
		return pairId
	}
	ownId, unpairedId, suspendedId, otherId := pairOf(receiver.member), pairOf(receiver.member), pairOf(receiver.member), pairOf(fixture.member(bridge.MemberRole_MEMBER_ROLE_OWNER))
	fixture.view.sidecars[unpairedId].Row.RevokedAt = fixture.next()
	fixture.rows.Suspensions = append(fixture.rows.Suspensions, &protocol.AclSuspension{Subject: suspendedId.Bytes(), SuspendId: NewId().Bytes()})
	receiver.repos.rebuild()
	engine := NewAclEngine(receiver.device, nil, nil, nil)
	if err := engine.Install(receiver.repos.state(), nil); err != nil {
		t.Fatal(err)
	}
	binding, _, err := receiver.client.bound()
	if err != nil {
		t.Fatal(err)
	}
	bound := *binding
	bound.Engine = engine
	receiver.client.Bind(&bound)
	ask := func(peerId Id) (*mailStoreCandidateReply, *mailStoreCandidateRequest, error) {
		request := &mailStoreCandidateRequest{SidecarId: receiver.device, Nonce: bytes.Repeat([]byte{7}, 16)}
		ctx := WithStoragePeer(t.Context(), &StoragePeer{NetworkId: testNetworkId, ClientId: NewId(), SidecarId: peerId, Class: StoragePeerPaired})
		if peerId == ownId {
			if err := receiver.client.remotePeerConsented(ctx); !errors.Is(err, ErrMailVaultNotConsented) {
				t.Errorf("a pair is consented: %v", err)
			}
		}
		answer, err := receiver.client.serveStoreCandidate(ctx, request)
		return answer, request, err
	}
	if answer, request, err := ask(ownId); err != nil || !request.matches(answer) || answer.FreeBytes != 16384 {
		t.Errorf("the member's own pair: %+v: %v", answer, err)
	}
	for name, peerId := range map[string]Id{"unpaired": unpairedId, "suspended": suspendedId, "another member's": otherId, "unknown": NewId()} {
		if _, _, err := ask(peerId); !errors.Is(err, ErrMailVaultNotConsented) {
			t.Errorf("%s: %v", name, err)
		}
	}
}

// The service's profile and compiled leg are independent. Both must permit hosting.
func TestMailStoreCandidateRequiresAvailableDaemon(t *testing.T) {
	id := NewId()
	request := &mailStoreCandidateRequest{SidecarId: id, Nonce: make([]byte, 16)}
	status := &SidecarStorageState{Mode: string(StorageModeIsland), HolderThis: true, HolderId: &id, FreeBytes: 64}
	refuse := func(profile MailHostProfile, app bool) {
		t.Helper()
		if _, err := request.answer(id, profile, app, status); !errors.Is(err, ErrMailRemoteRefused) {
			t.Fatal("ineligible store answered")
		}
	}
	refuse(MailHostProfileIos, false)
	refuse(MailHostProfileDaemon, true)
	status.Full = true
	refuse(MailHostProfileDaemon, false)
	status.Full = false
	status.Clearable = true
	refuse(MailHostProfileDaemon, false)
	status.Clearable = false
	status.FreeBytes = 0
	refuse(MailHostProfileDaemon, false)
	status.FreeBytes = 64
	request.Nonce = request.Nonce[:15]
	refuse(MailHostProfileDaemon, false)
}

// Neither an Admin, a paired-only signer, nor a second designation can use this setup entry.
func TestMailStoreCandidateOnlyBeforeTheFirstDesignation(t *testing.T) {
	net := newTestConfigNet(t)
	admin := net.admitAdmin("mail setup")
	paired := net.admitPaired("paired")
	available := func(signer Id) bool { return mailStoreOwner(net.log.State(), signer, net.timeMs) }
	if !available(net.owner.sidecarId) || available(admin.sidecarId) || available(paired.sidecarId) {
		t.Fatal("incorrect setup role")
	}
	first := net.device("holder", net.ownerMemberId)
	net.admitDevice(net.owner, first, 0)
	net.mustPost(net.owner, bridge.SignedType_SIGNED_INDEXER_SET, net.storeIndexerSet(first))
	if available(net.owner.sidecarId) {
		t.Fatal("offered a move as a new designation")
	}
}
