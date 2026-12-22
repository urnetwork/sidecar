//go:build !sidecar_http && !sidecar_page && !js && !ios_extension

// Exercise the one-receiver store probe and its daemon, custody, island and enrollment restrictions.
package sidecar

import (
	"bytes"
	"errors"
	"testing"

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
