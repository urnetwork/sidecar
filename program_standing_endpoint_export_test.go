//go:build !ios_extension && !sidecar_http && !js && !ios && !android && !sdk_mobile_bind

// The enrolled standing review's test host. Only the instance, signer and compute
// components needed to read the synthetic vault and render the card are opened.

package sidecar

import (
	"bytes"
	"crypto/sha256"
	"testing"
	"time"

	"github.com/urnetwork/sidecar/protocol"
)

// EnrolledStandingHostForTest binds the record fixture's identity to a memory
// keychain. The Sidecar builds its own record and signs through Sidecar.Sign.
func EnrolledStandingHostForTest(t *testing.T, writer Id, seed []byte, clock Clock) *Sidecar {
	t.Helper()
	return enrolledStandingHost(t, NewId(), writer, seed, clock)
}

// A distinct local keychain and client key for each device, even on the same network.
func enrolledStandingHost(t *testing.T, network, writer Id, seed []byte, clock Clock) *Sidecar {
	t.Helper()
	return enrolledStandingHostOn(t, network, writer, seed, clock, newInstanceOn(t, NewSidecarMemoryBackend(), newFakeKeyStore()))
}

func enrolledStandingHostOn(t *testing.T, network, writer Id, seed []byte, clock Clock, instance *SidecarInstance) *Sidecar {
	t.Helper()
	if err := instance.Unlock(testPass); err != nil {
		t.Fatal(err)
	}
	client := NewId()
	if _, err := instance.createKeychain(network); err != nil {
		t.Fatal(err)
	}
	secrets := instance.secrets(network, sidecarCoreSecretsNamespace)
	keys := &sidecarIdentityKeys{identitySeed: bytes.Clone(seed), clientKeySeed: testConfigDeviceKey("standing review client " + writer.String()).Seed()}
	defer keys.erase()
	binding, err := NewSidecarIdentityBinding(&SidecarIdentityBinding{
		NetworkId: network, SidecarId: writer, ClientId: client, Generation: 1, IssuedAt: clock.Now(),
	}, keys.identitySeed, keys.clientKeySeed)
	if err != nil {
		t.Fatal(err)
	}
	identity, err := persistSidecarIdentity(secrets, keys, binding)
	if err != nil {
		t.Fatal(err)
	}
	if err := instance.RecordNetwork(SidecarNetworkRecord{
		NetworkId: network, SidecarId: writer, ClientId: client, ConnectInstanceId: NewId(), Generation: 1,
	}); err != nil {
		t.Fatal(err)
	}
	return standingHostFromIdentity(t, instance, identity, clock)
}

func standingHostFromIdentity(t *testing.T, instance *SidecarInstance, identity *SidecarIdentity, clock Clock) *Sidecar {
	t.Helper()
	network := identity.NetworkId
	secrets := instance.secrets(network, sidecarCoreSecretsNamespace)
	settings := DefaultSidecarSettings()
	settings.Clock = clock
	host := &Sidecar{
		ctx: t.Context(), instance: instance, networkId: &network, identity: identity, coreSecrets: secrets,
		lifecycle: sidecarLifecycle{state: SidecarStateOffline, generation: 1},
		settings:  settings, clock: clock, log: NewNoopLogger(),
	}

	// Use the signed policy vector and its test root. There is no policy fetcher.
	authority := newTestAttestKeys(t)
	document := testAttestPolicyDocument(t)
	policy, err := NewComputePolicyStore(&ComputePolicyStoreArgs{
		Store: storeOf(t, instance, network, computePolicyStoreClass), Settings: DefaultAttestSettings(),
		Verifier: authority.verifier(false), Clock: clock,
		releaseGiven: true, releaseDocument: document,
		releaseSignature: testAttestSign(t, authority.policy, ComputePolicyNamespace, document),
	})
	if err != nil || policy.Newest() == nil || !policy.Newest().Current(clock.Now()) {
		t.Fatalf("synthetic policy verification: %v", err)
	}
	registrations := []*sidecarComputeRegistration{
		newSidecarComputeRegistration(computeAttestComponentName, func(*Sidecar) (*ComputeAttest, error) {
			return &ComputeAttest{store: policy}, nil
		}, nil),
	}
	for _, registration := range sidecarComputeRegistrations {
		switch registration.name {
		case computeDisclosureComponentName, programStandingComponentName, programSharesComponentName:
			registrations = append(registrations, registration)
		}
	}
	components := newSidecarComputeComponents(host, registrations)
	host.compute.Store(components)
	t.Cleanup(func() {
		components.close()
		if host.effectLookup(SidecarActionProgramSchedule) != nil {
			t.Error("the closed component retained its schedule lookup")
		}
	})
	if host.effectLookup(SidecarActionProgramSchedule) == nil {
		t.Fatal("the registered standing component did not install its schedule lookup")
	}
	return host
}

// RenderStandingReviewForTest gives the real renderer a display-only request.
// Nothing is delivered to an approver or installed in an approval ledger.
func RenderStandingReviewForTest(t *testing.T, host *Sidecar, review *ProgramStandingReview) *ApprovalRender {
	t.Helper()
	approvalId := NewId()
	action, err := NewSidecarAction(review.Action, SidecarRiskNormal, SidecarRiskNormal, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	uses, err := approvalActionUses(action, review.Action)
	if err != nil {
		t.Fatal(err)
	}
	actionId := review.Action.ActionId(approvalId)
	payload := review.Action.PayloadSha256()
	request, err := ParseStoredApprovalRequest(testRecordStored(t, &protocol.ApprovalRequest{
		ApprovalId: approvalId.Bytes(), ActionId: actionId[:], CanonicalAction: review.Action.Bytes, PayloadSha256: payload[:],
		Summary: programStandingTitle(review.Approval), Risk: uint32(action.Risk),
		RequesterSidecarId: host.Identity().SidecarId.Bytes(), Approvers: [][]byte{NewId().Bytes()},
		NotAfterMillis: host.clock.Now().Add(time.Hour).UnixMilli(), Version: approvalRequestVersion2, Uses: uses,
	}))
	if err != nil {
		t.Fatal(err)
	}
	return RenderApprovalRequestCompute(&ApprovalComputeRenderArgs{Request: request, Disclosures: host.approvalComputeDisclosureLines()})
}

// RequireStandingReviewOnlyForTest checks both pending signatures and the synced vault.
func RequireStandingReviewOnlyForTest(t *testing.T, host *Sidecar, definition *RecordEntryRef) {
	t.Helper()
	record, err := host.Record()
	if err != nil {
		t.Fatal(err)
	}
	catalog, err := programScheduleVersions(t.Context(), record, definition.LogId)
	if err != nil {
		t.Fatal(err)
	}
	if !catalog.complete || len(catalog.versions) != 0 {
		t.Fatalf("review left %d schedule versions, complete %t", len(catalog.versions), catalog.complete)
	}
	head, err := record.writer.chain.Head(definition.LogId)
	if err != nil || head.Seq != definition.Seq || head.Leaf != definition.Leaf || record.writer.backlogged() {
		t.Fatalf("the journal moved past the definition or has unsealed drafts: %v", err)
	}
}

// EnrolledStandingDeviceForTest binds one enrolled device to the shared synthetic
// authority. Filing an approval raises the normal pending event on this Sidecar.
func EnrolledStandingDeviceForTest(t *testing.T, network, writer Id, seed []byte, clock Clock, authority SidecarAuthority) *Sidecar {
	t.Helper()
	host := enrolledStandingHost(t, network, writer, seed, clock)
	return attachStandingAuthority(t, host, authority)
}

func attachStandingAuthority(t *testing.T, host *Sidecar, authority SidecarAuthority) *Sidecar {
	t.Helper()
	host.eventCallbacks = NewCallbackList[func(sidecarQueuedEvent)]()
	t.Cleanup(host.InstallAuthority(authority))
	return host
}

// StandingGateSourcesForTest gives the native gate a one-member, device-only test
// rule and the vault's identity keys at its own pin. The gate, ledger, approvals
// log and effect lookup are the requester's, with no standing or automatic grant.
func StandingGateSourcesForTest(t *testing.T, auth RecordAuthView, authority SidecarRevokeAuthority, member, requester, phone Id) *ApprovalGateSources {
	t.Helper()
	pin := auth.Pin()
	if requester == phone || len(pin.GetChain()) != sha256.Size {
		t.Fatal("two devices and a pinned authorization state are required")
	}
	state := &testApprovalStates{
		approvers: []Id{member},
		testSpendFixtureState: &testSpendFixtureState{
			pin: pin, chains: map[uint64][sha256.Size]byte{pin.GetVersion(): [sha256.Size]byte(pin.GetChain())},
			identityKeys: map[Id][]byte{}, approvalCapable: map[[2]Id]bool{},
			rule: &testSpendFixtureRule{
				count: 1, named: []Id{member},
				evidence: []protocol.ApprovalChannel{protocol.ApprovalChannel_APPROVAL_CHANNEL_DEVICE},
			},
		},
	}
	for _, id := range []Id{requester, phone} {
		if owner, ok := auth.Member(id); !ok || owner != member || !authority.ApprovalCapable(id) {
			t.Fatal("device is not admitted and approval-capable for this member")
		}
		state.identityKeys[id] = auth.IdentityKey(id)
		state.approvalCapable[[2]Id{id, member}] = true
	}
	return &ApprovalGateSources{States: func() (ApprovalStates, error) { return state, nil }}
}
