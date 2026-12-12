//go:build !ios_extension && !sidecar_http && !js && !ios && !android && !sdk_mobile_bind

// The enrolled standing review's test host. Only the instance, signer and compute
// components needed to read the synthetic vault and render the card are opened.

package sidecar

import (
	"bytes"
	"testing"
	"time"

	"github.com/urnetwork/sidecar/protocol"
)

// EnrolledStandingHostForTest binds the record fixture's identity to a memory
// keychain. The Sidecar builds its own record and signs through Sidecar.Sign.
func EnrolledStandingHostForTest(t *testing.T, writer Id, seed []byte, clock Clock) *Sidecar {
	t.Helper()
	instance := newInstanceOn(t, NewSidecarMemoryBackend(), newFakeKeyStore())
	if err := instance.Unlock(testPass); err != nil {
		t.Fatal(err)
	}
	network, client := NewId(), NewId()
	if _, err := instance.createKeychain(network); err != nil {
		t.Fatal(err)
	}
	secrets := instance.secrets(network, sidecarCoreSecretsNamespace)
	keys := &sidecarIdentityKeys{identitySeed: bytes.Clone(seed), clientKeySeed: testConfigDeviceKey("standing review client").Seed()}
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
		case computeDisclosureComponentName, programStandingComponentName:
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
	versions, complete, err := programScheduleVersions(t.Context(), record, definition.LogId)
	if err != nil || !complete || len(versions) != 0 {
		t.Fatalf("review left %d schedule versions, complete %t, %v", len(versions), complete, err)
	}
	head, err := record.writer.chain.Head(definition.LogId)
	if err != nil || head.Seq != definition.Seq || head.Leaf != definition.Leaf || record.writer.backlogged() {
		t.Fatalf("the journal moved past the definition or has unsealed drafts: %v", err)
	}
}
