//go:build !sidecar_http && !ios_extension

package sidecar_test

import (
	"errors"
	"slices"
	"testing"
	"time"

	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/protocol"
	"github.com/urnetwork/sidecar/protocol/bridge"
)

// A bit-3 admission in a GKM test state. The fixture supplies repo access independently of the enclave feature.
func (self *gkmWorld) admitEnclaveSigner() *gkmWorldDevice {
	enclave := self.admit("agents enclave", sidecar.EnclaveTagAtom(), sidecar.EnclaveIdTagAtom(sidecar.NewId()))
	enclave.row.MemberId = self.memberId.Bytes()
	enclave.row.Sponsor = self.memberId.Bytes()
	enclave.row.LiveSince = 0
	enclave.row.AdmittedTimeMs = self.now.UnixMilli()
	enclave.row.Capabilities = uint32(bridge.SidecarCapability_SIDECAR_CAPABILITY_ENCLAVE)
	enclave.row.NotAfter = self.now.Add(time.Hour).UnixMilli()
	return enclave
}

func TestGkmFormSignerRefusesEnclaveAdmission(t *testing.T) {
	for _, kind := range []protocol.RepoKind{protocol.RepoKind_REPO_KIND_GENERAL, protocol.RepoKind_REPO_KIND_VAULT} {
		world := newGkmWorld(t, kind)
		sponsor := world.admit("sponsor")
		enclave := world.admitEnclaveSigner()
		control := sponsor
		switch kind {
		case protocol.RepoKind_REPO_KIND_GENERAL:
			control = world.admit("ordinary tagged admin", sidecar.NewId())
			world.repo.Admins = []*protocol.AclRepoAdminRow{
				{SidecarId: control.id.Bytes(), Signer: sponsor.id.Bytes(), At: control.row.GetAdmittedAt()},
				{SidecarId: enclave.id.Bytes(), Signer: sponsor.id.Bytes(), At: enclave.row.GetAdmittedAt()},
			}
		case protocol.RepoKind_REPO_KIND_VAULT:
			world.repo.OwnerMemberId = world.memberId.Bytes()
			world.repo.ConsentedSidecarIds = [][]byte{sponsor.id.Bytes(), enclave.id.Bytes()}
		}
		state := world.state()
		if err := sidecar.GkmFormSignerAllowed(state, world.repoId, enclave.id); !errors.Is(err, sidecar.ErrGkmNotWriter) {
			t.Errorf("%s enclave form signer: %v", kind, err)
		}
		if err := sidecar.GkmFormSignerAllowed(state, world.repoId, control.id); err != nil {
			t.Errorf("%s ordinary form signer: %v", kind, err)
		}
	}
}

func TestGkmEnclaveRotationAndDeliverySignaturesRefused(t *testing.T) {
	world := newGkmCommitWorld(t, protocol.RepoKind_REPO_KIND_GENERAL)
	enclave := world.admitEnclaveSigner()
	writer := world.admit("ordinary tagged writer", sidecar.NewId())
	world.grant(true, enclave, writer)
	state := world.state()

	if facts := sidecar.GkmSidecarStandingAt(state, enclave.id, world.now); facts == nil || !facts.Enclave || facts.ReadOnly {
		t.Fatalf("key service facts for enclave admission: %+v", facts)
	}

	enclaveRotation := world.generation(state, enclave, world.gen1, sidecar.GkmCauseRequest, nil)
	ordinaryRotation := world.generation(state, writer, world.gen1, sidecar.GkmCauseRequest, nil)
	world.expectPoisoned("rotation signed by an enclave", state, enclaveRotation, world.gen1, sidecar.GkmRefusalSigner)
	world.expectRotation("rotation signed by an ordinary tagged writer", state, ordinaryRotation, world.gen1)

	enclaveStaged := world.delivery(state, enclave, enclaveRotation, writer, sidecar.GkmDeliveryStaged, nil, time.Time{})
	world.expectDelivery("staged wrap signed by an enclave", state, enclaveStaged, enclaveRotation, sidecar.GkmRefusalDelivery)
	ordinaryStaged := world.delivery(state, writer, ordinaryRotation, enclave, sidecar.GkmDeliveryStaged, nil, time.Time{})
	world.expectDelivery("staged wrap to an enclave reader", state, ordinaryStaged, ordinaryRotation, sidecar.GkmRefusalNone)

	enclaveLate := world.delivery(state, enclave, ordinaryRotation, writer, sidecar.GkmDeliveryLate, state.Pin(), world.now)
	world.expectDelivery("late wrap signed by an enclave", state, enclaveLate, ordinaryRotation, sidecar.GkmRefusalDelivery)
	ordinaryLate := world.delivery(state, writer, ordinaryRotation, enclave, sidecar.GkmDeliveryLate, state.Pin(), world.now)
	world.expectDelivery("late wrap to an enclave reader", state, ordinaryLate, ordinaryRotation, sidecar.GkmRefusalNone)

	lateSigners, err := sidecar.GkmLateHolders(state, world.repoId, "s:"+sidecar.EvsKeyId(world.c.id), world.now)
	if err != nil {
		t.Fatal(err)
	}
	if slices.Contains(lateSigners, enclave.id) || !slices.Contains(lateSigners, writer.id) {
		t.Fatalf("late wrap signer candidates: %v", lateSigners)
	}
}

func TestGkmEnclaveCannotStageWrapsForHeldFirstGeneration(t *testing.T) {
	world := newGkmFlowWorld(t, protocol.RepoKind_REPO_KIND_GENERAL)
	enclave := world.admitEnclaveSigner()
	world.grant(false, enclave)
	state := world.stateFor()

	for _, attempt := range []struct {
		device  *gkmWorldDevice
		refused bool
	}{
		{device: enclave, refused: true},
		{device: world.a},
	} {
		t.Run(attempt.device.label, func(t *testing.T) {
			flow := world.hold(attempt.device, world.gen1)
			wrapSignatures := 0
			client, err := sidecar.NewGkmGroupClient(&sidecar.GkmGroupClientArgs{
				SidecarId: flow.id,
				Api:       flow.api,
				Secrets:   flow.secrets,
				Clock:     world.clock,
				Sign: func(purpose string, kind bridge.SignedType, body []byte, agentId *sidecar.Id) (*bridge.Signed, error) {
					if kind == bridge.SignedType_SIGNED_READER_WRAP || kind == bridge.SignedType_SIGNED_DELEGATION_WRAP {
						wrapSignatures++
					}
					return flow.signer.Sign(purpose, kind, body, agentId)
				},
			})
			if err != nil {
				t.Fatal(err)
			}
			client.AuthAdvanced(state)
			uploads := world.store.callCount("UploadWraps")
			key, err := client.CreateGroup(world.ctx, world.createArgs())
			sent := world.store.callCount("UploadWraps") - uploads
			if attempt.refused {
				if !errors.Is(err, sidecar.ErrGkmNotWriter) || wrapSignatures != 0 || sent != 0 {
					t.Fatalf("resumed create by enclave: %v, %d wrap signatures, %d uploads", err, wrapSignatures, sent)
				}
			} else if err != nil || key == nil || wrapSignatures == 0 || sent == 0 {
				t.Fatalf("resumed create by ordinary signer: %v, %d wrap signatures, %d uploads", err, wrapSignatures, sent)
			}
		})
	}
}
