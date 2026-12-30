//go:build !sidecar_http && !ios_extension && !js

// An enclave's own tag, tag:enclave-<id>, in a policy document (DESIGN-COMPUTE §11.4, §16.5; QD-1531): a rule may name it
// without a tagOwners row, a row that names owners for it is refused when the policy is saved, and what a save takes
// never keeps the enclave's next incarnation out.

package sidecar_test

import (
	"encoding/hex"
	"errors"
	"fmt"
	"strings"
	"testing"

	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/protocol"
	"github.com/urnetwork/sidecar/protocol/bridge"
	"github.com/urnetwork/sidecar/sidecartest"
)

// A network with the enclaves feature on, the member who sponsors an enclave with their device, and the enclave's id.
type testEnclaveTagWorld struct {
	*sidecartest.AdmissionNet
	notAfter  int64
	sponsorId sidecar.Id
	sponsor   *sidecartest.AdmissionDevice
	enclaveId sidecar.Id
}

func newTestEnclaveTagWorld(t *testing.T) *testEnclaveTagWorld {
	t.Helper()
	admission, _, notAfter := newImplicitTagAdmissionNet(t)
	if !admission.State().AuthFeatureOn(sidecar.AuthFeatureEnclaves) {
		// a first head turns it on, and settings that change nothing are no new head
		admission.SetServiceSettings(&protocol.ServiceSettings{AuthFeatures: uint32(sidecar.AuthFeatureEnclaves)})
	}
	sponsorId, sponsor := admission.ConsentedMember("enclave tag sponsor")
	return &testEnclaveTagWorld{AdmissionNet: admission, notAfter: notAfter, sponsorId: sponsorId, sponsor: sponsor, enclaveId: admission.Id("policy's enclave")}
}

// The tag of an enclave as a document names it.
func testEnclaveTagText(enclaveId sidecar.Id) string {
	return "tag:enclave-" + hex.EncodeToString(enclaveId.Bytes())
}

// The admission of a new incarnation of an agents' enclave, signed by its sponsor's device.
func (self *testEnclaveTagWorld) incarnation(label string, enclaveId sidecar.Id, sponsorId sidecar.Id, sponsor *sidecartest.AdmissionDevice) (*sidecartest.AdmissionDevice, []byte) {
	device := self.Device(label, sidecar.Id{})
	admit := self.Admission(device, []sidecar.Id{sidecar.EnclaveTagAtom(), sidecar.EnclaveIdTagAtom(enclaveId)}, false, self.notAfter,
		uint32(bridge.SidecarCapability_SIDECAR_CAPABILITY_ENCLAVE))
	admit.MemberId = sponsorId.Bytes()
	return device, self.Sign(sponsor, bridge.SignedType_SIGNED_SIDECAR_ADMIT, admit)
}

// A policy that names one enclave is saved without a tagOwners row for the enclave's tag. Its rule is an ssh rule, the one
// kind that reaches an agents' enclave by its tag (QD-2105). The enclave's next incarnation is admitted after it, at api
// and at every reader, and the rule lets its sponsor's device in; it opens no other enclave of the same sponsor, and
// another member still can't admit one under the tag. A row for tag:enclave, which every enclave's admission names,
// governs none of this.
func TestAPolicyThatNamesAnEnclaveAdmitsItsNextIncarnation(t *testing.T) {
	world := newTestEnclaveTagWorld(t)
	first, admit := world.incarnation("policy's enclave, first", world.enclaveId, world.sponsorId, world.sponsor)
	world.MustLand(admit)
	saved, _ := world.SaveAclPolicy(fmt.Appendf(nil, `{"tagOwners": {"tag:enclave": ["autogroup:member"]},
  "grants": [{"src": ["autogroup:member"], "dst": [%q], "allow": ["ssh"], "users": ["agent"]}]}`, testEnclaveTagText(world.enclaveId)), sidecartest.AclSaveMembers{})

	world.MustLand(world.Sign(world.sponsor, bridge.SignedType_SIGNED_SIDECAR_REVOKE,
		world.Revocation(first, bridge.SidecarRevokeReason_SIDECAR_REVOKE_REASON_REMOVED, 0)))
	next, admit := world.incarnation("policy's enclave, next", world.enclaveId, world.sponsorId, world.sponsor)
	world.MustLand(admit)
	anotherId := world.Id("another enclave")
	another, admit := world.incarnation("another enclave", anotherId, world.sponsorId, world.sponsor)
	world.MustLand(admit)
	otherId, other := world.ConsentedMember("enclave tag taker")
	_, admit = world.incarnation("taken enclave", world.enclaveId, otherId, other)
	world.MustRefuse(admit, sidecar.ErrConfigAuthority)

	now := world.Clock().Now()
	world.EveryAcl(func(state *sidecar.ConfigState, acl *sidecar.AclState) error {
		if state.SidecarRow(next.SidecarId) == nil || !acl.HasDocument() {
			return fmt.Errorf("the next incarnation stands %t under a document %t", state.SidecarRow(next.SidecarId) != nil, acl.HasDocument())
		}
		if err := acl.AllowsSponsorAttachForTest(saved.Local, world.sponsor.SidecarId, next.SidecarId, world.enclaveId, "agent", now); err != nil {
			return fmt.Errorf("the rule doesn't open the enclave that it names: %w", err)
		}
		if err := acl.AllowsSponsorAttachForTest(saved.Local, world.sponsor.SidecarId, another.SidecarId, anotherId, "agent", now); !errors.Is(err, sidecar.ErrAclEnclaveNoRuleForTest) {
			return fmt.Errorf("an enclave that the rule doesn't name is answered with %v, not with no rule", err)
		}
		return nil
	})
}

// A save refuses a tagOwners row that names owners for an enclave's own tag, whoever they are and whether a rule names the
// tag or not, and says who admits the enclave: a policy with one would keep its next incarnation out. An empty row is
// saved, and the next incarnation is admitted under it.
func TestAPolicyGivesAnEnclavesOwnTagNoOwners(t *testing.T) {
	world := newTestEnclaveTagWorld(t)
	_, admit := world.incarnation("owned enclave, first", world.enclaveId, world.sponsorId, world.sponsor)
	world.MustLand(admit)
	tag := testEnclaveTagText(world.enclaveId)
	world.SaveHead(func(head *sidecar.ConfigHead) (*sidecar.ConfigHead, error) {
		plan := func(source string) (*sidecar.AclSavePlan, error) {
			return sidecar.PlanAclSave(world.Context(), &sidecar.AclSaveInput{Policy: []byte(source), Head: head, State: world.State(), Now: world.Clock().Now()})
		}
		for _, owners := range []string{`"autogroup:member"`, `"autogroup:admin"`, `"autogroup:owner", "autogroup:admin"`} {
			for _, grants := range []string{``, fmt.Sprintf(`{"src": ["autogroup:member"], "dst": [%q], "allow": ["dial"]}`, tag)} {
				source := fmt.Sprintf(`{"tagOwners": {"tag:enclave": ["autogroup:member"], %q: [%s]}, "grants": [%s]}`, tag, owners, grants)
				_, err := plan(source)
				var refused *sidecar.AclValidationError
				if !errors.As(err, &refused) || len(refused.Refusals) != 1 {
					t.Errorf("%s is answered with %v, not with one refusal", source, err)
					continue
				}
				if one := refused.Refusals[0]; one.Rule != "tagOwners" || one.Field != "[1].owners" || !strings.Contains(one.Reason, "its sponsor admits it, by the claim of its first admission") {
					t.Errorf("%s is refused as %s", source, one)
				}
			}
		}
		empty, err := plan(fmt.Sprintf(`{"tagOwners": {%q: []}}`, tag))
		if err != nil {
			return nil, err
		}
		return empty.Head, nil
	})
	next, admit := world.incarnation("owned enclave, next", world.enclaveId, world.sponsorId, world.sponsor)
	world.MustLand(admit)
	if !world.Admitted(next) {
		t.Error("the enclave's next incarnation doesn't stand under a policy whose row for its tag is empty")
	}
}
