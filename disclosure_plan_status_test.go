//go:build !js && !ios && !android && !sdk_mobile_bind && !sidecar_http && !ios_extension

package sidecar

import (
	"bytes"
	"encoding/json"
	"errors"
	"slices"
	"testing"
)

// A core whose disclosures are the product's own over a policy store that holds none yet, and the daemon's method that
// lists them.
func newTestSignedDisclosureCore(t *testing.T) (*testAttestStoreWorld, *ComputePolicyStore, *Sidecar, *DaemonMethod) {
	t.Helper()
	world := newTestAttestStoreWorld(t)
	store := world.open(t, 0)
	gate, err := NewComputePolicyGate(&ComputePolicyGateArgs{
		Store: store, Verifier: world.verifier, Settings: DefaultAttestSettings(),
	})
	if err != nil {
		t.Fatal(err)
	}

	core := testComputeSidecar()
	components := newSidecarComputeComponents(core, []*sidecarComputeRegistration{
		newSidecarComputeRegistration(computeAttestComponentName, func(*Sidecar) (*ComputeAttest, error) {
			return &ComputeAttest{store: store, gate: gate}, nil
		}, nil),
		newSidecarComputeRegistration(computeDisclosureComponentName, newComputeDisclosureComponent, nil),
	})
	core.compute.Store(components)
	t.Cleanup(components.close)

	methods := DaemonComputeDisclosureMethods(nil)
	listIndex := slices.IndexFunc(methods, func(method *DaemonMethod) bool {
		return method.Name == DaemonMethodComputeDisclosureList
	})
	if listIndex < 0 {
		t.Fatal("the daemon has no disclosure settings list")
	}
	return world, store, core, methods[listIndex]
}

// compute.disclosure.list with an id answers that one disclosure, a yes's for one session too, which no list holds, and
// an empty list for an id that the device has no text for: never an error, so a surface can say so in its own words.
// With no verified policy it answers the code, as the whole list does.
func TestDaemonComputeDisclosureListNamesOne(t *testing.T) {
	world, store, core, method := newTestSignedDisclosureCore(t)
	named := func(id string) *ComputeDisclosureList {
		t.Helper()
		params, err := json.Marshal(&DaemonComputeDisclosureListParams{Id: id})
		if err != nil {
			t.Fatal(err)
		}
		reply, err := method.Handler(t.Context(), &DaemonCall{Sidecar: core, Params: params})
		if err != nil {
			t.Fatalf("%s: %v", id, err)
		}
		return reply.(*ComputeDisclosureList)
	}
	if list := named("inference:local"); list.Unavailable != ComputeDisclosureCodePolicyUnavailable || len(list.Disclosures) != 0 {
		t.Errorf("no policy: %+v", list)
	}
	if _, err := store.Offer(world.policy(t, 3)); err != nil {
		t.Fatal(err)
	}
	for _, id := range []string{"inference:local", limitedUseYesId(ProviderKeyAnthropic, NewId())} {
		if list := named(id); list.Unavailable != "" || len(list.Disclosures) != 1 || list.Disclosures[0].Id != id {
			t.Errorf("%s: %+v", id, list)
		}
	}
	for _, id := range []string{"inference:nobody", "limited:anthropic", limitedUseYesId("nobody", NewId())} {
		if list := named(id); list.Unavailable != "" || list.Disclosures == nil || len(list.Disclosures) != 0 {
			t.Errorf("%s: %+v", id, list)
		}
	}
}

// A signed but unrenderable plan draft cannot appear in disclosure settings or
// be acknowledged by borrowing the current notice of a same-slug connector.
func TestSignedDisclosureReadbackDoesNotUsePlanDraftAsConnectorConsent(t *testing.T) {
	const (
		connectorId    = "connect:grok"
		planId         = "plan:grok"
		initialSummary = "The fixture connector receives its own requests."
		currentSummary = "The signed connector revision receives its own requests."
		draftSummary   = "An unfilled plan notice names <account>."
	)
	world, store, core, method := newTestSignedDisclosureCore(t)
	read := func(policyVersion uint64, revision uint32, summary string) {
		t.Helper()
		reply, err := method.Handler(t.Context(), &DaemonCall{
			Sidecar: core, Params: json.RawMessage("{\"locale\":\"en-US\"}"),
		})
		if err != nil {
			t.Fatal(err)
		}
		if err := checkDaemonReply(reply); err != nil {
			t.Fatal(err)
		}
		wire, err := json.Marshal(reply)
		if err != nil {
			t.Fatal(err)
		}
		var list ComputeDisclosureList
		if err := json.Unmarshal(wire, &list); err != nil {
			t.Fatal(err)
		}
		if list.PolicyVersion != policyVersion || list.Locale != "en-US" || list.Unavailable != "" ||
			len(list.Disclosures) != 1 || bytes.Contains(wire, []byte(planId)) ||
			bytes.Contains(wire, []byte("unfilled plan notice")) {
			t.Fatalf("policy %d returned the wrong user-visible disclosure status: %s", policyVersion, wire)
		}
		view := list.Disclosures[0]
		if view == nil || view.Id != connectorId || view.Version != 1 || view.Revision != revision ||
			view.Locale != "en" || view.Summary != summary || !view.Asks || view.Acknowledged != 0 || view.Covered ||
			!slices.Equal(view.Exposed, []string{"The fixture reads connector requests."}) ||
			!slices.Equal(view.Private, []string{"No plan login is shared."}) {
			t.Fatalf("policy %d did not show exactly the signed, unacknowledged connector notice: %s", policyVersion, wire)
		}
	}

	notice := func(id string, revision uint32, summary string) *ComputePolicyDisclosure {
		return &ComputePolicyDisclosure{
			Id: id, Version: 1, Revision: revision, SinceMs: testAttestNow.UnixMilli(),
			Locales: []*ComputePolicyDisclosureText{{
				Locale: "en", Summary: summary, Exposed: []string{"The fixture reads connector requests."},
				Private: []string{"No plan login is shared."},
			}},
		}
	}
	policy := func(version int, notices ...*ComputePolicyDisclosure) (document, signature []byte) {
		t.Helper()
		var members map[string]json.RawMessage
		if err := json.Unmarshal(testAttestPolicyVersion(t, version), &members); err != nil {
			t.Fatal(err)
		}
		disclosures, err := json.Marshal(notices)
		if err != nil {
			t.Fatal(err)
		}
		members["disclosures"] = disclosures
		document, err = json.Marshal(members)
		if err != nil {
			t.Fatal(err)
		}
		return document, testAttestSign(t, world.keys.release, ComputePolicyNamespace, document)
	}

	before, beforeSignature := policy(3, notice(connectorId, 0, initialSummary))
	if _, err := store.Offer(before, beforeSignature); err != nil {
		t.Fatal(err)
	}
	read(3, 0, initialSummary)

	after, afterSignature := policy(4, notice(planId, 1, draftSummary), notice(connectorId, 1, currentSummary))
	if _, err := store.Offer(after, beforeSignature); !errors.Is(err, ErrComputePolicyRefused) {
		t.Fatalf("a previous signature covered changed bytes: %v", err)
	}
	read(3, 0, initialSummary)

	verified, err := store.Offer(after, afterSignature)
	if err != nil || !bytes.Equal(verified.Document(), after) || !bytes.Equal(verified.Signature(), afterSignature) {
		t.Fatalf("the mixed signed policy did not verify: %v", err)
	}
	if draft := verified.Disclosure(planId); draft == nil || draft.English() == nil || draft.English().Summary != draftSummary {
		t.Fatal("the verified policy did not carry the draft used by the readback test")
	}
	read(4, 1, currentSummary)

	refusesDraft := func(err error) bool {
		// A build that knows the plan family must still refuse the unfilled notice.
		return errors.Is(err, ErrComputeDisclosureIdInvalid) || errors.Is(err, ErrComputeDisclosureRefused)
	}
	args := &ComputeDisclosureAckArgs{Id: planId, Version: 1, Origin: SidecarActConfirmed}
	if err := core.AckComputeDisclosure(t.Context(), args); !refusesDraft(err) {
		t.Fatalf("a confirmed act on the hidden draft did not fail closed: %v", err)
	}
	check, err := core.ComputeDisclosureCheck()
	if err != nil {
		t.Fatal(err)
	}
	if err := check.Require(t.Context(), planId, "en-US"); !refusesDraft(err) {
		t.Fatalf("admission used the draft or the same-slug connector: %v", err)
	}
	read(4, 1, currentSummary)
}
