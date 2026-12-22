package computeservice

import (
	"errors"
	"testing"

	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/protocol"
	"github.com/urnetwork/sidecar/sidecartest"
)

// Prepare exactly the bytes whose effect authorizes this launch.
func testPrepareEnclaveApproval(t *testing.T, request *EnclaveLaunchRequest) {
	t.Helper()
	fields := &protocol.EnclaveFields{EnclaveId: request.Spec.EnclaveId.Bytes(), Incarnation: request.Spec.Incarnation,
		Provider: sidecar.EnclaveProviderCathedral, Shape: request.Shape.ShapeId, PricePerHour: uint64(request.PricePerHourNanoUsd)}
	if err := sidecar.SetEnclaveReserveChoice(fields, request.ReserveMonth, request.Role == protocol.EnclaveRole_ENCLAVE_ROLE_INDEXER, request.Kept); err != nil {
		t.Fatal(err)
	}
	testBindEnclaveApproval(t, request, fields)
}

// A historical action can still be parsed. Its current suitability for
// an actual launch is the orchestrator's independent decision.
func testBindEnclaveApproval(t *testing.T, request *EnclaveLaunchRequest, fields *protocol.EnclaveFields) {
	t.Helper()
	stored, err := sidecartest.EnclaveLaunchApproval(request.NetworkId, fields, request.Role)
	if err != nil {
		t.Fatal(err)
	}
	request.ApprovedAction = stored.Bytes
	approvalId := request.Authorization.ApprovalId
	request.Authorization.EffectKey = sidecar.ApprovalEffectKey(approvalId, stored.ActionId(approvalId))
}

// QD-1961 through QD-1963. No durable effect, hold, deposit or provider
// dispatch on changed terms. Test even a valid old Cathedral label.
func TestEnclaveLaunchRejectsAnApprovalForDifferentTerms(t *testing.T) {
	for _, change := range []string{"price", "effect", "missing", "choice", "shape", "incarnation", "id", "label", "provider", "legacy"} {
		orchestrator, store, provider, holds, _, request := newTestEnclaveLifecycle(t)
		calls := []string{}
		orchestrator.monthly = &testEnclaveMonthReserve{calls: &calls}
		request.ReserveMonth = new(true)
		testPrepareEnclaveApproval(t, request)
		stored, err := sidecar.ParseStoredCanonicalAction(request.ApprovedAction)
		if err != nil {
			t.Fatal(err)
		}
		fields := stored.Action.Enclave
		switch change {
		case "price":
			request.PricePerHourNanoUsd++
		case "effect":
			request.Authorization.EffectKey[1] ^= 1
		case "missing":
			request.ApprovedAction = nil
		case "choice":
			request.ReserveMonth = new(false)
		case "shape":
			fields.Shape = "other"
		case "incarnation":
			fields.Incarnation++
		case "id":
			fields.EnclaveId = sidecar.NewEnclaveId().Bytes()
		case "label":
			fields.Label = "AP"
		case "provider":
			fields.Provider = "hippius"
			fields.Label = "AP"
		case "legacy":
			fields.ReserveMonth, fields.ReserveNanoUsd = 0, 0
		}
		switch change {
		case "shape", "incarnation", "id", "label", "provider", "legacy":
			testBindEnclaveApproval(t, request, fields)
		}
		if _, err := orchestrator.Create(t.Context(), request); !errors.Is(err, ErrEnclaveInvalid) || store.record != nil || provider.createCount != 0 || holds.holds != 0 || len(calls) != 0 {
			t.Fatalf("%s: %v, provider %d, holds %d, month %v", change, err, provider.createCount, holds.holds, calls)
		}
	}
}

// A keeper added after approval does not add a deposit. A new signed
// start with the keeper default on still reserves before its first hold
// even if that default changes, and a replay starts no second month.
func TestEnclaveLaunchSpendsTheSignedMonthOnlyOnce(t *testing.T) {
	orchestrator, _, provider, _, _, request := newTestEnclaveLifecycle(t)
	calls := []string{}
	orchestrator.monthly = &testEnclaveMonthReserve{calls: &calls}
	request.Kept = true
	created, err := orchestrator.Create(t.Context(), request)
	if err != nil || len(calls) != 0 {
		t.Fatalf("create %v, %v", err, calls)
	}
	if _, err := orchestrator.Stop(t.Context(), created.Ref); err != nil {
		t.Fatal(err)
	}
	calls = nil
	ref := created.Ref
	ref.Incarnation++
	request.Spec = testEnclaveLaunchSpec(t, ref, request.SidecarId, request.Role, orchestrator.settings.Enclave.Formats)
	request.Authorization = &EnclaveAuthorization{ApprovalId: sidecar.NewId()}
	testPrepareEnclaveApproval(t, request)
	request.Kept = false
	for range 2 {
		if _, err := orchestrator.Start(t.Context(), request); err != nil {
			t.Fatal(err)
		}
	}
	if len(calls) != 1 || provider.createCount != 2 {
		t.Fatalf("months %v, provider %d", calls, provider.createCount)
	}
}
