// Whether a network can spend credit on an enclave now (C§11.5; DESIGN-COMPUTE §9.5, Q-BAL-13), by the checks a create
// passes before it takes a hold (enclave_install.go, enclave_authority.go): the signed policy's host, chip and image, the
// seller's gate, shape and stored price, and a device of the network whose person may create it. One shape is enough.
//
// The Compute plans are sold by the same checks but for the last (owner decision 1533): what the network's own rules
// allow is its people's to change, and a network that keeps its own storage, for which no enclave runs, gets one with the
// plan. They wait for one check more (owner decision 1559): the mail enclave that each plan promises can receive the
// network's mail (ComputeSalesSettings.EnclaveMail). Credit doesn't wait for it.

package computeservice

import (
	"slices"

	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/protocol"
)

// The service's name among those that can spend credit.
const ComputeSalesEnclaves = "enclaves"

func init() {
	registerComputePlanSales(ComputeSalesEnclaves, computeEnclaveSales, computeEnclavePlanSales)
}

// Whether one of the network's devices may create the room check names, as its own create would be judged.
func computeEnclavePermitted(question *computeSalesQuestion, installation *enclaveBrokerInstallation, check EnclaveBrokerCheck) bool {
	permission := installation.hostedPermission
	if installation.testPermission != nil {
		permission = installation.testPermission
	}
	for caller := range question.callers {
		if enclaveMayLaunch(caller, check.Launch.GetRole()) == nil && permission(caller, check) {
			return true
		}
	}
	return false
}

// Whether the network can spend credit on an enclave.
func computeEnclaveSales(question *computeSalesQuestion) computeSalesVerdict {
	return computeEnclaveRuns(question, computeEnclavePermitted)
}

// Whether an enclave could run for the network with a Compute plan, and be given its mail.
func computeEnclavePlanSales(question *computeSalesQuestion) computeSalesVerdict {
	if !question.engine.salesSettings().EnclaveMail {
		return computeSalesClosed("mail_off")
	}
	return computeEnclaveRuns(question, func(*computeSalesQuestion, *enclaveBrokerInstallation, EnclaveBrokerCheck) bool {
		return true
	})
}

// See the file header. permitted is whether the network's rules let a device of its create the room.
func computeEnclaveRuns(question *computeSalesQuestion, permitted func(*computeSalesQuestion, *enclaveBrokerInstallation, EnclaveBrokerCheck) bool) computeSalesVerdict {
	engine := question.engine
	broker := engine.deps.enclaves
	if broker == nil || broker.rooms == nil || broker.rooms.installation == nil {
		return computeSalesClosed("not_installed")
	}
	installation := broker.rooms.installation
	if _, ok := broker.authority.(*ComputeEnclaveAuthority); !ok || installation.provider == nil || installation.policy == nil {
		return computeSalesClosed("not_installed")
	}
	caller := question.caller()
	if caller == nil {
		return computeSalesClosed("no_device")
	}
	if reason := question.guarded(ComputeRouteEnclaveCreate, caller); reason != "" {
		return computeSalesClosed(reason)
	}
	if broker.rooms.paused(question.ctx) {
		return computeSalesClosed(string(ComputeRefusalPaused))
	}
	policy := installation.policy()
	versions, err := cathedralRoomVersions(policy, engine.clock.Now())
	if err != nil {
		return computeSalesClosed("policy")
	}
	deployment, err := installation.provider.deployment()
	if err != nil {
		return computeSalesClosed("deployment")
	}
	catalog, err := installation.provider.Catalog(question.ctx)
	if err != nil || catalog == nil {
		return computeSalesClosed("no_shape")
	}
	verdict := computeSalesClosed("no_shape")
	for _, shape := range catalog.Shapes {
		if shape == nil {
			continue
		}
		launch := &protocol.EnclaveCreateRequest{Role: protocol.EnclaveRole_ENCLAVE_ROLE_AGENTS, Shape: shape.ShapeId, StartAuthority: sidecar.EnclaveStartApproved}
		check := EnclaveBrokerCheck{Route: ComputeRouteEnclaveCreate, Launch: launch}
		if !permitted(question, installation, check) {
			verdict = computeSalesClosed("network_rules")
			continue
		}
		offer, err := installation.sellerOffer(question.ctx, shape.ShapeId)
		if err != nil {
			verdict = computeSalesClosed("gate_or_price")
			continue
		}
		pinned := slices.IndexFunc(versions, func(imageVersion string) bool {
			_, err := installation.provider.pinnedRoom(imageVersion)
			return err == nil && enclaveImageConfigured(deployment, &ComputeVmSpec{ShapeId: shape.ShapeId, ImageVersion: imageVersion})
		})
		if pinned < 0 {
			verdict = computeSalesClosed("image")
			continue
		}
		spec := &ComputeVmSpec{ShapeId: shape.ShapeId, ImageVersion: versions[pinned]}
		if !installation.sells(question.ctx, spec, offer.shape, offer.pricePerHourNanoUsd) {
			verdict = computeSalesClosed("seller")
			continue
		}
		return computeSalesOpenUntil(policy.NotAfter())
	}
	return verdict
}
