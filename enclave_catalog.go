//go:build !ios_extension && !sidecar_http

// The catalog's enclave section on the device (DESIGN-COMPUTE §6.3's "The enclave section", §11.3; QD-1632, QD-2177):
// the machines the broker offers, as the launcher's list and quotes read them. The catalog is unsigned, so a row says
// what a create would cost and nothing about who could read the room: the person's signed terms carry the seller, the
// shape and the price, which the broker holds the create to, and where a room runs and what it boots come from the
// signed policy alone (enclave_policy_line.go).
//
// This build lists only what it may launch: Cathedral's machines, which carry no label (QD-1632). A row of another
// seller, with a label, without a price or named twice is left out, and the rest stand.

package sidecar

import (
	"context"
	"fmt"

	"google.golang.org/protobuf/proto"

	"github.com/urnetwork/sidecar/protocol"
)

// The section's name in a catalog version: an identifier the broker's builder shares.
const EnclaveCatalogSectionName = "enclave"

// The machines answer offers that this build may launch, in its order; none where it has no enclave section.
func enclaveCatalogSectionShapes(answer *protocol.InferCatalogAnswer) ([]*EnclaveShape, error) {
	shapes := []*EnclaveShape{}
	for _, section := range answer.GetSections() {
		if section.GetName() != EnclaveCatalogSectionName {
			continue
		}
		listed := &protocol.EnclaveCatalogSection{}
		if err := proto.Unmarshal(section.GetBody(), listed); err != nil {
			return nil, fmt.Errorf("%w: its enclave section does not read", ErrInferCatalogAnswer)
		}
		counts := map[[2]string]int{}
		for _, shape := range listed.GetShapes() {
			counts[[2]string{shape.GetProvider(), shape.GetShapeId()}] += 1
		}
		for _, shape := range listed.GetShapes() {
			if shape.GetProvider() != EnclaveProviderCathedral || shape.GetLabel() != "" || shape.GetHourNanoUsd() <= 0 ||
				!enclaveLaunchWord(shape.GetShapeId()) || shape.GetCpu() != "" && !enclaveLaunchWord(shape.GetCpu()) ||
				!enclaveRegionClaim(shape.GetRegionClaim()) || counts[[2]string{shape.GetProvider(), shape.GetShapeId()}] != 1 {
				continue
			}
			shapes = append(shapes, &EnclaveShape{
				Provider:    shape.GetProvider(),
				ShapeId:     shape.GetShapeId(),
				Cpu:         shape.GetCpu(),
				HourNanoUsd: shape.GetHourNanoUsd(),
				RegionClaim: shape.GetRegionClaim(),
			})
		}
	}
	return shapes, nil
}

// The machines the kept catalog offers. fresh fetches it first and refuses without that answer, since a person is about
// to sign one of its prices; otherwise the kept one is read, as every other list of it is.
func (self *Sidecar) enclaveCatalogOffers(ctx context.Context, fresh bool) ([]*EnclaveShape, error) {
	catalog, err := self.inferRemoteCatalog()
	if err != nil {
		return nil, err
	}
	if fresh {
		if err := catalog.fetchNow(ctx); err != nil {
			return nil, err
		}
	}
	answer, _, err := catalog.current(ctx)
	if err != nil {
		return nil, err
	}
	return enclaveCatalogSectionShapes(answer)
}
