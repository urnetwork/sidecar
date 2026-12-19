//go:build !ios_extension && !sidecar_http

// CO-53. The verified catalog controls which machines and labels are
// offered. Ordering changes neither the evidence nor the chosen seller.
package sidecar

import (
	"cmp"
	"context"
	"slices"
)

// A read without a quote, reservation or disclosure acknowledgment.
// Hosts that offer no verified catalog must not suggest a machine.
func (self *EnclaveLauncher) Machines(ctx context.Context) ([]*EnclaveShape, error) {
	if self == nil {
		return nil, ErrEnclaveNoProvider
	}
	if err := self.actor(&EnclaveLaunchReview{Role: "agents"}); err != nil {
		return nil, err
	}
	catalog, ok := self.host.(EnclaveShapeSource)
	if !ok {
		return nil, &EnclaveNoProviderError{Gates: slices.Clone(enclaveProviderGates)}
	}
	shapes, err := catalog.EnclaveShapes(ctx)
	if err != nil {
		return nil, err
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	return EnclaveMachinesInOrder(shapes)
}

// Preserve signed labels, all entries and the catalog's ordering within
// each CPU family. An absent CPU never establishes an AMD preference.
func EnclaveMachinesInOrder(shapes []*EnclaveShape) ([]*EnclaveShape, error) {
	if len(shapes) == 0 {
		return nil, &EnclaveNoProviderError{Gates: slices.Clone(enclaveProviderGates)}
	}
	result := make([]*EnclaveShape, 0, len(shapes))
	seen := make(map[[2]string]bool)
	for _, shape := range shapes {
		if shape == nil || shape.HourNanoUsd < 0 || !enclaveRegionClaim(shape.RegionClaim) || !enclaveLaunchWord(shape.Provider) || !enclaveLaunchWord(shape.ShapeId) ||
			shape.Cpu != "" && !enclaveLaunchWord(shape.Cpu) || shape.Label != "" && !enclaveLaunchWord(shape.Label) ||
			(shape.Provider == EnclaveProviderCathedral) != (shape.Label == "") {
			return nil, ErrEnclaveShapeUnoffered
		}
		key := [2]string{shape.Provider, shape.ShapeId}
		if seen[key] {
			return nil, ErrEnclaveShapeUnoffered
		}
		seen[key] = true
		current := *shape
		result = append(result, &current)
	}
	rank := func(cpu string) int {
		switch cpu {
		case ComputePolicyCpuSnp:
			return 0
		case ComputePolicyCpuTdx:
			return 1
		default:
			return 2
		}
	}
	slices.SortStableFunc(result, func(a *EnclaveShape, b *EnclaveShape) int { return rank(a.Cpu) - rank(b.Cpu) })
	return result, nil
}

// Compare only priced machines of the chosen shape. QD-2002's CPU
// order breaks price ties. No seller is preselected by this listing.
func EnclaveOffersForShape(shapes []*EnclaveShape, shape string) ([]*EnclaveShape, error) {
	ordered, err := EnclaveMachinesInOrder(shapes)
	if err != nil {
		return nil, err
	}
	ordered = slices.DeleteFunc(ordered, func(row *EnclaveShape) bool { return row.ShapeId != shape || row.HourNanoUsd == 0 })
	if len(ordered) == 0 {
		return nil, ErrEnclaveShapeUnoffered
	}
	slices.SortStableFunc(ordered, func(a *EnclaveShape, b *EnclaveShape) int { return cmp.Compare(a.HourNanoUsd, b.HourNanoUsd) })
	return ordered, nil
}
