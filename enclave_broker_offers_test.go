//go:build !ios_extension && !sidecar_http && (!js || sidecar_page)

// What the source of a cloud computer reads of the price list. No broker is contacted.

package sidecar

import (
	"encoding/json"
	"errors"
	"testing"
)

// Nothing is offered by a build on its own: a price list without the line, with an empty one or with a seller this build
// doesn't know offers nothing, and one bad row refuses the whole answer.
func TestEnclaveRoomOffers(t *testing.T) {
	cases := []struct {
		name  string
		list  string
		count int
		bad   bool
	}{
		{name: "no line", list: `{"tiers":[]}`},
		{name: "nothing on sale", list: `{"enclave_offers":[]}`},
		{name: "another seller", list: `{"enclave_offers":[{"shape_id":"cpu-2","provider":"later","hour_nano_usd":5}]}`},
		{name: "one room", count: 1, list: `{"enclave_offers":[{"shape_id":"cpu-2","provider":"cathedral","hour_nano_usd":120000000,"reserve_nano_usd":7}]}`},
		{name: "two shapes", count: 2, list: `{"enclave_offers":[{"shape_id":"cpu-2","provider":"cathedral","hour_nano_usd":1},{"shape_id":"cpu-4","provider":"cathedral","hour_nano_usd":2}]}`},
		{name: "no price", bad: true, list: `{"enclave_offers":[{"shape_id":"cpu-2","provider":"cathedral"}]}`},
		{name: "a negative price", bad: true, list: `{"enclave_offers":[{"shape_id":"cpu-2","provider":"cathedral","hour_nano_usd":-1}]}`},
		{name: "a null row", bad: true, list: `{"enclave_offers":[null]}`},
		{name: "no shape", bad: true, list: `{"enclave_offers":[{"provider":"cathedral","hour_nano_usd":1}]}`},
		{name: "twice the same", bad: true, list: `{"enclave_offers":[{"shape_id":"cpu-2","provider":"cathedral","hour_nano_usd":1},{"shape_id":"cpu-2","provider":"cathedral","hour_nano_usd":2}]}`},
		{name: "no price list", bad: true, list: `[]`},
	}
	for _, testCase := range cases {
		offers, err := readEnclaveRoomOffers(json.RawMessage(testCase.list))
		if testCase.bad != errors.Is(err, ErrComputeServiceAnswer) || len(offers) != testCase.count {
			t.Errorf("%s: %d offers, %v", testCase.name, len(offers), err)
		}
	}
	offers, err := readEnclaveRoomOffers(json.RawMessage(cases[3].list))
	if err != nil || *offers[0] != (enclaveRoomOffer{ShapeId: "cpu-2", Provider: EnclaveProviderCathedral, HourNanoUsd: 120_000_000, ReserveNanoUsd: 7}) {
		t.Fatalf("the offer reads as %+v, %v", offers, err)
	}
}
