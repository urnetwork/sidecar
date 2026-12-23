//go:build !ios_extension && !sidecar_http

// The device's reading of the catalog's enclave section (DESIGN-COMPUTE §6.3's "The enclave section").

package sidecar

import (
	"errors"
	"testing"

	"google.golang.org/protobuf/proto"

	"github.com/urnetwork/sidecar/protocol"
)

// An answer whose sections are the named ones, each of shapes.
func testEnclaveCatalogAnswer(t *testing.T, name string, shapes ...*protocol.EnclaveCatalogShape) *protocol.InferCatalogAnswer {
	t.Helper()
	body, err := proto.Marshal(&protocol.EnclaveCatalogSection{Shapes: shapes})
	if err != nil {
		t.Fatal(err)
	}
	return &protocol.InferCatalogAnswer{Sections: []*protocol.InferCatalogSection{{Name: name, Body: body}}}
}

// Cathedral's unlabeled, priced machines are taken as listed. A labeled one, another seller's, one without a price,
// an unsafe word and a machine listed twice are left out and the rest kept; an unread body is an error, and another
// section or none offers nothing.
func TestEnclaveCatalogSectionShapes(t *testing.T) {
	row := func(change func(shape *protocol.EnclaveCatalogShape)) *protocol.EnclaveCatalogShape {
		shape := &protocol.EnclaveCatalogShape{Provider: EnclaveProviderCathedral, ShapeId: "cpu-2", HourNanoUsd: 70_000_000, RegionClaim: "eu-west"}
		change(shape)
		return shape
	}
	good := row(func(*protocol.EnclaveCatalogShape) {})
	answer := testEnclaveCatalogAnswer(t, EnclaveCatalogSectionName, good,
		row(func(shape *protocol.EnclaveCatalogShape) { shape.ShapeId, shape.Label = "cpu-3", "AP" }),
		row(func(shape *protocol.EnclaveCatalogShape) { shape.ShapeId, shape.Provider = "cpu-4", "chutes" }),
		row(func(shape *protocol.EnclaveCatalogShape) { shape.ShapeId, shape.HourNanoUsd = "cpu-5", 0 }),
		row(func(shape *protocol.EnclaveCatalogShape) { shape.ShapeId = "cpu 6" }),
		row(func(shape *protocol.EnclaveCatalogShape) { shape.ShapeId = "cpu-7" }),
		row(func(shape *protocol.EnclaveCatalogShape) { shape.ShapeId, shape.HourNanoUsd = "cpu-7", 1 }))
	shapes, err := enclaveCatalogSectionShapes(answer)
	if err != nil || len(shapes) != 1 || *shapes[0] != (EnclaveShape{Provider: EnclaveProviderCathedral, ShapeId: "cpu-2", HourNanoUsd: 70_000_000, RegionClaim: "eu-west"}) {
		t.Fatalf("the machines: %d, %v", len(shapes), err)
	}
	for name, answer := range map[string]*protocol.InferCatalogAnswer{
		"no section": {}, "another section": testEnclaveCatalogAnswer(t, "voice", good), "no answer": nil,
	} {
		if shapes, err := enclaveCatalogSectionShapes(answer); err != nil || len(shapes) != 0 {
			t.Errorf("%s: %d machines, %v", name, len(shapes), err)
		}
	}
	broken := testEnclaveCatalogAnswer(t, EnclaveCatalogSectionName, good)
	broken.Sections[0].Body = []byte{0xff}
	if shapes, err := enclaveCatalogSectionShapes(broken); shapes != nil || !errors.Is(err, ErrInferCatalogAnswer) {
		t.Errorf("an unread section: %d machines, %v", len(shapes), err)
	}
}
