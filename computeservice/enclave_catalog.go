// The catalog's enclave section (DESIGN-COMPUTE §6.3's "The enclave section", §11.3, §11.5; QD-1632, QD-2177): the
// machines this broker offers for an enclave, which a device's launcher lists and prices a launch from. A machine is
// here only while its seller is enabled and its gate passes, as a model is, since only an enabled provider is read, and
// at the retail price the create is then held to (enclaveSellerTerms): the seller's hourly price at the read's gamma
// value times the markup, rounded up (§9.6). At launch the one seller is Cathedral, offered with no TEE label and no
// verified CPU, so its rows say neither. No GPU machine is listed (§11.5's shapes are CPU ones), and none its seller
// says it has no capacity for.
//
// The rows follow every hour's reads (computeCatalogRegisterHourlySection). A failed read keeps the seller's standing
// rows, as it keeps models, and a seller no longer enabled takes its rows with it. With no machine to list the version
// has no enclave section at all, which a device reads as no provider (§11.3).

package computeservice

import (
	"context"
	"fmt"
	"slices"
	"strings"

	"google.golang.org/protobuf/proto"

	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/model"
	"github.com/urnetwork/sidecar/protocol"
)

// The section joins every version, and each hour's.
func init() {
	computeCatalogRegisterHourlySection(sidecar.EnclaveCatalogSectionName, func(ctx context.Context, args *ComputeCatalogSectionArgs) ([]byte, error) {
		return computeEnclaveCatalogSection(args)
	})
}

// The section's bytes, nil for no machine (see the file header).
func computeEnclaveCatalogSection(args *ComputeCatalogSectionArgs) ([]byte, error) {
	section := &protocol.EnclaveCatalogSection{}
	for _, catalog := range args.Catalogs {
		if catalog != nil && catalog.Provider == ComputeProviderIdCathedral {
			section.Shapes = append(section.Shapes, computeEnclaveCatalogShapes(catalog, args.Ledger)...)
		}
	}
	if slices.Contains(args.Failed, ComputeProviderIdCathedral) {
		standing := &protocol.EnclaveCatalogSection{}
		if err := proto.Unmarshal(args.Standing, standing); err != nil {
			return nil, fmt.Errorf("compute enclave catalog: the standing section does not read: %w", err)
		}
		for _, shape := range standing.GetShapes() {
			if shape.GetProvider() == string(ComputeProviderIdCathedral) {
				section.Shapes = append(section.Shapes, shape)
			}
		}
	}
	if len(section.Shapes) == 0 {
		return nil, nil
	}
	slices.SortFunc(section.Shapes, func(a *protocol.EnclaveCatalogShape, b *protocol.EnclaveCatalogShape) int {
		return strings.Compare(a.GetProvider()+"\x00"+a.GetShapeId(), b.GetProvider()+"\x00"+b.GetShapeId())
	})
	return proto.MarshalOptions{Deterministic: true}.Marshal(section)
}

// Cathedral's machines in catalog as the section lists them: each unlabeled CPU shape once and priced, by the rules
// enclaveSellerTerms holds a create to.
func computeEnclaveCatalogShapes(catalog *ComputeProviderCatalog, ledger *model.ComputeLedgerSettings) []*protocol.EnclaveCatalogShape {
	if ledger == nil {
		ledger = model.DefaultComputeLedgerSettings()
	}
	counts := map[string]int{}
	for _, shape := range catalog.Shapes {
		if shape != nil {
			counts[shape.ShapeId] += 1
		}
	}
	shapes := []*protocol.EnclaveCatalogShape{}
	for _, shape := range catalog.Shapes {
		if shape == nil || shape.ShapeId == "" || counts[shape.ShapeId] != 1 || shape.Label != sidecar.ComputeLabelNone ||
			shape.GpuCount != 0 || shape.GpuModel != "" || shape.CapacityKnown && shape.Capacity <= 0 {
			continue
		}
		hour, err := computeNanoGammaToNanoUsd(shape.HourNanoGamma, catalog.GammaNanoUsd)
		if err != nil || hour <= 0 {
			continue
		}
		rows := model.ComputePriceListEnclaves([]*model.ComputePriceListShapeOffer{{
			Provider:    string(catalog.Provider),
			ShapeId:     shape.ShapeId,
			HourNanoUsd: hour,
		}}, ledger, nil)
		if len(rows) != 1 {
			continue
		}
		shapes = append(shapes, &protocol.EnclaveCatalogShape{
			Provider:    string(catalog.Provider),
			ShapeId:     shape.ShapeId,
			HourNanoUsd: rows[0].HourNanoUsd,
		})
	}
	return shapes
}
