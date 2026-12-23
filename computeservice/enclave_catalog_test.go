package computeservice

// The catalog's enclave section (DESIGN-COMPUTE §6.3's "The enclave section", §11.3): what it lists, at which price, and
// that its rows follow each hour's reads while the day's rebuild of the models stays due.

import (
	"context"
	"fmt"
	"slices"
	"testing"
	"time"

	"google.golang.org/protobuf/proto"

	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/model"
	"github.com/urnetwork/sidecar/protocol"
)

// The enclave section's registration.
func testEnclaveCatalogSections(t testing.TB) []*computeCatalogSection {
	t.Helper()
	sections := slices.DeleteFunc(slices.Clone(computeCatalogSections), func(section *computeCatalogSection) bool {
		return section.name != sidecar.EnclaveCatalogSectionName
	})
	if len(sections) != 1 {
		t.Fatalf("%d registrations of the enclave section", len(sections))
	}
	return sections
}

// Cathedral's read of shapes, a dollar being its gamma.
func testEnclaveCatalogRead(shapes ...*ComputeProviderShape) *computeProviderCatalogRead {
	return &computeProviderCatalogRead{
		Provider: ComputeProviderIdCathedral,
		Catalog:  &ComputeProviderCatalog{Provider: ComputeProviderIdCathedral, GammaNanoUsd: 1_000_000_000, Shapes: shapes},
	}
}

// One CPU machine as Cathedral offers it.
func testEnclaveCatalogMachine(shapeId string, hourNanoUsd int64) *ComputeProviderShape {
	return &ComputeProviderShape{ShapeId: shapeId, Label: sidecar.ComputeLabelNone, VcpuCount: 2, HourNanoGamma: hourNanoUsd}
}

// The section's rows of answer as "provider shape price", in order; nil where it has no such section.
func testEnclaveCatalogRows(t testing.TB, answer *protocol.InferCatalogAnswer) []string {
	t.Helper()
	body := computeCatalogSectionBody(answer, sidecar.EnclaveCatalogSectionName)
	if body == nil {
		return nil
	}
	section := &protocol.EnclaveCatalogSection{}
	if err := proto.Unmarshal(body, section); err != nil {
		t.Fatal(err)
	}
	rows := []string{}
	for _, shape := range section.GetShapes() {
		if shape.GetCpu() != "" || shape.GetLabel() != "" || shape.GetRegionClaim() != "" {
			t.Errorf("a row claims what Cathedral does not show: %v", shape)
		}
		rows = append(rows, fmt.Sprintf("%s %s %d", shape.GetProvider(), shape.GetShapeId(), shape.GetHourNanoUsd()))
	}
	return rows
}

// Only an unlabeled CPU machine that has a price and room, named once, is listed, at the price a create is held to; no
// machine at all leaves the version without the section.
func TestEnclaveCatalogSectionLists(t *testing.T) {
	labeled := testEnclaveCatalogMachine("cpu-a1", 20_000_000)
	labeled.Label = sidecar.ComputeLabelA1
	gpu := testEnclaveCatalogMachine("gpu-1", 20_000_000)
	gpu.GpuCount, gpu.GpuModel = 1, "synthetic"
	full := testEnclaveCatalogMachine("cpu-full", 20_000_000)
	full.CapacityKnown = true
	args := &ComputeCatalogSectionArgs{Catalogs: []*ComputeProviderCatalog{testEnclaveCatalogRead(
		testEnclaveCatalogMachine("cpu-4", 40_000_000), testEnclaveCatalogMachine("cpu-2", 20_000_000), labeled, gpu, full,
		testEnclaveCatalogMachine("cpu-free", 0), testEnclaveCatalogMachine("cpu-twice", 1), testEnclaveCatalogMachine("cpu-twice", 2)).Catalog,
		{Provider: ComputeProviderIdEngy, GammaNanoUsd: 1_000_000_000, Shapes: []*ComputeProviderShape{testEnclaveCatalogMachine("cpu-2", 1)}}}}
	body, err := computeEnclaveCatalogSection(args)
	if err != nil {
		t.Fatal(err)
	}
	answer := &protocol.InferCatalogAnswer{Sections: []*protocol.InferCatalogSection{{Name: sidecar.EnclaveCatalogSectionName, Body: body}}}
	want := []string{}
	for _, shape := range []struct {
		id   string
		hour int64
	}{{"cpu-2", 20_000_000}, {"cpu-4", 40_000_000}} {
		price, err := model.ComputeRetailPrice(model.DefaultComputeLedgerSettings(), model.ComputePriceClassHour, shape.hour)
		if err != nil {
			t.Fatal(err)
		}
		want = append(want, fmt.Sprintf("cathedral %s %d", shape.id, price))
	}
	if rows := testEnclaveCatalogRows(t, answer); !slices.Equal(rows, want) {
		t.Errorf("the rows %v, want %v", rows, want)
	}
	if body, err := computeEnclaveCatalogSection(&ComputeCatalogSectionArgs{}); body != nil || err != nil {
		t.Errorf("no machine: %d bytes, %v", len(body), err)
	}
}

// §6.3: a machine's price moves in the list at the next hour's read, a failed read keeps the seller's rows, a seller no
// longer enabled loses them, and a version that only moved them puts the day's rebuild of the models off by nothing.
func TestEnclaveCatalogSectionFollowsEachHour(t *testing.T) {
	job := newTestCatalogJob(t, nil, testEnclaveCatalogSections(t))
	cheaper := testCatalogProviderModel("m", sidecar.ComputeLabelNone, 100_000_000, 100_000_000, 0)
	dear := testCatalogProviderModel("m", sidecar.ComputeLabelNone, 200_000_000, 200_000_000, 0)
	models := func(model *ComputeProviderModel) *computeProviderCatalogRead {
		return testCatalogRead(ComputeProviderIdEngy, 1_000_000_000, model)
	}
	hour := func(reads ...*computeProviderCatalogRead) *ComputeCatalogVersion {
		t.Helper()
		job.run(reads...)
		job.clock.Advance(time.Hour)
		return job.store.newest(t)
	}
	first := hour(models(dear), testEnclaveCatalogRead(testEnclaveCatalogMachine("cpu-2", 20_000_000)))
	listed := testEnclaveCatalogRows(t, first.Answer)
	if len(listed) != 1 || len(first.Answer.GetModels()) != 1 {
		t.Fatalf("the first version: %v, %d models", listed, len(first.Answer.GetModels()))
	}
	moved := hour(models(cheaper), testEnclaveCatalogRead(testEnclaveCatalogMachine("cpu-2", 30_000_000)))
	rows := testEnclaveCatalogRows(t, moved.Answer)
	if moved.Version != first.Version+1 || len(rows) != 1 || rows[0] == listed[0] {
		t.Fatalf("an hour later: version %d, %v", moved.Version, rows)
	}
	if price := moved.Answer.GetModels()[0].GetInputNanoUsdPerMillion(); price != first.Answer.GetModels()[0].GetInputNanoUsdPerMillion() {
		t.Errorf("the hour's read moved a model's price too: %d", price)
	}
	failed := hour(models(cheaper), &computeProviderCatalogRead{Provider: ComputeProviderIdCathedral, Err: context.DeadlineExceeded})
	if failed.Version != moved.Version || !slices.Equal(testEnclaveCatalogRows(t, failed.Answer), rows) {
		t.Errorf("a failed read: version %d, %v", failed.Version, testEnclaveCatalogRows(t, failed.Answer))
	}
	gone := hour(models(cheaper))
	if gone.Version != moved.Version+1 || testEnclaveCatalogRows(t, gone.Answer) != nil || len(gone.Answer.GetModels()) != 1 {
		t.Errorf("the seller no longer enabled: version %d, %v", gone.Version, testEnclaveCatalogRows(t, gone.Answer))
	}
	// the first version is a day old, and those since only moved the section
	job.clock.Advance(24*time.Hour - 4*time.Hour)
	rebuilt := hour(models(cheaper), &computeProviderCatalogRead{Provider: ComputeProviderIdCathedral, Err: context.DeadlineExceeded})
	if price := rebuilt.Answer.GetModels()[0].GetInputNanoUsdPerMillion(); first.Answer.GetModels()[0].GetInputNanoUsdPerMillion() <= price {
		t.Errorf("the day's rebuild was put off: %d", price)
	}
}

// A full build keeps the rows of a seller whose read failed in that hour, as it keeps its models.
func TestEnclaveCatalogSectionStandsAtAFailedBuild(t *testing.T) {
	job := newTestCatalogJob(t, nil, testEnclaveCatalogSections(t))
	job.run(testEnclaveCatalogRead(testEnclaveCatalogMachine("cpu-2", 20_000_000)))
	listed := testEnclaveCatalogRows(t, job.store.newest(t).Answer)
	job.clock.Advance(25 * time.Hour)
	job.run(testCatalogRead(ComputeProviderIdEngy, 1_000_000_000, testCatalogProviderModel("m", sidecar.ComputeLabelNone, 1, 1, 1)),
		&computeProviderCatalogRead{Provider: ComputeProviderIdCathedral, Err: context.DeadlineExceeded})
	newest := job.store.newest(t)
	if rows := testEnclaveCatalogRows(t, newest.Answer); len(listed) != 1 || !slices.Equal(rows, listed) || len(newest.Answer.GetModels()) != 1 {
		t.Errorf("the build's rows %v, standing %v, %d models", rows, listed, len(newest.Answer.GetModels()))
	}
}
