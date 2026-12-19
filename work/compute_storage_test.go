package work

// compute_storage's run reads the hosted store's sample once an hour (tier-storage-suspend-warnings): the tap answers
// each page its sampler gives and keeps every page read, for the deletion warnings after the charges.

import (
	"context"
	"errors"
	"testing"

	operator "github.com/urnetwork/operator-core"

	"github.com/urnetwork/sidecar/controller"
)

// A sample of fixed pages, a failure after them.
type testPagedStorageSampler struct {
	pages [][]*controller.ComputeStorageSample
	reads int
}

// Return the next page, failing reads past the last one.
func (self *testPagedStorageSampler) StorageSample(ctx context.Context, after *operator.Id, limit int) ([]*controller.ComputeStorageSample, error) {
	if len(self.pages) <= self.reads {
		return nil, errors.New("the sample did not answer")
	}
	page := self.pages[self.reads]
	self.reads += 1
	return page, nil
}

// Each page passes through as given and is kept, in order; a failed read passes its error and keeps nothing.
func TestComputeStorageSampleTapKeepsEachPage(t *testing.T) {
	first := []*controller.ComputeStorageSample{{NetworkId: operator.Id{0x01}, StoredByteCount: 1}, {NetworkId: operator.Id{0x02}, StoredByteCount: 2}}
	second := []*controller.ComputeStorageSample{{NetworkId: operator.Id{0x03}, StoredByteCount: 3}}
	tap := &computeStorageSampleTap{sampler: &testPagedStorageSampler{pages: [][]*controller.ComputeStorageSample{first, second}}}
	for i, want := range [][]*controller.ComputeStorageSample{first, second} {
		page, err := tap.StorageSample(context.Background(), nil, 2)
		if err != nil || len(page) != len(want) || page[0] != want[0] {
			t.Fatalf("page %d: %v %v", i, page, err)
		}
	}
	if _, err := tap.StorageSample(context.Background(), nil, 2); err == nil {
		t.Error("a failed read passes its error")
	}
	if len(tap.samples) != 3 || tap.samples[0] != first[0] || tap.samples[2] != second[0] {
		t.Errorf("kept %v", tap.samples)
	}
}
