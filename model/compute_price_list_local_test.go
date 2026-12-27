package model

import (
	"encoding/json"
	"fmt"
	"testing"

	"github.com/urnetwork/sidecar"
)

// TIER-20. A catalog change appears immediately. A release with another
// family or a smaller desktop package changes the local row too.
func TestComputePriceListIncludesTheCatalogAndPackageLimits(t *testing.T) {
	catalog := testPriceListCatalog(testPriceListTable()[:1])
	catalog.Models[0].ContextWindow = 1024 * 1024
	catalog.Models[0].MaxOutput = 384 * 1024
	read := func() *ComputePriceList {
		t.Helper()
		list, err := ComputePriceListOf(&ComputePriceListArgs{Catalog: catalog})
		if err != nil || len(list.Models) != 1 {
			t.Fatalf("catalog %v %v", list, err)
		}
		return list
	}
	before := read()
	catalog.Models[0].ContextWindow = 198 * 1024
	catalog.Models[0].MaxOutput = 32 * 1024
	after := read()
	if before.Models[0].ContextWindow != 1024*1024 || before.Models[0].MaxOutput != 384*1024 ||
		after.Models[0].ContextWindow != 198*1024 || after.Models[0].MaxOutput != 32*1024 {
		t.Fatal("stale catalog limits")
	}
	local, err := computeLocalPriceRow([]byte(`{"label":"Alternate","packages":[
        {"model":"test-large","device_class":"desktop","variant":"L","context_window":98304},
        {"model":"test-small","device_class":"phone","variant":"S","context_window":32768}]}`))
	if err != nil || local.Label != "Alternate" || local.RemoteUse || len(local.Devices) != 2 || local.Devices[0].ContextWindow != 32768 || local.Devices[1].ContextWindow != 98304 {
		t.Fatalf("local %+v %v", local, err)
	}
	// The list draws the row from the release it is given, whose remote
	// harnesses alone turn the note on.
	for _, remote := range []bool{false, true} {
		data := fmt.Appendf(nil, `{"label":"Alternate","remote_use":%t,"packages":[{"model":"test-small","device_class":"phone","variant":"S","context_window":32768}]}`, remote)
		list, err := ComputePriceListOf(&ComputePriceListArgs{Catalog: catalog, Local: data})
		if err != nil || list.LocalModel.Label != "Alternate" || list.LocalModel.RemoteUse != remote {
			t.Fatalf("a release with remote use %t lists %+v, %v", remote, list, err)
		}
	}
}

// Every listed context must match a package that the native engine actually
// loads, and every package that ships must be listed.
func TestComputePriceListMatchesPinnedLocalPackages(t *testing.T) {
	manifest, err := sidecar.InferReleaseManifest(sidecar.DefaultInferSettings())
	if err != nil {
		t.Fatal(err)
	}
	release := &computeLocalPriceRelease{}
	if err := json.Unmarshal(computeLocalPriceData, release); err != nil {
		t.Fatal(err)
	}
	if len(manifest.Models) == 0 {
		t.Fatal("the release pins no local model, and the price list names some")
	}
	listed := map[string]bool{}
	for _, entry := range release.Packages {
		listed[entry.Model] = true
		pinned := manifest.Model(entry.Model)
		if pinned == nil || pinned.ContextWindow != entry.ContextWindow {
			t.Errorf("update the price list release data for %s", entry.Model)
		}
	}
	for _, pinned := range manifest.Models {
		if !listed[pinned.Model] {
			t.Errorf("the price list does not name %s", pinned.Model)
		}
	}
}
