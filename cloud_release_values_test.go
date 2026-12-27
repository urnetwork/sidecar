//go:build !ios_extension && !sidecar_http && !sidecar_page && !js

package sidecar

import (
	"strings"
	"testing"
	"time"
)

// Every machine that the wizard offers at AWS has a price, its disks and its address too, with the day of the prices: a
// person is never asked to make something whose cost isn't on the screen.
func TestCloudAwsPricesCoverEveryOffer(t *testing.T) {
	table, err := parseCloudAwsPrices(cloudAwsPricesFile)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := time.Parse(time.DateOnly, table.Date); err != nil {
		t.Fatalf("the prices have no day: %v", err)
	}
	settings := DefaultCloudSettings()
	config, err := newCloudAwsConfig(settings)
	if err != nil {
		t.Fatal(err)
	}
	offer := settings.Clouds[CloudAws]
	for _, kind := range offer.Kinds {
		for _, region := range offer.KindRegions[kind] {
			for shape, machineType := range offer.ShapeMachineTypes {
				// the machine's own disks: 20 GiB to start from, and an enclave's 32 GiB of scratch
				ownDisksGiB := int64(20)
				if cloudAwsKindIsEnclave(kind) {
					ownDisksGiB = 52
				}
				price, err := cloudAwsPlanPrice(config, &CloudPlan{Cloud: CloudAws, Kind: kind, Shape: shape, Region: region, MachineType: machineType, DataDiskGiB: 10})
				if err != nil || price == nil || price.VmNanoUsdPerHour <= 0 || price.DiskNanoUsdPerHour <= 0 || price.BootDiskNanoUsdPerHour*10 != price.DiskNanoUsdPerHour*ownDisksGiB ||
					price.AddressNanoUsdPerHour <= 0 || price.TableDate != table.Date {
					t.Errorf("%s %s in %s: %+v, %v", kind, machineType, region, price, err)
				}
			}
		}
	}
	// the sum has every part
	price := CloudPrice{VmNanoUsdPerHour: 1000, DiskNanoUsdPerHour: 200, BootDiskNanoUsdPerHour: 30, AddressNanoUsdPerHour: 4, Source: CloudPriceSourceTable}
	if sum := price.hourNanoUsd(); sum != 1234 {
		t.Errorf("an hour costs %d", sum)
	}
	// the caller's copy is its own
	settings.Aws.PriceTable.VmNanoUsdPerHour["us-east-2"]["m6a.large"] = 1
	if DefaultCloudSettings().Aws.PriceTable.VmNanoUsdPerHour["us-east-2"]["m6a.large"] == 1 {
		t.Error("one caller's change reached the others")
	}
}

// A release's values turn both clouds on, each cloud by its own. A test version has no template, since only a release
// publishes one.
func TestCloudReleaseValues(t *testing.T) {
	values, err := parseCloudReleaseValues([]byte(`{"format":1,"google_client_id":"id.example","google_client_secret":"in-every-app","google_browser_client_id":"page.example",` +
		`"google_image_project":"images-example","aws_template_bucket":"templates-example","aws_template_region":"us-east-2"}`))
	if err != nil {
		t.Fatal(err)
	}
	settings := DefaultCloudSettings()
	values.apply(settings, "2026.12.27+5")
	if settings.Gcp.OauthClientId != "id.example" || settings.Gcp.OauthBrowserClientId != "page.example" ||
		settings.Gcp.KindImages[CloudKindAgentsEnclave] != "projects/images-example/global/images/family/ur-enclave" ||
		settings.Gcp.KindImages[CloudKindIndexer] != "projects/images-example/global/images/family/ur-indexer" {
		t.Errorf("Google: %+v", settings.Gcp)
	}
	if want := "https://templates-example.s3.us-east-2.amazonaws.com/ur/2026.12.27-5/ur-cloud-aws-2026.12.27-5.json"; settings.Aws.TemplateUrl != want {
		t.Errorf("the template: %s", settings.Aws.TemplateUrl)
	}
	if want := "https://templates-example.s3.us-east-2.amazonaws.com/ur/2026.12.27-5/ur-cloud-aws-device-2026.12.27-5.json"; settings.Aws.DeviceTemplateUrl != want {
		t.Errorf("the template for another device: %s", settings.Aws.DeviceTemplateUrl)
	}
	settings = DefaultCloudSettings()
	values.apply(settings, "")
	if settings.Aws.TemplateUrl != "" || settings.Aws.DeviceTemplateUrl != "" {
		t.Error("a test version names a template that no release published")
	}
	for _, data := range []string{``, `{}`, `{"format":2}`, `{"format":1,"another":""}`, `{"format":1} {}`} {
		if _, err := parseCloudReleaseValues([]byte(data)); err == nil {
			t.Errorf("read %q", data)
		}
	}
	if _, err := parseCloudReleaseValues(cloudReleaseValuesFile); err != nil {
		t.Error(err)
	}
}

// Every part that costs money is named as one, on both clouds, with the cloud's own page where it has one.
func TestCloudPartsNameWhatCostsMoney(t *testing.T) {
	for _, place := range []*CloudStackResources{
		{Cloud: CloudAws, Region: "us-east-2", Names: map[string]string{cloudAwsNameInstance: "i-0123456789abcdef0", cloudAwsNameVolume: "vol-0123456789abcdef0"}},
		{Cloud: CloudGcp, Region: "us-central1"},
	} {
		place.StackId = testConfigId("a stack's parts")
		record := &CloudStackRecord{StackId: place.StackId, Cloud: place.Cloud, Resources: place}
		costs := 0
		for _, part := range cloudStackParts(record) {
			if part.State != CloudPartThere {
				t.Errorf("%s: %+v", place.Cloud, part)
			}
			if part.Costs {
				costs += 1
			}
			if part.Url != "" && !strings.HasPrefix(part.Url, "https://") {
				t.Errorf("%s: %+v", place.Cloud, part)
			}
		}
		if costs != 4 || len(cloudMaybeLeft(record)) != 4 {
			t.Errorf("%s: %d parts cost money, %+v", place.Cloud, costs, cloudMaybeLeft(record))
		}
	}
}
