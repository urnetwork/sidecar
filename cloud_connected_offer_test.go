//go:build !js && !ios && !android && !sdk_mobile_bind && !ios_extension && !sidecar_http && !sidecar_page

// Local T3 connection, pricing and disclosure checks. A synthetic
// catalog has no way to contact a provider or create a stack.
package sidecar

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"math"
	"strings"
	"testing"
	"time"
)

// The previously verified fixture price, never a provider call.
type testConnectedCatalog struct {
	*testCloudAdapter
	rate cloudConnectedRate
}

// Expose the already verified synthetic result, including wrong bindings.
func (self *testConnectedCatalog) connectedCatalogPrice(project string, request CloudPlanArgs) (cloudConnectedRate, bool) {
	return self.rate, true
}

// A dated release table must name the right confidential VM and disk.
func TestCloudConnectedPrice(t *testing.T) {
	wizard := testRegionWizard(t)
	request := CloudPlanArgs{Cloud: CloudAws, Kind: CloudKindAgentsEnclave, Shape: "cpu-2", Region: "us-east-2"}
	now := time.Date(2026, time.December, 2, 1, 0, 0, 0, time.UTC)
	wizard.args.Now = func() time.Time { return now }
	const account = "123456789012"
	valid := wizard.connectedPrice(request, account)
	if valid == nil || valid.price.VmNanoUsdPerHour != 22_000_000 || valid.price.DiskNanoUsdPerHour != 1_000_000 {
		t.Fatal("missing confidential fee or minimum disk")
	}
	table := wizard.settings.Aws.PriceTable
	for _, change := range []string{"disk", "overflow", "vm", "fee", "future", "kind", "region", "shape", "account", "unoffered"} {
		t.Log(change)
		ask, owner := request, account
		wizard.settings.Aws.PriceTable = table
		wizard.settings.Aws.SevSnpFeePercent = 10
		switch change {
		case "disk":
			wizard.settings.Aws.PriceTable.DiskGibNanoUsdPerHour = nil
		case "overflow":
			wizard.settings.Aws.PriceTable.DiskGibNanoUsdPerHour = map[string]int64{ask.Region: math.MaxInt64}
		case "vm":
			wizard.settings.Aws.PriceTable.VmNanoUsdPerHour = map[string]map[string]int64{ask.Region: {"m6a.large": math.MaxInt64}}
		case "fee":
			wizard.settings.Aws.SevSnpFeePercent = 0
		case "future":
			wizard.settings.Aws.PriceTable.Date = "2026-12-03"
		case "kind":
			ask.Kind = CloudKindIndexer
		case "region":
			ask.Region = "us-east-1"
		case "shape":
			ask.Shape = "cpu-4"
		case "account":
			owner = "other"
		case "unoffered":
			ask.DataDiskGiB = math.MaxInt64
		}
		if wizard.connectedPrice(ask, owner) != nil {
			t.Fatal("unproved price")
		}
	}
}

// Require the real billing source, exact project, region, machine and
// disk terms. A SKU or a price for one project cannot cover another.
func TestCloudConnectedCatalog(t *testing.T) {
	world := newTestCloudWizardWorld(t)
	adapter := &testConnectedCatalog{testCloudAdapter: world.adapter}
	world.rebuild(t, adapter)
	world.releaseEnclaves()
	wizard := world.wizard
	now := wizard.args.Now()
	ask := CloudPlanArgs{Cloud: CloudGcp, Kind: CloudKindAgentsEnclave, Shape: "cpu-2", Region: "us-central1", DataDiskGiB: 10}
	const project = "synthetic-project"
	base := cloudConnectedRate{project: project, plan: ask, machine: "n2d-standard-2", machineSku: "machine", diskSku: "disk", confidentialSku: "fee",
		price:    CloudPrice{Source: CloudPriceSourceCatalog, VmNanoUsdPerHour: 20_000_000, DiskNanoUsdPerHour: 100_000},
		observed: now.Add(-time.Minute), expires: now.Add(time.Minute)}
	for _, change := range []string{"ok", "project", "shape", "region", "machine", "disk", "sku", "confidential", "expired", "future", "source", "free"} {
		t.Log(change)
		adapter.rate = base
		switch change {
		case "project":
			adapter.rate.project = "changed-project"
		case "shape":
			adapter.rate.plan.Shape = "cpu-4"
		case "region":
			adapter.rate.plan.Region = "europe-west4"
		case "machine":
			adapter.rate.machine = "c3-standard-4"
		case "disk":
			adapter.rate.plan.DataDiskGiB++
		case "sku":
			adapter.rate.diskSku = base.machineSku
		case "confidential":
			adapter.rate.confidentialSku = ""
		case "expired":
			adapter.rate.expires = now
		case "future":
			adapter.rate.observed = now.Add(time.Second)
		case "source":
			adapter.rate.price.Source = CloudPriceSourceTable
		case "free":
			adapter.rate.price.DiskNanoUsdPerHour = 0
		}
		if (wizard.connectedPrice(ask, project) != nil) != (change == "ok") {
			t.Fatal("catalog evidence")
		}
	}
	wizard.args.Adapters[CloudGcp] = world.adapter
	if wizard.connectedPrice(ask, project) != nil || len(adapter.calls) > 0 {
		t.Fatal("queried the cloud or inferred a price")
	}
}

// Read a real synthetic certificate and the enrolled keychain's
// credential without a provider identity request. A stale, missing
// or changed device can no longer contribute a price.
func TestCloudConnectedDevice(t *testing.T) {
	host := newCloudRemovalTestHost(t)
	wizard := host.wizard
	id := host.credential.StackId
	stack := &cloudRemovalStack{Record: host.store.records[id], Credential: host.credential, VaultId: NewId(), Version: 1}
	stack.Own = stack.Record.Devices[0].CertificateSha256
	now := wizard.args.Now()
	store := wizard.args.Credentials
	if !cloudConnectedDevice(store, stack, id, now) {
		t.Fatal("local connection")
	}
	for _, change := range []string{"revoked", "replaced", "disconnected", "old", "changed", "version", "expired", "other"} {
		t.Log(change)
		copy := *stack
		stamp := now
		switch change {
		case "revoked":
			copy.Remove = []string{host.target}
		case "replaced":
			copy.Own = host.orphan
		case "disconnected":
			copy.Credential = nil
		case "old":
			copy.Record = cloneCloudStackRecord(stack.Record)
			copy.Record.Step = CloudStepNone
		case "changed":
			different := *stack.Credential
			different.Account = "other-project"
			copy.Credential = &different
		case "version":
			copy.Version = 0
		case "expired":
			stamp = now.AddDate(100, 0, 0)
		case "other":
			copy.Record = cloneCloudStackRecord(stack.Record)
			copy.Record.StackId = NewId()
		}
		if cloudConnectedDevice(store, &copy, id, stamp) {
			t.Fatal("accepted stale connection")
		}
	}
	if host.adapter.reads != 0 || len(host.adapter.calls) > 0 {
		t.Fatal("provider contact")
	}
}

// Keep stable rows in price order. Neither account nor identifier
// crosses the device interface, even when the cheaper choice changes.
func TestCloudConnectedReturn(t *testing.T) {
	id := NewId()
	second := NewId()
	identity := &SidecarIdentity{NetworkId: NewId(), SidecarId: NewId(), Generation: 1}
	question := CloudPlanArgs{Kind: CloudKindAgentsEnclave, Shape: "cpu-2"}
	for _, change := range []string{"ok", "duplicate", "ambiguous", "lost", "credential", "trust", "authorization", "device", "price", "inventory", "canceled", "wrong shape", "provider input", "region input"} {
		t.Log(change)
		ctx, cancel := context.WithCancel(t.Context())
		ids := []Id{id, second}
		if change == "duplicate" {
			ids[1] = id
		}
		count := 0
		calls := map[Id]int{}
		inventory := func() ([]Id, error) {
			count++
			if count > 1 && change == "inventory" {
				return ids[:1], nil
			}
			return ids, nil
		}
		read := func(_ context.Context, key Id, request CloudPlanArgs) *cloudConnectedProof {
			calls[key]++
			scope := &cloudRegionScope{identity: identity.clone(), member: identity.SidecarId, chain: "history", version: 1, policy: 1, label: ComputeLabelAp}
			price := CloudPrice{Source: CloudPriceSourceCatalog, VmNanoUsdPerHour: 2_000, DiskNanoUsdPerHour: 100}
			request.Cloud, request.Region = CloudGcp, "us-central1"
			if key == second && change != "ambiguous" {
				request.Region = "europe-west4"
				price.VmNanoUsdPerHour = 1_000
			}
			rate := &cloudConnectedRate{project: "secret-project", plan: request, price: price, machine: "n2d-standard-2"}
			stack := &cloudRemovalStack{Credential: &CloudCredential{Account: "secret-project", StackId: key}}
			proof := cloudConnectedDisplay(rate, scope, stack, 2, 1)
			if proof == nil {
				t.Fatal("fixture")
			}
			if key == second && calls[key] == 2 {
				switch change {
				case "lost":
					return nil
				case "credential":
					proof.stack = sha256.Sum256([]byte("replacement"))
				case "trust":
					scope.policy++
				case "authorization":
					proof.authority++
				case "device":
					scope.identity.Generation++
				case "price":
					proof.terms.price.DiskNanoUsdPerHour++
				case "canceled":
					cancel()
				case "wrong shape":
					proof.offer.Shape = "cpu-4"
				}
			}
			return proof
		}
		request := question
		if change == "provider input" {
			request.Cloud = CloudGcp
		}
		if change == "region input" {
			request.Region = "us-central1"
		}
		rows, err := cloudConnectedOffers(ctx, request, inventory, read)
		cancel()
		if change != "ok" {
			if err == nil || len(rows) != 0 {
				t.Fatal("unproved display")
			}
			continue
		}
		if err != nil || len(rows) != 2 || rows[0].HourNanoUsd != 1_100 || rows[1].HourNanoUsd != 2_100 || rows[0].Holder != "Google Cloud" {
			t.Fatal("prices", err)
		}
		reply, err := json.Marshal(rows)
		if err != nil {
			t.Fatal(err)
		}
		for _, secret := range []string{"secret-project", id.String(), second.String(), "account", "stack", "plan_id", "timing", "credential", "secret", "preferred"} {
			if strings.Contains(string(reply), secret) {
				t.Fatal("private field", secret)
			}
		}
	}
}
