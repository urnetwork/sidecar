//go:build !ios_extension && !sidecar_http && !sidecar_page && !js

// The CL5 price path uses the AWS adapter's actual dated table. The
// clocked connection is always replaced before running a read.
package sidecar

import (
	"context"
	"errors"
	"net"
	"strings"
	"testing"
	"time"

	"github.com/urnetwork/sidecar/protocol"
)

// Supply only a dated price table and a no-network adapter.
func testRegionWizard(t *testing.T) *CloudWizard {
	t.Helper()
	world := newTestCloudWizardWorld(t)
	now := cloudAwsTestSuiteTime
	adapter, err := newCloudAwsTestAdapter(t, &now, func(settings *CloudSettings) {
		settings.Aws.PriceTable = CloudPriceTable{
			Date: "2026-12-01",
			VmNanoUsdPerHour: map[string]map[string]int64{
				"us-east-2": {"m6a.large": 20_000_000},
				"eu-west-1": {"m6a.large": 22_000_000},
			},
			DiskGibNanoUsdPerHour: map[string]int64{"us-east-2": 100_000, "eu-west-1": 100_000},
		}
		world.settings = settings
	})
	if err != nil {
		t.Fatal(err)
	}
	world.rebuild(t, world.adapter)
	world.releaseEnclaves()
	world.wizard.args.Adapters[CloudAws] = &testCloudCompleteBuild{CloudAdapter: adapter}
	return world.wizard
}

// An adapter in a build that lacks nothing to make any kind in its cloud.
type testCloudCompleteBuild struct {
	CloudAdapter
}

// See CloudAdapter.
func (self *testCloudCompleteBuild) MissingToMake(kind string) string {
	return ""
}

// The transport is in memory. Advance only the injected clock and check
// the address, elapsed interval and unsuccessful dial independently.
func TestCloudRegionDialClock(t *testing.T) {
	wizard := testRegionWizard(t)
	clock := newHarnessTestClock()
	wizard.args.Now = clock.Now
	client, server := net.Pipe()
	defer client.Close()
	defer server.Close()
	ctx := t.Context()
	endpoint := "192.0.2.1:443"
	connection, elapsed, err := wizard.cloudRegionDial(ctx, endpoint, func(got context.Context, network, address string) (net.Conn, error) {
		if got != ctx || network != "tcp" || address != endpoint {
			t.Fatal("wrong regional dial", network, address)
		}
		clock.Advance(7*time.Millisecond + time.Nanosecond)
		return client, nil
	})
	if err != nil || connection != client || elapsed != 7*time.Millisecond+time.Nanosecond {
		t.Fatal("unexpected connection or duration", elapsed, err)
	}
	canceled, cancel := context.WithCancel(ctx)
	defer cancel()
	connection, elapsed, err = wizard.cloudRegionDial(canceled, endpoint, func(got context.Context, network, address string) (net.Conn, error) {
		clock.Advance(time.Millisecond)
		cancel()
		return nil, got.Err()
	})
	if connection != nil || elapsed != 0 || !errors.Is(err, context.Canceled) {
		t.Fatal("failed connection produced a measurement", elapsed, err)
	}
}

// The cheapest overall can be slower than the cutoff by a nanosecond.
// A single chosen shape includes the confidential fee and its disks: the data disk's 10 GiB, the machine's own 20 and its
// scratch disk's 32.
func TestCloudRegionDeviceRead(t *testing.T) {
	wizard := testRegionWizard(t)
	question := CloudPlanArgs{Cloud: CloudAws, Kind: CloudKindAgentsEnclave, Shape: "cpu-2"}
	// Compare the complete URL with the independently released endpoint
	// template. Changes to the wizard's private copy must leave these hosts unchanged.
	template := DefaultCloudSettings().Clouds[CloudAws].EndpointUrls[cloudAwsServiceEc2]
	east := strings.ReplaceAll(template, "{region}", "us-east-2")
	west := strings.ReplaceAll(template, "{region}", "eu-west-1")
	if east == west {
		t.Fatal("missing regional endpoints")
	}
	fast := 50 * time.Millisecond
	slow := fast + time.Nanosecond
	current := true
	calls := 0
	read := func() []CloudRegionOffer {
		rows, err := wizard.regionOffers(t.Context(), question, ComputeLabelAp, func() bool { return current }, func(ctx context.Context, host string) time.Duration {
			if _, ok := ctx.Deadline(); !ok {
				t.Fatal("unbounded measurement")
			}
			calls++
			switch "https://" + host {
			case east:
				return slow
			case west:
				return fast
			default:
				t.Fatal("unapproved endpoint", host)
				return 0
			}
		})
		if err != nil && len(rows) > 0 || err == nil && len(rows) == 0 {
			t.Fatal(rows, err)
		}
		return rows
	}
	rows := read()
	if len(rows) != 2 || calls != 2 || rows[0].HourNanoUsd != 28_200_000 || rows[1].HourNanoUsd != 30_400_000 ||
		rows[0].Preferred || !rows[1].Preferred || rows[0].RoundTripMicros != 50_001 || rows[1].RoundTripMicros != 50_000 ||
		rows[1].Label != ComputeLabelAp || rows[1].Holder != "AWS" || rows[1].Disclosure == "" {
		t.Fatal(rows, calls)
	}
	fast = slow
	if rows = read(); len(rows) != 2 || rows[0].Preferred || rows[1].Preferred {
		t.Fatal("preselected a slow region", rows)
	}
	fast = 0
	if rows = read(); len(rows) != 0 {
		t.Fatal("partial times", rows)
	}
	calls = 0
	current = false
	if rows = read(); len(rows) != 0 || calls != 0 {
		t.Fatal("retired visit", rows, calls)
	}
	current = true
	question.Cloud = CloudGcp
	if rows = read(); len(rows) != 0 || calls != 0 {
		t.Fatal("used the global endpoint", rows, calls)
	}
	question.Cloud = CloudAws
	wizard.settings.Clouds[CloudAws].EndpointUrls[cloudAwsServiceEc2] += ".example"
	if rows = read(); len(rows) != 0 || calls != 0 {
		t.Fatal("changed endpoint", rows, calls)
	}
}

// A revoked read must not publish even one measured row. Missing
// release prices, including the disk or confidential fee, are unknown.
func TestCloudRegionIncomplete(t *testing.T) {
	question := CloudPlanArgs{Cloud: CloudAws, Kind: CloudKindIndexerEnclave, Shape: "cpu-2"}
	for _, tc := range []string{"retired", "price", "disk", "fee", "role", "timing", "preselected", "other region", "family"} {
		wizard := testRegionWizard(t)
		ask := question
		switch tc {
		case "price":
			wizard.settings.Aws.PriceTable = CloudPriceTable{}
		case "disk":
			wizard.settings.Aws.PriceTable.DiskGibNanoUsdPerHour = nil
		case "fee":
			wizard.settings.Aws.SevSnpFeePercent = 0
		case "role":
			ask.Kind = CloudKindIndexer
		case "timing":
			wizard.settings.RegionReadTimeout = 0
		case "preselected":
			ask.Region = "us-east-2"
		case "other region":
			wizard.settings.Clouds[CloudAws].KindRegions[ask.Kind] = []string{"unknown"}
		case "family":
			wizard.settings.Clouds[CloudAws].ShapeMachineTypes["cpu-2"] = "c3-standard-4"
		}
		active := true
		calls := 0
		rows, err := wizard.regionOffers(t.Context(), ask, ComputeLabelAp, func() bool { return active }, func(context.Context, string) time.Duration {
			calls++
			active = false
			return time.Millisecond
		})
		if err == nil || len(rows) != 0 || tc == "retired" && calls != 1 || tc != "retired" && calls != 0 {
			t.Fatal(tc, err, rows, calls)
		}
	}
}

// The machine alone provides no assurance. Recheck a matching current
// profile, the signed limits and identity on every observation.
func TestCloudRegionCurrentPolicy(t *testing.T) {
	now := cloudAwsTestSuiteTime
	profile := &ComputePolicyProfile{Id: "release", Cpu: "snp", PayloadRootSha256: "fixture", ExpiresMs: now.Add(time.Hour).UnixMilli()}
	seller := &ComputePolicyProvider{Id: CloudAws, Label: ComputeLabelAp, Cpus: []string{"snp"}, Profiles: []*ComputePolicyProfile{profile}}
	policy := &ComputePolicy{Version: 1, NotAfterMs: profile.ExpiresMs, Providers: []*ComputePolicyProvider{seller}}
	if cloudRegionLabel(policy, CloudAws, "m6a.large", now) != ComputeLabelAp ||
		cloudRegionLabel(policy, CloudAws, "m6a.large", now.Add(time.Hour)) != "" ||
		cloudRegionLabel(policy, CloudGcp, "m6a.large", now) != "" {
		t.Fatal("missing or expired profile")
	}
	policy.Revoked.Profiles = []string{profile.Id}
	if cloudRegionLabel(policy, CloudAws, "m6a.large", now) != "" {
		t.Fatal("revoked profile")
	}
	rows := &protocol.AclComputeRows{EnclaveShapes: []string{"cpu-2"}}
	if !cloudRegionAllows(rows, "cpu-2", ComputeLabelAp) || cloudRegionAllows(rows, "cpu-4", ComputeLabelAp) {
		t.Fatal("shape")
	}
	rows.EnclaveAssuranceFloor = protocol.ComputeAssurance_COMPUTE_ASSURANCE_A1
	if cloudRegionAllows(rows, "cpu-2", ComputeLabelAp) {
		t.Fatal("floor")
	}
	scope := &cloudRegionScope{identity: &SidecarIdentity{Generation: 1}, member: NewId(), version: 1, policy: 1}
	copyScope := *scope
	copyScope.identity = scope.identity.clone()
	if !scope.matches(&copyScope) {
		t.Fatal("freshly read scope changed")
	}
	copyScope.identity.Generation++
	if scope.matches(&copyScope) {
		t.Fatal("generation")
	}
	copyScope.identity = scope.identity.clone()
	copyScope.policy++
	if scope.matches(&copyScope) {
		t.Fatal("policy")
	}
}
