//go:build !ios_extension && !sidecar_http && (!js || sidecar_page)

// D-TEE-11. A region comparison is a display read in the person's own
// cloud. It cannot select the cloud, alter a plan or authorize a launch.
package sidecar

import (
	"cmp"
	"context"
	"slices"
	"time"
)

// A current, on-device observation tied to one connected account, region,
// machine and estimate. The eligibility check includes the network floor,
// residence rule and approved provider policy. No wire caller supplies it.
type cloudRegionObservation struct {
	account   string
	label     ComputeLabel
	roundTrip time.Duration
	current   func() bool
}

// The price is the cloud's own hourly VM and disk rate, not a purchase
// through the compute service. Keep the exact plan for later comparison.
type cloudRegionQuote struct {
	current    func() bool
	account    string
	plan       CloudPlan
	label      ComputeLabel
	holder     string
	disclosure string
	hour       uint64
	roundTrip  time.Duration
}

// Display the verified technology under the current policy label. Do
// not claim custody or a verified boot chain from a machine name alone.
func cloudRegionDisclosure(cloud, machine string, label ComputeLabel) (string, string, bool) {
	family := CloudEnclaveMachine(cloud, machine)
	switch {
	case cloud == CloudGcp && family == "tdx" && label == ComputeLabelA1:
		return "Google Cloud", "Your devices check everything it boots", true
	case cloud == CloudGcp && family == "sev-snp" && label == ComputeLabelAp:
		return "Google Cloud", "Your devices check its chip's report and its firmware. Google vouches for the rest of what it boots", true
	case cloud == CloudAws && family == "sev-snp" && label == ComputeLabelAp:
		return "AWS", "AWS, and whoever holds this AWS account, could change what it boots without your devices seeing", true
	default:
		return "", "", false
	}
}

// An actual adapter estimate, a bound measurement and the currently
// selected account are all required. A missing observation is no row.
func (self *CloudWizard) compareEnclaveRegions(ctx context.Context, question CloudPlanArgs, account string,
	observe func(context.Context, CloudPlan) *cloudRegionObservation) ([]cloudRegionQuote, *cloudRegionQuote, error) {
	if self == nil || self.settings == nil || observe == nil || account == "" && question.Cloud != CloudAws || question.Region != "" ||
		question.Kind != CloudKindIndexerEnclave && question.Kind != CloudKindAgentsEnclave {
		return nil, nil, ErrCloudEnclaveEvidence
	}
	offer := self.settings.Clouds[question.Cloud]
	if offer == nil || offer.ShapeMachineTypes[question.Shape] == "" {
		return nil, nil, ErrCloudEnclaveEvidence
	}
	observations := map[string]*cloudRegionObservation{}
	rows := []cloudRegionQuote{}
	for _, region := range offer.KindRegions[question.Kind] {
		if err := ctx.Err(); err != nil {
			return nil, nil, err
		}
		if observations[region] != nil {
			return nil, nil, ErrCloudEnclaveEvidence
		}
		if question.Cloud == CloudAws && region != "us-east-2" && region != "eu-west-1" {
			continue
		}
		question.Region = region
		plan, err := self.Plan(ctx, &question)
		if err != nil || plan.MachineType != offer.ShapeMachineTypes[question.Shape] || plan.Price == nil || plan.Price.VmNanoUsdPerHour <= 0 {
			continue
		}
		hour, err := cloudEnclaveEstimate(plan.Price)
		if err != nil || hour == 0 {
			continue
		}
		// Never let an adapter or observer change another displayed row.
		copyPlan := *plan
		price := *plan.Price
		copyPlan.Price = &price
		obs := observe(ctx, copyPlan)
		if obs == nil || obs.account != account || obs.current == nil || !obs.current() || obs.roundTrip <= 0 || price != *plan.Price {
			continue
		}
		holder, line, ok := cloudRegionDisclosure(question.Cloud, plan.MachineType, obs.label)
		if !ok {
			continue
		}
		observations[region] = obs
		rows = append(rows, cloudRegionQuote{current: obs.current, account: account, plan: copyPlan, label: obs.label, holder: holder, disclosure: line, hour: hour, roundTrip: obs.roundTrip})
	}
	if err := ctx.Err(); err != nil {
		return nil, nil, err
	}
	if len(rows) == 0 {
		return nil, nil, ErrCloudEnclaveEvidence
	}
	slices.SortStableFunc(rows, func(a, b cloudRegionQuote) int { return cmp.Compare(a.hour, b.hour) })
	var preferred *cloudRegionQuote
	for i := range rows {
		row := &rows[i]
		if !observations[row.plan.Region].current() {
			return nil, nil, ErrCloudEnclaveEvidence
		}
		if preferred == nil && row.roundTrip <= self.settings.PreferredRegionRoundTrip {
			preferred = row
		}
	}
	if err := ctx.Err(); err != nil {
		return nil, nil, err
	}
	return rows, preferred, nil
}

// A price row for the provider choice. It has no selected flag or
// approval value. A connected cloud remains a separate billing route.
type enclaveProviderPrice struct {
	provider   string
	region     string
	label      string
	holder     string
	disclosure string
	hour       uint64
	ownCloud   bool
}

// Keep the same machine size throughout a comparison. Unknown or
// revoked connections cannot gain a row from a public seller's claim.
func enclaveProviderComparison(kind, shape string, catalog []*EnclaveShape, connected []cloudRegionQuote) ([]enclaveProviderPrice, error) {
	if kind != CloudKindAgentsEnclave && kind != CloudKindIndexerEnclave {
		return nil, ErrEnclaveShapeUnoffered
	}
	var rows []enclaveProviderPrice
	if len(catalog) != 0 {
		if _, err := EnclaveMachinesInOrder(catalog); err != nil {
			return nil, err
		}
		offered, err := EnclaveOffersForShape(catalog, shape)
		if err != nil && err != ErrEnclaveShapeUnoffered {
			return nil, err
		}
		for _, row := range offered {
			owner := "anonymous holder"
			if row.Provider == EnclaveProviderCathedral {
				owner = ""
			}
			rows = append(rows, enclaveProviderPrice{provider: row.Provider, region: row.RegionClaim, label: row.Label, holder: owner, disclosure: EnclaveHolderNotice(row.Provider, row.RegionClaim, cloudEnclaveSettingsRole(kind)), hour: uint64(row.HourNanoUsd)})
		}
	}
	for _, row := range connected {
		if row.plan.Kind != kind || row.plan.Shape != shape || row.account == "" || row.current == nil || !row.current() {
			continue
		}
		rows = append(rows, enclaveProviderPrice{provider: row.plan.Cloud, region: row.plan.Region, label: string(row.label), holder: row.holder, disclosure: row.disclosure, hour: row.hour, ownCloud: true})
	}
	if len(rows) == 0 {
		return nil, ErrEnclaveShapeUnoffered
	}
	slices.SortStableFunc(rows, func(a, b enclaveProviderPrice) int { return cmp.Compare(a.hour, b.hour) })
	return rows, nil
}
