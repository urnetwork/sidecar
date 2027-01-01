//go:build !ios_extension && !sidecar_http && !js

package sidecar

// Whether a model that runs on a machine whose holder isn't named may answer for this network, by what api says of the
// network's payments (billedOutsideEuAndUk; DESIGN-COMPUTE.md §59.6): only on a plain yes that is young enough and is
// this network's. Everything else holds the network to the rule for the EEA and the UK.

import (
	"encoding/json"
	"strings"
	"testing"
	"time"
)

func TestBilledOutsideOnlyOnAYoungYesForThisNetwork(t *testing.T) {
	maxAge := DefaultSidecarStorageSettings().Device.LimitsBilledMaxAge
	if maxAge != 24*time.Hour {
		t.Fatalf("an answer counts for %s", maxAge)
	}
	other := NewId()
	for _, c := range []struct {
		name    string
		body    string
		network *Id
		age     time.Duration
		want    bool
	}{
		{name: "no answer yet"},
		{name: "a server that does not know the field", body: `{"tier":"pro","limits":{},"enforced":true}`},
		{name: "inside, or not known", body: `{"tier":"pro","limits":{},"enforced":true,"billed_outside_eea_uk":false}`},
		{name: "outside", body: `{"tier":"pro","limits":{},"enforced":true,"billed_outside_eea_uk":true}`, want: true},
		{name: "outside on Community too", body: `{"tier":"free","limits":{},"enforced":true,"billed_outside_eea_uk":true}`, want: true},
		{name: "outside, a moment before its age ends", body: `{"tier":"pro","billed_outside_eea_uk":true}`, age: maxAge - time.Second, want: true},
		{name: "outside, too old", body: `{"tier":"pro","billed_outside_eea_uk":true}`, age: maxAge},
		{name: "another network's answer", body: `{"tier":"pro","billed_outside_eea_uk":true}`, network: &other},
	} {
		t.Log(c.name)
		instance, _, _ := enrolledInstance(t)
		device := newTestStorageSidecar(t, instance, NewId())
		clock := newHarnessTestClock()
		device.clock = clock
		if c.body != "" {
			limits := &QuotaLimits{}
			if err := json.Unmarshal([]byte(c.body), limits); err != nil {
				t.Fatal(err)
			}
			network := c.network
			if network == nil {
				network = device.enrolledNetworkId()
			}
			device.setNetworkStorageLimits(network, limits)
		}
		clock.Advance(c.age)
		models := device.computeNetworkModels(NewComputePolicyView(nil, true))
		if models.outsideEuAndUk != c.want {
			t.Fatalf("outside is %t, want %t", models.outsideEuAndUk, c.want)
		}
		reason := inferTeePlacementOf(models, nil).refusal(nil)
		if c.want != (reason == "") || !c.want && !strings.Contains(reason, "anonymous_eu") {
			t.Fatalf("the gate says %q", reason)
		}
	}
}

// The newest answer counts, in both directions, and the network's own residency stays above it.
func TestBilledOutsideFollowsTheNewestAnswer(t *testing.T) {
	instance, _, _ := enrolledInstance(t)
	device := newTestStorageSidecar(t, instance, NewId())
	clock := newHarnessTestClock()
	device.clock = clock
	view := NewComputePolicyView(nil, true)
	for _, outside := range []bool{true, false, true} {
		clock.Advance(15 * time.Minute)
		device.setStorageLimits(&QuotaLimits{Tier: storageTierPro, BilledOutsideEeaUk: outside})
		if models := device.computeNetworkModels(view); models.outsideEuAndUk != outside {
			t.Fatalf("after an answer of %t the gate reads %t", outside, models.outsideEuAndUk)
		}
	}
	models := device.computeNetworkModels(view)
	if reason := inferTeePlacementOf(models, nil).refusal(nil); reason != "" {
		t.Fatalf("the latest answer should permit this machine: %s", reason)
	}
	models.Residency = `"custodian"`
	if inferTeePlacementOf(models, nil).refusal(nil) == "" {
		t.Fatal("where the network is billed overrode its residency")
	}
}

// The exception ends without another request or a change in policy.
func TestBilledOutsideExpiresWithoutAnotherAnswer(t *testing.T) {
	instance, _, _ := enrolledInstance(t)
	device := newTestStorageSidecar(t, instance, NewId())
	clock := newHarnessTestClock()
	device.clock = clock
	view := NewComputePolicyView(nil, true)
	device.setStorageLimits(&QuotaLimits{Tier: storageTierPro, BilledOutsideEeaUk: true})
	clock.Advance(24*time.Hour - time.Second)
	if !device.computeNetworkModels(view).outsideEuAndUk {
		t.Fatal("a current answer expired early")
	}
	clock.Advance(time.Second)
	if device.computeNetworkModels(view).outsideEuAndUk {
		t.Fatal("a day old answer still counts")
	}
}

// The page of the tiers takes the mark off the company for a network billed outside, and leaves it on for every other.
func TestModelTiersPageMarksTheCompanyByWhereTheNetworkIsBilled(t *testing.T) {
	world := newTestDisclosureAckWorld(t)
	world.source.policy = testModelTiersPolicy()
	component := &computeDisclosureComponent{sidecar: &Sidecar{log: NewNoopLogger()}, settings: world.registry.Settings(), registry: world.registry,
		acks: world.acks, marks: world.marks, check: world.check}
	instance, _, _ := enrolledInstance(t)
	device := newTestStorageSidecar(t, instance, NewId())
	view := NewComputePolicyView(nil, true)
	for _, outside := range []bool{false, true} {
		device.setStorageLimits(&QuotaLimits{Tier: storageTierPro, BilledOutsideEeaUk: outside})
		page, err := component.tiersPage("en", device.computeNetworkModels(view), &HarnessModelsKeyRead{Key: &HarnessModelsKey{}}, ModelTiersAcceptedByPerson, 1)
		if err != nil {
			t.Fatal(err)
		}
		found := false
		for _, tier := range page.Tiers {
			for _, company := range tier.Companies {
				if company.DisclosureId != "inference:chutes" {
					continue
				}
				found = true
				if (company.OffRule == ModelTierOffRuleAnonymousEu) == outside {
					t.Errorf("billed outside %t: the off rule is %q", outside, company.OffRule)
				}
			}
		}
		if !found {
			t.Fatal("the page names no such company")
		}
	}
}
