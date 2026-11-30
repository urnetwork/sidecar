//go:build sidecar_testhooks && !sidecar_http && !js && !ios && !ios_extension && !android && !sdk_mobile_bind

package sidecartest_test

import (
	"testing"
	"time"

	"github.com/urnetwork/sidecar/sidecartest"
	"github.com/urnetwork/sidecar/sidecartest/mailworld"
)

func TestScenarioS6ProofGatedRelease(t *testing.T) {
	runScenarioS6T2(t, mailworld.S6ProofGatedRelease, nil)
}

func TestScenarioS6UnauthenticatedMx(t *testing.T) {
	runScenarioS6T2(t, mailworld.S6UnauthenticatedMx, nil)
}

func TestScenarioS6DataCeiling(t *testing.T) {
	runScenarioS6T2(t, mailworld.S6DataCeiling, nil)
}

func TestScenarioS6Forwarding(t *testing.T) {
	net := sidecartest.DefaultNetSettings()
	// The inbound DKIM verifier uses the wall clock to judge signature expiry.
	net.ClockStart = time.Now().UTC().Truncate(time.Second)
	runScenarioS6T2(t, mailworld.S6Forwarding, &sidecartest.ScenarioSettings{Net: net})
}

func runScenarioS6T2(t *testing.T, scenario func(testing.TB, *mailworld.S6SendSettings) *sidecartest.Scenario, settings *sidecartest.ScenarioSettings) {
	t.Helper()
	report := sidecartest.RunScenario(t, scenario(t, nil), settings)
	if len(report.RefusedRoutes) != 0 {
		t.Errorf("S6 used refused routes %v", report.RefusedRoutes)
	}
}
