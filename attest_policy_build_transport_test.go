//go:build !ios_extension && !sidecar_http && !js

// QD-1794's signing gate on a provider's TEE transport descriptor (DESIGN-COMPUTE §5.4, §6.6, §14.10; D-TEEP-4): with
// the pipeline's default settings Build and CheckSignable refuse a policy whose provider line carries transport,
// naming the provider and never the descriptor, a reissue of a policy that kept the descriptor included; with
// ComputePolicyBuildSettings.TeeTransportSignable set the same policy builds, checks as signable and signs; a policy
// without the descriptor builds and checks either way. Off the js test leg, as the builder's tests are.

package sidecar

import (
	"errors"
	"strings"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"
)

// The pipeline's default leaves transport unsignable, and a builder keeps whichever value its settings give, the
// copy that fills in the devices' and the plan reader's settings included.
func TestPolicyBuildSettingsLeaveTeeTransportUnsignable(t *testing.T) {
	if DefaultComputePolicyBuildSettings().TeeTransportSignable {
		t.Fatal("the default settings sign a provider's transport")
	}
	if NewComputePolicyBuilder(nil).Settings().TeeTransportSignable {
		t.Fatal("a builder with no settings signs a provider's transport")
	}
	enabled := NewComputePolicyBuilder(&ComputePolicyBuilderArgs{
		Settings: &ComputePolicyBuildSettings{PolicyMaxLifetime: 90 * 24 * time.Hour, TeeTransportSignable: true},
	})
	if settings := enabled.Settings(); !settings.TeeTransportSignable || settings.Attest == nil || settings.Plan == nil {
		t.Fatal("filling in the settings dropped TeeTransportSignable")
	}
}

// Every text of the test descriptor a refusal must not echo.
func testAttestTeeTransportTexts(transport *ComputePolicyTeeTransport) []string {
	texts := []string{
		transport.Evidence.Host, transport.Evidence.Path,
		transport.InstanceList.Host, transport.InstanceList.Path,
		transport.Invoke.Host, transport.Invoke.Path,
		transport.Envelope,
	}
	return append(texts, transport.InvokeHeaders...)
}

// The default applies to the whole policy, staging's and production's: a provider line after one without transport,
// a document built elsewhere, and a reissue that keeps the descriptor from the policy before it are all refused,
// naming the provider alone. With the setting on the same policy builds, checks as signable, signs and verifies; a
// policy without the descriptor builds and checks as signable in both settings, and the default builder verifies what
// the opted-in sitting signed, since only signing is gated.
func TestPolicyBuilderRefusesTeeTransportUntilReadersShip(t *testing.T) {
	keys := newTestAttestKeys(t)
	transport := testComputePolicyTeeTransport()
	withTransport := func() *ComputePolicyChangeSet {
		changes := testAttestReleaseChanges()
		provider := changes.Providers[0]
		provider.Transport = testComputePolicyTeeTransport()
		earlier := &ComputePolicyProvider{
			Id:      "teeearlier",
			Cpus:    provider.Cpus,
			Schemes: provider.Schemes,
			Label:   provider.Label,
		}
		changes.Providers = []*ComputePolicyProvider{earlier, provider}
		return changes
	}
	carrierId := withTransport().Providers[1].Id
	release := testAttestProductionRelease("FixtureOnlyAlias")
	release.ApprovedIdentities = append(release.ApprovedIdentities, "teeearlier")

	for _, staging := range []bool{false, true} {
		signer, namespace := keys.policy, ComputePolicyNamespace
		if staging {
			signer, namespace = keys.staging, ComputePolicyStagingNamespace
		}
		newBuilder := func(signable bool) *ComputePolicyBuilder {
			settings := DefaultComputePolicyBuildSettings()
			settings.TeeTransportSignable = signable
			return NewComputePolicyBuilder(&ComputePolicyBuilderArgs{
				Settings:          settings,
				Staging:           staging,
				ProductionRelease: release,
				ReleaseKeys:       []ssh.PublicKey{keys.release.PublicKey()},
				Clock:             newTestAttestClock(testAttestNow),
			})
		}
		guarded := newBuilder(false)
		enabled := newBuilder(true)
		wantRefusal := func(step string, err error) {
			t.Helper()
			testAttestWantBuildRefused(t, namespace+" "+step, err, errComputePolicyBuildTeeTransport)
			if err == nil {
				return
			}
			if !strings.Contains(err.Error(), "provider "+carrierId+" ") {
				t.Errorf("%s %s: the refusal does not name the provider carrying transport: %v", namespace, step, err)
			}
			if strings.Contains(err.Error(), "teeearlier") {
				t.Errorf("%s %s: the refusal names a provider without transport: %v", namespace, step, err)
			}
			for _, text := range testAttestTeeTransportTexts(transport) {
				if strings.Contains(err.Error(), text) {
					t.Errorf("%s %s: the refusal echoes the descriptor's %q", namespace, step, text)
				}
			}
		}

		// the setting off: the first build is refused
		refused, err := guarded.Build(&ComputePolicyBuildArgs{Changes: withTransport()})
		wantRefusal("build", err)
		if refused != nil {
			t.Fatalf("%s: the default builder returned a policy carrying transport", namespace)
		}

		// the setting on: the same change set builds, checks as signable, signs and verifies
		built, err := enabled.Build(&ComputePolicyBuildArgs{Changes: withTransport()})
		if err != nil {
			t.Fatalf("%s: %v", namespace, err)
		}
		if _, err := enabled.CheckSignable(built.Document); err != nil {
			t.Fatalf("%s: %v", namespace, err)
		}
		signature := testAttestSign(t, signer, namespace, built.Document)
		for _, verifier := range []*ComputePolicyBuilder{enabled, guarded} {
			verified, err := verifier.Verify(built.Document, signature, testAttestCertificateOf(t, signer))
			if err != nil {
				t.Fatalf("%s: a signed policy carrying transport did not verify: %v", namespace, err)
			}
			if provider := verified.Provider(carrierId); provider == nil || provider.Transport == nil {
				t.Fatalf("%s: the verified policy lost the transport", namespace)
			}
		}

		// the setting off again: the document built elsewhere, and a reissue keeping its descriptor, are refused
		signable, err := guarded.CheckSignable(built.Document)
		wantRefusal("sign", err)
		if signable != nil {
			t.Fatalf("%s: the default builder took a document carrying transport as signable", namespace)
		}
		reissued, err := guarded.Build(&ComputePolicyBuildArgs{Previous: built.Policy})
		wantRefusal("reissue", err)
		if reissued != nil {
			t.Fatalf("%s: the default builder reissued a policy carrying transport", namespace)
		}
		if _, err := enabled.Build(&ComputePolicyBuildArgs{Previous: built.Policy}); err != nil {
			t.Fatalf("%s: the opted-in reissue was refused: %v", namespace, err)
		}

		// replacing the provider without its descriptor, and a policy that never had one, pass in both settings
		restoredChanges := &ComputePolicyChangeSet{Providers: testAttestReleaseChanges().Providers}
		for _, builder := range []*ComputePolicyBuilder{guarded, enabled} {
			restored, err := builder.Build(&ComputePolicyBuildArgs{Previous: built.Policy, Changes: restoredChanges})
			if err != nil {
				t.Fatalf("%s: dropping the descriptor did not build: %v", namespace, err)
			}
			for _, provider := range restored.Policy.Providers {
				if provider.Transport != nil {
					t.Fatalf("%s: provider %s kept its transport", namespace, provider.Id)
				}
			}
			plain, err := builder.Build(&ComputePolicyBuildArgs{Changes: testAttestReleaseChanges()})
			if err != nil {
				t.Fatalf("%s: a policy without transport did not build: %v", namespace, err)
			}
			for _, document := range [][]byte{restored.Document, plain.Document} {
				if _, err := builder.CheckSignable(document); err != nil {
					t.Fatalf("%s: a policy without transport is not signable: %v", namespace, err)
				}
			}
		}
	}
}

// CheckSignable runs the gate only after a production release's checks, so a provider id the operator's registry
// holds is refused by the registry check, which never echoes it, and never named by the transport refusal.
func TestPolicyBuilderTeeTransportRefusalFollowsReleaseChecks(t *testing.T) {
	changes := testAttestReleaseChanges()
	changes.Providers[0].Transport = testComputePolicyTeeTransport()
	identifier := changes.Providers[0].Id
	settings := DefaultComputePolicyBuildSettings()
	settings.TeeTransportSignable = true
	built, err := NewComputePolicyBuilder(&ComputePolicyBuilderArgs{
		Settings: settings,
		Clock:    newTestAttestClock(testAttestNow),
	}).Build(&ComputePolicyBuildArgs{Changes: changes})
	if err != nil {
		t.Fatal(err)
	}
	production := NewComputePolicyBuilder(&ComputePolicyBuilderArgs{
		Clock:             newTestAttestClock(testAttestNow),
		ProductionRelease: testAttestProductionRelease(identifier),
	})
	_, err = production.CheckSignable(built.Document)
	testAttestWantProductionDeny(t, "a registered provider id", err, errComputePolicyProductionDenyText, identifier)
	if errors.Is(err, errComputePolicyBuildTeeTransport) {
		t.Error("the transport gate ran before the production release's checks")
	}
}
