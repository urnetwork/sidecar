//go:build !js

package sidecar

import (
	"encoding/hex"
	"slices"
	"strings"
	"testing"

	sevabi "github.com/google/go-sev-guest/abi"
)

// Every SEV-SNP machine at AWS is a Milan, which holds an enclave only by a custodian. In the person's own account that is
// AWS, and only for a report that passed everything: signed by the key that AMD gives to an enrolled cloud alone, of the
// measurement that the release and the signed list name, in a region whose country is known. The result names AWS and the
// region, and the label stays AP.
func TestEnclaveVerifyAwsHoldsAMilanInThePersonsAccount(t *testing.T) {
	bootstrap := testEnclaveCloudBootstrap(t, EnclaveProviderAws, testConfigId("an AWS maker"))
	for _, test := range []struct {
		name string
		edit func(world *testEnclaveVerifyWorld, args *EnclaveVerifyArgs, provides *CloudEnclaveProviderArgs)
		// after the release is brought beside the evidence
		region func(settings *CloudEnclaveSettings)
		check  string
	}{
		{name: "sound"},
		{name: "no release", check: AttestCheckRelease, edit: func(world *testEnclaveVerifyWorld, args *EnclaveVerifyArgs, provides *CloudEnclaveProviderArgs) {
			provides.Release = nil
		}},
		{name: "a region with no named place", check: AttestTeeCheckPolicy, region: func(settings *CloudEnclaveSettings) { settings.AwsRegionPlaces = nil }},
		{name: "a region in a country of concern", check: AttestTeeCheckPolicy, region: func(settings *CloudEnclaveSettings) {
			settings.AwsRegionPlaces = map[string]CloudRegionPlace{"us-east-2": {Country: "HK"}}
		}},
		{name: "a report the chip's own key signed", check: AttestTeeCheckSignature, edit: func(world *testEnclaveVerifyWorld, args *EnclaveVerifyArgs, provides *CloudEnclaveProviderArgs) {
			world.snp.report.SignerInfo = 0
			world.snp.serve()
			args.Answer.Evidence, args.Answer.CertificateTable = world.evidence(world.nonce, world.bootstrap, world.keys, nil), nil
		}},
	} {
		snp := newTestSnpWorld(t)
		snp.report.PlatformInfo &^= 1
		snp.report.Policy = sevabi.SnpPolicyToBytes(sevabi.SnpPolicy{ABIMajor: 1, ABIMinor: 58, PageSwapDisable: true})
		world := newTestEnclaveVerifyWorldOn(t, nil, snp, bootstrap)
		world.provider.Id, world.provider.Label = EnclaveProviderAws, ComputeLabelA1
		world.snp.signWithVlek()
		args := world.args(world.evidence(world.nonce, bootstrap, world.keys, nil))
		args.Answer.CertificateTable = world.snp.table()
		version := world.parsed.GetImageVersion()
		release := newTestCloudReleaseOf(t, version, testCloudReleaseManifestOf(version, hex.EncodeToString(world.snp.report.Measurement)))
		provides := &CloudEnclaveProviderArgs{
			Release: testCloudReleaseFiles{files: release.files}, ReleaseKeys: release.keys,
			Collateral: testCloudEgressCollateral{AttestCollateralClient: world.snp.client},
		}
		if test.edit != nil {
			test.edit(world, args, provides)
		}
		beside := testCloudReleaseBeside(t, args, "m6a.large", provides).(*cloudEnclaveRelease)
		if test.region != nil {
			test.region(beside.provider.settings)
		}
		args.cloud = beside
		verified, err := world.verifier.Verify(t.Context(), args)
		if test.check != "" {
			if verified != nil || !slices.Contains(AttestChecksOf(err), test.check) {
				t.Errorf("%s: admitted %t, checks %q: %v", test.name, verified != nil, AttestChecksOf(err), err)
			}
			if world.attest.Passes().Len() != 0 {
				t.Errorf("%s: a refused report left a pass", test.name)
			}
			continue
		}
		if err != nil {
			t.Fatalf("%s: %v", test.name, err)
		}
		if result := verified.Result; result.GetHolder() != inferTeeCustodian || result.GetCustodian() != "AWS, us-east-2" ||
			result.GetLabel() != string(ComputeLabelAp) || !strings.HasPrefix(result.GetProvider(), EnclaveProviderAws) {
			t.Errorf("%s: the result %v", test.name, result)
		}
	}
}
