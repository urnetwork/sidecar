//go:build !ios_extension && !sidecar_http && !sidecar_page

// A cloud incarnation's evidence held to the signed release (DESIGN-COMPUTE §4.3.1, §5.3, §11.3, §11.7's step 5 in the
// person's own cloud; D-ENC-20, FS-145; QD-1536, QD-1538, QD-1667, QD-2043): what CloudEnclaveProvider hands ENC-M14-07's
// verifier beside an answer, so the attestation front door runs VerifyCloudEnclaveEvidence (cloud_release.go) in the
// CPU verifiers' place.
//
//	release     the signed files of the ur-enclave release B names, from CloudEnclaveSettings.Release, read once for
//	            one verification. No build has a source yet: no release publishes its enclave measurements, and the
//	            ML-DSA-87 release key is pinned nowhere. Without one, an image the policy pins only for Google Cloud's
//	            SEV-SNP machines is refused before its VM is made, and an answer with a vTPM quote is refused; the
//	            other machines are checked against the policy alone, as before
//	collateral  Intel's, AMD's and Google's, through this device's own egress and no cache, so no broker learns that
//	            the enclave exists
//	custodian   Google Cloud in the person's own project, in the region their account shows: §4.3.1's own-cloud row, and
//	            only for evidence that passed everything here, the release included. It is what §11.3 lets an EPYC
//	            7003 (Milan) machine hold an enclave by, which §5.3 refuses on an anonymous holder. It names no other
//	            custodian: the custody verifier of the other rows is held (§19's version 1 scope), and AWS's own-cloud
//	            machines stay without one here
//
// A refusal of the release is the front door's check "release", never "format", so the verifier does not go on to
// another CPU type for it.

package sidecar

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"

	"github.com/urnetwork/sidecar/protocol"
)

// Where this device reads a release's signed files for its cloud images, and the keys it checks them under. The files
// are untrusted: VerifyCloudRelease checks them.
type CloudReleaseSource func(ctx context.Context, version string) (*CloudReleaseFiles, *CloudReleaseKeys, error)

// The place a cloud's region is in, as the custodian's own documents give it.
type CloudRegionPlace struct {
	// ISO 3166-1's two letters.
	Country string
	// Whether it is in the EEA.
	Eea bool
}

// One incarnation's evidence against its release. One verification's, on one goroutine.
type cloudEnclaveRelease struct {
	provider    *CloudEnclaveProvider
	cloud       string
	machineType string
	region      string
	version     string
	answer      *protocol.EnclaveEvidenceAnswer
	nonce       []byte
	// SHA-256(B)
	bootstrapSha256 []byte

	// the files and keys once read, or why not
	read    bool
	files   *CloudReleaseFiles
	keys    *CloudReleaseKeys
	readErr error
	// what passed, nil until something did
	verified *CloudEnclaveEvidenceVerified
}

// The release check of args' incarnation, nil on a device with no release source.
func (self *CloudEnclaveProvider) releaseOf(args *CloudEnclaveVerifyArgs, bootstrap *protocol.EnclaveBootstrap, answer *protocol.EnclaveEvidenceAnswer) attestCloudVerifier {
	if self.settings.Release == nil {
		// the interface's own nil
		return nil
	}
	bootstrapSha256 := EnclaveBootstrapSha256(args.Bootstrap)
	return &cloudEnclaveRelease{
		provider: self, cloud: bootstrap.GetCloud(), machineType: args.MachineType, region: args.Region, version: bootstrap.GetImageVersion(),
		answer: answer, nonce: args.Nonce, bootstrapSha256: bootstrapSha256[:],
	}
}

// Google's SEV-SNP machines' evidence passes only beside a release's signed measurements, and this device reads none.
func cloudReleaseSourceRefusal() error {
	return cloudRefusal(CloudCodeEvidence, "this device has no signed measurements of the enclave image on Google Cloud's AMD machines, which their evidence is checked by")
}

// The confidential VM technology of a machine in an enclave offer.
// A plain indexer uses no confidential mode, even on the same family.
func CloudEnclaveMachine(cloud string, machineType string) string {
	switch cloud {
	case CloudGcp:
		family, size, found := strings.Cut(machineType, "-")
		if found && size != "" {
			switch family {
			case "n2d":
				return "sev-snp"
			case "c3", "c4":
				return "tdx"
			}
		}
	case CloudAws:
		family, size, found := strings.Cut(machineType, ".")
		if found && size != "" {
			switch family {
			case "m6a", "c6a", "r6a":
				return "sev-snp"
			}
		}
	}
	return ""
}

// Refuses, before anything is made or started again, an enclave on a Google Cloud SEV-SNP machine that the policy pins an
// image for on a device with no release source. What the policy pins nothing for is NewBootstrap's and the evidence's to refuse.
func (self *CloudEnclaveProvider) checkMachine(cloud string, machineType string) error {
	if self.settings.Release != nil || cloud != EnclaveProviderGcp || CloudEnclaveMachine(cloud, machineType) != "sev-snp" {
		return nil
	}
	policy, err := self.args.Policy()
	if err != nil {
		return nil
	}
	rules, err := NewEnclaveProviderRules(policy, cloud, self.clock.Now())
	if err != nil || !slices.ContainsFunc(rules.Images, func(image *EnclaveImage) bool { return slices.Contains(image.Cpus, ComputePolicyCpuSnp) }) {
		return nil
	}
	return cloudReleaseSourceRefusal()
}

// See attestCloudVerifier.
func (self *cloudEnclaveRelease) verifyTdx(ctx context.Context, args *attestTdxArgs) (*AttestTdxClaims, error) {
	// the answer names no CPU type: what is no TD quote is refused by its format, before the release or a vendor is asked
	if _, err := attestTdxMrtdOf(args.Quote, args.Settings); err != nil {
		return nil, err
	}
	if self.answer.GetVtpmQuote() != nil {
		return nil, attestTeeRefusal(ComputePolicyCpuTdx, AttestTeeCheckFormat, "a vTPM's quote beside a TD quote, which needs none")
	}
	verified, err := self.verify(ctx, ComputePolicyCpuTdx, args.Settings, &CloudEnclaveEvidenceArgs{
		Quote: args.Quote, Policy: args.Policy, TdxBinding: args.Binding, Now: args.Now, Settings: args.Settings,
	})
	if err != nil {
		return nil, err
	}
	return verified.Tdx, nil
}

// See attestCloudVerifier.
func (self *cloudEnclaveRelease) verifySnp(ctx context.Context, args *attestSnpArgs) (*AttestSnpClaims, error) {
	if _, err := attestSnpMeasurementOf(args.Report); err != nil {
		return nil, err
	}
	evidence := &CloudEnclaveEvidenceArgs{
		Report: args.Report, CertificateTable: args.CertificateTable, Policy: args.Policy, SnpBinding: args.Binding, Now: args.Now, Settings: args.Settings,
	}
	if self.cloud == EnclaveProviderGcp {
		vtpm, err := attestGceVtpmEvidenceOf(self.answer.GetVtpmQuote())
		if err != nil {
			return nil, attestTeeRefusal(ComputePolicyCpuSnp, AttestTeeCheckFormat, "%w", err)
		}
		evidence.Answer, evidence.Vtpm, evidence.Nonce, evidence.BootstrapSha256 = self.answer, vtpm, self.nonce, self.bootstrapSha256
	}
	verified, err := self.verify(ctx, ComputePolicyCpuSnp, args.Settings, evidence)
	if err != nil {
		return nil, err
	}
	return verified.Snp, nil
}

// VerifyCloudEnclaveEvidence over evidence with this incarnation's machine, release and collateral.
func (self *cloudEnclaveRelease) verify(ctx context.Context, cpu string, settings *AttestSettings, evidence *CloudEnclaveEvidenceArgs) (*CloudEnclaveEvidenceVerified, error) {
	if !self.read {
		self.read = true
		self.files, self.keys, self.readErr = self.provider.settings.Release(ctx, self.version)
	}
	if self.readErr != nil {
		return nil, attestTeeRefusal(cpu, AttestCheckRelease, "the files of release %s: %w", self.version, self.readErr)
	}
	collateral, err := self.provider.releaseCollateral(settings)
	if err != nil {
		return nil, attestTeeRefusal(cpu, AttestTeeCheckCollateral, "%w", err)
	}
	evidence.Cloud, evidence.Cpu, evidence.MachineType = self.cloud, cpu, self.machineType
	evidence.ReleaseVersion, evidence.Release, evidence.ReleaseKeys, evidence.Collateral = self.version, self.files, self.keys, collateral
	verified, err := VerifyCloudEnclaveEvidence(ctx, evidence)
	if errors.Is(err, ErrCloudReleaseRefused) {
		return nil, attestTeeRefusal(cpu, AttestCheckRelease, "%w", err)
	}
	if err != nil {
		return nil, err
	}
	self.verified = verified
	return verified, nil
}

// See attestCloudVerifier.
func (self *cloudEnclaveRelease) custody(pass *AttestPass, policy *ComputePolicy) *inferTeeCustody {
	place, ok := self.provider.settings.GcpRegionPlaces[self.region]
	if !ok || self.cloud != EnclaveProviderGcp || self.verified == nil {
		return nil
	}
	return &inferTeeCustody{
		name: "Google Cloud", place: self.region, country: place.Country, eea: place.Eea,
		chipKind: pass.ChipKind, chipId: pass.ChipId, policy: policy, expires: time.UnixMilli(self.verified.Profile.ExpiresMs),
	}
}

// The collateral client a release's evidence is checked through: the provider's own where it was given one, else a new
// one over this Sidecar's egress, each with no cache (QD-1536).
func (self *CloudEnclaveProvider) releaseCollateral(settings *AttestSettings) (cloudAttestCollateralGetter, error) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	if self.collateral != nil {
		return self.collateral, nil
	}
	collateral, err := NewCloudAttestCollateralClient(&AttestCollateralClientArgs{
		Settings: settings, Egress: &sidecarServiceEgressDialer{sidecar: self.args.Sidecar}, Clock: self.clock,
	})
	if err != nil {
		return nil, fmt.Errorf("the collateral client: %w", err)
	}
	self.collateral = collateral
	return collateral, nil
}
