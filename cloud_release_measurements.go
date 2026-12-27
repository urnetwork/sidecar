//go:build !ios_extension && !sidecar_http

// What a release's signed files say of its enclave image on Google Cloud (DESIGN-COMPUTE §11.3, §11.7; QD-1538,
// QD-1667, QD-2043; ENC-M14-17), beside ur-cloud-images.json, which carries AWS's launch measurements: Google's signed
// endorsement covers its firmware alone, so the registers the image itself is measured into, and the certificates a
// VM's evidence chains to but does not carry, are the release's to state.
//
//	file      enclave-measurements.json, listed by SHA256SUMS beside the image manifest and so under both release keys,
//	          format 2. build/enclave's local report has the same name and is format 1: it is no release's file, and is
//	          refused by its format
//	image     the release's version and sidecar commit, the enclave image's digest as ur-cloud-images.json lists it, and
//	          the one payload root hash B and the policy's profiles carry for it
//	machines  per machine type, its vCPU count and CPU type, and what the image measures to there: RTMR0-3 on TDX, whose
//	          MRTD the endorsement gives; the vTPM's replayed PCRs, each with its events in order, on SEV-SNP
//	chains    the certificates, DER, under which Google signs its launch endorsements and its Shielded VMs' attestation
//	          keys, down to the roots the policy pins by hash: they grant nothing by themselves
//
// A Google incarnation passes only where its machine type's row and the profile its evidence matched say the same of
// every register (cloudReleaseHoldsGoogle). build/cloud/gcpmeasure writes the file from the image and one recorded boot
// of it on each machine type; a release without it is refused by build/cloud/release-check.zsh.

package sidecar

import (
	"bytes"
	"crypto/x509"
	"encoding/json"
	"errors"
	"io"
	"slices"
)

// The file's name, as the sums list it, and its format: identifiers.
const (
	cloudReleaseMeasurementsName   = "enclave-measurements.json"
	cloudReleaseMeasurementsFormat = 2
)

// A Google Cloud machine type, such as n2d-standard-2, and a vTPM register, pcr0 to pcr23.
var (
	cloudReleaseGcpMachinePattern = &lazyRegexp{expression: `^[a-z][a-z0-9]*(-[a-z0-9]+)+$`}
	cloudReleasePcrPattern        = &lazyRegexp{expression: `^pcr([0-9]|1[0-9]|2[0-3])$`}
)

// enclave-measurements.json, format 2. Read-only once returned.
type CloudReleaseMeasurements struct {
	Format        int                          `json:"format"`
	Version       string                       `json:"version"`
	SidecarCommit string                       `json:"sidecar_commit"`
	Gcp           *CloudReleaseGcpMeasurements `json:"gcp"`
}

// Google Cloud's part.
type CloudReleaseGcpMeasurements struct {
	// The enclave image's digest and payload root hash, SHA-256 in lowercase hex.
	ImageSha256       string `json:"image_sha256"`
	PayloadRootSha256 string `json:"payload_root_sha256"`
	// Google's certificates, DER, each in base64.
	Certificates [][]byte                  `json:"certificates"`
	Machines     []*CloudReleaseGcpMachine `json:"machines"`
}

// What the image measures to on one machine type.
type CloudReleaseGcpMachine struct {
	MachineType string `json:"machine_type"`
	Vcpus       uint32 `json:"vcpus"`
	// tdx or snp.
	Cpu string `json:"cpu"`
	// TDX: RTMR0-3, 48 bytes each in lowercase hex.
	Rtmr0 string `json:"rtmr0,omitempty"`
	Rtmr1 string `json:"rtmr1,omitempty"`
	Rtmr2 string `json:"rtmr2,omitempty"`
	Rtmr3 string `json:"rtmr3,omitempty"`
	// SEV-SNP: the vTPM's PCRs, as the policy's profile replays them, the guest's binding event left out.
	Replayed []*ComputePolicyReplayed `json:"replayed,omitempty"`
}

// The row of machineType, or nil.
func (self *CloudReleaseMeasurements) GcpMachine(machineType string) *CloudReleaseGcpMachine {
	if self == nil || self.Gcp == nil {
		return nil
	}
	for _, machine := range self.Gcp.Machines {
		if machine.MachineType == machineType {
			return machine
		}
	}
	return nil
}

// Google's certificates the release carries, none for nil.
func (self *CloudReleaseMeasurements) googleCertificates() [][]byte {
	if self == nil || self.Gcp == nil {
		return nil
	}
	return self.Gcp.Certificates
}

// Parses document strictly as the measurements of manifest's release: format 2, the manifest's version and commit, its
// Google enclave image's digest, a payload root hash, certificates that parse, and each machine type once with a vCPU
// count and exactly its CPU type's registers.
func parseCloudReleaseMeasurements(document []byte, manifest *CloudReleaseManifest, settings *AttestSettings) (*CloudReleaseMeasurements, error) {
	refuse := func(format string, args ...any) (*CloudReleaseMeasurements, error) {
		return nil, cloudReleaseRefusal(errCloudReleaseManifest, cloudReleaseMeasurementsName+": "+format, args...)
	}
	// the format first, so the local report of the same name is refused as what it is
	form := struct {
		Format int `json:"format"`
	}{}
	if err := json.Unmarshal(document, &form); err != nil {
		return refuse("it does not decode: %s", err)
	}
	if form.Format != cloudReleaseMeasurementsFormat {
		return refuse("format %d", form.Format)
	}
	decoder := json.NewDecoder(bytes.NewReader(document))
	decoder.DisallowUnknownFields()
	parsed := &CloudReleaseMeasurements{}
	if err := decoder.Decode(parsed); err != nil {
		return refuse("it does not decode: %s", err)
	}
	if _, err := decoder.Token(); !errors.Is(err, io.EOF) {
		return refuse("bytes follow it")
	}
	if parsed.Version != manifest.Version || parsed.SidecarCommit != manifest.SidecarCommit {
		return refuse("it is release %q's, not %q's", parsed.Version, manifest.Version)
	}
	gcp := parsed.Gcp
	image := manifest.Image(cloudReleaseRoleEnclave, CloudReleaseCloudGcp)
	if gcp == nil || image == nil || gcp.ImageSha256 != image.Sha256 {
		return refuse("it does not measure the release's Google enclave image")
	}
	if !cloudReleaseSha256Pattern.MatchString(gcp.PayloadRootSha256) {
		return refuse("the payload root hash is not a SHA-256")
	}
	if settings.GceCertificateMaxCount < len(gcp.Certificates) || settings.CloudReleaseMachineMaxCount < len(gcp.Machines) {
		return refuse("more certificates than %d or machine types than %d", settings.GceCertificateMaxCount, settings.CloudReleaseMachineMaxCount)
	}
	for _, der := range gcp.Certificates {
		if _, err := x509.ParseCertificate(der); err != nil || settings.GceVtpmMaxByteCount < len(der) {
			return refuse("a certificate does not parse, or is past %d bytes", settings.GceVtpmMaxByteCount)
		}
	}
	seen := []string{}
	for _, machine := range gcp.Machines {
		if machine == nil || !cloudReleaseGcpMachinePattern.MatchString(machine.MachineType) || slices.Contains(seen, machine.MachineType) || machine.Vcpus == 0 {
			return refuse("a machine type is unknown, listed twice or without a vCPU count")
		}
		seen = append(seen, machine.MachineType)
		if !machine.registersOfCpu() {
			return refuse("%s does not list exactly its CPU type's registers", machine.MachineType)
		}
	}
	return parsed, nil
}

// Whether the row holds the registers of its CPU type and no other's: RTMR0-3 on TDX; on SEV-SNP vTPM PCRs, each once
// with its events, the binding one among them, which the boot itself measures nothing into.
func (self *CloudReleaseGcpMachine) registersOfCpu() bool {
	rtmrs := []string{self.Rtmr0, self.Rtmr1, self.Rtmr2, self.Rtmr3}
	switch self.Cpu {
	case ComputePolicyCpuTdx:
		return len(self.Replayed) == 0 && !slices.ContainsFunc(rtmrs, func(rtmr string) bool { return !cloudReleaseMeasurementPattern.MatchString(rtmr) })
	case ComputePolicyCpuSnp:
		if slices.ContainsFunc(rtmrs, func(rtmr string) bool { return rtmr != "" }) {
			return false
		}
		registers := []string{}
		for _, replayed := range self.Replayed {
			if replayed == nil || !cloudReleasePcrPattern.MatchString(replayed.Register) || slices.Contains(registers, replayed.Register) ||
				len(replayed.Events) == 0 && replayed.Register != computePolicyBindingRegister || slices.ContainsFunc(replayed.Events, func(event string) bool { return !cloudReleaseSha256Pattern.MatchString(event) }) {
				return false
			}
			registers = append(registers, replayed.Register)
		}
		// the same rule the policy's profile is read by, so a row it could never equal is no row
		return enclaveProfileShieldedVm(&ComputePolicyProfile{Cpu: self.Cpu, Endorsement: ComputePolicyEndorsementGce, Replayed: self.Replayed})
	}
	return false
}

// Nil only where the release's row for machineType and profile, the one evidence of cpu matched or is to match, say the
// same: the vCPU count, the CPU type, the payload root hash, the endorsement in place of the firmware's measurement, and
// every register.
func cloudReleaseHoldsGoogle(manifest *CloudReleaseManifest, profile *ComputePolicyProfile, cpu string, machineType string, vcpus uint32) error {
	if manifest.Measurements == nil {
		return cloudReleaseRefusal(errCloudReleaseUnlisted, "release %s carries no %s, which holds the image's registers on Google Cloud", manifest.Version, cloudReleaseMeasurementsName)
	}
	machine := manifest.Measurements.GcpMachine(machineType)
	if machine == nil || machine.Vcpus != vcpus || machine.Cpu != cpu {
		return cloudReleaseRefusal(errCloudReleaseUnlisted, "release %s lists no %s measurement for %s at %d vCPUs", manifest.Version, cpu, machineType, vcpus)
	}
	differs := func(what string) error {
		return cloudReleaseRefusal(errCloudReleaseUnlisted, "release %s and profile %s do not both hold %s for %s", manifest.Version, profile.Id, what, machineType)
	}
	if profile.PayloadRootSha256 != manifest.Measurements.Gcp.PayloadRootSha256 {
		return differs("the image's payload root hash")
	}
	if profile.Endorsement != ComputePolicyEndorsementGce {
		return differs("Google's endorsed firmware")
	}
	if profile.Rtmr0 != machine.Rtmr0 || profile.Rtmr1 != machine.Rtmr1 || profile.Rtmr2 != machine.Rtmr2 || profile.Rtmr3 != machine.Rtmr3 {
		return differs("the image's RTMRs")
	}
	if len(profile.Replayed) != len(machine.Replayed) {
		return differs("the image's vTPM registers")
	}
	for _, replayed := range profile.Replayed {
		if !slices.ContainsFunc(machine.Replayed, func(listed *ComputePolicyReplayed) bool {
			return replayed != nil && listed.Register == replayed.Register && slices.Equal(listed.Events, replayed.Events)
		}) {
			return differs("the image's vTPM registers")
		}
	}
	return nil
}
