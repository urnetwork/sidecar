//go:build !js

// FakeGce, Google Cloud's own part of a Confidential VM's evidence, on FakeTeeEvidence (DESIGN-COMPUTE §5.4, §11.3,
// §11.7; QD-1538, QD-1667, QD-2043; INTEGRATION.md SCOPE-4 and TEE-10): what Google signs beside AMD's report or
// Intel's quote, and the signed release a device holds the image to. Nothing here comes from Google; the formats are its
// published ones as sidecar/testdata/attest/gce/README.md reads them, encoded here a second time, so a field read in the
// wrong place fails against bytes the reader did not write:
//
//	endorsement  Endorse: VMLaunchEndorsement of a firmware's launch measurements, per vCPU count on SEV-SNP and per
//	             memory size on TDX, signed RSASSA-PSS by a signer under a test root, at the path Google's bucket has
//	             for the measurement, on a host of the fake's listener
//	vTPM         Vtpm: a Shielded VM's (shieldedvtpm), its attestation key under a test CA and the image's boot events
//	             in its PCRs, as the VM's guest finds it
//	policy       Roots, SnpProfile and TdxProfile: the two test roots a gcp line pins, and an image's profile, whose
//	             firmware the endorsement gives in place of a measurement
//	release      Release: SHA256SUMS under two test keys as cloud_release.go's, ur-cloud-images.json and
//	             enclave-measurements.json, holding what the caller's profiles measure per machine type
//	collateral   CollateralClient: a device's client with no cache, which reaches the fake's vendors and this host
//	             through an egress of its own (FakeTeeEgress)
//
// Safe for concurrent use.

package computetest

import (
	"context"
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/sha512"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"net"
	"net/http"
	"net/netip"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	sevtestkeys "github.com/google/go-sev-guest/testing/data"
	"google.golang.org/protobuf/encoding/protowire"

	"github.com/urnetwork/connect/releasesig"

	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/sidecartest/shieldedvtpm"
)

// An endorsement, a vTPM or a release the fake does not make.
var ErrFakeGceArgs = errors.New("computetest: not what the fake Google Cloud makes")

// gce-tcb-verifier's endorsement.proto field numbers: identifiers.
const (
	fakeGceLaunchGolden       protowire.Number = 1
	fakeGceLaunchSignature    protowire.Number = 2
	fakeGceGoldenTimestamp    protowire.Number = 1
	fakeGceGoldenCert         protowire.Number = 4
	fakeGceGoldenDigest       protowire.Number = 5
	fakeGceGoldenCaBundle     protowire.Number = 6
	fakeGceGoldenSevSnp       protowire.Number = 7
	fakeGceGoldenTdx          protowire.Number = 8
	fakeGceTimestampSeconds   protowire.Number = 1
	fakeGceSnpMeasurements    protowire.Number = 2
	fakeGceMapKey             protowire.Number = 1
	fakeGceMapValue           protowire.Number = 2
	fakeGceTdxMeasurements    protowire.Number = 2
	fakeGceTdxMeasurementGib  protowire.Number = 1
	fakeGceTdxMeasurementMrtd protowire.Number = 3
)

// The release's file names and the manifest's words, as cloud-images' tool writes them: identifiers.
const (
	fakeCloudReleaseManifestName     = "ur-cloud-images.json"
	fakeCloudReleaseMeasurementsName = "enclave-measurements.json"
	fakeCloudReleaseRoleEnclave      = "enclave"
)

// The PCRs the image's boot is measured into, the guest's binding register last: the firmware, the boot loader, and the
// register the guest extends by its keys.
var fakeGcePcrs = []int{0, 4, 15}

// The fake's settings (QD-702).
type FakeGceSettings struct {
	// The host that publishes the endorsements and the path under it, in place of Google's bucket: a synthetic .example
	// name.
	EndorsementHost string
	EndorsementPath string
	// How long before the fake's clock an endorsement was signed: a day.
	EndorsementAge time.Duration
	// How many events the image measures into each PCR: 2.
	PcrEventCount int
}

// The fake's defaults, the only place one is set.
func DefaultFakeGceSettings() *FakeGceSettings {
	return &FakeGceSettings{
		EndorsementHost: "endorsements.tee.example",
		EndorsementPath: "/gce_tcb_integrity",
		EndorsementAge:  24 * time.Hour,
		PcrEventCount:   2,
	}
}

// A certificate of the endorsement chain and its RSA key.
type fakeGceKeyed struct {
	certificate *x509.Certificate
	key         *rsa.PrivateKey
}

// See the file header.
type FakeGce struct {
	tee      *FakeTeeEvidence
	settings *FakeGceSettings
	// the launch endorsements' chain: a root, an intermediate and the signer
	root         *fakeGceKeyed
	intermediate *fakeGceKeyed
	signer       *fakeGceKeyed
	// the attestation keys' chain
	akRoot         *fakeTeeKeyed
	akIntermediate *fakeTeeKeyed

	stateLock sync.Mutex
	// the endorsements published, by path
	endorsements map[string][]byte
}

// Google Cloud beside the fake's own vendors, its endorsement host served by the same listener. Nil settings take
// DefaultFakeGceSettings.
func (self *FakeTeeEvidence) NewGce(settings *FakeGceSettings) (*FakeGce, error) {
	if settings == nil {
		settings = DefaultFakeGceSettings()
	}
	made := &FakeGce{tee: self, settings: settings, endorsements: map[string][]byte{}}
	var err error
	// go-sev-guest's published test keys, which no root outside a test pins
	if made.root, err = made.endorser("root", nil, sevtestkeys.ARKPrivateKey, true); err != nil {
		return nil, err
	}
	if made.intermediate, err = made.endorser("intermediate", made.root, sevtestkeys.ASKPrivateKey, true); err != nil {
		return nil, err
	}
	if made.signer, err = made.endorser("signer", made.intermediate, sevtestkeys.ASVKPrivateKey, false); err != nil {
		return nil, err
	}
	if made.akRoot, err = made.attestationCertificate("root", nil, true); err != nil {
		return nil, err
	}
	if made.akIntermediate, err = made.attestationCertificate("intermediate", made.akRoot, true); err != nil {
		return nil, err
	}
	self.server.handle(settings.EndorsementHost, http.HandlerFunc(made.serveEndorsement))
	return made, nil
}

// A certificate template of name, its serial from the seed and its validity the fake's.
func (self *FakeGce) template(name string, isCa bool) *x509.Certificate {
	template := &x509.Certificate{
		SerialNumber: fakeTeeSerial(self.tee.seed, "gce "+name),
		Subject:      pkix.Name{CommonName: name + " stand-in", Organization: []string{"Test stand-in for Google"}},
		NotBefore:    self.tee.start.Add(-self.tee.settings.CertificateBackdate),
		NotAfter:     self.tee.start.Add(self.tee.settings.CertificateLifetime),
		KeyUsage:     x509.KeyUsageDigitalSignature,
	}
	if isCa {
		template.IsCA, template.BasicConstraintsValid = true, true
		template.KeyUsage |= x509.KeyUsageCertSign | x509.KeyUsageCRLSign
	}
	return template
}

// A certificate of the endorsement chain for key, issued by parent (nil: self-signed).
func (self *FakeGce) endorser(name string, parent *fakeGceKeyed, key *rsa.PrivateKey, isCa bool) (*fakeGceKeyed, error) {
	issuer, issuerKey := (*x509.Certificate)(nil), key
	if parent != nil {
		issuer, issuerKey = parent.certificate, parent.key
	}
	certificate, err := fakeTeeCertificate(self.template("GCE-cc-tcb-"+name, isCa), issuer, &key.PublicKey, issuerKey)
	if err != nil {
		return nil, err
	}
	return &fakeGceKeyed{certificate: certificate, key: key}, nil
}

// A certificate of the attestation keys' chain for a P-256 key from the seed, issued by parent (nil: self-signed).
func (self *FakeGce) attestationCertificate(name string, parent *fakeTeeKeyed, isCa bool) (*fakeTeeKeyed, error) {
	key, err := fakeP256Key(self.tee.seed, "gce ak "+name)
	if err != nil {
		return nil, err
	}
	issuer, issuerKey := (*x509.Certificate)(nil), key
	if parent != nil {
		issuer, issuerKey = parent.certificate, parent.key
	}
	certificate, err := fakeTeeCertificate(self.template("EK/AK CA "+name, isCa), issuer, &key.PublicKey, issuerKey)
	if err != nil {
		return nil, err
	}
	return &fakeTeeKeyed{certificate: certificate, key: key}, nil
}

// The roots a policy's gcp line pins: of the launch endorsements and of the vTPMs' attestation keys.
func (self *FakeGce) Roots() []*sidecar.ComputePolicyProviderRoot {
	return []*sidecar.ComputePolicyProviderRoot{
		{Name: sidecar.ComputePolicyRootGceEndorsement, Sha256: fakeTeeCertificateSha256(self.root.certificate)},
		{Name: sidecar.ComputePolicyRootGceVtpmAk, Sha256: fakeTeeCertificateSha256(self.akRoot.certificate)},
	}
}

// One length-delimited field appended to message.
func fakeGceBytes(message []byte, number protowire.Number, value []byte) []byte {
	return protowire.AppendBytes(protowire.AppendTag(message, number, protowire.BytesType), value)
}

// One varint field appended to message.
func fakeGceVarint(message []byte, number protowire.Number, value uint64) []byte {
	return protowire.AppendVarint(protowire.AppendTag(message, number, protowire.VarintType), value)
}

// What one firmware measures to: on SEV-SNP by vCPU count, on TDX one MRTD for each memory size.
type FakeGceFirmware struct {
	Snp map[uint32][sha512.Size384]byte
	Tdx [][sha512.Size384]byte
}

// Publishes Google's endorsement of firmware at the path of each measurement it lists.
func (self *FakeGce) Endorse(firmware *FakeGceFirmware) error {
	if firmware == nil || len(firmware.Snp)+len(firmware.Tdx) == 0 {
		return fmt.Errorf("%w: an endorsement of no measurement", ErrFakeGceArgs)
	}
	signedAt := self.tee.clock.Now().Add(-self.settings.EndorsementAge).Unix()
	golden := fakeGceBytes(nil, fakeGceGoldenTimestamp, fakeGceVarint(nil, fakeGceTimestampSeconds, uint64(signedAt)))
	golden = fakeGceBytes(golden, fakeGceGoldenDigest, fakeBytes(self.tee.seed, "gce firmware", sha512.Size384))
	golden = fakeGceBytes(golden, fakeGceGoldenCert, self.signer.certificate.Raw)
	golden = fakeGceBytes(golden, fakeGceGoldenCaBundle, slices.Concat(self.intermediate.certificate.Raw, self.root.certificate.Raw))
	paths := []string{}
	if 0 < len(firmware.Snp) {
		measurements := []byte{}
		for _, vcpus := range slices.Sorted(maps.Keys(firmware.Snp)) {
			measurement := firmware.Snp[vcpus]
			entry := fakeGceBytes(fakeGceVarint(nil, fakeGceMapKey, uint64(vcpus)), fakeGceMapValue, measurement[:])
			measurements = fakeGceBytes(measurements, fakeGceSnpMeasurements, entry)
			paths = append(paths, "/ovmf_x64_csm/sevsnp/"+hex.EncodeToString(measurement[:])+".binarypb")
		}
		golden = fakeGceBytes(golden, fakeGceGoldenSevSnp, measurements)
	}
	if 0 < len(firmware.Tdx) {
		measurements := []byte{}
		for index, mrtd := range firmware.Tdx {
			entry := fakeGceBytes(fakeGceVarint(nil, fakeGceTdxMeasurementGib, uint64(16*(index+1))), fakeGceTdxMeasurementMrtd, mrtd[:])
			measurements = fakeGceBytes(measurements, fakeGceTdxMeasurements, entry)
			paths = append(paths, "/ovmf_x64_csm/tdx/"+hex.EncodeToString(mrtd[:])+".binarypb")
		}
		golden = fakeGceBytes(golden, fakeGceGoldenTdx, measurements)
	}
	digest := sha256.Sum256(golden)
	signature, err := self.signer.key.Sign(rand.Reader, digest[:], &rsa.PSSOptions{SaltLength: rsa.PSSSaltLengthEqualsHash, Hash: crypto.SHA256})
	if err != nil {
		return err
	}
	endorsement := fakeGceBytes(fakeGceBytes(nil, fakeGceLaunchGolden, golden), fakeGceLaunchSignature, signature)
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	for _, path := range paths {
		self.endorsements[self.settings.EndorsementPath+path] = endorsement
	}
	return nil
}

// GET of an endorsement by its measurement's path, or 404 for one never published.
func (self *FakeGce) serveEndorsement(writer http.ResponseWriter, request *http.Request) {
	self.tee.record(request)
	self.stateLock.Lock()
	endorsement := self.endorsements[request.URL.Path]
	self.stateLock.Unlock()
	if request.Method != http.MethodGet || endorsement == nil {
		http.NotFound(writer, request)
		return
	}
	writer.WriteHeader(http.StatusOK)
	writer.Write(endorsement)
}

// The digests the image measures into PCR pcr as it boots, in order.
func (self *FakeGce) events(image string, pcr int) [][sha256.Size]byte {
	events := [][sha256.Size]byte{}
	for index := range self.settings.PcrEventCount {
		events = append(events, [sha256.Size]byte(fakeBytes(self.tee.seed, fmt.Sprintf("gce image %s pcr%d event %d", image, pcr, index), sha256.Size)))
	}
	return events
}

// The policy's profile of id for the image on a Shielded VM with SEV-SNP: its firmware the endorsement's, its boot the
// vTPM's PCRs.
func (self *FakeGce) SnpProfile(id string, image string) *sidecar.ComputePolicyProfile {
	profile := self.tee.SnpProfile(id, [sha512.Size384]byte{})
	profile.Measurement, profile.Endorsement = "", sidecar.ComputePolicyEndorsementGce
	for _, pcr := range fakeGcePcrs {
		replayed := &sidecar.ComputePolicyReplayed{Register: "pcr" + strconv.Itoa(pcr)}
		for _, event := range self.events(image, pcr) {
			replayed.Events = append(replayed.Events, hex.EncodeToString(event[:]))
		}
		profile.Replayed = append(profile.Replayed, replayed)
	}
	return profile
}

// The policy's profile of id for measurements on TDX: its MRTD the endorsement's, its boot the RTMRs.
func (self *FakeGce) TdxProfile(id string, measurements *FakeTdxMeasurements) *sidecar.ComputePolicyProfile {
	profile := self.tee.TdxProfile(id, measurements, false)
	profile.Mrtd, profile.Endorsement = "", sidecar.ComputePolicyEndorsementGce
	return profile
}

// The vTPM of the Shielded VM name, which booted image: its attestation key's own certificate, and the image's events in
// its PCRs.
func (self *FakeGce) Vtpm(name string, image string) (*shieldedvtpm.Vtpm, error) {
	attestation, err := self.attestationCertificate("vm "+name, self.akIntermediate, false)
	if err != nil {
		return nil, err
	}
	vtpm, err := shieldedvtpm.New(&shieldedvtpm.AttestationKey{Key: attestation.key, Certificate: attestation.certificate.Raw})
	if err != nil {
		return nil, err
	}
	for _, pcr := range fakeGcePcrs {
		for _, event := range self.events(image, pcr) {
			vtpm.Extend(pcr, event)
		}
	}
	return vtpm, nil
}

// One machine type a release lists its enclave image for.
type FakeGceReleaseMachine struct {
	// sidecar.CloudReleaseCloudGcp or CloudReleaseCloudAws.
	Cloud       string
	MachineType string
	Vcpus       uint32
	// The policy's profile of the image there, whose registers the release then holds too.
	Profile *sidecar.ComputePolicyProfile
}

// What Release signs.
type FakeGceReleaseArgs struct {
	// The image's version, which B names.
	Version  string
	Machines []*FakeGceReleaseMachine
	// Leaves out enclave-measurements.json, as every release published so far does.
	NoMeasurements bool
}

// A release's signed files and the keys a device checks them under.
type FakeGceRelease struct {
	Files *sidecar.CloudReleaseFiles
	Keys  *releasesig.Keys

	gce     *FakeGce
	version string
}

// Where a device reads this release (sidecar.CloudEnclaveProviderArgs.Release): its files under its own version and no
// other, and Google's endorsements at the fake's host, through an egress of its own.
func (self *FakeGceRelease) Source() (sidecar.CloudEnclaveReleaseSource, error) {
	source, err := sidecar.NewCloudEnclaveReleaseSource(&sidecar.CloudEnclaveReleaseSourceArgs{
		Egress: self.gce.tee.Egress(), RootCAs: self.gce.tee.RootCAs(), Settings: self.gce.AttestSettings(),
	})
	if err != nil {
		return nil, err
	}
	return &fakeGceReleaseSource{CloudEnclaveReleaseSource: source, release: self}, nil
}

type fakeGceReleaseSource struct {
	sidecar.CloudEnclaveReleaseSource
	release *FakeGceRelease
}

// See sidecar.CloudEnclaveReleaseSource.
func (self *fakeGceReleaseSource) ReleaseFiles(ctx context.Context, version string) (*sidecar.CloudReleaseFiles, error) {
	if version != self.release.version {
		return nil, fmt.Errorf("%w: no release %q", ErrFakeGceArgs, version)
	}
	return self.release.Files, nil
}

// The release args describe, signed.
func (self *FakeGce) Release(args *FakeGceReleaseArgs) (*FakeGceRelease, error) {
	if args == nil || args.Version == "" {
		return nil, fmt.Errorf("%w: a release of no version", ErrFakeGceArgs)
	}
	digest := func(label string) string {
		return hex.EncodeToString(fakeBytes(self.tee.seed, "gce release "+args.Version+" "+label, sha256.Size))
	}
	commit := digest("commit")[:40]
	gcp := &sidecar.CloudReleaseImage{
		Role: fakeCloudReleaseRoleEnclave, Cloud: sidecar.CloudReleaseCloudGcp, Os: "debian-13", Sha256: digest("gcp image"),
		Gcp: &sidecar.CloudReleaseImageGcp{Project: "ur-images-test", Name: "ur-enclave-test", Family: "ur-enclave", GuestOsFeatures: []string{"SEV_SNP_CAPABLE", "TDX_CAPABLE", "UEFI_COMPATIBLE"}},
	}
	aws := &sidecar.CloudReleaseImage{Role: fakeCloudReleaseRoleEnclave, Cloud: sidecar.CloudReleaseCloudAws, Os: "ubuntu-24.04", Sha256: digest("aws image")}
	measurements := &sidecar.CloudReleaseMeasurements{Format: 2, Version: args.Version, SidecarCommit: commit, Gcp: &sidecar.CloudReleaseGcpMeasurements{
		ImageSha256:       gcp.Sha256,
		PayloadRootSha256: digest("payload root"),
		Certificates:      [][]byte{self.akIntermediate.certificate.Raw, self.akRoot.certificate.Raw},
	}}
	for _, machine := range args.Machines {
		if machine == nil || machine.Profile == nil {
			return nil, fmt.Errorf("%w: a machine type of no profile", ErrFakeGceArgs)
		}
		profile := machine.Profile
		switch machine.Cloud {
		case sidecar.CloudReleaseCloudGcp:
			measurements.Gcp.PayloadRootSha256 = profile.PayloadRootSha256
			measurements.Gcp.Machines = append(measurements.Gcp.Machines, &sidecar.CloudReleaseGcpMachine{
				MachineType: machine.MachineType, Vcpus: machine.Vcpus, Cpu: profile.Cpu,
				Rtmr0: profile.Rtmr0, Rtmr1: profile.Rtmr1, Rtmr2: profile.Rtmr2, Rtmr3: profile.Rtmr3, Replayed: profile.Replayed,
			})
		case sidecar.CloudReleaseCloudAws:
			aws.SnpMeasurements = append(aws.SnpMeasurements, &sidecar.CloudReleaseSnpMeasurement{
				MachineType: machine.MachineType, Vcpus: machine.Vcpus, VmmType: "ec2", Measurement: profile.Measurement,
				FirmwareSha256: digest("aws firmware"), Tool: "computetest",
			})
		default:
			return nil, fmt.Errorf("%w: a machine type of cloud %q", ErrFakeGceArgs, machine.Cloud)
		}
	}
	manifest, err := json.Marshal(&sidecar.CloudReleaseManifest{
		Format: 1, Version: args.Version, SidecarCommit: commit, Images: []*sidecar.CloudReleaseImage{aws, gcp},
		Template: &sidecar.CloudReleaseTemplate{Name: "ur-cloud.yaml", Sha256: digest("template"), Bucket: "ur-cloud-test", Region: "us-east-2", Key: "ur-cloud.yaml"},
	})
	if err != nil {
		return nil, err
	}
	var measured []byte
	if !args.NoMeasurements {
		if measured, err = json.Marshal(measurements); err != nil {
			return nil, err
		}
	}
	signer, err := newFakeCloudReleaseSigner(self.tee.seed + " gce")
	if err != nil {
		return nil, err
	}
	files, err := signer.files(args.Version, manifest, measured, false)
	if err != nil {
		return nil, err
	}
	return &FakeGceRelease{Files: files, Keys: signer.keys(), gce: self, version: args.Version}, nil
}

// A copy of the fake's AttestSettings (FakeTeeEvidence.AttestSettings) that asks this host for Google's endorsements.
func (self *FakeGce) AttestSettings() *sidecar.AttestSettings {
	settings := self.tee.AttestSettings()
	settings.GceEndorsementUrl = "https://" + self.settings.EndorsementHost + self.settings.EndorsementPath
	return settings
}

// A device's collateral client for its own cloud's enclaves: no cache, every vendor of the fake's and Google's
// endorsements reached through an egress of its own. A nil clock is the fake's.
func (self *FakeGce) CollateralClient(clock sidecar.Clock) (*sidecar.AttestCollateralClient, error) {
	if clock == nil {
		clock = self.tee.clock
	}
	return sidecar.NewCloudAttestCollateralClient(&sidecar.AttestCollateralClientArgs{
		Settings: self.AttestSettings(), Egress: self.tee.Egress(), VendorRootCAs: self.tee.RootCAs(), Clock: clock,
	})
}

// A device's own egress to the fake's hosts (sidecar.ServiceEgressDialer): each host at one address of 198.51.100.0/24,
// RFC 5737's documentation space, and a dial to that address alone.
type FakeTeeEgress struct {
	tee *FakeTeeEvidence
}

// See FakeTeeEgress.
func (self *FakeTeeEvidence) Egress() *FakeTeeEgress {
	return &FakeTeeEgress{tee: self}
}

// See sidecar.ServiceEgressDialer.
func (self *FakeTeeEgress) Session(ctx context.Context, args *sidecar.ServiceEgressDialArgs) (sidecar.ServiceEgressDialSession, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	return &fakeTeeEgressSession{tee: self.tee}, nil
}

// One window of the egress.
type fakeTeeEgressSession struct {
	tee *FakeTeeEvidence
}

// See sidecar.ServiceEgressDialSession: an egress that names no exit.
func (self *fakeTeeEgressSession) Exit() (sidecar.Id, string) {
	return sidecar.Id{}, ""
}

// See sidecar.ServiceEgressDialSession.
func (self *fakeTeeEgressSession) Resolve(ctx context.Context, host string) ([]netip.Addr, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	host = strings.ToLower(host)
	if self.tee.server.handler(host) == nil {
		return nil, fmt.Errorf("%w: %q", ErrFakeHostUnserved, host)
	}
	return []netip.Addr{fakeOauthEgressAddr(host)}, nil
}

// See sidecar.ServiceEgressDialSession.
func (self *fakeTeeEgressSession) DialPinned(ctx context.Context, host string, port uint16, addrs []netip.Addr) (net.Conn, error) {
	host = strings.ToLower(host)
	if !slices.Contains(addrs, fakeOauthEgressAddr(host)) {
		return nil, fmt.Errorf("%w: %s at none of %v", sidecar.ErrServiceEgressAddressRefused, host, addrs)
	}
	return self.tee.server.dialContext(ctx, "tcp", net.JoinHostPort(host, strconv.Itoa(int(port))))
}

// See sidecar.ServiceEgressDialSession: nothing to release.
func (self *fakeTeeEgressSession) Close() error {
	return nil
}
