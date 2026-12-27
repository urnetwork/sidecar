//go:build !ios_extension && !sidecar_http

// A cloud enclave's admission against the release (DESIGN-COMPUTE §11.3, §11.5, D-ENC-20, D-ENC-22, FS-145, FI-35;
// DESIGN §4.10's SHA256SUMS; STORAGE-814 T70): a member device admits an incarnation in the person's own cloud only
// when the measurement its evidence matched is held both by the release's signed sums, through the image manifest
// they list, and by the signed policy.
//
//	release    SHA256SUMS under both of the keys every app of ours is released with (owner decision 1149, as ur
//	           update and ur release verify check them with connect's releasesig): SHA256SUMS.sig, the Ed25519
//	           signature, and SHA256SUMS.sigs, both signatures with their keys' ids; the sums must list this
//	           version's archive of ur; then ur-cloud-images.json, the exact bytes the sums list for it, the sums'
//	           rows held to ursums' form
//	manifest   ur-cloud-images.json as cloud-images' manifest tool writes it (build/cloud/manifest, format 1), read
//	           strictly: no unknown member, nothing after it, its version the release's
//	evidence   by cloud and CPU: Google's TDX through attest_gce.go's endorsement and the TDX verifier; Google's
//	           SEV-SNP through the endorsement, the SEV-SNP verifier and the vTPM's quote; AWS's SEV-SNP through the
//	           SEV-SNP verifier, the report signed by AWS's VLEK, its MEASUREMENT a profile's the policy pins
//	both       AWS: the report's MEASUREMENT the one the manifest lists for the VM's machine type and vCPU count, and
//	           the matched profile's. Google: the firmware's measurement is Google's endorsement's (QD-1538), fetched by
//	           the evidence's own measurement where the caller holds none, and the image's own registers (the RTMRs, or
//	           the vTPM's PCRs) are both the matched profile's and the ones enclave-measurements.json lists for the VM's
//	           machine type (cloud_release_measurements.go). No release carries that file yet, so every Google
//	           incarnation is refused here, closed, until one does
//	collateral AMD's and Intel's through a collateral client with no cache, so the broker never learns the enclave
//	           exists (QD-1536): NewCloudAttestCollateralClient
//
// The label is the weaker of the provider line's and the CPU's: A1 on Google's TDX, whose RTMRs measure the boot chain;
// AP on SEV-SNP, Google's vTPM or AWS and the account's holder vouching for the boot chain (D-ENC-20).
//
// The caller is ATTEST's front door (attest_verifier.go) for every ur-enclave-v1 answer of gcp or aws, through what the
// person's own cloud provider gives it beside the answer (attestCloudVerifier, cloud_enclave_release.go).
//
// Not here: fetching the files (cloud_enclave_release.go), the release's signed expiry (DESIGN-SECOND-PASS entry 17), and
// the release keys: the caller passes them, releasesig.ReleaseKeys, which every updater of ours is built with.
//
// VerifyComputeOperatorSignature, an operator's own key pair (computeservice/chain_stop.go), is here for its ML-DSA-87
// line and has nothing to do with a release's keys.

package sidecar

import (
	"bytes"
	"context"
	"crypto/mldsa"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"slices"
	"strings"
	"time"

	"golang.org/x/crypto/ssh"

	"github.com/urnetwork/connect/releasesig"

	"github.com/urnetwork/sidecar/protocol"
)

// The manifest's file name, as the sums list it and cloud-images' manifest tool writes it: an identifier.
const cloudReleaseManifestName = "ur-cloud-images.json"

// The manifest's format, and its words: identifiers, cloud-images' manifest tool's.
const (
	cloudReleaseManifestFormat = 1
	cloudReleaseRoleEnclave    = "enclave"
	cloudReleaseRoleIndexer    = "indexer"
	CloudReleaseCloudGcp       = "gcp"
	CloudReleaseCloudAws       = "aws"
	cloudReleaseVmmTypeEc2     = "ec2"
	// The ML-DSA-87 signature line's algorithm word.
	cloudReleaseMldsaType = "ml-dsa-87"
)

// The lowercase digest, two spaces and plain file name that build/all/ursums emits.
var cloudReleaseSumLine = &lazyRegexp{expression: `^[0-9a-f]{64}  [A-Za-z0-9][A-Za-z0-9._+-]*$`}

// The manifest's own patterns, its tool's.
var (
	cloudReleaseSha256Pattern      = &lazyRegexp{expression: `^[0-9a-f]{64}$`}
	cloudReleaseMeasurementPattern = &lazyRegexp{expression: `^[0-9a-f]{96}$`}
	cloudReleaseMachinePattern     = &lazyRegexp{expression: `^[a-z][a-z0-9]*\.[0-9]*[a-z]+$`}
)

// The sums do not list the manifest's exact bytes once, in ursums' form.
var errCloudReleaseManifestHash = errors.New("cloud release manifest checksum refused")

// What a refused cloud admission wraps beside its reason: the release, its manifest, or a measurement one of the
// release and the policy does not hold.
var ErrCloudReleaseRefused = errors.New("cloud release refused")

// The reasons, each wrapped beside ErrCloudReleaseRefused.
var (
	// A file past its bound, absent, or a signature that does not verify.
	errCloudReleaseSignature = errors.New("the release's signatures do not verify")
	// The manifest is not one of this format, or not the release's.
	errCloudReleaseManifest = errors.New("not a cloud image manifest of this release")
	// The release does not list the measurement the evidence matched.
	errCloudReleaseUnlisted = errors.New("the release does not hold the measurement")
	// The collateral client would ask the broker's cache (QD-1536).
	errCloudReleaseCollateral = errors.New("the collateral client asks a cache")
)

// The refusal for reason.
func cloudReleaseRefusal(reason error, format string, args ...any) error {
	return fmt.Errorf("%w: %w: %s", ErrCloudReleaseRefused, reason, fmt.Sprintf(format, args...))
}

// Nil only where sums, in ursums' form throughout, list artifact once with the digest of exactly data. It verifies no
// signature: the caller has checked the sums'.
func cloudReleaseSumsHold(sums []byte, artifact string, data []byte) error {
	if len(data) == 0 {
		return fmt.Errorf("%w: an empty %s", errCloudReleaseManifestHash, artifact)
	}

	// Ursums writes names in order. Tracking the previous name also catches duplicate rows.
	var previousName []byte
	found := false
	for line := range bytes.Lines(sums) {
		row, terminated := bytes.CutSuffix(line, []byte("\n"))
		if !terminated || !cloudReleaseSumLine.Match(row) {
			return fmt.Errorf("%w: malformed SHA256SUMS row", errCloudReleaseManifestHash)
		}
		digest, name, _ := bytes.Cut(row, []byte("  "))
		if bytes.Compare(previousName, name) >= 0 {
			return fmt.Errorf("%w: SHA256SUMS names are repeated or out of order", errCloudReleaseManifestHash)
		}
		previousName = name
		if string(name) != artifact {
			continue
		}
		hash := sha256.Sum256(data)
		var hashHex [sha256.Size * 2]byte
		hex.Encode(hashHex[:], hash[:])
		if !bytes.Equal(digest, hashHex[:]) {
			return fmt.Errorf("%w: manifest differs from SHA256SUMS", errCloudReleaseManifestHash)
		}
		found = true
	}
	if !found {
		return fmt.Errorf("%w: manifest is missing from SHA256SUMS", errCloudReleaseManifestHash)
	}
	return nil
}

// Nil only when signature, a line "ml-dsa-87 ur-release <base64>" with one newline or none, is key's
// ML-DSA-87 signature over message under FIPS 204 context ur-release, as cmd/ur-sign writes it.
func verifyCloudReleaseMldsa(message []byte, signature []byte, key *mldsa.PublicKey) error {
	if key == nil {
		return ErrComputeReleaseKeyAbsent
	}
	if key.Parameters() != mldsa.MLDSA87() {
		return errors.New("the release's ML-DSA key is not ML-DSA-87")
	}
	text := string(bytes.TrimSuffix(signature, []byte("\n")))
	fields := strings.Split(text, " ")
	if strings.ContainsAny(text, "\r\n") || len(fields) != 3 || fields[0] != cloudReleaseMldsaType || fields[1] != computeReleaseNamespace {
		return errors.New("not an ml-dsa-87 ur-release signature line")
	}
	raw, err := base64.StdEncoding.Strict().DecodeString(fields[2])
	if err != nil || len(raw) != mldsa.MLDSA87SignatureSize {
		return errors.New("the signature is not ML-DSA-87's size in base64")
	}
	if err := mldsa.Verify(key, message, raw, &mldsa.Options{Context: computeReleaseNamespace}); err != nil {
		return errors.New("the ML-DSA-87 signature does not verify")
	}
	return nil
}

// Checks both halves of an operator's signature, in cmd/ur-sign's form, against its one configured pair (QD-1739).
// The caller supplies domain-separated bytes and bounds both files before verification.
func VerifyComputeOperatorSignature(message []byte, sshSignature []byte, mldsaSignature []byte, sshKey ssh.PublicKey, mldsaKey *mldsa.PublicKey) error {
	if err := VerifyComputeReleaseSignature(message, sshSignature, []ssh.PublicKey{sshKey}); err != nil {
		return err
	}
	return verifyCloudReleaseMldsa(message, mldsaSignature, mldsaKey)
}

// A release's signed files for its cloud images, as the device fetched them.
type CloudReleaseFiles struct {
	// SHA256SUMS; SHA256SUMS.sig, the Ed25519 signature; SHA256SUMS.sigs, both signatures.
	Sums       []byte
	Signature  []byte
	Signatures []byte
	// ur-cloud-images.json.
	Manifest []byte
	// enclave-measurements.json, which a Google Cloud enclave's evidence is held to; empty where the release has none.
	Measurements []byte
}

// ur-cloud-images.json, format 1, as cloud-images' manifest tool writes it. Read-only once returned.
type CloudReleaseManifest struct {
	Format        int    `json:"format"`
	Version       string `json:"version"`
	SidecarCommit string `json:"sidecar_commit"`
	// In role, then cloud, order: enclave/aws, enclave/gcp, indexer/aws, indexer/gcp.
	Images   []*CloudReleaseImage  `json:"images"`
	Template *CloudReleaseTemplate `json:"template"`
	// The release's enclave-measurements.json, a file of its own, nil where the files carry none.
	Measurements *CloudReleaseMeasurements `json:"-"`
}

// One image of the release.
type CloudReleaseImage struct {
	// enclave or indexer; gcp or aws.
	Role  string `json:"role"`
	Cloud string `json:"cloud"`
	// The distribution and release it is built on, such as debian-13.
	Os string `json:"os"`
	// SHA-256 of the raw disk both builds produced.
	Sha256 string `json:"sha256"`
	// A Google Cloud image's ids, or AWS's AMIs by region.
	Gcp     *CloudReleaseImageGcp `json:"gcp,omitempty"`
	AwsAmis []*CloudReleaseAwsAmi `json:"aws_amis,omitempty"`
	// AWS's enclave image alone: its SEV-SNP launch measurement per offered machine type.
	SnpMeasurements []*CloudReleaseSnpMeasurement `json:"snp_measurements,omitempty"`
}

// A Google Cloud image in URnetwork's publishing project.
type CloudReleaseImageGcp struct {
	Project         string   `json:"project"`
	Name            string   `json:"name"`
	Family          string   `json:"family"`
	GuestOsFeatures []string `json:"guest_os_features"`
}

// An AMI in one region.
type CloudReleaseAwsAmi struct {
	Region string `json:"region"`
	Name   string `json:"name"`
	Ami    string `json:"ami"`
}

// The SEV-SNP launch measurement of AWS's enclave image on one machine type.
type CloudReleaseSnpMeasurement struct {
	MachineType string `json:"machine_type"`
	Vcpus       uint32 `json:"vcpus"`
	// ec2, sev-snp-measure's VMM type for EC2.
	VmmType string `json:"vmm_type"`
	// MEASUREMENT, 48 bytes in lowercase hex.
	Measurement    string `json:"measurement"`
	FirmwareSha256 string `json:"firmware_sha256"`
	Tool           string `json:"tool"`
}

// The CloudFormation template a quick-create link names.
type CloudReleaseTemplate struct {
	Name   string `json:"name"`
	Sha256 string `json:"sha256"`
	Bucket string `json:"bucket"`
	Region string `json:"region"`
	Key    string `json:"key"`
	Url    string `json:"url"`
}

// The image of role on cloud, or nil.
func (self *CloudReleaseManifest) Image(role string, cloud string) *CloudReleaseImage {
	for _, image := range self.Images {
		if image.Role == role && image.Cloud == cloud {
			return image
		}
	}
	return nil
}

// The SEV-SNP measurement AWS's enclave image lists for machineType, or nil.
func (self *CloudReleaseManifest) AwsSnpMeasurement(machineType string) *CloudReleaseSnpMeasurement {
	image := self.Image(cloudReleaseRoleEnclave, CloudReleaseCloudAws)
	if image == nil {
		return nil
	}
	for _, measurement := range image.SnpMeasurements {
		if measurement.MachineType == machineType {
			return measurement
		}
	}
	return nil
}

// The vCPU count the release lists for cloud's machineType, 0 where it lists none.
func (self *CloudReleaseManifest) vcpus(cloud string, machineType string) uint32 {
	switch cloud {
	case CloudReleaseCloudAws:
		if measurement := self.AwsSnpMeasurement(machineType); measurement != nil {
			return measurement.Vcpus
		}
	case CloudReleaseCloudGcp:
		if machine := self.Measurements.GcpMachine(machineType); machine != nil {
			return machine.Vcpus
		}
	}
	return 0
}

// Parses manifest strictly, held to its tool's rules the device relies on: format 1, the release's version, each
// image's role and cloud known and once, its digest a SHA-256, SEV-SNP measurements on AWS's enclave image alone, each
// of an EC2 machine type once, a vCPU count and a 48-byte measurement.
func parseCloudReleaseManifest(manifest []byte, version string) (*CloudReleaseManifest, error) {
	refuse := func(format string, args ...any) (*CloudReleaseManifest, error) {
		return nil, cloudReleaseRefusal(errCloudReleaseManifest, format, args...)
	}
	decoder := json.NewDecoder(bytes.NewReader(manifest))
	decoder.DisallowUnknownFields()
	parsed := &CloudReleaseManifest{}
	if err := decoder.Decode(parsed); err != nil {
		return refuse("it does not decode: %s", err)
	}
	if _, err := decoder.Token(); !errors.Is(err, io.EOF) {
		return refuse("bytes follow it")
	}
	if parsed.Format != cloudReleaseManifestFormat {
		return refuse("format %d", parsed.Format)
	}
	if version == "" || parsed.Version != version {
		return refuse("it is release %q's, not %q's", parsed.Version, version)
	}
	if parsed.Template == nil {
		return refuse("it names no template")
	}
	seen := []string{}
	for _, image := range parsed.Images {
		if image == nil {
			return refuse("an image is nothing")
		}
		key := image.Role + "/" + image.Cloud
		if !slices.Contains([]string{cloudReleaseRoleEnclave, cloudReleaseRoleIndexer}, image.Role) ||
			!slices.Contains([]string{CloudReleaseCloudGcp, CloudReleaseCloudAws}, image.Cloud) || slices.Contains(seen, key) {
			return refuse("image %s is unknown or listed twice", key)
		}
		seen = append(seen, key)
		if !cloudReleaseSha256Pattern.MatchString(image.Sha256) {
			return refuse("image %s's digest is not a SHA-256", key)
		}
		if 0 < len(image.SnpMeasurements) && key != cloudReleaseRoleEnclave+"/"+CloudReleaseCloudAws {
			return refuse("image %s lists SEV-SNP measurements, which only AWS's enclave image has", key)
		}
		machines := []string{}
		for _, measurement := range image.SnpMeasurements {
			if measurement == nil || !cloudReleaseMachinePattern.MatchString(measurement.MachineType) || slices.Contains(machines, measurement.MachineType) ||
				measurement.Vcpus == 0 || measurement.VmmType != cloudReleaseVmmTypeEc2 || !cloudReleaseMeasurementPattern.MatchString(measurement.Measurement) {
				return refuse("image %s lists a measurement that is not one machine type's, once, at a vCPU count and 48 bytes", key)
			}
			machines = append(machines, measurement.MachineType)
		}
	}
	return parsed, nil
}

// Verifies files under keys and reads the manifest of release version: both signatures over the sums, whatever
// releasesig's DefaultPolicy asks of the apps, the manifest's bytes the ones the sums list, and its format; and the same
// of the enclave measurements where files carry them. Each refusal wraps ErrCloudReleaseRefused and its reason.
func VerifyCloudRelease(files *CloudReleaseFiles, keys *releasesig.Keys, version string, settings *AttestSettings) (*CloudReleaseManifest, error) {
	if settings == nil {
		settings = DefaultAttestSettings()
	}
	if files == nil || keys == nil {
		return nil, cloudReleaseRefusal(errCloudReleaseSignature, "no release files or keys")
	}
	for _, bound := range []struct {
		name  string
		data  []byte
		limit int
	}{
		{name: "SHA256SUMS", data: files.Sums, limit: settings.CloudReleaseSumsMaxByteCount},
		{name: releasesig.SigName, data: files.Signature, limit: settings.CloudReleaseSignatureMaxByteCount},
		{name: releasesig.SigsName, data: files.Signatures, limit: settings.CloudReleaseSignatureMaxByteCount},
		{name: cloudReleaseManifestName, data: files.Manifest, limit: settings.CloudReleaseManifestMaxByteCount},
	} {
		if len(bound.data) == 0 || bound.limit < len(bound.data) {
			return nil, cloudReleaseRefusal(errCloudReleaseSignature, "%s is absent or past %d bytes", bound.name, bound.limit)
		}
	}
	// every release of ur lists this archive, so another version's sums, or another app's, are refused here
	_, err := releasesig.Check(releasesig.Policy{State: releasesig.State2}, *keys, releasesig.Release{
		Version:    version,
		Sha256Sums: files.Sums,
		Sig:        files.Signature,
		Sigs:       files.Signatures,
	}, "ur-"+version+"-linux-amd64.tar.gz")
	if err != nil {
		return nil, errors.Join(cloudReleaseRefusal(errCloudReleaseSignature, "SHA256SUMS is not signed by both release keys as release %s of ur", version), err)
	}
	if err := cloudReleaseSumsHold(files.Sums, cloudReleaseManifestName, files.Manifest); err != nil {
		return nil, errors.Join(cloudReleaseRefusal(errCloudReleaseSignature, "SHA256SUMS does not list the manifest"), err)
	}
	manifest, err := parseCloudReleaseManifest(files.Manifest, version)
	if err != nil || len(files.Measurements) == 0 {
		return manifest, err
	}
	if settings.CloudReleaseMeasurementsMaxByteCount < len(files.Measurements) {
		return nil, cloudReleaseRefusal(errCloudReleaseSignature, "%s is past %d bytes", cloudReleaseMeasurementsName, settings.CloudReleaseMeasurementsMaxByteCount)
	}
	if err := cloudReleaseSumsHold(files.Sums, cloudReleaseMeasurementsName, files.Measurements); err != nil {
		return nil, errors.Join(cloudReleaseRefusal(errCloudReleaseSignature, "the sums do not list %s's bytes", cloudReleaseMeasurementsName), err)
	}
	if manifest.Measurements, err = parseCloudReleaseMeasurements(files.Measurements, manifest, settings); err != nil {
		return nil, err
	}
	return manifest, nil
}

// A collateral getter whose every item comes through the device's own egress, never a cache the broker serves, so
// the broker never learns a cloud enclave exists (QD-1536).
type cloudAttestCollateralGetter interface {
	attestCollateralGetter
	cloudEgressOnly() bool
	// Google's launch endorsement of a firmware measurement on a CPU type, its bytes unread (attest_collateral.go).
	gceEndorsement(ctx context.Context, cpu string, measurement []byte) ([]byte, error)
}

// Whether the client asks no cache and fetches through its own egress.
func (self *AttestCollateralClient) cloudEgressOnly() bool {
	return self.cacheBase == nil && self.egress != nil
}

// A collateral client for cloud enclaves: args' with no cache, every item fetched from its vendor through the egress
// args names, which it must (QD-1536). A cache url is refused rather than dropped, so no caller believes it is used.
func NewCloudAttestCollateralClient(args *AttestCollateralClientArgs) (*AttestCollateralClient, error) {
	if args == nil || args.CacheUrl != "" || args.CacheHttpClient != nil || args.Egress == nil {
		return nil, cloudReleaseRefusal(errCloudReleaseCollateral, "a cloud enclave's collateral comes through the device's own egress alone")
	}
	return NewAttestCollateralClient(args)
}

// What VerifyCloudEnclaveEvidence checks an incarnation's evidence against.
type CloudEnclaveEvidenceArgs struct {
	// gcp or aws, the stack's cloud, which names its line in the policy's providers; the VM's machine type and vCPU
	// count, as the stack record holds them; a count of 0 takes the one the release lists for the machine type.
	Cloud       string
	MachineType string
	Vcpus       uint32
	// tdx or snp.
	Cpu string
	// A TD quote on TDX or a report and certificate table on AWS. Google SEV-SNP requires the console's canonical
	// answer (report, certificate table and all five public fields) alongside the vTPM quote.
	Answer           *protocol.EnclaveEvidenceAnswer
	Quote            []byte
	Report           []byte
	CertificateTable []byte
	Vtpm             *AttestGceVtpmEvidence
	// Google's launch endorsement of the firmware, and the certificates the device holds for Google's roots beside the
	// release's; gcp alone. A nil endorsement is fetched through Collateral by the evidence's own measurement, where a
	// profile takes one.
	Endorsement []byte
	GoogleRoots [][]byte
	// The release the image is from: its version, its signed files and the keys they are checked under.
	ReleaseVersion string
	Release        *CloudReleaseFiles
	ReleaseKeys    *releasesig.Keys
	// The newest verified policy.
	Policy *ComputePolicy
	// The binding scheme's checks of the verified claims (§5.5); nil refuses every piece of evidence of that CPU type.
	TdxBinding func(claims *AttestTdxClaims) error
	SnpBinding func(claims *AttestSnpClaims) error
	// The device's nonce and SHA-256(B). Google SEV-SNP binds both in the report along with H, and the nonce and
	// H in the vTPM quote. On TDX SHA-256(B), if given, is the last event of RTMR3's replay (§11.7).
	Nonce           []byte
	BootstrapSha256 []byte
	// The collateral client: NewCloudAttestCollateralClient's.
	Collateral cloudAttestCollateralGetter
	// This device's time.
	Now time.Time
	// nil: DefaultAttestSettings.
	Settings *AttestSettings
}

// A cloud incarnation's verified evidence. Read-only once returned.
type CloudEnclaveEvidenceVerified struct {
	Cloud string
	Cpu   string
	// A1 or AP: the weaker of the provider line's and the CPU's (D-ENC-20).
	Label ComputeLabel
	// The policy's profile matched, the policy's version, and the release that holds the measurement.
	Profile        *ComputePolicyProfile
	PolicyVersion  uint64
	ReleaseVersion string
	// The vendor verifiers' claims: TDX's or SEV-SNP's, the vTPM's on Google's SEV-SNP, and Google's endorsement.
	Tdx      *AttestTdxClaims
	Snp      *AttestSnpClaims
	Vtpm     *AttestGceVtpmClaims
	Endorsed *AttestGceEndorsed
}

// Verifies a cloud enclave incarnation's evidence, per the file header: the release first, then the evidence under the
// policy's line for the cloud, then the measurement in both. Any refusal is an error wrapping ErrCloudReleaseRefused
// or ErrAttestTeeUnverified, and nothing is admitted.
func VerifyCloudEnclaveEvidence(ctx context.Context, args *CloudEnclaveEvidenceArgs) (*CloudEnclaveEvidenceVerified, error) {
	if args == nil || args.Policy == nil {
		return nil, attestTeeRefusal("", AttestTeeCheckPolicy, "no verified policy")
	}
	settings := args.Settings
	if settings == nil {
		settings = DefaultAttestSettings()
	}
	provider := args.Policy.Provider(args.Cloud)
	if !slices.Contains([]string{CloudReleaseCloudGcp, CloudReleaseCloudAws}, args.Cloud) || provider == nil ||
		!slices.Contains(provider.Cpus, args.Cpu) || (args.Cloud == CloudReleaseCloudAws && args.Cpu != ComputePolicyCpuSnp) {
		return nil, attestTeeRefusal(args.Cpu, AttestTeeCheckPolicy, "the policy lists no %s line for the cloud %q", args.Cpu, args.Cloud)
	}
	manifest, err := VerifyCloudRelease(args.Release, args.ReleaseKeys, args.ReleaseVersion, settings)
	if err != nil {
		return nil, err
	}
	if args.Collateral == nil || !args.Collateral.cloudEgressOnly() {
		return nil, cloudReleaseRefusal(errCloudReleaseCollateral, "a cloud enclave's collateral comes through the device's own egress alone")
	}
	vcpus := args.Vcpus
	if vcpus == 0 {
		vcpus = manifest.vcpus(args.Cloud, args.MachineType)
	}
	if vcpus == 0 {
		return nil, cloudReleaseRefusal(errCloudReleaseUnlisted, "release %s lists no measurement for %s", manifest.Version, args.MachineType)
	}
	googleRoots := slices.Concat(args.GoogleRoots, manifest.Measurements.googleCertificates())
	verified := &CloudEnclaveEvidenceVerified{
		Cloud:          args.Cloud,
		Cpu:            args.Cpu,
		Label:          ComputeLabelAp,
		PolicyVersion:  args.Policy.Version,
		ReleaseVersion: manifest.Version,
	}
	switch {
	case args.Cloud == CloudReleaseCloudGcp && args.Cpu == ComputePolicyCpuTdx:
		tailEvents := [][]byte{}
		if args.BootstrapSha256 != nil {
			tailEvents = append(tailEvents, args.BootstrapSha256)
		}
		endorsement := args.Endorsement
		if endorsement == nil {
			mrtd, err := attestTdxMrtdOf(args.Quote, settings)
			if err != nil {
				return nil, err
			}
			if endorsement, err = args.Collateral.gceEndorsement(ctx, args.Cpu, mrtd); err != nil {
				return nil, err
			}
		}
		claims, endorsed, err := attestVerifyGceTdx(ctx, &attestGceTdxArgs{
			Tdx: &attestTdxArgs{
				Quote:           args.Quote,
				Policy:          args.Policy,
				Provider:        provider,
				Binding:         args.TdxBinding,
				Rtmr3TailEvents: tailEvents,
				Collateral:      args.Collateral,
				Now:             args.Now,
				Settings:        settings,
			},
			Endorsement:      endorsement,
			EndorsementRoots: googleRoots,
		})
		if err != nil {
			return nil, err
		}
		verified.Tdx, verified.Endorsed, verified.Profile = claims, endorsed, claims.Profile
		if provider.Label == ComputeLabelA1 {
			verified.Label = ComputeLabelA1
		}
	case args.Cloud == CloudReleaseCloudGcp:
		answer := args.Answer
		if err := CheckEnclaveEvidenceAnswer(answer, DefaultEnclaveFormatSettings()); err != nil {
			return nil, attestTeeRefusal(args.Cpu, AttestTeeCheckBinding, "%w", err)
		}
		if 0 < len(answer.ProtoReflect().GetUnknown()) || 0 < len(answer.GetGpuEvidence()) ||
			0 < len(answer.GetEventLog()) || answer.GetSetupStatement() != nil ||
			(args.Report != nil && !bytes.Equal(args.Report, answer.GetEvidence())) ||
			(args.CertificateTable != nil && !bytes.Equal(args.CertificateTable, answer.GetCertificateTable())) {
			return nil, attestTeeRefusal(args.Cpu, AttestTeeCheckFormat, "expected one Google SEV-SNP evidence answer")
		}
		if args.Vtpm == nil {
			return nil, attestTeeRefusal(args.Cpu, AttestTeeCheckFormat, "Google SEV-SNP needs the Shielded VM quote alongside the report")
		}
		endorsement := args.Endorsement
		if endorsement == nil {
			measurement, err := attestSnpMeasurementOf(answer.GetEvidence())
			if err != nil {
				return nil, err
			}
			if endorsement, err = args.Collateral.gceEndorsement(ctx, args.Cpu, measurement); err != nil {
				return nil, err
			}
		}
		claims, vtpmClaims, err := attestVerifyGceSnp(ctx, &attestGceSnpArgs{
			Snp: &attestSnpArgs{
				Report:           answer.GetEvidence(),
				CertificateTable: answer.GetCertificateTable(),
				Enclave:          true,
				Policy:           args.Policy,
				Provider:         provider,
				Binding:          args.SnpBinding,
				Collateral:       args.Collateral,
				Now:              args.Now,
				Settings:         settings,
			},
			Vcpus:            vcpus,
			Endorsement:      endorsement,
			EndorsementRoots: googleRoots,
			Vtpm:             args.Vtpm,
			Nonce:            args.Nonce,
			Keys:             answer.GetKeys(),
			BootstrapSha256:  args.BootstrapSha256,
			VtpmRoots:        googleRoots,
		})
		if err != nil {
			return nil, err
		}
		verified.Snp, verified.Vtpm, verified.Profile = claims, vtpmClaims, claims.Profile
	default:
		claims, err := attestVerifySnp(ctx, &attestSnpArgs{
			Report:           args.Report,
			Enclave:          true,
			CertificateTable: args.CertificateTable,
			Policy:           args.Policy,
			Provider:         provider,
			Binding:          args.SnpBinding,
			Collateral:       args.Collateral,
			Now:              args.Now,
			Settings:         settings,
		})
		if err != nil {
			return nil, err
		}
		if claims.Signer != AttestSnpSignerVlek {
			// AWS signs a shared-tenancy report with its VLEK alone (§11.3)
			return nil, attestTeeRefusal(ComputePolicyCpuSnp, AttestTeeCheckSignature, "an AWS report not signed by AWS's VLEK")
		}
		verified.Snp, verified.Profile = claims, claims.Profile
	}
	if err := cloudReleaseHolds(manifest, verified, args.MachineType, vcpus); err != nil {
		return nil, err
	}
	return verified, nil
}

// Nil only where manifest holds the measurement verified matched, beside the policy's profile, per the file header.
func cloudReleaseHolds(manifest *CloudReleaseManifest, verified *CloudEnclaveEvidenceVerified, machineType string, vcpus uint32) error {
	if verified.Cloud == CloudReleaseCloudGcp {
		return cloudReleaseHoldsGoogle(manifest, verified.Profile, verified.Cpu, machineType, vcpus)
	}
	if verified.Cloud != CloudReleaseCloudAws || verified.Snp == nil {
		return cloudReleaseRefusal(errCloudReleaseUnlisted, "no report to hold to release %s", manifest.Version)
	}
	listed := manifest.AwsSnpMeasurement(machineType)
	if listed == nil || listed.Vcpus != vcpus {
		return cloudReleaseRefusal(errCloudReleaseUnlisted, "release %s lists no measurement for %s at %d vCPUs", manifest.Version, machineType, vcpus)
	}
	measurement := hex.EncodeToString(verified.Snp.Measurement[:])
	if listed.Measurement != measurement || verified.Profile.Measurement != measurement {
		return cloudReleaseRefusal(errCloudReleaseUnlisted, "release %s and profile %s do not both hold the report's MEASUREMENT", manifest.Version, verified.Profile.Id)
	}
	return nil
}
