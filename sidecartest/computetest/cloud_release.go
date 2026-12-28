//go:build !js

// FakeCloudRelease, what a device holds a cloud enclave's evidence to beside the policy (sidecar's cloud_release.go and
// cloud_enclave_release.go; DESIGN-COMPUTE §11.3, §11.5, D-ENC-20, D-ENC-22, FS-145), served by a FakeTeeEvidence's
// HTTPS server, on hosts of their own:
//
//	release      SHA256SUMS, both signature files, ur-cloud-images.json and enclave-measurements.json of a release, signed
//	             by two test keys (Keys), listing the TEE's images: the SEV-SNP measurement for every machine type of
//	             AWS that is named, and RTMR0-3 for every one of Google's with TDX. The release's page answers each file
//	             with a redirect to an object store's host, as the real one does. A later release stands beside it under
//	             the same keys (Publish)
//	endorsement  Google's launch endorsement of each release's TDX image's MRTD, signed under a test root
//	             (GoogleRootSha256), which a test's policy pins
//	path         Egress, the device's own: every lookup and dial reaches the fake's hosts alone, and a device's own
//	             source and collateral client run over it (Source, Collateral)
//
// A fault (SetFault) changes one thing the device reads from then on. No key here is a release's or Google's.
//
// Safe for concurrent use.

package computetest

import (
	"context"
	"crypto"
	"crypto/ed25519"
	"crypto/mldsa"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/sha512"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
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

	"google.golang.org/protobuf/encoding/protowire"

	"github.com/urnetwork/connect/releasesig"

	"github.com/urnetwork/sidecar"
)

// The hosts of the release's page, its object store and Google's endorsements.
const (
	fakeCloudReleaseHost       = "releases.tee.example"
	fakeCloudReleaseStoreHost  = "objects.tee.example"
	fakeCloudEndorsementHost   = "firmware.tee.example"
	fakeCloudReleaseSums       = "SHA256SUMS"
	fakeCloudEndorsementRsaBit = 2048
)

// One thing wrong with what the device reads.
type FakeCloudReleaseFault string

// The faults: each alone must refuse an enclave.
const (
	// The release has no such file.
	FakeCloudReleaseFaultNoSums         FakeCloudReleaseFault = "no_sums"
	FakeCloudReleaseFaultNoSignature    FakeCloudReleaseFault = "no_signature"
	FakeCloudReleaseFaultNoSignatures   FakeCloudReleaseFault = "no_signatures"
	FakeCloudReleaseFaultNoManifest     FakeCloudReleaseFault = "no_manifest"
	FakeCloudReleaseFaultNoMeasurements FakeCloudReleaseFault = "no_measurements"
	// SHA256SUMS.sigs without the ML-DSA-87 signature.
	FakeCloudReleaseFaultOneKey FakeCloudReleaseFault = "one_key"
	// Every signature by other keys than the device's.
	FakeCloudReleaseFaultOtherKeys FakeCloudReleaseFault = "other_keys"
	// A manifest, or the enclaves' measurements, whose hash the signed sums do not list.
	FakeCloudReleaseFaultManifestChanged     FakeCloudReleaseFault = "manifest_changed"
	FakeCloudReleaseFaultMeasurementsChanged FakeCloudReleaseFault = "measurements_changed"
	// Signed files that list nothing for enclaves, or other images' measurements.
	FakeCloudReleaseFaultUnlisted    FakeCloudReleaseFault = "unlisted"
	FakeCloudReleaseFaultOtherImages FakeCloudReleaseFault = "other_images"

	// Google has no endorsement for the firmware.
	FakeCloudReleaseFaultNoEndorsement FakeCloudReleaseFault = "no_endorsement"
	// An endorsement under a root the policy does not pin, or of another firmware.
	FakeCloudReleaseFaultForgedEndorsement FakeCloudReleaseFault = "forged_endorsement"
	FakeCloudReleaseFaultOtherFirmware     FakeCloudReleaseFault = "other_firmware"
)

// The faults of the release's own files, which a device finds before it makes a VM.
var FakeCloudReleaseFileFaults = []FakeCloudReleaseFault{
	FakeCloudReleaseFaultNoSums, FakeCloudReleaseFaultNoSignature, FakeCloudReleaseFaultNoSignatures, FakeCloudReleaseFaultNoManifest,
	FakeCloudReleaseFaultNoMeasurements, FakeCloudReleaseFaultOneKey, FakeCloudReleaseFaultOtherKeys,
	FakeCloudReleaseFaultManifestChanged, FakeCloudReleaseFaultMeasurementsChanged, FakeCloudReleaseFaultUnlisted, FakeCloudReleaseFaultOtherImages,
}

// The faults of Google's endorsement, which only a VM's evidence names.
var FakeCloudReleaseEndorsementFaults = []FakeCloudReleaseFault{
	FakeCloudReleaseFaultNoEndorsement, FakeCloudReleaseFaultForgedEndorsement, FakeCloudReleaseFaultOtherFirmware,
}

// What NewFakeCloudRelease and Publish make a release of.
type FakeCloudReleaseArgs struct {
	// The release's version, which is the images' too: a version as releases have one. Required.
	Version string
	// The enclave image's payload root hash, in hex, as the policy's profiles of it have it. Empty draws one.
	PayloadRootSha256 string
	// The TDX image of Google's VMs, required, and the vCPU count of each machine type the release lists it for.
	Tdx         *FakeTdxMeasurements
	TdxMachines map[string]uint32
	// The SEV-SNP image of AWS's VMs, and the vCPU count of each machine type the release lists it for.
	Snp         [48]byte
	SnpMachines map[string]uint32
}

// See the file header.
type FakeCloudRelease struct {
	tee *FakeTeeEvidence
	// what the releases are signed with, and what a fault signs one with instead
	signer *fakeCloudReleaseSigner
	others *fakeCloudReleaseSigner
	// the root Google's endorsements chain to, what signs one under it, and what signs one under another
	rootSha256 string
	endorse    func(mrtd []byte) ([]byte, error)
	forge      func(mrtd []byte) ([]byte, error)

	stateLock sync.Mutex
	// each release's files by its version and fault, "" the sound ones; nil for one the release does not have
	releases map[string]map[FakeCloudReleaseFault]map[string][]byte
	// the endorsements of each release's firmware, by its MRTD in hex and fault
	endorsements map[string]map[FakeCloudReleaseFault][]byte
	fault        FakeCloudReleaseFault
	reads        []string
}

// One pair of release keys.
type fakeCloudReleaseSigner struct {
	ed25519Key ed25519.PrivateKey
	mldsaKey   *mldsa.PrivateKey
}

// Both keys are drawn from seed, so a program that was built with their public halves trusts what a later run signs
// (server's sidecare2e, alone_world_cloud_test.go).
func newFakeCloudReleaseSigner(seed string) (*fakeCloudReleaseSigner, error) {
	mldsaKey, err := mldsa.NewPrivateKey(mldsa.MLDSA87(), fakeBytes(seed, "cloud release ml-dsa-87", mldsa.PrivateKeySize))
	if err != nil {
		return nil, err
	}
	return &fakeCloudReleaseSigner{ed25519Key: ed25519.NewKeyFromSeed(fakeBytes(seed, "cloud release ed25519", ed25519.SeedSize)), mldsaKey: mldsaKey}, nil
}

// The signer's public keys.
func (self *fakeCloudReleaseSigner) keys() *releasesig.Keys {
	return &releasesig.Keys{
		Ed25519: []ed25519.PublicKey{self.ed25519Key.Public().(ed25519.PublicKey)}, MlDsa87: []*mldsa.PublicKey{self.mldsaKey.PublicKey()},
	}
}

// Both signature files over sums; the second without its ML-DSA-87 line where oneKey.
func (self *fakeCloudReleaseSigner) sign(sums []byte, oneKey bool) ([]byte, []byte, error) {
	classic := ed25519.Sign(self.ed25519Key, sums)
	lines := []releasesig.SigLine{{
		Name: releasesig.Ed25519Name, KeyId: releasesig.KeyId(releasesig.Ed25519Name, self.ed25519Key.Public().(ed25519.PublicKey)), Signature: classic,
	}}
	if !oneKey {
		signature, err := self.mldsaKey.Sign(nil, sums, &mldsa.Options{Context: releasesig.ReleaseContext})
		if err != nil {
			return nil, nil, err
		}
		lines = append(lines, releasesig.SigLine{
			Name: releasesig.MlDsa87Name, KeyId: releasesig.KeyId(releasesig.MlDsa87Name, self.mldsaKey.PublicKey().Bytes()), Signature: signature,
		})
	}
	return []byte(base64.StdEncoding.EncodeToString(classic) + "\n"), releasesig.RenderSigs(lines), nil
}

// The files of one release of version: its sums, which list its archive, its manifest and its measurements where it has
// any, signed by signer, without the ML-DSA-87 line where oneKey.
func (self *fakeCloudReleaseSigner) files(version string, manifest []byte, measurements []byte, oneKey bool) (*sidecar.CloudReleaseFiles, error) {
	// by name, as SHA256SUMS has them
	sums := []byte{}
	if measurements != nil {
		sums = fmt.Appendf(sums, "%x  %s\n", sha256.Sum256(measurements), fakeCloudReleaseMeasurementsName)
	}
	sums = fmt.Appendf(sums, "%x  ur-%s-linux-amd64.tar.gz\n", sha256.Sum256([]byte("archive")), version)
	sums = fmt.Appendf(sums, "%x  %s\n", sha256.Sum256(manifest), fakeCloudReleaseManifestName)
	signature, signatures, err := self.sign(sums, oneKey)
	if err != nil {
		return nil, err
	}
	return &sidecar.CloudReleaseFiles{Sums: sums, Signature: signature, Signatures: signatures, Manifest: manifest, Measurements: measurements}, nil
}

// A release of args, served by tee's server from now on.
func NewFakeCloudRelease(tee *FakeTeeEvidence, args *FakeCloudReleaseArgs) (*FakeCloudRelease, error) {
	if tee == nil {
		return nil, fmt.Errorf("%w: a release needs a TEE", ErrFakeTeeInvalid)
	}
	self := &FakeCloudRelease{
		tee: tee, releases: map[string]map[FakeCloudReleaseFault]map[string][]byte{}, endorsements: map[string]map[FakeCloudReleaseFault][]byte{},
	}
	var err error
	if self.signer, err = newFakeCloudReleaseSigner(tee.seed); err != nil {
		return nil, err
	}
	if self.others, err = newFakeCloudReleaseSigner(tee.seed + " others"); err != nil {
		return nil, err
	}
	if self.rootSha256, self.endorse, err = self.googleSigner("google", 0); err != nil {
		return nil, err
	}
	if _, self.forge, err = self.googleSigner("not google", 1); err != nil {
		return nil, err
	}
	if err := self.Publish(args); err != nil {
		return nil, err
	}
	tee.server.handle(fakeCloudReleaseHost, http.HandlerFunc(self.servePage))
	tee.server.handle(fakeCloudReleaseStoreHost, http.HandlerFunc(self.serveStore))
	tee.server.handle(fakeCloudEndorsementHost, http.HandlerFunc(self.serveEndorsement))
	return self, nil
}

// Serves one more release, of args, beside those before it and under the same keys, its firmware endorsed. A version
// is published once.
func (self *FakeCloudRelease) Publish(args *FakeCloudReleaseArgs) error {
	if args == nil || args.Version == "" || args.Tdx == nil {
		return fmt.Errorf("%w: a release needs a version and a TDX image", ErrFakeTeeInvalid)
	}
	releases := map[FakeCloudReleaseFault]map[string][]byte{}
	other := func(label string) []byte {
		return fakeBytes(self.tee.seed, "another image "+label, 48)
	}
	images := &fakeCloudReleaseImages{rtmr1: args.Tdx.Rtmrs[1][:], rtmr2: args.Tdx.Rtmrs[2][:], measurement: args.Snp[:]}
	for _, made := range []struct {
		fault  FakeCloudReleaseFault
		signer *fakeCloudReleaseSigner
		images *fakeCloudReleaseImages
		oneKey bool
	}{
		{signer: self.signer, images: images},
		{fault: FakeCloudReleaseFaultOneKey, signer: self.signer, images: images, oneKey: true},
		{fault: FakeCloudReleaseFaultOtherKeys, signer: self.others, images: images},
		{fault: FakeCloudReleaseFaultUnlisted, signer: self.signer},
		{fault: FakeCloudReleaseFaultOtherImages, signer: self.signer, images: &fakeCloudReleaseImages{
			rtmr1: other("rtmr1"), rtmr2: other("rtmr2"), measurement: other("measurement"),
		}},
	} {
		manifest, measurements, err := self.listings(args, made.images)
		if err != nil {
			return err
		}
		files, err := made.signer.files(args.Version, manifest, measurements, made.oneKey)
		if err != nil {
			return err
		}
		releases[made.fault] = map[string][]byte{
			fakeCloudReleaseSums: files.Sums, releasesig.SigName: files.Signature, releasesig.SigsName: files.Signatures,
			fakeCloudReleaseManifestName: files.Manifest, fakeCloudReleaseMeasurementsName: files.Measurements,
		}
	}
	for fault, name := range map[FakeCloudReleaseFault]string{
		FakeCloudReleaseFaultNoSums: fakeCloudReleaseSums, FakeCloudReleaseFaultNoSignature: releasesig.SigName,
		FakeCloudReleaseFaultNoSignatures: releasesig.SigsName, FakeCloudReleaseFaultNoManifest: fakeCloudReleaseManifestName,
		FakeCloudReleaseFaultNoMeasurements: fakeCloudReleaseMeasurementsName,
	} {
		releases[fault] = maps.Clone(releases[""])
		delete(releases[fault], name)
	}
	for fault, name := range map[FakeCloudReleaseFault]string{
		FakeCloudReleaseFaultManifestChanged: fakeCloudReleaseManifestName, FakeCloudReleaseFaultMeasurementsChanged: fakeCloudReleaseMeasurementsName,
	} {
		releases[fault] = maps.Clone(releases[""])
		releases[fault][name] = append(slices.Clone(releases[""][name]), '\n')
	}

	endorsements := map[FakeCloudReleaseFault][]byte{}
	for fault, made := range map[FakeCloudReleaseFault]struct {
		endorse func(mrtd []byte) ([]byte, error)
		mrtd    []byte
	}{
		"":                                     {endorse: self.endorse, mrtd: args.Tdx.Mrtd[:]},
		FakeCloudReleaseFaultForgedEndorsement: {endorse: self.forge, mrtd: args.Tdx.Mrtd[:]},
		FakeCloudReleaseFaultOtherFirmware:     {endorse: self.endorse, mrtd: fakeBytes(self.tee.seed, "another firmware mrtd", 48)},
	} {
		endorsement, err := made.endorse(made.mrtd)
		if err != nil {
			return err
		}
		endorsements[fault] = endorsement
	}

	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	if self.releases[args.Version] != nil {
		return fmt.Errorf("%w: release %s is out already", ErrFakeTeeInvalid, args.Version)
	}
	self.releases[args.Version] = releases
	self.endorsements[hex.EncodeToString(args.Tdx.Mrtd[:])] = endorsements
	return nil
}

// The RSA keys of the stand-ins for Google, two for each: drawn once, since each takes a test's time to make, and signing
// test certificates and endorsements alone.
var fakeCloudEndorsementKeys = sync.OnceValues(func() ([]*rsa.PrivateKey, error) {
	keys := []*rsa.PrivateKey{}
	for range 4 {
		key, err := rsa.GenerateKey(rand.Reader, fakeCloudEndorsementRsaBit)
		if err != nil {
			return nil, err
		}
		keys = append(keys, key)
	}
	return keys, nil
})

// What a release says its images measure to.
type fakeCloudReleaseImages struct {
	// RTMR1 and RTMR2 on Google's TDX, whose RTMR0 and RTMR3 are the image's own
	rtmr1 []byte
	rtmr2 []byte
	// the launch measurement on AWS
	measurement []byte
}

// args' release's manifest and measurements, encoded, listing images, no machine type where it is nil.
func (self *FakeCloudRelease) listings(args *FakeCloudReleaseArgs, images *fakeCloudReleaseImages) ([]byte, []byte, error) {
	digest := func(label string) string {
		return hex.EncodeToString(fakeBytes(self.tee.seed, "cloud release "+args.Version+" "+label, sha256.Size))
	}
	payloadRoot := args.PayloadRootSha256
	if payloadRoot == "" {
		payloadRoot = digest("payload root")
	}
	commit := strings.Repeat("c", 40)
	aws := &sidecar.CloudReleaseImage{Role: fakeCloudReleaseRoleEnclave, Cloud: sidecar.CloudReleaseCloudAws, Os: "ubuntu-24.04", Sha256: digest("aws image")}
	gcp := &sidecar.CloudReleaseImage{Role: fakeCloudReleaseRoleEnclave, Cloud: sidecar.CloudReleaseCloudGcp, Os: "debian-13", Sha256: digest("gcp image")}
	measurements := &sidecar.CloudReleaseMeasurements{Format: 2, Version: args.Version, SidecarCommit: commit, Gcp: &sidecar.CloudReleaseGcpMeasurements{
		ImageSha256: gcp.Sha256, PayloadRootSha256: payloadRoot, Certificates: [][]byte{}, Machines: []*sidecar.CloudReleaseGcpMachine{},
	}}
	if images != nil {
		for _, machine := range slices.Sorted(maps.Keys(args.SnpMachines)) {
			aws.SnpMeasurements = append(aws.SnpMeasurements, &sidecar.CloudReleaseSnpMeasurement{
				MachineType: machine, Vcpus: args.SnpMachines[machine], VmmType: "ec2", Measurement: hex.EncodeToString(images.measurement),
				FirmwareSha256: digest("firmware"), Tool: "computetest",
			})
		}
		for _, machine := range slices.Sorted(maps.Keys(args.TdxMachines)) {
			measurements.Gcp.Machines = append(measurements.Gcp.Machines, &sidecar.CloudReleaseGcpMachine{
				MachineType: machine, Vcpus: args.TdxMachines[machine], Cpu: sidecar.ComputePolicyCpuTdx,
				Rtmr0: hex.EncodeToString(args.Tdx.Rtmrs[0][:]), Rtmr1: hex.EncodeToString(images.rtmr1),
				Rtmr2: hex.EncodeToString(images.rtmr2), Rtmr3: hex.EncodeToString(args.Tdx.Rtmrs[3][:]),
			})
		}
	}
	encoded := [2][]byte{}
	for index, listing := range []any{&sidecar.CloudReleaseManifest{
		Format: 1, Version: args.Version, SidecarCommit: commit, Images: []*sidecar.CloudReleaseImage{aws, gcp},
		Template: &sidecar.CloudReleaseTemplate{Name: "ur-cloud-aws-" + args.Version + ".json", Sha256: digest("template")},
	}, measurements} {
		data, err := json.MarshalIndent(listing, "", "  ")
		if err != nil {
			return nil, nil, err
		}
		encoded[index] = append(data, '\n')
	}
	return encoded[0], encoded[1], nil
}

// A stand-in for Google's endorsement PKI: its root's SHA-256, and what signs a golden measurement of one MRTD under it
// (gce-tcb-verifier's VMLaunchEndorsement, whose fields attest_gce.go reads). index is its place among the keys' pairs.
func (self *FakeCloudRelease) googleSigner(name string, index int) (string, func(mrtd []byte) ([]byte, error), error) {
	keys, err := fakeCloudEndorsementKeys()
	if err != nil {
		return "", nil, err
	}
	rootKey, leafKey := keys[2*index], keys[2*index+1]
	certificate := func(role string, isCa bool, key *rsa.PrivateKey, parent *x509.Certificate) (*x509.Certificate, error) {
		return fakeTeeCertificate(&x509.Certificate{
			SerialNumber: fakeTeeSerial(self.tee.seed, name+" "+role), Subject: pkix.Name{CommonName: "computetest " + name + " " + role},
			NotBefore: self.tee.start.Add(-self.tee.settings.CertificateBackdate), NotAfter: self.tee.start.Add(self.tee.settings.CertificateLifetime),
			BasicConstraintsValid: true, IsCA: isCa, KeyUsage: x509.KeyUsageDigitalSignature | x509.KeyUsageCertSign,
		}, parent, &key.PublicKey, rootKey)
	}
	root, err := certificate("root", true, rootKey, nil)
	if err != nil {
		return "", nil, err
	}
	leaf, err := certificate("signer", false, leafKey, root)
	if err != nil {
		return "", nil, err
	}
	field := func(message []byte, number protowire.Number, value []byte) []byte {
		return protowire.AppendBytes(protowire.AppendTag(message, number, protowire.BytesType), value)
	}
	number := func(message []byte, number protowire.Number, value uint64) []byte {
		return protowire.AppendVarint(protowire.AppendTag(message, number, protowire.VarintType), value)
	}
	endorse := func(mrtd []byte) ([]byte, error) {
		// VMGoldenMeasurement: timestamp 1, digest 4, cert 5, ca_bundle 6, tdx 8; its measurements 2: ram_gib 1, mrtd 3
		golden := field(nil, 1, number(nil, 1, uint64(self.tee.start.Add(-time.Hour).Unix())))
		golden = field(golden, 4, fakeBytes(self.tee.seed, "firmware digest", sha512.Size384))
		golden = field(golden, 5, leaf.Raw)
		golden = field(golden, 6, root.Raw)
		golden = field(golden, 8, field(nil, 2, field(number(nil, 1, 8), 3, mrtd)))
		digest := sha256.Sum256(golden)
		signature, err := leafKey.Sign(rand.Reader, digest[:], &rsa.PSSOptions{SaltLength: rsa.PSSSaltLengthEqualsHash, Hash: crypto.SHA256})
		if err != nil {
			return nil, err
		}
		return field(field(nil, 1, golden), 2, signature), nil
	}
	sum := sha256.Sum256(root.Raw)
	return hex.EncodeToString(sum[:]), endorse, nil
}

// From now on the device reads a release or an endorsement with fault, "" for sound ones.
func (self *FakeCloudRelease) SetFault(fault FakeCloudReleaseFault) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.fault = fault
}

// Notes one read, and answers the fault in force.
func (self *FakeCloudRelease) read(what string) FakeCloudReleaseFault {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.reads = append(self.reads, what)
	return self.fault
}

// Every file and endorsement the device asked for, in order.
func (self *FakeCloudRelease) Reads() []string {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	return slices.Clone(self.reads)
}

// The release's page: a redirect to the store, whatever the file.
func (self *FakeCloudRelease) servePage(writer http.ResponseWriter, request *http.Request) {
	http.Redirect(writer, request, "https://"+fakeCloudReleaseStoreHost+request.URL.Path, http.StatusFound)
}

// The object store: each release's files.
func (self *FakeCloudRelease) serveStore(writer http.ResponseWriter, request *http.Request) {
	version, name, _ := strings.Cut(strings.TrimPrefix(request.URL.Path, "/v"), "/")
	fault := self.read(name)
	data := func() []byte {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		release := self.releases[version]
		if files := release[fault]; files != nil {
			return files[name]
		}
		// a fault of the endorsement leaves the release sound
		return release[""][name]
	}()
	if data == nil {
		http.NotFound(writer, request)
		return
	}
	writer.Write(data)
}

// Google's bucket: the endorsement of each release's TDX image's firmware, by its MRTD.
func (self *FakeCloudRelease) serveEndorsement(writer http.ResponseWriter, request *http.Request) {
	fault := self.read("endorsement")
	endorsement := func() []byte {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		for mrtdHex, endorsements := range self.endorsements {
			if !strings.HasSuffix(request.URL.Path, "/tdx/"+mrtdHex+".binarypb") {
				continue
			}
			if endorsement := endorsements[fault]; endorsement != nil {
				return endorsement
			}
			// a fault of the release's files leaves the endorsement sound
			return endorsements[""]
		}
		return nil
	}()
	if fault == FakeCloudReleaseFaultNoEndorsement || endorsement == nil {
		http.NotFound(writer, request)
		return
	}
	writer.Write(endorsement)
}

// The keys the releases are signed with, in place of the built-in ones.
func (self *FakeCloudRelease) Keys() *releasesig.Keys {
	return self.signer.keys()
}

// The SHA-256 of the root Google's endorsements chain to here, which a policy pins as gce-endorsement.
func (self *FakeCloudRelease) GoogleRootSha256() string {
	return self.rootSha256
}

// The settings a device reads these hosts and the TEE's vendors under.
func (self *FakeCloudRelease) AttestSettings() *sidecar.AttestSettings {
	settings := self.tee.AttestSettings()
	settings.CloudReleaseUrl = "https://" + fakeCloudReleaseHost
	settings.GceEndorsementUrl = "https://" + fakeCloudEndorsementHost
	return settings
}

// The device's own source over the fake's egress.
func (self *FakeCloudRelease) Source() (sidecar.CloudEnclaveReleaseSource, error) {
	return sidecar.NewCloudEnclaveReleaseSource(&sidecar.CloudEnclaveReleaseSourceArgs{
		Egress: self.Egress(), RootCAs: self.tee.RootCAs(), Settings: self.AttestSettings(),
	})
}

// The device's own collateral client over the fake's egress, asking no cache.
func (self *FakeCloudRelease) Collateral(clock sidecar.Clock) (*sidecar.AttestCollateralClient, error) {
	return sidecar.NewCloudAttestCollateralClient(&sidecar.AttestCollateralClientArgs{
		Settings: self.AttestSettings(), Egress: self.Egress(), VendorRootCAs: self.tee.RootCAs(), Clock: clock,
	})
}

// The device's egress to the fake's hosts.
func (self *FakeCloudRelease) Egress() sidecar.ServiceEgressDialer {
	return &fakeCloudReleaseEgress{server: self.tee.server}
}

type fakeCloudReleaseEgress struct {
	server *fakeHttpsServer
}

// See sidecar.ServiceEgressDialer.
func (self *fakeCloudReleaseEgress) Session(ctx context.Context, args *sidecar.ServiceEgressDialArgs) (sidecar.ServiceEgressDialSession, error) {
	if args == nil || args.Egress != sidecar.AclComputeEgressAuto {
		return nil, fmt.Errorf("%w: a cloud enclave's release leaves by the auto egress", ErrFakeTeeInvalid)
	}
	return self, ctx.Err()
}

// See sidecar.ServiceEgressDialSession.
func (self *fakeCloudReleaseEgress) Exit() (sidecar.Id, string) {
	return sidecar.Id{}, ""
}

// A served host, at its one address of the documentation block.
func (self *fakeCloudReleaseEgress) Resolve(ctx context.Context, host string) ([]netip.Addr, error) {
	if self.server.handler(host) == nil {
		return nil, fmt.Errorf("%w: %q", ErrFakeHostUnserved, host)
	}
	return []netip.Addr{fakeOauthEgressAddr(host)}, ctx.Err()
}

// See sidecar.ServiceEgressDialSession.
func (self *fakeCloudReleaseEgress) DialPinned(ctx context.Context, host string, port uint16, addrs []netip.Addr) (net.Conn, error) {
	if !slices.Contains(addrs, fakeOauthEgressAddr(host)) {
		return nil, fmt.Errorf("%w: %s at none of %v", sidecar.ErrServiceEgressAddressRefused, host, addrs)
	}
	return self.server.dialContext(ctx, "tcp", net.JoinHostPort(host, strconv.Itoa(int(port))))
}

// See sidecar.ServiceEgressDialSession.
func (self *fakeCloudReleaseEgress) Close() error {
	return nil
}
