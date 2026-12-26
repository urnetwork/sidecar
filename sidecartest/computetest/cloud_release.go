//go:build !js

// FakeCloudRelease, what a device holds a cloud enclave's evidence to beside the policy (sidecar's cloud_release.go and
// cloud_enclave_release.go; DESIGN-COMPUTE §11.3, §11.5, D-ENC-20, D-ENC-22, FS-145), served by a FakeTeeEvidence's
// HTTPS server, on hosts of their own:
//
//	release      SHA256SUMS, both signature files and ur-cloud-images.json of one release, signed by two test keys (Keys),
//	             its manifest listing the TEE's images: the SEV-SNP measurement for every machine type of AWS that is
//	             named, and RTMR1 and RTMR2 for Google's TDX. The release's page answers each file with a redirect to an
//	             object store's host, as the real one does
//	endorsement  Google's launch endorsement of the TDX image's MRTD, signed under a test root (GoogleRootSha256), which a
//	             test's policy pins
//	path         Egress, the device's own: every lookup and dial reaches the fake's hosts alone, and a device's own
//	             source and collateral client run over it (Source, Collateral)
//
// A fault (SetFault) changes one thing the device reads from then on. No key here is a release's or Google's.
//
// Safe for concurrent use: everything but the fault is fixed once made.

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
	fakeCloudEndorsementHost   = "endorsements.tee.example"
	fakeCloudReleaseSums       = "SHA256SUMS"
	fakeCloudReleaseManifest   = "ur-cloud-images.json"
	fakeCloudEndorsementRsaBit = 2048
)

// One thing wrong with what the device reads.
type FakeCloudReleaseFault string

// The faults: each alone must refuse an enclave.
const (
	// The release has no such file.
	FakeCloudReleaseFaultNoSums       FakeCloudReleaseFault = "no_sums"
	FakeCloudReleaseFaultNoSignature  FakeCloudReleaseFault = "no_signature"
	FakeCloudReleaseFaultNoSignatures FakeCloudReleaseFault = "no_signatures"
	FakeCloudReleaseFaultNoManifest   FakeCloudReleaseFault = "no_manifest"
	// SHA256SUMS.sigs without the ML-DSA-87 signature.
	FakeCloudReleaseFaultOneKey FakeCloudReleaseFault = "one_key"
	// Every signature by other keys than the device's.
	FakeCloudReleaseFaultOtherKeys FakeCloudReleaseFault = "other_keys"
	// A manifest whose hash the signed sums do not list.
	FakeCloudReleaseFaultManifestChanged FakeCloudReleaseFault = "manifest_changed"
	// A signed manifest that lists nothing for enclaves, or other images' measurements.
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
	FakeCloudReleaseFaultOneKey, FakeCloudReleaseFaultOtherKeys, FakeCloudReleaseFaultManifestChanged,
	FakeCloudReleaseFaultUnlisted, FakeCloudReleaseFaultOtherImages,
}

// The faults of Google's endorsement, which only a VM's evidence names.
var FakeCloudReleaseEndorsementFaults = []FakeCloudReleaseFault{
	FakeCloudReleaseFaultNoEndorsement, FakeCloudReleaseFaultForgedEndorsement, FakeCloudReleaseFaultOtherFirmware,
}

// What NewFakeCloudRelease makes a release of.
type FakeCloudReleaseArgs struct {
	// The release's version, which is the images' too: a version as releases have one. Required.
	Version string
	// The TDX image of Google's VMs. Required.
	Tdx *FakeTdxMeasurements
	// The SEV-SNP image of AWS's VMs, and the vCPU count of each machine type the release lists it for.
	Snp         [48]byte
	SnpMachines map[string]uint32
}

// See the file header.
type FakeCloudRelease struct {
	tee        *FakeTeeEvidence
	version    string
	keys       *releasesig.Keys
	rootSha256 string
	// each file by its fault, "" the sound one; nil for one the release does not have
	files        map[FakeCloudReleaseFault]map[string][]byte
	endorsements map[FakeCloudReleaseFault][]byte
	mrtdHex      string

	stateLock sync.Mutex
	fault     FakeCloudReleaseFault
	reads     []string
}

// One pair of release keys.
type fakeCloudReleaseSigner struct {
	ed25519Key ed25519.PrivateKey
	mldsaKey   *mldsa.PrivateKey
}

func newFakeCloudReleaseSigner(seed string) (*fakeCloudReleaseSigner, error) {
	mldsaKey, err := mldsa.GenerateKey(mldsa.MLDSA87())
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

// A release of args, served by tee's server from now on.
func NewFakeCloudRelease(tee *FakeTeeEvidence, args *FakeCloudReleaseArgs) (*FakeCloudRelease, error) {
	if tee == nil || args == nil || args.Version == "" || args.Tdx == nil {
		return nil, fmt.Errorf("%w: a release needs a TEE, a version and a TDX image", ErrFakeTeeInvalid)
	}
	signer, err := newFakeCloudReleaseSigner(tee.seed)
	if err != nil {
		return nil, err
	}
	others, err := newFakeCloudReleaseSigner(tee.seed + " others")
	if err != nil {
		return nil, err
	}
	self := &FakeCloudRelease{
		tee: tee, version: args.Version, keys: signer.keys(), files: map[FakeCloudReleaseFault]map[string][]byte{},
		endorsements: map[FakeCloudReleaseFault][]byte{}, mrtdHex: hex.EncodeToString(args.Tdx.Mrtd[:]),
	}
	files := func(signer *fakeCloudReleaseSigner, manifest *sidecar.CloudReleaseManifest, oneKey bool) (map[string][]byte, error) {
		encoded, err := json.MarshalIndent(manifest, "", "  ")
		if err != nil {
			return nil, err
		}
		encoded = append(encoded, '\n')
		sums := fmt.Appendf(nil, "%x  ur-%s-linux-amd64.tar.gz\n%x  %s\n", sha256.Sum256([]byte("archive")), args.Version, sha256.Sum256(encoded), fakeCloudReleaseManifest)
		signature, signatures, err := signer.sign(sums, oneKey)
		if err != nil {
			return nil, err
		}
		return map[string][]byte{
			fakeCloudReleaseSums: sums, releasesig.SigName: signature, releasesig.SigsName: signatures, fakeCloudReleaseManifest: encoded,
		}, nil
	}
	sound := self.manifest(args, args.Tdx.Rtmrs[1][:], args.Tdx.Rtmrs[2][:], args.Snp[:])
	for _, made := range []struct {
		fault    FakeCloudReleaseFault
		signer   *fakeCloudReleaseSigner
		manifest *sidecar.CloudReleaseManifest
		oneKey   bool
	}{
		{signer: signer, manifest: sound},
		{fault: FakeCloudReleaseFaultOneKey, signer: signer, manifest: sound, oneKey: true},
		{fault: FakeCloudReleaseFaultOtherKeys, signer: others, manifest: sound},
		{fault: FakeCloudReleaseFaultUnlisted, signer: signer, manifest: self.manifest(args, nil, nil, nil)},
		{fault: FakeCloudReleaseFaultOtherImages, signer: signer, manifest: self.manifest(args,
			fakeBytes(tee.seed, "another image rtmr1", 48), fakeBytes(tee.seed, "another image rtmr2", 48), fakeBytes(tee.seed, "another image measurement", 48))},
	} {
		if self.files[made.fault], err = files(made.signer, made.manifest, made.oneKey); err != nil {
			return nil, err
		}
	}
	without := func(name string) map[string][]byte {
		kept := map[string][]byte{}
		for file, data := range self.files[""] {
			if file != name {
				kept[file] = data
			}
		}
		return kept
	}
	self.files[FakeCloudReleaseFaultNoSums] = without(fakeCloudReleaseSums)
	self.files[FakeCloudReleaseFaultNoSignature] = without(releasesig.SigName)
	self.files[FakeCloudReleaseFaultNoSignatures] = without(releasesig.SigsName)
	self.files[FakeCloudReleaseFaultNoManifest] = without(fakeCloudReleaseManifest)
	changed := without(fakeCloudReleaseManifest)
	changed[fakeCloudReleaseManifest] = append(slices.Clone(self.files[""][fakeCloudReleaseManifest]), '\n')
	self.files[FakeCloudReleaseFaultManifestChanged] = changed

	rootSha256, endorse, err := self.googleSigner("google", 0)
	if err != nil {
		return nil, err
	}
	self.rootSha256 = rootSha256
	_, forge, err := self.googleSigner("not google", 1)
	if err != nil {
		return nil, err
	}
	for fault, made := range map[FakeCloudReleaseFault]struct {
		endorse func(mrtd []byte) ([]byte, error)
		mrtd    []byte
	}{
		"":                                     {endorse: endorse, mrtd: args.Tdx.Mrtd[:]},
		FakeCloudReleaseFaultForgedEndorsement: {endorse: forge, mrtd: args.Tdx.Mrtd[:]},
		FakeCloudReleaseFaultOtherFirmware:     {endorse: endorse, mrtd: fakeBytes(tee.seed, "another firmware mrtd", 48)},
	} {
		if self.endorsements[fault], err = made.endorse(made.mrtd); err != nil {
			return nil, err
		}
	}
	tee.server.handle(fakeCloudReleaseHost, http.HandlerFunc(self.servePage))
	tee.server.handle(fakeCloudReleaseStoreHost, http.HandlerFunc(self.serveStore))
	tee.server.handle(fakeCloudEndorsementHost, http.HandlerFunc(self.serveEndorsement))
	return self, nil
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

// The release's manifest with these measurements, none where they are nil.
func (self *FakeCloudRelease) manifest(args *FakeCloudReleaseArgs, rtmr1 []byte, rtmr2 []byte, measurement []byte) *sidecar.CloudReleaseManifest {
	digest := func(label string) string {
		return hex.EncodeToString(fakeBytes(self.tee.seed, "cloud release "+label, sha256.Size))
	}
	aws := &sidecar.CloudReleaseImage{Role: "enclave", Cloud: sidecar.CloudReleaseCloudAws, Os: "ubuntu-24.04", Sha256: digest("aws image")}
	gcp := &sidecar.CloudReleaseImage{Role: "enclave", Cloud: sidecar.CloudReleaseCloudGcp, Os: "debian-13", Sha256: digest("gcp image")}
	if measurement != nil {
		machines := []string{}
		for machine := range args.SnpMachines {
			machines = append(machines, machine)
		}
		slices.Sort(machines)
		for _, machine := range machines {
			aws.SnpMeasurements = append(aws.SnpMeasurements, &sidecar.CloudReleaseSnpMeasurement{
				MachineType: machine, Vcpus: args.SnpMachines[machine], VmmType: "ec2", Measurement: hex.EncodeToString(measurement),
				FirmwareSha256: digest("firmware"), Tool: "computetest",
			})
		}
	}
	if rtmr1 != nil {
		gcp.TdxRegisters = &sidecar.CloudReleaseTdxRegisters{Rtmr1: hex.EncodeToString(rtmr1), Rtmr2: hex.EncodeToString(rtmr2)}
	}
	return &sidecar.CloudReleaseManifest{
		Format: 1, Version: args.Version, SidecarCommit: strings.Repeat("c", 40), Images: []*sidecar.CloudReleaseImage{aws, gcp},
		Template: &sidecar.CloudReleaseTemplate{Name: "ur-cloud-aws-" + args.Version + ".json", Sha256: digest("template")},
	}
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

// The object store: the release's files.
func (self *FakeCloudRelease) serveStore(writer http.ResponseWriter, request *http.Request) {
	name, found := strings.CutPrefix(request.URL.Path, "/v"+self.version+"/")
	files := self.files[self.read(name)]
	if files == nil {
		// a fault of the endorsement leaves the release sound
		files = self.files[""]
	}
	data := files[name]
	if !found || data == nil {
		http.NotFound(writer, request)
		return
	}
	writer.Write(data)
}

// Google's bucket: the endorsement of the TDX image's firmware, by its MRTD.
func (self *FakeCloudRelease) serveEndorsement(writer http.ResponseWriter, request *http.Request) {
	fault := self.read("endorsement")
	endorsement := self.endorsements[fault]
	if endorsement == nil {
		// a fault of the release's files leaves the endorsement sound
		endorsement = self.endorsements[""]
	}
	if fault == FakeCloudReleaseFaultNoEndorsement || !strings.HasSuffix(request.URL.Path, "/tdx/"+self.mrtdHex+".binarypb") {
		http.NotFound(writer, request)
		return
	}
	writer.Write(endorsement)
}

// The keys the release is signed with, in place of the built-in ones.
func (self *FakeCloudRelease) Keys() *releasesig.Keys {
	return self.keys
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
