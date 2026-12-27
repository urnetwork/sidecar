//go:build !ios_extension && !sidecar_http && (!js || sidecar_page)

// What a cloud enclave's evidence is held to beside the policy, as the device reads it (DESIGN-COMPUTE §4.3.1, §5.3,
// §11.3, §11.5, §11.7's steps 5 and 6 in the person's own cloud, D-ENC-20, D-ENC-22, FS-145; QD-1536, QD-1538, QD-1667,
// QD-2043; STORAGE-814's T70 and T71): the signed files of the release the image is from, and Google's endorsement of the
// firmware under it. cloud_release.go checks them; this file reads them, asks, before any VM is made, whether they can
// admit one, and hands ENC-M14-07's verifier the check beside an answer, so the attestation front door runs
// VerifyCloudEnclaveEvidence in the CPU verifiers' place.
//
//	release      SHA256SUMS, SHA256SUMS.sig, SHA256SUMS.sigs, ur-cloud-images.json and, where the sums list it,
//	             enclave-measurements.json of ur's release whose version is B's image version (§11.5), from the page ur
//	             update reads its releases at (CloudReleaseUrl), a redirect followed over https alone; read once for one
//	             verification
//	collateral   Intel's, AMD's and Google's launch endorsement, by the measurement the evidence names, through a client
//	             with no cache (NewCloudAttestCollateralClient)
//	keys         releasesig.ReleaseKeys, built into every app of ours; nothing on the wire names a key
//	path         the device's own egress alone, as its collateral: the broker's cache would learn that the enclave exists
//	             (QD-1536)
//	offer        releaseMissing (cloud_enclave_offer.go), before anything is offered: what of all this is missing
//	before       CheckRelease, before an incarnation's VM is made or started: the release verifies and it and the policy
//	             hold one measurement for this cloud and machine type, so nothing is made that its evidence could not admit
//	custodian    Google Cloud or AWS in the person's own project or account, in the region that their account shows:
//	             §4.3.1's own-cloud row, and only for evidence that passed everything here, the release included, which at
//	             AWS is a report that a key signed that AMD gives to an enrolled cloud alone (VLEK). It is what §11.3 lets an
//	             EPYC 7003 (Milan) machine hold an enclave by, which §5.3 refuses on an anonymous holder. It names no other
//	             custodian: the custody verifier of the other rows is held (§19's version 1 scope)
//
// Neither publisher is trusted with anything: every file is signed, or its hash is in a signed one, and a missing or
// changed file refuses. The verified files are kept for the evidence of the VM they were read for. A device that reads no
// release refuses every incarnation; one whose files did not read says nothing of the VM, which stands unadmitted. A
// refusal of the release is the front door's check "release", never "format", so the verifier does not go on to another
// CPU type for it.

package sidecar

import (
	"bufio"
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"slices"
	"strconv"
	"time"

	"github.com/urnetwork/connect"
	"github.com/urnetwork/connect/releasesig"

	"github.com/urnetwork/sidecar/protocol"
)

// The sums' file name in a release: an identifier, build/all's.
const cloudReleaseSumsName = "SHA256SUMS"

// A release version as releasesig reads one, and nothing a url could take for more.
var cloudReleaseVersionPattern = &lazyRegexp{expression: `^[0-9]{4}\.[0-9]{1,2}\.[0-9]{1,2}([-+][0-9]{1,20})?$`}

// The release's files did not read: no word on the evidence, which is checked again.
var errCloudReleaseUnread = errors.New("the release's files did not read")

// The place a cloud's region is in, as the custodian's own documents give it.
type CloudRegionPlace struct {
	// ISO 3166-1's two letters.
	Country string
	// Whether it is in the EEA.
	Eea bool
}

// Where the device reads a release's signed files for its cloud images. The files are untrusted: VerifyCloudRelease
// checks them. Safe for concurrent use.
type CloudEnclaveReleaseSource interface {
	// The signed files of ur's release version, unverified.
	ReleaseFiles(ctx context.Context, version string) (*CloudReleaseFiles, error)
}

// What NewCloudEnclaveReleaseSource builds on.
type CloudEnclaveReleaseSourceArgs struct {
	// The device's auto egress. Required.
	Egress ServiceEgressDialer
	// The roots a publisher's certificate must chain to. Nil: the system's.
	RootCAs *x509.CertPool
	// Nil: DefaultAttestSettings.
	Settings *AttestSettings
}

// The source over a device's own egress.
type cloudEnclaveEgressSource struct {
	egress   ServiceEgressDialer
	rootCAs  *x509.CertPool
	settings *AttestSettings
}

// The device's source: its own egress to the release's page.
func NewCloudEnclaveReleaseSource(args *CloudEnclaveReleaseSourceArgs) (CloudEnclaveReleaseSource, error) {
	if args == nil || args.Egress == nil {
		return nil, cloudReleaseRefusal(errCloudReleaseSignature, "a cloud enclave's release is read through the device's own egress")
	}
	settings := args.Settings
	if settings == nil {
		settings = DefaultAttestSettings()
	}
	return &cloudEnclaveEgressSource{egress: args.Egress, rootCAs: args.RootCAs, settings: settings}, nil
}

// See CloudEnclaveReleaseSource.
func (self *cloudEnclaveEgressSource) ReleaseFiles(ctx context.Context, version string) (*CloudReleaseFiles, error) {
	if !cloudReleaseVersionPattern.MatchString(version) {
		return nil, errors.New("the image names no release version")
	}
	files := &CloudReleaseFiles{}
	err := self.session(ctx, func(ctx context.Context, session ServiceEgressDialSession) error {
		for _, file := range []struct {
			name  string
			limit int
			into  *[]byte
		}{
			{name: cloudReleaseSumsName, limit: self.settings.CloudReleaseSumsMaxByteCount, into: &files.Sums},
			{name: releasesig.SigName, limit: self.settings.CloudReleaseSignatureMaxByteCount, into: &files.Signature},
			{name: releasesig.SigsName, limit: self.settings.CloudReleaseSignatureMaxByteCount, into: &files.Signatures},
			{name: cloudReleaseManifestName, limit: self.settings.CloudReleaseManifestMaxByteCount, into: &files.Manifest},
		} {
			data, err := self.read(ctx, session, self.settings.CloudReleaseUrl+"/v"+url.PathEscape(version)+"/"+file.name, file.limit)
			if err != nil {
				return fmt.Errorf("the release's %s: %w", file.name, err)
			}
			*file.into = data
		}
		if !cloudReleaseSumsLists(files.Sums, cloudReleaseMeasurementsName) {
			return nil
		}
		data, err := self.read(ctx, session, self.settings.CloudReleaseUrl+"/v"+url.PathEscape(version)+"/"+cloudReleaseMeasurementsName, self.settings.CloudReleaseMeasurementsMaxByteCount)
		if err != nil {
			return fmt.Errorf("the release's %s: %w", cloudReleaseMeasurementsName, err)
		}
		files.Measurements = data
		return nil
	})
	if err != nil {
		return nil, err
	}
	return files, nil
}

// Whether sums, unverified, have a row for artifact.
func cloudReleaseSumsLists(sums []byte, artifact string) bool {
	for line := range bytes.Lines(sums) {
		if _, name, found := bytes.Cut(bytes.TrimSuffix(line, []byte("\n")), []byte("  ")); found && string(name) == artifact {
			return true
		}
	}
	return false
}

// Runs function with one window of the egress, within CloudReleaseFetchTimeout.
func (self *cloudEnclaveEgressSource) session(ctx context.Context, function func(ctx context.Context, session ServiceEgressDialSession) error) error {
	if 0 < self.settings.CloudReleaseFetchTimeout {
		bounded, cancel := context.WithTimeout(ctx, self.settings.CloudReleaseFetchTimeout)
		defer cancel()
		ctx = bounded
	}
	session, err := self.egress.Session(ctx, &ServiceEgressDialArgs{Egress: AclComputeEgressAuto})
	if err != nil {
		return err
	}
	defer session.Close()
	return function(ctx, session)
}

// target's bytes, at most limit, at most CloudReleaseRedirectMaxCount redirects followed: a release's page answers with
// its object store's address.
func (self *cloudEnclaveEgressSource) read(ctx context.Context, session ServiceEgressDialSession, target string, limit int) ([]byte, error) {
	for range self.settings.CloudReleaseRedirectMaxCount + 1 {
		data, next, err := self.get(ctx, session, target, limit)
		if err != nil {
			return nil, err
		}
		if next == "" {
			return data, nil
		}
		target = next
	}
	return nil, errors.New("redirected too often")
}

// One GET over its own TLS connection: the body of a 200, or the address a redirect names. An error never repeats an
// address, which a publisher chose.
func (self *cloudEnclaveEgressSource) get(ctx context.Context, session ServiceEgressDialSession, target string, limit int) ([]byte, string, error) {
	parsed, err := url.Parse(target)
	if err != nil || parsed.Scheme != "https" || parsed.Hostname() == "" || parsed.User != nil {
		return nil, "", errors.New("not an https address")
	}
	host, port := parsed.Hostname(), uint16(443)
	if portText := parsed.Port(); portText != "" {
		number, err := strconv.ParseUint(portText, 10, 16)
		if err != nil || number == 0 {
			return nil, "", errors.New("the address names no port")
		}
		port = uint16(number)
	}
	request, err := http.NewRequestWithContext(ctx, http.MethodGet, target, nil)
	if err != nil {
		return nil, "", errors.New("not an https address")
	}
	request.Header.Set("Accept", "*/*")
	request.Close = true
	addrs, err := session.Resolve(ctx, host)
	if err != nil {
		return nil, "", err
	}
	raw, err := session.DialPinned(ctx, host, port, addrs)
	if err != nil {
		return nil, "", err
	}
	defer raw.Close()
	stop := context.AfterFunc(ctx, func() { raw.Close() })
	defer stop()
	conn := tls.Client(raw, &tls.Config{ServerName: host, RootCAs: self.rootCAs, MinVersion: tls.VersionTLS12, NextProtos: []string{"http/1.1"}})
	if err := conn.HandshakeContext(ctx); err != nil {
		return nil, "", fmt.Errorf("the publisher's TLS did not verify: %w", err)
	}
	if err := request.Write(conn); err != nil {
		return nil, "", err
	}
	response, err := http.ReadResponse(bufio.NewReader(conn), request)
	if err != nil {
		return nil, "", err
	}
	defer response.Body.Close()
	switch response.StatusCode {
	case http.StatusOK:
	case http.StatusMovedPermanently, http.StatusFound, http.StatusSeeOther, http.StatusTemporaryRedirect, http.StatusPermanentRedirect:
		next, err := response.Location()
		if err != nil {
			return nil, "", errors.New("a redirect that names no address")
		}
		return nil, next.String(), nil
	default:
		return nil, "", fmt.Errorf("status %d", response.StatusCode)
	}
	data, err := io.ReadAll(io.LimitReader(response.Body, int64(limit)+1))
	if err != nil {
		return nil, "", err
	}
	if len(data) == 0 || limit < len(data) {
		return nil, "", fmt.Errorf("empty or past %d bytes", limit)
	}
	return data, "", nil
}

// What this provider lacks to hold the evidence of an enclave on cloud to its release, "" for nothing: a reader of the
// release, both kinds of release key, and collateral past the broker. Asks nothing of the network and says nothing of any
// release: CheckRelease does, for one image. With an answer every incarnation on cloud is refused.
func (self *CloudEnclaveProvider) releaseCheckMissing(cloud string) string {
	keys := self.releaseKeys()
	switch {
	case !EnclaveCloudKnown(cloud):
		return "nothing here checks an enclave there"
	case self.args.Release == nil:
		return "nothing here reads the enclave image's signed release"
	case len(keys.Ed25519) == 0 || len(keys.MlDsa87) == 0:
		return "nothing here holds both kinds of release key"
	case self.args.Collateral == nil || !self.args.Collateral.cloudEgressOnly():
		return "nothing here reads the chip makers' certificates by itself"
	}
	return ""
}

// The verified manifest kept of version, nil where another or none is.
func (self *CloudEnclaveProvider) keptManifest(version string) *CloudReleaseManifest {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	if self.keptReleaseVersion != version {
		return nil
	}
	return self.keptReleaseManifest
}

// Reads the release of version in the background, unless one is being read or was tried within FetchMinInterval. It ends
// with the Sidecar, and by its source's own timeout.
func (self *CloudEnclaveProvider) beginReadRelease(version string) {
	now, settings := self.clock.Now(), self.attestSettings()
	begins := func() bool {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		if self.readsRelease || (!self.readReleaseAt.IsZero() && now.Sub(self.readReleaseAt) < settings.FetchMinInterval) {
			return false
		}
		self.readsRelease, self.readReleaseAt = true, now
		return true
	}()
	if !begins {
		return
	}
	ctx := self.args.Sidecar.ctx
	if ctx == nil {
		ctx = context.Background()
	}
	go connect.HandleError(func() {
		defer func() {
			self.stateLock.Lock()
			defer self.stateLock.Unlock()
			self.readsRelease = false
		}()
		// a release that doesn't read or verify leaves nothing kept, and the next ask past the interval tries again
		_, _ = self.readRelease(ctx, version)
	})
}

// The release of version, verified under both keys and kept for the evidence of the VM made for it.
func (self *CloudEnclaveProvider) readRelease(ctx context.Context, version string) (*CloudReleaseManifest, error) {
	files, err := self.releaseFiles(ctx, version)
	if err != nil {
		return nil, err
	}
	manifest, err := VerifyCloudRelease(files, self.releaseKeys(), version, self.settings.Attest)
	if err != nil {
		return nil, err
	}
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.keptReleaseVersion, self.keptRelease, self.keptReleaseManifest = version, files, manifest
	return manifest, nil
}

// The provider's attestation settings, the defaults where it was given none.
func (self *CloudEnclaveProvider) attestSettings() *AttestSettings {
	if self.settings.Attest != nil {
		return self.settings.Attest
	}
	return DefaultAttestSettings()
}

// The keys a release is checked under.
func (self *CloudEnclaveProvider) releaseKeys() *releasesig.Keys {
	if self.args.ReleaseKeys != nil {
		return self.args.ReleaseKeys
	}
	return &releasesig.ReleaseKeys
}

// The signed files of version: the verified ones kept from its last read, else read again. Whoever uses them
// verifies them.
func (self *CloudEnclaveProvider) releaseFiles(ctx context.Context, version string) (*CloudReleaseFiles, error) {
	kept := func() *CloudReleaseFiles {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		if self.keptReleaseVersion != version {
			return nil
		}
		return self.keptRelease
	}()
	if kept != nil {
		return kept, nil
	}
	if self.args.Release == nil {
		return nil, cloudReleaseRefusal(errCloudReleaseSignature, "nothing reads a release on this device")
	}
	return self.args.Release.ReleaseFiles(ctx, version)
}

// The incarnation CheckRelease is asked about: B as made for it, and the VM the stack is to have.
type CloudEnclaveReleaseArgs struct {
	Bootstrap   []byte
	MachineType string
}

// Nil only where evidence of the incarnation could be admitted as far as its release goes, asked before its VM is made:
// the release B's image version names verifies under both keys, and it and a current profile of the policy hold the same
// measurement for the cloud and machine type. The evidence is held to all of it again.
func (self *CloudEnclaveProvider) CheckRelease(ctx context.Context, args *CloudEnclaveReleaseArgs) error {
	if args == nil {
		return fmt.Errorf("%w: no incarnation", ErrCloudEnclaveInvalid)
	}
	bootstrap, err := ParseEnclaveBootstrap(args.Bootstrap, self.settings.Formats)
	if err != nil {
		return fmt.Errorf("%w: %w", ErrCloudEnclaveInvalid, err)
	}
	cloud, version := bootstrap.GetCloud(), bootstrap.GetImageVersion()
	if missing := self.releaseCheckMissing(cloud); missing != "" {
		return cloudReleaseRefusal(errCloudReleaseSignature, "the cloud %q: %s", cloud, missing)
	}
	policy, err := self.args.Policy()
	if err != nil {
		return err
	}
	rules, err := NewEnclaveProviderRules(policy, cloud, self.clock.Now())
	if err != nil {
		return err
	}
	image, err := rules.Image(version)
	if err != nil {
		return err
	}
	manifest, err := self.readRelease(ctx, version)
	if err != nil {
		return err
	}
	return cloudReleaseAndPolicyHold(manifest, rules, image, args.MachineType)
}

// Nil only where one of image's profiles, each current, pins what manifest lists for its cloud and machine type, at the
// vCPU count the release measured there, and on Google Cloud the policy pins the root of the
// endorsement too, and on SEV-SNP that of the vTPM's key.
func cloudReleaseAndPolicyHold(manifest *CloudReleaseManifest, rules *EnclaveProviderRules, image *EnclaveImage, machineType string) error {
	cloud := rules.ProviderId
	refused := cloudReleaseRefusal(errCloudReleaseUnlisted, "release %s and the policy hold no measurement in common for %s on %s", manifest.Version, machineType, cloud)
	vcpus := manifest.vcpus(cloud, machineType)
	if vcpus == 0 {
		return cloudReleaseRefusal(errCloudReleaseUnlisted, "release %s lists no measurement for %s", manifest.Version, machineType)
	}
	for _, profile := range rules.Entry.Profiles {
		if profile == nil || !slices.Contains(image.ProfileIds, profile.Id) {
			continue
		}
		switch cloud {
		case CloudReleaseCloudAws:
			if profile.Cpu == ComputePolicyCpuSnp && manifest.AwsSnpMeasurement(machineType).Measurement == profile.Measurement {
				return nil
			}
		case CloudReleaseCloudGcp:
			if err := cloudReleaseHoldsGoogle(manifest, profile, profile.Cpu, machineType, vcpus); err != nil {
				refused = err
			} else if rules.Entry.Root(ComputePolicyRootGceEndorsement) != nil &&
				(profile.Cpu != ComputePolicyCpuSnp || rules.Entry.Root(ComputePolicyRootGceVtpmAk) != nil) {
				return nil
			}
		}
	}
	return refused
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

	// the files once read, or why not
	read    bool
	files   *CloudReleaseFiles
	readErr error
	// what passed, nil until something did
	verified *CloudEnclaveEvidenceVerified
}

// The release check of args' incarnation (EnclaveVerifyArgs.cloud), never nil: what this device lacks for it refuses the
// evidence there.
func (self *CloudEnclaveProvider) releaseOf(args *CloudEnclaveVerifyArgs, bootstrap *protocol.EnclaveBootstrap, answer *protocol.EnclaveEvidenceAnswer) attestCloudVerifier {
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
	if missing := self.provider.releaseCheckMissing(self.cloud); missing != "" {
		return nil, attestTeeRefusal(cpu, AttestCheckRelease, "%w", cloudReleaseRefusal(errCloudReleaseSignature, "the cloud %q: %s", self.cloud, missing))
	}
	if !self.read {
		self.read = true
		self.files, self.readErr = self.provider.releaseFiles(ctx, self.version)
	}
	if self.readErr != nil {
		return nil, attestTeeRefusal(cpu, AttestCheckRelease, "%w: release %s: %w", errCloudReleaseUnread, self.version, self.readErr)
	}
	evidence.Cloud, evidence.Cpu, evidence.MachineType = self.cloud, cpu, self.machineType
	evidence.ReleaseVersion, evidence.Release, evidence.ReleaseKeys = self.version, self.files, self.provider.releaseKeys()
	evidence.Collateral, evidence.GoogleRoots = self.provider.args.Collateral, self.provider.args.GoogleRoots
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
	if self.verified == nil || self.verified.Cloud != self.cloud {
		return nil
	}
	places := map[string]map[string]CloudRegionPlace{
		EnclaveProviderGcp: self.provider.settings.GcpRegionPlaces, EnclaveProviderAws: self.provider.settings.AwsRegionPlaces,
	}
	place, ok := places[self.cloud][self.region]
	if !ok {
		return nil
	}
	return &inferTeeCustody{
		name: cloudPersonName(self.cloud), place: self.region, country: place.Country, eea: place.Eea,
		chipKind: pass.ChipKind, chipId: pass.ChipId, policy: policy, expires: time.UnixMilli(self.verified.Profile.ExpiresMs),
	}
}
