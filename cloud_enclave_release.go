//go:build !ios_extension && !sidecar_http && (!js || sidecar_page)

// What a cloud enclave's evidence is held to beside the policy, as the device reads it (DESIGN-COMPUTE §11.3, §11.5,
// §11.7's step 6 in the person's own cloud, D-ENC-20, D-ENC-22, FS-145; STORAGE-814's T70 and T71): the signed files of
// the release the image is from, and Google's endorsement of the firmware under it. cloud_release.go checks them; this
// file reads them and asks, before any VM is made, whether they can admit one.
//
//	release      SHA256SUMS, SHA256SUMS.sig, SHA256SUMS.sigs and ur-cloud-images.json of ur's release whose version is B's
//	             image version (§11.5), from the page ur update reads its releases at (CloudReleaseUrl), a redirect
//	             followed over https alone
//	endorsement  Google's launch endorsement, by the measurement the evidence names (AttestGceEndorsementUrl)
//	keys         releasesig.ReleaseKeys, built into every app of ours; nothing on the wire names a key
//	path         the device's own egress alone, as its collateral (NewCloudAttestCollateralClient): the broker's cache
//	             would learn that the enclave exists (QD-1536)
//	offer        releaseMissing (cloud_enclave_offer.go), before anything is offered: what of all this is missing
//	before       CheckRelease, at the invite step: the release verifies and it and the policy hold one measurement for
//	             this cloud and machine type, so no VM is made that its evidence could not admit
//
// Neither publisher is trusted with anything: every file is signed, or its hash is in a signed one, and a missing or
// changed file refuses. The verified files are kept for the evidence of the VM they were read for.

package sidecar

import (
	"bufio"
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

	"github.com/urnetwork/connect"
	"github.com/urnetwork/connect/releasesig"

	"github.com/urnetwork/sidecar/protocol"
)

// The sums' file name in a release: an identifier, build/all's.
const cloudReleaseSumsName = "SHA256SUMS"

// A release version as releasesig reads one, and nothing a url could take for more.
var cloudReleaseVersionPattern = &lazyRegexp{expression: `^[0-9]{4}\.[0-9]{1,2}\.[0-9]{1,2}([-+][0-9]{1,20})?$`}

// Where the device reads what a cloud enclave's evidence is held to. Safe for concurrent use.
type CloudEnclaveReleaseSource interface {
	// The signed files of ur's release version, unverified.
	ReleaseFiles(ctx context.Context, version string) (*CloudReleaseFiles, error)
	// Google's launch endorsement of the firmware whose MRTD (tdx) or launch measurement (snp) is measurement,
	// unverified.
	GoogleEndorsement(ctx context.Context, cpu string, measurement []byte) ([]byte, error)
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

// The device's source: its own egress to the release's page and to Google's endorsements.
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
		return nil
	})
	if err != nil {
		return nil, err
	}
	return files, nil
}

// See CloudEnclaveReleaseSource.
func (self *cloudEnclaveEgressSource) GoogleEndorsement(ctx context.Context, cpu string, measurement []byte) ([]byte, error) {
	target, err := AttestGceEndorsementUrl(cpu, measurement, self.settings)
	if err != nil {
		return nil, err
	}
	var endorsement []byte
	err = self.session(ctx, func(ctx context.Context, session ServiceEgressDialSession) error {
		endorsement, err = self.read(ctx, session, target, self.settings.GceEndorsementMaxByteCount)
		return err
	})
	if err != nil {
		return nil, err
	}
	return endorsement, nil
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
	Vcpus       uint32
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
	return cloudReleaseAndPolicyHold(manifest, rules, image, args.MachineType, args.Vcpus)
}

// Nil only where one of image's profiles, each current, pins what manifest lists for its cloud, machine type and vCPU count, and on
// Google Cloud the policy pins the root of the endorsement too.
func cloudReleaseAndPolicyHold(manifest *CloudReleaseManifest, rules *EnclaveProviderRules, image *EnclaveImage, machineType string, vcpus uint32) error {
	cloud := rules.ProviderId
	refused := cloudReleaseRefusal(errCloudReleaseUnlisted, "release %s and the policy hold no measurement in common for %s on %s", manifest.Version, machineType, cloud)
	for _, profile := range rules.Entry.Profiles {
		if profile == nil || !slices.Contains(image.ProfileIds, profile.Id) {
			continue
		}
		if err := manifest.lists(cloud, profile.Cpu, machineType, vcpus); err != nil {
			refused = err
			continue
		}
		switch cloud {
		case CloudReleaseCloudAws:
			if manifest.AwsSnpMeasurement(machineType).Measurement == profile.Measurement {
				return nil
			}
		case CloudReleaseCloudGcp:
			registers := manifest.Image(cloudReleaseRoleEnclave, cloud).TdxRegisters
			if registers.Rtmr1 == profile.Rtmr1 && registers.Rtmr2 == profile.Rtmr2 && rules.Entry.Root(ComputePolicyRootGceEndorsement) != nil {
				return nil
			}
		}
	}
	return refused
}

// What the evidence of args' VM is held to beside the policy (EnclaveVerifyArgs.Cloud).
func (self *CloudEnclaveProvider) cloudEvidence(ctx context.Context, args *CloudEnclaveVerifyArgs, bootstrap *protocol.EnclaveBootstrap) (*AttestCloudEnclave, error) {
	if missing := self.releaseCheckMissing(bootstrap.GetCloud()); missing != "" {
		return nil, cloudReleaseRefusal(errCloudReleaseSignature, "the cloud %q: %s", bootstrap.GetCloud(), missing)
	}
	files, err := self.releaseFiles(ctx, bootstrap.GetImageVersion())
	if err != nil {
		return nil, err
	}
	return &AttestCloudEnclave{
		MachineType: args.MachineType,
		Vcpus:       args.Vcpus,
		Release:     files,
		ReleaseKeys: self.releaseKeys(),
		Endorsement: self.args.Release.GoogleEndorsement,
		GoogleRoots: self.args.GoogleRoots,
		Collateral:  self.args.Collateral,
	}, nil
}
