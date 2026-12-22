//go:build !js

// FakeTeeEvidence's Intel TDX half (CTEST-M14-01; DESIGN-COMPUTE §5.3's TDX block, §5.7): the test PKI under Intel's
// names, one PCK certificate per named platform, TD quotes of version 4 and 5 encoded by go-tdx-guest's own encoders,
// and Intel's collateral for them.
//
// The PKI, each key P-256 from the seed, each name the one go-tdx-guest holds a chain to, each certificate marked a
// test's: the root "Intel SGX Root CA", its CRL at the fake's certificates host; the PCK platform CA "Intel SGX PCK
// Platform CA"; the collateral's signer "Intel SGX TCB Signing"; and per platform a PCK certificate "Intel SGX PCK
// Certificate" carrying Intel's six extensions, the SGX one with the platform's PPID, its TCB (sixteen component SVNs
// of 5, PCESVN 13), PCE id 0000 and FMSPC, both identities drawn from the seed.
//
// A quote: the header (ECDSA P-256 attestation key, TEE type TDX, the QE's SVNs), the TD body the caller sets, and the
// signed data, its certification data the QE's report under the PCK key, whose report data is SHA-256 of the
// attestation key and the QE's auth data, and the PCK chain (PCK, platform CA, root) in PEM; the quote signed by the
// platform's attestation key over its header and body. TEE_TCB_SVN is 03 00 02 for version 4 and 03 01 02 for version
// 5, whose second byte names TDX module 01.
//
// The collateral, as Intel PCS writes it: TCB info (version 3, id TDX) for the platform's FMSPC with one platform level
// (SGX components 2, PCESVN 11, TDX components 03 00 02) and module TDX_01's current level, each UpToDate, and the module's level before it, OutOfDate;
// the TD QE identity
// (version 2, id TD_QE) with the QE's MRSIGNER, ISVPRODID 2 and one level at ISVSVN 4, UpToDate; each signed by the TCB
// signer as Intel signs its JSON, with its issuer chain in its header; the PCK platform CA's CRL and the root's, DER.
// A platform's collateral faults change its TCB info and the CA's CRL (tee.go's FakeTeeFault).

package computetest

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/rand"
	"crypto/sha256"
	"crypto/sha512"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/binary"
	"encoding/hex"
	"fmt"
	"maps"
	"slices"
	"strings"
	"time"

	tdxabi "github.com/google/go-tdx-guest/abi"
	tdxpb "github.com/google/go-tdx-guest/proto/tdx"

	"github.com/urnetwork/sidecar"
)

// Intel's names and the format's fixed values, identifiers the library holds a chain and a quote to.
const (
	fakeIntelRootName        = "Intel SGX Root CA"
	fakeIntelPlatformCaName  = "Intel SGX PCK Platform CA"
	fakeIntelTcbSignerName   = "Intel SGX TCB Signing"
	fakeIntelPckName         = "Intel SGX PCK Certificate"
	fakeIntelOrganization    = "urnetwork sidecar test, not Intel"
	fakeIntelPceId           = "0000"
	fakeIntelTdxModuleId     = "TDX_01"
	fakeIntelLevelDate       = "2026-01-01T00:00:00Z"
	fakeIntelUpToDate        = "UpToDate"
	fakeIntelOutOfDate       = "OutOfDate"
	fakeIntelRevoked         = "Revoked"
	fakeIntelQeIsvProdId     = 2
	fakeIntelQeIsvSvn        = 4
	fakeIntelPckComponentSvn = 5
	fakeIntelPckPceSvn       = 13
	fakeIntelLevelComponent  = 2
	fakeIntelLevelPceSvn     = 11
	fakeIntelModuleIsvSvn    = 2
	// The module's level before the current one, OutOfDate, and three of Intel's other statuses.
	fakeIntelOldModuleIsvSvn          = 1
	fakeIntelConfigurationAndHardened = "ConfigurationAndSWHardeningNeeded"
	fakeIntelOutOfDateConfiguration   = "OutOfDateConfigurationNeeded"
	fakeIntelSwHardening              = "SWHardeningNeeded"
	// TD_ATTRIBUTES' HGS_PLUS_PROF, one of its bits for a TD under profiling, and MIGRATABLE.
	fakeIntelTdProfiling  = uint64(1) << 4
	fakeIntelTdMigratable = uint64(1) << 29
	// The QE's certification data types: 6, the QE report's; 5, a PCK chain in PEM.
	fakeIntelQeReportDataType = 6
	fakeIntelPckChainDataType = 5
)

// A certificate and its key.
type fakeTeeKeyed struct {
	certificate *x509.Certificate
	key         *ecdsa.PrivateKey
}

// Intel's test PKI and the QE's identity.
type fakeIntelPki struct {
	root        *fakeTeeKeyed
	platformCa  *fakeTeeKeyed
	tcbSigner   *fakeTeeKeyed
	qeMrSigner  []byte
	qeMrEnclave []byte
}

// One TDX platform: its PCK certificate, PPID and FMSPC, its attestation key, the collateral faults of its newest
// quote, and its newest quotes for a replay.
type fakeTdxPlatform struct {
	name           string
	ppid           []byte
	fmspc          string
	pck            *fakeTeeKeyed
	attestationKey *ecdsa.PrivateKey
	faults         map[FakeTeeFault]bool
	quotes         [][]byte
}

// A certificate of Intel's role name, P-256 from the seed under label, issued by parent (nil: self-signed), edited by
// edit; a CA's key usage where isCa.
func (self *FakeTeeEvidence) intelCertificate(label string, name string, parent *fakeTeeKeyed, isCa bool, edit func(template *x509.Certificate)) (*fakeTeeKeyed, error) {
	key, err := fakeP256Key(self.seed, "tee intel "+label)
	if err != nil {
		return nil, err
	}
	template := &x509.Certificate{
		SerialNumber: fakeTeeSerial(self.seed, "tee intel "+label),
		Subject:      pkix.Name{CommonName: name, Organization: []string{fakeIntelOrganization}},
		NotBefore:    self.start.Add(-self.settings.CertificateBackdate),
		NotAfter:     self.start.Add(self.settings.CertificateLifetime),
		KeyUsage:     x509.KeyUsageDigitalSignature,
	}
	if isCa {
		template.IsCA = true
		template.BasicConstraintsValid = true
		template.KeyUsage |= x509.KeyUsageCertSign | x509.KeyUsageCRLSign
	}
	if edit != nil {
		edit(template)
	}
	var parentCertificate *x509.Certificate
	signerKey := key
	if parent != nil {
		parentCertificate, signerKey = parent.certificate, parent.key
	}
	certificate, err := fakeTeeCertificate(template, parentCertificate, &key.PublicKey, signerKey)
	if err != nil {
		return nil, err
	}
	return &fakeTeeKeyed{certificate: certificate, key: key}, nil
}

// The root, the platform CA and the TCB signer.
func (self *FakeTeeEvidence) newIntelPki() (*fakeIntelPki, error) {
	root, err := self.intelCertificate("root", fakeIntelRootName, nil, true, func(template *x509.Certificate) {
		template.CRLDistributionPoints = []string{"https://" + self.settings.IntelCertificatesHost + "/IntelSGXRootCA.der"}
	})
	if err != nil {
		return nil, err
	}
	platformCa, err := self.intelCertificate("platform ca", fakeIntelPlatformCaName, root, true, nil)
	if err != nil {
		return nil, err
	}
	tcbSigner, err := self.intelCertificate("tcb signer", fakeIntelTcbSignerName, root, false, nil)
	if err != nil {
		return nil, err
	}
	return &fakeIntelPki{
		root:        root,
		platformCa:  platformCa,
		tcbSigner:   tcbSigner,
		qeMrSigner:  fakeBytes(self.seed, "tee intel qe mrsigner", 32),
		qeMrEnclave: fakeBytes(self.seed, "tee intel qe mrenclave", 32),
	}, nil
}

// The SGX extension a PCK certificate carries (Intel's PCK certificate profile): the PPID, the TCB (sixteen component
// SVNs, the PCESVN, the CPUSVN), the PCE id and the FMSPC. No vendored encoder writes it, so it is ASN.1 here.
func fakeIntelSgxExtension(ppid []byte, componentSvn byte, pceSvn int, pceId []byte, fmspc []byte) (pkix.Extension, error) {
	sgxOid := func(suffix ...int) asn1.ObjectIdentifier {
		return append(asn1.ObjectIdentifier{1, 2, 840, 113741, 1, 13, 1}, suffix...)
	}
	type octets struct {
		Id    asn1.ObjectIdentifier
		Value []byte
	}
	type integer struct {
		Id    asn1.ObjectIdentifier
		Value int
	}
	raw := func(value any) (asn1.RawValue, error) {
		der, err := asn1.Marshal(value)
		return asn1.RawValue{FullBytes: der}, err
	}
	tcbEntries := []asn1.RawValue{}
	for component := 1; component <= 16; component += 1 {
		entry, err := raw(integer{Id: sgxOid(2, component), Value: int(componentSvn)})
		if err != nil {
			return pkix.Extension{}, err
		}
		tcbEntries = append(tcbEntries, entry)
	}
	pceSvnEntry, err := raw(integer{Id: sgxOid(2, 17), Value: pceSvn})
	if err != nil {
		return pkix.Extension{}, err
	}
	cpuSvnEntry, err := raw(octets{Id: sgxOid(2, 18), Value: bytes.Repeat([]byte{componentSvn}, 16)})
	if err != nil {
		return pkix.Extension{}, err
	}
	tcbEntries = append(tcbEntries, pceSvnEntry, cpuSvnEntry)
	tcb, err := raw(struct {
		Id      asn1.ObjectIdentifier
		Entries []asn1.RawValue
	}{Id: sgxOid(2), Entries: tcbEntries})
	if err != nil {
		return pkix.Extension{}, err
	}
	entries := []asn1.RawValue{}
	for _, value := range []any{octets{Id: sgxOid(1), Value: ppid}, nil, octets{Id: sgxOid(3), Value: pceId}, octets{Id: sgxOid(4), Value: fmspc}} {
		if value == nil {
			entries = append(entries, tcb)
			continue
		}
		entry, err := raw(value)
		if err != nil {
			return pkix.Extension{}, err
		}
		entries = append(entries, entry)
	}
	value, err := asn1.Marshal(entries)
	if err != nil {
		return pkix.Extension{}, err
	}
	return pkix.Extension{Id: sgxOid(), Value: value}, nil
}

// The platform of name, made on first use: its PPID and FMSPC, its PCK certificate and its attestation key, each from
// the seed. "" is "default".
func (self *FakeTeeEvidence) tdxPlatform(name string) (*fakeTdxPlatform, error) {
	if name == "" {
		name = "default"
	}
	existing := func() *fakeTdxPlatform {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		return self.tdxPlatforms[name]
	}()
	if existing != nil {
		return existing, nil
	}
	label := "tdx platform " + name
	ppid := fakeBytes(self.seed, label+" ppid", 16)
	fmspc := fakeBytes(self.seed, label+" fmspc", 6)
	pceId, err := hex.DecodeString(fakeIntelPceId)
	if err != nil {
		return nil, err
	}
	extension, err := fakeIntelSgxExtension(ppid, fakeIntelPckComponentSvn, fakeIntelPckPceSvn, pceId, fmspc)
	if err != nil {
		return nil, err
	}
	pck, err := self.intelCertificate(label+" pck", fakeIntelPckName, self.intel.platformCa, false, func(template *x509.Certificate) {
		// Intel's PCK certificates carry six extensions, which the library counts
		template.SubjectKeyId = fakeBytes(self.seed, label+" pck key id", 20)
		template.BasicConstraintsValid = true
		template.CRLDistributionPoints = []string{"https://" + self.settings.IntelPcsHost + "/sgx/certification/v4/pckcrl?ca=platform"}
		template.ExtraExtensions = []pkix.Extension{extension}
	})
	if err != nil {
		return nil, err
	}
	attestationKey, err := fakeP256Key(self.seed, "tee intel "+label+" attestation key")
	if err != nil {
		return nil, err
	}
	made := &fakeTdxPlatform{
		name:           name,
		ppid:           ppid,
		fmspc:          hex.EncodeToString(fmspc),
		pck:            pck,
		attestationKey: attestationKey,
		faults:         map[FakeTeeFault]bool{},
	}
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	if existing := self.tdxPlatforms[name]; existing != nil {
		return existing, nil
	}
	self.tdxPlatforms[name] = made
	return made, nil
}

// The PPID of the platform of name, in lowercase hex, as a policy revokes a chip and the claims carry it.
func (self *FakeTeeEvidence) TdxPpid(platform string) (string, error) {
	made, err := self.tdxPlatform(platform)
	if err != nil {
		return "", err
	}
	return hex.EncodeToString(made.ppid), nil
}

// A TD's measurements as a TDX quote carries them. A test edits it before a quote; ExtendRtmr3Event extends RTMR3 as a
// guest does, keeping ImageEvents, the events a profile replays, apart.
type FakeTdxMeasurements struct {
	Mrtd  [tdxabi.MrTdSize]byte
	Rtmrs [4][tdxabi.RtmrSize]byte
	Xfam  [tdxabi.XfamSize]byte
	// The image's own RTMR3 events, each a 48-byte digest, which a profile's replay lists; RTMR3 is their replay until
	// a guest extends it further.
	ImageEvents [][]byte
}

// The image of name's measurements, every register from the seed: MRTD and RTMR0-2 drawn, XFAM the x87, SSE, AVX and
// AVX-512 set a TD commonly takes, and RTMR3 the replay of one image event. A fresh copy each call.
func (self *FakeTeeEvidence) TdxImage(image string) *FakeTdxMeasurements {
	measurements := &FakeTdxMeasurements{
		Xfam:        [tdxabi.XfamSize]byte{0xe7, 0x1a, 0x06},
		ImageEvents: [][]byte{fakeBytes(self.seed, "tdx image "+image+" rtmr3 event", tdxabi.RtmrSize)},
	}
	copy(measurements.Mrtd[:], fakeBytes(self.seed, "tdx image "+image+" mrtd", tdxabi.MrTdSize))
	for i := 0; i < 3; i += 1 {
		copy(measurements.Rtmrs[i][:], fakeBytes(self.seed, fmt.Sprintf("tdx image %s rtmr%d", image, i), tdxabi.RtmrSize))
	}
	for _, event := range measurements.ImageEvents {
		measurements.ExtendRtmr3(event)
	}
	return measurements
}

// RTMR3 extended by digest, 48 bytes, as TDG.MR.RTMR.EXTEND does: RTMR3 = SHA-384(RTMR3 ‖ digest).
func (self *FakeTdxMeasurements) ExtendRtmr3(digest []byte) {
	extend := sha512.New384()
	extend.Write(self.Rtmrs[3][:])
	extend.Write(digest)
	copy(self.Rtmrs[3][:], extend.Sum(nil))
}

// RTMR3 extended by an event's data, its SHA-384 the digest, as a guest extends SHA-256(B) (§11.7's EPC-1 third
// form) and an event log records it.
func (self *FakeTdxMeasurements) ExtendRtmr3Event(eventData []byte) {
	digest := sha512.Sum384(eventData)
	self.ExtendRtmr3(digest[:])
}

// A copy a caller may change without changing this one.
func (self *FakeTdxMeasurements) Clone() *FakeTdxMeasurements {
	copied := *self
	copied.ImageEvents = [][]byte{}
	for _, event := range self.ImageEvents {
		copied.ImageEvents = append(copied.ImageEvents, slices.Clone(event))
	}
	return &copied
}

// A TDX measurement profile of id that measurements match: MRTD, RTMR0-2 and XFAM; RTMR3 replayed from the image's
// events where replayRtmr3, so a scheme's tail (SHA-256(B), §11.7's third form) is checked after them, else RTMR3 as it
// stands; expiring ProfileLifetime after the fake's start, reviewed reproduced.
func (self *FakeTeeEvidence) TdxProfile(id string, measurements *FakeTdxMeasurements, replayRtmr3 bool) *sidecar.ComputePolicyProfile {
	profile := &sidecar.ComputePolicyProfile{
		Id:           id,
		GuestVersion: "computetest-1",
		Cpu:          sidecar.ComputePolicyCpuTdx,
		Mrtd:         hex.EncodeToString(measurements.Mrtd[:]),
		Rtmr0:        hex.EncodeToString(measurements.Rtmrs[0][:]),
		Rtmr1:        hex.EncodeToString(measurements.Rtmrs[1][:]),
		Rtmr2:        hex.EncodeToString(measurements.Rtmrs[2][:]),
		Xfam:         hex.EncodeToString(measurements.Xfam[:]),
		ExpiresMs:    self.start.Add(self.settings.ProfileLifetime).UnixMilli(),
		Replayed:     []*sidecar.ComputePolicyReplayed{},
		Review:       sidecar.ComputePolicyReviewReproduced,
	}
	if replayRtmr3 {
		events := []string{}
		for _, event := range measurements.ImageEvents {
			events = append(events, hex.EncodeToString(event))
		}
		profile.Replayed = append(profile.Replayed, &sidecar.ComputePolicyReplayed{Register: "rtmr3", Events: events})
	} else {
		profile.Rtmr3 = hex.EncodeToString(measurements.Rtmrs[3][:])
	}
	return profile
}

// What a TDX quote says, the caller's to set.
type FakeTdxQuoteArgs struct {
	// The platform, by name, each its own PCK certificate, PPID, FMSPC and attestation key; empty is "default".
	Platform string
	// 4 or 5; 0 takes 4.
	Version uint32
	// The TD's measurements; nil takes TdxImage("default").
	Measurements *FakeTdxMeasurements
	// MRCONFIGID, MROWNER and MROWNERCONFIG: zeros unless set, MRCONFIGID holding SHA-256(B) in its first 32 bytes
	// under launch data (§11.7's EPC-1 second form).
	MrConfigId    [tdxabi.MrConfigIDSize]byte
	MrOwner       [tdxabi.MrOwnerSize]byte
	MrOwnerConfig [tdxabi.MrOwnerConfigSize]byte
	// REPORTDATA: what the scheme binds (§5.5).
	ReportData [tdxabi.ReportDataSize]byte
	// §18's negative vectors (tee.go's FakeTeeFault), each with its form on TDX.
	Faults []FakeTeeFault
}

// A TD quote of args, encoded by go-tdx-guest's encoder and signed through the platform's chain (the file header). The
// platform's collateral takes the args' collateral faults from now on.
func (self *FakeTeeEvidence) TdxQuote(args *FakeTdxQuoteArgs) ([]byte, error) {
	if args == nil {
		args = &FakeTdxQuoteArgs{}
	}
	if err := fakeTeeCheckFaults(args.Faults, FakeTeeFaultsOf(sidecar.ComputePolicyCpuTdx)...); err != nil {
		return nil, err
	}
	version := args.Version
	if fakeTeeHasFault(args.Faults, FakeTeeFaultTdRelaunchAdvised) || fakeTeeHasFault(args.Faults, FakeTeeFaultServiceTd) {
		// a version 4 quote has neither TEE_TCB_SVN2 nor SERVTD_HASH
		version = 5
	}
	if version == 0 {
		version = 4
	}
	if version != 4 && version != 5 {
		return nil, fmt.Errorf("%w: a TD quote of version %d", ErrFakeTeeInvalid, version)
	}
	platform, err := self.tdxPlatform(args.Platform)
	if err != nil {
		return nil, err
	}
	if fakeTeeHasFault(args.Faults, FakeTeeFaultReplayedNonce) {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		if len(platform.quotes) == 0 {
			return nil, fmt.Errorf("%w: no quote of platform %s to replay", ErrFakeTeeInvalid, platform.name)
		}
		return slices.Clone(platform.quotes[len(platform.quotes)-1]), nil
	}
	measurements := args.Measurements
	if measurements == nil {
		measurements = self.TdxImage("default")
	}
	measurements = measurements.Clone()
	tdAttributes := uint64(1) << 28
	if fakeTeeHasFault(args.Faults, FakeTeeFaultDebug) {
		tdAttributes |= 1
	}
	if fakeTeeHasFault(args.Faults, FakeTeeFaultTdProfiling) {
		tdAttributes |= fakeIntelTdProfiling
	}
	if fakeTeeHasFault(args.Faults, FakeTeeFaultTdMigratable) {
		tdAttributes |= fakeIntelTdMigratable
	}
	if fakeTeeHasFault(args.Faults, FakeTeeFaultMeasurement) {
		measurements.Mrtd[0] ^= 0xff
	}
	if fakeTeeHasFault(args.Faults, FakeTeeFaultRtmr) {
		measurements.Rtmrs[1][0] ^= 0xff
	}
	reportData := args.ReportData
	if fakeTeeHasFault(args.Faults, FakeTeeFaultReportData) {
		reportData[0] ^= 0x01
	}
	teeTcbSvn := make([]byte, tdxabi.TeeTcbSvnSize)
	teeTcbSvn[0], teeTcbSvn[2] = 3, 2
	if version == 5 {
		teeTcbSvn[1] = 1
	}
	if fakeTeeHasFault(args.Faults, FakeTeeFaultTdRelaunchAdvised) {
		teeTcbSvn[0] = fakeIntelOldModuleIsvSvn
	}
	quote, err := self.tdxEncode(platform, version, measurements, teeTcbSvn, tdAttributes, args, reportData)
	if err != nil {
		return nil, err
	}
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	platform.faults = fakeTeeCollateralFaultSet(args.Faults)
	platform.quotes = append(platform.quotes, slices.Clone(quote))
	if over := len(platform.quotes) - self.settings.ReplayKeptCount; 0 < over {
		platform.quotes = slices.Delete(platform.quotes, 0, over)
	}
	return quote, nil
}

// An ECDSA P-256 signature over digest as Intel's formats write one: r then s, 32 bytes each.
func fakeIntelRawSignature(key *ecdsa.PrivateKey, digest []byte) ([]byte, error) {
	r, s, err := ecdsa.Sign(rand.Reader, key, digest)
	if err != nil {
		return nil, err
	}
	signature := make([]byte, 64)
	r.FillBytes(signature[:32])
	s.FillBytes(signature[32:])
	return signature, nil
}

// The quote's bytes: header, body and signed data through go-tdx-guest's encoders, signed as the file header says.
func (self *FakeTeeEvidence) tdxEncode(platform *fakeTdxPlatform, version uint32, measurements *FakeTdxMeasurements, teeTcbSvn []byte, tdAttributes uint64, args *FakeTdxQuoteArgs, reportData [tdxabi.ReportDataSize]byte) ([]byte, error) {
	tdAttributesBytes := make([]byte, tdxabi.TdAttributesSize)
	binary.LittleEndian.PutUint64(tdAttributesBytes, tdAttributes)
	rtmrs := [][]byte{}
	for i := range measurements.Rtmrs {
		rtmrs = append(rtmrs, slices.Clone(measurements.Rtmrs[i][:]))
	}
	header := &tdxpb.Header{
		Version:            version,
		AttestationKeyType: tdxabi.AttestationKeyType,
		TeeType:            tdxabi.TeeTDX,
		PceSvn:             []byte{fakeIntelPckPceSvn, 0},
		QeSvn:              []byte{fakeIntelQeIsvSvn, 0},
		QeVendorId:         fakeBytes(self.seed, "tee intel qe vendor id", tdxabi.QeVendorIDSize),
		UserData:           make([]byte, 20),
	}
	attestationKey := make([]byte, 64)
	platform.attestationKey.X.FillBytes(attestationKey[:32])
	platform.attestationKey.Y.FillBytes(attestationKey[32:])
	authData := fakeBytes(self.seed, "tee intel qe auth data "+platform.name, 32)
	reportDataDigest := sha256.Sum256(append(slices.Clone(attestationKey), authData...))
	qeReport := &tdxpb.EnclaveReport{
		CpuSvn:     make([]byte, 16),
		MiscSelect: 0,
		Reserved1:  make([]byte, 28),
		Attributes: append([]byte{0x11}, make([]byte, 15)...),
		MrEnclave:  slices.Clone(self.intel.qeMrEnclave),
		Reserved2:  make([]byte, 32),
		MrSigner:   slices.Clone(self.intel.qeMrSigner),
		Reserved3:  make([]byte, 96),
		IsvProdId:  fakeIntelQeIsvProdId,
		IsvSvn:     fakeIntelQeIsvSvn,
		Reserved4:  make([]byte, 60),
		ReportData: append(reportDataDigest[:], make([]byte, 32)...),
	}
	qeReportRaw, err := tdxabi.EnclaveReportToAbiBytes(qeReport)
	if err != nil {
		return nil, err
	}
	qeReportDigest := sha256.Sum256(qeReportRaw)
	qeReportSignature, err := fakeIntelRawSignature(platform.pck.key, qeReportDigest[:])
	if err != nil {
		return nil, err
	}
	chain := fakeTeePem(platform.pck.certificate, self.intel.platformCa.certificate, self.intel.root.certificate)
	certificationData := &tdxpb.CertificationData{
		CertificateDataType: fakeIntelQeReportDataType,
		// the QE report, its signature, the auth data's size and bytes, the chain's type, size and bytes
		Size: uint32(384 + 64 + 2 + len(authData) + 6 + len(chain)),
		QeReportCertificationData: &tdxpb.QEReportCertificationData{
			QeReport:                qeReport,
			QeReportSignature:       qeReportSignature,
			QeAuthData:              &tdxpb.QeAuthData{ParsedDataSize: uint32(len(authData)), Data: authData},
			PckCertificateChainData: &tdxpb.PCKCertificateChainData{CertificateDataType: fakeIntelPckChainDataType, Size: uint32(len(chain)), PckCertChain: chain},
		},
	}
	signedData := &tdxpb.Ecdsa256BitQuoteV4AuthData{EcdsaAttestationKey: attestationKey, CertificationData: certificationData}
	// the signature and attestation key, then the certification data's type, size and bytes
	signedDataSize := 0x80 + 6 + certificationData.GetSize()
	headerRaw, err := tdxabi.HeaderToAbiBytes(header)
	if err != nil {
		return nil, err
	}
	var quote any
	var bodyRaw []byte
	switch version {
	case 4:
		body := &tdxpb.TDQuoteBody{
			TeeTcbSvn: teeTcbSvn, MrSeam: fakeBytes(self.seed, "tee intel mrseam", tdxabi.MrSeamSize),
			MrSignerSeam: make([]byte, tdxabi.MrSeamSize), SeamAttributes: make([]byte, 8), TdAttributes: tdAttributesBytes,
			Xfam: slices.Clone(measurements.Xfam[:]), MrTd: slices.Clone(measurements.Mrtd[:]), MrConfigId: slices.Clone(args.MrConfigId[:]),
			MrOwner: slices.Clone(args.MrOwner[:]), MrOwnerConfig: slices.Clone(args.MrOwnerConfig[:]), Rtmrs: rtmrs,
			ReportData: slices.Clone(reportData[:]),
		}
		bodyRaw, err = tdxabi.TdQuoteBodyToAbiBytes(body)
		quote = &tdxpb.QuoteV4{Header: header, TdQuoteBody: body, SignedDataSize: signedDataSize, SignedData: signedData}
	case 5:
		// the module the platform runs now, whichever the TD was launched under
		teeTcbSvn2 := slices.Clone(teeTcbSvn)
		teeTcbSvn2[0] = 3
		mrServiceTd := make([]byte, tdxabi.MrServiceTdSizeV5)
		if fakeTeeHasFault(args.Faults, FakeTeeFaultServiceTd) {
			mrServiceTd = fakeBytes(self.seed, "tee intel service td", tdxabi.MrServiceTdSizeV5)
		}
		descriptor := &tdxpb.TDQuoteBodyDescriptor{
			// a TDX 1.5 TD report body, type 3, of 648 bytes
			TdQuoteBodyType: 3,
			TdQuoteBodySize: 648,
			TdQuoteBodyV5: &tdxpb.TDQuoteBodyV5{
				TeeTcbSvn: teeTcbSvn, MrSeam: fakeBytes(self.seed, "tee intel mrseam", tdxabi.MrSeamSize),
				MrSignerSeam: make([]byte, tdxabi.MrSeamSize), SeamAttributes: make([]byte, 8), TdAttributes: tdAttributesBytes,
				Xfam: slices.Clone(measurements.Xfam[:]), MrTd: slices.Clone(measurements.Mrtd[:]), MrConfigId: slices.Clone(args.MrConfigId[:]),
				MrOwner: slices.Clone(args.MrOwner[:]), MrOwnerConfig: slices.Clone(args.MrOwnerConfig[:]), Rtmrs: rtmrs,
				ReportData: slices.Clone(reportData[:]), TeeTcbSvn2: teeTcbSvn2, MrServiceTd: mrServiceTd,
			},
		}
		bodyRaw, err = tdxabi.TdQuoteBodyDescriptorToAbiBytes(descriptor)
		quote = &tdxpb.QuoteV5{Header: header, TdQuoteBodyDescriptor: descriptor, SignedDataSize: int32(signedDataSize), SignedData: signedData}
	}
	if err != nil {
		return nil, err
	}
	quoteDigest := sha256.Sum256(append(headerRaw, bodyRaw...))
	signature, err := fakeIntelRawSignature(platform.attestationKey, quoteDigest[:])
	if err != nil {
		return nil, err
	}
	signedData.Signature = signature
	return tdxabi.QuoteToAbiBytes(quote)
}

// Intel's signed JSON: member's bytes and the TCB signer's ECDSA P-256 signature over them, r and s, in hex.
func (self *FakeTeeEvidence) intelSigned(name string, member string) ([]byte, error) {
	digest := sha256.Sum256([]byte(member))
	signature, err := fakeIntelRawSignature(self.intel.tcbSigner.key, digest[:])
	if err != nil {
		return nil, err
	}
	return []byte(`{"` + name + `":` + member + `,"signature":"` + hex.EncodeToString(signature) + `"}`), nil
}

// Intel's item ref names, as PCS writes it now, from the platforms' current collateral faults.
func (self *FakeTeeEvidence) intelCollateral(ref *sidecar.AttestCollateralRef) (*fakeTeeCollateralAnswer, error) {
	now := self.clock.Now().UTC()
	issued := now.Add(-self.settings.CollateralAge)
	signerChain := fakeTeePemChain(self.intel.tcbSigner.certificate, self.intel.root.certificate)
	switch ref.Item() {
	case sidecar.AttestCollateralIntelTdxTcbInfo:
		fmspc := strings.ToLower(ref.Param(sidecar.AttestCollateralParamFmspc))
		var faults map[FakeTeeFault]bool
		func() {
			self.stateLock.Lock()
			defer self.stateLock.Unlock()
			for _, platform := range self.tdxPlatforms {
				if platform.fmspc == fmspc {
					faults = maps.Clone(platform.faults)
				}
			}
		}()
		if faults == nil {
			return nil, fmt.Errorf("%w: TCB info of an FMSPC no platform has", ErrFakeTeeCollateralUnknown)
		}
		nextUpdate := issued.Add(self.settings.IntelCollateralLifetime)
		if faults[FakeTeeFaultCollateralAged] {
			issued = now.Add(-self.settings.AgedCollateralAge)
			nextUpdate = issued.Add(self.settings.IntelCollateralLifetime)
		}
		if faults[FakeTeeFaultCollateralExpired] {
			nextUpdate = now.Add(-self.settings.ExpiredCollateralOverdue)
			issued = nextUpdate.Add(-self.settings.IntelCollateralLifetime)
		}
		evaluation := self.settings.TcbEvaluationDataNumber
		if faults[FakeTeeFaultTcbEvaluationLow] {
			evaluation = self.settings.LowTcbEvaluationDataNumber
		}
		status, advisories := fakeIntelUpToDate, ""
		switch {
		case faults[FakeTeeFaultTcbRevoked]:
			status = fakeIntelRevoked
		case faults[FakeTeeFaultTcbStale]:
			status = fakeIntelOutOfDate
		case faults[FakeTeeFaultConfigurationAndSwHardening]:
			status = fakeIntelConfigurationAndHardened
		case faults[FakeTeeFaultOutOfDateConfiguration]:
			status = fakeIntelOutOfDateConfiguration
		case faults[FakeTeeFaultSwHardening]:
			status, advisories = fakeIntelSwHardening, fmt.Sprintf(`,"advisoryIDs":["%s"]`, FakeTeeSwHardeningAdvisory)
		}
		components := func(svns []byte) string {
			entries := []string{}
			for _, svn := range svns {
				entries = append(entries, fmt.Sprintf(`{"svn":%d}`, svn))
			}
			return "[" + strings.Join(entries, ",") + "]"
		}
		tdxComponents := make([]byte, tdxabi.TeeTcbSvnSize)
		tdxComponents[0], tdxComponents[2] = 3, 2
		mrSignerSeam := hex.EncodeToString(make([]byte, tdxabi.MrSeamSize))
		level := fmt.Sprintf(`{"tcb":{"sgxtcbcomponents":%s,"pcesvn":%d,"tdxtcbcomponents":%s},"tcbDate":"%s","tcbStatus":"%s"%s}`,
			components(bytes.Repeat([]byte{fakeIntelLevelComponent}, 16)), fakeIntelLevelPceSvn, components(tdxComponents), fakeIntelLevelDate, status, advisories)
		module := fmt.Sprintf(`{"id":"%s","mrsigner":"%s","attributes":"0000000000000000","attributesMask":"FFFFFFFFFFFFFFFF","tcbLevels":[{"tcb":{"isvsvn":%d},"tcbDate":"%s","tcbStatus":"%s"},`+
			`{"tcb":{"isvsvn":%d},"tcbDate":"%s","tcbStatus":"%s"}]}`,
			fakeIntelTdxModuleId, mrSignerSeam, fakeIntelModuleIsvSvn, fakeIntelLevelDate, fakeIntelUpToDate,
			fakeIntelOldModuleIsvSvn, fakeIntelLevelDate, fakeIntelOutOfDate)
		tcbInfo := fmt.Sprintf(`{"id":"TDX","version":3,"issueDate":"%s","nextUpdate":"%s","fmspc":"%s","pceId":"%s","tcbType":0,"tcbEvaluationDataNumber":%d,`+
			`"tdxModule":{"mrsigner":"%s","attributes":"0000000000000000","attributesMask":"FFFFFFFFFFFFFFFF"},"tdxModuleIdentities":[%s],"tcbLevels":[%s]}`,
			issued.Format(time.RFC3339), nextUpdate.Format(time.RFC3339), fmspc, fakeIntelPceId, evaluation, mrSignerSeam, module, level)
		body, err := self.intelSigned("tcbInfo", tcbInfo)
		if err != nil {
			return nil, err
		}
		return &fakeTeeCollateralAnswer{body: body, header: map[string]string{"TCB-Info-Issuer-Chain": signerChain}}, nil
	case sidecar.AttestCollateralIntelTdxQeIdentity:
		nextUpdate := issued.Add(self.settings.IntelCollateralLifetime)
		identity := fmt.Sprintf(`{"id":"TD_QE","version":2,"issueDate":"%s","nextUpdate":"%s","tcbEvaluationDataNumber":%d,"miscselect":"00000000",`+
			`"miscselectMask":"FFFFFFFF","attributes":"11000000000000000000000000000000","attributesMask":"FBFFFFFFFFFFFFFF0000000000000000",`+
			`"mrsigner":"%s","isvprodid":%d,"tcbLevels":[{"tcb":{"isvsvn":%d},"tcbDate":"%s","tcbStatus":"%s"}]}`,
			issued.Format(time.RFC3339), nextUpdate.Format(time.RFC3339), self.settings.TcbEvaluationDataNumber, hex.EncodeToString(self.intel.qeMrSigner),
			fakeIntelQeIsvProdId, fakeIntelQeIsvSvn, fakeIntelLevelDate, fakeIntelUpToDate)
		body, err := self.intelSigned("enclaveIdentity", identity)
		if err != nil {
			return nil, err
		}
		return &fakeTeeCollateralAnswer{body: body, header: map[string]string{"SGX-Enclave-Identity-Issuer-Chain": signerChain}}, nil
	case sidecar.AttestCollateralIntelPckCrl:
		if ref.Param(sidecar.AttestCollateralParamCa) != sidecar.AttestCollateralIntelCaPlatform {
			return nil, fmt.Errorf("%w: a CA the fake has none of", ErrFakeTeeCollateralUnknown)
		}
		revoked := []*x509.Certificate{}
		func() {
			self.stateLock.Lock()
			defer self.stateLock.Unlock()
			for _, platform := range self.tdxPlatforms {
				if platform.faults[FakeTeeFaultPckRevoked] {
					revoked = append(revoked, platform.pck.certificate)
				}
			}
		}()
		crl, err := fakeTeeCrl(self.intel.platformCa.certificate, self.intel.platformCa.key, issued, issued.Add(self.settings.CrlLifetime), 0, revoked...)
		if err != nil {
			return nil, err
		}
		return &fakeTeeCollateralAnswer{body: crl, header: map[string]string{
			"SGX-PCK-CRL-Issuer-Chain": fakeTeePemChain(self.intel.platformCa.certificate, self.intel.root.certificate),
		}}, nil
	case sidecar.AttestCollateralIntelRootCaCrl:
		crl, err := fakeTeeCrl(self.intel.root.certificate, self.intel.root.key, issued, issued.Add(self.settings.CrlLifetime), 0)
		if err != nil {
			return nil, err
		}
		return &fakeTeeCollateralAnswer{body: crl}, nil
	}
	return nil, fmt.Errorf("%w: %s", ErrFakeTeeCollateralUnknown, ref)
}
