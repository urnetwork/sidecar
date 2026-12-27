//go:build !js

// FakeTeeEvidence's AMD SEV-SNP half (CTEST-M14-01; DESIGN-COMPUTE §5.3's SEV-SNP block, §5.7): a test PKI per family
// under AMD's names, one VCEK per named chip at its TCB, a VLEK per family, attestation reports encoded by
// go-sev-guest's own encoder, and AMD's collateral for them.
//
// The PKI of a family, every certificate signed RSASSA-PSS over SHA-384 as KDS signs, every name AMD's, which
// go-sev-guest holds a chain to, with a serial number attribute that marks it a test's: the ARK, self-signed, and under
// it the ASK and the ASVK, RSA-4096 keys go-sev-guest publishes for its own tests; under the ASK a VCEK per chip and
// TCB, and under the ASVK the family's VLEK at its TCB, P-384 keys from the seed, each carrying KDS's extensions
// (structure version 0) and nothing else: the product name, the TCB, and the chip's hardware id or the VLEK's cloud
// provider.
//
// A report: version 3 (or 4, 5), the guest policy and platform info §5.3 passes (PAGE_SWAP_DISABLE and
// ALIAS_CHECK_COMPLETE set, SMT off, SINGLE_SOCKET where asked), the chip's TCB as current, reported,
// committed and launch TCB, and MEASUREMENT, HOST_DATA, REPORT_DATA and VMPL as the caller sets them; signed ECDSA P-384
// over SHA-384 by the chip's VCEK or the family's VLEK. The extended report's certificate table carries the chain and
// the signer's certificate, so a VLEK-signed report has its VLEK (KDS serves one to the cloud provider alone).
//
// The collateral, as KDS serves it: each chain in PEM (ASK or ASVK, then ARK); a chip's VCEK, DER, at the TCB asked,
// or, for a TCB the chip was never certified at, the chip's own VCEK, as a cache answering with the wrong one would;
// and the ARK's two revocation lists, DER, which list the endorsement certificates of the family's revoked chips.
//
// Turin: its ARK is among the roots, since the policy pins one per family, but the fake makes no Turin chip: the
// vendored library at its pin reads no Turin TCB from a certificate, so ATTEST refuses every Turin report at its TCB.

package computetest

import (
	"crypto/ecdsa"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha512"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/hex"
	"fmt"
	"slices"
	"strconv"

	sevabi "github.com/google/go-sev-guest/abi"
	sevkds "github.com/google/go-sev-guest/kds"
	sevpb "github.com/google/go-sev-guest/proto/sevsnp"
	sevtestkeys "github.com/google/go-sev-guest/testing/data"

	"github.com/urnetwork/sidecar"
)

// AMD's names, which the library holds a chain to, and the synthetic cloud provider a VLEK names: identifiers.
const (
	fakeAmdCountry            = "US"
	fakeAmdProvince           = "CA"
	fakeAmdLocality           = "Santa Clara"
	fakeAmdOrganization       = "Advanced Micro Devices"
	fakeAmdOrganizationalUnit = "Engineering"
	// marks each certificate a test's, in a name attribute the library does not read
	fakeAmdNameSerial = "urnetwork sidecar test, not AMD"
	fakeAmdVcekName   = "SEV-VCEK"
	fakeAmdVlekName   = "SEV-VLEK"
	fakeAmdCspId      = "computetest-csp.example"
	// PLATFORM_INFO's SMT_EN and ALIAS_CHECK_COMPLETE bits, and the VMPL of a report the host asked for.
	fakeAmdPlatformSmt        = uint64(1) << 0
	fakeAmdPlatformAliasCheck = uint64(1) << 5
	fakeAmdHostRequestedVmpl  = uint32(0xffffffff)
)

// One family as AMD's formats write it: the product line KDS's paths and the names spell, the product name with a
// stepping a VCEK carries, and the CPUID a report carries.
type fakeAmdFamily struct {
	productLine string
	productName string
	fms         uint32
}

// Every family the policy names: Milan, family 19h model 01h; Genoa, 19h model 11h; Turin, 1Ah model 02h.
var fakeAmdFamilies = map[string]*fakeAmdFamily{
	sidecar.ComputePolicyAmdMilan: {productLine: "Milan", productName: "Milan-B0", fms: sevabi.FmsToCpuid1Eax(0x19, 0x01, 0x00)},
	sidecar.ComputePolicyAmdGenoa: {productLine: "Genoa", productName: "Genoa-B1", fms: sevabi.FmsToCpuid1Eax(0x19, 0x11, 0x01)},
	sidecar.ComputePolicyAmdTurin: {productLine: "Turin", productName: "Turin-B0", fms: sevabi.FmsToCpuid1Eax(0x1a, 0x02, 0x00)},
}

// A family's test PKI: its ARK, ASK and ASVK, and the VLEK's key.
type fakeAmdPki struct {
	family      string
	productLine string
	productName string
	fms         uint32
	ark         *x509.Certificate
	ask         *x509.Certificate
	asvk        *x509.Certificate
	vlekKey     *ecdsa.PrivateKey
}

// One SEV-SNP chip: its family, CHIP_ID and VCEK key, the TCB it is certified at, its VCEKs by TCB, the collateral
// faults of its newest report, and its newest reports for a replay.
type fakeSnpChip struct {
	name    string
	family  string
	chipId  [sevabi.ChipIDSize]byte
	vcekKey *ecdsa.PrivateKey
	tcb     sevkds.TCBVersionV0
	vceks   map[uint64]*x509.Certificate
	faults  map[FakeTeeFault]bool
	reports []*FakeSnpReport
}

// AMD's name for a role.
func fakeAmdName(commonName string) pkix.Name {
	return pkix.Name{
		Country:            []string{fakeAmdCountry},
		Province:           []string{fakeAmdProvince},
		Locality:           []string{fakeAmdLocality},
		Organization:       []string{fakeAmdOrganization},
		OrganizationalUnit: []string{fakeAmdOrganizationalUnit},
		SerialNumber:       fakeAmdNameSerial,
		CommonName:         commonName,
	}
}

// A certificate of template's under parent (nil: self-signed), its serial from the seed and label, its validity the
// fake's, signed RSASSA-PSS over SHA-384 by signerKey.
func (self *FakeTeeEvidence) amdCertificate(label string, template *x509.Certificate, parent *x509.Certificate, publicKey any, signerKey *rsa.PrivateKey) (*x509.Certificate, error) {
	template.SerialNumber = fakeTeeSerial(self.seed, "tee amd "+label)
	template.NotBefore = self.start.Add(-self.settings.CertificateBackdate)
	template.NotAfter = self.start.Add(self.settings.CertificateLifetime)
	template.SignatureAlgorithm = x509.SHA384WithRSAPSS
	return fakeTeeCertificate(template, parent, publicKey, signerKey)
}

// A family's ARK, ASK and ASVK.
func (self *FakeTeeEvidence) newAmdPki(family string) (*fakeAmdPki, error) {
	product := fakeAmdFamilies[family]
	if product == nil {
		return nil, fmt.Errorf("%w: no AMD family %q", ErrFakeTeeInvalid, family)
	}
	authority := func(commonName string) *x509.Certificate {
		return &x509.Certificate{
			Subject:               fakeAmdName(commonName),
			IsCA:                  true,
			BasicConstraintsValid: true,
			KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
		}
	}
	arkKey := sevtestkeys.ARKPrivateKey
	ark, err := self.amdCertificate(family+" ark", authority("ARK-"+product.productLine), nil, &arkKey.PublicKey, arkKey)
	if err != nil {
		return nil, err
	}
	ask, err := self.amdCertificate(family+" ask", authority("SEV-"+product.productLine), ark, &sevtestkeys.ASKPrivateKey.PublicKey, arkKey)
	if err != nil {
		return nil, err
	}
	asvk, err := self.amdCertificate(family+" asvk", authority("SEV-VLEK-"+product.productLine), ark, &sevtestkeys.ASVKPrivateKey.PublicKey, arkKey)
	if err != nil {
		return nil, err
	}
	vlekKey, err := fakeP384Key(self.seed, "tee amd "+family+" vlek")
	if err != nil {
		return nil, err
	}
	return &fakeAmdPki{
		family:      family,
		productLine: product.productLine,
		productName: product.productName,
		fms:         product.fms,
		ark:         ark,
		ask:         ask,
		asvk:        asvk,
		vlekKey:     vlekKey,
	}, nil
}

// A VCEK's (hwid) or VLEK's (cspId) extensions as KDS writes them at tcb, structure version 0 (AMD's VCEK
// specification). No vendored encoder outside the library's own test package writes them, so they are ASN.1 here,
// under the library's object identifiers.
func fakeAmdKdsExtensions(tcb sevkds.TCBVersionV0, productName string, hwid []byte, cspId string) ([]pkix.Extension, error) {
	extensions := []pkix.Extension{}
	add := func(oid asn1.ObjectIdentifier, value any, params string) error {
		der, err := asn1.MarshalWithParams(value, params)
		if err != nil {
			return err
		}
		extensions = append(extensions, pkix.Extension{Id: oid, Value: der})
		return nil
	}
	type entry struct {
		oid    asn1.ObjectIdentifier
		value  any
		params string
	}
	entries := []entry{
		{oid: sevkds.OidStructVersion, value: 0},
		{oid: sevkds.OidProductName1, value: productName, params: "ia5"},
		{oid: sevkds.OidBlSpl, value: int(tcb.BlSpl)},
		{oid: sevkds.OidTeeSpl, value: int(tcb.TeeSpl)},
		{oid: sevkds.OidSnpSpl, value: int(tcb.SnpSpl)},
		{oid: sevkds.OidSpl4, value: int(tcb.Spl4)},
		{oid: sevkds.OidSpl5, value: int(tcb.Spl5)},
		{oid: sevkds.OidSpl6, value: int(tcb.Spl6)},
		{oid: sevkds.OidSpl7, value: int(tcb.Spl7)},
		{oid: sevkds.OidUcodeSpl, value: int(tcb.UcodeSpl)},
	}
	if hwid != nil {
		entries = append(entries, entry{oid: sevkds.OidHwid, value: hwid})
	} else {
		entries = append(entries, entry{oid: sevkds.OidCspID, value: cspId, params: "ia5"})
	}
	for _, each := range entries {
		if err := add(each.oid, each.value, each.params); err != nil {
			return nil, err
		}
	}
	return extensions, nil
}

// The TCB the settings give a family, in KDS's structure version 0.
func (self *FakeTeeEvidence) snpTcb(family string) (sevkds.TCBVersionV0, error) {
	tcb, ok := self.settings.SnpTcbs[family]
	if !ok {
		return sevkds.TCBVersionV0{}, fmt.Errorf("%w: the settings give no TCB for %q, so no chip of it is made", ErrFakeTeeInvalid, family)
	}
	return sevkds.TCBVersionV0{BlSpl: tcb.BlSpl, TeeSpl: tcb.TeeSpl, SnpSpl: tcb.SnpSpl, UcodeSpl: tcb.UcodeSpl}, nil
}

// The chip of name, made on first use of family (empty: milan): its CHIP_ID and VCEK key from the seed, certified at the
// family's TCB. "" is "default". A chip keeps the family it was made of, and asking for it under another is refused.
func (self *FakeTeeEvidence) snpChip(name string, family string) (*fakeSnpChip, error) {
	if name == "" {
		name = "default"
	}
	chip := func() *fakeSnpChip {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		return self.snpChips[name]
	}()
	if chip == nil {
		made, err := self.newSnpChip(name, family)
		if err != nil {
			return nil, err
		}
		chip = func() *fakeSnpChip {
			self.stateLock.Lock()
			defer self.stateLock.Unlock()
			if existing := self.snpChips[name]; existing != nil {
				return existing
			}
			self.snpChips[name] = made
			return made
		}()
	}
	if family != "" && family != chip.family {
		return nil, fmt.Errorf("%w: chip %s is %s, not %s", ErrFakeTeeInvalid, name, chip.family, family)
	}
	return chip, nil
}

// A new chip of name and family, empty for Genoa, kept by no one yet.
func (self *FakeTeeEvidence) newSnpChip(name string, family string) (*fakeSnpChip, error) {
	if family == "" {
		family = sidecar.ComputePolicyAmdGenoa
	}
	pki := self.amd[family]
	if pki == nil || family == sidecar.ComputePolicyAmdTurin {
		return nil, fmt.Errorf("%w: no SEV-SNP chip of family %q", ErrFakeTeeInvalid, family)
	}
	tcb, err := self.snpTcb(family)
	if err != nil {
		return nil, err
	}
	vcekKey, err := fakeP384Key(self.seed, "tee amd chip "+name+" vcek")
	if err != nil {
		return nil, err
	}
	chip := &fakeSnpChip{
		name:    name,
		family:  family,
		vcekKey: vcekKey,
		tcb:     tcb,
		vceks:   map[uint64]*x509.Certificate{},
		faults:  map[FakeTeeFault]bool{},
	}
	copy(chip.chipId[:], fakeBytes(self.seed, "tee amd chip "+name+" id", sevabi.ChipIDSize))
	// the chip's levels are certified up front: its own, and the ones FakeTeeFaultTcbStale and FakeTeeFaultMicrocodeLow
	// take it back to
	stale, staleMicrocode := tcb, tcb
	stale.SnpSpl = self.settings.StaleSnpSpl
	staleMicrocode.UcodeSpl = self.settings.StaleUcodeSpl
	for _, level := range []sevkds.TCBVersionV0{tcb, stale, staleMicrocode} {
		extensions, err := fakeAmdKdsExtensions(level, pki.productName, chip.chipId[:], "")
		if err != nil {
			return nil, err
		}
		label := fmt.Sprintf("chip %s vcek %016x", name, level.Uint64())
		vcek, err := self.amdCertificate(label, &x509.Certificate{Subject: fakeAmdName(fakeAmdVcekName), ExtraExtensions: extensions},
			pki.ask, &vcekKey.PublicKey, sevtestkeys.ASKPrivateKey)
		if err != nil {
			return nil, err
		}
		chip.vceks[level.Uint64()] = vcek
	}
	return chip, nil
}

// The VLEK of pki's family at tcb, made each time, its serial the same for one TCB.
func (self *FakeTeeEvidence) amdVlek(pki *fakeAmdPki, tcb sevkds.TCBVersionV0) (*x509.Certificate, error) {
	extensions, err := fakeAmdKdsExtensions(tcb, pki.productLine, nil, fakeAmdCspId)
	if err != nil {
		return nil, err
	}
	return self.amdCertificate(fmt.Sprintf("%s vlek %016x", pki.family, tcb.Uint64()),
		&x509.Certificate{Subject: fakeAmdName(fakeAmdVlekName), ExtraExtensions: extensions},
		pki.asvk, &pki.vlekKey.PublicKey, sevtestkeys.ASVKPrivateKey)
}

// The CHIP_ID of the chip of name, in lowercase hex, as a policy revokes a chip and the claims carry it; the chip is
// made of family, empty for milan, on its first use.
func (self *FakeTeeEvidence) SnpChipId(chip string, family string) (string, error) {
	made, err := self.snpChip(chip, family)
	if err != nil {
		return "", err
	}
	return hex.EncodeToString(made.chipId[:]), nil
}

// The image of name's MEASUREMENT, from the seed: what its launch measures.
func (self *FakeTeeEvidence) SnpImage(image string) [sevabi.MeasurementSize]byte {
	var measurement [sevabi.MeasurementSize]byte
	copy(measurement[:], fakeBytes(self.seed, "snp image "+image+" measurement", sevabi.MeasurementSize))
	return measurement
}

// An SEV-SNP measurement profile of id that measurement matches, expiring ProfileLifetime after the fake's start,
// reviewed reproduced, replaying no register: a report alone shows none. A test that means an SVSM vTPM's PCR adds it.
func (self *FakeTeeEvidence) SnpProfile(id string, measurement [sevabi.MeasurementSize]byte) *sidecar.ComputePolicyProfile {
	return &sidecar.ComputePolicyProfile{
		Id:           id,
		GuestVersion: "computetest-1",
		Cpu:          sidecar.ComputePolicyCpuSnp,
		Measurement:  hex.EncodeToString(measurement[:]),
		ExpiresMs:    self.start.Add(self.settings.ProfileLifetime).UnixMilli(),
		Replayed:     []*sidecar.ComputePolicyReplayed{},
		Review:       sidecar.ComputePolicyReviewReproduced,
	}
}

// What an SEV-SNP report says, the caller's to set.
type FakeSnpReportArgs struct {
	// The chip, by name, each its own CHIP_ID and VCEK; empty is "default".
	Chip string
	// The chip's family, milan or genoa, read on its first use; empty is Genoa, or the family the chip has.
	Family string
	// 3, 4 or 5; 0 takes 3.
	Version uint32
	// vcek or vlek (sidecar.AttestSnpSignerVcek, AttestSnpSignerVlek); empty is vcek.
	Signer string
	// MEASUREMENT; nil takes SnpImage("default").
	Measurement *[sevabi.MeasurementSize]byte
	// HOST_DATA: SHA-256(B) under launch data (§11.7's EPC-1 second form), else zeros.
	HostData [sevabi.HostDataSize]byte
	// REPORT_DATA: what the scheme binds (§5.5).
	ReportData [sevabi.ReportDataSize]byte
	// Whether the guest policy asks SINGLE_SOCKET.
	SingleSocket bool
	// The VMPL the report was asked at, 0 unless set: 0 is the only one §5.3 passes.
	Vmpl uint32
	// §18's negative vectors (tee.go's FakeTeeFault), each with its form on SEV-SNP.
	Faults []FakeTeeFault
}

// A report as a guest's extended request answers it.
type FakeSnpReport struct {
	// The ATTESTATION_REPORT's bytes.
	Report []byte
	// The certificate table the host gives beside it.
	CertificateTable []byte
}

// A copy a caller may change without changing this one.
func (self *FakeSnpReport) Clone() *FakeSnpReport {
	return &FakeSnpReport{Report: slices.Clone(self.Report), CertificateTable: slices.Clone(self.CertificateTable)}
}

// A report of args, encoded by go-sev-guest's encoder and signed by the chip's VCEK or its family's VLEK (the file
// header). The chip's collateral takes the args' collateral faults from now on.
func (self *FakeTeeEvidence) SnpReport(args *FakeSnpReportArgs) (*FakeSnpReport, error) {
	if args == nil {
		args = &FakeSnpReportArgs{}
	}
	if err := fakeTeeCheckFaults(args.Faults, FakeTeeFaultsOf(sidecar.ComputePolicyCpuSnp)...); err != nil {
		return nil, err
	}
	version := args.Version
	if version == 0 {
		version = sevabi.ReportVersion3
	}
	if version < sevabi.ReportVersion3 || sevabi.MaxSupportedReportVersion < version {
		return nil, fmt.Errorf("%w: an SEV-SNP report of version %d", ErrFakeTeeInvalid, version)
	}
	signer := args.Signer
	if signer == "" {
		signer = sidecar.AttestSnpSignerVcek
	}
	if signer != sidecar.AttestSnpSignerVcek && signer != sidecar.AttestSnpSignerVlek {
		return nil, fmt.Errorf("%w: a report signed by %q", ErrFakeTeeInvalid, args.Signer)
	}
	chip, err := self.snpChip(args.Chip, args.Family)
	if err != nil {
		return nil, err
	}
	if fakeTeeHasFault(args.Faults, FakeTeeFaultReplayedNonce) {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		if len(chip.reports) == 0 {
			return nil, fmt.Errorf("%w: no report of chip %s to replay", ErrFakeTeeInvalid, chip.name)
		}
		return chip.reports[len(chip.reports)-1].Clone(), nil
	}
	report, err := self.snpEncode(chip, version, signer, args)
	if err != nil {
		return nil, err
	}
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	chip.faults = fakeTeeCollateralFaultSet(args.Faults)
	chip.reports = append(chip.reports, report.Clone())
	if over := len(chip.reports) - self.settings.ReplayKeptCount; 0 < over {
		chip.reports = slices.Delete(chip.reports, 0, over)
	}
	return report, nil
}

// The report's bytes through go-sev-guest's encoder, its signature, and the certificate table.
func (self *FakeTeeEvidence) snpEncode(chip *fakeSnpChip, version uint32, signer string, args *FakeSnpReportArgs) (*FakeSnpReport, error) {
	pki := self.amd[chip.family]
	measurement := self.SnpImage("default")
	if args.Measurement != nil {
		measurement = *args.Measurement
	}
	if fakeTeeHasFault(args.Faults, FakeTeeFaultMeasurement) {
		measurement[0] ^= 0xff
	}
	reportData := args.ReportData
	if fakeTeeHasFault(args.Faults, FakeTeeFaultReportData) {
		reportData[0] ^= 0x01
	}
	// the TCB the endorsement key certifies, and the one the report claims
	certified := chip.tcb
	if fakeTeeHasFault(args.Faults, FakeTeeFaultTcbStale) {
		certified.SnpSpl = self.settings.StaleSnpSpl
	}
	if fakeTeeHasFault(args.Faults, FakeTeeFaultMicrocodeLow) {
		certified.UcodeSpl = self.settings.StaleUcodeSpl
	}
	claimed := certified
	if fakeTeeHasFault(args.Faults, FakeTeeFaultTcbRevoked) {
		claimed.SnpSpl += 1
	}
	signingKey, signerInfo := chip.vcekKey, sevabi.SignerInfo{SigningKey: sevabi.VcekReportSigner}
	table := &sevpb.CertificateChain{ArkCert: pki.ark.Raw}
	switch signer {
	case sidecar.AttestSnpSignerVcek:
		table.AskCert = pki.ask.Raw
		vcek := chip.vceks[certified.Uint64()]
		if vcek == nil {
			return nil, fmt.Errorf("%w: chip %s is certified at no such TCB", ErrFakeTeeInvalid, chip.name)
		}
		table.VcekCert = vcek.Raw
	case sidecar.AttestSnpSignerVlek:
		vlek, err := self.amdVlek(pki, certified)
		if err != nil {
			return nil, err
		}
		signingKey, signerInfo.SigningKey = pki.vlekKey, sevabi.VlekReportSigner
		table.AskCert = pki.asvk.Raw
		table.VlekCert = vlek.Raw
	}
	mitigations := uint64(1<<6 | 1<<12)
	if chip.family == sidecar.ComputePolicyAmdMilan {
		mitigations = 1 << 8
	}
	if fakeTeeHasFault(args.Faults, FakeTeeFaultMitigationMissing) {
		// the family's older mitigation alone, where it has two
		mitigations &= 1 << 6
	}
	vmpl := args.Vmpl
	if fakeTeeHasFault(args.Faults, FakeTeeFaultHostRequested) {
		vmpl = fakeAmdHostRequestedVmpl
	}
	smt := fakeTeeHasFault(args.Faults, FakeTeeFaultSmt)
	platformInfo := uint64(0)
	if smt {
		platformInfo |= fakeAmdPlatformSmt
	}
	if !fakeTeeHasFault(args.Faults, FakeTeeFaultAliasCheck) {
		platformInfo |= fakeAmdPlatformAliasCheck
	}
	raw, err := sevabi.ReportToAbiBytes(&sevpb.Report{
		CurrentMitVector: mitigations,
		LaunchMitVector:  mitigations,
		Version:          version,
		GuestSvn:         1,
		Policy: sevabi.SnpPolicyToBytes(sevabi.SnpPolicy{
			ABIMajor:        1,
			ABIMinor:        55,
			SMT:             smt,
			PageSwapDisable: !fakeTeeHasFault(args.Faults, FakeTeeFaultPageSwap),
			SingleSocket:    args.SingleSocket,
			Debug:           fakeTeeHasFault(args.Faults, FakeTeeFaultDebug),
		}),
		FamilyId:        make([]byte, sevabi.FamilyIDSize),
		ImageId:         make([]byte, sevabi.ImageIDSize),
		Vmpl:            vmpl,
		SignatureAlgo:   sevabi.SignEcdsaP384Sha384,
		CurrentTcb:      claimed.Uint64(),
		PlatformInfo:    platformInfo,
		SignerInfo:      sevabi.ComposeSignerInfo(signerInfo),
		ReportData:      reportData[:],
		Measurement:     measurement[:],
		HostData:        slices.Clone(args.HostData[:]),
		IdKeyDigest:     make([]byte, sevabi.IDKeyDigestSize),
		AuthorKeyDigest: make([]byte, sevabi.AuthorKeyDigestSize),
		ReportId:        make([]byte, sevabi.ReportIDSize),
		ReportIdMa:      make([]byte, sevabi.ReportIDMASize),
		ReportedTcb:     claimed.Uint64(),
		Cpuid1EaxFms:    pki.fms,
		ChipId:          slices.Clone(chip.chipId[:]),
		CommittedTcb:    claimed.Uint64(),
		CurrentBuild:    7,
		CurrentMinor:    55,
		CurrentMajor:    1,
		CommittedBuild:  7,
		CommittedMinor:  55,
		CommittedMajor:  1,
		LaunchTcb:       claimed.Uint64(),
		Signature:       make([]byte, sevabi.SignatureSize),
	})
	if err != nil {
		return nil, err
	}
	digest := sha512.Sum384(sevabi.SignedComponent(raw))
	r, s, err := ecdsa.Sign(rand.Reader, signingKey, digest[:])
	if err != nil {
		return nil, err
	}
	if err := sevabi.SetSignature(r, s, raw); err != nil {
		return nil, err
	}
	return &FakeSnpReport{Report: raw, CertificateTable: sevabi.CertsFromProto(table).Marshal()}, nil
}

// AMD's item ref names, as KDS serves it now, from the chips' current collateral faults.
func (self *FakeTeeEvidence) amdCollateral(ref *sidecar.AttestCollateralRef) (*fakeTeeCollateralAnswer, error) {
	family := ref.Param(sidecar.AttestCollateralParamProduct)
	pki := self.amd[family]
	if pki == nil {
		return nil, fmt.Errorf("%w: AMD's product %q", ErrFakeTeeCollateralUnknown, family)
	}
	switch ref.Item() {
	case sidecar.AttestCollateralAmdVcekCertChain:
		return &fakeTeeCollateralAnswer{body: fakeTeePem(pki.ask, pki.ark)}, nil
	case sidecar.AttestCollateralAmdVlekCertChain:
		return &fakeTeeCollateralAnswer{body: fakeTeePem(pki.asvk, pki.ark)}, nil
	case sidecar.AttestCollateralAmdVcek:
		vcek, err := self.amdVcek(ref, family)
		if err != nil {
			return nil, err
		}
		return &fakeTeeCollateralAnswer{body: vcek.Raw}, nil
	case sidecar.AttestCollateralAmdVcekCrl, sidecar.AttestCollateralAmdVlekCrl:
		return self.amdCrl(pki)
	}
	return nil, fmt.Errorf("%w: %s", ErrFakeTeeCollateralUnknown, ref)
}

// The VCEK of the chip ref's hardware id names, at the TCB it asks, or at the chip's own for a TCB the chip was never
// certified at.
func (self *FakeTeeEvidence) amdVcek(ref *sidecar.AttestCollateralRef, family string) (*x509.Certificate, error) {
	level := func(name string) (uint8, error) {
		value, err := strconv.ParseUint(ref.Param(name), 10, 8)
		return uint8(value), err
	}
	asked := sevkds.TCBVersionV0{}
	for name, out := range map[string]*uint8{
		sidecar.AttestCollateralParamBlSpl:    &asked.BlSpl,
		sidecar.AttestCollateralParamTeeSpl:   &asked.TeeSpl,
		sidecar.AttestCollateralParamSnpSpl:   &asked.SnpSpl,
		sidecar.AttestCollateralParamUcodeSpl: &asked.UcodeSpl,
	} {
		value, err := level(name)
		if err != nil {
			return nil, fmt.Errorf("%w: %s", ErrFakeTeeCollateralUnknown, name)
		}
		*out = value
	}
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	for _, chip := range self.snpChips {
		if chip.family != family || hex.EncodeToString(chip.chipId[:]) != ref.Param(sidecar.AttestCollateralParamHwid) {
			continue
		}
		if vcek := chip.vceks[asked.Uint64()]; vcek != nil {
			return vcek, nil
		}
		return chip.vceks[chip.tcb.Uint64()], nil
	}
	return nil, fmt.Errorf("%w: a VCEK of a chip no report was made on", ErrFakeTeeCollateralUnknown)
}

// The ARK's revocation list, its ASKs' and VCEKs' and its ASVKs' and VLEKs' alike: the endorsement certificates of the
// family's chips whose newest report asks for it, and the family's VLEK with them; expired or aged where a chip's
// newest report asks that.
func (self *FakeTeeEvidence) amdCrl(pki *fakeAmdPki) (*fakeTeeCollateralAnswer, error) {
	now := self.clock.Now().UTC()
	issued := now.Add(-self.settings.CollateralAge)
	nextUpdate := issued.Add(self.settings.CrlLifetime)
	revoked := []*x509.Certificate{}
	revokedTcbs := map[uint64]sevkds.TCBVersionV0{}
	expired, aged := false, false
	func() {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		for _, chip := range self.snpChips {
			if chip.family != pki.family {
				continue
			}
			if chip.faults[FakeTeeFaultPckRevoked] {
				for level, vcek := range chip.vceks {
					revoked = append(revoked, vcek)
					revokedTcbs[level] = sevkds.DecomposeTCBVersionV0(level)
				}
			}
			expired = expired || chip.faults[FakeTeeFaultCollateralExpired]
			aged = aged || chip.faults[FakeTeeFaultCollateralAged]
		}
	}()
	for _, tcb := range revokedTcbs {
		vlek, err := self.amdVlek(pki, tcb)
		if err != nil {
			return nil, err
		}
		revoked = append(revoked, vlek)
	}
	if aged {
		issued = now.Add(-self.settings.AgedCollateralAge)
		// past the policy's maximum age and still inside its own next update
		nextUpdate = now.Add(self.settings.CrlLifetime)
	}
	if expired {
		nextUpdate = now.Add(-self.settings.ExpiredCollateralOverdue)
		issued = nextUpdate.Add(-self.settings.CrlLifetime)
	}
	crl, err := fakeTeeCrl(pki.ark, sevtestkeys.ARKPrivateKey, issued, nextUpdate, x509.SHA384WithRSAPSS, revoked...)
	if err != nil {
		return nil, err
	}
	return &fakeTeeCollateralAnswer{body: crl}, nil
}
