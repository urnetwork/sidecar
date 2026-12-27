//go:build !ios_extension && !sidecar_http

// DESIGN-COMPUTE §5.3's SEV-SNP checks (R-ATTEST-1, R-ATTEST-2, R-ATTEST-4, R-PROV-2, D-ATTEST-1, D-ATTEST-10;
// ATTEST-M14-02): an SEV-SNP attestation report verified on this device on the vendored go-sev-guest
// (third_party/go-sev-guest), under the newest verified compute policy, with AMD's certificates and revocation list
// only through the collateral client (§5.7). In order, each refusal an *AttestTeeError naming its check
// (attest_tee.go):
//
//	policy         the provider lists snp, with snp profiles
//	format         one report of exactly the ABI's size, version 3 to the library's newest (5), whose CPUID names its
//	               family, signed by ECDSA P-384 under a VCEK or a VLEK, of a family the policy names (milan, genoa,
//	               turin); a certificate table within SnpCertificateTableMaxByteCount
//	policy         the policy names a minimum firmware for the family
//	chip_id        CHIP_ID neither masked nor all zeros, so the policy's revocations can apply to it
//	collateral     the product's chain from AMD's KDS through the collateral client: for a VCEK-signed report the ASK
//	               and ARK and this chip's VCEK at the reported TCB, for a VLEK-signed one the ASVK and ARK, the VLEK
//	               itself taken from the report's certificate table, since KDS serves it to the cloud provider alone;
//	               and the ARK's revocation list. The client checks the ARK is the one the policy pins for the family,
//	               the chain's signatures, each certificate within its validity, the VCEK's chip and TCB, and the
//	               list's signature, times and the policy's maximum age for AMD
//	revocation     neither the ASK or ASVK nor the VCEK or VLEK on the ARK's list
//	signature      go-sev-guest's verify, fetching nothing, its only root the chain above: the VCEK or VLEK as KDS
//	               specifies it under the ASK or ASVK and the ARK at this device's time, and the report's signature
//	               under it; a VLEK is held to every check a VCEK is
//	tcb            the reported TCB equal to the TCB the VCEK's or VLEK's own extensions certify, never the report's
//	               claim alone (the Trail of Bits finding on Meta's system), and no higher than the current TCB
//	firmware       the certified SNP security patch level, TCB[SNP], at or above the policy's minimum for the family
//	debug          the guest policy's DEBUG 0
//	guest_policy   MIGRATE_MA 0; PAGE_SWAP_DISABLE set (Heracles); every bit the policy requires set or clear
//	platform_info  ALIAS_CHECK_COMPLETE set (BadRAM); SMT refused on guests holding keys (StackWarp)
//	vmpl           VMPL 0
//	chip_revoked   CHIP_ID not in the policy's revocations
//	measurement    MEASUREMENT equal to one of the provider's snp profiles
//	guest_policy   SINGLE_SOCKET set where that profile asks it
//	replay         no register the profile replays, which a report alone cannot show (a vTPM's PCRs wait on ENC-M14-07)
//	profile_*      the profile neither expired nor revoked
//	binding        the scheme's check of HOST_DATA and REPORT_DATA (§5.5), ATTEST-M14-05's
//
// The firmware minimum is TCB[SNP], the SNP firmware's security patch level, which §5.3's figures count (0x1F for EPYC
// 7003, 0x1E for 8004 and 9004, 0x08 for 8005 and 9005, CSA's floors after Mior), read from the certificate: the
// policy's tcb.snp.min_firmware carries each family's, never a constant here. PAGE_SWAP_DISABLE and
// ALIAS_CHECK_COMPLETE are required outright: firmware at those minimums reports both, so §5.3's "set where the
// platform info reports them" leaves no passing report without them.
//
// The library at its pinned commit reads a certificate's TCB only in Milan's and Genoa's layout (StructVersion 0) and
// knows no Turin FMC extension, so a Turin report is refused at its certificate or at its TCB until the pin moves:
// nothing passes on a TCB this build cannot read. The library's verify package also registers a process-wide flag,
// workaround_kds_productname, on the standard flag set; it relaxes only a comparison against Options.Product, which this
// verifier never sets.
//
// The arguments and claims are defined in attest_tee.go.

package sidecar

import (
	"context"
	"crypto/sha256"
	"crypto/x509"
	"encoding/hex"
	"slices"
	"strconv"

	sevabi "github.com/google/go-sev-guest/abi"
	sevkds "github.com/google/go-sev-guest/kds"
	sevpb "github.com/google/go-sev-guest/proto/sevsnp"
	sevverify "github.com/google/go-sev-guest/verify"
	sevtrust "github.com/google/go-sev-guest/verify/trust"
)

// The endorsement key a report's signer info names, empty for any other key.
func attestSnpSigner(info sevabi.SignerInfo) string {
	switch info.SigningKey {
	case sevabi.VcekReportSigner:
		return AttestSnpSignerVcek
	case sevabi.VlekReportSigner:
		return AttestSnpSignerVlek
	}
	return ""
}

// The endorsement key a report says signed it, empty for bytes that are no report. It verifies nothing: a guest asks it
// of its own report, to know whether the report needs the host's certificate table.
func attestSnpReportSigner(reportBytes []byte) string {
	if len(reportBytes) != sevabi.ReportSize {
		return ""
	}
	report, err := sevabi.ReportToProto(reportBytes)
	if err != nil {
		return ""
	}
	info, err := sevabi.ParseSignerInfo(report.GetSignerInfo())
	if err != nil {
		return ""
	}
	return attestSnpSigner(info)
}

// Verifies args.Report as §5.3's SEV-SNP block says (the file header): the claims of a report that passes every check,
// or an *AttestTeeError naming the first that refused.
func attestVerifySnp(ctx context.Context, args *attestSnpArgs) (*AttestSnpClaims, error) {
	refuse := func(check string, format string, values ...any) error {
		return attestTeeRefusal(ComputePolicyCpuSnp, check, format, values...)
	}
	settings := args.Settings
	if settings == nil {
		settings = DefaultAttestSettings()
	}
	policy, provider := args.Policy, args.Provider
	if policy == nil || provider == nil || args.Collateral == nil {
		return nil, refuse(AttestTeeCheckPolicy, "no verified policy, provider entry or collateral client")
	}
	if !slices.Contains(provider.Cpus, ComputePolicyCpuSnp) {
		return nil, refuse(AttestTeeCheckPolicy, "provider %s lists no snp", provider.Id)
	}
	profiles := attestTeeProfiles(provider, ComputePolicyCpuSnp)
	if len(profiles) == 0 {
		return nil, refuse(AttestTeeCheckPolicy, "provider %s has no snp profile", provider.Id)
	}

	if len(args.Report) != sevabi.ReportSize {
		return nil, refuse(AttestTeeCheckFormat, "a report of %d bytes, where the ABI's is %d", len(args.Report), sevabi.ReportSize)
	}
	if settings.SnpCertificateTableMaxByteCount < len(args.CertificateTable) {
		return nil, refuse(AttestTeeCheckFormat, "a certificate table past %d bytes", settings.SnpCertificateTableMaxByteCount)
	}
	report, err := sevabi.ReportToProto(args.Report)
	if err != nil {
		return nil, refuse(AttestTeeCheckFormat, "not an attestation report: %w", err)
	}
	if report.GetVersion() < sevabi.ReportVersion3 {
		return nil, refuse(AttestTeeCheckFormat, "a version %d report, which names no CPU family", report.GetVersion())
	}
	if sevabi.MaxSupportedReportVersion < report.GetVersion() {
		// a later version's fields mean what this build cannot know
		return nil, refuse(AttestTeeCheckFormat, "a version %d report, past the library's newest", report.GetVersion())
	}
	if report.GetSignatureAlgo() != sevabi.SignEcdsaP384Sha384 {
		return nil, refuse(AttestTeeCheckFormat, "a signature algorithm this build does not read")
	}
	productLine := sevkds.ProductLineFromFms(report.GetCpuid1EaxFms())
	family := ""
	for policyFamily, line := range attestAmdProducts {
		if line == productLine {
			family = policyFamily
		}
	}
	if family == "" {
		return nil, refuse(AttestTeeCheckFormat, "a CPU of no family the policy names")
	}
	var minimum *ComputePolicySnpFirmware
	for _, firmware := range policy.Tcb.Snp.MinFirmware {
		if firmware.Family == family {
			minimum = firmware
		}
	}
	if minimum == nil {
		return nil, refuse(AttestTeeCheckPolicy, "the policy names no minimum firmware for %s", family)
	}
	signerInfo, err := sevabi.ParseSignerInfo(report.GetSignerInfo())
	if err != nil {
		return nil, refuse(AttestTeeCheckFormat, "the report's signer info: %w", err)
	}
	signer := attestSnpSigner(signerInfo)
	if signer == "" {
		return nil, refuse(AttestTeeCheckSignature, "a report no endorsement key signed")
	}
	chipId := report.GetChipId()
	if signerInfo.MaskChipKey || !slices.ContainsFunc(chipId, func(value byte) bool { return value != 0 }) {
		return nil, refuse(AttestTeeCheckChipId, "CHIP_ID is masked, so no revocation of the chip could apply")
	}

	// AMD's chain and revocation list, only through the collateral client
	fetch := func(item string, params map[string]string) (*AttestCollateralItem, error) {
		ref, err := NewAttestCollateralRef(ComputePolicyVendorAmd, item, params, settings)
		if err != nil {
			return nil, refuse(AttestTeeCheckFormat, "the report names no item of collateral: %w", err)
		}
		collateral, err := args.Collateral.Get(ctx, ref, policy)
		if err != nil {
			return nil, attestTeeCollateralRefusal(ComputePolicyCpuSnp, err)
		}
		return collateral, nil
	}
	product := map[string]string{AttestCollateralParamProduct: family}
	reported := attestSnpTcbOf(family, report.GetReportedTcb())
	var endorsement, intermediate, ark *x509.Certificate
	crlItemName := AttestCollateralAmdVcekCrl
	switch signer {
	case AttestSnpSignerVcek:
		chainItem, err := fetch(AttestCollateralAmdVcekCertChain, product)
		if err != nil {
			return nil, err
		}
		params := map[string]string{
			AttestCollateralParamProduct:  family,
			AttestCollateralParamHwid:     hex.EncodeToString(chipId),
			AttestCollateralParamBlSpl:    strconv.Itoa(int(reported.BlSpl)),
			AttestCollateralParamTeeSpl:   strconv.Itoa(int(reported.TeeSpl)),
			AttestCollateralParamSnpSpl:   strconv.Itoa(int(reported.SnpSpl)),
			AttestCollateralParamUcodeSpl: strconv.Itoa(int(reported.UcodeSpl)),
		}
		if family == ComputePolicyAmdTurin {
			params[AttestCollateralParamFmcSpl] = strconv.Itoa(int(sevkds.DecomposeTCBVersionV1(report.GetReportedTcb()).FmcSpl))
		}
		vcekItem, err := fetch(AttestCollateralAmdVcek, params)
		if err != nil {
			return nil, err
		}
		if len(chainItem.Certificates) != 2 || len(vcekItem.Certificates) != 1 {
			return nil, refuse(AttestTeeCheckCollateral, "a chain or VCEK of other certificates than the collateral client gives")
		}
		endorsement, intermediate, ark = vcekItem.Certificates[0], chainItem.Certificates[0], chainItem.Certificates[1]
	case AttestSnpSignerVlek:
		chainItem, err := fetch(AttestCollateralAmdVlekCertChain, product)
		if err != nil {
			return nil, err
		}
		if len(chainItem.Certificates) != 2 {
			return nil, refuse(AttestTeeCheckCollateral, "a chain of other certificates than the collateral client gives")
		}
		table := &sevabi.CertTable{}
		if err := table.Unmarshal(args.CertificateTable); err != nil {
			return nil, refuse(AttestTeeCheckFormat, "the certificate table: %w", err)
		}
		der, err := table.GetByGUIDString(sevabi.VlekGUID)
		if err != nil {
			return nil, refuse(AttestTeeCheckFormat, "no VLEK in the certificate table")
		}
		endorsement, err = x509.ParseCertificate(der)
		if err != nil {
			return nil, refuse(AttestTeeCheckFormat, "the VLEK: %w", err)
		}
		intermediate, ark = chainItem.Certificates[0], chainItem.Certificates[1]
		crlItemName = AttestCollateralAmdVlekCrl
	}
	crlItem, err := fetch(crlItemName, product)
	if err != nil {
		return nil, err
	}
	if crlItem.Crl == nil {
		return nil, refuse(AttestTeeCheckCollateral, "no revocation list in what the collateral client gave")
	}
	for _, entry := range crlItem.Crl.RevokedCertificateEntries {
		if entry.SerialNumber == nil {
			continue
		}
		if entry.SerialNumber.Cmp(intermediate.SerialNumber) == 0 {
			return nil, refuse(AttestTeeCheckRevocation, "the ARK's list revokes the %s's signing key", signer)
		}
		if entry.SerialNumber.Cmp(endorsement.SerialNumber) == 0 {
			return nil, refuse(AttestTeeCheckRevocation, "the ARK's list revokes the %s", signer)
		}
	}

	// the library's checks of the certificate and the signature, the chain above its only root, fetching nothing
	root := &sevtrust.AMDRootCerts{Product: productLine, ProductLine: productLine, ProductCerts: &sevtrust.ProductCerts{Ark: ark}}
	certificateChain := &sevpb.CertificateChain{ArkCert: ark.Raw}
	if signer == AttestSnpSignerVcek {
		root.ProductCerts.Ask = intermediate
		certificateChain.AskCert = intermediate.Raw
		certificateChain.VcekCert = endorsement.Raw
	} else {
		root.ProductCerts.Asvk = intermediate
		certificateChain.VlekCert = endorsement.Raw
	}
	now := args.Now
	options := &sevverify.Options{
		DisableCertFetching: true,
		Now:                 now,
		TrustedRoots:        map[string][]*sevtrust.AMDRootCerts{productLine: {root}},
	}
	if err := sevverify.SnpAttestationContext(ctx, &sevpb.Attestation{Report: report, CertificateChain: certificateChain}, options); err != nil {
		return nil, refuse(AttestTeeCheckSignature, "%w", err)
	}

	// the TCB the certificate certifies, never the report's claim alone
	extensions, err := sevkds.CertificateExtensions(endorsement, signerInfo.SigningKey)
	if err != nil {
		return nil, refuse(AttestTeeCheckTcb, "the %s's TCB extensions: %w", signer, err)
	}
	certified, ok := extensions.TCBVersion.(sevkds.TCBVersionV0)
	if !ok || family == ComputePolicyAmdTurin {
		return nil, refuse(AttestTeeCheckTcb, "a %s TCB, which this build cannot read from its certificate", family)
	}
	if certified.Uint64() != report.GetReportedTcb() {
		return nil, refuse(AttestTeeCheckTcb, "the reported TCB is not the one its %s certifies", signer)
	}
	if !certified.LE(sevkds.DecomposeTCBVersionV0(report.GetCurrentTcb())) {
		return nil, refuse(AttestTeeCheckTcb, "the %s certifies a TCB above the current one", signer)
	}
	if uint32(certified.SnpSpl) < minimum.Build {
		return nil, refuse(AttestTeeCheckFirmware, "SNP firmware level 0x%02X, under the policy's 0x%02X for %s", certified.SnpSpl, minimum.Build, family)
	}

	if err := attestSnpFloor(minimum, certified.SnpSpl, certified.UcodeSpl, report.GetCurrentMitVector(), report.GetLaunchMitVector(), args.Enclave); err != nil {
		return nil, refuse(AttestTeeCheckFirmware, "%s", err)
	}
	// the guest policy, the platform and the body
	guestPolicy, err := sevabi.ParseSnpPolicy(report.GetPolicy())
	if err != nil {
		return nil, refuse(AttestTeeCheckFormat, "the guest policy: %w", err)
	}
	if guestPolicy.Debug {
		return nil, refuse(AttestTeeCheckDebug, "the guest policy allows debugging")
	}
	if guestPolicy.MigrateMA || !attestNoMigrationAgent(report.GetReportIdMa()) {
		return nil, refuse(AttestTeeCheckGuestPolicy, "the guest policy allows a migration agent")
	}
	if !guestPolicy.PageSwapDisable {
		return nil, refuse(AttestTeeCheckGuestPolicy, "the guest policy leaves PAGE_SWAP_DISABLE unset")
	}
	if report.GetPolicy()&policy.Tcb.Snp.PolicyBitsSet != policy.Tcb.Snp.PolicyBitsSet {
		return nil, refuse(AttestTeeCheckGuestPolicy, "the guest policy leaves unset a bit the compute policy requires")
	}
	if report.GetPolicy()&policy.Tcb.Snp.PolicyBitsClear != 0 {
		return nil, refuse(AttestTeeCheckGuestPolicy, "the guest policy sets a bit the compute policy refuses")
	}
	platformInfo, err := sevabi.ParseSnpPlatformInfo(report.GetPlatformInfo())
	if err != nil {
		return nil, refuse(AttestTeeCheckPlatformInfo, "%w", err)
	}
	if args.Enclave && (guestPolicy.SMT || platformInfo.SMTEnabled) {
		return nil, refuse(AttestTeeCheckPlatformInfo, "a guest holding keys cannot enable SMT")
	}
	if args.Enclave && family == ComputePolicyAmdTurin && (!platformInfo.CiphertextHidingDRAMEnabled || report.GetPolicy()&(uint64(1)<<24) == 0) {
		return nil, refuse(AttestTeeCheckPlatformInfo, "the guest lacks ciphertext hiding")
	}
	if !platformInfo.AliasCheckComplete {
		return nil, refuse(AttestTeeCheckPlatformInfo, "ALIAS_CHECK_COMPLETE is unset")
	}
	if report.GetVmpl() != 0 {
		return nil, refuse(AttestTeeCheckVmpl, "VMPL %d", report.GetVmpl())
	}
	if policy.ChipRevoked(ComputePolicyChipAmdChipId, hex.EncodeToString(chipId)) {
		return nil, refuse(AttestTeeCheckChipRevoked, "the policy revokes the chip")
	}
	profileCheck := func(profile *ComputePolicyProfile) error {
		if profile.SingleSocket && !guestPolicy.SingleSocket {
			return refuse(AttestTeeCheckGuestPolicy, "profile %s asks SINGLE_SOCKET, which the guest policy leaves unset", profile.Id)
		}
		if 0 < len(profile.Replayed) {
			return refuse(AttestTeeCheckReplay, "profile %s replays registers a report alone does not show", profile.Id)
		}
		return attestTeeProfileCurrent(ComputePolicyCpuSnp, policy, profile, now)
	}
	var matched *ComputePolicyProfile
	var firstRefusal error
	for _, profile := range profiles {
		if profile.Measurement != hex.EncodeToString(report.GetMeasurement()) {
			continue
		}
		if err := profileCheck(profile); err != nil {
			if firstRefusal == nil {
				firstRefusal = err
			}
			continue
		}
		matched = profile
		break
	}
	if matched == nil {
		if firstRefusal != nil {
			return nil, firstRefusal
		}
		return nil, refuse(AttestTeeCheckMeasurement, "MEASUREMENT matches no snp profile of provider %s", provider.Id)
	}

	claims := &AttestSnpClaims{
		Provider:       provider.Id,
		PolicyVersion:  policy.Version,
		EvidenceSha256: sha256.Sum256(args.Report),
		ReportVersion:  report.GetVersion(),
		Family:         family,
		Signer:         signer,
		Tcb: AttestSnpTcb{
			BlSpl:    certified.BlSpl,
			TeeSpl:   certified.TeeSpl,
			SnpSpl:   certified.SnpSpl,
			UcodeSpl: certified.UcodeSpl,
		},
		CurrentTcb:    report.GetCurrentTcb(),
		ReportedTcb:   report.GetReportedTcb(),
		CommittedTcb:  report.GetCommittedTcb(),
		LaunchTcb:     report.GetLaunchTcb(),
		FirmwareBuild: report.GetCurrentBuild(),
		FirmwareMajor: report.GetCurrentMajor(),
		FirmwareMinor: report.GetCurrentMinor(),
		GuestPolicy:   report.GetPolicy(),
		SmtAllowed:    guestPolicy.SMT,
		SingleSocket:  guestPolicy.SingleSocket,
		PlatformInfo:  report.GetPlatformInfo(),
		SmtEnabled:    platformInfo.SMTEnabled,
		Vmpl:          report.GetVmpl(),
		Profile:       matched,
		VerifiedAt:    now,
	}
	copy(claims.ChipId[:], chipId)
	copy(claims.Measurement[:], report.GetMeasurement())
	copy(claims.HostData[:], report.GetHostData())
	copy(claims.ReportData[:], report.GetReportData())
	if args.Binding == nil {
		return nil, refuse(AttestTeeCheckBinding, "no binding scheme's check")
	}
	if err := args.Binding(claims); err != nil {
		return nil, refuse(AttestTeeCheckBinding, "%w", err)
	}
	return claims, nil
}

// The components of a raw TCB word as the family lays them out (AMD's TCB_VERSION): Milan's and Genoa's
// StructVersion 0, or Turin's StructVersion 1, whose low byte is its FMC's level.
func attestSnpTcbOf(family string, raw uint64) AttestSnpTcb {
	if family == ComputePolicyAmdTurin {
		tcb := sevkds.DecomposeTCBVersionV1(raw)
		return AttestSnpTcb{BlSpl: tcb.BlSpl, TeeSpl: tcb.TeeSpl, SnpSpl: tcb.SnpSpl, UcodeSpl: tcb.UcodeSpl}
	}
	tcb := sevkds.DecomposeTCBVersionV0(raw)
	return AttestSnpTcb{BlSpl: tcb.BlSpl, TeeSpl: tcb.TeeSpl, SnpSpl: tcb.SnpSpl, UcodeSpl: tcb.UcodeSpl}
}
