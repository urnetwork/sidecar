//go:build !ios_extension && !sidecar_http

// DESIGN-COMPUTE §5.3's TDX checks (R-ATTEST-1, R-ATTEST-2, R-ATTEST-4, R-PROV-2, D-ATTEST-1, D-ATTEST-10, IC-1;
// ATTEST-M14-01): a TD quote, version 4 or 5, verified on this device on the vendored go-tdx-guest
// (third_party/go-tdx-guest), under the newest verified compute policy, with Intel's collateral only through the
// collateral client (§5.7). In order, each refusal an *AttestTeeError naming its check (attest_tee.go):
//
//	format         the quote parses as version 4 or 5 of a TD (TEE type 0x81) under an ECDSA P-256 attestation key,
//	               within TdxQuoteMaxByteCount, its PCK chain three certificates in its certification data, nothing
//	               after its signed data but zeros
//	policy         the provider lists tdx, with tdx profiles
//	root           the PCK chain's root is one the policy pins by SHA-256 (roots.intel_sgx)
//	collateral     TCB info for the PCK certificate's FMSPC, the TD QE identity, the CRL of the CA that issued the PCK
//	               certificate and the SGX root CA's CRL, each from AttestCollateralClient, which checks its signature
//	               to a pinned root, its own issue and next-update times, the policy's maximum age for Intel and its
//	               TCB evaluation data number
//	revocation     the PCK certificate not on its CA's CRL, the CA not on the root's
//	signature      go-tdx-guest's verify, with the four items above as its getter's only answers: the PCK chain to the
//	               pinned root, the QE report under the PCK key and its hash of the attestation key, the quote's
//	               signature under that key, the collateral's signatures, chains and CRLs again, the QE report against
//	               the QE identity and the TD body against the TCB info (FMSPC, PCE id, MRSIGNERSEAM, SEAM attributes)
//	tcb            Intel's TCB level for the platform (the PCK's SGX components and PCESVN, the TD's TEE_TCB_SVN) and,
//	               where TEE_TCB_SVN names one, for its TDX module: each a status the policy allows, UpToDate, or
//	               SWHardeningNeeded only where the policy names every advisory its level names; never OutOfDate,
//	               Revoked or a ConfigurationNeeded; and the QE's level UpToDate
//	chip_revoked   the PCK certificate's PPID not in the policy's revocations
//	debug          TD_ATTRIBUTES' DEBUG bit 0
//	td_attributes  SEPT_VE_DISABLE set
//	measurement    MRTD and RTMR0-2 equal to one of the provider's tdx profiles
//	xfam           XFAM as that profile says, where it says
//	replay         RTMR3 equal to the profile's where it gives one, every register it replays equal to its replay
//	               (attest_rtmr.go), RTMR3's with the scheme's tail events after the profile's; a profile that
//	               neither gives nor replays RTMR3 refused
//	profile_*      the profile neither expired nor revoked
//	binding        the scheme's check of REPORTDATA, MRCONFIGID, MROWNER and MROWNERCONFIG (§5.5), ATTEST-M14-05's
//
// go-tdx-guest checks the signature path and Intel's collateral; it does not check the body, so this file does, every
// rule from the policy and none from a constant but the TDX format's own bits. The library's TCB status check is turned
// off and this file applies the policy's instead: the library refuses every status but UpToDate, where §5.3 lets a
// policy allow SWHardeningNeeded for named advisories, and it reads a TDX module's level only for relaunch advice,
// where this file holds the module's level to the platform's rule. The levels are matched as the library matches them.
//
// The library's checks hold a chain to Intel's names: the root "Intel SGX Root CA", the PCK CA "Intel SGX PCK Platform
// CA", the PCK certificate "Intel SGX PCK Certificate", the collateral's signer "Intel SGX TCB Signing", each ECDSA
// P-256 with SHA-256; test roots that stand in for Intel's carry the same names.
//
// Nothing here dials out: the library's getter is attestTdxLibraryGetter, which answers only the URLs the library asks
// for the items the collateral client verified, from their bytes, and refuses every other.
//
// The arguments and claims are defined in attest_tee.go.

package sidecar

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/x509"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strings"

	tdxabi "github.com/google/go-tdx-guest/abi"
	tdxpcs "github.com/google/go-tdx-guest/pcs"
	tdxpb "github.com/google/go-tdx-guest/proto/tdx"
	tdxverify "github.com/google/go-tdx-guest/verify"
)

// TD_ATTRIBUTES' bits (the TDX module's ABI), identifiers of the format: DEBUG, bit 0; SEPT_VE_DISABLE, bit 28.
const (
	attestTdxAttributeDebug         = uint64(1) << 0
	attestTdxAttributeSeptVeDisable = uint64(1) << 28
)

// The prefix of a TDX module identity's id in TCB info, TDX_ and the module's major version in hex: an identifier of
// Intel's format.
const attestTdxModuleIdPrefix = "TDX_"

// The fields of a version 4 or 5 quote's TD body this file reads; go-tdx-guest's TDQuoteBody and TDQuoteBodyV5 both
// have them.
type attestTdxQuoteBody interface {
	GetTeeTcbSvn() []byte
	GetMrSeam() []byte
	GetTdAttributes() []byte
	GetXfam() []byte
	GetMrTd() []byte
	GetMrConfigId() []byte
	GetMrOwner() []byte
	GetMrOwnerConfig() []byte
	GetRtmrs() [][]byte
	GetReportData() []byte
}

// The MRTD quote names, unverified: it only picks the document that vouches for the firmware, whose signature and pin
// decide. Bytes that are no TD quote refuse by their format.
func attestTdxLaunchMeasurement(quote []byte, settings *AttestSettings) ([]byte, error) {
	if len(quote) == 0 || settings.TdxQuoteMaxByteCount < len(quote) {
		return nil, attestTeeRefusal(ComputePolicyCpuTdx, AttestTeeCheckFormat, "a quote of %d bytes, where at most %d are read", len(quote), settings.TdxQuoteMaxByteCount)
	}
	parsed, err := tdxabi.QuoteToProto(quote)
	if err != nil {
		return nil, attestTeeRefusal(ComputePolicyCpuTdx, AttestTeeCheckFormat, "not a TD quote: %w", err)
	}
	switch quote := parsed.(type) {
	case *tdxpb.QuoteV4:
		return quote.GetTdQuoteBody().GetMrTd(), nil
	case *tdxpb.QuoteV5:
		return quote.GetTdQuoteBodyDescriptor().GetTdQuoteBodyV5().GetMrTd(), nil
	}
	return nil, attestTeeRefusal(ComputePolicyCpuTdx, AttestTeeCheckFormat, "a quote of a version this build does not read")
}

// Verifies args.Quote as §5.3's TDX block says (the file header): the claims of a quote that passes every check, or
// an *AttestTeeError naming the first that refused.
func attestVerifyTdx(ctx context.Context, args *attestTdxArgs) (*AttestTdxClaims, error) {
	refuse := func(check string, format string, values ...any) error {
		return attestTeeRefusal(ComputePolicyCpuTdx, check, format, values...)
	}
	settings := args.Settings
	if settings == nil {
		settings = DefaultAttestSettings()
	}
	policy, provider := args.Policy, args.Provider
	if policy == nil || provider == nil || args.Collateral == nil {
		return nil, refuse(AttestTeeCheckPolicy, "no verified policy, provider entry or collateral client")
	}
	if !slices.Contains(provider.Cpus, ComputePolicyCpuTdx) {
		return nil, refuse(AttestTeeCheckPolicy, "provider %s lists no tdx", provider.Id)
	}
	profiles := attestTeeProfiles(provider, ComputePolicyCpuTdx)
	if len(profiles) == 0 {
		return nil, refuse(AttestTeeCheckPolicy, "provider %s has no tdx profile", provider.Id)
	}

	if len(args.Quote) == 0 || settings.TdxQuoteMaxByteCount < len(args.Quote) {
		return nil, refuse(AttestTeeCheckFormat, "a quote of %d bytes, where at most %d are read", len(args.Quote), settings.TdxQuoteMaxByteCount)
	}
	parsed, err := tdxabi.QuoteToProto(args.Quote)
	if err != nil {
		return nil, refuse(AttestTeeCheckFormat, "not a TD quote: %w", err)
	}
	var header *tdxpb.Header
	var body attestTdxQuoteBody
	var signedData *tdxpb.Ecdsa256BitQuoteV4AuthData
	var extraBytes []byte
	switch quote := parsed.(type) {
	case *tdxpb.QuoteV4:
		header, body, signedData, extraBytes = quote.GetHeader(), quote.GetTdQuoteBody(), quote.GetSignedData(), quote.GetExtraBytes()
	case *tdxpb.QuoteV5:
		header, body, signedData, extraBytes = quote.GetHeader(), quote.GetTdQuoteBodyDescriptor().GetTdQuoteBodyV5(), quote.GetSignedData(), quote.GetExtraBytes()
	default:
		return nil, refuse(AttestTeeCheckFormat, "a quote of a version this build does not read")
	}
	if slices.ContainsFunc(extraBytes, func(value byte) bool { return value != 0 }) {
		// bytes past the signed data are signed by nothing: zeros are a buffer's padding, anything else rides along
		return nil, refuse(AttestTeeCheckFormat, "bytes after the quote's signed data")
	}
	chain, err := tdxverify.ExtractChainFromQuote(parsed)
	if err != nil {
		return nil, refuse(AttestTeeCheckFormat, "no PCK chain: %w", err)
	}
	if !attestCertificatePinned(chain.RootCertificate, policy.Roots.IntelSgx) {
		return nil, refuse(AttestTeeCheckRoot, "the PCK chain ends at a root the policy does not pin")
	}
	pckExtensions, err := tdxpcs.PckCertificateExtensions(chain.PCKCertificate)
	if err != nil {
		return nil, refuse(AttestTeeCheckFormat, "the PCK certificate's SGX extensions: %w", err)
	}
	pckCa := ""
	switch chain.PCKCertificate.Issuer.CommonName {
	case attestIntelPlatformCaName:
		pckCa = AttestCollateralIntelCaPlatform
	case attestIntelProcessorCaName:
		pckCa = AttestCollateralIntelCaProcessor
	default:
		return nil, refuse(AttestTeeCheckFormat, "a PCK certificate no PCK CA issued")
	}

	// Intel's collateral, only through the collateral client
	fetch := func(item string, params map[string]string) (*AttestCollateralItem, error) {
		ref, err := NewAttestCollateralRef(ComputePolicyVendorIntel, item, params, settings)
		if err != nil {
			return nil, refuse(AttestTeeCheckFormat, "the PCK certificate names no item of collateral: %w", err)
		}
		collateral, err := args.Collateral.Get(ctx, ref, policy)
		if err != nil {
			return nil, attestTeeCollateralRefusal(ComputePolicyCpuTdx, err)
		}
		return collateral, nil
	}
	tcbInfoItem, err := fetch(AttestCollateralIntelTdxTcbInfo, map[string]string{AttestCollateralParamFmspc: pckExtensions.FMSPC})
	if err != nil {
		return nil, err
	}
	identityItem, err := fetch(AttestCollateralIntelTdxQeIdentity, nil)
	if err != nil {
		return nil, err
	}
	pckCrlItem, err := fetch(AttestCollateralIntelPckCrl, map[string]string{AttestCollateralParamCa: pckCa})
	if err != nil {
		return nil, err
	}
	rootCrlItem, err := fetch(AttestCollateralIntelRootCaCrl, nil)
	if err != nil {
		return nil, err
	}
	if pckCrlItem.Crl == nil || rootCrlItem.Crl == nil || len(identityItem.Chain) == 0 {
		return nil, refuse(AttestTeeCheckCollateral, "a revocation list or the QE identity's chain missing from what the collateral client gave")
	}
	revoked := func(crl *x509.RevocationList, certificate *x509.Certificate) bool {
		return slices.ContainsFunc(crl.RevokedCertificateEntries, func(entry x509.RevocationListEntry) bool {
			return entry.SerialNumber != nil && entry.SerialNumber.Cmp(certificate.SerialNumber) == 0
		})
	}
	if revoked(pckCrlItem.Crl, chain.PCKCertificate) {
		return nil, refuse(AttestTeeCheckRevocation, "the PCK certificate is on its CA's revocation list")
	}
	if revoked(rootCrlItem.Crl, chain.IntermediateCertificate) {
		return nil, refuse(AttestTeeCheckRevocation, "the PCK CA is on the root's revocation list")
	}

	// the library's checks of the signature path and the collateral, its getter answering from the items above alone
	getter := &attestTdxLibraryGetter{answers: map[string]*attestTdxLibraryAnswer{}, asked: args.libraryAsked}
	getter.answers[tdxpcs.TcbInfoURL(pckExtensions.FMSPC)] = &attestTdxLibraryAnswer{header: tcbInfoItem.Header, body: tcbInfoItem.Body}
	getter.answers[tdxpcs.QeIdentityURL()] = &attestTdxLibraryAnswer{header: identityItem.Header, body: identityItem.Body}
	getter.answers[tdxpcs.PckCrlURL(pckCa)] = &attestTdxLibraryAnswer{header: pckCrlItem.Header, body: pckCrlItem.Crl.Raw}
	// the library reads the root CA's CRL at the distribution points of the QE identity's root, whose copy the
	// collateral client checked the CRL under
	for _, point := range identityItem.Chain[len(identityItem.Chain)-1].CRLDistributionPoints {
		getter.answers[point] = &attestTdxLibraryAnswer{body: rootCrlItem.Crl.Raw}
	}
	roots := x509.NewCertPool()
	roots.AddCert(chain.RootCertificate)
	now := args.Now
	options := &tdxverify.Options{
		CheckRevocations:      true,
		GetCollateral:         true,
		Getter:                getter,
		Now:                   &tdxverify.TimeSet{PckCertChain: now, TcbInfo: now, QeIdentity: now, PckCrl: now, RootCaCrl: now},
		TrustedRoots:          roots,
		DisableTcbStatusCheck: true,
	}
	if err := tdxverify.TdxQuoteContext(ctx, parsed, options); err != nil {
		return nil, refuse(AttestTeeCheckSignature, "%w", err)
	}

	tcbInfo := &tdxpcs.TdxTcbInfo{}
	identity := &tdxpcs.QeIdentity{}
	if json.Unmarshal(tcbInfoItem.Body, tcbInfo) != nil || json.Unmarshal(identityItem.Body, identity) != nil {
		return nil, refuse(AttestTeeCheckFormat, "TCB info or the QE identity does not decode")
	}
	qeIsvSvn := signedData.GetCertificationData().GetQeReportCertificationData().GetQeReport().GetIsvSvn()
	tcbStatus, tcbAdvisories, err := attestTdxTcb(policy, &tcbInfo.TcbInfo, &identity.EnclaveIdentity, pckExtensions, body.GetTeeTcbSvn(), qeIsvSvn)
	if err != nil {
		return nil, refuse(AttestTeeCheckTcb, "%w", err)
	}
	if policy.ChipRevoked(ComputePolicyChipIntelPpid, strings.ToLower(pckExtensions.PPID)) {
		return nil, refuse(AttestTeeCheckChipRevoked, "the policy revokes the platform's PPID")
	}

	// the body, which the library does not check
	attributes := binary.LittleEndian.Uint64(body.GetTdAttributes())
	if attributes&attestTdxAttributeDebug != 0 {
		return nil, refuse(AttestTeeCheckDebug, "TD_ATTRIBUTES' DEBUG bit is set")
	}
	// Permit no guest debugging, profiling or migration attribute.
	if attributes&(0xffff|(uint64(1)<<29)|(uint64(1)<<63)) != 0 {
		return nil, refuse(AttestTeeCheckTdAttributes, "TUD, TUP, MIGRATABLE or PERFMON enabled")
	}
	if attributes&attestTdxAttributeSeptVeDisable == 0 {
		return nil, refuse(AttestTeeCheckTdAttributes, "TD_ATTRIBUTES' SEPT_VE_DISABLE bit is unset")
	}
	rtmrs := body.GetRtmrs()
	profileCheck := func(profile *ComputePolicyProfile) error {
		if err := attestServiceTd(body, profile.ServiceTd); err != nil {
			return refuse(AttestTeeCheckMeasurement, "%s", err)
		}
		if profile.Xfam != "" && profile.Xfam != hex.EncodeToString(body.GetXfam()) {
			return refuse(AttestTeeCheckXfam, "XFAM is not profile %s's", profile.Id)
		}
		if profile.Rtmr3 != "" && profile.Rtmr3 != hex.EncodeToString(rtmrs[3]) {
			return refuse(AttestTeeCheckReplay, "RTMR3 is not profile %s's", profile.Id)
		}
		replaysRtmr3 := false
		for _, replayed := range profile.Replayed {
			index := slices.Index(attestRtmrNames[:], replayed.Register)
			if index < 0 {
				return refuse(AttestTeeCheckReplay, "profile %s replays %s, which a TDX quote does not show", profile.Id, replayed.Register)
			}
			tailEvents := [][]byte{}
			if index == 3 {
				replaysRtmr3 = true
				tailEvents = args.Rtmr3TailEvents
			}
			if err := attestRtmrReplayCheck(replayed, tailEvents, rtmrs[index]); err != nil {
				return refuse(AttestTeeCheckReplay, "profile %s: %w", profile.Id, err)
			}
		}
		if 0 < len(args.Rtmr3TailEvents) && !replaysRtmr3 {
			return refuse(AttestTeeCheckReplay, "the scheme binds events into RTMR3, which profile %s does not replay", profile.Id)
		}
		if profile.Rtmr3 == "" && !replaysRtmr3 {
			// the policy's parser refuses such a profile; one that reaches here past it would leave RTMR3 unchecked
			return refuse(AttestTeeCheckReplay, "profile %s neither gives RTMR3 nor replays it", profile.Id)
		}
		return attestTeeProfileCurrent(ComputePolicyCpuTdx, policy, profile, now)
	}
	var matched *ComputePolicyProfile
	var firstRefusal error
	for _, profile := range profiles {
		if profile.Mrtd != hex.EncodeToString(body.GetMrTd()) || profile.Rtmr0 != hex.EncodeToString(rtmrs[0]) ||
			profile.Rtmr1 != hex.EncodeToString(rtmrs[1]) || profile.Rtmr2 != hex.EncodeToString(rtmrs[2]) {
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
		return nil, refuse(AttestTeeCheckMeasurement, "MRTD and RTMR0-2 match no tdx profile of provider %s", provider.Id)
	}

	claims := &AttestTdxClaims{
		Provider:                provider.Id,
		PolicyVersion:           policy.Version,
		EvidenceSha256:          sha256.Sum256(args.Quote),
		QuoteVersion:            header.GetVersion(),
		Fmspc:                   strings.ToLower(pckExtensions.FMSPC),
		PceId:                   strings.ToLower(pckExtensions.PCEID),
		Ppid:                    strings.ToLower(pckExtensions.PPID),
		PckCa:                   pckCa,
		TcbStatus:               tcbStatus,
		TcbAdvisories:           tcbAdvisories,
		TcbEvaluationDataNumber: tcbInfoItem.TcbEvaluationDataNumber,
		Profile:                 matched,
		VerifiedAt:              now,
	}
	copy(claims.TeeTcbSvn[:], body.GetTeeTcbSvn())
	copy(claims.MrSeam[:], body.GetMrSeam())
	copy(claims.TdAttributes[:], body.GetTdAttributes())
	copy(claims.Xfam[:], body.GetXfam())
	copy(claims.MrTd[:], body.GetMrTd())
	copy(claims.MrConfigId[:], body.GetMrConfigId())
	copy(claims.MrOwner[:], body.GetMrOwner())
	copy(claims.MrOwnerConfig[:], body.GetMrOwnerConfig())
	for i := range claims.Rtmrs {
		copy(claims.Rtmrs[i][:], rtmrs[i])
	}
	copy(claims.ReportData[:], body.GetReportData())
	if args.Binding == nil {
		return nil, refuse(AttestTeeCheckBinding, "no binding scheme's check")
	}
	if err := args.Binding(claims); err != nil {
		return nil, refuse(AttestTeeCheckBinding, "%w", err)
	}
	return claims, nil
}

// The TCB statuses Intel's TCB info and QE identity give this platform, its TDX module and its QE, held to the
// policy's tcb.tdx line (§5.3): the status that passed and the advisories its levels named, or why none passed.
//
// The levels are matched as go-tdx-guest matches them (verify.go's getMatchingTcbLevel, getMatchingTdxModuleTcbLevel
// and readQeTcbStatus), which it runs only inside the status check this verifier turns off: the platform's level is
// the first whose SGX components and PCESVN the PCK certificate meets and whose TDX components TEE_TCB_SVN meets, from
// index 2 when TEE_TCB_SVN[1] names a TDX module; the module's, the first of its identity's levels at or under
// TEE_TCB_SVN[0]; the QE's, the first at or under its report's ISVSVN.
func attestTdxTcb(policy *ComputePolicy, tcbInfo *tdxpcs.TcbInfo, identity *tdxpcs.EnclaveIdentity, pck *tdxpcs.PckExtensions, teeTcbSvn []byte, qeIsvSvn uint32) (string, []string, error) {
	if len(teeTcbSvn) != tdxabi.TeeTcbSvnSize {
		return "", nil, errors.New("a TEE_TCB_SVN of another size")
	}
	atLeast := func(svns []byte, components []tdxpcs.TcbComponent, start int) bool {
		if len(svns) != len(components) {
			return false
		}
		for i := start; i < len(svns); i += 1 {
			if svns[i] < components[i].Svn {
				return false
			}
		}
		return true
	}
	tdxStart := 0
	if 0 < teeTcbSvn[1] {
		tdxStart = 2
	}
	var platform *tdxpcs.TcbLevel
	for i := range tcbInfo.TcbLevels {
		level := &tcbInfo.TcbLevels[i]
		if atLeast(pck.TCB.CPUSvnComponents, level.Tcb.SgxTcbcomponents, 0) && level.Tcb.Pcesvn <= pck.TCB.PCESvn &&
			atLeast(teeTcbSvn, level.Tcb.TdxTcbcomponents, tdxStart) {
			platform = level
			break
		}
	}
	if platform == nil {
		return "", nil, errors.New("no TCB level matches the platform and the TD")
	}
	levels := []*tdxpcs.TcbLevel{platform}
	if 0 < teeTcbSvn[1] {
		moduleId := attestTdxModuleIdPrefix + hex.EncodeToString(teeTcbSvn[1:2])
		var module *tdxpcs.TcbLevel
		for _, moduleIdentity := range tcbInfo.TdxModuleIdentities {
			if !strings.EqualFold(moduleIdentity.ID, moduleId) {
				continue
			}
			for i := range moduleIdentity.TcbLevels {
				if moduleIdentity.TcbLevels[i].Tcb.Isvsvn <= uint32(teeTcbSvn[0]) {
					module = &moduleIdentity.TcbLevels[i]
					break
				}
			}
			break
		}
		if module == nil {
			return "", nil, fmt.Errorf("no TCB level for the TD's TDX module %s", moduleId)
		}
		levels = append(levels, module)
	}
	status := ComputePolicyTdxUpToDate
	advisories := []string{}
	for _, level := range levels {
		switch string(level.TcbStatus) {
		case ComputePolicyTdxUpToDate:
			if !slices.Contains(policy.Tcb.Tdx.Statuses, ComputePolicyTdxUpToDate) {
				return "", nil, errors.New("the policy allows no UpToDate level")
			}
		case ComputePolicyTdxSwHardeningNeeded:
			if !slices.Contains(policy.Tcb.Tdx.Statuses, ComputePolicyTdxSwHardeningNeeded) {
				return "", nil, errors.New("SWHardeningNeeded, which the policy does not allow")
			}
			if len(level.AdvisoryIDs) == 0 {
				return "", nil, errors.New("SWHardeningNeeded naming no advisory the policy could allow")
			}
			for _, advisory := range level.AdvisoryIDs {
				if !slices.Contains(policy.Tcb.Tdx.Advisories, advisory) {
					return "", nil, fmt.Errorf("SWHardeningNeeded for %s, an advisory the policy does not name", advisory)
				}
				if !slices.Contains(advisories, advisory) {
					advisories = append(advisories, advisory)
				}
			}
			status = ComputePolicyTdxSwHardeningNeeded
		default:
			return "", nil, fmt.Errorf("status %s, which §5.3 never allows", level.TcbStatus)
		}
	}
	var qe *tdxpcs.TcbLevel
	for i := range identity.TcbLevels {
		if identity.TcbLevels[i].Tcb.Isvsvn <= qeIsvSvn {
			qe = &identity.TcbLevels[i]
			break
		}
	}
	if qe == nil || string(qe.TcbStatus) != ComputePolicyTdxUpToDate {
		return "", nil, errors.New("the QE's level is not UpToDate")
	}
	return status, advisories, nil
}

// One answer of the library's getter: a header as the vendor sent it, canonical, and the bytes.
type attestTdxLibraryAnswer struct {
	header map[string][]string
	body   []byte
}

// go-tdx-guest's getter in this verifier: it answers the URLs the library asks for the items the collateral client
// verified, each from that item's bytes, and refuses every other, so the library reaches no network (§5.7). Built for
// one verification, then read-only; safe for concurrent use.
type attestTdxLibraryGetter struct {
	answers map[string]*attestTdxLibraryAnswer
	asked   func(url string, answered bool)
}

// See trust.HTTPSGetter.
func (self *attestTdxLibraryGetter) Get(url string) (map[string][]string, []byte, error) {
	answer, ok := self.answers[url]
	if self.asked != nil {
		self.asked(url, ok)
	}
	if !ok {
		return nil, nil, errors.New("not an item the collateral client verified")
	}
	header := map[string][]string{}
	for name, values := range answer.header {
		header[name] = slices.Clone(values)
	}
	return header, bytes.Clone(answer.body), nil
}

// See trust.ContextHTTPSGetter: the answers are in memory, so ctx changes nothing.
func (self *attestTdxLibraryGetter) GetContext(ctx context.Context, url string) (map[string][]string, []byte, error) {
	return self.Get(url)
}
